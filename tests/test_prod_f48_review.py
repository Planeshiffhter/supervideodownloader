import pytest

from core.prod_batch2.f48_live_ingest import (
    LiveStreamIngestService,
    build_mp4_moof_segment,
    parse_mp4_moof_segment,
    FEATURE_ID,
)
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def fixture(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "fixture.db", signing_secret="fixture", encryption_key="fixture"
    )
    try:
        yield db, LiveStreamIngestService(db)
    finally:
        db.close()


def create(svc, **kwargs):
    return svc.create_ingest(
        "tenant",
        "owner",
        **(
            dict(
                stream_name="fixture",
                source_url="https://fixture.example.test/live",
                stream_token="fixture-only-token-123456",
            )
            | kwargs
        ),
    )


def test_raw_bytes_are_not_fragment():
    assert not parse_mp4_moof_segment(b"plain bytes not a fragment")[0]


def test_duplicate_mfhd_rejected():
    a = build_mp4_moof_segment(1, b"fixture")
    bad = (40).to_bytes(4, "big") + a[4:24] + a[8:24] + a[24:]
    assert not parse_mp4_moof_segment(bad)[0]


def test_no_credential_hash_exposure(fixture):
    _, svc = fixture
    _, doc = create(svc)
    assert "token_hash" not in doc and "source_url" not in doc


def test_actor_cannot_retire_another_ingest(fixture):
    _, svc = fixture
    _, doc = create(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.delete_ingest("tenant", "other", doc["ingest_id"], expected_version=1)


def test_create_outbox_failure_atomic(fixture, monkeypatch):
    db, svc = fixture

    def fail(**kwargs):
        raise RuntimeError("fixture")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            create(svc, idempotency_key="retry")
    assert (
        db.conn.execute("SELECT COUNT(*) FROM svd_b2_live_ingests").fetchone()[0] == 0
    )


def test_no_network_meter_claim(fixture):
    db, svc = fixture
    create(svc)
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID)["units_consumed"]
        == 0
    )


def test_deleted_create_replay_denied(fixture):
    _, svc = fixture
    _, doc = create(svc, idempotency_key="create")
    svc.delete_ingest("tenant", "owner", doc["ingest_id"], expected_version=1)
    with pytest.raises(DomainValidationError):
        create(svc, idempotency_key="create")


def test_optional_token_and_rollback_and_integrity(fixture, monkeypatch):
    db, svc = fixture
    _, doc = create(svc)
    ingest = doc["ingest_id"]
    payload = build_mp4_moof_segment(1, b"test fixture")
    args = dict(payload_bytes=payload, moof_sequence=1, expected_version=1)
    with pytest.raises(DomainValidationError):
        svc.append_moof_checkpoint("tenant", "owner", ingest, **args)
    args["stream_token"] = "fixture-only-token-123456"

    def fail(**kwargs):
        raise RuntimeError("fixture")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            svc.append_moof_checkpoint("tenant", "owner", ingest, **args)
    assert svc.inspect_retention("tenant", "owner", ingest)["retained_bytes"] == 0
    result = svc.append_moof_checkpoint("tenant", "owner", ingest, **args)
    assert result["committed_bytes"] == len(payload)
    assert svc.append_moof_checkpoint("tenant", "owner", ingest, **args)["replayed"]
    assert svc.inspect_retention("tenant", "owner", ingest)["retained_bytes"] == len(
        payload
    )
    db.conn.execute(
        "UPDATE svd_b2_f48_retained_segments SET payload=?", (b"x" * len(payload),)
    )
    db.conn.commit()
    with pytest.raises(DomainValidationError, match="integrity"):
        svc.inspect_retention("tenant", "owner", ingest)
