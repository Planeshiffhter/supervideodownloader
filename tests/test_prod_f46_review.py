import hashlib

import pytest

from core.prod_batch2.f46_bt_webseed import (
    BitTorrentWebSeedService,
    FEATURE_ID,
    score_peer_quality,
)
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def fixture(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "f46.db", signing_secret="fixture", encryption_key="fixture"
    )
    try:
        yield db, BitTorrentWebSeedService(db)
    finally:
        db.close()


def create(svc, **kwargs):
    args = dict(
        info_hash_sha256="a" * 64,
        tracker_url="https://tracker.example.test/announce",
        webseed_url="https://seed.example.test/file",
        bytes_total=5,
        piece_size_bytes=3,
        piece_hashes_sha256=[
            hashlib.sha256(b"abc").hexdigest(),
            hashlib.sha256(b"de").hexdigest(),
        ],
    )
    return svc.create_swarm("tenant", "owner", **(args | kwargs))


def test_missing_manifest_rejected(fixture):
    _, svc = fixture
    with pytest.raises(DomainValidationError):
        create(svc, piece_hashes_sha256=[])


def test_exact_piece_length_required(fixture):
    _, svc = fixture
    _, row = create(
        svc,
        piece_hashes_sha256=[
            hashlib.sha256(b"a").hexdigest(),
            hashlib.sha256(b"de").hexdigest(),
        ],
    )
    with pytest.raises(DomainValidationError):
        svc.ingest_verified_piece(
            "tenant",
            "owner",
            row["swarm_id"],
            piece_index=0,
            source="peer",
            piece_bytes=b"a",
            expected_version=1,
        )


def test_untrusted_progress_cannot_complete(fixture):
    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(DomainValidationError):
        svc.record_swarm_transfer(
            "tenant",
            "owner",
            row["swarm_id"],
            bytes_from_peers=5,
            bytes_from_webseed=0,
            expected_version=1,
        )


def test_actor_isolation(fixture):
    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.ingest_verified_piece(
            "tenant",
            "other",
            row["swarm_id"],
            piece_index=0,
            source="peer",
            piece_bytes=b"abc",
            expected_version=1,
        )


def test_no_fabricated_transfer_charge(fixture):
    db, svc = fixture
    _, row = create(svc)
    svc.ingest_verified_piece(
        "tenant",
        "owner",
        row["swarm_id"],
        piece_index=0,
        source="peer",
        piece_bytes=b"abc",
        expected_version=1,
    )
    ledger = db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID)
    assert (
        ledger["bytes_transferred"]
        == ledger["bytes_saved"]
        == ledger["units_consumed"]
        == 0
    )


def test_atomic_piece_outbox(fixture, monkeypatch):
    db, svc = fixture
    _, row = create(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            svc.ingest_verified_piece(
                "tenant",
                "owner",
                row["swarm_id"],
                piece_index=0,
                source="peer",
                piece_bytes=b"abc",
                expected_version=1,
            )
    assert (
        svc.ingest_verified_piece(
            "tenant",
            "owner",
            row["swarm_id"],
            piece_index=0,
            source="peer",
            piece_bytes=b"abc",
            expected_version=1,
        )["version"]
        == 2
    )


def test_nan_telemetry_rejected():
    with pytest.raises(DomainValidationError):
        score_peer_quality(
            peer_throughput_mbps=float("nan"), packet_loss_pct=0, rtt_ms=10
        )


def test_no_automatic_tunnel_claim(fixture):
    _, svc = fixture
    _, row = create(svc, isp_throttled=True)
    assert row["route_mode"] == "local_review"


def test_exact_final_piece_replay_and_retirement(fixture):
    db, svc = fixture
    _, row = create(svc, idempotency_key="create")
    swarm = row["swarm_id"]
    a = svc.ingest_verified_piece(
        "tenant",
        "owner",
        swarm,
        piece_index=0,
        source="peer",
        piece_bytes=b"abc",
        expected_version=1,
    )
    assert a["status"] == "review_pending" and a["local_bytes_verified"] == 3
    b = svc.ingest_verified_piece(
        "tenant",
        "owner",
        swarm,
        piece_index=1,
        source="webseed",
        piece_bytes=b"de",
        expected_version=2,
    )
    assert b["status"] == "reviewed_held" and b["local_bytes_verified"] == 5
    assert not b["artifact_retained"] and not b["release_authorized"]
    replay = svc.ingest_verified_piece(
        "tenant",
        "owner",
        swarm,
        piece_index=1,
        source="webseed",
        piece_bytes=b"de",
        expected_version=2,
    )
    assert replay["replayed"] and replay["version"] == b["version"]
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID)["entries"] == 2
    )
    with pytest.raises(DomainValidationError):
        svc.ingest_verified_piece(
            "tenant",
            "owner",
            swarm,
            piece_index=1,
            source="peer",
            piece_bytes=b"de",
            expected_version=3,
        )
    svc.delete_swarm("tenant", "owner", swarm, expected_version=3)
    with pytest.raises(ResourceNotFoundError):
        svc.get_swarm("tenant", swarm, actor_id="owner")
    with pytest.raises(DomainValidationError):
        create(svc, idempotency_key="create")
    assert (
        db.conn.execute(
            "SELECT COUNT(*) FROM svd_b2_bt_pieces WHERE swarm_id=?", (swarm,)
        ).fetchone()[0]
        == 2
    )


def test_create_failure_and_actor_keys(fixture, monkeypatch):
    db, svc = fixture

    def fail(**kwargs):
        raise RuntimeError("fixture")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            create(svc, idempotency_key="retry")
    assert svc.list_swarms("tenant", actor_id="owner") == []
    a = create(svc, idempotency_key="retry")
    assert create(svc, idempotency_key="retry") == a
    with pytest.raises(ResourceNotFoundError):
        svc.get_swarm("tenant", a[1]["swarm_id"], actor_id="other")
    assert svc.list_swarms("tenant", actor_id="other") == []


def test_no_transport_override(fixture):
    import asyncio

    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(DomainValidationError, match="unavailable"):
        asyncio.run(
            svc.fetch_webseed_range_http(
                "tenant",
                "owner",
                row["swarm_id"],
                piece_index=0,
                expected_version=1,
                webseed_url_override="http://127.0.0.1:1",
                allow_loopback_for_test=True,
            )
        )


def test_manifest_bounds_and_credentials(fixture):
    _, svc = fixture
    for bad in (
        {"bytes_total": True},
        {"piece_size_bytes": 0},
        {"piece_hashes_sha256": ["a" * 64]},
        {"tracker_url": "https://user:secret@example.test/path?token=secret"},
    ):
        with pytest.raises(DomainValidationError):
            create(svc, **bad)
