import pytest

from core.prod_batch1 import f45_blake3_dedup as f45
from core.prod_batch1.repositories import Batch1SqliteDatabase, DomainValidationError


@pytest.fixture
def store(tmp_path):
    db = Batch1SqliteDatabase(tmp_path / "review.db", signing_secret="fixture-only")
    try:
        yield db, f45.Blake3DeduplicatorService(db)
    finally:
        db.close()


def ingest(svc, actor="owner", **kwargs):
    return svc.ingest_chunk(
        "tenant",
        actor,
        data_bytes=b"fixture bytes",
        storage_uri="s3://fixture/chunk",
        **kwargs,
    )


def test_no_hash_override(store):
    _, svc = store
    with pytest.raises(DomainValidationError):
        ingest(svc, blake3_hex_override="a" * 64)


def test_missing_blake3_fails_closed(monkeypatch):
    monkeypatch.setattr(f45, "_blake3_module", None)
    with pytest.raises(DomainValidationError):
        f45.compute_blake3_hex(b"fixture")


def test_same_tenant_other_actor_no_membership_disclosure(store):
    _, svc = store
    status, a = ingest(svc)
    assert status == 201
    status, b = ingest(svc, actor="other")
    assert status == 201 and a["chunk_id"] != b["chunk_id"]


def test_no_network_savings_claim(store):
    db, svc = store
    ingest(svc)
    ingest(svc)
    usage = db.sum_usage_ledger(tenant_id="tenant", feature_id=f45.FEATURE_ID)
    assert (
        usage["bytes_transferred"]
        == usage["bytes_saved"]
        == usage["units_consumed"]
        == 0
    )


def test_failed_outbox_rolls_back(store, monkeypatch):
    db, svc = store

    def fail(**kwargs):
        raise RuntimeError("fixture outbox failure")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            ingest(svc, idempotency_key="retry")
    status, row = ingest(svc, idempotency_key="retry")
    assert status == 201 and row["ref_count"] == 1
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=f45.FEATURE_ID)["entries"]
        == 1
    )


def test_deleted_receipt_cannot_be_replayed(store):
    _, svc = store
    _, row = ingest(svc, idempotency_key="one")
    svc.delete_chunk("tenant", "owner", row["chunk_id"], expected_version=1)
    with pytest.raises(DomainValidationError):
        ingest(svc, idempotency_key="one")


def test_credential_uri_not_retained(store):
    _, svc = store
    with pytest.raises(DomainValidationError):
        svc.ingest_chunk(
            "tenant",
            "owner",
            data_bytes=b"x",
            storage_uri="s3://user:secret@host/key?token=secret",
        )


def test_actor_read_and_retire_denied(store):
    from core.prod_batch1.repositories import ResourceNotFoundError

    _, svc = store
    _, row = ingest(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.get_chunk("tenant", row["chunk_id"], actor_id="other")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_chunk("tenant", "other", row["chunk_id"], expected_version=1)
    assert svc.list_chunks("tenant", actor_id="other") == []


def test_size_confirmation_and_bound(store):
    db, svc = store
    _, row = ingest(svc)
    db.conn.execute(
        "UPDATE svd_b1_f45_hash_receipts SET byte_size=1 WHERE chunk_id=?",
        (row["chunk_id"],),
    )
    db.conn.commit()
    with pytest.raises(DomainValidationError, match="confirmation"):
        ingest(svc)
    with pytest.raises(DomainValidationError, match="limit"):
        svc.ingest_chunk(
            "tenant",
            "owner",
            data_bytes=b"x" * (f45.MAX_CHUNK + 1),
            storage_uri="s3://fixture/chunk",
        )


def test_known_blake3_vector_and_no_raw_content_persisted(store):
    db, svc = store
    assert (
        f45.compute_blake3_hex(b"abc")
        == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    )
    _, row = ingest(svc)
    assert "storage_uri" not in row and not row["storage_verified"]
    assert "fixture bytes" not in str(list(db.conn.iterdump()))


def test_actor_scoped_idempotency_keys(store):
    _, svc = store
    a = ingest(svc, idempotency_key="same")
    b = ingest(svc, actor="other", idempotency_key="same")
    assert a[0] == b[0] == 201 and a[1]["chunk_id"] != b[1]["chunk_id"]
    assert ingest(svc, idempotency_key="same") == a


def test_concurrent_same_key_is_one_receipt(store):
    from concurrent.futures import ThreadPoolExecutor

    db, svc = store
    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [
            pool.submit(ingest, svc, idempotency_key="concurrent") for _ in range(2)
        ]
        a, b = [call.result() for call in calls]
    assert a == b and a[1]["ref_count"] == 1
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=f45.FEATURE_ID)["entries"]
        == 1
    )
