"""Server tests for opaque client-owned ciphertext; no server plaintext or keys."""

from __future__ import annotations

import base64
import hashlib

import pytest

from core.prod_batch2.f49_e2ee_stream import E2eeStreamingService, FEATURE_ID
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
)


@pytest.fixture
def fixture(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "f49.db", signing_secret="fixture", encryption_key="fixture"
    )
    try:
        yield db, E2eeStreamingService(db)
    finally:
        db.close()


def create(svc, actor="owner", **kwargs):
    return svc.create_stream("tenant", actor, **(dict(client_key_id="a" * 32) | kwargs))


def append(svc, stream, **kwargs):
    return svc.append_ciphertext(
        "tenant",
        "owner",
        stream,
        **(
            dict(
                chunk_index=1,
                expected_version=1,
                nonce=b"n" * 12,
                ciphertext=b"opaque-fixture-ciphertext",
            )
            | kwargs
        ),
    )


def test_create_no_server_secret_or_false_claim(fixture):
    db, svc = fixture
    status, row = create(svc)
    assert status == 201 and row["cipher_suite"] == "aes256_gcm_client"
    assert not row["server_key_retained"] and not row["zero_knowledge_certified"]
    assert "wrapped_dek_hex" not in row and row["cpu_overhead_pct"] is None
    assert (
        db.conn.execute("SELECT COUNT(*) FROM svd_b2_e2ee_streams").fetchone()[0] == 0
    )


def test_opaque_roundtrip_and_exact_digest(fixture):
    db, svc = fixture
    _, doc = create(svc)
    stream = doc["stream_id"]
    row = append(svc, stream)
    assert row["chunk_count"] == 1 and row["version"] == 2
    assert not row["server_authentication_verified"] and row["plaintext_bytes"] is None
    retrieved = svc.get_ciphertext("tenant", "owner", stream, chunk_index=1)
    assert (
        base64.b64decode(retrieved["ciphertext_base64"]) == b"opaque-fixture-ciphertext"
    )
    assert (
        retrieved["ciphertext_sha256"]
        == hashlib.sha256(b"opaque-fixture-ciphertext").hexdigest()
    )
    assert db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID) == {
        "bytes_transferred": 0,
        "bytes_saved": 0,
        "units_consumed": 0,
        "entries": 1,
    }


def test_nonce_unique_and_replay(fixture):
    _, svc = fixture
    _, doc = create(svc)
    stream = doc["stream_id"]
    row = append(svc, stream)
    replay = append(svc, stream)
    assert replay["replayed"] and replay["version"] == row["version"]
    with pytest.raises(DomainValidationError):
        append(svc, stream, ciphertext=b"other-opaque-ciphertext")
    with pytest.raises(DomainValidationError):
        append(svc, stream, chunk_index=2, expected_version=2)
    second = append(svc, stream, chunk_index=2, expected_version=2, nonce=b"m" * 12)
    assert second["chunk_count"] == 2


def test_actor_and_tenant_isolation(fixture):
    _, svc = fixture
    _, doc = create(svc)
    stream = doc["stream_id"]
    append(svc, stream)
    for tenant, actor in [("tenant", "other"), ("another", "owner")]:
        with pytest.raises(ResourceNotFoundError):
            svc.get_ciphertext(tenant, actor, stream, chunk_index=1)
        with pytest.raises(ResourceNotFoundError):
            svc.delete_stream(tenant, actor, stream, expected_version=2)
    assert svc.list_streams("tenant", actor_id="other") == []


def test_opaque_digest_corruption_denied(fixture):
    db, svc = fixture
    _, doc = create(svc)
    stream = doc["stream_id"]
    append(svc, stream)
    db.conn.execute("UPDATE svd_b2_f49_chunks SET ciphertext=?", (b"x" * 20,))
    db.conn.commit()
    with pytest.raises(DomainValidationError, match="digest"):
        svc.get_ciphertext("tenant", "owner", stream, chunk_index=1)


def test_no_server_encrypt_decrypt_or_kms_rotation(fixture):
    _, svc = fixture
    _, doc = create(svc)
    stream = doc["stream_id"]
    for method in (svc.encrypt_chunk, svc.decrypt_chunk, svc.rotate_kms_key):
        with pytest.raises(DomainValidationError):
            method("tenant", "owner", stream)


def test_invalid_bounds_and_stale_version(fixture):
    _, svc = fixture
    _, doc = create(svc)
    stream = doc["stream_id"]
    for kwargs in (
        {"nonce": b"x"},
        {"ciphertext": b""},
        {"chunk_index": True},
        {"chunk_index": 2},
        {"ciphertext": b"x" * 262161},
    ):
        with pytest.raises(DomainValidationError):
            append(svc, stream, **kwargs)
    with pytest.raises(OptimisticLockError):
        append(svc, stream, expected_version=2)


def test_outbox_atomic_for_create_and_chunk(fixture, monkeypatch):
    db, svc = fixture

    def fail(**kwargs):
        raise RuntimeError("fixture")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            create(svc, idempotency_key="create")
    assert svc.list_streams("tenant", actor_id="owner") == []
    _, doc = create(svc, idempotency_key="create")
    stream = doc["stream_id"]
    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            append(svc, stream)
    assert svc.get_stream("tenant", stream, actor_id="owner")["chunk_count"] == 0
    assert append(svc, stream)["version"] == 2


def test_idempotency_key_scope_and_key_id_reuse(fixture):
    _, svc = fixture
    first = create(svc, idempotency_key="same")
    assert create(svc, idempotency_key="same") == first
    assert (
        create(svc, actor="other", idempotency_key="same")[1]["stream_id"]
        != first[1]["stream_id"]
    )
    with pytest.raises(DomainValidationError):
        create(svc, idempotency_key="new")
    with pytest.raises(DomainValidationError):
        create(svc, idempotency_key="same", client_key_id="b" * 32)


def test_retirement_purges_active_rows_no_shred_claim(fixture):
    db, svc = fixture
    _, doc = create(svc, idempotency_key="create")
    stream = doc["stream_id"]
    append(svc, stream)
    deleted = svc.delete_stream("tenant", "owner", stream, expected_version=2)
    assert deleted["deleted"] and not deleted["crypto_shredded"]
    assert db.conn.execute("SELECT COUNT(*) FROM svd_b2_f49_chunks").fetchone()[0] == 0
    with pytest.raises(ResourceNotFoundError):
        svc.get_ciphertext("tenant", "owner", stream, chunk_index=1)
    with pytest.raises(DomainValidationError):
        create(svc, idempotency_key="create")
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID)["entries"] == 1
    )


def test_rate_limit(fixture):
    db, _ = fixture
    svc = E2eeStreamingService(
        db,
        limiter=TenantTokenBucketLimiter(
            capacity=1, refill_per_second=0.01, clock=lambda: 100.0
        ),
    )
    _, doc = create(svc)
    with pytest.raises(RateLimitExceededError):
        append(svc, doc["stream_id"])
