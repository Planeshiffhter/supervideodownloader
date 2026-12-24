"""Comprehensive tests for Feature R13-F45: BLAKE3 Content-Hash Deduplicator."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from core.prod_batch1.f45_blake3_dedup import (
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    Blake3DeduplicatorService,
    compute_blake3_hex,
)
from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    sha256_hex,
)


@pytest.fixture
def dedup_db(tmp_path: Path) -> Iterator[Batch1SqliteDatabase]:
    db = Batch1SqliteDatabase(
        tmp_path / "f45_dedup.sqlite3", signing_secret="test-f45-secret-key"
    )
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def service(dedup_db: Batch1SqliteDatabase) -> Blake3DeduplicatorService:
    limiter = TenantTokenBucketLimiter(capacity=100.0, refill_per_second=100.0)
    return Blake3DeduplicatorService(dedup_db, limiter=limiter)


def test_new_chunk_ingest_persists_dual_hash_ledger_and_cloudevent(
    service: Blake3DeduplicatorService,
    dedup_db: Batch1SqliteDatabase,
) -> None:
    payload = b"video-segment-001-" * 256
    status, record = service.ingest_chunk(
        "tenant-alpha",
        "actor-1",
        data_bytes=payload,
        storage_uri="s3://svd-chunks/tenant-alpha/seg001.bin",
    )

    assert status == 201
    assert record["deduplicated"] is False
    assert record["tenant_id"] == "tenant-alpha"
    assert record["blake3_hex"] == compute_blake3_hex(payload)
    assert record["sha256_hex"] == sha256_hex(payload)
    assert len(record["blake3_hex"]) == 64
    assert len(record["sha256_hex"]) == 64
    assert record["byte_size"] == len(payload)
    assert record["ref_count"] == 1
    assert record["version"] == 1
    assert record["deleted"] is False

    fetched = service.get_chunk("tenant-alpha", record["chunk_id"], actor_id="actor-1")
    assert fetched["chunk_id"] == record["chunk_id"]
    assert fetched["sha256_hex"] == record["sha256_hex"]

    listed = service.list_chunks("tenant-alpha", actor_id="actor-1")
    assert len(listed) == 1
    assert listed[0]["chunk_id"] == record["chunk_id"]

    events = dedup_db.list_cloudevents(
        tenant_id="tenant-alpha", event_type=CLOUDEVENT_TYPE
    )
    assert len(events) == 1
    assert events[0]["data"]["deduplicated"] is False
    assert events[0]["subject"] == record["chunk_id"]
    assert len(events[0]["signature"]) == 64

    summary = service.get_savings_summary("tenant-alpha", actor_id="actor-1")
    assert summary["feature_id"] == FEATURE_ID
    assert summary["bytes_transferred"] == 0
    assert summary["bytes_saved"] == 0
    assert summary["savings_ratio_pct"] is None
    assert summary["active_chunks"] == 1
    assert summary["total_references"] == 1


def test_same_actor_repeat_matches_without_claiming_network_savings(
    service: Blake3DeduplicatorService,
    dedup_db: Batch1SqliteDatabase,
) -> None:
    chunk_size = 4096
    job1_chunks = [bytes([i]) * chunk_size for i in range(5)]
    for idx, chunk in enumerate(job1_chunks):
        status, rec = service.ingest_chunk(
            "tenant-media",
            "owner",
            data_bytes=chunk,
            storage_uri=f"s3://svd-chunks/job1/part-{idx}.bin",
        )
        assert status == 201
        assert rec["deduplicated"] is False

    # An independent job by the same actor repeats 4 chunks; only local metadata is matched.
    for idx in range(4):
        status, rec = service.ingest_chunk(
            "tenant-media",
            "owner",
            data_bytes=job1_chunks[idx],
            storage_uri=f"s3://svd-chunks/job2/part-{idx}.bin",
        )
        assert status == 200
        assert rec["deduplicated"] is True
        assert rec["ref_count"] == 2
        assert rec["version"] == 2

    status_new, rec_new = service.ingest_chunk(
        "tenant-media",
        "owner",
        data_bytes=b"\xff" * chunk_size,
        storage_uri="s3://svd-chunks/job2/part-new.bin",
    )
    assert status_new == 201
    assert rec_new["deduplicated"] is False

    summary = service.get_savings_summary("tenant-media", actor_id="owner")
    assert summary["bytes_transferred"] == 0
    assert summary["bytes_saved"] == 0
    assert summary["repeated_local_bytes"] == 4 * chunk_size
    assert summary["total_logical_bytes"] == 10 * chunk_size
    assert summary["savings_ratio_pct"] is None
    assert summary["active_chunks"] == 6
    assert summary["total_references"] == 10

    events = dedup_db.list_cloudevents(
        tenant_id="tenant-media", event_type=CLOUDEVENT_TYPE
    )
    assert len(events) == 10
    dedup_events = [evt for evt in events if evt["data"]["deduplicated"] is True]
    assert len(dedup_events) == 4


def test_sha256_collision_rejection_blocks_inconsistent_stored_digest(
    service, dedup_db
):
    _, original = service.ingest_chunk(
        "tenant-sec", "actor-a", data_bytes=b"fixture", storage_uri="s3://fixture/chunk"
    )
    dedup_db.conn.execute(
        "UPDATE svd_b1_f45_hash_receipts SET sha256_hex=? WHERE chunk_id=?",
        ("a" * 64, original["chunk_id"]),
    )
    dedup_db.conn.commit()
    with pytest.raises(DomainValidationError) as exc_info:
        service.ingest_chunk(
            "tenant-sec",
            "actor-a",
            data_bytes=b"fixture",
            storage_uri="s3://fixture/chunk",
        )
    assert exc_info.value.code == "HASH_COLLISION_DETECTED"
    unchanged = service.get_chunk(
        "tenant-sec", original["chunk_id"], actor_id="actor-a"
    )
    assert unchanged["ref_count"] == 1 and unchanged["version"] == 1


def test_idempotency_replay_returns_cached_response_without_double_counting(
    service: Blake3DeduplicatorService,
) -> None:
    payload = b"idempotent-chunk-body"
    status1, body1 = service.ingest_chunk(
        "tenant-idem",
        "actor-1",
        data_bytes=payload,
        storage_uri="s3://svd-chunks/idem/c1.bin",
        idempotency_key="idem-key-001",
    )
    status2, body2 = service.ingest_chunk(
        "tenant-idem",
        "actor-1",
        data_bytes=payload,
        storage_uri="s3://svd-chunks/idem/c1.bin",
        idempotency_key="idem-key-001",
    )

    assert status1 == 201
    assert status2 == 201
    assert body2 == body1

    chunk = service.get_chunk("tenant-idem", body1["chunk_id"], actor_id="actor-1")
    assert chunk["ref_count"] == 1
    assert chunk["version"] == 1

    summary = service.get_savings_summary("tenant-idem", actor_id="actor-1")
    assert summary["bytes_transferred"] == 0
    assert summary["bytes_saved"] == 0

    with pytest.raises(DomainValidationError) as conflict_exc:
        service.ingest_chunk(
            "tenant-idem",
            "actor-1",
            data_bytes=b"different-body-same-key",
            storage_uri="s3://svd-chunks/idem/c1.bin",
            idempotency_key="idem-key-001",
        )
    assert conflict_exc.value.code == "IDEMPOTENCY_CONFLICT"


def test_cross_tenant_isolation_prevents_dedup_and_reads_across_tenants(
    service: Blake3DeduplicatorService,
) -> None:
    shared_payload = b"private-tenant-a-media-chunk" * 64

    status_a, rec_a = service.ingest_chunk(
        "tenant-a",
        "actor-a",
        data_bytes=shared_payload,
        storage_uri="s3://svd-chunks/tenant-a/private.bin",
    )
    assert status_a == 201
    assert rec_a["deduplicated"] is False

    # Tenant B ingesting identical bytes must NOT deduplicate against Tenant A.
    status_b, rec_b = service.ingest_chunk(
        "tenant-b",
        "actor-b",
        data_bytes=shared_payload,
        storage_uri="s3://svd-chunks/tenant-b/private.bin",
    )
    assert status_b == 201
    assert rec_b["deduplicated"] is False
    assert rec_b["chunk_id"] != rec_a["chunk_id"]
    assert rec_b["ref_count"] == 1

    assert (
        service.get_savings_summary("tenant-b", actor_id="actor-b")["bytes_saved"] == 0
    )
    assert (
        service.get_savings_summary("tenant-b", actor_id="actor-b")["bytes_transferred"]
        == 0
    )

    with pytest.raises(ResourceNotFoundError):
        service.get_chunk("tenant-b", rec_a["chunk_id"], actor_id="actor-b")

    with pytest.raises(ResourceNotFoundError):
        service.delete_chunk(
            "tenant-b", "actor-b", rec_a["chunk_id"], expected_version=1
        )


def test_soft_delete_optimistic_lock_no_resurrection_and_immutable_ledger(
    service: Blake3DeduplicatorService,
) -> None:
    payload = b"chunk-to-delete-cleanly" * 10
    status1, rec1 = service.ingest_chunk(
        "tenant-del",
        "actor-1",
        data_bytes=payload,
        storage_uri="s3://svd-chunks/del/c1.bin",
    )
    assert status1 == 201

    status2, rec2 = service.ingest_chunk(
        "tenant-del",
        "actor-1",
        data_bytes=payload,
        storage_uri="s3://svd-chunks/del/c2.bin",
    )
    assert status2 == 200
    assert rec2["version"] == 2

    # Stale expected_version triggers 409 OptimisticLockError.
    with pytest.raises(OptimisticLockError) as lock_exc:
        service.delete_chunk(
            "tenant-del", "actor-1", rec1["chunk_id"], expected_version=1
        )
    assert lock_exc.value.current_version == 2

    deleted = service.delete_chunk(
        "tenant-del", "actor-1", rec1["chunk_id"], expected_version=2
    )
    assert deleted["deleted"] is True
    assert deleted["version"] == 3

    # Soft-deleted chunk cannot be read, listed, or re-deleted.
    assert service.list_chunks("tenant-del", actor_id="actor-1") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_chunk("tenant-del", rec1["chunk_id"], actor_id="actor-1")
    with pytest.raises(ResourceNotFoundError):
        service.delete_chunk(
            "tenant-del", "actor-1", rec1["chunk_id"], expected_version=3
        )

    # Usage ledger is immutable and never refunded by DELETE.
    summary_after_delete = service.get_savings_summary("tenant-del", actor_id="actor-1")
    assert summary_after_delete["bytes_transferred"] == 0
    assert summary_after_delete["bytes_saved"] == 0
    assert summary_after_delete["savings_ratio_pct"] is None
    assert summary_after_delete["active_chunks"] == 0

    # Re-ingesting identical bytes after soft-delete creates a new chunk_id cleanly (no resurrection).
    status3, rec3 = service.ingest_chunk(
        "tenant-del",
        "actor-1",
        data_bytes=payload,
        storage_uri="s3://svd-chunks/del/c3.bin",
    )
    assert status3 == 201
    assert rec3["deduplicated"] is False
    assert rec3["chunk_id"] != rec1["chunk_id"]
    assert rec3["version"] == 1
    assert rec3["ref_count"] == 1


def test_rate_limit_429_and_circuit_breaker_enforcement(
    dedup_db: Batch1SqliteDatabase,
) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=2.0, refill_per_second=0.5, clock=lambda: now[0]
    )
    breaker = TenantSlidingCircuitBreaker(
        failure_threshold=2,
        window_seconds=30.0,
        cooldown_seconds=30.0,
        clock=lambda: now[0],
    )
    svc = Blake3DeduplicatorService(dedup_db, limiter=limiter, breaker=breaker)

    svc.ingest_chunk("tenant-rl", "a1", data_bytes=b"chunk-1", storage_uri="s3://b/1")
    svc.ingest_chunk("tenant-rl", "a1", data_bytes=b"chunk-2", storage_uri="s3://b/2")

    with pytest.raises(RateLimitExceededError) as rl_exc:
        svc.ingest_chunk(
            "tenant-rl", "a1", data_bytes=b"chunk-3", storage_uri="s3://b/3"
        )
    assert rl_exc.value.code == "RATE_LIMIT_EXCEEDED"
    assert rl_exc.value.retry_after_seconds > 0.0

    # Independent tenant is unaffected by tenant-rl's exhausted bucket.
    status_other, _ = svc.ingest_chunk(
        "tenant-other",
        "a2",
        data_bytes=b"chunk-other",
        storage_uri="s3://b/other",
    )
    assert status_other == 201

    # Circuit breaker opens for a degraded tenant.
    breaker.record_failure("tenant-degraded")
    breaker.record_failure("tenant-degraded")
    with pytest.raises(RateLimitExceededError):
        svc.ingest_chunk(
            "tenant-degraded", "a3", data_bytes=b"chunk-x", storage_uri="s3://b/x"
        )


def test_input_validation_rejects_empty_data_invalid_uri_and_bad_override(
    service: Blake3DeduplicatorService,
) -> None:
    with pytest.raises(DomainValidationError) as empty_exc:
        service.ingest_chunk(
            "tenant-val", "a1", data_bytes=b"", storage_uri="s3://b/empty"
        )
    assert empty_exc.value.code == "EMPTY_CHUNK"

    with pytest.raises(DomainValidationError) as uri_exc:
        service.ingest_chunk(
            "tenant-val", "a1", data_bytes=b"abc", storage_uri="not-a-uri"
        )
    assert uri_exc.value.code == "INVALID_STORAGE_URI"

    with pytest.raises(DomainValidationError) as hash_exc:
        service.ingest_chunk(
            "tenant-val",
            "a1",
            data_bytes=b"abc",
            storage_uri="s3://b/ok",
            blake3_hex_override="zzzz-not-64-hex",
        )
    assert hash_exc.value.code == "INVALID_HASH"
