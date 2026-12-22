"""Comprehensive pytest suite for R13-F43 (S3/R2/GCS Multipart Accelerator)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from core.prod_batch1.f43_s3_multipart import (
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    MAX_CHUNK_SIZE_BYTES,
    MAX_OBJECT_BYTES,
    MAX_PARTS,
    MIN_CHUNK_SIZE_BYTES,
    S3MultipartService,
    recommend_chunk_size_bytes,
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

SIGNING_SECRET = "test-r13-f43-hmac-secret-key"
MIB = 1024 * 1024


def _verify_cloudevent_signature(envelope: dict[str, Any], secret: str) -> bool:
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(envelope.get("signature", "")))


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Batch1SqliteDatabase]:
    database = Batch1SqliteDatabase(
        tmp_path / "f43_test.sqlite3", signing_secret=SIGNING_SECRET
    )
    try:
        yield database
    finally:
        database.close()


def test_recommend_chunk_size_bounds_and_part_limit() -> None:
    small = recommend_chunk_size_bytes(2 * MIB, target_gbps=0.5)
    assert small == MIN_CHUNK_SIZE_BYTES
    assert math.ceil((2 * MIB) / small) <= MAX_PARTS

    high_speed = recommend_chunk_size_bytes(20 * 1024 * MIB, target_gbps=100.0)
    assert high_speed == MAX_CHUNK_SIZE_BYTES

    one_tib = 1024 * 1024 * MIB
    chunk_1tib = recommend_chunk_size_bytes(one_tib, target_gbps=1.0)
    assert MIN_CHUNK_SIZE_BYTES <= chunk_1tib <= MAX_CHUNK_SIZE_BYTES
    assert math.ceil(one_tib / chunk_1tib) <= MAX_PARTS

    max_chunk = recommend_chunk_size_bytes(MAX_OBJECT_BYTES, target_gbps=10.0)
    assert max_chunk == MAX_CHUNK_SIZE_BYTES
    assert math.ceil(MAX_OBJECT_BYTES / max_chunk) == MAX_PARTS

    with pytest.raises(DomainValidationError) as exc_large:
        recommend_chunk_size_bytes(MAX_OBJECT_BYTES + 1, target_gbps=10.0)
    assert exc_large.value.code == "OBJECT_TOO_LARGE"

    with pytest.raises(DomainValidationError):
        recommend_chunk_size_bytes(0, target_gbps=10.0)

    with pytest.raises(DomainValidationError):
        recommend_chunk_size_bytes(10 * MIB, target_gbps=0.0)

    with pytest.raises(DomainValidationError):
        recommend_chunk_size_bytes(10 * MIB, target_gbps=float("inf"))


@pytest.mark.parametrize("provider", ["s3", "r2", "gcs"])
def test_create_complete_lifecycle_and_cloudevent_signatures(
    db: Batch1SqliteDatabase, provider: str
) -> None:
    now_mono = [100.0]
    svc = S3MultipartService(db, clock=lambda: now_mono[0])

    status, created = svc.create_upload(
        "tenant-alpha",
        "actor-1",
        provider=provider,
        bucket="media-ingest-prod",
        object_key=f"videos/{provider}/clip01.mp4",
        total_bytes=12 * MIB,
        chunk_size_bytes=8 * MIB,
    )
    assert status == 201
    assert created["provider"] == provider
    assert created["total_parts"] == 2
    assert created["status"] == "in_progress"
    assert created["version"] == 1
    assert created["deleted"] is False
    assert created["composite_sha256"] is None

    upload_id = created["upload_id"]
    fetched = svc.get_upload("tenant-alpha", upload_id)
    assert fetched["upload_id"] == upload_id

    etag_1 = sha256_hex(b"part-1-payload")
    etag_2 = sha256_hex(b"part-2-payload")

    now_mono[0] = 100.5
    after_p1 = svc.complete_part(
        "tenant-alpha",
        "actor-1",
        upload_id,
        part_number=1,
        etag_sha256=etag_1,
        part_bytes=8 * MIB,
        expected_version=1,
    )
    assert after_p1["status"] == "in_progress"
    assert after_p1["version"] == 2
    assert after_p1["completed_parts_count"] == 1
    assert after_p1["remaining_parts"] == 1
    assert after_p1["ingress_gbps"] > 0.0

    now_mono[0] = 101.0
    after_p2 = svc.complete_part(
        "tenant-alpha",
        "actor-1",
        upload_id,
        part_number=2,
        etag_sha256=etag_2,
        part_bytes=4 * MIB,
        expected_version=2,
    )
    assert after_p2["status"] == "completed"
    assert after_p2["version"] == 3
    assert after_p2["completed_parts_count"] == 2
    assert after_p2["remaining_parts"] == 0
    assert after_p2["composite_sha256"] == sha256_hex(etag_1 + etag_2)
    assert after_p2["ingress_gbps"] > 0.0

    assert (
        svc.complete_part(
            "tenant-alpha",
            "actor-1",
            upload_id,
            part_number=1,
            etag_sha256=etag_1,
            part_bytes=8 * MIB,
            expected_version=1,
        )
        == after_p2
    )

    events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=CLOUDEVENT_TYPE)
    assert len(events) == 3
    actions = {ev["data"]["action"] for ev in events}
    assert actions == {"upload.created", "part.completed", "upload.completed"}
    for ev in events:
        assert ev["specversion"] == "1.0"
        assert ev["type"] == CLOUDEVENT_TYPE
        assert ev["tenantid"] == "tenant-alpha"
        assert _verify_cloudevent_signature(ev, SIGNING_SECRET)


def test_idempotency_replay_and_conflict(db: Batch1SqliteDatabase) -> None:
    svc = S3MultipartService(db)
    status1, body1 = svc.create_upload(
        "tenant-idem",
        "actor-1",
        provider="s3",
        bucket="idem-bucket-01",
        object_key="assets/movie.mkv",
        total_bytes=20 * MIB,
        idempotency_key="idem-key-123",
    )
    assert status1 == 201

    status2, body2 = svc.create_upload(
        "tenant-idem",
        "actor-1",
        provider="s3",
        bucket="idem-bucket-01",
        object_key="assets/movie.mkv",
        total_bytes=20 * MIB,
        idempotency_key="idem-key-123",
    )
    assert status2 == 201
    assert body2["upload_id"] == body1["upload_id"]
    assert len(svc.list_uploads("tenant-idem")) == 1
    assert (
        db.sum_usage_ledger(tenant_id="tenant-idem", feature_id=FEATURE_ID)["entries"]
        == 1
    )

    with pytest.raises(DomainValidationError) as exc_conflict:
        svc.create_upload(
            "tenant-idem",
            "actor-1",
            provider="r2",
            bucket="idem-bucket-01",
            object_key="assets/movie.mkv",
            total_bytes=20 * MIB,
            idempotency_key="idem-key-123",
        )
    assert exc_conflict.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_conflict_409(db: Batch1SqliteDatabase) -> None:
    svc = S3MultipartService(db)
    _, created = svc.create_upload(
        "tenant-lock",
        "actor-1",
        provider="r2",
        bucket="lock-bucket-01",
        object_key="clips/v1.mp4",
        total_bytes=16 * MIB,
        chunk_size_bytes=8 * MIB,
    )
    upload_id = created["upload_id"]

    svc.complete_part(
        "tenant-lock",
        "actor-1",
        upload_id,
        part_number=1,
        etag_sha256=sha256_hex(b"p1"),
        part_bytes=8 * MIB,
        expected_version=1,
    )

    with pytest.raises(OptimisticLockError) as exc_part:
        svc.complete_part(
            "tenant-lock",
            "actor-1",
            upload_id,
            part_number=2,
            etag_sha256=sha256_hex(b"p2"),
            part_bytes=8 * MIB,
            expected_version=1,
        )
    assert exc_part.value.code == "VERSION_CONFLICT"
    assert exc_part.value.current_version == 2

    with pytest.raises(OptimisticLockError) as exc_del:
        svc.delete_upload("tenant-lock", "actor-1", upload_id, expected_version=1)
    assert exc_del.value.code == "VERSION_CONFLICT"
    assert exc_del.value.current_version == 2


def test_rate_limit_429_and_circuit_breaker_isolation(db: Batch1SqliteDatabase) -> None:
    limiter = TenantTokenBucketLimiter(
        capacity=2.0, refill_per_second=0.0, clock=lambda: 10.0
    )
    breaker = TenantSlidingCircuitBreaker(failure_threshold=2, clock=lambda: 10.0)
    svc = S3MultipartService(db, limiter=limiter, breaker=breaker)

    for idx in range(2):
        status, _ = svc.create_upload(
            "tenant-rl",
            "actor-1",
            provider="gcs",
            bucket="rl-bucket-01",
            object_key=f"file-{idx}.bin",
            total_bytes=5 * MIB,
        )
        assert status == 201

    with pytest.raises(RateLimitExceededError) as exc_rl:
        svc.create_upload(
            "tenant-rl",
            "actor-1",
            provider="gcs",
            bucket="rl-bucket-01",
            object_key="file-3.bin",
            total_bytes=5 * MIB,
        )
    assert exc_rl.value.code == "RATE_LIMIT_EXCEEDED"
    assert exc_rl.value.retry_after_seconds > 0.0

    # Another tenant has its own independent bucket
    status_other, _ = svc.create_upload(
        "tenant-other",
        "actor-2",
        provider="gcs",
        bucket="rl-bucket-01",
        object_key="other.bin",
        total_bytes=5 * MIB,
    )
    assert status_other == 201

    # Tripping circuit breaker for tenant-other blocks subsequent creates for tenant-other
    breaker.record_failure("tenant-other")
    breaker.record_failure("tenant-other")
    with pytest.raises(DomainValidationError) as exc_cb:
        svc.create_upload(
            "tenant-other",
            "actor-2",
            provider="gcs",
            bucket="rl-bucket-01",
            object_key="blocked.bin",
            total_bytes=5 * MIB,
        )
    assert exc_cb.value.code == "CIRCUIT_BREAKER_OPEN"


def test_cross_tenant_isolation(db: Batch1SqliteDatabase) -> None:
    svc = S3MultipartService(db)
    _, created = svc.create_upload(
        "tenant-a",
        "actor-a",
        provider="s3",
        bucket="tenant-a-bucket",
        object_key="private/secret.mp4",
        total_bytes=10 * MIB,
        chunk_size_bytes=5 * MIB,
    )
    upload_id = created["upload_id"]

    assert svc.list_uploads("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_upload("tenant-b", upload_id)
    with pytest.raises(ResourceNotFoundError):
        svc.complete_part(
            "tenant-b",
            "actor-b",
            upload_id,
            part_number=1,
            etag_sha256=sha256_hex(b"spoof"),
            part_bytes=5 * MIB,
            expected_version=1,
        )
    with pytest.raises(ResourceNotFoundError):
        svc.delete_upload("tenant-b", "actor-b", upload_id, expected_version=1)


def test_soft_delete_preserves_immutable_usage_ledger(db: Batch1SqliteDatabase) -> None:
    svc = S3MultipartService(db)
    _, created = svc.create_upload(
        "tenant-del",
        "actor-1",
        provider="s3",
        bucket="archive-bucket-99",
        object_key="raw/stream.ts",
        total_bytes=12 * MIB,
        chunk_size_bytes=6 * MIB,
    )
    upload_id = created["upload_id"]
    svc.complete_part(
        "tenant-del",
        "actor-1",
        upload_id,
        part_number=1,
        etag_sha256=sha256_hex(b"chunk-1"),
        part_bytes=6 * MIB,
        expected_version=1,
    )

    ledger_before = db.sum_usage_ledger(tenant_id="tenant-del", feature_id=FEATURE_ID)
    assert ledger_before["bytes_transferred"] == 6 * MIB
    assert ledger_before["units_consumed"] == 2
    assert ledger_before["entries"] == 2

    deleted = svc.delete_upload("tenant-del", "actor-1", upload_id, expected_version=2)
    assert deleted["deleted"] is True
    assert deleted["status"] == "deleted"
    assert deleted["version"] == 3

    assert svc.list_uploads("tenant-del") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_upload("tenant-del", upload_id)

    ledger_after = db.sum_usage_ledger(tenant_id="tenant-del", feature_id=FEATURE_ID)
    assert ledger_after == ledger_before

    events = db.list_cloudevents(tenant_id="tenant-del", event_type=CLOUDEVENT_TYPE)
    delete_events = [ev for ev in events if ev["data"]["action"] == "upload.deleted"]
    assert len(delete_events) == 1
    assert _verify_cloudevent_signature(delete_events[0], SIGNING_SECRET)


def test_validation_rejects_invalid_provider_bucket_key_and_sha256(
    db: Batch1SqliteDatabase,
) -> None:
    svc = S3MultipartService(db)

    with pytest.raises(DomainValidationError) as exc_prov:
        svc.create_upload(
            "tenant-val",
            "actor-1",
            provider="azure",
            bucket="valid-bucket-01",
            object_key="clips/a.mp4",
            total_bytes=10 * MIB,
        )
    assert exc_prov.value.code == "INVALID_PROVIDER"

    for bad_bucket in [
        "ab",
        "UPPER-BUCKET",
        "bad_bucket",
        "192.168.1.1",
        "a..b",
        "-leading",
    ]:
        with pytest.raises(DomainValidationError) as exc_b:
            svc.create_upload(
                "tenant-val",
                "actor-1",
                provider="s3",
                bucket=bad_bucket,
                object_key="clips/a.mp4",
                total_bytes=10 * MIB,
            )
        assert exc_b.value.code == "INVALID_BUCKET"

    for bad_key in ["", "/leading/slash.mp4", "dir/../escape.mp4", "a//b.mp4"]:
        with pytest.raises(DomainValidationError) as exc_k:
            svc.create_upload(
                "tenant-val",
                "actor-1",
                provider="s3",
                bucket="valid-bucket-01",
                object_key=bad_key,
                total_bytes=10 * MIB,
            )
        assert exc_k.value.code == "INVALID_OBJECT_KEY"

    with pytest.raises(DomainValidationError) as exc_chunk:
        svc.create_upload(
            "tenant-val",
            "actor-1",
            provider="s3",
            bucket="valid-bucket-01",
            object_key="clips/a.mp4",
            total_bytes=10 * MIB,
            chunk_size_bytes=1 * MIB,
        )
    assert exc_chunk.value.code == "INVALID_CHUNK_SIZE"

    _, created = svc.create_upload(
        "tenant-val",
        "actor-1",
        provider="r2",
        bucket="valid-bucket-01",
        object_key="clips/valid.mp4",
        total_bytes=10 * MIB,
        chunk_size_bytes=5 * MIB,
    )
    upload_id = created["upload_id"]

    # Reject MD5-length hex (32 chars) and non-hex 64-char strings
    for bad_etag in ["d41d8cd98f00b204e9800998ecf8427e", "z" * 64, ""]:
        with pytest.raises(DomainValidationError) as exc_etag:
            svc.complete_part(
                "tenant-val",
                "actor-1",
                upload_id,
                part_number=1,
                etag_sha256=bad_etag,
                part_bytes=5 * MIB,
                expected_version=1,
            )
        assert exc_etag.value.code == "INVALID_ETAG_SHA256"

    with pytest.raises(DomainValidationError) as exc_pn:
        svc.complete_part(
            "tenant-val",
            "actor-1",
            upload_id,
            part_number=3,
            etag_sha256=sha256_hex(b"ok"),
            part_bytes=5 * MIB,
            expected_version=1,
        )
    assert exc_pn.value.code == "INVALID_PART_NUMBER"

    with pytest.raises(DomainValidationError) as exc_pb:
        svc.complete_part(
            "tenant-val",
            "actor-1",
            upload_id,
            part_number=1,
            etag_sha256=sha256_hex(b"ok"),
            part_bytes=6 * MIB,
            expected_version=1,
        )
    assert exc_pb.value.code == "PART_TOO_LARGE"


def test_part_receipts_match_exact_length_and_cannot_recharge(db):
    svc = S3MultipartService(db)
    _, upload = svc.create_upload(
        "tenant",
        "actor",
        provider="s3",
        bucket="fixture-bucket",
        object_key="fixture.bin",
        total_bytes=6 * MIB,
        chunk_size_bytes=5 * MIB,
    )
    uid = upload["upload_id"]
    assert upload.get("total_bytes") == 6 * MIB
    with pytest.raises(DomainValidationError, match="declared byte range"):
        svc.complete_part(
            "tenant",
            "actor",
            uid,
            part_number=1,
            part_bytes=1,
            etag_sha256=sha256_hex(b"first"),
            expected_version=1,
        )
    first = svc.complete_part(
        "tenant",
        "actor",
        uid,
        part_number=1,
        part_bytes=5 * MIB,
        etag_sha256=sha256_hex(b"first"),
        expected_version=1,
    )
    assert (
        svc.complete_part(
            "tenant",
            "actor",
            uid,
            part_number=1,
            part_bytes=5 * MIB,
            etag_sha256=sha256_hex(b"first"),
            expected_version=1,
        )
        == first
    )
    with pytest.raises(DomainValidationError, match="different receipt"):
        svc.complete_part(
            "tenant",
            "actor",
            uid,
            part_number=1,
            part_bytes=5 * MIB,
            etag_sha256=sha256_hex(b"changed"),
            expected_version=2,
        )
    with pytest.raises(DomainValidationError, match="declared byte range"):
        svc.complete_part(
            "tenant",
            "actor",
            uid,
            part_number=2,
            part_bytes=2 * MIB,
            etag_sha256=sha256_hex(b"last"),
            expected_version=2,
        )
    done = svc.complete_part(
        "tenant",
        "actor",
        uid,
        part_number=2,
        part_bytes=MIB,
        etag_sha256=sha256_hex(b"last"),
        expected_version=2,
    )
    assert done["status"] == "completed"
    assert done["provider_verified"] is False
    assert done["ingress_is_estimate"] is True
    assert (
        svc.complete_part(
            "tenant",
            "actor",
            uid,
            part_number=2,
            part_bytes=MIB,
            etag_sha256=sha256_hex(b"last"),
            expected_version=2,
        )
        == done
    )
    assert db.sum_usage_ledger(tenant_id="tenant")["bytes_transferred"] == 6 * MIB
    assert len(db.list_cloudevents(tenant_id="tenant")) == 3


def test_multipart_outbox_failure_rolls_back_and_retry_is_atomic(db):
    import sqlite3
    from concurrent.futures import ThreadPoolExecutor

    svc = S3MultipartService(db)

    def create():
        return svc.create_upload(
            "tenant",
            "actor",
            provider="s3",
            bucket="fixture-bucket",
            object_key="fixture.bin",
            total_bytes=6 * MIB,
            chunk_size_bytes=5 * MIB,
            idempotency_key="once",
        )

    db.conn.execute(
        "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b1_cloudevents_outbox BEGIN SELECT RAISE(ABORT, 'forced outbox failure'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        create()
    assert svc.list_uploads("tenant") == []
    assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 0
    db.conn.execute("DROP TRIGGER stop_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: create(), range(2)))
    assert results[0] == results[1]
    uid = results[0][1]["upload_id"]

    def complete():
        return svc.complete_part(
            "tenant",
            "actor",
            uid,
            part_number=1,
            part_bytes=5 * MIB,
            etag_sha256=sha256_hex(b"part"),
            expected_version=1,
        )

    db.conn.execute(
        "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b1_cloudevents_outbox BEGIN SELECT RAISE(ABORT, 'forced outbox failure'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        complete()
    assert svc.get_upload("tenant", uid)["version"] == 1
    assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 1
    db.conn.execute("DROP TRIGGER stop_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: complete(), range(2)))
    assert results[0] == results[1]
    assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 2
    assert db.sum_usage_ledger(tenant_id="tenant")["bytes_transferred"] == 5 * MIB
    assert len(db.list_cloudevents(tenant_id="tenant")) == 2


def test_legacy_unknown_length_cannot_be_completed_after_restart(tmp_path):
    path = tmp_path / "legacy.db"
    db = Batch1SqliteDatabase(path, signing_secret=SIGNING_SECRET)
    try:
        svc = S3MultipartService(db)
        _, job = svc.create_upload(
            "tenant",
            "actor",
            provider="s3",
            bucket="fixture-bucket",
            object_key="fixture.bin",
            total_bytes=6 * MIB,
            chunk_size_bytes=5 * MIB,
        )
        uid = job["upload_id"]
        # Emulate the row shape of a pre-upgrade session.
        db.conn.execute(
            "DELETE FROM svd_b1_multipart_sizes WHERE tenant_id=? AND upload_id=?",
            ("tenant", uid),
        )
        db.conn.commit()
    finally:
        db.close()
    db = Batch1SqliteDatabase(path, signing_secret=SIGNING_SECRET)
    try:
        svc = S3MultipartService(db)
        assert svc.get_upload("tenant", uid)["total_bytes"] is None
        with pytest.raises(DomainValidationError) as error:
            svc.complete_part(
                "tenant",
                "actor",
                uid,
                part_number=1,
                part_bytes=5 * MIB,
                etag_sha256=sha256_hex(b"part"),
                expected_version=1,
            )
        assert error.value.code == "UPLOAD_SIZE_UNKNOWN"
        assert svc.get_upload("tenant", uid)["version"] == 1
        assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 1
    finally:
        db.close()
