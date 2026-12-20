"""Production test suite for R13-F54 (Resumable TUS v2 & S3 Presign API)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from core.prod_batch3.f54_tus_presign import (
    EVENT_TYPE,
    FEATURE_ID,
    TUS_RESUMABLE_VERSION,
    TusPresignUploadService,
)
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
)


def _make_service(
    tmp_path: Path,
    *,
    limiter: TenantTokenBucketLimiter | None = None,
) -> tuple[Batch3SqliteDatabase, TusPresignUploadService]:
    db = Batch3SqliteDatabase(
        tmp_path / "batch3_f54.sqlite3",
        signing_secret="test-signing-secret-f54-32bytes!",
        storage_root=tmp_path / "storage",
    )
    return db, TusPresignUploadService(db, limiter=limiter)


def test_multi_chunk_tus_resume_assembles_exact_file_and_sha256(
    tmp_path: Path,
) -> None:
    db, svc = _make_service(tmp_path)
    try:
        part1 = b"HEADER-0001-" + (b"A" * 4096)
        part2 = b"-MIDDLE-0002-" + (b"B" * 2048)
        part3 = b"-FOOTER-0003-END"
        full_payload = part1 + part2 + part3
        expected_sha256 = hashlib.sha256(full_payload).hexdigest()

        status, created = svc.create_upload(
            "tenant-alpha",
            "actor-1",
            object_key="media/2026/episode01.mp4",
            upload_length=len(full_payload),
            presign_ttl_seconds=600,
        )
        assert status == 201
        assert created["tus_version"] == TUS_RESUMABLE_VERSION
        assert created["upload_offset"] == 0
        assert created["status"] == "in_progress"
        assert created["final_sha256_hex"] is None
        assert created["version"] == 1

        upload_id = created["upload_id"]
        disk_path = svc.get_assembled_file_path("tenant-alpha", upload_id)
        assert disk_path.exists()
        assert disk_path.read_bytes() == b""

        res1 = svc.append_chunk(
            "tenant-alpha",
            "actor-1",
            upload_id,
            upload_offset=0,
            chunk_bytes=part1,
            expected_version=1,
        )
        assert res1["upload_offset"] == len(part1)
        assert res1["status"] == "in_progress"
        assert res1["final_sha256_hex"] is None
        assert res1["version"] == 2
        assert res1["chunk"]["byte_offset"] == 0
        assert res1["chunk"]["byte_length"] == len(part1)
        assert res1["chunk"]["chunk_sha256_hex"] == hashlib.sha256(part1).hexdigest()

        res2 = svc.append_chunk(
            "tenant-alpha",
            "actor-1",
            upload_id,
            upload_offset=len(part1),
            chunk_bytes=part2,
            expected_version=2,
        )
        assert res2["upload_offset"] == len(part1) + len(part2)
        assert res2["status"] == "in_progress"
        assert res2["version"] == 3

        res3 = svc.append_chunk(
            "tenant-alpha",
            "actor-1",
            upload_id,
            upload_offset=len(part1) + len(part2),
            chunk_bytes=part3,
            expected_version=3,
        )
        assert res3["upload_offset"] == len(full_payload)
        assert res3["status"] == "completed"
        assert res3["final_sha256_hex"] == expected_sha256
        assert res3["version"] == 4

        assert disk_path.read_bytes() == full_payload
        assert len(svc.list_uploads("tenant-alpha")) == 1

        chunks = svc.list_chunks("tenant-alpha", upload_id)
        assert len(chunks) == 3
        assert [c["byte_offset"] for c in chunks] == [
            0,
            len(part1),
            len(part1) + len(part2),
        ]

        usage = db.sum_usage_ledger(tenant_id="tenant-alpha", feature_id=FEATURE_ID)
        assert usage["bytes_transferred"] == len(full_payload)
        assert usage["units_consumed"] == 4

        events = db.list_cloudevents(tenant_id="tenant-alpha")
        assert len(events) == 4
        assert all(e["type"] == EVENT_TYPE for e in events)
        actions = {e["data"]["action"] for e in events}
        assert actions == {"upload_created", "chunk_appended", "upload_completed"}

        with pytest.raises(DomainValidationError) as exc_done:
            svc.append_chunk(
                "tenant-alpha",
                "actor-1",
                upload_id,
                upload_offset=len(full_payload),
                chunk_bytes=b"extra",
                expected_version=4,
            )
        assert exc_done.value.code == "TUS_UPLOAD_COMPLETED"
    finally:
        db.close()


def test_tus_offset_mismatch_overflow_and_empty_chunk_rejected(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, created = svc.create_upload(
            "tenant-a",
            "actor-1",
            object_key="clips/sample.bin",
            upload_length=10,
        )
        upload_id = created["upload_id"]

        with pytest.raises(DomainValidationError) as exc_empty:
            svc.append_chunk(
                "tenant-a",
                "actor-1",
                upload_id,
                upload_offset=0,
                chunk_bytes=b"",
                expected_version=1,
            )
        assert exc_empty.value.code == "TUS_EMPTY_CHUNK"

        with pytest.raises(DomainValidationError) as exc_offset:
            svc.append_chunk(
                "tenant-a",
                "actor-1",
                upload_id,
                upload_offset=4,
                chunk_bytes=b"1234",
                expected_version=1,
            )
        assert exc_offset.value.code == "TUS_OFFSET_MISMATCH"

        svc.append_chunk(
            "tenant-a",
            "actor-1",
            upload_id,
            upload_offset=0,
            chunk_bytes=b"123456",
            expected_version=1,
        )

        with pytest.raises(DomainValidationError) as exc_overflow:
            svc.append_chunk(
                "tenant-a",
                "actor-1",
                upload_id,
                upload_offset=6,
                chunk_bytes=b"78901",
                expected_version=2,
            )
        assert exc_overflow.value.code == "TUS_LENGTH_EXCEEDED"
    finally:
        db.close()


def test_presigned_url_generation_verification_expiry_and_tamper(
    tmp_path: Path,
) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, created = svc.create_upload(
            "tenant-a",
            "actor-1",
            object_key="exports/final_cut.mov",
            upload_length=1024,
            presign_ttl_seconds=300,
        )
        upload_id = created["upload_id"]

        base_epoch = 1_760_000_000
        signed = svc.generate_presigned_url(
            "tenant-a",
            "actor-1",
            upload_id,
            method="PATCH",
            ttl_seconds=120,
            now_epoch=base_epoch,
        )
        assert signed["upload_id"] == upload_id
        assert signed["method"] == "PATCH"
        assert signed["expires_epoch"] == base_epoch + 120
        assert (
            signed["scope"]
            == f"tenant-a|{upload_id}|exports/final_cut.mov|PATCH|{base_epoch + 120}"
        )

        parsed = urlparse(signed["presigned_url"])
        qs = parse_qs(parsed.query)
        assert qs["X-SVD-Expires"] == [str(base_epoch + 120)]
        assert qs["X-SVD-Method"] == ["PATCH"]
        assert qs["X-SVD-Signature"] == [signed["signature_hmac"]]

        verified = svc.verify_presigned_url(
            "tenant-a",
            upload_id,
            method="PATCH",
            expires_epoch=signed["expires_epoch"],
            signature_hmac=signed["signature_hmac"],
            now_epoch=base_epoch + 60,
        )
        assert verified == {
            "verified": True,
            "upload_id": upload_id,
            "method": "PATCH",
            "expires_epoch": base_epoch + 120,
        }

        with pytest.raises(DomainValidationError) as exc_expired:
            svc.verify_presigned_url(
                "tenant-a",
                upload_id,
                method="PATCH",
                expires_epoch=signed["expires_epoch"],
                signature_hmac=signed["signature_hmac"],
                now_epoch=base_epoch + 121,
            )
        assert exc_expired.value.code == "PRESIGN_EXPIRED"

        tampered_sig = ("0" if signed["signature_hmac"][0] != "0" else "1") + signed[
            "signature_hmac"
        ][1:]
        with pytest.raises(DomainValidationError) as exc_tampered:
            svc.verify_presigned_url(
                "tenant-a",
                upload_id,
                method="PATCH",
                expires_epoch=signed["expires_epoch"],
                signature_hmac=tampered_sig,
                now_epoch=base_epoch + 10,
            )
        assert exc_tampered.value.code == "PRESIGN_INVALID_SIGNATURE"

        with pytest.raises(DomainValidationError) as exc_method_swap:
            svc.verify_presigned_url(
                "tenant-a",
                upload_id,
                method="GET",
                expires_epoch=signed["expires_epoch"],
                signature_hmac=signed["signature_hmac"],
                now_epoch=base_epoch + 10,
            )
        assert exc_method_swap.value.code == "PRESIGN_INVALID_SIGNATURE"

        with pytest.raises(DomainValidationError) as exc_bad_method:
            svc.generate_presigned_url(
                "tenant-a",
                "actor-1",
                upload_id,
                method="DELETE",
                now_epoch=base_epoch,
            )
        assert exc_bad_method.value.code == "PRESIGN_INVALID_METHOD"
    finally:
        db.close()


def test_path_traversal_and_input_validation_rejected(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        for bad_key in (
            "../secret.bin",
            "a/../b.bin",
            "/etc/passwd",
            "   ",
            "a\\b.bin",
        ):
            with pytest.raises(DomainValidationError) as exc_key:
                svc.create_upload(
                    "tenant-a",
                    "actor-1",
                    object_key=bad_key,
                    upload_length=128,
                )
            assert exc_key.value.code == "INVALID_OBJECT_KEY"

        with pytest.raises(DomainValidationError) as exc_len:
            svc.create_upload(
                "tenant-a",
                "actor-1",
                object_key="valid/file.bin",
                upload_length=0,
            )
        assert exc_len.value.code == "INVALID_UPLOAD_LENGTH"

        for bad_ttl in (29, 86401):
            with pytest.raises(DomainValidationError) as exc_ttl:
                svc.create_upload(
                    "tenant-a",
                    "actor-1",
                    object_key="valid/file.bin",
                    upload_length=128,
                    presign_ttl_seconds=bad_ttl,
                )
            assert exc_ttl.value.code == "INVALID_PRESIGN_TTL"
    finally:
        db.close()


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        s1, body1 = svc.create_upload(
            "tenant-a",
            "actor-1",
            object_key="uploads/video.mp4",
            upload_length=512,
            idempotency_key="idem-f54-001",
        )
        s2, body2 = svc.create_upload(
            "tenant-a",
            "actor-1",
            object_key="uploads/video.mp4",
            upload_length=512,
            idempotency_key="idem-f54-001",
        )
        assert s1 == 201
        assert s2 == 201
        assert body1["upload_id"] == body2["upload_id"]
        assert len(svc.list_uploads("tenant-a")) == 1

        with pytest.raises(DomainValidationError) as exc_conflict:
            svc.create_upload(
                "tenant-a",
                "actor-1",
                object_key="uploads/different.mp4",
                upload_length=512,
                idempotency_key="idem-f54-001",
            )
        assert exc_conflict.value.code == "IDEMPOTENCY_CONFLICT"
    finally:
        db.close()


def test_optimistic_lock_conflict_409(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, created = svc.create_upload(
            "tenant-a",
            "actor-1",
            object_key="uploads/lock.bin",
            upload_length=20,
        )
        upload_id = created["upload_id"]

        svc.append_chunk(
            "tenant-a",
            "actor-1",
            upload_id,
            upload_offset=0,
            chunk_bytes=b"0123456789",
            expected_version=1,
        )

        with pytest.raises(OptimisticLockError) as exc_chunk:
            svc.append_chunk(
                "tenant-a",
                "actor-1",
                upload_id,
                upload_offset=10,
                chunk_bytes=b"abcdefghij",
                expected_version=1,
            )
        assert exc_chunk.value.current_version == 2

        with pytest.raises(OptimisticLockError) as exc_del:
            svc.delete_upload(
                "tenant-a",
                "actor-1",
                upload_id,
                expected_version=1,
            )
        assert exc_del.value.current_version == 2
    finally:
        db.close()


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, created = svc.create_upload(
            "tenant-a",
            "actor-a",
            object_key="private/data.bin",
            upload_length=16,
        )
        upload_id = created["upload_id"]
        signed = svc.generate_presigned_url(
            "tenant-a",
            "actor-a",
            upload_id,
            method="PUT",
            now_epoch=1_760_000_000,
        )

        assert svc.list_uploads("tenant-b") == []

        with pytest.raises(ResourceNotFoundError):
            svc.get_upload("tenant-b", upload_id)
        with pytest.raises(ResourceNotFoundError):
            svc.get_assembled_file_path("tenant-b", upload_id)
        with pytest.raises(ResourceNotFoundError):
            svc.list_chunks("tenant-b", upload_id)
        with pytest.raises(ResourceNotFoundError):
            svc.append_chunk(
                "tenant-b",
                "actor-b",
                upload_id,
                upload_offset=0,
                chunk_bytes=b"1234",
                expected_version=1,
            )
        with pytest.raises(ResourceNotFoundError):
            svc.generate_presigned_url("tenant-b", "actor-b", upload_id)
        with pytest.raises(ResourceNotFoundError):
            svc.verify_presigned_url(
                "tenant-b",
                upload_id,
                method="PUT",
                expires_epoch=signed["expires_epoch"],
                signature_hmac=signed["signature_hmac"],
                now_epoch=1_760_000_010,
            )
        with pytest.raises(ResourceNotFoundError):
            svc.delete_upload(
                "tenant-b",
                "actor-b",
                upload_id,
                expected_version=1,
            )
    finally:
        db.close()


def test_cascading_delete_removes_disk_and_chunks_keeps_usage_ledger(
    tmp_path: Path,
) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, created = svc.create_upload(
            "tenant-a",
            "actor-1",
            object_key="temp/chunked.bin",
            upload_length=20,
        )
        upload_id = created["upload_id"]
        disk_path = svc.get_assembled_file_path("tenant-a", upload_id)

        svc.append_chunk(
            "tenant-a",
            "actor-1",
            upload_id,
            upload_offset=0,
            chunk_bytes=b"1234567890",
            expected_version=1,
        )
        assert disk_path.exists()
        assert len(svc.list_chunks("tenant-a", upload_id)) == 1

        deleted = svc.delete_upload(
            "tenant-a",
            "actor-1",
            upload_id,
            expected_version=2,
        )
        assert deleted == {"deleted": True, "upload_id": upload_id}
        assert not disk_path.exists()

        remaining_chunks = db.conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b3_tus_chunks WHERE upload_id = ?",
            (upload_id,),
        ).fetchone()
        assert int(remaining_chunks["cnt"]) == 0

        with pytest.raises(ResourceNotFoundError):
            svc.get_upload("tenant-a", upload_id)
        assert svc.list_uploads("tenant-a") == []

        usage = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
        assert usage["bytes_transferred"] == 10
        assert usage["units_consumed"] == 2

        events = db.list_cloudevents(tenant_id="tenant-a")
        assert events[0]["data"]["action"] == "upload_deleted"
    finally:
        db.close()


def test_rate_limit_exceeded_429(tmp_path: Path) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=2.0,
        refill_per_second=0.0,
        clock=lambda: now[0],
    )
    db, svc = _make_service(tmp_path, limiter=limiter)
    try:
        svc.create_upload(
            "tenant-rl",
            "actor-1",
            object_key="rl/a.bin",
            upload_length=10,
        )
        svc.create_upload(
            "tenant-rl",
            "actor-1",
            object_key="rl/b.bin",
            upload_length=10,
        )
        with pytest.raises(RateLimitExceededError) as exc_rl:
            svc.create_upload(
                "tenant-rl",
                "actor-1",
                object_key="rl/c.bin",
                upload_length=10,
            )
        assert exc_rl.value.code == "RATE_LIMIT_EXCEEDED"
        assert exc_rl.value.retry_after_seconds >= 1
    finally:
        db.close()
