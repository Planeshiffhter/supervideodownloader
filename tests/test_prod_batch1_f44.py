"""Comprehensive tests for Feature R13-F44 (HuggingFace & Safetensors Sharder)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from core.prod_batch1.f44_hf_sharder import (
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    MIRROR_ALLOWLIST,
    HuggingFaceSharderService,
)
from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
)


def _make_service(
    tmp_path: Path,
    *,
    capacity: float = 20.0,
    refill_per_second: float = 5.0,
    failure_threshold: int = 3,
    clock_value: float = 1000.0,
) -> tuple[
    Batch1SqliteDatabase, HuggingFaceSharderService, TenantSlidingCircuitBreaker
]:
    db = Batch1SqliteDatabase(
        tmp_path / "f44.sqlite3", signing_secret="test-signing-secret-f44"
    )
    now = [clock_value]
    limiter = TenantTokenBucketLimiter(
        capacity=capacity,
        refill_per_second=refill_per_second,
        clock=lambda: now[0],
    )
    breaker = TenantSlidingCircuitBreaker(
        failure_threshold=failure_threshold,
        window_seconds=30.0,
        cooldown_seconds=30.0,
        clock=lambda: now[0],
    )
    return db, HuggingFaceSharderService(db, limiter=limiter, breaker=breaker), breaker


def test_create_list_get_and_verify_shard_success(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        payload = b"safetensors-header-and-tensor-weights-v1" * 16
        expected_hash = hashlib.sha256(payload).hexdigest()

        status, created = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="meta-llama/Llama-3.2-3B-Instruct",
            revision="main",
            shard_filename="model-00001-of-00002.safetensors",
            expected_sha256=expected_hash.upper(),
        )
        assert status == 201
        assert created["version"] == 1
        assert created["status"] == "queued"
        assert created["active_mirror"] == MIRROR_ALLOWLIST[0]
        assert created["expected_sha256"] == expected_hash
        assert created["verified_sha256"] is None
        assert created["failover_count"] == 0

        listed = svc.list_shard_jobs("tenant-alpha")
        assert len(listed) == 1
        assert listed[0]["job_id"] == created["job_id"]

        fetched = svc.get_shard_job("tenant-alpha", created["job_id"])
        assert fetched["job_id"] == created["job_id"]

        verified = svc.verify_and_complete_shard(
            "tenant-alpha",
            "actor-1",
            created["job_id"],
            payload_bytes=payload,
            expected_version=1,
        )
        assert verified["status"] == "verified"
        assert verified["verified_sha256"] == expected_hash
        assert verified["version"] == 2

        usage = db.sum_usage_ledger(tenant_id="tenant-alpha", feature_id=FEATURE_ID)
        assert usage["entries"] == 2
        assert usage["units_consumed"] == 2
        assert usage["bytes_transferred"] == len(payload)

        events = db.list_cloudevents(
            tenant_id="tenant-alpha", event_type=CLOUDEVENT_TYPE
        )
        assert len(events) == 2
        actions = {evt["data"]["action"] for evt in events}
        assert actions == {"shard_job_created", "shard_verified"}
        assert all(len(evt["signature"]) == 64 for evt in events)
    finally:
        db.close()


def test_verify_shard_mismatch_marks_corrupted_and_raises(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        good_payload = b"authentic-weights"
        tampered_payload = b"corrupted-weights"
        expected_hash = hashlib.sha256(good_payload).hexdigest()

        _, created = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="Qwen/Qwen2.5-7B-Instruct",
            revision="a1b2c3d4",
            shard_filename="model-00001-of-00004.gguf",
            expected_sha256=expected_hash,
        )

        with pytest.raises(DomainValidationError) as exc_info:
            svc.verify_and_complete_shard(
                "tenant-alpha",
                "actor-1",
                created["job_id"],
                payload_bytes=tampered_payload,
                expected_version=1,
            )
        assert exc_info.value.code == "WEIGHT_HASH_MISMATCH"

        after = svc.get_shard_job("tenant-alpha", created["job_id"])
        assert after["status"] == "corrupted"
        assert after["verified_sha256"] is None
        assert after["version"] == 2
    finally:
        db.close()


@pytest.mark.parametrize(
    ("repo_id", "shard_filename", "expected_code"),
    [
        ("invalid-repo-no-slash", "model.safetensors", "INVALID_REPO_ID"),
        ("org/../evil", "model.safetensors", "INVALID_REPO_ID"),
        ("org/model", "../etc/passwd.safetensors", "PATH_TRAVERSAL_BLOCKED"),
        ("org/model", "weights/../../secret.bin", "PATH_TRAVERSAL_BLOCKED"),
        ("org/model", "/abs/path/model.safetensors", "PATH_TRAVERSAL_BLOCKED"),
        ("org/model", "subdir\\model.safetensors", "PATH_TRAVERSAL_BLOCKED"),
        ("org/model", "model.exe", "INVALID_SHARD_FILENAME"),
    ],
)
def test_validation_rejects_path_traversal_and_bad_inputs(
    tmp_path: Path,
    repo_id: str,
    shard_filename: str,
    expected_code: str,
) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        valid_hash = hashlib.sha256(b"weights").hexdigest()
        with pytest.raises(DomainValidationError) as exc_info:
            svc.create_shard_job(
                "tenant-alpha",
                "actor-1",
                repo_id=repo_id,
                revision="main",
                shard_filename=shard_filename,
                expected_sha256=valid_hash,
            )
        assert exc_info.value.code == expected_code
    finally:
        db.close()


def test_invalid_sha256_rejected(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        with pytest.raises(DomainValidationError) as exc_info:
            svc.create_shard_job(
                "tenant-alpha",
                "actor-1",
                repo_id="org/model",
                revision="main",
                shard_filename="pytorch_model.bin",
                expected_sha256="not-a-valid-sha256",
            )
        assert exc_info.value.code == "INVALID_SHA256"
    finally:
        db.close()


def test_mirror_failover_on_429_and_circuit_breaker_degradation(tmp_path: Path) -> None:
    db, svc, breaker = _make_service(tmp_path, failure_threshold=2)
    try:
        expected_hash = hashlib.sha256(b"shard-data").hexdigest()
        _, created = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="deepseek-ai/DeepSeek-R1",
            revision="main",
            shard_filename="model-00001-of-00010.safetensors",
            expected_sha256=expected_hash,
        )
        assert created["active_mirror"] == "https://huggingface.co"
        assert (
            svc.select_mirror(
                "tenant-alpha",
                current_mirror=created["active_mirror"],
                upstream_status=429,
            )
            == "https://hf-mirror.com"
        )

        f1 = svc.trigger_mirror_failover(
            "tenant-alpha",
            "actor-1",
            created["job_id"],
            reason="HTTP 429 Too Many Requests from primary mirror",
            expected_version=1,
        )
        assert f1["active_mirror"] == "https://hf-mirror.com"
        assert f1["failover_count"] == 1
        assert f1["version"] == 2
        assert f1["status"] == "failover_retrying"
        assert not breaker.is_degraded("tenant-alpha")

        f2 = svc.trigger_mirror_failover(
            "tenant-alpha",
            "actor-1",
            created["job_id"],
            reason="HTTP 429 Too Many Requests from secondary mirror",
            expected_version=2,
        )
        assert f2["active_mirror"] == "https://cdn-lfs.hf.co"
        assert f2["failover_count"] == 2
        assert f2["version"] == 3
        assert breaker.is_degraded("tenant-alpha")

        # Subsequent jobs for degraded tenant automatically start on secondary mirror.
        _, degraded_job = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="deepseek-ai/DeepSeek-R1",
            revision="main",
            shard_filename="model-00002-of-00010.safetensors",
            expected_sha256=expected_hash,
        )
        assert degraded_job["active_mirror"] == "https://hf-mirror.com"
        assert degraded_job["failover_count"] == 1
    finally:
        db.close()


def test_optimistic_lock_conflict_raises_409(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        payload = b"tensor-bytes"
        expected_hash = hashlib.sha256(payload).hexdigest()
        _, created = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="org/model",
            revision="main",
            shard_filename="model.safetensors",
            expected_sha256=expected_hash,
        )

        svc.trigger_mirror_failover(
            "tenant-alpha",
            "actor-1",
            created["job_id"],
            reason="HTTP 429",
            expected_version=1,
        )

        with pytest.raises(OptimisticLockError) as exc_info:
            svc.verify_and_complete_shard(
                "tenant-alpha",
                "actor-1",
                created["job_id"],
                payload_bytes=payload,
                expected_version=1,
            )
        assert exc_info.value.code == "VERSION_CONFLICT"
        assert exc_info.value.current_version == 2
    finally:
        db.close()


def test_rate_limit_exceeded_raises_429(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path, capacity=1.0, refill_per_second=0.1)
    try:
        expected_hash = hashlib.sha256(b"weights").hexdigest()
        svc.create_shard_job(
            "tenant-throttled",
            "actor-1",
            repo_id="org/model",
            revision="main",
            shard_filename="shard1.safetensors",
            expected_sha256=expected_hash,
        )
        with pytest.raises(RateLimitExceededError) as exc_info:
            svc.create_shard_job(
                "tenant-throttled",
                "actor-1",
                repo_id="org/model",
                revision="main",
                shard_filename="shard2.safetensors",
                expected_sha256=expected_hash,
            )
        assert exc_info.value.code == "RATE_LIMIT_EXCEEDED"
        assert exc_info.value.retry_after_seconds > 0
    finally:
        db.close()


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        expected_hash = hashlib.sha256(b"idempotent-shard").hexdigest()
        status1, job1 = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="org/model",
            revision="main",
            shard_filename="weights.safetensors",
            expected_sha256=expected_hash,
            idempotency_key="idem-key-001",
        )
        status2, job2 = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="org/model",
            revision="main",
            shard_filename="weights.safetensors",
            expected_sha256=expected_hash,
            idempotency_key="idem-key-001",
        )
        assert status1 == 201
        assert status2 == 201
        assert job1["job_id"] == job2["job_id"]
        assert len(svc.list_shard_jobs("tenant-alpha")) == 1

        with pytest.raises(DomainValidationError) as exc_info:
            svc.create_shard_job(
                "tenant-alpha",
                "actor-1",
                repo_id="org/model",
                revision="main",
                shard_filename="different.safetensors",
                expected_sha256=expected_hash,
                idempotency_key="idem-key-001",
            )
        assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"
    finally:
        db.close()


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        expected_hash = hashlib.sha256(b"tenant-secret-shard").hexdigest()
        _, created = svc.create_shard_job(
            "tenant-a",
            "actor-a",
            repo_id="org/private-model",
            revision="main",
            shard_filename="model.safetensors",
            expected_sha256=expected_hash,
        )

        assert svc.list_shard_jobs("tenant-b") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_shard_job("tenant-b", created["job_id"])
        with pytest.raises(ResourceNotFoundError):
            svc.trigger_mirror_failover(
                "tenant-b",
                "actor-b",
                created["job_id"],
                reason="HTTP 429",
                expected_version=1,
            )
        with pytest.raises(ResourceNotFoundError):
            svc.delete_shard_job(
                "tenant-b", "actor-b", created["job_id"], expected_version=1
            )
    finally:
        db.close()


def test_soft_delete_preserves_immutable_usage_ledger(tmp_path: Path) -> None:
    db, svc, _ = _make_service(tmp_path)
    try:
        payload = b"verified-model-shard-payload"
        expected_hash = hashlib.sha256(payload).hexdigest()
        _, created = svc.create_shard_job(
            "tenant-alpha",
            "actor-1",
            repo_id="org/model",
            revision="main",
            shard_filename="model.safetensors",
            expected_sha256=expected_hash,
        )
        svc.verify_and_complete_shard(
            "tenant-alpha",
            "actor-1",
            created["job_id"],
            payload_bytes=payload,
            expected_version=1,
        )
        usage_before = db.sum_usage_ledger(
            tenant_id="tenant-alpha", feature_id=FEATURE_ID
        )

        # Stale version must fail with 409.
        with pytest.raises(OptimisticLockError):
            svc.delete_shard_job(
                "tenant-alpha", "actor-1", created["job_id"], expected_version=1
            )

        deleted = svc.delete_shard_job(
            "tenant-alpha",
            "actor-1",
            created["job_id"],
            expected_version=2,
        )
        assert deleted["deleted"] is True
        assert deleted["status"] == "deleted"
        assert deleted["version"] == 3

        assert svc.list_shard_jobs("tenant-alpha") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_shard_job("tenant-alpha", created["job_id"])

        usage_after = db.sum_usage_ledger(
            tenant_id="tenant-alpha", feature_id=FEATURE_ID
        )
        assert usage_after == usage_before
        assert usage_after["entries"] == 2
        assert usage_after["bytes_transferred"] == len(payload)
    finally:
        db.close()
