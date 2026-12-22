"""Comprehensive pytest suite for R13-F02: Resumable BLAKE3 Weight/Dataset Fetcher."""

from __future__ import annotations

import os
import sqlite3
from io import BytesIO
from pathlib import Path

import pytest

from core.prod_batch9.f02_resumable_blake3 import (
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    ResumableBlake3FetcherService,
)
from core.prod_batch9.repositories import (
    AdaptiveTenantRateLimiter,
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
    SSRFBlockedError,
    blake2b_256_hex,
    sha256_hex,
)

VALID_URL = "https://models.example.com/weights/llama-70b.safetensors"
VALID_DIGEST = blake2b_256_hex(b"full-dataset-placeholder")


def _make_service(
    tmp_path: Path,
    *,
    rate_limiter: AdaptiveTenantRateLimiter | None = None,
    circuit_breaker: SlidingWindowCircuitBreaker | None = None,
) -> tuple[Batch9SqliteDatabase, ResumableBlake3FetcherService]:
    db = Batch9SqliteDatabase(
        tmp_path / "batch9_f02.db",
        signing_secret="test-signing-secret-f02",
        encryption_key="test-encryption-key-f02",
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return db, ResumableBlake3FetcherService(db)


def test_create_list_get_and_audit_checksum(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    status, created = svc.create_fetch(
        tenant_id="tenant-a",
        actor_id="user-1",
        source_url=VALID_URL,
        dataset_name="llama-70b",
        total_bytes=2048,
        chunk_size_bytes=1024,
        worker_concurrency=16,
        expected_blake2b_256=VALID_DIGEST.upper(),
    )

    assert status == 201
    assert created["id"].startswith("f02_")
    assert created["tenant_id"] == "tenant-a"
    assert created["status"] == "queued"
    assert created["bytes_verified"] == 0
    assert created["worker_concurrency"] == 16
    assert created["expected_blake2b_256"] == VALID_DIGEST
    assert created["version"] == 1
    assert len(created["audit_checksum"]) == 64
    assert created["checkpoints"] == []

    listed = svc.list_fetches(tenant_id="tenant-a")
    assert len(listed) == 1
    assert listed[0]["id"] == created["id"]

    fetched = svc.get_fetch(tenant_id="tenant-a", fetch_id=created["id"])
    assert fetched["id"] == created["id"]
    assert fetched["checkpoints"] == []
    assert fetched["audit_checksum"] == created["audit_checksum"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://models.example.com/weights.bin",
        "https://localhost/weights.bin",
        "https://127.0.0.1/weights.bin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal.bin",
        "https://service.internal/dataset.tar",
    ],
)
def test_ssrf_blocked_on_non_public_or_http_url(tmp_path: Path, bad_url: str) -> None:
    _, svc = _make_service(tmp_path)

    with pytest.raises(SSRFBlockedError):
        svc.create_fetch(
            tenant_id="tenant-ssrf",
            actor_id="user-1",
            source_url=bad_url,
            dataset_name="bad",
            total_bytes=1024,
            expected_blake2b_256=VALID_DIGEST,
        )


def test_validation_rejects_invalid_numeric_and_digest_inputs(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    with pytest.raises(DomainValidationError):
        svc.create_fetch(
            tenant_id="tenant-val",
            actor_id="user-1",
            source_url=VALID_URL,
            dataset_name="ds",
            total_bytes=0,
            expected_blake2b_256=VALID_DIGEST,
        )

    with pytest.raises(DomainValidationError):
        svc.create_fetch(
            tenant_id="tenant-val",
            actor_id="user-1",
            source_url=VALID_URL,
            dataset_name="ds",
            total_bytes=100,
            chunk_size_bytes=-1,
            expected_blake2b_256=VALID_DIGEST,
        )

    with pytest.raises(DomainValidationError):
        svc.create_fetch(
            tenant_id="tenant-val",
            actor_id="user-1",
            source_url=VALID_URL,
            dataset_name="ds",
            total_bytes=100,
            worker_concurrency=129,
            expected_blake2b_256=VALID_DIGEST,
        )

    with pytest.raises(DomainValidationError):
        svc.create_fetch(
            tenant_id="tenant-val",
            actor_id="user-1",
            source_url=VALID_URL,
            dataset_name="ds",
            total_bytes=100,
            expected_blake2b_256="not-a-valid-hex-digest",
        )


def test_chunk_checkpoint_resume_to_completion(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    chunk0 = b"A" * 64
    chunk1 = b"B" * 64
    expected_full = blake2b_256_hex(chunk0 + chunk1)

    _, created = svc.create_fetch(
        tenant_id="tenant-stream",
        actor_id="worker-1",
        source_url=VALID_URL,
        dataset_name="shards",
        total_bytes=len(chunk0) + len(chunk1),
        chunk_size_bytes=64,
        worker_concurrency=4,
        expected_blake2b_256=expected_full,
    )
    fetch_id = created["id"]

    after_c0 = svc.checkpoint_chunk(
        tenant_id="tenant-stream",
        actor_id="worker-1",
        fetch_id=fetch_id,
        chunk_index=0,
        byte_offset=0,
        chunk_bytes=chunk0,
        expected_chunk_blake2b=blake2b_256_hex(chunk0),
    )
    assert after_c0["status"] == "streaming"
    assert after_c0["bytes_verified"] == 64
    assert after_c0["version"] == 2
    assert after_c0["checkpoint"]["blake2b_256"] == blake2b_256_hex(chunk0)
    assert after_c0["checkpoint"]["sha256_hex"] == sha256_hex(chunk0)
    assert len(after_c0["checkpoints"]) == 1

    # Re-checkpointing chunk 0 must not double count bytes_verified.
    replayed_c0 = svc.checkpoint_chunk(
        tenant_id="tenant-stream",
        actor_id="worker-1",
        fetch_id=fetch_id,
        chunk_index=0,
        byte_offset=0,
        chunk_bytes=chunk0,
    )
    assert replayed_c0["bytes_verified"] == 64
    assert replayed_c0["status"] == "streaming"
    assert len(replayed_c0["checkpoints"]) == 1

    after_c1 = svc.checkpoint_chunk(
        tenant_id="tenant-stream",
        actor_id="worker-2",
        fetch_id=fetch_id,
        chunk_index=1,
        byte_offset=64,
        chunk_bytes=chunk1,
        expected_chunk_blake2b=blake2b_256_hex(chunk1),
    )
    assert after_c1["status"] == "verifying"
    assert after_c1["bytes_verified"] == 128
    assert len(after_c1["checkpoints"]) == 2
    assert after_c1["audit_checksum"] != created["audit_checksum"]


def test_chunk_checksum_mismatch_rejected(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, created = svc.create_fetch(
        tenant_id="tenant-mismatch",
        actor_id="worker-1",
        source_url=VALID_URL,
        dataset_name="bad-chunk",
        total_bytes=64,
        chunk_size_bytes=32,
        expected_blake2b_256=VALID_DIGEST,
    )

    with pytest.raises(DomainValidationError) as exc_info:
        svc.checkpoint_chunk(
            tenant_id="tenant-mismatch",
            actor_id="worker-1",
            fetch_id=created["id"],
            chunk_index=0,
            byte_offset=0,
            chunk_bytes=b"corrupted-bytes",
            expected_chunk_blake2b="0" * 64,
        )

    assert exc_info.value.code == "CHUNK_CHECKSUM_MISMATCH"
    fetched = svc.get_fetch(tenant_id="tenant-mismatch", fetch_id=created["id"])
    assert fetched["bytes_verified"] == 0
    assert fetched["checkpoints"] == []


def test_adaptive_backpressure_and_optimistic_lock_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, created = svc.create_fetch(
        tenant_id="tenant-bp",
        actor_id="ops-1",
        source_url=VALID_URL,
        dataset_name="adaptive-ds",
        total_bytes=4096,
        worker_concurrency=8,
        expected_blake2b_256=VALID_DIGEST,
    )
    fetch_id = created["id"]

    updated = svc.update_backpressure(
        tenant_id="tenant-bp",
        actor_id="ops-1",
        fetch_id=fetch_id,
        expected_version=1,
        worker_concurrency=32,
        status="backpressured",
    )
    assert updated["worker_concurrency"] == 32
    assert updated["status"] == "backpressured"
    assert updated["version"] == 2

    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_backpressure(
            tenant_id="tenant-bp",
            actor_id="ops-2",
            fetch_id=fetch_id,
            expected_version=1,
            worker_concurrency=4,
        )
    assert exc_info.value.current_version == 2


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, created = svc.create_fetch(
        tenant_id="tenant-alpha",
        actor_id="user-a",
        source_url=VALID_URL,
        dataset_name="private-weights",
        total_bytes=512,
        expected_blake2b_256=VALID_DIGEST,
    )
    fetch_id = created["id"]

    assert svc.list_fetches(tenant_id="tenant-beta") == []

    with pytest.raises(ResourceNotFoundError):
        svc.get_fetch(tenant_id="tenant-beta", fetch_id=fetch_id)

    with pytest.raises(ResourceNotFoundError):
        svc.checkpoint_chunk(
            tenant_id="tenant-beta",
            actor_id="user-b",
            fetch_id=fetch_id,
            chunk_index=0,
            byte_offset=0,
            chunk_bytes=b"x",
        )

    with pytest.raises(ResourceNotFoundError):
        svc.update_backpressure(
            tenant_id="tenant-beta",
            actor_id="user-b",
            fetch_id=fetch_id,
            expected_version=1,
            worker_concurrency=2,
        )

    with pytest.raises(ResourceNotFoundError):
        svc.delete_fetch(tenant_id="tenant-beta", actor_id="user-b", fetch_id=fetch_id)


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    status1, body1 = svc.create_fetch(
        tenant_id="tenant-idem",
        actor_id="user-1",
        source_url=VALID_URL,
        dataset_name="idem-ds",
        total_bytes=1024,
        expected_blake2b_256=VALID_DIGEST,
        idempotency_key="key-001",
    )
    status2, body2 = svc.create_fetch(
        tenant_id="tenant-idem",
        actor_id="user-1",
        source_url=VALID_URL,
        dataset_name="idem-ds",
        total_bytes=1024,
        expected_blake2b_256=VALID_DIGEST,
        idempotency_key="key-001",
    )

    assert status1 == 201
    assert status2 == 201
    assert body1["id"] == body2["id"]
    assert len(svc.list_fetches(tenant_id="tenant-idem")) == 1

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_fetch(
            tenant_id="tenant-idem",
            actor_id="user-1",
            source_url=VALID_URL,
            dataset_name="different-name",
            total_bytes=1024,
            expected_blake2b_256=VALID_DIGEST,
            idempotency_key="key-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_cascading_delete_and_usage_ledger_and_cloudevents(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    _, created = svc.create_fetch(
        tenant_id="tenant-audit",
        actor_id="actor-1",
        source_url=VALID_URL,
        dataset_name="audit-ds",
        total_bytes=32,
        chunk_size_bytes=16,
        expected_blake2b_256=VALID_DIGEST,
    )
    fetch_id = created["id"]

    svc.checkpoint_chunk(
        tenant_id="tenant-audit",
        actor_id="actor-1",
        fetch_id=fetch_id,
        chunk_index=0,
        byte_offset=0,
        chunk_bytes=b"0123456789abcdef",
    )
    svc.update_backpressure(
        tenant_id="tenant-audit",
        actor_id="actor-1",
        fetch_id=fetch_id,
        expected_version=2,
        worker_concurrency=12,
    )

    deleted = svc.delete_fetch(
        tenant_id="tenant-audit", actor_id="actor-1", fetch_id=fetch_id
    )
    assert deleted["deleted"] is True
    assert deleted["fetch_id"] == fetch_id

    with db.connect() as conn:
        remaining_parent = conn.execute(
            "SELECT COUNT(*) AS cnt FROM supervideodownloader_core_f02_state_f02 WHERE id = ?",
            (fetch_id,),
        ).fetchone()["cnt"]
        remaining_children = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b9_f02_chunk_checkpoints WHERE fetch_id = ?",
            (fetch_id,),
        ).fetchone()["cnt"]
        usage_rows = conn.execute(
            """
            SELECT operation, feature_id
            FROM svd_b9_usage_ledger
            WHERE tenant_id = ? AND resource_id = ?
            """,
            ("tenant-audit", fetch_id),
        ).fetchall()
        event_rows = conn.execute(
            """
            SELECT event_type, specversion
            FROM svd_b9_cloudevents_outbox
            WHERE tenant_id = ? AND subject = ?
            """,
            ("tenant-audit", fetch_id),
        ).fetchall()

    assert remaining_parent == 0
    assert remaining_children == 0
    assert {r["operation"] for r in usage_rows} == {
        "create_fetch",
        "checkpoint_chunk",
        "update_backpressure",
        "delete_fetch",
    }
    assert all(r["feature_id"] == FEATURE_ID for r in usage_rows)
    assert len(event_rows) == 4
    assert all(r["event_type"] == CLOUDEVENT_TYPE for r in event_rows)
    assert all(r["specversion"] == "1.0" for r in event_rows)


def test_rate_limiter_enforced(tmp_path: Path) -> None:
    limiter = AdaptiveTenantRateLimiter(capacity=1.0, refill_per_sec=0.01)
    _, svc = _make_service(tmp_path, rate_limiter=limiter)

    svc.list_fetches(tenant_id="tenant-rl")
    with pytest.raises(RateLimitExceededError):
        svc.list_fetches(tenant_id="tenant-rl")


def test_checkpoint_rejects_invalid_ranges_and_replays_exactly_once(tmp_path):
    db, svc = _make_service(tmp_path)
    _, created = svc.create_fetch(
        tenant_id="tenant-a",
        actor_id="worker",
        source_url=VALID_URL,
        dataset_name="range-fixture",
        total_bytes=7,
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(b"abcdefg"),
    )
    args = {"tenant_id": "tenant-a", "actor_id": "worker", "fetch_id": created["id"]}
    for index, offset, content in [(1, 0, b"efg"), (2, 8, b"xx"), (0, 0, b"abcdefg")]:
        with pytest.raises(DomainValidationError) as invalid:
            svc.checkpoint_chunk(
                **args, chunk_index=index, byte_offset=offset, chunk_bytes=content
            )
        assert invalid.value.code == "INVALID_CHUNK_RANGE"

    first = svc.checkpoint_chunk(
        **args, chunk_index=1, byte_offset=4, chunk_bytes=b"efg"
    )
    replay = svc.checkpoint_chunk(
        **args, chunk_index=1, byte_offset=4, chunk_bytes=b"efg"
    )
    assert (first["status"], first["bytes_verified"]) == ("streaming", 3)
    assert replay["version"] == first["version"]
    with pytest.raises(DomainValidationError) as conflict:
        svc.checkpoint_chunk(**args, chunk_index=1, byte_offset=4, chunk_bytes=b"efX")
    assert conflict.value.code == "CHECKPOINT_CONFLICT"
    last = svc.checkpoint_chunk(
        **args, chunk_index=0, byte_offset=0, chunk_bytes=b"abcd"
    )
    assert (last["status"], last["bytes_verified"]) == ("verifying", 7)
    with db.connect() as conn:
        usage = conn.execute(
            "SELECT COUNT(*) FROM svd_b9_usage_ledger WHERE resource_id = ? AND operation = 'checkpoint_chunk'",
            (created["id"],),
        ).fetchone()[0]
        events = conn.execute(
            "SELECT COUNT(*) FROM svd_b9_cloudevents_outbox WHERE subject = ? AND json_extract(data_json, '$.action') = 'checkpoint_chunk'",
            (created["id"],),
        ).fetchone()[0]
    assert (usage, events) == (2, 2)


def test_checkpoint_rolls_back_when_outbox_write_fails(tmp_path):
    db, svc = _make_service(tmp_path)
    _, created = svc.create_fetch(
        tenant_id="tenant-rollback",
        actor_id="worker",
        source_url=VALID_URL,
        dataset_name="checkpoint-transaction",
        total_bytes=4,
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(b"data"),
    )
    args = dict(
        tenant_id="tenant-rollback",
        actor_id="worker",
        fetch_id=created["id"],
        chunk_index=0,
        byte_offset=0,
        chunk_bytes=b"data",
    )
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_checkpoint_outbox BEFORE INSERT ON svd_b9_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced checkpoint outbox failure'); END
        """)
    with pytest.raises(
        sqlite3.IntegrityError, match="forced checkpoint outbox failure"
    ):
        svc.checkpoint_chunk(**args)
    snapshot = svc.get_fetch(tenant_id="tenant-rollback", fetch_id=created["id"])
    assert (snapshot["status"], snapshot["version"], snapshot["bytes_verified"]) == (
        "queued",
        1,
        0,
    )
    assert snapshot["checkpoints"] == []
    with db.connect() as conn:
        usage_sql = "SELECT COUNT(*) FROM svd_b9_usage_ledger WHERE operation = 'checkpoint_chunk'"
        assert conn.execute(usage_sql).fetchone()[0] == 0
        conn.execute("DROP TRIGGER fail_checkpoint_outbox")
    done = svc.checkpoint_chunk(**args)
    assert svc.checkpoint_chunk(**args)["version"] == done["version"]
    assert (done["status"], done["bytes_verified"]) == ("verifying", 4)
    with db.connect() as conn:
        assert conn.execute(usage_sql).fetchone()[0] == 1


def test_full_artifact_verification_is_required_for_completion(tmp_path):
    _, service = _make_service(tmp_path)
    contents = b"approved artifact"
    identity = {"tenant_id": "tenant-finalize", "actor_id": "operator"}
    _, job = service.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="complete-fixture",
        total_bytes=len(contents),
        chunk_size_bytes=len(contents),
        expected_blake2b_256=blake2b_256_hex(contents),
    )
    args = identity | {"fetch_id": job["id"]}
    with pytest.raises(DomainValidationError, match="full artifact"):
        service.update_backpressure(**args, expected_version=1, status="completed")
    with pytest.raises(DomainValidationError) as unready:
        service.verify_artifact(**args, expected_version=1, artifact=BytesIO(contents))
    assert unready.value.code == "ARTIFACT_NOT_READY"
    covered = service.checkpoint_chunk(
        **args, chunk_index=0, byte_offset=0, chunk_bytes=contents
    )
    assert covered["status"] == "verifying"
    for candidate, code in (
        (b"x" * len(contents), "ARTIFACT_DIGEST_MISMATCH"),
        (contents[:-1], "ARTIFACT_LENGTH_MISMATCH"),
        (contents + b"!", "ARTIFACT_LENGTH_MISMATCH"),
    ):
        with pytest.raises(DomainValidationError) as rejected:
            service.verify_artifact(
                **args, expected_version=covered["version"], artifact=BytesIO(candidate)
            )
        assert rejected.value.code == code
        assert (
            service.get_fetch(tenant_id=identity["tenant_id"], fetch_id=job["id"])[
                "status"
            ]
            == "verifying"
        )
    artifact = tmp_path / "downloaded.bin"
    artifact.write_bytes(contents)
    with artifact.open("rb") as stream:
        done = service.verify_artifact(
            **args, expected_version=covered["version"], artifact=stream
        )
    assert done["status"] == "completed"
    assert done["payload"]["verified_artifact_blake2b_256"] == blake2b_256_hex(contents)
    with pytest.raises(OptimisticLockError):
        service.verify_artifact(
            **args, expected_version=covered["version"], artifact=BytesIO(contents)
        )


def test_create_fetch_rolls_back_and_retries_once(tmp_path):
    db, svc = _make_service(tmp_path)
    args = dict(
        tenant_id="tenant-create",
        actor_id="worker",
        source_url=VALID_URL,
        dataset_name="create-transaction",
        total_bytes=4,
        expected_blake2b_256=VALID_DIGEST,
        idempotency_key="create-once",
    )
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_create_outbox BEFORE INSERT ON svd_b9_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced create outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="forced create outbox failure"):
        svc.create_fetch(**args)
    assert svc.list_fetches(tenant_id=args["tenant_id"]) == []
    usage_sql = (
        "SELECT COUNT(*) FROM svd_b9_usage_ledger WHERE operation = 'create_fetch'"
    )
    with db.connect() as conn:
        assert conn.execute(usage_sql).fetchone()[0] == 0
        conn.execute("DROP TRIGGER fail_create_outbox")
    created = svc.create_fetch(**args)
    assert created[0] == 201
    assert svc.create_fetch(**args) == created
    assert [row["id"] for row in svc.list_fetches(tenant_id=args["tenant_id"])] == [
        created[1]["id"]
    ]
    with db.connect() as conn:
        assert conn.execute(usage_sql).fetchone()[0] == 1
        assert (
            conn.execute("SELECT COUNT(*) FROM svd_b9_cloudevents_outbox").fetchone()[0]
            == 1
        )


def test_get_fetch_reads_state_and_checkpoints_from_one_snapshot(tmp_path, monkeypatch):
    _, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-snapshot", "actor_id": "worker"}
    _, created = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="snapshot",
        total_bytes=4,
        chunk_size_bytes=4,
        expected_blake2b_256=VALID_DIGEST,
    )
    original = svc._fetch_checkpoints

    writer_called = False

    def concurrent_checkpoint(tenant_id, fetch_id, *, connection=None):
        nonlocal writer_called
        if not writer_called:
            writer_called = True
            svc.checkpoint_chunk(
                **identity,
                fetch_id=fetch_id,
                chunk_index=0,
                byte_offset=0,
                chunk_bytes=b"data",
            )
        return original(tenant_id, fetch_id, connection=connection)

    with monkeypatch.context() as patch:
        patch.setattr(svc, "_fetch_checkpoints", concurrent_checkpoint)
        snapshot = svc.get_fetch(
            tenant_id=identity["tenant_id"], fetch_id=created["id"]
        )
    assert snapshot["version"] == 1
    assert snapshot["bytes_verified"] == 0
    assert snapshot["checkpoints"] == []
    latest = svc.get_fetch(tenant_id=identity["tenant_id"], fetch_id=created["id"])
    assert latest["version"] == 2
    assert len(latest["checkpoints"]) == 1


def test_resume_plan_rechecks_on_disk_chunks_without_mutating_job(tmp_path):
    _, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-resume", "actor_id": "worker"}
    contents = b"abcdefghij"
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="restart",
        total_bytes=len(contents),
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(contents),
    )
    for index in range(3):
        job = svc.checkpoint_chunk(
            **identity,
            fetch_id=job["id"],
            chunk_index=index,
            byte_offset=index * 4,
            chunk_bytes=contents[index * 4 : index * 4 + 4],
        )
    on_disk = tmp_path / "restart.part"
    on_disk.write_bytes(b"abcdZZZZi")
    _, restarted = _make_service(tmp_path)
    args = dict(
        tenant_id=identity["tenant_id"],
        fetch_id=job["id"],
        expected_version=job["version"],
    )
    with on_disk.open("rb") as partial:
        partial.seek(1)
        assert restarted.plan_resume(**args, artifact=partial) == {
            "version": job["version"],
            "reusable_chunk_indices": [0],
            "reusable_bytes": 4,
        }
        assert partial.tell() == 1
        with pytest.raises(ResourceNotFoundError):
            restarted.plan_resume(
                **(args | {"tenant_id": "different-tenant"}), artifact=partial
            )
        with pytest.raises(OptimisticLockError):
            restarted.plan_resume(**(args | {"expected_version": 1}), artifact=partial)
        assert partial.tell() == 1
    assert on_disk.read_bytes() == b"abcdZZZZi"
    snapshot = restarted.get_fetch(tenant_id=identity["tenant_id"], fetch_id=job["id"])
    assert (snapshot["status"], snapshot["version"]) == ("verifying", job["version"])

    # A caller may restore the missing ranges, but finalization still rechecks
    # the entire file, independently of the reusable-range plan.
    with on_disk.open("r+b") as partial:
        partial.seek(4)
        partial.write(contents[4:])
        partial.seek(0)
        completed = restarted.verify_artifact(
            **args, actor_id="worker", artifact=partial
        )
    assert completed["status"] == "completed"


def test_resume_plan_rejects_changes_during_file_read(tmp_path):
    _, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-resume", "actor_id": "worker"}
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="stale-plan",
        total_bytes=8,
        chunk_size_bytes=4,
        expected_blake2b_256=VALID_DIGEST,
    )
    job = svc.checkpoint_chunk(
        **identity,
        fetch_id=job["id"],
        chunk_index=0,
        byte_offset=0,
        chunk_bytes=b"abcd",
    )

    class AdvancingStream(BytesIO):
        def read(self, size=-1):
            svc.checkpoint_chunk(
                **identity,
                fetch_id=job["id"],
                chunk_index=1,
                byte_offset=4,
                chunk_bytes=b"efgh",
            )
            return super().read(size)

    with pytest.raises(OptimisticLockError):
        svc.plan_resume(
            tenant_id=identity["tenant_id"],
            fetch_id=job["id"],
            expected_version=job["version"],
            artifact=AdvancingStream(b"abcd"),
        )


def test_local_range_worker_resumes_a_real_partial_file_after_interruption(tmp_path):
    _, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-worker", "actor_id": "operator"}
    data = b"abcdefghij"
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="local-worker",
        total_bytes=len(data),
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(data),
    )
    source_path = tmp_path / "approved-source.bin"
    source_path.write_bytes(data)
    partial_path = tmp_path / "private.part"
    calls = []

    def interrupted_reader(url, offset, length):
        calls.append((offset, length))
        assert url == VALID_URL
        if offset == 4:
            raise OSError("fixture interrupted")
        with source_path.open("rb") as source:
            source.seek(offset)
            return source.read(length)

    with partial_path.open("w+b") as partial:
        partial_path.chmod(0o600)
        with pytest.raises(OSError, match="fixture interrupted"):
            svc.run_resume(
                **identity,
                fetch_id=job["id"],
                expected_version=job["version"],
                artifact=partial,
                read_range=interrupted_reader,
            )
    assert calls == [(0, 4), (4, 4)]
    assert partial_path.read_bytes() == data[:4]
    _, restarted = _make_service(tmp_path)
    current = restarted.get_fetch(tenant_id=identity["tenant_id"], fetch_id=job["id"])
    assert current["bytes_verified"] == 4

    def reader(url, offset, length):
        assert url == VALID_URL
        calls.append((offset, length))
        with source_path.open("rb") as source:
            source.seek(offset)
            return source.read(length)

    with partial_path.open("r+b") as partial:
        next_state = restarted.run_resume(
            **identity,
            fetch_id=job["id"],
            expected_version=current["version"],
            artifact=partial,
            read_range=reader,
            max_chunks=1,
        )
        assert next_state["bytes_verified"] == 8
        assert next_state["status"] == "streaming"
    with partial_path.open("r+b") as partial:
        final = restarted.run_resume(
            **identity,
            fetch_id=job["id"],
            expected_version=next_state["version"],
            artifact=partial,
            read_range=reader,
        )
    assert calls == [(0, 4), (4, 4), (4, 4), (8, 2)]
    assert partial_path.read_bytes() == data
    assert final["status"] == "completed"
    assert final["payload"]["verified_artifact_blake2b_256"] == blake2b_256_hex(data)


def test_range_worker_flush_failure_does_not_record_checkpoint(tmp_path, monkeypatch):
    db, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-fsync", "actor_id": "operator"}
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="durable",
        total_bytes=4,
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(b"data"),
    )
    partial_path = tmp_path / "storage.part"

    def failed_fsync(fd):
        raise OSError("fixture flush failed")

    with partial_path.open("w+b") as partial:
        partial_path.chmod(0o600)
        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", failed_fsync)
            with pytest.raises(OSError, match="fixture flush failed"):
                svc.run_resume(
                    **identity,
                    fetch_id=job["id"],
                    expected_version=1,
                    artifact=partial,
                    read_range=lambda url, offset, length: b"data",
                )
    current = svc.get_fetch(tenant_id=identity["tenant_id"], fetch_id=job["id"])
    assert current["checkpoints"] == []
    assert current["version"] == 1
    with db.connect() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b9_usage_ledger WHERE operation = 'checkpoint_chunk'"
            ).fetchone()[0]
            == 0
        )


def test_range_worker_does_not_accept_bytes_after_cancellation(tmp_path):
    _, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-cancel", "actor_id": "operator"}
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="cancel",
        total_bytes=4,
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(b"data"),
    )

    def cancelled_reader(url, offset, length):
        svc.update_backpressure(
            **identity,
            fetch_id=job["id"],
            expected_version=1,
            status="cancelled",
        )
        return b"data"

    path = tmp_path / "cancel.part"
    with path.open("w+b") as partial:
        path.chmod(0o600)
        with pytest.raises(OptimisticLockError):
            svc.run_resume(
                **identity,
                fetch_id=job["id"],
                expected_version=1,
                artifact=partial,
                read_range=cancelled_reader,
            )
    state = svc.get_fetch(tenant_id=identity["tenant_id"], fetch_id=job["id"])
    assert state["status"] == "cancelled"
    assert state["bytes_verified"] == 0
    assert path.read_bytes() == b""


def test_range_worker_rejects_changed_source_before_repairing_checkpoint(tmp_path):
    _, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-repair", "actor_id": "operator"}
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="repair",
        total_bytes=4,
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(b"data"),
    )
    checkpointed = svc.checkpoint_chunk(
        **identity,
        fetch_id=job["id"],
        chunk_index=0,
        byte_offset=0,
        chunk_bytes=b"data",
    )
    path = tmp_path / "repair.part"
    path.write_bytes(b"oops")
    path.chmod(0o600)
    args = dict(
        **identity, fetch_id=job["id"], expected_version=checkpointed["version"]
    )
    with path.open("r+b") as partial:
        for invalid, code in (
            (b"bad", "INVALID_CHUNK_RANGE"),
            (b"else", "CHECKPOINT_CONFLICT"),
        ):
            with pytest.raises(DomainValidationError) as rejection:
                svc.run_resume(**args, artifact=partial, read_range=lambda *_: invalid)
            assert rejection.value.code == code
        assert path.read_bytes() == b"oops"
        result = svc.run_resume(**args, artifact=partial, read_range=lambda *_: b"data")
    assert result["status"] == "completed"
    assert path.read_bytes() == b"data"


def test_blake3_algorithm_bound_resume_and_receipt(tmp_path):
    db, svc = _make_service(tmp_path)
    # Published BLAKE3-256 vector for ASCII "abc".
    expected = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    identity = {"tenant_id": "tenant-blake3", "actor_id": "worker"}
    args = dict(
        **identity,
        source_url=VALID_URL,
        dataset_name="vector",
        total_bytes=3,
        chunk_size_bytes=2,
        idempotency_key="vector",
    )
    status, job = svc.create_fetch(**args, expected_blake3=expected)
    assert status == 201 and job["expected_blake3"] == expected
    assert "expected_blake2b_256" not in job
    assert svc.create_fetch(**args, expected_blake3=expected) == (status, job)
    with pytest.raises(DomainValidationError):
        svc.create_fetch(**args, expected_blake2b_256=expected)
    for digest in (
        {},
        {"expected_blake3": "bad"},
        {"expected_blake3": expected, "expected_blake2b_256": expected},
    ):
        with pytest.raises(DomainValidationError):
            svc.create_fetch(**args, **digest)
    with db.connect() as conn:
        stored = conn.execute(
            "SELECT expected_blake2b_256 FROM supervideodownloader_core_f02_state_f02 WHERE id = ?",
            (job["id"],),
        ).fetchone()[0]
        assert stored == "blake3:" + expected  # Old verifier fails closed.
    scope = identity | {"fetch_id": job["id"]}
    job = svc.checkpoint_chunk(**scope, chunk_index=0, byte_offset=0, chunk_bytes=b"ab")
    # Reopening the service must retain the algorithm and all recorded ranges.
    svc = ResumableBlake3FetcherService(db)
    job = svc.checkpoint_chunk(**scope, chunk_index=1, byte_offset=2, chunk_bytes=b"c")
    assert job["status"] == "verifying" and job["expected_blake3"] == expected
    for candidate in (b"abd", b"ab", b"abcd"):
        with pytest.raises(DomainValidationError):
            svc.verify_artifact(
                **scope, expected_version=job["version"], artifact=BytesIO(candidate)
            )
    assert (
        svc.get_fetch(tenant_id=identity["tenant_id"], fetch_id=job["id"])["status"]
        == "verifying"
    )
    done = svc.verify_artifact(
        **scope, expected_version=job["version"], artifact=BytesIO(b"abc")
    )
    assert done["status"] == "completed"
    assert done["payload"]["verified_artifact_blake3"] == expected
    assert "verified_artifact_blake2b_256" not in done["payload"]
    repeat = svc.verify_artifact(
        **scope, expected_version=done["version"], artifact=BytesIO(b"abc")
    )
    assert repeat["version"] == done["version"]


def test_verified_identity_handoff_and_existing_receipt_upgrade(tmp_path):
    db, svc = _make_service(tmp_path)
    data = b"verified fixture"
    identity = {"tenant_id": "tenant", "actor_id": "operator"}
    _, job = svc.create_fetch(
        **identity,
        source_url=VALID_URL,
        dataset_name="artifact",
        total_bytes=len(data),
        chunk_size_bytes=len(data),
        expected_blake2b_256=blake2b_256_hex(data),
    )
    scope = {"tenant_id": "tenant", "fetch_id": job["id"]}
    with pytest.raises(DomainValidationError):
        svc.verified_artifact_identity(**scope, expected_version=1)
    covered = svc.checkpoint_chunk(
        **identity, fetch_id=job["id"], chunk_index=0, byte_offset=0, chunk_bytes=data
    )
    done = svc.verify_artifact(
        **identity,
        fetch_id=job["id"],
        expected_version=covered["version"],
        artifact=BytesIO(data),
    )
    receipt = svc.verified_artifact_identity(**scope, expected_version=done["version"])
    assert receipt["sha256"] == sha256_hex(data)
    assert receipt["release_status"] == "held" and receipt["size_bytes"] == len(data)
    with pytest.raises(ResourceNotFoundError):
        svc.verified_artifact_identity(
            tenant_id="other", fetch_id=job["id"], expected_version=done["version"]
        )
    # Simulate an earlier completed record without the newer cross-feature identity.
    with db.connect() as conn:
        conn.execute(
            "UPDATE supervideodownloader_core_f02_state_f02 SET payload_json=json_remove(payload_json, '$.verified_artifact_sha256') WHERE id=?",
            (job["id"],),
        )
    with pytest.raises(DomainValidationError):
        svc.verified_artifact_identity(**scope, expected_version=done["version"])
    upgraded = svc.verify_artifact(
        **identity,
        fetch_id=job["id"],
        expected_version=done["version"],
        artifact=BytesIO(data),
    )
    assert upgraded["version"] == done["version"] + 1
    replay = svc.verify_artifact(
        **identity,
        fetch_id=job["id"],
        expected_version=upgraded["version"],
        artifact=BytesIO(data),
    )
    assert replay["version"] == upgraded["version"]
    assert svc.verified_artifact_identity(**scope, expected_version=replay["version"])[
        "sha256"
    ] == sha256_hex(data)
