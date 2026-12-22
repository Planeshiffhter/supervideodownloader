"""Tests for Production Batch 12 Feature R13-F17 (Postgres/Object-Store Partitioning & Backup)."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest

from core.prod_batch12.f17_storage_partitioning_backup import (
    F17_EVENT_TYPE,
    StoragePartitionBackupService,
)
from core.prod_batch12.repositories import (
    Batch12SharedRepository,
    Batch12SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SSRFBlockedError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    sha256_hex,
)

SIGNING_SECRET = "test-batch12-f17-signing-secret-key"


def _make_service(
    tmp_path: Path,
    *,
    rate_limiter: TenantTokenBucketLimiter | None = None,
    circuit_breaker: TenantCircuitBreaker | None = None,
) -> tuple[
    StoragePartitionBackupService, Batch12SqliteDatabase, Batch12SharedRepository
]:
    db = Batch12SqliteDatabase(tmp_path / "batch12_f17.sqlite3")
    shared = Batch12SharedRepository(db, signing_secret=SIGNING_SECRET)
    svc = StoragePartitionBackupService(
        db,
        signing_secret=SIGNING_SECRET,
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return svc, db, shared


def test_catalog_crud_and_validation(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)

    created = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="media_jobs",
        shard_count=16,
        range_granularity="monthly",
        retention_days=90,
        backup_endpoint="https://backups.example.com/v1/ingest",
    )
    assert created["tenant_id"] == "tenant-a"
    assert created["table_name"] == "media_jobs"
    assert created["shard_count"] == 16
    assert created["range_granularity"] == "monthly"
    assert created["retention_days"] == 90
    assert created["backup_endpoint"] == "https://backups.example.com/v1/ingest"
    assert created["status"] == "active"
    assert created["version"] == 1
    assert len(created["audit_checksum"]) == 64

    fetched = svc.get_catalog("tenant-a", created["id"])
    assert fetched["id"] == created["id"]
    assert fetched["audit_checksum"] == created["audit_checksum"]

    catalogs = svc.list_catalogs("tenant-a")
    assert len(catalogs) == 1
    assert catalogs[0]["id"] == created["id"]

    updated = svc.update_catalog(
        "tenant-a",
        "actor-1",
        created["id"],
        expected_version=1,
        retention_days=180,
        backup_endpoint="https://dr-backups.example.com/v2/ingest",
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["retention_days"] == 180
    assert updated["backup_endpoint"] == "https://dr-backups.example.com/v2/ingest"
    assert updated["status"] == "paused"
    assert updated["audit_checksum"] != created["audit_checksum"]

    with pytest.raises(DomainValidationError):
        svc.create_catalog(
            "tenant-a",
            "actor-1",
            table_name="bad_shards_low",
            shard_count=1,
            backup_endpoint="https://backups.example.com/s",
        )
    with pytest.raises(DomainValidationError):
        svc.create_catalog(
            "tenant-a",
            "actor-1",
            table_name="bad_shards_high",
            shard_count=257,
            backup_endpoint="https://backups.example.com/s",
        )
    with pytest.raises(DomainValidationError):
        svc.create_catalog(
            "tenant-a",
            "actor-1",
            table_name="bad_granularity",
            range_granularity="yearly",
            backup_endpoint="https://backups.example.com/s",
        )
    with pytest.raises(DomainValidationError):
        svc.create_catalog(
            "tenant-a",
            "actor-1",
            table_name="bad_retention",
            retention_days=3,
            backup_endpoint="https://backups.example.com/s",
        )


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://backups.example.com/ingest",
        "https://localhost/backup",
        "https://127.0.0.1/backup",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.12/backup",
        "https://172.16.5.4/backup",
        "https://192.168.1.50/backup",
    ],
)
def test_ssrf_rejection_on_create_and_update(tmp_path: Path, bad_url: str) -> None:
    svc, _, _ = _make_service(tmp_path)

    with pytest.raises(SSRFBlockedError):
        svc.create_catalog(
            "tenant-a",
            "actor-1",
            table_name="ssrf_tbl",
            backup_endpoint=bad_url,
        )

    cat = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="valid_tbl",
        backup_endpoint="https://backups.example.com/ok",
    )
    with pytest.raises(SSRFBlockedError):
        svc.update_catalog(
            "tenant-a",
            "actor-1",
            cat["id"],
            expected_version=1,
            backup_endpoint=bad_url,
        )


def test_deterministic_sha256_shard_routing_and_restore_drill(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    cat = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="download_events",
        shard_count=32,
        range_granularity="daily",
        retention_days=30,
        backup_endpoint="https://backups.example.com/f17",
    )

    raw_payload = b"partition-dump-2026-12-19:row1,row2,row3"
    payload_b64 = base64.b64encode(raw_payload).decode("ascii")
    expected_shard = (
        int.from_bytes(
            hashlib.sha256(b"tenant-a|2026-12-19").digest()[:4],
            "big",
        )
        % 32
    )

    snap1 = svc.create_backup_snapshot(
        "tenant-a",
        "actor-1",
        cat["id"],
        partition_key="2026-12-19",
        payload_bytes_b64=payload_b64,
    )
    snap2 = svc.create_backup_snapshot(
        "tenant-a",
        "actor-1",
        cat["id"],
        partition_key="2026-12-19",
        payload_bytes_b64=payload_b64,
    )

    assert snap1["shard_index"] == expected_shard
    assert snap2["shard_index"] == expected_shard
    assert snap1["size_bytes"] == len(raw_payload)
    assert snap1["payload_sha256"] == sha256_hex(raw_payload)
    assert snap1["restore_verified"] is False
    assert len(snap1["snapshot_hmac"]) == 64

    tampered_b64 = base64.b64encode(b"tampered-payload").decode("ascii")
    with pytest.raises(DomainValidationError) as exc_info:
        svc.verify_restore_drill(
            "tenant-a",
            "actor-1",
            snap1["id"],
            candidate_payload_b64=tampered_b64,
        )
    assert exc_info.value.code == "CHECKSUM_MISMATCH"

    still_unverified = next(
        s for s in svc.list_snapshots("tenant-a", cat["id"]) if s["id"] == snap1["id"]
    )
    assert still_unverified["restore_verified"] is False

    verified = svc.verify_restore_drill(
        "tenant-a",
        "actor-1",
        snap1["id"],
        candidate_payload_b64=payload_b64,
    )
    assert verified["restore_verified"] is True
    assert verified["candidate_sha256"] == sha256_hex(raw_payload)

    listed = next(
        s for s in svc.list_snapshots("tenant-a", cat["id"]) if s["id"] == snap1["id"]
    )
    assert listed["restore_verified"] is True


def test_idempotency_replay_and_payload_mismatch(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)

    first = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="idem_tbl",
        shard_count=8,
        backup_endpoint="https://backups.example.com/idem",
        idempotency_key="idem-key-1",
    )
    replay = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="idem_tbl",
        shard_count=8,
        backup_endpoint="https://backups.example.com/idem",
        idempotency_key="idem-key-1",
    )
    assert replay == first

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_catalog(
            "tenant-a",
            "actor-1",
            table_name="idem_tbl",
            shard_count=16,
            backup_endpoint="https://backups.example.com/idem",
            idempotency_key="idem-key-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"


def test_optimistic_lock_cross_tenant_and_cascading_delete(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    cat = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="orders",
        backup_endpoint="https://backups.example.com/orders",
    )
    snap = svc.create_backup_snapshot(
        "tenant-a",
        "actor-1",
        cat["id"],
        partition_key="2026-12",
        payload_bytes_b64=base64.b64encode(b"orders-data").decode("ascii"),
    )

    # Cross-tenant isolation
    assert svc.list_catalogs("tenant-b") == []
    assert svc.list_snapshots("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_catalog("tenant-b", cat["id"])
    with pytest.raises(ResourceNotFoundError):
        svc.update_catalog(
            "tenant-b", "actor-b", cat["id"], expected_version=1, retention_days=60
        )
    with pytest.raises(ResourceNotFoundError):
        svc.delete_catalog("tenant-b", "actor-b", cat["id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        svc.verify_restore_drill(
            "tenant-b",
            "actor-b",
            snap["id"],
            candidate_payload_b64=base64.b64encode(b"orders-data").decode("ascii"),
        )

    # Optimistic lock conflict on update
    svc.update_catalog(
        "tenant-a", "actor-1", cat["id"], expected_version=1, retention_days=120
    )
    with pytest.raises(OptimisticLockError) as lock_exc:
        svc.update_catalog(
            "tenant-a", "actor-1", cat["id"], expected_version=1, retention_days=240
        )
    assert lock_exc.value.current_version == 2

    # Optimistic lock conflict on delete
    with pytest.raises(OptimisticLockError):
        svc.delete_catalog("tenant-a", "actor-1", cat["id"], expected_version=1)

    # Valid delete cascades to snapshots
    deleted = svc.delete_catalog("tenant-a", "actor-1", cat["id"], expected_version=2)
    assert deleted["deleted"] is True
    assert deleted["deleted_snapshots"] == 1
    assert svc.list_catalogs("tenant-a") == []
    assert svc.list_snapshots("tenant-a", cat["id"]) == []


def test_rate_limiter_and_circuit_breaker(tmp_path: Path) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=2.0, refill_per_second=0.5, clock=lambda: now[0]
    )
    svc_rl, _, _ = _make_service(tmp_path / "rl", rate_limiter=limiter)
    svc_rl.list_catalogs("tenant-a")
    svc_rl.list_catalogs("tenant-a")
    with pytest.raises(RateLimitExceededError):
        svc_rl.list_catalogs("tenant-a")

    cb_now = [200.0]
    cb = TenantCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_duration_seconds=30.0,
        clock=lambda: cb_now[0],
    )
    svc_cb, _, _ = _make_service(tmp_path / "cb", circuit_breaker=cb)
    for _ in range(4):
        assert svc_cb.record_upstream_failure("tenant-a") is False
    assert svc_cb.record_upstream_failure("tenant-a") is True

    with pytest.raises(CircuitOpenError):
        svc_cb.list_catalogs("tenant-a")

    # Other tenant remains unaffected
    assert svc_cb.list_catalogs("tenant-b") == []

    # After 30s open window expires, requests proceed
    cb_now[0] = 231.0
    assert svc_cb.list_catalogs("tenant-a") == []


def test_usage_ledger_and_cloudevents_outbox(tmp_path: Path) -> None:
    svc, _, shared = _make_service(tmp_path)
    cat = svc.create_catalog(
        "tenant-a",
        "actor-1",
        table_name="audit_tbl",
        backup_endpoint="https://backups.example.com/audit",
    )
    payload_b64 = base64.b64encode(b"audit-bytes").decode("ascii")
    snap = svc.create_backup_snapshot(
        "tenant-a",
        "actor-1",
        cat["id"],
        partition_key="2026-12",
        payload_bytes_b64=payload_b64,
    )
    svc.verify_restore_drill(
        "tenant-a",
        "actor-1",
        snap["id"],
        candidate_payload_b64=payload_b64,
    )

    usage = shared.list_usage(tenant_id="tenant-a", feature_code="R13-F17")
    ops = {entry["operation"] for entry in usage}
    assert {"create_catalog", "create_backup_snapshot", "verify_restore_drill"} <= ops

    events = shared.list_cloudevents(tenant_id="tenant-a", event_type=F17_EVENT_TYPE)
    assert len(events) == 3
    for evt in events:
        assert evt["specversion"] == "1.0"
        assert evt["type"] == F17_EVENT_TYPE
        assert len(evt["signature_hmac"]) == 64


def test_snapshot_and_candidate_check_rollback_atomic(tmp_path):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor

    svc, db, shared = _make_service(tmp_path)
    cat = svc.create_catalog(
        "tenant",
        "actor",
        table_name="fixture",
        backup_endpoint="https://example.com/backup",
    )
    payload = base64.b64encode(b"fixture").decode()
    args = dict(
        partition_key="fixture", payload_bytes_b64=payload, idempotency_key="once"
    )
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        svc.create_backup_snapshot("tenant", "actor", cat["id"], **args)
    assert svc.list_snapshots("tenant") == []
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER stop_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        snapshots = list(
            pool.map(
                lambda _: svc.create_backup_snapshot(
                    "tenant", "actor", cat["id"], **args
                ),
                range(2),
            )
        )
    assert snapshots[0] == snapshots[1]
    sid = snapshots[0]["id"]
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        svc.verify_restore_drill("tenant", "actor", sid, candidate_payload_b64=payload)
    assert not svc.list_snapshots("tenant")[0]["restore_verified"]
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER stop_event")
    result = svc.verify_restore_drill(
        "tenant", "actor", sid, candidate_payload_b64=payload
    )
    assert result["verification_mode"] == "candidate_checksum_only"
    assert svc.verify_restore_drill(
        "tenant", "actor", sid, candidate_payload_b64=payload
    )["restore_verified"]
    assert (
        len(
            [
                x
                for x in shared.list_usage(tenant_id="tenant")
                if x["operation"] == "verify_restore_drill"
            ]
        )
        == 1
    )


def test_paused_catalog_cannot_create_new_snapshot(tmp_path):
    svc, _, _ = _make_service(tmp_path)
    cat = svc.create_catalog(
        "tenant",
        "actor",
        table_name="fixture",
        backup_endpoint="https://example.com/backup",
    )
    svc.update_catalog(
        "tenant", "actor", cat["id"], expected_version=1, status="paused"
    )
    with pytest.raises(DomainValidationError, match="must be active"):
        svc.create_backup_snapshot(
            "tenant",
            "actor",
            cat["id"],
            partition_key="fixture",
            payload_bytes_b64=base64.b64encode(b"fixture").decode(),
        )
    assert svc.list_snapshots("tenant") == []


def test_catalog_changes_rollback_with_outbox(tmp_path):
    import sqlite3
    from contextlib import closing

    svc, db, _ = _make_service(tmp_path)

    def block():
        with closing(db.connect()) as conn, conn:
            conn.execute(
                "CREATE TRIGGER stop_catalog_event BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture failure'); END"
            )

    def unblock():
        with closing(db.connect()) as conn, conn:
            conn.execute("DROP TRIGGER stop_catalog_event")

    args = dict(
        table_name="fixture",
        backup_endpoint="https://example.com/backup",
        idempotency_key="once",
    )
    block()
    with pytest.raises(sqlite3.IntegrityError):
        svc.create_catalog("tenant", "actor", **args)
    assert svc.list_catalogs("tenant") == []
    unblock()
    cat = svc.create_catalog("tenant", "actor", **args)
    block()
    with pytest.raises(sqlite3.IntegrityError):
        svc.update_catalog(
            "tenant", "actor", cat["id"], expected_version=1, status="paused"
        )
    assert svc.get_catalog("tenant", cat["id"])["status"] == "active"
    with pytest.raises(sqlite3.IntegrityError):
        svc.delete_catalog("tenant", "actor", cat["id"], expected_version=1)
    assert svc.get_catalog("tenant", cat["id"])["version"] == 1
    unblock()
