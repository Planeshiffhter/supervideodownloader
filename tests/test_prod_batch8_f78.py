"""Comprehensive pytest suite for R13-F78 Multi-Cloud Migration Orchestrator."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch8.f78_multicloud_migration import (
    FEATURE_ID,
    MultiCloudMigrationService,
)
from core.prod_batch8.repositories import (
    AdaptiveTenantRateLimiter,
    Batch8SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


@pytest.fixture()
def db(tmp_path: Path) -> Batch8SqliteDatabase:
    return Batch8SqliteDatabase(
        tmp_path / "batch8_f78.db",
        signing_secret="test-signing-secret-f78",
        encryption_key="test-encryption-key-f78",
    )


@pytest.fixture()
def service(db: Batch8SqliteDatabase) -> MultiCloudMigrationService:
    return MultiCloudMigrationService(db)


def _create_default(
    service: MultiCloudMigrationService,
    *,
    tenant_id: str = "tenant-alpha",
    actor_id: str = "actor-1",
    migration_name: str = "s3-to-r2-archive",
    source_provider: str = "s3",
    source_uri: str = "s3://src-bucket/archive/",
    dest_provider: str = "r2",
    dest_uri: str = "r2://dst-bucket/archive/",
    total_tb: float = 250.0,
    target_tb_per_day: float = 120.0,
    cutover_window_utc: str = "2026-12-20T02:00:00Z/2026-12-20T04:00:00Z",
    objects: list[dict] | None = None,
    idempotency_key: str | None = None,
) -> tuple[int, dict]:
    return service.create_migration(
        tenant_id=tenant_id,
        actor_id=actor_id,
        migration_name=migration_name,
        source_provider=source_provider,
        source_uri=source_uri,
        dest_provider=dest_provider,
        dest_uri=dest_uri,
        total_tb=total_tb,
        target_tb_per_day=target_tb_per_day,
        cutover_window_utc=cutover_window_utc,
        objects=objects,
        idempotency_key=idempotency_key,
    )


def test_crud_lifecycle_and_verified_count(service: MultiCloudMigrationService) -> None:
    status, created = _create_default(
        service,
        objects=[
            {
                "object_key": "renders/shot01.exr",
                "size_bytes": 1024,
                "source_sha256": SHA_A,
            },
            {
                "object_key": "renders/shot02.exr",
                "size_bytes": 2048,
                "source_sha256": SHA_B,
            },
        ],
    )
    assert status == 201
    assert created["state"] == "planned"
    assert created["version"] == 1
    assert created["adaptive_pool_size"] == 32
    assert created["throttle_events"] == 0
    assert created["verified_count"] == 0
    assert len(created["objects"]) == 2
    assert len(created["manifest_hash_sha256"]) == 64

    mig_id = created["migration_id"]
    listed = service.list_migrations(tenant_id="tenant-alpha")
    assert len(listed) == 1
    assert listed[0]["migration_id"] == mig_id

    fetched = service.get_migration(tenant_id="tenant-alpha", migration_id=mig_id)
    assert fetched["migration_id"] == mig_id
    assert len(fetched["objects"]) == 2
    assert fetched["verified_count"] == 0


@pytest.mark.parametrize(
    ("src_provider", "dst_provider"),
    [("aws", "gcp"), ("s3", "oracle"), ("", "r2"), ("gcs", "azure")],
)
def test_invalid_provider_rejected(
    service: MultiCloudMigrationService,
    src_provider: str,
    dst_provider: str,
) -> None:
    with pytest.raises(DomainValidationError) as exc_info:
        _create_default(
            service,
            source_provider=src_provider,
            dest_provider=dst_provider,
        )
    assert exc_info.value.code == "INVALID_PROVIDER"


def test_identical_source_and_dest_uri_rejected(
    service: MultiCloudMigrationService,
) -> None:
    with pytest.raises(DomainValidationError) as exc_info:
        _create_default(
            service,
            source_provider="s3",
            dest_provider="s3",
            source_uri="s3://same-bucket/data/",
            dest_uri="s3://same-bucket/data/",
        )
    assert exc_info.value.code == "IDENTICAL_ENDPOINTS"


def test_throughput_total_tb_and_cutover_validation(
    service: MultiCloudMigrationService,
) -> None:
    with pytest.raises(DomainValidationError) as exc_tb:
        _create_default(service, total_tb=0.0)
    assert exc_tb.value.code == "INVALID_TOTAL_TB"

    with pytest.raises(DomainValidationError) as exc_tp:
        _create_default(service, target_tb_per_day=99.9)
    assert exc_tp.value.code == "THROUGHPUT_TARGET_TOO_LOW"

    with pytest.raises(DomainValidationError) as exc_cw:
        _create_default(service, cutover_window_utc="   ")
    assert exc_cw.value.code == "INVALID_FIELD"


def test_valid_state_machine_progression_and_pause_resume(
    service: MultiCloudMigrationService,
) -> None:
    _, created = _create_default(service)
    mig_id = created["migration_id"]
    version = created["version"]

    path = [
        ("preflight", None),
        ("syncing", None),
        ("paused", None),
        ("syncing", None),
        ("verifying", None),
        ("cutover_ready", "2026-12-21T03:00:00Z/2026-12-21T05:00:00Z"),
        ("completed", None),
    ]
    for target_state, cutover in path:
        updated = service.transition_migration(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=version,
            target_state=target_state,
            cutover_window_utc=cutover,
        )
        assert updated["state"] == target_state
        version += 1
        assert updated["version"] == version
        if cutover is not None:
            assert updated["cutover_window_utc"] == cutover


def test_invalid_state_transitions_rejected(
    service: MultiCloudMigrationService,
) -> None:
    _, created = _create_default(service)
    mig_id = created["migration_id"]

    # Skip preflight: planned -> syncing
    with pytest.raises(DomainValidationError) as exc_info:
        service.transition_migration(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=1,
            target_state="syncing",
        )
    assert exc_info.value.code == "INVALID_STATE_TRANSITION"

    # Terminal state cannot transition
    service.transition_migration(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        expected_version=1,
        target_state="failed",
    )
    with pytest.raises(DomainValidationError) as exc_terminal:
        service.transition_migration(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=2,
            target_state="preflight",
        )
    assert exc_terminal.value.code == "INVALID_STATE_TRANSITION"


def test_adaptive_pool_throttle_backoff_and_floor(
    service: MultiCloudMigrationService,
) -> None:
    _, created = _create_default(service)
    mig_id = created["migration_id"]
    version = created["version"]

    expected_pools = [16, 8, 4, 4]
    total_throttles = 0
    for idx, expected_pool in enumerate(expected_pools, start=1):
        updated = service.record_throttle_and_adapt(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=version,
            throttle_count=idx,
        )
        total_throttles += idx
        version += 1
        assert updated["adaptive_pool_size"] == expected_pool
        assert updated["throttle_events"] == total_throttles
        assert updated["version"] == version

    with pytest.raises(DomainValidationError) as exc_info:
        service.record_throttle_and_adapt(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=version,
            throttle_count=0,
        )
    assert exc_info.value.code == "INVALID_THROTTLE_COUNT"


def test_verify_object_hash_match_mismatch_upsert_and_validation(
    service: MultiCloudMigrationService,
) -> None:
    _, created = _create_default(
        service,
        objects=[
            {
                "object_key": "media/clip1.mov",
                "size_bytes": 4096,
                "source_sha256": SHA_A,
            }
        ],
    )
    mig_id = created["migration_id"]

    # Matching hash updates existing object
    res_match = service.verify_object_hash(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        object_key="media/clip1.mov",
        size_bytes=4096,
        source_sha256=SHA_A.upper(),
        dest_sha256=SHA_A,
    )
    assert res_match["verified"] is True
    assert res_match["state"] == "verified"

    # Mismatched hash inserts new object with hash_mismatch
    res_mismatch = service.verify_object_hash(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        object_key="media/clip2.mov",
        size_bytes=8192,
        source_sha256=SHA_B,
        dest_sha256=SHA_C,
    )
    assert res_mismatch["verified"] is False
    assert res_mismatch["state"] == "hash_mismatch"

    mig = service.get_migration(tenant_id="tenant-alpha", migration_id=mig_id)
    assert len(mig["objects"]) == 2
    assert mig["verified_count"] == 1

    # Invalid SHA-256 rejected
    with pytest.raises(DomainValidationError) as exc_info:
        service.verify_object_hash(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            object_key="media/clip3.mov",
            size_bytes=100,
            source_sha256="not-a-sha256",
            dest_sha256=SHA_A,
        )
    assert exc_info.value.code == "INVALID_SHA256"


def test_cross_tenant_isolation(service: MultiCloudMigrationService) -> None:
    _, created = _create_default(service, tenant_id="tenant-a")
    mig_id = created["migration_id"]

    assert service.list_migrations(tenant_id="tenant-b") == []

    with pytest.raises(ResourceNotFoundError):
        service.get_migration(tenant_id="tenant-b", migration_id=mig_id)

    with pytest.raises(ResourceNotFoundError):
        service.transition_migration(
            tenant_id="tenant-b",
            actor_id="actor-b",
            migration_id=mig_id,
            expected_version=1,
            target_state="preflight",
        )

    with pytest.raises(ResourceNotFoundError):
        service.record_throttle_and_adapt(
            tenant_id="tenant-b",
            actor_id="actor-b",
            migration_id=mig_id,
            expected_version=1,
        )

    with pytest.raises(ResourceNotFoundError):
        service.verify_object_hash(
            tenant_id="tenant-b",
            actor_id="actor-b",
            migration_id=mig_id,
            object_key="x",
            size_bytes=1,
            source_sha256=SHA_A,
            dest_sha256=SHA_A,
        )

    with pytest.raises(ResourceNotFoundError):
        service.delete_migration(
            tenant_id="tenant-b",
            actor_id="actor-b",
            migration_id=mig_id,
        )


def test_idempotency_deduplication_and_conflict(
    service: MultiCloudMigrationService,
) -> None:
    status1, first = _create_default(service, idempotency_key="idem-f78-001")
    status2, second = _create_default(service, idempotency_key="idem-f78-001")
    assert status1 == 201
    assert status2 == 201
    assert first["migration_id"] == second["migration_id"]

    with pytest.raises(DomainValidationError) as exc_info:
        _create_default(
            service,
            total_tb=999.0,
            idempotency_key="idem-f78-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_conflicts(service: MultiCloudMigrationService) -> None:
    _, created = _create_default(service)
    mig_id = created["migration_id"]

    service.transition_migration(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        expected_version=1,
        target_state="preflight",
    )

    with pytest.raises(OptimisticLockError) as exc_t:
        service.transition_migration(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=1,
            target_state="syncing",
        )
    assert exc_t.value.current_version == 2

    with pytest.raises(OptimisticLockError) as exc_th:
        service.record_throttle_and_adapt(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            migration_id=mig_id,
            expected_version=1,
        )
    assert exc_th.value.current_version == 2


def test_cascading_delete_and_audit_ledgers(
    db: Batch8SqliteDatabase,
    service: MultiCloudMigrationService,
) -> None:
    _, created = _create_default(
        service,
        objects=[
            {
                "object_key": "obj/1.bin",
                "size_bytes": 512,
                "source_sha256": SHA_A,
            },
            {
                "object_key": "obj/2.bin",
                "size_bytes": 1024,
                "source_sha256": SHA_B,
            },
        ],
    )
    mig_id = created["migration_id"]

    service.verify_object_hash(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        object_key="obj/1.bin",
        size_bytes=512,
        source_sha256=SHA_A,
        dest_sha256=SHA_A,
    )
    service.record_throttle_and_adapt(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        expected_version=1,
    )
    service.transition_migration(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
        expected_version=2,
        target_state="preflight",
    )

    deleted = service.delete_migration(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        migration_id=mig_id,
    )
    assert deleted["deleted"] is True
    assert deleted["cascaded_objects"] == 2

    with db.connect() as conn:
        mig_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b8_f78_migrations WHERE migration_id = ?",
            (mig_id,),
        ).fetchone()[0]
        obj_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b8_f78_migration_objects WHERE migration_id = ?",
            (mig_id,),
        ).fetchone()[0]
        usage_rows = conn.execute(
            "SELECT operation FROM svd_b8_usage_ledger WHERE feature_id = ? AND resource_id = ?",
            (FEATURE_ID, mig_id),
        ).fetchall()
        ce_rows = conn.execute(
            "SELECT specversion, event_type, signature_hmac FROM svd_b8_cloudevents_outbox WHERE tenant_id = ?",
            ("tenant-alpha",),
        ).fetchall()

    assert mig_count == 0
    assert obj_count == 0
    assert {r["operation"] for r in usage_rows} == {
        "migration.create",
        "migration.verify_object_hash",
        "migration.throttle_adapt",
        "migration.transition",
        "migration.delete",
    }
    assert len(ce_rows) == 5
    assert all(r["specversion"] == "1.0" and r["signature_hmac"] for r in ce_rows)


def test_rate_limiter_and_circuit_breaker(tmp_path: Path) -> None:
    limiter = AdaptiveTenantRateLimiter(capacity=1.0, refill_per_sec=0.01)
    limited_db = Batch8SqliteDatabase(
        tmp_path / "rate_limit.db",
        signing_secret="s",
        encryption_key="k",
        rate_limiter=limiter,
    )
    limited_svc = MultiCloudMigrationService(limited_db)
    limited_svc.list_migrations(tenant_id="tenant-rl")
    with pytest.raises(RateLimitExceededError):
        limited_svc.list_migrations(tenant_id="tenant-rl")

    breaker = SlidingWindowCircuitBreaker(failure_threshold=2, cooldown_seconds=60.0)
    cb_db = Batch8SqliteDatabase(
        tmp_path / "circuit.db",
        signing_secret="s",
        encryption_key="k",
        circuit_breaker=breaker,
    )
    cb_svc = MultiCloudMigrationService(cb_db)
    breaker.record_failure("tenant-cb")
    breaker.record_failure("tenant-cb")
    with pytest.raises(CircuitOpenError):
        cb_svc.list_migrations(tenant_id="tenant-cb")
