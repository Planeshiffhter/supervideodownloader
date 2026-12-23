"""Comprehensive pytest suite for Batch 10 R13-F09 (R22 Authzed ReBAC & Tenant Isolation)."""

from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from pathlib import Path

import pytest

from core.prod_batch10.f09_r22_rebac_isolation import (
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    R22RebacIsolationService,
)
from core.prod_batch10.repositories import (
    AdaptiveTenantRateLimiter,
    Batch10SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
)


def _make_service(
    tmp_path: Path,
    *,
    rate_limiter: AdaptiveTenantRateLimiter | None = None,
    circuit_breaker: SlidingWindowCircuitBreaker | None = None,
) -> tuple[Batch10SqliteDatabase, R22RebacIsolationService]:
    db = Batch10SqliteDatabase(
        tmp_path / "batch10_f09.sqlite3",
        signing_secret="test-signing-secret-f09",
        encryption_key="test-encryption-key-f09",
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return db, R22RebacIsolationService(db)


def test_crud_idempotency_cloudevents_and_usage(tmp_path: Path) -> None:
    db, service = _make_service(tmp_path)

    status, created = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="media_assets",
        fail_closed=True,
        idempotency_key="idem-policy-1",
    )
    assert status == 201
    assert created["id"].startswith("pol_")
    assert created["zed_token"] == 1
    assert created["version"] == 1
    assert created["fail_closed"] is True
    assert created["namespace"] == "media_assets"

    replay_status, replayed = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="media_assets",
        fail_closed=True,
        idempotency_key="idem-policy-1",
    )
    assert replay_status == 201
    assert replayed["id"] == created["id"]
    assert replayed["zed_token"] == created["zed_token"]

    with pytest.raises(DomainValidationError) as exc_info:
        service.create_policy(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            namespace="other_namespace",
            fail_closed=True,
            idempotency_key="idem-policy-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    listed = service.list_policies(tenant_id="tenant-alpha")
    assert len(listed) == 1
    assert listed[0]["id"] == created["id"]

    fetched = service.get_policy(tenant_id="tenant-alpha", policy_id=created["id"])
    assert fetched["id"] == created["id"]
    assert fetched["tuples"] == []

    with db.connect() as conn:
        events = conn.execute(
            "SELECT event_type FROM svd_b10_cloudevents_outbox WHERE tenant_id = ?",
            ("tenant-alpha",),
        ).fetchall()
        usage = conn.execute(
            "SELECT feature_id, operation FROM svd_b10_usage_ledger WHERE tenant_id = ?",
            ("tenant-alpha",),
        ).fetchall()
    assert [e["event_type"] for e in events] == [CLOUDEVENT_TYPE]
    assert [(u["feature_id"], u["operation"]) for u in usage] == [
        (FEATURE_ID, "create_policy")
    ]


def test_tuple_write_monotonic_zed_token_and_upsert(tmp_path: Path) -> None:
    _, service = _make_service(tmp_path)
    _, policy = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="downloads",
    )

    first = service.write_tuple(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
        expected_version=1,
        object_ref="video:vid-100",
        relation="viewer",
        subject_ref="user:alice",
    )
    assert first["zed_token"] == 2
    assert first["version"] == 2
    assert first["active"] is True

    second = service.write_tuple(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
        expected_version=2,
        object_ref="video:vid-100",
        relation="viewer",
        subject_ref="user:alice",
    )
    assert second["zed_token"] == 3
    assert second["version"] == 3
    assert second["tuple_id"] == first["tuple_id"]

    fetched = service.get_policy(tenant_id="tenant-alpha", policy_id=policy["id"])
    assert fetched["zed_token"] == 3
    assert fetched["version"] == 3
    assert len(fetched["tuples"]) == 1


def test_check_permission_fail_closed_allow_and_stale_zed_token(tmp_path: Path) -> None:
    _, service = _make_service(tmp_path)
    _, policy = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="downloads",
        fail_closed=True,
    )

    denied = service.check_permission(
        tenant_id="tenant-alpha",
        policy_id=policy["id"],
        object_ref="video:vid-42",
        relation="editor",
        subject_ref="user:bob",
        min_zed_token=1,
    )
    assert denied == {"allowed": False, "zed_token": 1, "fail_closed": True}

    service.write_tuple(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
        expected_version=1,
        object_ref="video:vid-42",
        relation="editor",
        subject_ref="user:bob",
    )

    allowed = service.check_permission(
        tenant_id="tenant-alpha",
        policy_id=policy["id"],
        object_ref="video:vid-42",
        relation="editor",
        subject_ref="user:bob",
        min_zed_token=2,
    )
    assert allowed == {"allowed": True, "zed_token": 2, "fail_closed": True}

    with pytest.raises(DomainValidationError) as exc_info:
        service.check_permission(
            tenant_id="tenant-alpha",
            policy_id=policy["id"],
            object_ref="video:vid-42",
            relation="editor",
            subject_ref="user:bob",
            min_zed_token=99,
        )
    assert exc_info.value.code == "STALE_ZED_TOKEN"


def test_optimistic_lock_conflict_409(tmp_path: Path) -> None:
    _, service = _make_service(tmp_path)
    _, policy = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="downloads",
    )
    service.write_tuple(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
        expected_version=1,
        object_ref="video:v1",
        relation="owner",
        subject_ref="user:alice",
    )

    with pytest.raises(OptimisticLockError) as exc_info:
        service.write_tuple(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            policy_id=policy["id"],
            expected_version=1,
            object_ref="video:v2",
            relation="owner",
            subject_ref="user:bob",
        )
    assert exc_info.value.code == "OPTIMISTIC_LOCK_CONFLICT"
    assert exc_info.value.current_version == 2


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    _, service = _make_service(tmp_path)
    _, policy = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="vault",
    )
    service.write_tuple(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
        expected_version=1,
        object_ref="bucket:b1",
        relation="admin",
        subject_ref="user:alpha",
    )

    assert service.list_policies(tenant_id="tenant-beta") == []

    with pytest.raises(ResourceNotFoundError):
        service.get_policy(tenant_id="tenant-beta", policy_id=policy["id"])

    with pytest.raises(ResourceNotFoundError):
        service.write_tuple(
            tenant_id="tenant-beta",
            actor_id="user:eve",
            policy_id=policy["id"],
            expected_version=2,
            object_ref="bucket:b1",
            relation="admin",
            subject_ref="user:eve",
        )

    with pytest.raises(ResourceNotFoundError):
        service.check_permission(
            tenant_id="tenant-beta",
            policy_id=policy["id"],
            object_ref="bucket:b1",
            relation="admin",
            subject_ref="user:alpha",
        )

    with pytest.raises(ResourceNotFoundError):
        service.delete_policy(
            tenant_id="tenant-beta",
            actor_id="user:eve",
            policy_id=policy["id"],
        )


def test_validation_errors(tmp_path: Path) -> None:
    _, service = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        service.create_policy(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            namespace="   ",
        )

    _, policy = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="downloads",
    )
    with pytest.raises(DomainValidationError) as obj_exc:
        service.write_tuple(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            policy_id=policy["id"],
            expected_version=1,
            object_ref="missing-colon",
            relation="viewer",
            subject_ref="user:alice",
        )
    assert obj_exc.value.code == "INVALID_REF_FORMAT"

    with pytest.raises(DomainValidationError) as subj_exc:
        service.write_tuple(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            policy_id=policy["id"],
            expected_version=1,
            object_ref="video:v1",
            relation="viewer",
            subject_ref="user:",
        )
    assert subj_exc.value.code == "INVALID_REF_FORMAT"

    with pytest.raises(DomainValidationError):
        service.write_tuple(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            policy_id=policy["id"],
            expected_version=1,
            object_ref="video:v1",
            relation="",
            subject_ref="user:alice",
        )


def test_cascading_delete(tmp_path: Path) -> None:
    db, service = _make_service(tmp_path)
    _, policy = service.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        namespace="downloads",
    )
    service.write_tuple(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
        expected_version=1,
        object_ref="video:v1",
        relation="viewer",
        subject_ref="user:alice",
    )

    deleted = service.delete_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy["id"],
    )
    assert deleted == {"deleted": True, "id": policy["id"]}

    with db.connect() as conn:
        tuple_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b10_f09_rebac_tuples WHERE policy_id = ?",
            (policy["id"],),
        ).fetchone()["cnt"]
    assert tuple_count == 0

    with pytest.raises(ResourceNotFoundError):
        service.get_policy(tenant_id="tenant-alpha", policy_id=policy["id"])


def test_rate_limiter_and_circuit_breaker(tmp_path: Path) -> None:
    limiter = AdaptiveTenantRateLimiter(capacity=1.0, refill_per_sec=0.01)
    _, limited_service = _make_service(tmp_path / "rl", rate_limiter=limiter)
    limited_service.list_policies(tenant_id="tenant-alpha")
    with pytest.raises(RateLimitExceededError):
        limited_service.list_policies(tenant_id="tenant-alpha")

    breaker = SlidingWindowCircuitBreaker(failure_threshold=1, cooldown_seconds=60.0)
    breaker.record_failure("tenant-alpha")
    _, breaker_service = _make_service(tmp_path / "cb", circuit_breaker=breaker)
    with pytest.raises(CircuitOpenError):
        breaker_service.list_policies(tenant_id="tenant-alpha")


def test_permission_and_revision_share_a_read_snapshot(tmp_path, monkeypatch):
    db, service = _make_service(tmp_path)
    tenant = "tenant-snapshot"
    _, policy = service.create_policy(
        tenant_id=tenant, actor_id="user:owner", namespace="downloads"
    )
    args = {
        "tenant_id": tenant,
        "policy_id": policy["id"],
        "object_ref": "video:fixture",
        "relation": "viewer",
        "subject_ref": "user:viewer",
    }
    read_ready, writer_done = Event(), Event()
    original_connect = db.connect

    def trace(sql):
        if sql.strip().startswith("SELECT tuple_id FROM svd_b10_f09_rebac_tuples"):
            read_ready.set()
            writer_done.wait(timeout=5)

    def connect():
        connection = original_connect()
        connection.set_trace_callback(trace)
        return connection

    monkeypatch.setattr(db, "connect", connect)
    with ThreadPoolExecutor(max_workers=1) as task:
        pending = task.submit(service.check_permission, **args)
        assert read_ready.wait(timeout=5)
        try:
            service.write_tuple(**args, actor_id="user:owner", expected_version=1)
        finally:
            writer_done.set()
        decision = pending.result(timeout=5)
    assert (decision["allowed"], decision["zed_token"]) == (False, 1)
    updated = service.check_permission(**args, min_zed_token=2)
    assert (updated["allowed"], updated["zed_token"]) == (True, 2)
    for token in (True, 1.5, "2"):
        with pytest.raises(DomainValidationError, match="non-negative integer"):
            service.check_permission(**args, min_zed_token=token)


def test_relationship_mutations_roll_back_audit_and_revoke(tmp_path):
    import sqlite3
    from contextlib import closing

    db, svc = _make_service(tmp_path)
    create = dict(
        tenant_id="tenant",
        actor_id="user:admin",
        namespace="fixture",
        idempotency_key="same",
    )
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER reject_f09_event BEFORE INSERT ON svd_b10_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT,'fixture outage'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        svc.create_policy(**create)
    assert svc.list_policies(tenant_id="tenant") == []
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b10_idempotency_keys").fetchone()[0]
            == 0
        )
        assert (
            conn.execute("SELECT count(*) FROM svd_b10_usage_ledger").fetchone()[0] == 0
        )
        conn.execute("DROP TRIGGER reject_f09_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = list(pool.map(lambda _: svc.create_policy(**create), range(2)))
    assert a == b
    with pytest.raises(DomainValidationError):
        svc.create_policy(**(create | {"actor_id": "user:other"}))
    policy = a[1]
    fields = dict(
        tenant_id="tenant",
        policy_id=policy["id"],
        object_ref="video:fixture",
        relation="viewer",
        subject_ref="user:alice",
    )
    actor = {"actor_id": "user:admin"}
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER reject_f09_event BEFORE INSERT ON svd_b10_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT,'fixture outage'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        svc.write_tuple(**fields, **actor, expected_version=1)
    assert svc.check_permission(**fields)["allowed"] is False
    assert svc.get_policy(tenant_id="tenant", policy_id=policy["id"])["version"] == 1
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER reject_f09_event")
    assert svc.write_tuple(**fields, **actor, expected_version=1)["active"] is True
    assert svc.check_permission(**fields)["allowed"] is True
    revoked = svc.write_tuple(**fields, **actor, expected_version=2, active=False)
    assert revoked["active"] is False and revoked["version"] == 3
    assert svc.check_permission(**fields, min_zed_token=3) == {
        "allowed": False,
        "zed_token": 3,
        "fail_closed": True,
    }
    with pytest.raises(OptimisticLockError):
        svc.write_tuple(**fields, **actor, expected_version=2)
    svc.delete_policy(tenant_id="tenant", actor_id="user:admin", policy_id=policy["id"])
    with pytest.raises(ResourceNotFoundError):
        svc.create_policy(**create)
