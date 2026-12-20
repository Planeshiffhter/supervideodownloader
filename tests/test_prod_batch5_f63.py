"""Unit tests for R13-F63 (R22 ReBAC Multi-Tenant Governance)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch5.f63_rebac_governance import RebacGovernanceService
from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
)


@pytest.fixture
def rebac_env(tmp_path: Path) -> tuple[Batch5SqliteDatabase, RebacGovernanceService]:
    db = Batch5SqliteDatabase(
        tmp_path / "b5_f63.sqlite3",
        signing_secret="test-signing-secret-f63",
        encryption_key="test-encryption-key-f63",
    )
    return db, RebacGovernanceService(db)


def test_policy_crud_idempotency_and_optimistic_locking(
    rebac_env: tuple[Batch5SqliteDatabase, RebacGovernanceService],
) -> None:
    db, svc = rebac_env

    status, created = svc.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        name="Primary Governance",
        oidc_issuer="https://auth.example.com",
        fail_closed_timeout_ms=25,
        compliance_profile="SOC2_ISO27001",
        idempotency_key="idem-create-1",
    )
    assert status == 201
    assert created["tenant_id"] == "tenant-alpha"
    assert created["owner_actor_id"] == "user:admin"
    assert created["status"] == "active"
    assert created["version"] == 1
    assert created["tuple_count"] == 0

    # Idempotent replay returns identical response.
    replay_status, replay = svc.create_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        name="Primary Governance",
        oidc_issuer="https://auth.example.com",
        fail_closed_timeout_ms=25,
        compliance_profile="SOC2_ISO27001",
        idempotency_key="idem-create-1",
    )
    assert replay_status == 201
    assert replay == created

    # Idempotency conflict with different payload raises IDEMPOTENCY_CONFLICT.
    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_policy(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            name="Different Policy Name",
            oidc_issuer="https://auth.example.com",
            fail_closed_timeout_ms=25,
            compliance_profile="SOC2_ISO27001",
            idempotency_key="idem-create-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    policy_id = created["policy_id"]
    listed = svc.list_policies(tenant_id="tenant-alpha")
    assert len(listed) == 1
    assert listed[0]["policy_id"] == policy_id

    fetched = svc.get_policy(tenant_id="tenant-alpha", policy_id=policy_id)
    assert fetched["name"] == "Primary Governance"

    # Update with correct version succeeds.
    updated = svc.update_policy(
        tenant_id="tenant-alpha",
        actor_id="user:admin",
        policy_id=policy_id,
        expected_version=1,
        name="Updated Governance",
        fail_closed_timeout_ms=50,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "Updated Governance"
    assert updated["fail_closed_timeout_ms"] == 50
    assert updated["status"] == "paused"

    # Stale expected_version triggers OptimisticLockError (409).
    with pytest.raises(OptimisticLockError) as lock_exc:
        svc.update_policy(
            tenant_id="tenant-alpha",
            actor_id="user:admin",
            policy_id=policy_id,
            expected_version=1,
            name="Stale Update",
        )
    assert lock_exc.value.current_version == 2

    events = db.list_cloudevents(
        tenant_id="tenant-alpha", event_type="svd.r13_f63.policy.created"
    )
    assert len(events) == 1
    usage = db.list_usage(tenant_id="tenant-alpha", feature_id="R13-F63")
    assert len(usage) >= 2


def test_tenant_isolation_and_cascading_delete(
    rebac_env: tuple[Batch5SqliteDatabase, RebacGovernanceService],
) -> None:
    db, svc = rebac_env

    _, created = svc.create_policy(
        tenant_id="tenant-a",
        actor_id="user:owner-a",
        name="Tenant A Policy",
        oidc_issuer="https://idp.example.org",
    )
    policy_id = created["policy_id"]

    # Tenant B cannot read, list, update, or delete Tenant A's policy.
    assert svc.list_policies(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_policy(tenant_id="tenant-b", policy_id=policy_id)
    with pytest.raises(ResourceNotFoundError):
        svc.update_policy(
            tenant_id="tenant-b",
            actor_id="user:evil",
            policy_id=policy_id,
            expected_version=1,
            name="Hijacked",
        )
    with pytest.raises(ResourceNotFoundError):
        svc.delete_policy(
            tenant_id="tenant-b",
            actor_id="user:evil",
            policy_id=policy_id,
            expected_version=1,
        )

    # Add tuple under Tenant A, then verify cascading delete removes it.
    svc.add_tuple(
        tenant_id="tenant-a",
        actor_id="user:owner-a",
        policy_id=policy_id,
        subject="user:alice",
        relation="pull",
        object_ref="bucket:prod",
    )
    assert svc.get_policy(tenant_id="tenant-a", policy_id=policy_id)["tuple_count"] == 1

    deleted = svc.delete_policy(
        tenant_id="tenant-a",
        actor_id="user:owner-a",
        policy_id=policy_id,
        expected_version=1,
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_tuples"] == 1

    with pytest.raises(ResourceNotFoundError):
        svc.get_policy(tenant_id="tenant-a", policy_id=policy_id)

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b5_rebac_tuples WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()
    assert remaining["cnt"] == 0

    del_events = db.list_cloudevents(
        tenant_id="tenant-a", event_type="svd.r13_f63.policy.deleted"
    )
    assert len(del_events) == 1


def test_direct_transitive_member_and_relation_hierarchy(
    rebac_env: tuple[Batch5SqliteDatabase, RebacGovernanceService],
) -> None:
    db, svc = rebac_env

    _, policy = svc.create_policy(
        tenant_id="tenant-ml",
        actor_id="user:lead",
        name="ML ReBAC",
        oidc_issuer="https://accounts.example.com",
    )
    pid = policy["policy_id"]

    # user:alice -> group:ml -> bucket:prod#pull
    svc.add_tuple(
        tenant_id="tenant-ml",
        actor_id="user:lead",
        policy_id=pid,
        subject="user:alice",
        relation="member",
        object_ref="group:ml",
    )
    svc.add_tuple(
        tenant_id="tenant-ml",
        actor_id="user:lead",
        policy_id=pid,
        subject="group:ml",
        relation="pull",
        object_ref="bucket:prod",
    )
    # Direct owner implies pull, push, admin, viewer.
    svc.add_tuple(
        tenant_id="tenant-ml",
        actor_id="user:lead",
        policy_id=pid,
        subject="user:bob",
        relation="owner",
        object_ref="bucket:prod",
    )

    alice_pull = svc.check_access(
        tenant_id="tenant-ml",
        actor_id="user:alice",
        policy_id=pid,
        subject="user:alice",
        relation="pull",
        object_ref="bucket:prod",
    )
    assert alice_pull["allowed"] is True
    assert alice_pull["decision"] == "ALLOW"
    assert alice_pull["path"] == ["user:alice", "group:ml", "bucket:prod#pull"]

    alice_push = svc.check_access(
        tenant_id="tenant-ml",
        actor_id="user:alice",
        policy_id=pid,
        subject="user:alice",
        relation="push",
        object_ref="bucket:prod",
    )
    assert alice_push["allowed"] is False
    assert alice_push["decision"] == "DENY"
    assert alice_push["path"] == []

    bob_pull = svc.check_access(
        tenant_id="tenant-ml",
        actor_id="user:bob",
        policy_id=pid,
        subject="user:bob",
        relation="pull",
        object_ref="bucket:prod",
    )
    assert bob_pull["allowed"] is True
    assert bob_pull["decision"] == "ALLOW"
    assert bob_pull["path"] == ["user:bob", "bucket:prod#owner"]

    granted_events = db.list_cloudevents(
        tenant_id="tenant-ml", event_type="svd.r13_f63.tuple.granted"
    )
    assert len(granted_events) == 3
    checked_events = db.list_cloudevents(
        tenant_id="tenant-ml", event_type="svd.r13_f63.authz.checked"
    )
    assert len(checked_events) == 3


def test_dag_cycle_detection_blocks_member_cycle(
    rebac_env: tuple[Batch5SqliteDatabase, RebacGovernanceService],
) -> None:
    _, svc = rebac_env

    _, policy = svc.create_policy(
        tenant_id="tenant-dag",
        actor_id="user:admin",
        name="DAG Policy",
        oidc_issuer="https://sso.example.net",
    )
    pid = policy["policy_id"]

    svc.add_tuple(
        tenant_id="tenant-dag",
        actor_id="user:admin",
        policy_id=pid,
        subject="group:a",
        relation="member",
        object_ref="group:b",
    )

    with pytest.raises(DomainValidationError) as exc_info:
        svc.add_tuple(
            tenant_id="tenant-dag",
            actor_id="user:admin",
            policy_id=pid,
            subject="group:b",
            relation="member",
            object_ref="group:a",
        )
    assert exc_info.value.code == "DAG_CYCLE_DETECTED"


def test_fail_closed_r22_timeout_and_circuit_breaker(
    rebac_env: tuple[Batch5SqliteDatabase, RebacGovernanceService],
) -> None:
    _, svc = rebac_env

    _, policy = svc.create_policy(
        tenant_id="tenant-cb",
        actor_id="user:admin",
        name="Strict Timeout Policy",
        oidc_issuer="https://auth.example.org",
        fail_closed_timeout_ms=10,
    )
    pid = policy["policy_id"]

    svc.add_tuple(
        tenant_id="tenant-cb",
        actor_id="user:admin",
        policy_id=pid,
        subject="user:alice",
        relation="owner",
        object_ref="bucket:weights",
    )

    for _ in range(5):
        res = svc.check_access(
            tenant_id="tenant-cb",
            actor_id="user:alice",
            policy_id=pid,
            subject="user:alice",
            relation="pull",
            object_ref="bucket:weights",
            simulated_r22_latency_ms=25.0,
        )
        assert res["allowed"] is False
        assert res["decision"] == "DENY_FAIL_CLOSED_TIMEOUT"
        assert res["reason"] == "R22 timeout exceeded fail-closed budget"
        assert res["path"] == []

    # 6th call fails immediately because circuit breaker opened after 5 timeouts.
    with pytest.raises(CircuitOpenError):
        svc.check_access(
            tenant_id="tenant-cb",
            actor_id="user:alice",
            policy_id=pid,
            subject="user:alice",
            relation="pull",
            object_ref="bucket:weights",
            simulated_r22_latency_ms=1.0,
        )


def test_ssrf_blocking_and_validation(
    rebac_env: tuple[Batch5SqliteDatabase, RebacGovernanceService],
) -> None:
    _, svc = rebac_env

    with pytest.raises(SSRFBlockedError):
        svc.create_policy(
            tenant_id="tenant-sec",
            actor_id="user:admin",
            name="Bad Localhost Issuer",
            oidc_issuer="http://localhost:8080/oidc",
        )

    with pytest.raises(SSRFBlockedError):
        svc.create_policy(
            tenant_id="tenant-sec",
            actor_id="user:admin",
            name="Bad Private IP Issuer",
            oidc_issuer="https://10.0.0.5/oidc",
        )

    with pytest.raises(DomainValidationError) as timeout_exc:
        svc.create_policy(
            tenant_id="tenant-sec",
            actor_id="user:admin",
            name="Bad Timeout",
            oidc_issuer="https://idp.example.com",
            fail_closed_timeout_ms=2000,
        )
    assert timeout_exc.value.code == "INVALID_TIMEOUT_MS"

    with pytest.raises(DomainValidationError) as profile_exc:
        svc.create_policy(
            tenant_id="tenant-sec",
            actor_id="user:admin",
            name="Bad Profile",
            oidc_issuer="https://idp.example.com",
            compliance_profile="UNKNOWN_PROFILE",
        )
    assert profile_exc.value.code == "INVALID_COMPLIANCE_PROFILE"
