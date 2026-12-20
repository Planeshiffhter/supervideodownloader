"""Comprehensive tests for R13-F75 (Scheduled Compliance Retention Purge)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from core.prod_batch7.f75_retention_purge import (
    SUPPORTED_REGULATIONS,
    ComplianceRetentionPurgeService,
)
from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
)


def _make_service(tmp_path: Path) -> ComplianceRetentionPurgeService:
    db = Batch7SqliteDatabase(
        tmp_path / "batch7_f75.sqlite3",
        signing_secret="test-signing-secret-f75",
        encryption_key="test-encryption-key-f75",
    )
    return ComplianceRetentionPurgeService(db)


def _sha256(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def test_policy_crud_idempotency_and_optimistic_lock(tmp_path: Path) -> None:
    svc = _make_service(tmp_path)
    assert SUPPORTED_REGULATIONS == {
        "GDPR_ART17",
        "CCPA_DELETE",
        "HIPAA_RETENTION",
        "SOC2_TTL",
    }

    status_code, created = svc.create_policy(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="EU Video Retention",
        regulation="GDPR_ART17",
        default_ttl_hours=24,
        grace_period_hours=12,
        idempotency_key="idem-f75-001",
    )
    assert status_code == 201
    assert created["version"] == 1
    assert created["status"] == "active"
    policy_id = created["policy_id"]

    # Idempotent replay returns exact same payload
    replay_code, replay = svc.create_policy(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="EU Video Retention",
        regulation="GDPR_ART17",
        default_ttl_hours=24,
        grace_period_hours=12,
        idempotency_key="idem-f75-001",
    )
    assert replay_code == 201
    assert replay["policy_id"] == policy_id

    # Idempotency conflict with different payload
    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Different Policy Name",
            regulation="GDPR_ART17",
            default_ttl_hours=24,
            grace_period_hours=12,
            idempotency_key="idem-f75-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    # List & Get
    policies = svc.list_policies(tenant_id="tenant-a")
    assert len(policies) == 1
    assert svc.get_policy(tenant_id="tenant-a", policy_id=policy_id)["name"] == (
        "EU Video Retention"
    )

    # Update succeeds with matching version
    updated = svc.update_policy(
        tenant_id="tenant-a",
        actor_id="actor-1",
        policy_id=policy_id,
        expected_version=1,
        name="EU Video Retention v2",
        default_ttl_hours=48,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "EU Video Retention v2"
    assert updated["default_ttl_hours"] == 48
    assert updated["status"] == "paused"

    # Stale version raises OptimisticLockError (409)
    with pytest.raises(OptimisticLockError) as lock_exc:
        svc.update_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            policy_id=policy_id,
            expected_version=1,
            name="Should Fail",
        )
    assert lock_exc.value.current_version == 2


def test_policy_validation_errors(tmp_path: Path) -> None:
    svc = _make_service(tmp_path)

    with pytest.raises(DomainValidationError):
        svc.create_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Invalid Reg",
            regulation="UNKNOWN_LAW",
        )

    with pytest.raises(DomainValidationError):
        svc.create_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad TTL Low",
            default_ttl_hours=0,
        )

    with pytest.raises(DomainValidationError):
        svc.create_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad TTL High",
            default_ttl_hours=87601,
        )

    with pytest.raises(DomainValidationError):
        svc.create_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Grace Low",
            grace_period_hours=0,
        )

    with pytest.raises(DomainValidationError):
        svc.create_policy(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Grace High",
            grace_period_hours=721,
        )


def test_tenant_isolation_and_cascading_delete(tmp_path: Path) -> None:
    svc = _make_service(tmp_path)
    _, policy = svc.create_policy(
        tenant_id="tenant-a",
        actor_id="actor-a",
        name="Tenant A Policy",
        regulation="CCPA_DELETE",
    )
    policy_id = policy["policy_id"]

    svc.register_record(
        tenant_id="tenant-a",
        actor_id="actor-a",
        policy_id=policy_id,
        transfer_ref="xfer-cascade-1",
        data_key_sha256=_sha256("key-cascade"),
    )

    # Tenant B cannot see or mutate Tenant A's policy
    assert svc.list_policies(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_policy(tenant_id="tenant-b", policy_id=policy_id)
    with pytest.raises(ResourceNotFoundError):
        svc.delete_policy(
            tenant_id="tenant-b",
            actor_id="actor-b",
            policy_id=policy_id,
            expected_version=1,
        )

    # Delete with stale version fails
    with pytest.raises(OptimisticLockError):
        svc.delete_policy(
            tenant_id="tenant-a",
            actor_id="actor-a",
            policy_id=policy_id,
            expected_version=99,
        )

    # Delete succeeds and removes child records
    deleted = svc.delete_policy(
        tenant_id="tenant-a",
        actor_id="actor-a",
        policy_id=policy_id,
        expected_version=1,
    )
    assert deleted["status"] == "deleted"
    assert deleted["deleted_records"] == 1

    with pytest.raises(ResourceNotFoundError):
        svc.get_policy(tenant_id="tenant-a", policy_id=policy_id)

    with svc.db.connect() as conn:
        child_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b7_retention_records WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()[0]
        event_row = conn.execute(
            """
            SELECT event_type FROM svd_b7_cloudevents_outbox
            WHERE subject = ? AND event_type = 'svd.r13_f75.policy.deleted'
            """,
            (policy_id,),
        ).fetchone()
    assert child_count == 0
    assert event_row is not None


def test_register_record_rejects_invalid_sha256(tmp_path: Path) -> None:
    svc = _make_service(tmp_path)
    _, policy = svc.create_policy(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="SHA Check Policy",
        regulation="SOC2_TTL",
    )

    for bad_hash in ("not-hex", "A" * 64, "a" * 63):
        with pytest.raises(DomainValidationError):
            svc.register_record(
                tenant_id="tenant-a",
                actor_id="actor-1",
                policy_id=policy["policy_id"],
                transfer_ref="xfer-bad-hash",
                data_key_sha256=bad_hash,
            )


def test_execute_purge_erases_expired_holds_legal_and_keeps_active(
    tmp_path: Path,
) -> None:
    svc = _make_service(tmp_path)
    _, policy = svc.create_policy(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="GDPR Purge Policy",
        regulation="GDPR_ART17",
        default_ttl_hours=24,
        grace_period_hours=24,
    )
    policy_id = policy["policy_id"]

    key_expired = _sha256("expired-unlocked-key")
    key_hold = _sha256("expired-legal-hold-key")
    key_future = _sha256("future-active-key")

    # (a) Expired unlocked record
    rec_expired = svc.register_record(
        tenant_id="tenant-a",
        actor_id="actor-1",
        policy_id=policy_id,
        transfer_ref="xfer-expired",
        data_key_sha256=key_expired,
        ttl_hours=1,
        legal_hold=False,
        expired_offset_hours=2,
    )
    # (b) Expired with legal_hold=True
    rec_hold = svc.register_record(
        tenant_id="tenant-a",
        actor_id="actor-1",
        policy_id=policy_id,
        transfer_ref="xfer-hold",
        data_key_sha256=key_hold,
        ttl_hours=1,
        legal_hold=True,
        expired_offset_hours=2,
    )
    # (c) Unexpired future TTL
    rec_future = svc.register_record(
        tenant_id="tenant-a",
        actor_id="actor-1",
        policy_id=policy_id,
        transfer_ref="xfer-future",
        data_key_sha256=key_future,
        ttl_hours=72,
        legal_hold=False,
        expired_offset_hours=0,
    )

    summary = svc.execute_purge(
        tenant_id="tenant-a",
        actor_id="actor-purger",
        policy_id=policy_id,
    )
    assert summary["policy_id"] == policy_id
    assert summary["purged_count"] == 1
    assert summary["grace_queued_count"] == 1
    assert len(summary["certificates"]) == 1

    cert = summary["certificates"][0]
    assert cert["record_id"] == rec_expired["record_id"]
    expected_cert = "gdpr17v1:" + hmac_sha256_hex(
        svc.db.signing_secret,
        f"tenant-a|{policy_id}|{rec_expired['record_id']}|"
        f"xfer-expired|{summary['executed_at']}",
    )
    assert cert["erasure_cert_hmac"] == expected_cert

    with svc.db.connect() as conn:
        rows = {
            r["record_id"]: dict(r)
            for r in conn.execute(
                "SELECT * FROM svd_b7_retention_records WHERE policy_id = ?",
                (policy_id,),
            ).fetchall()
        }
        purged_event = conn.execute(
            """
            SELECT event_type FROM svd_b7_cloudevents_outbox
            WHERE subject = ? AND event_type = 'svd.r13_f75.record.purged'
            """,
            (rec_expired["record_id"],),
        ).fetchone()
        usage_rows = conn.execute(
            """
            SELECT operation FROM svd_b7_usage_ledger
            WHERE tenant_id = 'tenant-a' AND feature_id = 'R13-F75'
            """,
        ).fetchall()

    # (a) Crypto-erased with zeroed key and HMAC certificate
    a_row = rows[rec_expired["record_id"]]
    assert a_row["purge_status"] == "purged"
    assert a_row["data_key_sha256"] == "0" * 64
    assert a_row["erasure_cert_hmac"] == expected_cert
    assert a_row["purged_at"] == summary["executed_at"]

    # (b) Moved to grace_queue with key intact
    b_row = rows[rec_hold["record_id"]]
    assert b_row["purge_status"] == "grace_queue"
    assert b_row["data_key_sha256"] == key_hold
    assert b_row["erasure_cert_hmac"] is None
    assert b_row["purged_at"] is None

    # (c) Remains active with key intact
    c_row = rows[rec_future["record_id"]]
    assert c_row["purge_status"] == "active"
    assert c_row["data_key_sha256"] == key_future
    assert c_row["erasure_cert_hmac"] is None
    assert c_row["purged_at"] is None

    assert purged_event is not None
    ops = {r["operation"] for r in usage_rows}
    assert {"create_policy", "register_record", "execute_purge"}.issubset(ops)
