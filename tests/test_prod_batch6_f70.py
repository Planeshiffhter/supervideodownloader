"""Tests for R13-F70 Automated Checksum & Bit-Rot Guard (Batch 6)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch6.f70_bitrot_guard import OBJECT_LOCK_MODES, BitRotGuardService
from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
)


def _make_service(tmp_path: Path) -> tuple[Batch6SqliteDatabase, BitRotGuardService]:
    db = Batch6SqliteDatabase(
        tmp_path / "batch6_f70.sqlite",
        signing_secret="test-signing-secret-f70",
        encryption_key="test-encryption-key-f70",
    )
    return db, BitRotGuardService(db)


def test_guard_crud_idempotency_optimistic_lock_and_isolation(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    assert OBJECT_LOCK_MODES == {"COMPLIANCE", "GOVERNANCE"}

    status_code, created = svc.create_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary Archive Guard",
        object_lock_mode="COMPLIANCE",
        scrub_interval_hours=12,
        idempotency_key="idem-guard-1",
    )
    assert status_code == 201
    assert created["version"] == 1
    assert created["status"] == "active"
    assert created["total_scrubs"] == 0
    assert created["corruptions_detected"] == 0

    replay_code, replayed = svc.create_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary Archive Guard",
        object_lock_mode="COMPLIANCE",
        scrub_interval_hours=12,
        idempotency_key="idem-guard-1",
    )
    assert replay_code == 201
    assert replayed["guard_id"] == created["guard_id"]

    with pytest.raises(DomainValidationError):
        svc.create_guard(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Primary Archive Guard",
            object_lock_mode="GOVERNANCE",
            scrub_interval_hours=12,
            idempotency_key="idem-guard-1",
        )

    assert len(svc.list_guards(tenant_id="tenant-a")) == 1
    assert svc.list_guards(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_guard(tenant_id="tenant-b", guard_id=created["guard_id"])

    updated = svc.update_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=created["guard_id"],
        expected_version=1,
        name="Updated Archive Guard",
        scrub_interval_hours=48,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "Updated Archive Guard"
    assert updated["scrub_interval_hours"] == 48
    assert updated["status"] == "paused"

    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_guard(
            tenant_id="tenant-a",
            actor_id="actor-1",
            guard_id=created["guard_id"],
            expected_version=1,
            name="Stale Update",
        )
    assert exc_info.value.current_version == 2

    svc.register_manifest(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=created["guard_id"],
        object_key="vault/clip.tar.zst",
        payload=b"\x28\xb5\x2f\xfdarchive-bytes",
    )

    deleted = svc.delete_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=created["guard_id"],
        expected_version=2,
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_manifests"] == 1
    assert svc.list_guards(tenant_id="tenant-a") == []

    with db.connect() as conn:
        remaining_manifests = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b6_bitrot_manifests WHERE guard_id = ?",
            (created["guard_id"],),
        ).fetchone()["cnt"]
        events = conn.execute(
            """
            SELECT event_type FROM svd_b6_cloudevents_outbox
            WHERE tenant_id = ? ORDER BY created_at ASC
            """,
            ("tenant-a",),
        ).fetchall()

    assert remaining_manifests == 0
    event_types = [row["event_type"] for row in events]
    assert "svd.r13_f70.guard.created" in event_types
    assert "svd.r13_f70.guard.deleted" in event_types


def test_create_guard_rejects_invalid_mode_and_interval(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    with pytest.raises(DomainValidationError):
        svc.create_guard(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Mode",
            object_lock_mode="INVALID_MODE",
        )

    with pytest.raises(DomainValidationError):
        svc.create_guard(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Zero Interval",
            scrub_interval_hours=0,
        )

    with pytest.raises(DomainValidationError):
        svc.create_guard(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Too Long Interval",
            scrub_interval_hours=721,
        )


def test_register_and_scrub_healthy_and_bit_flip_detection(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, guard = svc.create_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Master Archive",
        object_lock_mode="GOVERNANCE",
    )
    payload = b"\x00\x01\x02\x03master-video-archive\xfe\xff" * 8
    manifest = svc.register_manifest(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=guard["guard_id"],
        object_key="masters/2026/episode-01.mkv",
        payload=payload,
        retention_days=365,
    )
    assert manifest["size_bytes"] == len(payload)
    assert manifest["last_scrub_status"] == "healthy"

    healthy_result = svc.scrub_object(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=guard["guard_id"],
        object_key="masters/2026/episode-01.mkv",
        observed_payload=payload,
    )
    assert healthy_result["healthy"] is True
    assert healthy_result["bit_rot_detected"] is False
    assert healthy_result["sha256_match"] is True
    assert healthy_result["blake2b_match"] is True
    assert healthy_result["audit_hmac_valid"] is True
    assert healthy_result["expected_sha256"] == healthy_result["observed_sha256"]

    after_healthy = svc.get_guard(tenant_id="tenant-a", guard_id=guard["guard_id"])
    assert after_healthy["total_scrubs"] == 1
    assert after_healthy["corruptions_detected"] == 0

    corrupted = bytearray(payload)
    corrupted[10] ^= 0x01
    rot_result = svc.scrub_object(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=guard["guard_id"],
        object_key="masters/2026/episode-01.mkv",
        observed_payload=bytes(corrupted),
    )
    assert rot_result["healthy"] is False
    assert rot_result["bit_rot_detected"] is True
    assert rot_result["sha256_match"] is False
    assert rot_result["blake2b_match"] is False
    assert rot_result["audit_hmac_valid"] is True
    assert rot_result["expected_sha256"] != rot_result["observed_sha256"]

    after_rot = svc.get_guard(tenant_id="tenant-a", guard_id=guard["guard_id"])
    assert after_rot["total_scrubs"] == 2
    assert after_rot["corruptions_detected"] == 1

    with db.connect() as conn:
        event_rows = conn.execute(
            """
            SELECT event_type FROM svd_b6_cloudevents_outbox
            WHERE tenant_id = ? AND subject = ?
            """,
            ("tenant-a", guard["guard_id"]),
        ).fetchall()
    event_types = {row["event_type"] for row in event_rows}
    assert "svd.r13_f70.scrub.healthy" in event_types
    assert "svd.r13_f70.scrub.bitrot_alert" in event_types


def test_scrub_detects_tampered_audit_chain_hmac(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, guard = svc.create_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Tamper Check Guard",
    )
    payload = b"immutable-backup-segment-payload"
    svc.register_manifest(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=guard["guard_id"],
        object_key="backups/seg-001.bin",
        payload=payload,
    )

    with db.connect() as conn:
        conn.execute(
            """
            UPDATE svd_b6_bitrot_manifests
            SET audit_chain_hmac = ?
            WHERE guard_id = ? AND object_key = ?
            """,
            ("0" * 64, guard["guard_id"], "backups/seg-001.bin"),
        )

    tampered = svc.scrub_object(
        tenant_id="tenant-a",
        actor_id="actor-1",
        guard_id=guard["guard_id"],
        object_key="backups/seg-001.bin",
        observed_payload=payload,
    )
    assert tampered["sha256_match"] is True
    assert tampered["blake2b_match"] is True
    assert tampered["audit_hmac_valid"] is False
    assert tampered["healthy"] is False
    assert tampered["bit_rot_detected"] is True

    after_tamper = svc.get_guard(tenant_id="tenant-a", guard_id=guard["guard_id"])
    assert after_tamper["total_scrubs"] == 1
    assert after_tamper["corruptions_detected"] == 1


def test_scrub_missing_manifest_and_invalid_manifest_inputs(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, guard = svc.create_guard(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Validation Guard",
    )

    with pytest.raises(DomainValidationError):
        svc.register_manifest(
            tenant_id="tenant-a",
            actor_id="actor-1",
            guard_id=guard["guard_id"],
            object_key="   ",
            payload=b"data",
        )

    with pytest.raises(DomainValidationError):
        svc.register_manifest(
            tenant_id="tenant-a",
            actor_id="actor-1",
            guard_id=guard["guard_id"],
            object_key="empty.bin",
            payload=b"",
        )

    with pytest.raises(DomainValidationError):
        svc.register_manifest(
            tenant_id="tenant-a",
            actor_id="actor-1",
            guard_id=guard["guard_id"],
            object_key="bad-retention.bin",
            payload=b"data",
            retention_days=0,
        )

    with pytest.raises(ResourceNotFoundError):
        svc.scrub_object(
            tenant_id="tenant-a",
            actor_id="actor-1",
            guard_id=guard["guard_id"],
            object_key="missing/object.bin",
            observed_payload=b"data",
        )
