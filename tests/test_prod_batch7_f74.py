"""Tests for R13-F74 (CDN Origin Shield & Edge Cache)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from core.prod_batch7.f74_cdn_origin_shield import (
    SUPPORTED_POPS,
    CdnOriginShieldService,
)
from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
)


def _make_service(
    tmp_path: Path,
) -> tuple[Batch7SqliteDatabase, CdnOriginShieldService]:
    db = Batch7SqliteDatabase(
        tmp_path / "batch7_f74.sqlite3",
        signing_secret="test-signing-secret-f74",
        encryption_key="test-encryption-key-f74",
    )
    return db, CdnOriginShieldService(db)


def test_supported_pops_exported() -> None:
    assert SUPPORTED_POPS == {"iad", "sjc", "fra", "lhr", "sin", "nrt", "bom", "syd"}


def test_shield_crud_idempotency_and_optimistic_locking(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    status1, created = svc.create_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary Edge Shield",
        origin_url="https://origin.example.com/media",
        pop_regions=["iad", "fra", "bom"],
        default_ttl_seconds=600,
        egress_rate_per_gb_usd=0.04,
        idempotency_key="idem-f74-001",
    )
    assert status1 == 201
    assert created["version"] == 1
    assert created["pop_regions"] == ["iad", "fra", "bom"]

    # Idempotent replay returns identical resource without duplicate rows.
    status2, replayed = svc.create_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary Edge Shield",
        origin_url="https://origin.example.com/media",
        pop_regions=["iad", "fra", "bom"],
        default_ttl_seconds=600,
        egress_rate_per_gb_usd=0.04,
        idempotency_key="idem-f74-001",
    )
    assert status2 == 201
    assert replayed["shield_id"] == created["shield_id"]
    assert len(svc.list_shields(tenant_id="tenant-a")) == 1

    # Optimistic locking update succeeds with matching version.
    updated = svc.update_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=created["shield_id"],
        expected_version=1,
        name="Updated Shield",
        default_ttl_seconds=900,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "Updated Shield"
    assert updated["default_ttl_seconds"] == 900
    assert updated["status"] == "paused"

    # Stale version raises OptimisticLockError.
    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_shield(
            tenant_id="tenant-a",
            actor_id="actor-1",
            shield_id=created["shield_id"],
            expected_version=1,
            name="Should Fail",
        )
    assert exc_info.value.current_version == 2

    # Verify CloudEvent and usage ledger recorded.
    with db.connect() as conn:
        events = conn.execute(
            "SELECT event_type FROM svd_b7_cloudevents_outbox WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchall()
        ledger = conn.execute(
            "SELECT feature_id FROM svd_b7_usage_ledger WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchall()
    assert any(r["event_type"] == "svd.r13_f74.cdn_shield.created" for r in events)
    assert all(r["feature_id"] == "R13-F74" for r in ledger)


def test_ssrf_and_validation_guards(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    with pytest.raises(SSRFBlockedError):
        svc.create_shield(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Origin",
            origin_url="http://127.0.0.1/internal",
        )

    with pytest.raises(DomainValidationError) as exc_pop:
        svc.create_shield(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad PoP",
            origin_url="https://origin.example.com",
            pop_regions=["iad", "zzz"],
        )
    assert exc_pop.value.code == "INVALID_POP_REGION"

    with pytest.raises(DomainValidationError):
        svc.create_shield(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad TTL",
            origin_url="https://origin.example.com",
            default_ttl_seconds=10,
        )

    with pytest.raises(DomainValidationError):
        svc.create_shield(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Rate",
            origin_url="https://origin.example.com",
            egress_rate_per_gb_usd=0.0,
        )


def test_tenant_isolation_and_cascading_delete(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, shield = svc.create_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Isolated Shield",
        origin_url="https://cdn.example.com",
        pop_regions=["iad", "sin"],
    )
    shield_id = shield["shield_id"]

    # Another tenant cannot read, update, or delete this shield.
    assert svc.list_shields(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_shield(tenant_id="tenant-b", shield_id=shield_id)

    # Warm a PoP entry before deletion.
    signed = svc.sign_range_url(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        object_path="/videos/demo.mp4",
        byte_range="bytes=0-1023",
        pop_region="iad",
    )
    svc.prewarm_and_serve(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        object_path="/videos/demo.mp4",
        byte_range="bytes=0-1023",
        pop_region="iad",
        expires_epoch=signed["expires_epoch"],
        signature_hmac=signed["signature_hmac"],
    )

    # Wrong version on delete raises OptimisticLockError.
    with pytest.raises(OptimisticLockError):
        svc.delete_shield(
            tenant_id="tenant-a",
            actor_id="actor-1",
            shield_id=shield_id,
            expected_version=99,
        )

    deleted = svc.delete_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        expected_version=1,
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_pop_entries"] == 1

    with pytest.raises(ResourceNotFoundError):
        svc.get_shield(tenant_id="tenant-a", shield_id=shield_id)

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b7_cdn_pop_entries WHERE shield_id = ?",
            (shield_id,),
        ).fetchone()
        del_events = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM svd_b7_cloudevents_outbox
            WHERE tenant_id = ? AND event_type = ?
            """,
            ("tenant-a", "svd.r13_f74.cdn_shield.deleted"),
        ).fetchone()
    assert int(remaining["cnt"]) == 0
    assert int(del_events["cnt"]) == 1


def test_signed_url_prewarm_and_pop_hit_lifecycle(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, shield = svc.create_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Edge Cache Shield",
        origin_url="https://origin.example.com",
        pop_regions=["iad", "nrt"],
        default_ttl_seconds=300,
        egress_rate_per_gb_usd=0.04,
    )
    shield_id = shield["shield_id"]

    signed = svc.sign_range_url(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        object_path="/assets/movie.mp4",
        byte_range="bytes=0-4095",
        pop_region="nrt",
    )
    assert signed["signed_url"].startswith("https://nrt.edge.svdcdn.example/")
    assert signed["expires_epoch"] > int(time.time())

    # First serve warms the PoP via tiered origin.
    first = svc.prewarm_and_serve(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        object_path="/assets/movie.mp4",
        byte_range="bytes=0-4095",
        pop_region="nrt",
        expires_epoch=signed["expires_epoch"],
        signature_hmac=signed["signature_hmac"],
        transfer_gb=2.5,
    )
    assert first["cache_status"] == "TIERED_ORIGIN_WARMED"
    assert first["hit_count"] == 0
    assert first["pop_hit_ratio"] == 0.0
    assert first["cost_usd"] == pytest.approx(0.10)

    # Subsequent serve returns POP_HIT with hit_count >= 1.
    second = svc.prewarm_and_serve(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        object_path="/assets/movie.mp4",
        byte_range="bytes=0-4095",
        pop_region="nrt",
        expires_epoch=signed["expires_epoch"],
        signature_hmac=signed["signature_hmac"],
        transfer_gb=1.0,
    )
    assert second["cache_status"] == "POP_HIT"
    assert second["hit_count"] == 1
    assert second["pop_hit_ratio"] == 0.5
    assert second["cost_usd"] == pytest.approx(0.04)

    with db.connect() as conn:
        served_events = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM svd_b7_cloudevents_outbox
            WHERE tenant_id = ? AND event_type = ?
            """,
            ("tenant-a", "svd.r13_f74.pop.served"),
        ).fetchone()
    assert int(served_events["cnt"]) == 2


def test_signed_url_negative_security_checks(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, shield = svc.create_shield(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Security Test Shield",
        origin_url="https://origin.example.com",
        pop_regions=["iad"],
    )
    shield_id = shield["shield_id"]

    # Path traversal rejected.
    with pytest.raises(DomainValidationError) as exc_path:
        svc.sign_range_url(
            tenant_id="tenant-a",
            actor_id="actor-1",
            shield_id=shield_id,
            object_path="/../secret",
            byte_range="bytes=0-10",
            pop_region="iad",
        )
    assert exc_path.value.code == "INVALID_OBJECT_PATH"

    # Invalid byte range (start > end) rejected.
    with pytest.raises(DomainValidationError) as exc_range:
        svc.sign_range_url(
            tenant_id="tenant-a",
            actor_id="actor-1",
            shield_id=shield_id,
            object_path="/video.mp4",
            byte_range="bytes=500-100",
            pop_region="iad",
        )
    assert exc_range.value.code == "INVALID_BYTE_RANGE"

    # Valid signature for negative serve tests.
    signed = svc.sign_range_url(
        tenant_id="tenant-a",
        actor_id="actor-1",
        shield_id=shield_id,
        object_path="/video.mp4",
        byte_range="bytes=0-99",
        pop_region="iad",
    )

    # Tampered signature rejected.
    with pytest.raises(DomainValidationError) as exc_sig:
        svc.prewarm_and_serve(
            tenant_id="tenant-a",
            actor_id="actor-1",
            shield_id=shield_id,
            object_path="/video.mp4",
            byte_range="bytes=0-99",
            pop_region="iad",
            expires_epoch=signed["expires_epoch"],
            signature_hmac="0" * 64,
        )
    assert exc_sig.value.code == "INVALID_SIGNED_URL"

    # Expired timestamp rejected.
    with pytest.raises(DomainValidationError) as exc_exp:
        svc.prewarm_and_serve(
            tenant_id="tenant-a",
            actor_id="actor-1",
            shield_id=shield_id,
            object_path="/video.mp4",
            byte_range="bytes=0-99",
            pop_region="iad",
            expires_epoch=int(time.time()) - 10,
            signature_hmac=signed["signature_hmac"],
        )
    assert exc_exp.value.code == "SIGNED_URL_EXPIRED"
