"""Comprehensive pytest suite for R13-F04 Authenticated Browser Cookie Bridge."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch9.f04_browser_cookie_bridge import (
    EVENT_TYPE,
    BrowserCookieBridgeService,
)
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
)


def _make_service(
    tmp_path: Path,
) -> tuple[Batch9SqliteDatabase, BrowserCookieBridgeService]:
    db = Batch9SqliteDatabase(
        tmp_path / "batch9_f04.sqlite3",
        signing_secret="test-signing-secret-f04",
        encryption_key="test-encryption-key-f04",
    )
    return db, BrowserCookieBridgeService(db)


def test_create_list_get_and_delete_bridge(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    status, created = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="Media.Example.com",
        browser_family="chromium",
        confidence_score=0.96,
    )
    assert status == 201
    bridge_id = created["bridge_id"]
    assert created["target_domain"] == "media.example.com"
    assert created["browser_family"] == "chromium"
    assert created["version"] == 1
    assert len(created["audit_checksum"]) == 64
    assert created["cloudevent"]["type"] == EVENT_TYPE

    listed = svc.list_bridges(tenant_id="tenant-alpha")
    assert len(listed) == 1
    assert listed[0]["bridge_id"] == bridge_id

    fetched = svc.get_bridge(tenant_id="tenant-alpha", bridge_id=bridge_id)
    assert fetched["bridge_id"] == bridge_id
    assert fetched["grants"] == []

    deleted = svc.delete_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
    )
    assert deleted["deleted"] is True
    assert svc.list_bridges(tenant_id="tenant-alpha") == []

    with db.connect() as conn:
        usage_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b9_usage_ledger WHERE tenant_id = ?",
            ("tenant-alpha",),
        ).fetchone()[0]
        event_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b9_cloudevents_outbox WHERE tenant_id = ? AND event_type = ?",
            ("tenant-alpha", EVENT_TYPE),
        ).fetchone()[0]
    assert usage_count == 2
    assert event_count == 2


@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "   ",
        "*.example.com",
        "sub.*.example.com",
        "bad domain.example.com",
        "https://example.com",
        "example.com/path",
    ],
)
def test_invalid_target_domain_rejected(tmp_path: Path, bad_domain: str) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        svc.create_bridge(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            target_domain=bad_domain,
        )


@pytest.mark.parametrize(
    "ssrf_domain",
    [
        "localhost",
        "127.0.0.1",
        "10.0.0.5",
        "169.254.169.254",
        "192.168.1.10",
        "service.internal",
    ],
)
def test_ssrf_target_domain_blocked(tmp_path: Path, ssrf_domain: str) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(SSRFBlockedError):
        svc.create_bridge(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            target_domain=ssrf_domain,
        )


@pytest.mark.parametrize("bad_browser", ["opera", "ie11", "", "brave"])
def test_invalid_browser_family_rejected(tmp_path: Path, bad_browser: str) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        svc.create_bridge(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            target_domain="example.com",
            browser_family=bad_browser,
        )


@pytest.mark.parametrize("bad_score", [-0.01, 1.01, 2.0])
def test_invalid_confidence_score_rejected(tmp_path: Path, bad_score: float) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        svc.create_bridge(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            target_domain="example.com",
            confidence_score=bad_score,
        )


def test_sealed_cookie_grant_never_leaks_plaintext(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    secret_cookie = "super_secret_session_token_xyz_987654"

    _, bridge = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="auth.example.com",
        browser_family="firefox",
    )
    bridge_id = bridge["bridge_id"]

    grant = svc.issue_cookie_grant(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
        cookie_name="SESSIONID",
        cookie_value=secret_cookie,
        ttl_seconds=900,
    )
    assert grant["cookie_name"] == "SESSIONID"
    assert grant["cookie_scope_domain"] == "auth.example.com"
    assert grant["revoked"] is False
    assert len(grant["sealed_digest_hmac"]) == 64
    assert secret_cookie not in str(grant)

    fetched = svc.get_bridge(tenant_id="tenant-alpha", bridge_id=bridge_id)
    assert len(fetched["grants"]) == 1
    assert secret_cookie not in str(fetched)

    with db.connect() as conn:
        raw_grants = conn.execute(
            "SELECT * FROM svd_b9_f04_cookie_grants WHERE bridge_id = ?",
            (bridge_id,),
        ).fetchall()
        raw_events = conn.execute(
            "SELECT data_json FROM svd_b9_cloudevents_outbox WHERE subject = ?",
            (bridge_id,),
        ).fetchall()
    assert secret_cookie not in str([dict(r) for r in raw_grants])
    assert secret_cookie not in str([r["data_json"] for r in raw_events])


@pytest.mark.parametrize("bad_ttl", [0, 59, 86_401, -10])
def test_invalid_ttl_seconds_rejected(tmp_path: Path, bad_ttl: int) -> None:
    _, svc = _make_service(tmp_path)
    _, bridge = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="example.com",
    )
    with pytest.raises(DomainValidationError):
        svc.issue_cookie_grant(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            bridge_id=bridge["bridge_id"],
            cookie_name="SID",
            cookie_value="opaque",
            ttl_seconds=bad_ttl,
        )


def test_revoke_grant_and_optimistic_lock_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, bridge = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="cdn.example.com",
    )
    bridge_id = bridge["bridge_id"]
    grant = svc.issue_cookie_grant(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
        cookie_name="EDGE_AUTH",
        cookie_value="secret-value-1",
    )
    grant_id = grant["grant_id"]

    with pytest.raises(OptimisticLockError) as exc_info:
        svc.revoke_grant(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            bridge_id=bridge_id,
            grant_id=grant_id,
            expected_version=99,
        )
    assert exc_info.value.current_version == 1

    revoked = svc.revoke_grant(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
        grant_id=grant_id,
        expected_version=1,
    )
    assert revoked["revoked"] is True
    assert revoked["version"] == 2
    assert revoked["audit_checksum"] != bridge["audit_checksum"]

    # Stale expected_version=1 must now fail with 409 conflict
    with pytest.raises(OptimisticLockError) as exc_info_2:
        svc.revoke_grant(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            bridge_id=bridge_id,
            grant_id=grant_id,
            expected_version=1,
        )
    assert exc_info_2.value.current_version == 2

    fetched = svc.get_bridge(tenant_id="tenant-alpha", bridge_id=bridge_id)
    assert fetched["version"] == 2
    assert fetched["grants"][0]["revoked"] is True


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, bridge = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="private.example.com",
    )
    bridge_id = bridge["bridge_id"]
    grant = svc.issue_cookie_grant(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
        cookie_name="TOKEN",
        cookie_value="alpha-only-secret",
    )

    assert svc.list_bridges(tenant_id="tenant-beta") == []

    with pytest.raises(ResourceNotFoundError):
        svc.get_bridge(tenant_id="tenant-beta", bridge_id=bridge_id)

    with pytest.raises(ResourceNotFoundError):
        svc.issue_cookie_grant(
            tenant_id="tenant-beta",
            actor_id="actor-2",
            bridge_id=bridge_id,
            cookie_name="EVIL",
            cookie_value="nope",
        )

    with pytest.raises(ResourceNotFoundError):
        svc.revoke_grant(
            tenant_id="tenant-beta",
            actor_id="actor-2",
            bridge_id=bridge_id,
            grant_id=grant["grant_id"],
            expected_version=1,
        )

    with pytest.raises(ResourceNotFoundError):
        svc.delete_bridge(
            tenant_id="tenant-beta",
            actor_id="actor-2",
            bridge_id=bridge_id,
        )


def test_idempotency_replay_and_payload_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    status1, body1 = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="stream.example.com",
        browser_family="edge",
        confidence_score=0.92,
        idempotency_key="idem-f04-001",
    )
    status2, body2 = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="stream.example.com",
        browser_family="edge",
        confidence_score=0.92,
        idempotency_key="idem-f04-001",
    )
    assert status1 == 201
    assert status2 == 201
    assert body1["bridge_id"] == body2["bridge_id"]
    assert len(svc.list_bridges(tenant_id="tenant-alpha")) == 1

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_bridge(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            target_domain="other.example.com",
            browser_family="edge",
            confidence_score=0.92,
            idempotency_key="idem-f04-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_hard_cascading_delete_removes_grants(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, bridge = svc.create_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        target_domain="cascade.example.com",
        browser_family="safari",
    )
    bridge_id = bridge["bridge_id"]
    svc.issue_cookie_grant(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
        cookie_name="C1",
        cookie_value="v1",
    )
    svc.issue_cookie_grant(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
        cookie_name="C2",
        cookie_value="v2",
    )

    svc.delete_bridge(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        bridge_id=bridge_id,
    )

    with db.connect() as conn:
        remaining_grants = conn.execute(
            "SELECT COUNT(*) FROM svd_b9_f04_cookie_grants WHERE bridge_id = ?",
            (bridge_id,),
        ).fetchone()[0]
    assert remaining_grants == 0
