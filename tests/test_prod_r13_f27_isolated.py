"""Isolated 1-feature-per-PR regression tests for R13-F27."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f27_sso_scim_audit import SsoScimAuditService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f27_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f27.db", signing_secret="s" * 32)
    svc = SsoScimAuditService(db)
    assert svc is not None
    assert svc.list_providers("tenant-alpha") == []
    assert svc.list_providers("tenant-beta") == []


def test_provider_registration_is_atomic_and_pending(tmp_path, monkeypatch):
    import pytest

    db = Batch14SqliteDatabase(tmp_path / "providers.db", signing_secret="s" * 32)
    svc = SsoScimAuditService(db)
    args = dict(
        tenant_id="a",
        actor_id="admin",
        protocol="oidc",
        issuer_url="https://id.example.invalid",
        client_id="fixture",
        client_secret="fixture-only",
        idempotency_key="create",
    )
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.create_provider(**args)
    assert svc.list_providers("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.create_provider(**args)
    assert result[1]["status"] == "pending_verification"
    assert not result[1]["login_enabled"]
    assert svc.create_provider(**args) == result


def test_provider_retirement_preserves_audit_history(tmp_path):
    db = Batch14SqliteDatabase(tmp_path / "audit.db", signing_secret="s" * 32)
    svc = SsoScimAuditService(db)
    identity = dict(tenant_id="a", actor_id="admin")
    _, provider = svc.create_provider(
        **identity,
        protocol="oidc",
        issuer_url="https://id.example.invalid",
        client_id="fixture",
        client_secret="fixture-only",
    )
    result = svc.sync_scim_group(
        **identity,
        provider_id=provider["provider_id"],
        scim_group="group",
        rebac_relation="viewer",
        rebac_object="workspace",
        member_subjects=["fixture"],
        expected_version=1,
    )
    receipt = svc.delete_provider(
        **identity, provider_id=provider["provider_id"], expected_version=2
    )
    assert receipt["status"] == "retired" and not receipt["deleted"]
    assert svc.verify_audit_chain("a", provider["provider_id"])["valid"]
    assert svc.get_provider("a", provider["provider_id"])["sync_events"] == 1
    assert result["access_granted"] is False


def test_tenant_chain_is_append_only_and_proposal_replay_is_atomic(
    tmp_path, monkeypatch
):
    import sqlite3
    import pytest
    from contextlib import closing
    from core.prod_batch14.repositories import (
        DomainValidationError,
        ResourceNotFoundError,
    )

    db = Batch14SqliteDatabase(tmp_path / "chain.db", signing_secret="s" * 32)
    svc = SsoScimAuditService(db)
    identity = dict(tenant_id="a", actor_id="admin")

    def create(name):
        return svc.create_provider(
            **identity,
            protocol="oidc",
            issuer_url=f"https://{name}.example.invalid",
            client_id="fixture",
            client_secret="fixture-only",
        )[1]

    p, q = create("one"), create("two")
    args = identity | dict(
        provider_id=p["provider_id"],
        scim_group="group",
        rebac_relation="viewer",
        rebac_object="workspace",
        member_subjects=["fixture"],
        expected_version=1,
        idempotency_key="proposal",
    )
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.sync_scim_group(**args)
    assert svc.get_provider("a", p["provider_id"])["version"] == 1
    assert svc.verify_audit_chain("a", p["provider_id"])["chain_length"] == 0
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.sync_scim_group(**args)
    assert svc.sync_scim_group(**args) == result
    with pytest.raises(DomainValidationError):
        svc.sync_scim_group(**(args | {"actor_id": "other"}))
    svc.sync_scim_group(
        **(args | {"provider_id": q["provider_id"], "idempotency_key": "second"})
    )
    with closing(db.connect()) as conn, conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE supervideodownloader_enterprise_scim_sync_f27 SET scim_group='changed' WHERE sync_id=?",
                (result["sync_id"],),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM supervideodownloader_enterprise_scim_sync_f27 WHERE sync_id=?",
                (result["sync_id"],),
            )
    assert svc.verify_audit_chain("a", q["provider_id"]) == {
        "valid": True,
        "chain_length": 1,
        "tenant_records_checked": 2,
        "externally_anchored": False,
    }
    with pytest.raises(ResourceNotFoundError):
        svc.verify_audit_chain("b", p["provider_id"])
    svc.delete_provider(**identity, provider_id=p["provider_id"], expected_version=2)
    with pytest.raises(DomainValidationError):
        svc.sync_scim_group(**args)
    assert svc.verify_audit_chain("a", q["provider_id"])["tenant_records_checked"] == 2


def test_provider_verification_rejects_damaged_tenant_history(tmp_path):
    import pytest
    from contextlib import closing
    from core.prod_batch14.repositories import DomainValidationError

    db = Batch14SqliteDatabase(tmp_path / "damaged.db", signing_secret="s" * 32)
    svc = SsoScimAuditService(db)
    identity = dict(tenant_id="a", actor_id="admin")

    def create(name):
        return svc.create_provider(
            **identity,
            protocol="oidc",
            issuer_url=f"https://{name}.example.invalid",
            client_id="fixture",
            client_secret="fixture-only",
        )[1]

    p, q = create("one"), create("two")
    args = identity | dict(
        provider_id=q["provider_id"],
        scim_group="group",
        rebac_relation="viewer",
        rebac_object="workspace",
        member_subjects=["fixture"],
        expected_version=1,
    )
    svc.sync_scim_group(**args)
    # A deliberately malformed historical import in an isolated test DB.
    with closing(db.connect()) as conn, conn:
        conn.execute(
            """INSERT INTO supervideodownloader_enterprise_scim_sync_f27
        (sync_id,provider_id,tenant_id,actor_id,scim_group,rebac_relation,rebac_object,member_subjects_json,prev_audit_hash,audit_hash,created_at)
        VALUES('bad-import',?,'a','fixture','fixture','viewer','workspace','[]','invalid','invalid','2000-01-01')""",
            (p["provider_id"],),
        )
    assert not svc.verify_audit_chain("a", q["provider_id"])["valid"]
    with pytest.raises(DomainValidationError):
        svc.sync_scim_group(**(args | {"expected_version": 2}))
