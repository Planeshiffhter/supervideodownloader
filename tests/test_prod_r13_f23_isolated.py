"""Isolated 1-feature-per-PR regression tests for R13-F23."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f23_r37_embedded_analytics import EmbeddedAnalyticsService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f23_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f23.db", signing_secret="s" * 32)
    svc = EmbeddedAnalyticsService(db)
    assert svc is not None
    assert svc.list_dashboards("tenant-alpha") == []
    assert svc.list_dashboards("tenant-beta") == []


def test_dashboard_create_is_atomic(tmp_path, monkeypatch):
    import pytest

    db = Batch13SqliteDatabase(tmp_path / "atomic.db", signing_secret="s" * 32)
    svc = EmbeddedAnalyticsService(db)
    args = dict(
        tenant_id="tenant-alpha",
        actor_id="admin",
        slug="team",
        title="Team",
        idempotency_key="create",
    )
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError, match="fixture outbox"):
        svc.create_dashboard(**args)
    assert not svc.list_dashboards("tenant-alpha")
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.create_dashboard(**args)
    assert svc.create_dashboard(**args) == result


def test_embed_receipt_does_not_persist_bearer_and_policy_change_revokes(tmp_path):
    import pytest
    from contextlib import closing
    from core.prod_batch13.repositories import DomainValidationError

    db = Batch13SqliteDatabase(tmp_path / "embed.db", signing_secret="s" * 32)
    svc = EmbeddedAnalyticsService(db)
    _, dashboard = svc.create_dashboard(
        tenant_id="alpha", actor_id="admin", slug="team", title="Team"
    )
    args = dict(
        tenant_id="alpha",
        actor_id="admin",
        dashboard_id=dashboard["dashboard_id"],
        viewer_subject="viewer",
        idempotency_key="mint",
    )
    _, issued = svc.mint_embed_jwt(**args)
    assert svc.verify_embed_jwt(tenant_id="alpha", token=issued["token"])["valid"]
    with closing(db.connect()) as conn:
        stored = conn.execute(
            "SELECT response_json FROM svd_batch13_idempotency WHERE idempotency_key='mint'"
        ).fetchone()[0]
        assert issued["token"] not in stored
    _, replay = svc.mint_embed_jwt(**args)
    assert "token" not in replay and replay["jti"] == issued["jti"]
    with pytest.raises(DomainValidationError):
        svc.mint_embed_jwt(**(args | {"actor_id": "other"}))
    assert (
        svc.get_dashboard("alpha", dashboard["dashboard_id"])["active_embed_tokens"]
        == 1
    )
    svc.update_dashboard(
        tenant_id="alpha",
        actor_id="admin",
        dashboard_id=dashboard["dashboard_id"],
        expected_version=1,
        status="paused",
    )
    assert (
        svc.get_dashboard("alpha", dashboard["dashboard_id"])["active_embed_tokens"]
        == 0
    )
    with pytest.raises(DomainValidationError):
        svc.verify_embed_jwt(tenant_id="alpha", token=issued["token"])
    with pytest.raises(DomainValidationError):
        svc.mint_embed_jwt(**(args | {"idempotency_key": "new"}))


def test_failed_updates_and_issuance_are_atomic(tmp_path, monkeypatch):
    import pytest
    from contextlib import closing
    from core.prod_batch13.repositories import DomainValidationError

    db = Batch13SqliteDatabase(tmp_path / "rollback.db", signing_secret="s" * 32)
    svc = EmbeddedAnalyticsService(db)
    _, dash = svc.create_dashboard(tenant_id="a", actor_id="admin", slug="a", title="A")
    args = dict(
        tenant_id="a",
        actor_id="admin",
        dashboard_id=dash["dashboard_id"],
        viewer_subject="viewer",
    )
    _, issued = svc.mint_embed_jwt(**args)
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.mint_embed_jwt(**args, idempotency_key="retry")
    with pytest.raises(RuntimeError):
        svc.update_dashboard(
            tenant_id="a",
            actor_id="admin",
            dashboard_id=dash["dashboard_id"],
            expected_version=1,
            status="paused",
        )
    assert svc.get_dashboard("a", dash["dashboard_id"])["version"] == 1
    assert svc.verify_embed_jwt(tenant_id="a", token=issued["token"])["valid"]
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_embed_tokens_f23"
            ).fetchone()[0]
            == 1
        )
        conn.execute(
            "UPDATE supervideodownloader_embed_tokens_f23 SET expires_at='2000-01-01T00:00:00Z'"
        )
    assert svc.list_dashboards("a")[0]["active_embed_tokens"] == 0
    with pytest.raises(DomainValidationError):
        svc.verify_embed_jwt(tenant_id="a", token=issued["token"])
    monkeypatch.setattr(db, "emit_cloudevent", original)
    assert svc.mint_embed_jwt(**args, idempotency_key="retry")[0] == 201


def test_dashboard_input_validation_and_tenant_isolation(tmp_path):
    import pytest
    from core.prod_batch13.repositories import (
        DomainValidationError,
        ResourceNotFoundError,
    )

    svc = EmbeddedAnalyticsService(
        Batch13SqliteDatabase(tmp_path / "validation.db", signing_secret="s" * 32)
    )
    args = dict(tenant_id="a", actor_id="admin", slug="team", title="Team")
    for patch in (
        {"widgets": {}},
        {"rls_filters": []},
        {"widgets": [{"bad": float("nan")}]},
        {"cron_expr": "invalid"},
    ):
        with pytest.raises(DomainValidationError):
            svc.create_dashboard(**(args | patch))
    _, dash = svc.create_dashboard(**args)
    with pytest.raises(ResourceNotFoundError):
        svc.get_dashboard("b", dash["dashboard_id"])
    with pytest.raises(DomainValidationError):
        svc.mint_embed_jwt(
            tenant_id="a",
            actor_id="admin",
            dashboard_id=dash["dashboard_id"],
            viewer_subject="viewer",
            scopes=["write"],
        )
