"""Local web profile regressions."""

import pytest

from core.prod_batch16.f38_standalone_web_app import StandaloneWebAppService
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def svc(tmp_path):
    return StandaloneWebAppService(
        Batch16SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)
    )


def create(svc, **kw):
    return svc.create_profile(
        **(
            dict(
                tenant_id="a",
                actor_id="owner",
                app_name="Fixture",
                base_url="https://example.invalid",
                enabled_modules=["queue", "settings"],
                idempotency_key="create",
            )
            | kw
        )
    )[1]


@pytest.mark.parametrize(
    "kw",
    [
        {"base_url": "https://user:pass@example.invalid"},
        {"base_url": "https://example.invalid/?token=private"},
        {"enabled_modules": ["arbitrary"]},
        {"enabled_modules": ["queue", "queue"]},
    ],
)
def test_invalid(svc, kw):
    with pytest.raises(DomainValidationError):
        create(svc, **kw)


def test_create_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox failure")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_profiles("a") == []


def test_actor_replay(svc):
    create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="other")


def test_update_ownership(svc):
    doc = create(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.update_profile(
            tenant_id="a",
            actor_id="other",
            profile_id=doc["profile_id"],
            expected_version=1,
            theme_mode="light",
        )


def test_update_rollback(svc, monkeypatch):
    doc = create(svc)

    def fail(**kw):
        raise RuntimeError("outbox failure")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.update_profile(
            tenant_id="a",
            actor_id="owner",
            profile_id=doc["profile_id"],
            expected_version=1,
            theme_mode="light",
        )
    assert svc.get_profile("a", doc["profile_id"]) == doc


def test_deleted_replay(svc):
    doc = create(svc)
    svc.delete_profile(
        tenant_id="a",
        actor_id="owner",
        profile_id=doc["profile_id"],
        expected_version=1,
    )
    with pytest.raises(ResourceNotFoundError):
        create(svc)


def test_legacy_and_bootstrap(svc):
    doc = create(svc)
    ident = doc["profile_id"]
    state = svc.bootstrap(tenant_id="a", actor_id="owner", profile_id=ident)
    assert state["queue"]["transfer"] == {"available": False}
    with pytest.raises(ResourceNotFoundError):
        svc.bootstrap(tenant_id="b", actor_id="owner", profile_id=ident)
    with svc.db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_web_app_profiles_f38 SET status='active',base_url='https://user:pass@example.invalid'"
        )
    legacy = svc.get_profile("a", ident)
    assert legacy["status"] == "legacy_unverified" and legacy["base_url"] is None
    with pytest.raises(DomainValidationError):
        svc.bootstrap(tenant_id="a", actor_id="owner", profile_id=ident)


def test_versioned_preferences(svc):
    from core.prod_batch16.repositories import OptimisticLockError

    doc = create(svc)
    ident = doc["profile_id"]
    updated = svc.update_profile(
        tenant_id="a",
        actor_id="owner",
        profile_id=ident,
        expected_version=1,
        theme_mode="light",
    )
    assert updated["version"] == 2
    with pytest.raises(OptimisticLockError):
        svc.update_profile(
            tenant_id="a",
            actor_id="owner",
            profile_id=ident,
            expected_version=1,
            theme_mode="system",
        )
    with pytest.raises(DomainValidationError):
        create(svc)
