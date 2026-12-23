"""F33 bounded locale overrides and durable CRUD."""

import pytest

from core.prod_batch15.f33_i18n_rtl_compliance import I18nRtlComplianceService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def state(tmp_path):
    db = Batch15SqliteDatabase(tmp_path / "i18n.db", signing_secret="s" * 32)
    return db, I18nRtlComplianceService(db)


def create(svc, **kwargs):
    return svc.create_bundle(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "locale": "AR-eg",
                "messages": {"workspace.title": "مساحة العمل"},
                "idempotency_key": "create",
            }
            | kwargs
        )
    )


def test_atomic_create_and_replay(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_bundles("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, doc = create(svc)
    assert create(svc)[1] == doc


def test_canonical_locale_and_advisory_policy(state):
    _, svc = state
    _, doc = create(svc)
    assert doc["locale"] == "ar-EG" and doc["is_rtl"]
    assert not doc["compliance_verified"] and not doc["retention_enforced"]
    with pytest.raises(DomainValidationError):
        create(svc, locale="ar-EG", idempotency_key="other")


def test_script_direction(state):
    _, svc = state
    assert not create(svc, locale="ar-Latn")[1]["is_rtl"]
    assert create(svc, locale="az-Arab", idempotency_key="other")[1]["is_rtl"]


def test_actor_replay_and_deleted_bundle(state):
    _, svc = state
    _, doc = create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="bob")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_bundle(
            tenant_id="a",
            actor_id="bob",
            bundle_id=doc["bundle_id"],
            expected_version=1,
        )
    svc.delete_bundle(
        tenant_id="a", actor_id="alice", bundle_id=doc["bundle_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        create(svc)


@pytest.mark.parametrize(
    "data",
    [
        {"locale": "not a locale"},
        {"retention_days": 1.5},
        {"messages": {"workspace.title": "x" * 100000}},
        {"messages": {"bad key": "value"}},
        {"messages": {"workspace.title": "a\x00b"}},
    ],
)
def test_bound_inputs(state, data):
    _, svc = state
    with pytest.raises(DomainValidationError):
        create(svc, **data)


def test_update_rollback(state, monkeypatch):
    db, svc = state
    _, doc = create(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.update_bundle(
            tenant_id="a",
            actor_id="alice",
            bundle_id=doc["bundle_id"],
            expected_version=1,
            messages={"workspace.title": "Changed"},
        )
    assert svc.get_bundle("a", doc["bundle_id"]) == doc


def test_fallback_and_tenant_isolation(state):
    _, svc = state
    create(
        svc,
        locale="ar",
        messages={"workspace.status": "الحالة", "private.hidden": "not exposed"},
        idempotency_key="language",
    )
    create(svc, locale="ar-EG")
    create(
        svc,
        locale="en",
        messages={"workspace.refresh": "Reload"},
        idempotency_key="english",
    )
    result = svc.resolve_workspace("a", "ar-eg")
    assert result["direction"] == "rtl"
    assert result["messages"]["workspace.title"] == "مساحة العمل"
    assert result["messages"]["workspace.status"] == "الحالة"
    assert result["messages"]["workspace.refresh"] == "Reload"
    assert result["source_locales"]["workspace.empty"] == "builtin-en"
    assert "private.hidden" not in result["messages"]
    assert (
        svc.resolve_workspace("b", "ar-EG")["messages"]["workspace.title"]
        == "Workspace"
    )
    assert (
        svc.resolve_workspace("a", "ar-Latn")["source_locales"]["workspace.status"]
        == "builtin-en"
    )


def test_tampered_or_ambiguous_catalog_fails_closed(state):
    db, svc = state
    _, doc = create(svc)
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_i18n_override_bundles_f33 SET messages_json='{}' WHERE bundle_id=?",
            (doc["bundle_id"],),
        )
    with pytest.raises(DomainValidationError):
        svc.resolve_workspace("a", "ar-EG")


def test_delete_rollback_and_noop_update(state, monkeypatch):
    db, svc = state
    _, doc = create(svc)
    assert (
        svc.update_bundle(
            tenant_id="a",
            actor_id="alice",
            bundle_id=doc["bundle_id"],
            expected_version=1,
            messages=doc["messages"],
        )
        == doc
    )

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_bundle(
            tenant_id="a",
            actor_id="alice",
            bundle_id=doc["bundle_id"],
            expected_version=1,
        )
    assert svc.get_bundle("a", doc["bundle_id"]) == doc


def test_ambiguous_legacy_case_aliases_rejected(state):
    db, svc = state
    _, doc = create(svc)
    with db.use_connection() as conn:
        conn.execute(
            """INSERT INTO supervideodownloader_i18n_override_bundles_f33
        (bundle_id,tenant_id,actor_id,locale,is_rtl,messages_json,gzip_bytes,bundle_sha256,compliance_region,retention_days,version,created_at,updated_at)
        SELECT 'legacy-case',tenant_id,actor_id,'AR-eg',is_rtl,messages_json,gzip_bytes,bundle_sha256,compliance_region,retention_days,version,created_at,updated_at FROM supervideodownloader_i18n_override_bundles_f33 WHERE bundle_id=?""",
            (doc["bundle_id"],),
        )
    with pytest.raises(DomainValidationError):
        svc.resolve_workspace("a", "ar-EG")


def test_raw_and_compressed_budgets(state):
    import random
    import string

    _, svc = state
    rng = random.Random(42)
    noisy = {
        f"key.{i}": "".join(rng.choices(string.ascii_letters + string.digits, k=1000))
        for i in range(24)
    }
    with pytest.raises(DomainValidationError):
        create(svc, messages=noisy)
    with pytest.raises(DomainValidationError):
        create(svc, messages={f"key.{i}": "x" * 2000 for i in range(40)})
