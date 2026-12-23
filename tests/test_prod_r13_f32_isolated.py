"""F32 declarative plugin review and bounded filename preview."""

import hashlib
import json

import pytest

from core.prod_batch15.f32_plugin_runtime import SandboxedPluginRuntimeService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

MANIFEST = json.dumps(
    {
        "schema_version": 1,
        "plugin_slug": "fixture",
        "semver": "1.0.0",
        "capabilities": ["transform_filename"],
        "dependencies": [],
        "hooks": {"filename_preview": "normalize_filename"},
    },
    sort_keys=True,
).encode()
HASH = hashlib.sha256(MANIFEST).hexdigest()


@pytest.fixture
def state(tmp_path):
    db = Batch15SqliteDatabase(tmp_path / "plugins.db", signing_secret="s" * 32)
    return db, SandboxedPluginRuntimeService(db)


def install(svc, **kwargs):
    return svc.install_plugin(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "plugin_slug": "fixture",
                "semver": "1.0.0",
                "capabilities": ["transform_filename"],
                "package_sha256": HASH,
                "idempotency_key": "install",
            }
            | kwargs
        )
    )


def invoke(svc, doc, **kwargs):
    return svc.invoke_hook(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "plugin_id": doc["plugin_id"],
                "hook_name": "filename_preview",
                "requested_capability": "transform_filename",
                "payload": {"filename": "My Report 1.PDF"},
            }
            | kwargs
        )
    )


def test_install_atomic_and_replay(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        install(svc)
    assert svc.list_plugins("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, doc = install(svc)
    assert install(svc)[1] == doc
    assert len(svc.list_plugins("a")) == 1


def test_manifest_is_not_package_execution(state):
    _, svc = state
    _, doc = install(svc)
    assert doc["status"] == "review_required"
    with pytest.raises(DomainValidationError):
        invoke(svc, doc)
    with pytest.raises(DomainValidationError):
        svc.approve_manifest(
            tenant_id="a",
            actor_id="alice",
            plugin_id=doc["plugin_id"],
            manifest_bytes=MANIFEST + b" ",
            expected_version=1,
        )
    approved = svc.approve_manifest(
        tenant_id="a",
        actor_id="alice",
        plugin_id=doc["plugin_id"],
        manifest_bytes=MANIFEST,
        expected_version=1,
    )
    assert approved["status"] == "preview_enabled"
    result = invoke(svc, doc)
    assert result["output"] == "my-report-1.pdf"
    assert (
        result["result_status"] == "previewed"
        and not result["plugin_code_executed"]
        and not result["file_changed"]
    )


def test_actor_bound_replay_and_foreign_delete(state):
    _, svc = state
    _, doc = install(svc)
    with pytest.raises(DomainValidationError):
        install(svc, actor_id="bob")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_plugin(
            tenant_id="a",
            actor_id="bob",
            plugin_id=doc["plugin_id"],
            expected_version=1,
        )
    svc.delete_plugin(
        tenant_id="a", actor_id="alice", plugin_id=doc["plugin_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        install(svc)


@pytest.mark.parametrize(
    "data",
    [
        {"plugin_slug": "../bad"},
        {"semver": "anything"},
        {"capabilities": ["transform_filename", "transform_filename"]},
        {"dependencies": ["unknown"]},
    ],
)
def test_invalid_metadata(state, data):
    _, svc = state
    with pytest.raises(DomainValidationError):
        install(svc, **data)


def test_legacy_enabled_not_authorized(state):
    db, svc = state
    _, doc = install(svc)
    with db.connect() as conn:
        conn.execute(
            "UPDATE supervideodownloader_installed_extensions_f32 SET status='enabled'"
        )
    with pytest.raises(DomainValidationError):
        invoke(svc, doc)


def test_preview_atomic_replay_and_revocation(state, monkeypatch):
    db, svc = state
    _, doc = install(svc)
    svc.approve_manifest(
        tenant_id="a",
        actor_id="alice",
        plugin_id=doc["plugin_id"],
        manifest_bytes=MANIFEST,
        expected_version=1,
    )
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        invoke(svc, doc, idempotency_key="one")
    with db.use_connection() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM supervideodownloader_plugin_invocations_f32"
            ).fetchone()[0]
            == 0
        )
    monkeypatch.setattr(db, "emit_cloudevent", real)
    result = invoke(svc, doc, idempotency_key="one")
    assert invoke(svc, doc, idempotency_key="one") == result
    with db.use_connection() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM supervideodownloader_plugin_invocations_f32"
            ).fetchone()[0]
            == 1
        )
    svc.disable_plugin(
        tenant_id="a", actor_id="alice", plugin_id=doc["plugin_id"], expected_version=2
    )
    with pytest.raises(DomainValidationError):
        invoke(svc, doc, idempotency_key="one")


@pytest.mark.parametrize(
    "bad", ["../test", "a/b", "a\\b", "COM1.txt", "foo..txt", "name.", "name:stream"]
)
def test_paths_and_reserved_names_rejected(state, bad):
    _, svc = state
    _, doc = install(svc)
    svc.approve_manifest(
        tenant_id="a",
        actor_id="alice",
        plugin_id=doc["plugin_id"],
        manifest_bytes=MANIFEST,
        expected_version=1,
    )
    with pytest.raises(DomainValidationError):
        invoke(svc, doc, payload={"filename": bad})


def test_unreviewed_or_nonlocal_hook_rejected(state):
    db, svc = state
    _, doc = install(svc)
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_installed_extensions_f32 SET status='preview_enabled'"
        )
    with pytest.raises(DomainValidationError):
        invoke(svc, doc)
    with pytest.raises(DomainValidationError):
        invoke(svc, doc, requested_capability="emit_webhook")


def test_dependency_required_and_cannot_delete_referenced(state):
    _, svc = state
    _, doc = install(svc)
    install(
        svc, plugin_slug="dependent", dependencies=["fixture"], idempotency_key="other"
    )
    with pytest.raises(DomainValidationError):
        svc.delete_plugin(
            tenant_id="a",
            actor_id="alice",
            plugin_id=doc["plugin_id"],
            expected_version=1,
        )


def test_approval_rolls_back(state, monkeypatch):
    db, svc = state
    _, doc = install(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.approve_manifest(
            tenant_id="a",
            actor_id="alice",
            plugin_id=doc["plugin_id"],
            manifest_bytes=MANIFEST,
            expected_version=1,
        )
    assert svc.get_plugin("a", doc["plugin_id"])["status"] == "review_required"
    with db.use_connection() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b15_f32_manifest_reviews"
            ).fetchone()[0]
            == 0
        )
    with pytest.raises(DomainValidationError):
        invoke(svc, doc)


def test_non_declarative_manifest_cannot_be_approved(state):
    _, svc = state
    raw = MANIFEST[:-1] + b',"hooks":{"filename_preview":"normalize_filename"}}'
    _, doc = install(svc, package_sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(DomainValidationError):
        svc.approve_manifest(
            tenant_id="a",
            actor_id="alice",
            plugin_id=doc["plugin_id"],
            manifest_bytes=raw,
            expected_version=1,
        )
