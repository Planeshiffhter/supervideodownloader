"""Local desktop build review regressions."""

import pytest

from core.prod_batch16.f39_standalone_desktop_app import StandaloneDesktopAppService
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def svc(tmp_path):
    return StandaloneDesktopAppService(
        Batch16SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)
    )


def register(svc, **kw):
    return svc.register_build(
        **(
            dict(
                tenant_id="a",
                actor_id="owner",
                target_os="linux",
                arch="x64",
                version_tag="1.2.3",
                binary_sha256="a" * 64,
                auto_update_url="https://example.invalid/releases",
                idempotency_key="create",
            )
            | kw
        )
    )[1]


@pytest.mark.parametrize(
    "kw",
    [
        {"version_tag": "1|2"},
        {"auto_update_url": "https://user:pass@example.invalid"},
        {"auto_update_url": "https://example.invalid/?secret=x"},
    ],
)
def test_invalid(svc, kw):
    with pytest.raises(DomainValidationError):
        register(svc, **kw)


def test_not_signed(svc):
    doc = register(svc)
    assert doc["status"] == "draft" and "signature_hmac" not in doc
    receipt = svc.verify_build("a", doc["build_id"])
    assert (
        receipt["metadata_integrity"]
        and not receipt["verified"]
        and not receipt["installer_signature_verified"]
    )


def test_create_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox failure")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        register(svc)
    assert svc.list_builds("a") == []


def test_owner(svc):
    doc = register(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.delete_build(
            tenant_id="a",
            actor_id="other",
            build_id=doc["build_id"],
            expected_version=1,
        )


def test_deleted_replay(svc):
    doc = register(svc)
    svc.delete_build(
        tenant_id="a", actor_id="owner", build_id=doc["build_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        register(svc)


def test_actual_digest_and_tamper(svc, tmp_path):
    import hashlib

    data = b"synthetic installer fixture"
    artifact = tmp_path / "fixture.bin"
    artifact.write_bytes(data)
    doc = register(svc, binary_sha256=hashlib.sha256(data).hexdigest())
    args = dict(
        tenant_id="a", actor_id="owner", build_id=doc["build_id"], path=artifact
    )
    receipt = svc.verify_local_artifact(**args)
    assert receipt["artifact_digest_verified"] and receipt["byte_count"] == len(data)
    assert (
        not receipt["installer_signature_verified"] and not receipt["update_authorized"]
    )
    artifact.write_bytes(b"changed")
    assert not svc.verify_local_artifact(**args)["artifact_digest_verified"]
    link = tmp_path / "link"
    link.symlink_to(artifact)
    with pytest.raises(DomainValidationError):
        svc.verify_local_artifact(**(args | {"path": link}))
    with pytest.raises(ResourceNotFoundError):
        svc.verify_local_artifact(**(args | {"tenant_id": "b"}))


def test_legacy_or_tampered_metadata(svc, tmp_path):
    doc = register(svc)
    with svc.db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_desktop_builds_f39 SET version_tag='9.2.3'"
        )
    assert not svc.verify_build("a", doc["build_id"])["metadata_integrity"]
    with pytest.raises(DomainValidationError):
        register(svc)
    with svc.db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_desktop_builds_f39 SET status='signed',auto_update_url='https://user:pass@example.invalid'"
        )
    legacy = svc.get_build("a", doc["build_id"])
    assert legacy["auto_update_url"] is None and legacy["status"] == "legacy_unverified"


def test_delete_rollback(svc, monkeypatch):
    doc = register(svc)

    def fail(**kw):
        raise RuntimeError("ledger failure")

    monkeypatch.setattr(svc.db, "append_usage_ledger", fail)
    with pytest.raises(RuntimeError):
        svc.delete_build(
            tenant_id="a",
            actor_id="owner",
            build_id=doc["build_id"],
            expected_version=1,
        )
    assert svc.get_build("a", doc["build_id"]) == doc
