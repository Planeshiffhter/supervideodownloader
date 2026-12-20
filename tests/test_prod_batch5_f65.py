"""Unit tests for R13-F65 Browser Extension (Chrome/FF/Edge) Native Messaging."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch5.f65_browser_extension import (
    BLOCKED_DRM_PATTERNS,
    BLOCKED_UNSAFE_MIMES,
    SUPPORTED_BROWSERS,
    BrowserExtensionService,
)
from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
    sha256_hex,
)


def _make_service(
    tmp_path: Path,
) -> tuple[Batch5SqliteDatabase, BrowserExtensionService]:
    db = Batch5SqliteDatabase(
        tmp_path / "b5_f65.sqlite3",
        signing_secret="test-signing-secret-f65",
        encryption_key="test-encryption-key-f65",
    )
    return db, BrowserExtensionService(db)


def test_exports_match_contract() -> None:
    assert SUPPORTED_BROWSERS == {"chrome", "firefox", "edge"}
    for pattern in (
        "widevine",
        "fairplay",
        "playready",
        "drm",
        "eme",
        "clearkey",
        "license-server",
        "decrypt-key",
    ):
        assert pattern in BLOCKED_DRM_PATTERNS
    for mime in (
        "application/x-msdownload",
        "application/x-dosexec",
        "application/x-sh",
        "text/javascript",
        "application/javascript",
        "application/x-executable",
    ):
        assert mime in BLOCKED_UNSAFE_MIMES


def test_profile_crud_token_hash_idempotency_and_optimistic_lock(
    tmp_path: Path,
) -> None:
    db, svc = _make_service(tmp_path)

    status, created = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Chrome Work Profile",
        browser_kind="Chrome",
        allowed_domains=["Example.COM", "cdn.example.org"],
        idempotency_key="idem-f65-001",
    )
    assert status == 201
    assert created["browser_kind"] == "chrome"
    assert created["manifest_version"] == 3
    assert created["allowed_domains"] == ["example.com", "cdn.example.org"]
    assert created["version"] == 1
    assert created["pairing_token"].startswith("ext_")

    # Verify pairing token is stored only as SHA-256 hash at rest.
    with db.connect() as conn:
        row = conn.execute(
            "SELECT pairing_token_hash FROM svd_b5_extension_profiles "
            "WHERE profile_id = ?",
            (created["profile_id"],),
        ).fetchone()
    assert row is not None
    expected_hash = sha256_hex(created["pairing_token"].encode("utf-8"))
    assert row["pairing_token_hash"] == expected_hash
    assert row["pairing_token_hash"] != created["pairing_token"]

    # Idempotent replay returns identical response without duplicate rows.
    replay_status, replay = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Chrome Work Profile",
        browser_kind="Chrome",
        allowed_domains=["Example.COM", "cdn.example.org"],
        idempotency_key="idem-f65-001",
    )
    assert replay_status == 201
    assert replay == created

    # Idempotency conflict on different payload.
    with pytest.raises(DomainValidationError) as exc_idem:
        svc.create_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Different Name",
            browser_kind="firefox",
            allowed_domains=["example.com"],
            idempotency_key="idem-f65-001",
        )
    assert exc_idem.value.code == "IDEMPOTENCY_CONFLICT"

    # Pairing token never leaked on GET or LIST.
    fetched = svc.get_profile(tenant_id="tenant-a", profile_id=created["profile_id"])
    assert "pairing_token" not in fetched
    assert "pairing_token_hash" not in fetched
    listed = svc.list_profiles(tenant_id="tenant-a")
    assert len(listed) == 1
    assert "pairing_token" not in listed[0]
    assert "pairing_token_hash" not in listed[0]

    # Tenant isolation.
    assert svc.list_profiles(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_profile(tenant_id="tenant-b", profile_id=created["profile_id"])

    # Update succeeds with current version, fails with stale version (409).
    updated = svc.update_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=created["profile_id"],
        expected_version=1,
        name="Chrome Updated",
        allowed_domains=["assets.example.com"],
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "Chrome Updated"
    assert updated["allowed_domains"] == ["assets.example.com"]
    assert updated["status"] == "paused"

    with pytest.raises(OptimisticLockError) as exc_lock:
        svc.update_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=created["profile_id"],
            expected_version=1,
            name="Stale Update",
        )
    assert exc_lock.value.current_version == 2

    # Usage & CloudEvent emitted.
    events = db.list_cloudevents(
        tenant_id="tenant-a", event_type="svd.r13_f65.profile.created"
    )
    assert len(events) == 1
    assert "pairing_token" not in events[0]["data"]
    assert len(db.list_usage(tenant_id="tenant-a", feature_id="R13-F65")) >= 2


@pytest.mark.parametrize(
    "bad_domains",
    [
        [],
        ["*.example.com"],
        ["localhost"],
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["https://example.com"],
        ["example.com/path"],
    ],
)
def test_rejects_invalid_allowed_domains(
    tmp_path: Path, bad_domains: list[str]
) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        svc.create_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Domains",
            browser_kind="firefox",
            allowed_domains=bad_domains,
        )


def test_rejects_unsupported_browser(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        svc.create_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Safari Profile",
            browser_kind="safari",
            allowed_domains=["example.com"],
        )


def test_valid_handoff_and_cascading_delete(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, profile = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Edge Profile",
        browser_kind="edge",
        allowed_domains=["example.com"],
    )

    handoff = svc.dispatch_handoff(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=profile["profile_id"],
        source_url="https://cdn.example.com/model.tar",
        mime_type="application/x-tar",
        filename="model.tar",
        file_size_bytes=4096,
        extension_origin="chrome-extension://abcdef123456",
    )
    assert handoff["domain"] == "cdn.example.com"
    assert handoff["safe_mime_verdict"] == "allowed"
    assert handoff["status"] == "dispatched"
    assert len(handoff["native_frame_sha256"]) == 64
    assert handoff["handoff_ms"] < 50.0

    listed = svc.list_handoffs(tenant_id="tenant-a", profile_id=profile["profile_id"])
    assert len(listed) == 1
    assert listed[0]["handoff_id"] == handoff["handoff_id"]

    # CloudEvent recorded for dispatched handoff.
    events = db.list_cloudevents(
        tenant_id="tenant-a", event_type="svd.r13_f65.handoff.dispatched"
    )
    assert len(events) == 1
    assert events[0]["data"]["native_frame_sha256"] == handoff["native_frame_sha256"]

    # Stale delete raises OptimisticLockError.
    with pytest.raises(OptimisticLockError):
        svc.delete_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            expected_version=99,
        )

    # Delete cascades child handoffs and soft-deletes parent.
    deleted = svc.delete_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=profile["profile_id"],
        expected_version=1,
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_handoffs"] == 1

    with pytest.raises(ResourceNotFoundError):
        svc.get_profile(tenant_id="tenant-a", profile_id=profile["profile_id"])

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b5_extension_handoffs "
            "WHERE profile_id = ?",
            (profile["profile_id"],),
        ).fetchone()
    assert remaining is not None
    assert remaining["cnt"] == 0

    del_events = db.list_cloudevents(
        tenant_id="tenant-a", event_type="svd.r13_f65.profile.deleted"
    )
    assert len(del_events) == 1


@pytest.mark.parametrize(
    ("source_url", "filename", "mime_type"),
    [
        ("https://cdn.example.com/widevine/stream.mp4", "stream.mp4", "video/mp4"),
        (
            "https://cdn.example.com/fairplay-key.bin",
            "key.bin",
            "application/octet-stream",
        ),
        ("https://cdn.example.com/asset.mp4", "drm_protected.mp4", "video/mp4"),
    ],
)
def test_blocks_drm_hooks(
    tmp_path: Path, source_url: str, filename: str, mime_type: str
) -> None:
    _, svc = _make_service(tmp_path)
    _, profile = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Anti-DRM Profile",
        browser_kind="chrome",
        allowed_domains=["example.com"],
    )
    with pytest.raises(DomainValidationError) as exc:
        svc.dispatch_handoff(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            source_url=source_url,
            mime_type=mime_type,
            filename=filename,
            file_size_bytes=1024,
            extension_origin="chrome-extension://abcdef123456",
        )
    assert exc.value.code == "DRM_HOOK_BLOCKED"


def test_blocks_disallowed_domain_unsafe_mime_ssrf_and_origin(
    tmp_path: Path,
) -> None:
    _, svc = _make_service(tmp_path)
    _, profile = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Security Profile",
        browser_kind="firefox",
        allowed_domains=["example.com"],
    )

    with pytest.raises(DomainValidationError) as exc_domain:
        svc.dispatch_handoff(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            source_url="https://evil.example.net/file.tar",
            mime_type="application/x-tar",
            filename="file.tar",
            file_size_bytes=512,
            extension_origin="moz-extension://abcdef123456",
        )
    assert exc_domain.value.code == "DOMAIN_NOT_ALLOWED"

    with pytest.raises(DomainValidationError) as exc_unsafe:
        svc.dispatch_handoff(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            source_url="https://cdn.example.com/setup.exe",
            mime_type="application/x-msdownload",
            filename="setup.exe",
            file_size_bytes=512,
            extension_origin="extension://abcdef123456",
        )
    assert exc_unsafe.value.code == "UNSAFE_MIME_BLOCKED"

    with pytest.raises(DomainValidationError) as exc_mime:
        svc.dispatch_handoff(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            source_url="https://cdn.example.com/notes.txt",
            mime_type="text/plain",
            filename="notes.txt",
            file_size_bytes=64,
            extension_origin="chrome-extension://abcdef123456",
        )
    assert exc_mime.value.code == "MIME_NOT_ALLOWED"

    with pytest.raises(SSRFBlockedError):
        svc.dispatch_handoff(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            source_url="http://127.0.0.1/secret.tar",
            mime_type="application/x-tar",
            filename="secret.tar",
            file_size_bytes=128,
            extension_origin="chrome-extension://abcdef123456",
        )

    with pytest.raises(DomainValidationError) as exc_origin:
        svc.dispatch_handoff(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=profile["profile_id"],
            source_url="https://cdn.example.com/model.tar",
            mime_type="application/x-tar",
            filename="model.tar",
            file_size_bytes=128,
            extension_origin="https://evil.example.com",
        )
    assert exc_origin.value.code == "INVALID_EXTENSION_ORIGIN"
