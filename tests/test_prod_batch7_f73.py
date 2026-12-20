"""Tests for R13-F73 Unified SDK service (Batch 7)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch7.f73_unified_sdk import SUPPORTED_LANGUAGES, UnifiedSdkService
from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
)


def _make_service(tmp_path: Path) -> tuple[Batch7SqliteDatabase, UnifiedSdkService]:
    db = Batch7SqliteDatabase(
        tmp_path / "batch7_f73.sqlite3",
        signing_secret="test-signing-secret-f73",
        encryption_key="test-encryption-key-f73",
    )
    return db, UnifiedSdkService(db)


def test_supported_languages_constant() -> None:
    assert SUPPORTED_LANGUAGES == {"rust", "python", "node", "go"}


def test_profile_crud_idempotency_optimistic_lock_and_cascade(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    status1, created = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary SDK",
        oidc_audience="api://svd.example.com",
        grpc_endpoint="https://grpc.svd.example.com:443",
        mtls_required=True,
        idempotency_key="idem-f73-1",
    )
    assert status1 == 201
    assert created["version"] == 1
    assert created["mtls_required"] is True

    # Idempotent replay returns identical profile without duplicating rows.
    status2, replayed = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary SDK",
        oidc_audience="api://svd.example.com",
        grpc_endpoint="https://grpc.svd.example.com:443",
        mtls_required=True,
        idempotency_key="idem-f73-1",
    )
    assert status2 == 201
    assert replayed["profile_id"] == created["profile_id"]
    assert len(svc.list_profiles(tenant_id="tenant-a")) == 1

    # Conflicting idempotency payload is rejected.
    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Different Name",
            oidc_audience="api://svd.example.com",
            grpc_endpoint="https://grpc.svd.example.com:443",
            mtls_required=True,
            idempotency_key="idem-f73-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    # Tenant isolation.
    assert svc.list_profiles(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_profile(tenant_id="tenant-b", profile_id=created["profile_id"])

    # Update with matching version succeeds.
    updated = svc.update_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=created["profile_id"],
        expected_version=1,
        name="Primary SDK v2",
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "Primary SDK v2"
    assert updated["status"] == "paused"

    # Stale version triggers OptimisticLockError (409).
    with pytest.raises(OptimisticLockError) as lock_exc:
        svc.update_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=created["profile_id"],
            expected_version=1,
            name="Stale Write",
        )
    assert lock_exc.value.current_version == 2

    # Register child contract and verify cascading delete.
    abi_v1 = "a" * 64
    svc.register_contract(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=created["profile_id"],
        sdk_lang="rust",
        semver="1.0.0",
        abi_sha256=abi_v1,
    )

    deleted = svc.delete_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=created["profile_id"],
        expected_version=2,
    )
    assert deleted["status"] == "deleted"
    assert deleted["deleted_contracts"] == 1

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b7_sdk_contracts WHERE profile_id = ?",
            (created["profile_id"],),
        ).fetchone()["cnt"]
        events = [
            row["event_type"]
            for row in conn.execute(
                "SELECT event_type FROM svd_b7_cloudevents_outbox "
                "WHERE tenant_id = ? ORDER BY created_at ASC",
                ("tenant-a",),
            ).fetchall()
        ]
    assert remaining == 0
    assert "svd.r13_f73.sdk_profile.created" in events
    assert "svd.r13_f73.sdk_contract.registered" in events
    assert "svd.r13_f73.sdk_profile.deleted" in events

    with pytest.raises(ResourceNotFoundError):
        svc.get_profile(tenant_id="tenant-a", profile_id=created["profile_id"])


def test_create_profile_rejects_mtls_false_and_ssrf(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    with pytest.raises(DomainValidationError) as mtls_exc:
        svc.create_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="No mTLS",
            oidc_audience="api://svd.example.com",
            grpc_endpoint="https://grpc.svd.example.com:443",
            mtls_required=False,
        )
    assert mtls_exc.value.code == "MTLS_REQUIRED"

    with pytest.raises(SSRFBlockedError):
        svc.create_profile(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Localhost SSRF",
            oidc_audience="api://svd.example.com",
            grpc_endpoint="http://localhost:8080",
            mtls_required=True,
        )


def test_register_contract_semver_abi_break_guard(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, profile = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="ABI Profile",
        oidc_audience="api://svd.example.com",
        grpc_endpoint="https://grpc.svd.example.com:443",
    )
    pid = profile["profile_id"]
    abi_v1 = "1" * 64
    abi_v2 = "2" * 64

    c100 = svc.register_contract(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=pid,
        sdk_lang="Python",
        semver="1.0.0",
        abi_sha256=abi_v1,
    )
    assert c100["sdk_lang"] == "python"

    # Same major + same ABI succeeds.
    c110 = svc.register_contract(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=pid,
        sdk_lang="python",
        semver="1.1.0",
        abi_sha256=abi_v1,
    )
    assert c110["semver"] == "1.1.0"

    # Same major + different ABI fails with ABI_BREAK_DETECTED.
    with pytest.raises(DomainValidationError) as abi_exc:
        svc.register_contract(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=pid,
            sdk_lang="python",
            semver="1.2.0",
            abi_sha256=abi_v2,
        )
    assert abi_exc.value.code == "ABI_BREAK_DETECTED"

    # Bumping major version with new ABI succeeds.
    c200 = svc.register_contract(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=pid,
        sdk_lang="python",
        semver="2.0.0",
        abi_sha256=abi_v2,
    )
    assert c200["semver"] == "2.0.0"
    assert c200["abi_sha256"] == abi_v2

    # Invalid semver, ABI hash, and language are rejected.
    with pytest.raises(DomainValidationError):
        svc.register_contract(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=pid,
            sdk_lang="python",
            semver="v2.1",
            abi_sha256=abi_v2,
        )
    with pytest.raises(DomainValidationError):
        svc.register_contract(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=pid,
            sdk_lang="python",
            semver="2.1.0",
            abi_sha256="not-hex",
        )
    with pytest.raises(DomainValidationError):
        svc.register_contract(
            tenant_id="tenant-a",
            actor_id="actor-1",
            profile_id=pid,
            sdk_lang="ruby",
            semver="1.0.0",
            abi_sha256=abi_v1,
        )


@pytest.mark.parametrize(
    ("sdk_lang", "expected_binding"),
    [
        ("rust", "PyO3/quinn"),
        ("python", "svd_sdk"),
        ("node", "N-API"),
        ("go", "cgo/gRPC"),
    ],
)
def test_generate_codegen_all_languages(
    tmp_path: Path, sdk_lang: str, expected_binding: str
) -> None:
    _, svc = _make_service(tmp_path)
    _, profile = svc.create_profile(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Codegen Profile",
        oidc_audience="api://svd.example.com",
        grpc_endpoint="https://grpc.svd.example.com:443",
    )
    asset_uri = "https://cdn.example.com/videos/clip.mp4"

    result = svc.generate_codegen(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=profile["profile_id"],
        sdk_lang=sdk_lang,
        asset_uri=asset_uri,
    )
    assert result["sdk_lang"] == sdk_lang
    assert result["binding"] == expected_binding
    assert "\n" not in result["snippet"]
    assert asset_uri in result["snippet"]
    assert len(result["snippet_sha256"]) == 64
    assert result["oidc_mtls"]["mtls_required"] is True
    assert result["oidc_mtls"]["oidc_audience"] == "api://svd.example.com"

    # Deterministic output.
    repeat = svc.generate_codegen(
        tenant_id="tenant-a",
        actor_id="actor-1",
        profile_id=profile["profile_id"],
        sdk_lang=sdk_lang,
        asset_uri=asset_uri,
    )
    assert repeat["snippet"] == result["snippet"]
    assert repeat["snippet_sha256"] == result["snippet_sha256"]
