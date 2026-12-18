"""Comprehensive test suite for Feature R13-F37: Cross-Org Federated Sharing & Data Marketplace."""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from enterprise.federation import (
    ADAPTER_KEY,
    BASE_ROUTE,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CORE_PROVIDER_UNAVAILABLE,
    FEATURE_ID,
    CircuitBreaker,
    CloudEventEmitter,
    CrossOrgFederatedSharingDataMarketplaceAdapter,
    FederationError,
    HandshakeError,
    JitteredRetryPolicy,
    OfflineTrustCache,
    ProviderUnavailableError,
    ReBACAuthorizationError,
    ReBACPolicyEngine,
    ShareGrantError,
    SSRFValidationError,
    TaskServiceShareBridge,
    TenantIsolationError,
    compute_challenge_signature,
    create_federation_app,
    validate_peer_endpoint,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "contracts"
    / "core-unique"
    / "com.aether.r13.cross_org_federated_sharing_data_marketplace.v1.schema.json"
)


def _validate_against_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> None:
    """Strict self-contained JSON Schema Draft 2020-12 validator for R13-F37 contract tests."""
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        type_ok = False
        for t in allowed_types:
            if t == "object" and isinstance(instance, dict):
                type_ok = True
            elif t == "string" and isinstance(instance, str):
                type_ok = True
            elif t == "boolean" and isinstance(instance, bool):
                type_ok = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                type_ok = True
            elif t == "null" and instance is None:
                type_ok = True
        assert type_ok, f"{path}: expected type {allowed_types}, got {type(instance).__name__}"

    if "const" in schema:
        assert instance == schema["const"], f"{path}: expected const {schema['const']!r}, got {instance!r}"
    if "enum" in schema:
        assert instance in schema["enum"], f"{path}: {instance!r} not in enum {schema['enum']!r}"

    if isinstance(instance, str):
        if "minLength" in schema:
            assert len(instance) >= schema["minLength"], f"{path}: length < {schema['minLength']}"
        if "maxLength" in schema:
            assert len(instance) <= schema["maxLength"], f"{path}: length > {schema['maxLength']}"
        if "pattern" in schema:
            assert re.match(schema["pattern"], instance), f"{path}: {instance!r} failed pattern {schema['pattern']}"
        if schema.get("format") == "date-time":
            datetime.fromisoformat(instance.replace("Z", "+00:00"))

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema:
            assert instance >= schema["minimum"], f"{path}: {instance} < minimum {schema['minimum']}"

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            assert req in instance, f"{path}: missing required key {req!r}"
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(instance.keys()) - set(props.keys())
            assert not extra, f"{path}: unexpected additional properties {extra!r}"
        for key, val in instance.items():
            if key in props:
                _validate_against_schema(val, props[key], f"{path}.{key}")


def _build_adapter(tmp_path: Path, **kwargs: Any) -> CrossOrgFederatedSharingDataMarketplaceAdapter:
    db_file = tmp_path / "federation_f37.sqlite3"
    adapter = CrossOrgFederatedSharingDataMarketplaceAdapter(
        db_path=db_file,
        signing_key="test-signing-key-r13-f37-secret-material",
        **kwargs,
    )
    adapter.policy_engine.grant_role("org-alpha", "alice", "federation_admin")
    adapter.policy_engine.grant_role("org-beta", "bob", "federation_admin")
    adapter.policy_engine.grant_role("org-gamma", "carol", "marketplace_consumer")
    return adapter


# ---------------------------------------------------------------------------
# 1. SSRF Guard Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_url",
    [
        "https://federation.partner-org.example/v2",
        "https://fed-gateway.corp-partner.io:8443/api/handshake",
        "https://93.184.216.34/federation",
    ],
)
def test_ssrf_guard_allows_public_https(valid_url: str) -> None:
    assert validate_peer_endpoint(valid_url) == valid_url


@pytest.mark.parametrize(
    "blocked_url",
    [
        "",
        "   ",
        "http://federation.partner-org.example/v2",
        "file:///etc/passwd",
        "https://user:pass@federation.partner-org.example/v2",
        "https://localhost/federation",
        "https://service.localhost/federation",
        "https://vault.internal/federation",
        "https://printer.local/federation",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/federation",
        "https://10.0.0.5/federation",
        "https://192.168.1.10/federation",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/federation",
        "https://[::ffff:127.0.0.1]/federation",
        "https://federation.partner-org.example:9000/v2",
        "https://federation.partner-org.example:notaport/v2",
        "https://intranet/v2",
        "https://2130706433/v2",
        "https://federation.partner-org.example/v2 with spaces",
    ],
)
def test_ssrf_guard_blocks_unsafe_endpoints(blocked_url: str) -> None:
    with pytest.raises(SSRFValidationError) as exc_info:
        validate_peer_endpoint(blocked_url)
    assert exc_info.value.code == "SSRF_BLOCKED"
    assert exc_info.value.status_code == 400


# ---------------------------------------------------------------------------
# 2. Capability Handshake & < 50ms SLA Tests
# ---------------------------------------------------------------------------


async def test_capability_handshake_negotiation_and_sla(tmp_path: Path) -> None:
    adapter = _build_adapter(tmp_path)
    try:
        challenge = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
            offered_versions=["2.1", "2.0"],
            offered_ciphers=["AES-256-GCM", "ChaCha20-Poly1305"],
            requested_scopes=["dataset:read", "dataset:manifest", "media:download"],
            rate_limit_rpm=1000,
        )
        assert challenge.link_id.startswith("lnk-")
        assert len(challenge.challenge_nonce) == 64

        peer_secret = "org-beta-mutual-secret-key"
        peer_sig = compute_challenge_signature(
            peer_secret,
            link_id=challenge.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=challenge.challenge_nonce,
            negotiated_cipher="ChaCha20-Poly1305",
        )
        result = await adapter.complete_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=challenge.link_id,
            peer_org_id="org-beta",
            peer_shared_secret=peer_secret,
            peer_signature=peer_sig,
            peer_versions=["2.0", "1.0"],
            peer_ciphers=["ChaCha20-Poly1305"],
            peer_scopes=["dataset:read", "media:download"],
            peer_rate_limit_rpm=450,
        )
        assert result.status == "active"
        assert result.degraded is False
        assert result.negotiation_latency_ms < 50.0
        assert result.sla_met is True
        assert result.negotiated_capabilities["protocol_version"] == "2.0"
        assert result.negotiated_capabilities["cipher"] == "ChaCha20-Poly1305"
        assert result.negotiated_capabilities["r08_vault_compatible"] is True
        assert result.negotiated_capabilities["scopes"] == ["dataset:read", "media:download"]
        assert result.negotiated_capabilities["rate_limit_rpm"] == 450
        assert len(result.trust_fingerprint) == 64

        # Replay completion must fail
        with pytest.raises(HandshakeError):
            await adapter.complete_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                link_id=challenge.link_id,
                peer_org_id="org-beta",
                peer_shared_secret=peer_secret,
                peer_signature=peer_sig,
            )
    finally:
        adapter.close()


async def test_handshake_error_paths(tmp_path: Path) -> None:
    adapter = _build_adapter(tmp_path)
    try:
        # Self-peer rejected
        with pytest.raises(HandshakeError):
            await adapter.initiate_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                peer_org_id="org-alpha",
                peer_endpoint="https://federation.org-beta.example/v2",
            )

        # Unsupported cipher rejected
        with pytest.raises(HandshakeError):
            await adapter.initiate_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                peer_org_id="org-beta",
                peer_endpoint="https://federation.org-beta.example/v2",
                offered_ciphers=["RC4-INSECURE"],
            )

        # Invalid rate limit and TTL rejected
        with pytest.raises(HandshakeError):
            await adapter.initiate_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                peer_org_id="org-beta",
                peer_endpoint="https://federation.org-beta.example/v2",
                rate_limit_rpm=0,
            )
        with pytest.raises(HandshakeError):
            await adapter.initiate_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                peer_org_id="org-beta",
                peer_endpoint="https://federation.org-beta.example/v2",
                ttl_seconds=0,
            )

        # Valid initiation, then bad signature and incompatible cipher
        challenge = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
        )
        with pytest.raises(HandshakeError) as bad_sig:
            await adapter.complete_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                link_id=challenge.link_id,
                peer_org_id="org-beta",
                peer_shared_secret="secret",
                peer_signature="0" * 64,
            )
        assert bad_sig.value.status_code == 401

        with pytest.raises(HandshakeError):
            await adapter.complete_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                link_id=challenge.link_id,
                peer_org_id="org-wrong",
                peer_shared_secret="secret",
                peer_signature="0" * 64,
            )

        with pytest.raises(HandshakeError):
            await adapter.complete_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                link_id=challenge.link_id,
                peer_org_id="org-beta",
                peer_shared_secret="secret",
                peer_signature="0" * 64,
                peer_ciphers=["UNSUPPORTED-CIPHER"],
            )

        with pytest.raises(HandshakeError) as not_found:
            await adapter.complete_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                link_id="lnk-does-not-exist",
                peer_org_id="org-beta",
                peer_shared_secret="secret",
                peer_signature="0" * 64,
            )
        assert not_found.value.status_code == 404
    finally:
        adapter.close()


# ---------------------------------------------------------------------------
# 3. Marketplace Publishing, TaskService Bridge & Share Grants
# ---------------------------------------------------------------------------


async def test_marketplace_publishing_discovery_and_task_bridge(tmp_path: Path) -> None:
    adapter = _build_adapter(tmp_path)
    try:
        bridge = TaskServiceShareBridge.from_task_snapshot(
            {
                "taskId": "tsk-4042",
                "name": "4k-wildlife-dataset.mp4",
                "category": "video",
                "outputPath": "/downloads/video/4k-wildlife-dataset.mp4",
                "fileSize": 104857600,
                "checksums": {"sha256": "a" * 64},
                "status": "completed",
                "shouldSeed": True,
                "completedAt": 1766000000,
            }
        )
        assert bridge.output_filename == "4k-wildlife-dataset.mp4"
        assert bridge.sha256_checksum == "a" * 64

        fed_listing = adapter.publish_listing(
            tenant_id="org-alpha",
            actor_id="alice",
            title="Wildlife 4K Media Bundle\x00",
            description="Sanitized training video bundle.",
            license_spdx="CC-BY-4.0",
            pricing_tier="enterprise_l1",
            quota_limit=500,
            visibility="federated",
            task_bridge=bridge,
        )
        assert "\x00" not in fed_listing.title
        assert fed_listing.task_bridge is not None
        assert fed_listing.task_bridge["task_id"] == "tsk-4042"

        partner_listing = adapter.publish_listing(
            tenant_id="org-alpha",
            actor_id="alice",
            title="Partner Allowlist Bundle",
            description="Shared only with org-beta.",
            license_spdx="MIT",
            manifest=[{"filename": "clip.mkv", "size_bytes": 4096}],
            pricing_tier="quota",
            visibility="partner_allowlist",
            allowed_peer_orgs=["org-beta"],
        )
        private_listing = adapter.publish_listing(
            tenant_id="org-alpha",
            actor_id="alice",
            title="Internal Only Bundle",
            description="Never exposed externally.",
            license_spdx="Apache-2.0",
            manifest=[{"filename": "internal.mp4", "size_bytes": 1024}],
            visibility="org_only",
        )

        # org-alpha sees all 3 of its own listings
        alpha_view = adapter.discover_listings(requesting_tenant_id="org-alpha", actor_id="alice")
        assert {l.listing_id for l in alpha_view} == {
            fed_listing.listing_id,
            partner_listing.listing_id,
            private_listing.listing_id,
        }

        # org-beta sees federated + partner_allowlist, NOT org_only
        beta_view = adapter.discover_listings(requesting_tenant_id="org-beta", actor_id="bob")
        assert {l.listing_id for l in beta_view} == {
            fed_listing.listing_id,
            partner_listing.listing_id,
        }

        # org-gamma sees ONLY federated
        gamma_view = adapter.discover_listings(
            requesting_tenant_id="org-gamma",
            actor_id="carol",
            owner_tenant_id="org-alpha",
            pricing_tier="enterprise_l1",
            license_spdx="CC-BY-4.0",
        )
        assert [l.listing_id for l in gamma_view] == [fed_listing.listing_id]

        # Validation errors
        with pytest.raises(ShareGrantError):
            adapter.publish_listing(
                tenant_id="org-alpha",
                actor_id="alice",
                title="",
                description="bad",
                license_spdx="MIT",
                manifest=[{"a": 1}],
            )
        with pytest.raises(ShareGrantError):
            adapter.publish_listing(
                tenant_id="org-alpha",
                actor_id="alice",
                title="Bad License",
                description="bad",
                license_spdx="INVALID LICENSE!",
                manifest=[{"a": 1}],
            )
        with pytest.raises(ShareGrantError):
            adapter.publish_listing(
                tenant_id="org-alpha",
                actor_id="alice",
                title="Missing Manifest",
                description="bad",
                license_spdx="MIT",
            )
        with pytest.raises(ShareGrantError):
            TaskServiceShareBridge.from_task_snapshot({"taskId": "", "name": ""})
    finally:
        adapter.close()


async def test_zero_knowledge_share_grant_verify_and_instant_revocation(tmp_path: Path) -> None:
    adapter = _build_adapter(tmp_path)
    try:
        # Complete handshake org-alpha <-> org-beta
        challenge = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
            requested_scopes=["dataset:read", "dataset:manifest"],
        )
        peer_sig = compute_challenge_signature(
            "beta-secret",
            link_id=challenge.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=challenge.challenge_nonce,
            negotiated_cipher="AES-256-GCM",
        )
        await adapter.complete_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=challenge.link_id,
            peer_org_id="org-beta",
            peer_shared_secret="beta-secret",
            peer_signature=peer_sig,
            peer_scopes=["dataset:read", "dataset:manifest"],
        )

        listing = adapter.publish_listing(
            tenant_id="org-alpha",
            actor_id="alice",
            title="Shared Media Catalog",
            description="Catalog with manifest.",
            license_spdx="MIT",
            manifest=[{"filename": "bundle.tar", "size_bytes": 2048}],
        )

        # Scope escalation beyond negotiated link scopes is blocked
        with pytest.raises(ShareGrantError):
            adapter.grant_federated_share(
                tenant_id="org-alpha",
                actor_id="alice",
                listing_id=listing.listing_id,
                link_id=challenge.link_id,
                grantee_org_id="org-beta",
                scopes=["media:download"],
            )

        # Grant valid scoped share
        grant = adapter.grant_federated_share(
            tenant_id="org-alpha",
            actor_id="alice",
            listing_id=listing.listing_id,
            link_id=challenge.link_id,
            grantee_org_id="org-beta",
            scopes=["dataset:read"],
            ttl_seconds=600,
        )
        assert grant.access_token is not None
        assert grant.access_token.startswith("v1.")
        # Zero-knowledge persistence: stored record has hash only, never raw token
        stored = adapter.store.get_grant_raw(grant.grant_id)
        assert stored is not None
        assert stored.access_token is None
        assert stored.token_hash == grant.token_hash

        # Verify valid token
        ok = adapter.verify_access_token(
            access_token=grant.access_token,
            requesting_org_id="org-beta",
            required_scope="dataset:read",
        )
        assert ok.valid is True
        assert ok.grant_id == grant.grant_id

        # Wrong grantee org rejected
        wrong_org = adapter.verify_access_token(
            access_token=grant.access_token,
            requesting_org_id="org-gamma",
            required_scope="dataset:read",
        )
        assert wrong_org.valid is False
        assert wrong_org.reason == "grantee_org_mismatch"

        # Insufficient scope rejected
        wrong_scope = adapter.verify_access_token(
            access_token=grant.access_token,
            requesting_org_id="org-beta",
            required_scope="dataset:manifest",
        )
        assert wrong_scope.valid is False
        assert wrong_scope.reason == "insufficient_scope"

        # Tampered token rejected
        tampered = adapter.verify_access_token(
            access_token=grant.access_token[:-4] + "dead",
            requesting_org_id="org-beta",
            required_scope="dataset:read",
        )
        assert tampered.valid is False
        assert tampered.reason == "invalid_signature_or_format"

        # Instant revocation
        revoked = adapter.revoke_federated_share(
            tenant_id="org-alpha",
            actor_id="alice",
            grant_id=grant.grant_id,
            reason="contract_terminated",
        )
        assert revoked.status == "revoked"
        assert revoked.revocation_reason == "contract_terminated"

        after_revoke = adapter.verify_access_token(
            access_token=grant.access_token,
            requesting_org_id="org-beta",
            required_scope="dataset:read",
        )
        assert after_revoke.valid is False
        assert after_revoke.reason == "token_revoked"
    finally:
        adapter.close()


# ---------------------------------------------------------------------------
# 4. SQLite Persistence & WAL Mode Tests
# ---------------------------------------------------------------------------


async def test_sqlite_wal_mode_and_persistence_across_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "persistent_f37.sqlite3"
    adapter1 = CrossOrgFederatedSharingDataMarketplaceAdapter(
        db_path=db_file,
        signing_key="persistent-key-123",
    )
    adapter1.policy_engine.grant_role("org-alpha", "alice", "federation_admin")
    challenge = await adapter1.initiate_handshake(
        tenant_id="org-alpha",
        actor_id="alice",
        peer_org_id="org-beta",
        peer_endpoint="https://federation.org-beta.example/v2",
    )
    assert adapter1.store.get_journal_mode() == "wal"
    adapter1.close()

    # Verify required table and exact columns directly via sqlite3
    conn = sqlite3.connect(str(db_file))
    try:
        cols = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(supervideodownloader_ecosystem_federation_links_f37)"
            ).fetchall()
        }
        expected_cols = {
            "link_id",
            "tenant_id",
            "peer_org_id",
            "peer_endpoint",
            "negotiated_capabilities_json",
            "status",
            "trust_fingerprint",
            "expires_at",
            "created_at",
            "updated_at",
        }
        assert expected_cols.issubset(cols)
    finally:
        conn.close()

    # Re-open with a fresh adapter instance and verify persisted link & audit trail
    adapter2 = CrossOrgFederatedSharingDataMarketplaceAdapter(
        db_path=db_file,
        signing_key="persistent-key-123",
    )
    try:
        adapter2.policy_engine.grant_role("org-alpha", "alice", "federation_admin")
        reloaded = adapter2.get_link(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=challenge.link_id,
        )
        assert reloaded["peer_org_id"] == "org-beta"
        assert reloaded["status"] == "pending"
        audits = adapter2.store.list_audit_for_tenant("org-alpha")
        assert len(audits) >= 1
    finally:
        adapter2.close()


# ---------------------------------------------------------------------------
# 5. [SES-1] ReBAC (R22) & Strict Tenant / IDOR Isolation Tests
# ---------------------------------------------------------------------------


async def test_rebac_fail_closed_and_idor_protection(tmp_path: Path) -> None:
    adapter = _build_adapter(tmp_path)
    try:
        # Unregistered actor fails closed
        with pytest.raises(ReBACAuthorizationError):
            await adapter.initiate_handshake(
                tenant_id="org-alpha",
                actor_id="unauthorized-user",
                peer_org_id="org-beta",
                peer_endpoint="https://federation.org-beta.example/v2",
            )

        # Consumer cannot publish or handshake
        with pytest.raises(ReBACAuthorizationError):
            adapter.publish_listing(
                tenant_id="org-gamma",
                actor_id="carol",
                title="Forbidden",
                description="Consumer cannot publish",
                license_spdx="MIT",
                manifest=[{"a": 1}],
            )

        # Explicit relation grant works, role revocation blocks
        engine = ReBACPolicyEngine()
        engine.grant_relation("org-x", "dave", "federation:read", "lnk-1")
        assert engine.is_allowed("org-x", "dave", "federation:read", "lnk-1") is True
        assert engine.is_allowed("org-x", "dave", "federation:read", "lnk-2") is False
        engine.grant_role("org-x", "dave", "marketplace_publisher")
        assert engine.is_allowed("org-x", "dave", "marketplace:publish") is True
        engine.revoke_role("org-x", "dave", "marketplace_publisher")
        assert engine.is_allowed("org-x", "dave", "marketplace:publish") is False
        with pytest.raises(ReBACAuthorizationError):
            engine.grant_role("org-x", "dave", "nonexistent_role")

        # IDOR protection: org-alpha creates link, listing, and grant
        challenge = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
        )
        peer_sig = compute_challenge_signature(
            "secret-beta",
            link_id=challenge.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=challenge.challenge_nonce,
            negotiated_cipher="AES-256-GCM",
        )

        # org-beta cannot complete org-alpha's handshake (IDOR)
        with pytest.raises(TenantIsolationError):
            await adapter.complete_handshake(
                tenant_id="org-beta",
                actor_id="bob",
                link_id=challenge.link_id,
                peer_org_id="org-beta",
                peer_shared_secret="secret-beta",
                peer_signature=peer_sig,
            )

        # org-alpha completes handshake
        await adapter.complete_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=challenge.link_id,
            peer_org_id="org-beta",
            peer_shared_secret="secret-beta",
            peer_signature=peer_sig,
        )

        # org-beta cannot read org-alpha's link (IDOR)
        with pytest.raises(TenantIsolationError):
            adapter.get_link(tenant_id="org-beta", actor_id="bob", link_id=challenge.link_id)

        # org-beta sees 0 links in its own list
        assert adapter.list_links(tenant_id="org-beta", actor_id="bob") == []
        assert len(adapter.list_links(tenant_id="org-alpha", actor_id="alice", status="active")) == 1

        listing = adapter.publish_listing(
            tenant_id="org-alpha",
            actor_id="alice",
            title="Alpha Dataset",
            description="Owned by alpha.",
            license_spdx="MIT",
            manifest=[{"file": "data.bin"}],
        )
        grant = adapter.grant_federated_share(
            tenant_id="org-alpha",
            actor_id="alice",
            listing_id=listing.listing_id,
            link_id=challenge.link_id,
            grantee_org_id="org-beta",
            scopes=["dataset:read"],
        )

        # org-beta cannot revoke org-alpha's share grant (IDOR)
        with pytest.raises(TenantIsolationError):
            adapter.revoke_federated_share(
                tenant_id="org-beta",
                actor_id="bob",
                grant_id=grant.grant_id,
            )

        # org-beta cannot grant share on org-alpha's listing (IDOR)
        with pytest.raises(TenantIsolationError):
            adapter.grant_federated_share(
                tenant_id="org-beta",
                actor_id="bob",
                listing_id=listing.listing_id,
                link_id=challenge.link_id,
                grantee_org_id="org-beta",
                scopes=["dataset:read"],
            )
    finally:
        adapter.close()


# ---------------------------------------------------------------------------
# 6. [SES-2] Circuit Breaker + Jittered Retry + < 500ms Fallback Drill
# ---------------------------------------------------------------------------


async def test_circuit_breaker_and_sub_500ms_degraded_fallback_drill(tmp_path: Path) -> None:
    r08_should_fail = False
    r08_calls = 0

    async def r08_hook(_ctx: dict[str, Any]) -> bool:
        nonlocal r08_calls
        r08_calls += 1
        if r08_should_fail:
            raise RuntimeError("R08 vault timeout")
        return True

    adapter = _build_adapter(
        tmp_path,
        r08_vault_verifier=r08_hook,
        retry_policy=JitteredRetryPolicy(max_attempts=3, base_delay_ms=2.0, max_delay_ms=10.0),
        circuit_failure_threshold=2,
        circuit_recovery_timeout_s=0.05,
    )
    try:
        # Step 1: Prime OfflineTrustCache with a healthy handshake
        c1 = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
        )
        sig1 = compute_challenge_signature(
            "beta-secret",
            link_id=c1.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=c1.challenge_nonce,
            negotiated_cipher="AES-256-GCM",
        )
        res1 = await adapter.complete_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=c1.link_id,
            peer_org_id="org-beta",
            peer_shared_secret="beta-secret",
            peer_signature=sig1,
        )
        assert res1.degraded is False
        assert adapter.trust_cache.size() == 1

        # Step 2: Simulate R08 outage -> circuit trips & degraded <500ms cached fallback activates
        r08_should_fail = True
        c2 = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
        )
        sig2 = compute_challenge_signature(
            "beta-secret",
            link_id=c2.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=c2.challenge_nonce,
            negotiated_cipher="AES-256-GCM",
        )
        res2 = await adapter.complete_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=c2.link_id,
            peer_org_id="org-beta",
            peer_shared_secret="beta-secret",
            peer_signature=sig2,
        )
        assert res2.status == "degraded"
        assert res2.degraded is True
        assert res2.negotiation_latency_ms < 500.0
        assert res2.sla_met is True
        assert res2.error_envelope is not None
        assert res2.error_envelope["code"] == CORE_PROVIDER_UNAVAILABLE
        assert res2.error_envelope["provider"] == "R08"
        assert res2.error_envelope["fallback_used"] is True
        assert adapter.health_status()["status"] == "degraded"
        assert r08_calls >= 2

        # Step 3: Without cached trust, upstream outage raises structured 503 CORE_PROVIDER_UNAVAILABLE
        adapter.trust_cache.invalidate("org-alpha", "org-beta")
        c3 = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
        )
        sig3 = compute_challenge_signature(
            "beta-secret",
            link_id=c3.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=c3.challenge_nonce,
            negotiated_cipher="AES-256-GCM",
        )
        with pytest.raises(ProviderUnavailableError) as exc_info:
            await adapter.complete_handshake(
                tenant_id="org-alpha",
                actor_id="alice",
                link_id=c3.link_id,
                peer_org_id="org-beta",
                peer_shared_secret="beta-secret",
                peer_signature=sig3,
            )
        assert exc_info.value.code == CORE_PROVIDER_UNAVAILABLE
        assert exc_info.value.status_code == 503

        # Step 4: Circuit breaker transitions to half_open after recovery window
        await asyncio.sleep(0.06)
        r08_should_fail = False
        c4 = await adapter.initiate_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            peer_org_id="org-beta",
            peer_endpoint="https://federation.org-beta.example/v2",
        )
        sig4 = compute_challenge_signature(
            "beta-secret",
            link_id=c4.link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=c4.challenge_nonce,
            negotiated_cipher="AES-256-GCM",
        )
        res4 = await adapter.complete_handshake(
            tenant_id="org-alpha",
            actor_id="alice",
            link_id=c4.link_id,
            peer_org_id="org-beta",
            peer_shared_secret="beta-secret",
            peer_signature=sig4,
        )
        assert res4.status == "active"
        assert adapter.health_status()["status"] == "healthy"
    finally:
        adapter.close()


def test_offline_trust_cache_ttl_and_circuit_breaker_unit() -> None:
    cache = OfflineTrustCache(default_ttl_seconds=0.01)
    cache.put(
        tenant_id="t1",
        peer_org_id="p1",
        trust_fingerprint="f" * 64,
        negotiated_capabilities={"cipher": "AES-256-GCM"},
        ttl_seconds=0.0,
    )
    assert cache.get("t1", "p1") is None

    cb = CircuitBreaker(name="R22", failure_threshold=2, recovery_timeout_s=0.01)
    assert cb.allow_request() is True
    cb.record_failure()
    cb.record_failure()
    assert cb.state == "open"
    assert cb.total_trips == 1
    cb.record_success()
    assert cb.state == "closed"


# ---------------------------------------------------------------------------
# 7. [SES-3] CloudEvents 1.0 Schema Conformance & Signature Verification
# ---------------------------------------------------------------------------


def test_cloudevents_schema_conformance_all_event_kinds() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    emitter = CloudEventEmitter(signing_key="ce-signing-secret", max_history=10)
    received: list[dict[str, Any]] = []
    emitter.subscribe(received.append)

    all_kinds = [
        "handshake_completed",
        "listing_published",
        "share_granted",
        "share_revoked",
        "access_verified",
        "fallback_triggered",
    ]
    for kind in all_kinds:
        env = emitter.emit(
            event_kind=kind,
            tenant_id="org-alpha",
            subject=f"test/{kind}",
            correlation_id="corr-schema-001",
            peer_org_id="org-beta",
            link_id="lnk-1",
            listing_id="lst-1",
            grant_id="grt-1",
            negotiation_latency_ms=4.25,
            degraded_mode=(kind == "fallback_triggered"),
            error_code=CORE_PROVIDER_UNAVAILABLE if kind == "fallback_triggered" else None,
            details={"kind": kind},
        )
        _validate_against_schema(env, schema)
        assert env["type"] == CLOUDEVENT_TYPE
        assert env["source"] == CLOUDEVENT_SOURCE
        assert env["data"]["feature_id"] == FEATURE_ID
        assert emitter.verify_event(env) is True

        # Tampering with data invalidates verification
        tampered = json.loads(json.dumps(env))
        tampered["data"]["degraded_mode"] = not tampered["data"]["degraded_mode"]
        assert emitter.verify_event(tampered) is False

    assert len(received) == len(all_kinds)
    with pytest.raises(ValueError):
        emitter.emit(
            event_kind="unknown_kind",
            tenant_id="org-alpha",
            subject="x",
            correlation_id="c",
        )


# ---------------------------------------------------------------------------
# 8. aiohttp Tenant-Scoped REST API Routes Tests
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_api_full_lifecycle(tmp_path: Path) -> None:
    adapter = _build_adapter(tmp_path)
    app = create_federation_app(adapter=adapter)
    assert app[ADAPTER_KEY] is adapter

    alpha_headers = {
        "X-Tenant-ID": "org-alpha",
        "X-Actor-ID": "alice",
        "X-Correlation-ID": "corr-http-001",
    }
    beta_headers = {
        "X-Tenant-ID": "org-beta",
        "X-Actor-ID": "bob",
        "X-Correlation-ID": "corr-http-002",
    }

    async with TestClient(TestServer(app)) as client:
        # Health GET + HEAD
        resp = await client.get(f"{BASE_ROUTE}/health")
        assert resp.status == 200
        health_body = await resp.json()
        assert health_body["feature_id"] == FEATURE_ID
        assert health_body["status"] == "healthy"

        head_resp = await client.head(f"{BASE_ROUTE}/health")
        assert head_resp.status == 200

        # Missing tenant header -> 400
        bad_hdr = await client.get(f"{BASE_ROUTE}/links")
        assert bad_hdr.status == 400

        # Invalid JSON -> 400
        bad_json = await client.post(
            f"{BASE_ROUTE}/handshakes/initiate",
            headers=alpha_headers,
            data="not-json",
        )
        assert bad_json.status == 400

        # SSRF blocked -> 400
        ssrf_resp = await client.post(
            f"{BASE_ROUTE}/handshakes/initiate",
            headers=alpha_headers,
            json={
                "peer_org_id": "org-beta",
                "peer_endpoint": "https://169.254.169.254/latest",
            },
        )
        assert ssrf_resp.status == 400
        assert (await ssrf_resp.json())["error"]["code"] == "SSRF_BLOCKED"

        # 1. Initiate Handshake
        init_resp = await client.post(
            f"{BASE_ROUTE}/handshakes/initiate",
            headers=alpha_headers,
            json={
                "peer_org_id": "org-beta",
                "peer_endpoint": "https://federation.org-beta.example/v2",
                "requested_scopes": ["dataset:read", "media:download"],
            },
        )
        assert init_resp.status == 201
        challenge = await init_resp.json()
        link_id = challenge["link_id"]

        # 2. Complete Handshake
        peer_sig = compute_challenge_signature(
            "http-beta-secret",
            link_id=link_id,
            tenant_id="org-alpha",
            peer_org_id="org-beta",
            challenge_nonce=challenge["challenge_nonce"],
            negotiated_cipher="AES-256-GCM",
        )
        comp_resp = await client.post(
            f"{BASE_ROUTE}/handshakes/{link_id}/complete",
            headers=alpha_headers,
            json={
                "peer_org_id": "org-beta",
                "peer_shared_secret": "http-beta-secret",
                "peer_signature": peer_sig,
                "peer_scopes": ["dataset:read", "media:download"],
            },
        )
        assert comp_resp.status == 200
        comp_body = await comp_resp.json()
        assert comp_body["status"] == "active"
        assert comp_body["sla_met"] is True

        # 3. List & Get Links (+ IDOR 403)
        list_resp = await client.get(f"{BASE_ROUTE}/links", headers=alpha_headers)
        assert list_resp.status == 200
        assert (await list_resp.json())["count"] == 1

        get_resp = await client.get(f"{BASE_ROUTE}/links/{link_id}", headers=alpha_headers)
        assert get_resp.status == 200

        idor_resp = await client.get(f"{BASE_ROUTE}/links/{link_id}", headers=beta_headers)
        assert idor_resp.status == 403

        # 4. Publish & Discover Marketplace Listing
        pub_resp = await client.post(
            f"{BASE_ROUTE}/listings",
            headers=alpha_headers,
            json={
                "title": "Enterprise Video Archive",
                "description": "Curated 4K clips.",
                "license_spdx": "CC-BY-4.0",
                "pricing_tier": "enterprise_l1",
                "visibility": "federated",
                "task_bridge": {
                    "taskId": "tsk-http-1",
                    "name": "archive.mp4",
                    "category": "video",
                    "fileSize": 2048000,
                },
            },
        )
        assert pub_resp.status == 201
        listing_id = (await pub_resp.json())["listing_id"]

        disc_resp = await client.get(f"{BASE_ROUTE}/listings", headers=beta_headers)
        assert disc_resp.status == 200
        assert (await disc_resp.json())["count"] == 1

        # 5. Grant, Verify, Revoke Share
        grant_resp = await client.post(
            f"{BASE_ROUTE}/shares/grant",
            headers=alpha_headers,
            json={
                "listing_id": listing_id,
                "link_id": link_id,
                "grantee_org_id": "org-beta",
                "scopes": ["dataset:read"],
                "ttl_seconds": 300,
            },
        )
        assert grant_resp.status == 201
        grant_body = await grant_resp.json()
        grant_id = grant_body["grant_id"]
        token = grant_body["access_token"]

        ver_ok = await client.post(
            f"{BASE_ROUTE}/shares/verify",
            json={
                "access_token": token,
                "requesting_org_id": "org-beta",
                "required_scope": "dataset:read",
            },
        )
        assert ver_ok.status == 200
        assert (await ver_ok.json())["valid"] is True

        rev_idor = await client.post(
            f"{BASE_ROUTE}/shares/{grant_id}/revoke",
            headers=beta_headers,
            json={"reason": "unauthorized_attempt"},
        )
        assert rev_idor.status == 403

        rev_ok = await client.post(
            f"{BASE_ROUTE}/shares/{grant_id}/revoke",
            headers=alpha_headers,
            json={"reason": "rotation"},
        )
        assert rev_ok.status == 200
        assert (await rev_ok.json())["status"] == "revoked"

        ver_after = await client.post(
            f"{BASE_ROUTE}/shares/verify",
            json={
                "access_token": token,
                "requesting_org_id": "org-beta",
                "required_scope": "dataset:read",
            },
        )
        assert ver_after.status == 403
        assert (await ver_after.json())["reason"] == "token_revoked"

        # 6. Metrics endpoint
        metrics_resp = await client.get(f"{BASE_ROUTE}/metrics")
        assert metrics_resp.status == 200
        metrics_body = await metrics_resp.json()
        assert metrics_body["counts"]["federation_links"] == 1
        assert metrics_body["counts"]["marketplace_listings"] == 1
        assert metrics_body["counts"]["share_grants"] == 1
        assert metrics_body["handshakes_completed"] == 1
        assert metrics_body["cloudevents_emitted"] >= 5

        # Validate every emitted CloudEvent against schema
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        for ev in adapter.event_emitter.events:
            _validate_against_schema(ev, schema)
            assert adapter.event_emitter.verify_event(ev) is True
