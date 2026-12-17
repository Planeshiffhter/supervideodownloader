"""Comprehensive test suite for R13-F38 Standalone Web Application."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from apps.web import APP_VERSION, CONTRACT_VERSION, FEATURE_ID, OWNERSHIP, create_web_app
from apps.web.src.api.typed_client import (
    SESSIONS_TABLE,
    OptimisticMutationManager,
    ServiceCircuitBreaker,
    SiblingServiceSpec,
    TypedWebApiClient,
    WorkspaceSessionStore,
)
from apps.web.src.routes.web_app_routes import (
    API_CLIENT_KEY,
    OIDC_VERIFIER_KEY,
    REBAC_GUARD_KEY,
    WebVitalsBudgetTracker,
)
from apps.web.src.shell.oidc_guard import (
    ApiMcpKeyManager,
    AuthenticationError,
    AuthorizationError,
    CrossTenantAccessError,
    OidcSsoVerifier,
    TokenExpiredError,
    WorkspaceRebacGuard,
    build_dtcg_token_bundle,
    compute_contrast_ratio,
    mint_sso_token,
    validate_dtcg_token_bundle,
    validate_wcag_22_aa,
)

TEST_SECRET = "unit-test-supervideodownloader-f38-secret"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "contracts" / "col-21" / "contracts.ui.webshell.npm.v1.schema.json"


def _auth_headers(
    *,
    user_id: str = "user-alice",
    tenant_id: str = "tenant-alpha",
    roles: list[str] | None = None,
    auth_method: str = "oidc",
    passkey_attested: bool = False,
    saml_assertion_id: str | None = None,
    allowed_tenants: list[str] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    token = mint_sso_token(
        secret=TEST_SECRET,
        user_id=user_id,
        tenant_id=tenant_id,
        roles=roles if roles is not None else ["admin"],
        auth_method=auth_method,  # type: ignore[arg-type]
        passkey_attested=passkey_attested,
        saml_assertion_id=saml_assertion_id,
        allowed_tenants=allowed_tenants,
    )
    headers = {"Authorization": f"Bearer {token}"}
    if extra_headers is not None:
        headers.update(extra_headers)
    return headers


def _validate_against_schema(instance: Any, schema: dict[str, Any], root_schema: dict[str, Any], path: str = "$") -> None:
    """Strict pure-Python JSON Schema draft 2020-12 validator for COL-21 contract verification."""
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/"), f"Unsupported $ref at {path}: {ref}"
        def_name = ref.split("/")[-1]
        _validate_against_schema(instance, root_schema["$defs"][def_name], root_schema, path)
        return

    if "const" in schema:
        assert instance == schema["const"], f"At {path}: expected const {schema['const']!r}, got {instance!r}"

    if "enum" in schema:
        assert instance in schema["enum"], f"At {path}: {instance!r} not in enum {schema['enum']!r}"

    expected_type = schema.get("type")
    if expected_type == "object":
        assert isinstance(instance, dict), f"At {path}: expected object, got {type(instance).__name__}"
        for req in schema.get("required", []):
            assert req in instance, f"At {path}: missing required key {req!r}"
        props = schema.get("properties", {})
        add_props = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in props:
                _validate_against_schema(value, props[key], root_schema, f"{path}.{key}")
            elif add_props is False:
                raise AssertionError(f"At {path}: unexpected additional property {key!r}")
            elif isinstance(add_props, dict):
                _validate_against_schema(value, add_props, root_schema, f"{path}.{key}")
    elif expected_type == "array":
        assert isinstance(instance, list), f"At {path}: expected array, got {type(instance).__name__}"
        if "minItems" in schema:
            assert len(instance) >= schema["minItems"], f"At {path}: len {len(instance)} < minItems {schema['minItems']}"
        if "maxItems" in schema:
            assert len(instance) <= schema["maxItems"], f"At {path}: len {len(instance)} > maxItems {schema['maxItems']}"
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(instance):
                _validate_against_schema(item, item_schema, root_schema, f"{path}[{idx}]")
    elif expected_type == "string":
        assert isinstance(instance, str), f"At {path}: expected string, got {type(instance).__name__}"
        if "minLength" in schema:
            assert len(instance) >= schema["minLength"], f"At {path}: string too short"
    elif expected_type == "boolean":
        assert isinstance(instance, bool), f"At {path}: expected boolean, got {type(instance).__name__}"
    elif expected_type == "integer":
        assert isinstance(instance, int) and not isinstance(instance, bool), f"At {path}: expected integer"
        if "minimum" in schema:
            assert instance >= schema["minimum"], f"At {path}: {instance} < minimum {schema['minimum']}"
        if "maximum" in schema:
            assert instance <= schema["maximum"], f"At {path}: {instance} > maximum {schema['maximum']}"
    elif expected_type == "number":
        assert isinstance(instance, (int, float)) and not isinstance(instance, bool), f"At {path}: expected number"
        if "minimum" in schema:
            assert instance >= schema["minimum"], f"At {path}: {instance} < minimum {schema['minimum']}"
        if "maximum" in schema:
            assert instance <= schema["maximum"], f"At {path}: {instance} > maximum {schema['maximum']}"
        if "exclusiveMaximum" in schema:
            assert instance < schema["exclusiveMaximum"], f"At {path}: {instance} >= exclusiveMaximum"


def test_package_metadata() -> None:
    assert APP_VERSION == "1.0.0"
    assert FEATURE_ID == "R13-F38"
    assert OWNERSHIP == "THIN-ADAPTER"
    assert CONTRACT_VERSION == "contracts.ui.webshell.npm.v1"


def test_oidc_saml_and_passkey_token_verification() -> None:
    verifier = OidcSsoVerifier(signing_secret=TEST_SECRET)

    oidc_token = mint_sso_token(
        secret=TEST_SECRET,
        user_id="u-oidc",
        tenant_id="t-1",
        roles=["operator"],
        auth_method="oidc",
    )
    principal = verifier.verify_token(f"Bearer {oidc_token}")
    assert principal.user_id == "u-oidc"
    assert principal.tenant_id == "t-1"
    assert principal.auth_method == "oidc"
    assert principal.passkey_attested is False

    saml_token = mint_sso_token(
        secret=TEST_SECRET,
        user_id="u-saml",
        tenant_id="t-1",
        roles=["admin"],
        auth_method="saml",
        saml_assertion_id="saml-assert-9876",
    )
    saml_principal = verifier.verify_token(saml_token)
    assert saml_principal.auth_method == "saml"
    assert saml_principal.saml_assertion_id == "saml-assert-9876"

    passkey_token = mint_sso_token(
        secret=TEST_SECRET,
        user_id="u-pk",
        tenant_id="t-1",
        roles=["owner"],
        auth_method="passkey",
        passkey_attested=True,
    )
    pk_principal = verifier.verify_token(passkey_token)
    assert pk_principal.auth_method == "passkey"
    assert pk_principal.passkey_attested is True

    # Revoked token must fail
    verifier.revoke_token(pk_principal.jti)
    with pytest.raises(AuthenticationError, match="revoked"):
        verifier.verify_token(passkey_token)

    # Expired token must raise TokenExpiredError
    expired = mint_sso_token(
        secret=TEST_SECRET,
        user_id="u-exp",
        tenant_id="t-1",
        roles=["viewer"],
        expires_in_seconds=-120,
    )
    with pytest.raises(TokenExpiredError):
        verifier.verify_token(expired)

    # Future nbf token must fail
    future_nbf = mint_sso_token(
        secret=TEST_SECRET,
        user_id="u-nbf",
        tenant_id="t-1",
        roles=["viewer"],
        not_before_offset_seconds=300,
    )
    with pytest.raises(AuthenticationError, match="not yet valid"):
        verifier.verify_token(future_nbf)

    # Bad signature, issuer, audience, unattested passkey, missing SAML assertion
    wrong_sig = mint_sso_token(secret="different-signing-key-123456", user_id="u", tenant_id="t", roles=["viewer"])
    with pytest.raises(AuthenticationError, match="signature"):
        verifier.verify_token(wrong_sig)

    bad_iss = mint_sso_token(secret=TEST_SECRET, user_id="u", tenant_id="t", roles=["viewer"], issuer="https://evil.example")
    with pytest.raises(AuthenticationError, match="issuer"):
        verifier.verify_token(bad_iss)

    bad_aud = mint_sso_token(secret=TEST_SECRET, user_id="u", tenant_id="t", roles=["viewer"], audience="other-app")
    with pytest.raises(AuthenticationError, match="audience"):
        verifier.verify_token(bad_aud)

    unattested_pk = mint_sso_token(
        secret=TEST_SECRET, user_id="u", tenant_id="t", roles=["owner"], auth_method="passkey", passkey_attested=False
    )
    with pytest.raises(AuthenticationError, match="passkey_attested"):
        verifier.verify_token(unattested_pk)

    bad_saml = mint_sso_token(
        secret=TEST_SECRET, user_id="u", tenant_id="t", roles=["admin"], auth_method="saml", saml_assertion_id=None
    )
    with pytest.raises(AuthenticationError, match="saml_assertion_id"):
        verifier.verify_token(bad_saml)

    with pytest.raises(AuthenticationError):
        verifier.verify_token("not.a.valid.jwt.token")

    with pytest.raises(ValueError):
        OidcSsoVerifier(signing_secret="short")


def test_rebac_guard_fail_closed_and_cross_tenant_idor() -> None:
    verifier = OidcSsoVerifier(signing_secret=TEST_SECRET)
    guard = WorkspaceRebacGuard()

    viewer = verifier.verify_token(
        mint_sso_token(secret=TEST_SECRET, user_id="u-view", tenant_id="tenant-a", roles=["viewer"])
    )
    owner_a = verifier.verify_token(
        mint_sso_token(
            secret=TEST_SECRET,
            user_id="u-owner",
            tenant_id="tenant-a",
            roles=["owner"],
            auth_method="passkey",
            passkey_attested=True,
        )
    )

    # Viewer can read queue but cannot write queue or access rpc
    guard.enforce(viewer, resource_type="queue", action="read")
    with pytest.raises(AuthorizationError):
        guard.enforce(viewer, resource_type="queue", action="write")
    with pytest.raises(AuthorizationError):
        guard.enforce(viewer, resource_type="rpc", action="read")
    with pytest.raises(AuthorizationError):
        guard.enforce(viewer, resource_type="unknown_resource", action="read")

    # Cross-tenant IDOR must fail even for owner
    with pytest.raises(CrossTenantAccessError):
        guard.enforce(owner_a, resource_type="queue", action="read", target_tenant_id="tenant-b")

    # Explicit resource-level relation grant and revoke within same tenant
    guard.grant_relation(
        tenant_id="tenant-a",
        user_id="u-view",
        resource_type="feeds",
        resource_id="feed-42",
        relation="editor",
    )
    guard.enforce(viewer, resource_type="feeds", action="write", resource_id="feed-42")
    guard.revoke_relation(
        tenant_id="tenant-a",
        user_id="u-view",
        resource_type="feeds",
        resource_id="feed-42",
        relation="editor",
    )
    with pytest.raises(AuthorizationError):
        guard.enforce(viewer, resource_type="feeds", action="write", resource_id="feed-42")

    # Passkey step-up check
    with pytest.raises(AuthorizationError):
        guard.enforce(viewer, resource_type="queue", action="read", require_passkey=True)
    guard.enforce(owner_a, resource_type="billing", action="admin", require_passkey=True)

    perms = guard.describe_principal_permissions(viewer)
    assert "queue" in perms and "read" in perms["queue"]


def test_api_mcp_key_manager_lifecycle_and_tenant_isolation() -> None:
    mgr = ApiMcpKeyManager()
    rec, secret = mgr.issue_key(
        tenant_id="tenant-a",
        user_id="u-admin",
        key_type="mcp",
        label="Claude Desktop MCP",
        scopes=["queue:read", "queue:write"],
    )
    assert secret.startswith("svd_mcp_")
    assert len(mgr.list_keys("tenant-a")) == 1
    assert len(mgr.list_keys("tenant-b")) == 0

    verified = mgr.verify_key(secret, expected_tenant_id="tenant-a", required_scope="queue:write")
    assert verified.key_id == rec.key_id

    with pytest.raises(CrossTenantAccessError):
        mgr.verify_key(secret, expected_tenant_id="tenant-b")
    with pytest.raises(AuthorizationError):
        mgr.verify_key(secret, expected_tenant_id="tenant-a", required_scope="billing:admin")
    with pytest.raises(CrossTenantAccessError):
        mgr.revoke_key(tenant_id="tenant-b", key_id=rec.key_id)

    rotated_rec, rotated_secret = mgr.rotate_key(tenant_id="tenant-a", key_id=rec.key_id, actor_user_id="u-admin")
    assert rotated_rec.key_id != rec.key_id
    with pytest.raises(AuthenticationError, match="revoked"):
        mgr.verify_key(secret)
    assert mgr.verify_key(rotated_secret, expected_tenant_id="tenant-a").key_id == rotated_rec.key_id


def test_dtcg_tokens_and_wcag_22_aa_validation() -> None:
    for theme in ("dark", "light"):
        bundle = build_dtcg_token_bundle(theme=theme)  # type: ignore[arg-type]
        assert validate_dtcg_token_bundle(bundle) == []
        report = validate_wcag_22_aa(bundle)
        assert report["standard"] == "WCAG 2.2 AA"
        assert report["passed"] is True
        assert report["critical_violations"] == 0
        assert report["warnings"] == 0

    assert compute_contrast_ratio("#FFFFFF", "#000000") == 21.0

    # Mutated low-contrast & small-target bundle must fail WCAG 2.2 AA
    broken = build_dtcg_token_bundle("light")
    broken["tokens"]["color"]["text"]["primary"]["$value"] = "#E5E7EB"
    broken["a11y_metadata"]["min_target_size_px"] = 16
    broken["a11y_metadata"]["focus_ring_px"] = 1
    broken["a11y_metadata"]["skip_link"] = False
    broken["a11y_metadata"]["aria_live_regions"] = []
    failed_report = validate_wcag_22_aa(broken)
    assert failed_report["passed"] is False
    assert failed_report["critical_violations"] >= 4
    assert failed_report["warnings"] == 1


def test_sqlite_session_store_persistence_and_schema(tmp_path: Path) -> None:
    db_file = tmp_path / "f38_sessions.sqlite3"
    with WorkspaceSessionStore(db_path=db_file) as store:
        created = store.upsert_session(
            tenant_id="tenant-alpha",
            user_id="user-alice",
            prefs={"theme": "light", "billing_tier": "pro_cloud_relay"},
        )
        assert created.prefs["theme"] == "light"
        assert store.get_session_by_id(session_id=created.id, tenant_id="tenant-alpha") is not None
        assert store.get_session_by_id(session_id=created.id, tenant_id="tenant-beta") is None
        assert len(store.list_tenant_sessions("tenant-alpha")) == 1

    # Verify exact table and column schema directly in SQLite
    conn = sqlite3.connect(str(db_file))
    try:
        cols = [row[1] for row in conn.execute(f"PRAGMA table_info({SESSIONS_TABLE})").fetchall()]
        assert cols == ["id", "tenant_id", "user_id", "prefs_jsonb", "updated_at"]
    finally:
        conn.close()

    # Re-open and verify persistence + delete
    with WorkspaceSessionStore(db_path=db_file) as reopened:
        loaded = reopened.get_session(tenant_id="tenant-alpha", user_id="user-alice")
        assert loaded is not None
        assert loaded.id == created.id
        assert loaded.prefs["billing_tier"] == "pro_cloud_relay"
        assert reopened.delete_session(tenant_id="tenant-alpha", user_id="user-alice") is True
        assert reopened.get_session(tenant_id="tenant-alpha", user_id="user-alice") is None


async def test_optimistic_mutation_manager_commit_and_rollback() -> None:
    mgr = OptimisticMutationManager()
    mgr.seed_collection("tenant-a", "queue", [{"id": "dl_1", "status": "downloading"}])

    async def _succeed(item: dict[str, Any]) -> dict[str, Any]:
        item["status"] = "queued"
        return item

    res_ok = await mgr.apply_optimistic(
        tenant_id="tenant-a",
        collection="queue",
        op="add",
        item={"id": "dl_2", "url": "https://example.org/a.mp4"},
        remote_commit=_succeed,
    )
    assert res_ok.ok is True
    assert res_ok.rolled_back is False
    assert len(mgr.get_items("tenant-a", "queue")) == 2
    assert mgr.get_version("tenant-a", "queue") == 2

    async def _fail(_item: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("R22/R08 relay timeout")

    res_fail = await mgr.apply_optimistic(
        tenant_id="tenant-a",
        collection="queue",
        op="add",
        item={"id": "dl_3", "url": "https://example.org/b.mp4"},
        remote_commit=_fail,
    )
    assert res_fail.ok is False
    assert res_fail.rolled_back is True
    assert "R22/R08 relay timeout" in (res_fail.error or "")
    # State and version must be deterministically restored
    assert len(mgr.get_items("tenant-a", "queue")) == 2
    assert mgr.get_version("tenant-a", "queue") == 2

    # Update & remove operations
    res_upd = await mgr.apply_optimistic(
        tenant_id="tenant-a",
        collection="queue",
        op="update",
        item={"id": "dl_2", "status": "paused"},
    )
    assert res_upd.ok is True
    res_del = await mgr.apply_optimistic(
        tenant_id="tenant-a",
        collection="queue",
        op="remove",
        item={"id": "dl_2"},
    )
    assert res_del.ok is True
    assert len(mgr.get_items("tenant-a", "queue")) == 1
    assert len(mgr.get_audit_log("tenant-a")) == 4


def test_circuit_breaker_half_open_transition() -> None:
    spec = SiblingServiceSpec("R20", "Mirror", "cache", "offline")
    cb = ServiceCircuitBreaker(spec=spec, failure_threshold=2, recovery_timeout_seconds=10.0)
    assert cb.is_available() is True
    cb.record_failure("err1")
    assert cb.state == "closed"
    cb.record_failure("err2")
    assert cb.state == "open"
    assert cb.is_available() is False
    future = datetime.now(UTC) + timedelta(seconds=15)
    assert cb.is_available(now=future) is True
    assert cb.state == "half_open"
    cb.record_success(latency_ms=4.2)
    assert cb.state == "closed"


async def test_all_routes_bootstrap_billing_onboarding_and_schema_conformance(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    app = create_web_app(signing_secret=TEST_SECRET, db_path=tmp_path / "web.sqlite3")
    headers = _auth_headers(roles=["owner"], auth_method="passkey", passkey_attested=True)

    async with TestClient(TestServer(app)) as client:
        # 1. GET /api/v2/session/bootstrap
        resp = await client.get("/api/v2/session/bootstrap", headers=headers)
        assert resp.status == 200
        bootstrap = await resp.json()
        _validate_against_schema(bootstrap, schema["$defs"]["SessionBootstrapResponse"], schema)
        _validate_against_schema(bootstrap["design_tokens"], schema["$defs"]["DtcgTokenBundle"], schema)
        _validate_against_schema(bootstrap["accessibility"], schema["$defs"]["WcagAuditReport"], schema)

        assert bootstrap["ownership"]["p8_dependency"] is False
        assert bootstrap["ownership"]["standalone_mode"] is True
        assert bootstrap["onboarding"]["target_seconds"] == 120
        assert bootstrap["onboarding"]["total_estimated_seconds"] <= 120
        assert bootstrap["accessibility"]["critical_violations"] == 0

        tier_prices = {t["name"]: t["monthly_usd"] for t in bootstrap["billing_tiers"]}
        assert tier_prices == {
            "Free Local Desktop": 0,
            "Pro Cloud Relay": 12,
            "Team Archive API": 49,
            "Enterprise Bulk Ingest": 299,
        }

        # 2. GET /queue & POST /queue
        q_resp = await client.get("/queue", headers=headers)
        assert q_resp.status == 200
        q_data = await q_resp.json()
        assert len(q_data["speed_graph"]) == 5
        assert q_data["active_count"] >= 1

        enq_resp = await client.post(
            "/queue",
            headers=headers,
            json={"url": "https://cdn.example.org/video.mkv", "filename": "video.mkv", "priority": "high"},
        )
        assert enq_resp.status == 201
        enq_data = await enq_resp.json()
        assert enq_data["mutation"]["ok"] is True
        assert enq_data["mutation"]["rolled_back"] is False

        # Invalid URL scheme returns 400
        bad_url = await client.post("/queue", headers=headers, json={"url": "ftp://example.org/file.bin"})
        assert bad_url.status == 400

        # 3. GET /feeds
        feeds_resp = await client.get("/feeds", headers=headers)
        assert feeds_resp.status == 200
        feeds_data = await feeds_resp.json()
        assert feeds_data["auto_grab_enabled"] is True
        assert len(feeds_data["feeds"]) >= 1

        # 4. GET /storage
        storage_resp = await client.get("/storage", headers=headers)
        assert storage_resp.status == 200
        storage_data = await storage_resp.json()
        assert "cloudflare_r2" in storage_data["supported_providers"]
        assert "aws_s3" in storage_data["supported_providers"]

        # 5. GET /rpc & POST /rpc (issue, rotate, revoke)
        rpc_issue = await client.post(
            "/rpc",
            headers=headers,
            json={"operation": "issue", "key_type": "api", "label": "CI Runner", "scopes": ["queue:write"]},
        )
        assert rpc_issue.status == 201
        issued = await rpc_issue.json()
        key_id = issued["key"]["key_id"]
        assert issued["secret"].startswith("svd_api_")

        rpc_list = await client.get("/rpc", headers=headers)
        assert rpc_list.status == 200
        assert len((await rpc_list.json())["keys"]) == 1

        rpc_rot = await client.post("/rpc", headers=headers, json={"operation": "rotate", "key_id": key_id})
        assert rpc_rot.status == 200
        rotated_id = (await rpc_rot.json())["key"]["key_id"]

        rpc_rev = await client.post("/rpc", headers=headers, json={"operation": "revoke", "key_id": rotated_id})
        assert rpc_rev.status == 200
        assert (await rpc_rev.json())["key"]["revoked"] is True

        # 6. GET /settings & PATCH /settings
        patch_resp = await client.patch(
            "/settings",
            headers=headers,
            json={"theme": "light", "billing_tier": "team_archive_api", "completed_onboarding_steps": ["verify_sso"]},
        )
        assert patch_resp.status == 200
        settings_resp = await client.get("/settings", headers=headers)
        assert settings_resp.status == 200
        settings_data = await settings_resp.json()
        assert settings_data["billing"]["active_tier_id"] == "team_archive_api"
        assert settings_data["session"]["prefs"]["theme"] == "light"

        # Invalid settings values
        assert (await client.patch("/settings", headers=headers, json={"theme": "neon"})).status == 400
        assert (await client.patch("/settings", headers=headers, json={"billing_tier": "unknown"})).status == 400

        # 7. GET /api/v2/command-palette (Cmd/Ctrl+K)
        cp_resp = await client.get("/api/v2/command-palette?q=mirror", headers=headers)
        assert cp_resp.status == 200
        cp_data = await cp_resp.json()
        _validate_against_schema(cp_data, schema["$defs"]["CommandPaletteResponse"], schema)
        assert cp_data["hotkey"] == "Cmd/Ctrl+K"
        assert cp_data["results"][0]["route"] == "/storage"

        # 8. GET & POST /api/v2/web-vitals
        vitals_get = await client.get("/api/v2/web-vitals", headers=headers)
        assert vitals_get.status == 200
        assert (await vitals_get.json())["within_budget"] is True

        vitals_bad = await client.post(
            "/api/v2/web-vitals",
            headers=headers,
            json={"lcp_ms": 1450.0, "cls": 0.08, "inp_ms": 135.0},
        )
        assert vitals_bad.status == 422
        bad_report = await vitals_bad.json()
        assert bad_report["within_budget"] is False
        assert {v["metric"] for v in bad_report["violations"]} == {"LCP", "CLS", "INP"}


async def test_optimistic_queue_rollback_via_http() -> None:
    async def _failing_relay(_item: dict[str, Any]) -> dict[str, Any]:
        raise ConnectionError("Relay R22/R08 rejected enqueue")

    app = create_web_app(signing_secret=TEST_SECRET, queue_remote_commit=_failing_relay)
    headers = _auth_headers(roles=["operator"])

    async with TestClient(TestServer(app)) as client:
        before = await (await client.get("/queue", headers=headers)).json()
        initial_count = len(before["items"])
        initial_version = before["state_version"]

        post_resp = await client.post(
            "/queue",
            headers=headers,
            json={"url": "https://cdn.example.org/fail.mp4", "filename": "fail.mp4"},
        )
        assert post_resp.status == 409
        body = await post_resp.json()
        assert body["error"]["code"] == "OPTIMISTIC_MUTATION_ROLLED_BACK"
        assert body["mutation"]["rolled_back"] is True

        after = await (await client.get("/queue", headers=headers)).json()
        assert len(after["items"]) == initial_count
        assert after["state_version"] == initial_version


async def test_degraded_mode_standalone_when_all_siblings_offline() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    async def _offline_probe(_service_id: str) -> bool:
        await asyncio.sleep(0.005)
        return False

    app = create_web_app(signing_secret=TEST_SECRET, sibling_probe=_offline_probe)
    headers = _auth_headers(roles=["admin"])

    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/api/v2/session/bootstrap", headers=headers)
        assert resp.status == 200
        data = await resp.json()
        _validate_against_schema(data, schema["$defs"]["SessionBootstrapResponse"], schema)

        assert data["banner_evaluation_ms"] < 500.0
        assert data["feature_flags"]["source"] == "standalone_fallback"
        banner_ids = {b["service_id"] for b in data["degraded_banners"]}
        assert banner_ids == {"R22/R08", "R07/R16", "R20", "R38"}
        for banner in data["degraded_banners"]:
            _validate_against_schema(banner, schema["$defs"]["DegradedBanner"], schema)
            assert banner["standalone_operational"] is True
            assert banner["evaluation_ms"] < 500.0

        # Standalone routes remain fully operational while siblings are offline
        for route in ("/queue", "/feeds", "/storage", "/rpc", "/settings"):
            r = await client.get(route, headers=headers)
            assert r.status == 200


async def test_cross_tenant_idor_and_role_enforcement_on_routes() -> None:
    app = create_web_app(signing_secret=TEST_SECRET)
    viewer_headers = _auth_headers(user_id="u-v", tenant_id="tenant-a", roles=["viewer"])
    idor_headers = _auth_headers(
        user_id="u-a",
        tenant_id="tenant-a",
        roles=["owner"],
        extra_headers={"X-Tenant-Id": "tenant-b"},
    )

    async with TestClient(TestServer(app)) as client:
        # Missing auth returns 401
        assert (await client.get("/api/v2/session/bootstrap")).status == 401

        # Cross-tenant header IDOR returns 403
        idor_resp = await client.get("/queue", headers=idor_headers)
        assert idor_resp.status == 403
        assert (await idor_resp.json())["error"]["code"] == "CROSS_TENANT_IDOR_DENIED"

        # Cross-tenant body IDOR on POST /queue returns 403
        owner_headers = _auth_headers(user_id="u-a", tenant_id="tenant-a", roles=["owner"])
        body_idor = await client.post(
            "/queue",
            headers=owner_headers,
            json={"url": "https://cdn.example.org/x.mp4", "tenant_id": "tenant-b"},
        )
        assert body_idor.status == 403

        # Viewer cannot POST /queue, GET /rpc, or see RPC commands in command palette
        assert (await client.post("/queue", headers=viewer_headers, json={"url": "https://cdn.example.org/x.mp4"})).status == 403
        assert (await client.get("/rpc", headers=viewer_headers)).status == 403

        cp = await (await client.get("/api/v2/command-palette", headers=viewer_headers)).json()
        cmd_ids = {entry["id"] for entry in cp["results"]}
        assert "nav.queue" in cmd_ids
        assert "nav.rpc" not in cmd_ids
        assert "action.queue.enqueue" not in cmd_ids


def test_web_vitals_tracker_validation() -> None:
    tracker = WebVitalsBudgetTracker()
    assert tracker.report()["within_budget"] is True
    with pytest.raises(ValueError):
        tracker.record(lcp_ms=-1.0, cls=0.01, inp_ms=20.0)


def test_typed_client_direct_sibling_status_and_flags() -> None:
    client = TypedWebApiClient()
    try:
        client.set_remote_feature_flags("tenant-x", {"mcp_token_console": False})
        flags, source = client.get_feature_flags("tenant-x")
        assert source == "r16"
        assert flags["mcp_token_console"] is False

        client.set_sibling_status("R07/R16", online=False)
        fallback_flags, fallback_source = client.get_feature_flags("tenant-x")
        assert fallback_source == "standalone_fallback"
        assert fallback_flags["mcp_token_console"] is True

        client.set_sibling_status("R07/R16", online=True)
        _, restored_source = client.get_feature_flags("tenant-x")
        assert restored_source == "r16"
    finally:
        client.close()
