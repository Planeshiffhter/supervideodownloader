"""Comprehensive pytest suite for R13-F32 Sandboxed Plugin & Marketplace Hook Runtime."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from plugins.runtime import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    CONTRACT_TIER,
    CONTRACT_VERSION,
    MAX_COLD_START_SLA_MS,
    MAX_FALLBACK_SLA_MS,
    OWNER_ID,
    SERVICE_APP_KEY,
    AuthContext,
    CapabilityViolationError,
    CircuitBreaker,
    CoreProviderUnavailableError,
    ManifestVerificationError,
    MarketplaceVerificationClient,
    OTelRingBufferEmitter,
    PluginManifest,
    RBACDeniedError,
    RuntimeFeatureFlags,
    SandboxBudgetExceededError,
    SandboxedHookDispatcher,
    SandboxedPluginMarketplaceHookRuntimeService,
    SandboxSecurityError,
    SQLiteExtensionRepository,
    SSRFValidationError,
    StandaloneRBACAuthorizer,
    create_runtime_app,
    sign_manifest_payload,
    validate_cloudevent_against_schema,
    validate_egress_url,
)

SIGNING_SECRET = "r13-f32-test-marketplace-secret-key"
SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "core-unique"
    / "com.aether.r13.sandboxed_plugin_marketplace_hook_runtime.v1.schema.json"
)

VALID_HOOK_SOURCE = """
def run(ctx):
    items = ctx.read_queue()
    hook_in = ctx.get_input()
    tag = hook_in.get("tag", "hd")
    ctx.transform_metadata({"queue_len": len(items), "tag": tag})
    ctx.emit_webhook("https://hooks.example.com/v1/notify", {"count": len(items), "tag": tag})
    return {"processed": len(items), "tag": tag}
""".strip()


def _load_core_unique_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _make_signed_manifest_dict(
    *,
    plugin_name: str = "hd-metadata-enricher",
    plugin_version: str = "1.2.0",
    entrypoint_hook: str = "run",
    capabilities: list[str] | None = None,
    source_code: str = VALID_HOOK_SOURCE,
    egress_allowlist: list[str] | None = None,
    registry_url: str | None = "https://marketplace.example.com/v1/verify",
    signing_secret: str = SIGNING_SECRET,
) -> dict[str, Any]:
    caps = (
        capabilities
        if capabilities is not None
        else ["read:queue", "transform:metadata", "emit:webhook", "net:egress_allowlist"]
    )
    allowlist = egress_allowlist if egress_allowlist is not None else ["hooks.example.com"]
    code_sha256, signature = sign_manifest_payload(
        plugin_name=plugin_name,
        plugin_version=plugin_version,
        entrypoint_hook=entrypoint_hook,
        capabilities=caps,
        source_code=source_code,
        signing_secret=signing_secret,
        egress_allowlist=allowlist,
        registry_url=registry_url,
    )
    return {
        "plugin_name": plugin_name,
        "plugin_version": plugin_version,
        "entrypoint_hook": entrypoint_hook,
        "capabilities": caps,
        "source_code": source_code,
        "code_sha256": code_sha256,
        "marketplace_signature": signature,
        "egress_allowlist": allowlist,
        "registry_url": registry_url,
    }


def _headers(
    *,
    tenant_id: str = "tenant-alpha",
    subject_id: str = "user-1",
    roles: str = "operator",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str = "corr-test-001",
) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": tenant_id,
        "X-Subject-Id": subject_id,
        "X-Roles": roles,
        "X-Correlation-Id": correlation_id,
    }
    if idempotency_key is not None:
        hdrs["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        hdrs["X-Zed-Token"] = zed_token
    return hdrs


def _make_service(
    *,
    transport: Any = None,
    circuit_breaker: CircuitBreaker | None = None,
    authorizer: StandaloneRBACAuthorizer | None = None,
    feature_flags: RuntimeFeatureFlags | None = None,
    otel_emitter: OTelRingBufferEmitter | None = None,
) -> SandboxedPluginMarketplaceHookRuntimeService:
    async def _no_sleep(_seconds: float) -> None:
        return None

    client = MarketplaceVerificationClient(
        circuit_breaker=circuit_breaker or CircuitBreaker(),
        transport=transport,
        sleep_fn=_no_sleep,
        jitter_fn=lambda lo, hi: (lo + hi) / 2.0,
    )
    return SandboxedPluginMarketplaceHookRuntimeService(
        repository=SQLiteExtensionRepository(":memory:"),
        dispatcher=SandboxedHookDispatcher(signing_secret=SIGNING_SECRET),
        authorizer=authorizer or StandaloneRBACAuthorizer(),
        marketplace_client=client,
        otel_emitter=otel_emitter,
        feature_flags=feature_flags,
    )


@asynccontextmanager
async def _open_client(service: SandboxedPluginMarketplaceHookRuntimeService):
    app = create_runtime_app(service)
    assert app[SERVICE_APP_KEY] is service
    async with TestClient(TestServer(app)) as client:
        yield client


# ---------------------------------------------------------------------------
# 1. Core-Unique CloudEvent Schema Validation
# ---------------------------------------------------------------------------


async def test_cloudevent_matches_core_unique_schema() -> None:
    schema = _load_core_unique_schema()
    service = _make_service()
    async with _open_client(service) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(idempotency_key="idem-schema-1"),
            json=_make_signed_manifest_dict(),
        )
        assert resp.status == 201
        payload = await resp.json()
        event = payload["cloudevent"]
        assert event["type"] == CLOUDEVENT_TYPE
        assert event["owner"] == OWNER_ID
        assert event["contract_tier"] == CONTRACT_TIER
        assert event["contract_version"] == CONTRACT_VERSION
        assert validate_cloudevent_against_schema(event, schema) == []

        ext_id = payload["extension"]["id"]
        exec_resp = await client.post(
            f"{API_BASE_PATH}/extensions/{ext_id}/execute",
            headers=_headers(),
            json={"hook_input": {"tag": "4k"}, "queue_snapshot": [{"id": "dl-1"}]},
        )
        assert exec_resp.status == 200
        exec_payload = await exec_resp.json()
        assert validate_cloudevent_against_schema(exec_payload["cloudevent"], schema) == []


def test_schema_validator_detects_contract_violations() -> None:
    schema = _load_core_unique_schema()
    bad_event = {
        "specversion": "2.0",
        "type": "wrong.type",
        "extra_field": True,
        "data": {"cold_start_ms": -5},
    }
    errors = validate_cloudevent_against_schema(bad_event, schema)
    assert any("specversion" in e for e in errors)
    assert any("extra_field" in e for e in errors)
    assert any("missing required field" in e for e in errors)


# ---------------------------------------------------------------------------
# 2. Manifest Signature, Checksum, AST Sandbox & Capability Enforcement
# ---------------------------------------------------------------------------


def test_manifest_verification_rejects_tampered_checksum_and_signature() -> None:
    dispatcher = SandboxedHookDispatcher(signing_secret=SIGNING_SECRET)

    valid_dict = _make_signed_manifest_dict()
    dispatcher.verify_manifest(PluginManifest.from_dict(valid_dict))

    tampered_checksum = dict(valid_dict)
    tampered_checksum["code_sha256"] = "0" * 64
    with pytest.raises(ManifestVerificationError, match="code_sha256"):
        dispatcher.verify_manifest(PluginManifest.from_dict(tampered_checksum))

    tampered_sig = dict(valid_dict)
    tampered_sig["marketplace_signature"] = "f" * 64
    with pytest.raises(ManifestVerificationError, match="signature"):
        dispatcher.verify_manifest(PluginManifest.from_dict(tampered_sig))

    unknown_cap = _make_signed_manifest_dict(capabilities=["read:queue", "exec:shell"])
    with pytest.raises(CapabilityViolationError, match="unsupported capabilities"):
        dispatcher.verify_manifest(PluginManifest.from_dict(unknown_cap))


@pytest.mark.parametrize(
    "malicious_source",
    [
        "import os\ndef run(ctx):\n    return {'x': 1}",
        "def run(ctx):\n    return {'x': eval('1+1')}",
        "def run(ctx):\n    return {'x': open('/etc/passwd')}",
        "def run(ctx):\n    return {'x': ctx.__class__.__mro__}",
        "def run(ctx):\n    while True:\n        pass",
        "class Escape:\n    pass\ndef run(ctx):\n    return {}",
        "@dec\ndef run(ctx):\n    return {}",
    ],
)
def test_sandbox_blocks_dangerous_ast_and_builtins(malicious_source: str) -> None:
    dispatcher = SandboxedHookDispatcher(signing_secret=SIGNING_SECRET)
    manifest = PluginManifest.from_dict(
        _make_signed_manifest_dict(source_code=malicious_source, capabilities=["read:queue"])
    )
    with pytest.raises(SandboxSecurityError):
        dispatcher.verify_manifest(manifest)


def test_sandbox_blocks_undeclared_capabilities_at_runtime() -> None:
    dispatcher = SandboxedHookDispatcher(signing_secret=SIGNING_SECRET)

    # Attempts read:queue without read:queue capability
    m_queue = PluginManifest.from_dict(
        _make_signed_manifest_dict(
            capabilities=["transform:metadata"],
            source_code="def run(ctx):\n    return {'q': ctx.read_queue()}",
        )
    )
    dispatcher.verify_manifest(m_queue)
    with pytest.raises(CapabilityViolationError, match="read:queue"):
        dispatcher.execute_hook(extension_id="ext_1", manifest=m_queue, hook_input={})

    # Attempts transform:metadata without transform:metadata capability
    m_meta = PluginManifest.from_dict(
        _make_signed_manifest_dict(
            capabilities=["read:queue"],
            source_code="def run(ctx):\n    ctx.transform_metadata({'a': 1})\n    return {}",
        )
    )
    with pytest.raises(CapabilityViolationError, match="transform:metadata"):
        dispatcher.execute_hook(extension_id="ext_2", manifest=m_meta, hook_input={})

    # Attempts emit:webhook without net:egress_allowlist
    m_hook = PluginManifest.from_dict(
        _make_signed_manifest_dict(
            capabilities=["emit:webhook"],
            source_code=(
                "def run(ctx):\n"
                "    ctx.emit_webhook('https://hooks.example.com/a', {'ok': True})\n"
                "    return {}"
            ),
        )
    )
    with pytest.raises(CapabilityViolationError, match="net:egress_allowlist"):
        dispatcher.execute_hook(extension_id="ext_3", manifest=m_hook, hook_input={})


def test_sandbox_enforces_budget_and_output_caps() -> None:
    dispatcher = SandboxedHookDispatcher(
        signing_secret=SIGNING_SECRET,
        max_output_bytes=64,
        max_iterations=50,
    )

    m_pow = PluginManifest.from_dict(
        _make_signed_manifest_dict(
            capabilities=["read:queue"],
            source_code="def run(ctx):\n    return {'n': 2 ** 500}",
        )
    )
    with pytest.raises(SandboxBudgetExceededError, match="Exponent"):
        dispatcher.verify_manifest(m_pow)

    m_loop = PluginManifest.from_dict(
        _make_signed_manifest_dict(
            capabilities=["read:queue"],
            source_code="def run(ctx):\n    s = sum(range(1000))\n    return {'s': s}",
        )
    )
    with pytest.raises(SandboxBudgetExceededError, match="Loop range"):
        dispatcher.execute_hook(extension_id="ext_loop", manifest=m_loop, hook_input={})

    m_big = PluginManifest.from_dict(
        _make_signed_manifest_dict(
            capabilities=["read:queue"],
            source_code="def run(ctx):\n    return {'data': 'x' * 500}",
        )
    )
    with pytest.raises(SandboxBudgetExceededError, match="max output byte cap"):
        dispatcher.execute_hook(extension_id="ext_big", manifest=m_big, hook_input={})


# ---------------------------------------------------------------------------
# 3. <20ms Sandboxed Hook Cold-Start SLA
# ---------------------------------------------------------------------------


def test_sandboxed_hook_cold_start_under_20ms_sla() -> None:
    dispatcher = SandboxedHookDispatcher(signing_secret=SIGNING_SECRET)
    manifest = PluginManifest.from_dict(_make_signed_manifest_dict())
    dispatcher.verify_manifest(manifest)

    result = dispatcher.execute_hook(
        extension_id="ext_sla",
        manifest=manifest,
        hook_input={"tag": "uhd"},
        queue_snapshot=({"id": "job-1"}, {"id": "job-2"}),
        bypass_compile_cache=True,
    )
    assert result.cold_start_ms < MAX_COLD_START_SLA_MS
    assert result.output == {"processed": 2, "tag": "uhd"}
    assert len(result.metadata_patches) == 1
    assert len(result.queued_webhooks) == 1
    assert result.queued_webhooks[0]["url"] == "https://hooks.example.com/v1/notify"
    assert result.degraded_fallback_used is False


# ---------------------------------------------------------------------------
# 4. Tenant Isolation, Cross-Tenant IDOR (404), & Idempotency (201/200/409)
# ---------------------------------------------------------------------------


async def test_idempotency_201_200_409_and_cross_tenant_idor_404() -> None:
    service = _make_service()
    async with _open_client(service) as client:
        manifest_a = _make_signed_manifest_dict(plugin_name="plugin-a")
        manifest_b = _make_signed_manifest_dict(plugin_name="plugin-b")

        # 201 Created
        r1 = await client.post(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(tenant_id="tenant-a", idempotency_key="key-1"),
            json=manifest_a,
        )
        assert r1.status == 201
        d1 = await r1.json()
        ext_id = d1["extension"]["id"]
        assert d1["idempotent_replay"] is False

        # 200 Idempotent replay
        r2 = await client.post(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(tenant_id="tenant-a", idempotency_key="key-1"),
            json=manifest_a,
        )
        assert r2.status == 200
        d2 = await r2.json()
        assert d2["extension"]["id"] == ext_id
        assert d2["idempotent_replay"] is True

        # 409 Idempotency conflict (different payload, same key)
        r3 = await client.post(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(tenant_id="tenant-a", idempotency_key="key-1"),
            json=manifest_b,
        )
        assert r3.status == 409
        d3 = await r3.json()
        assert d3["code"] == "IDEMPOTENCY_CONFLICT"

        # Tenant-A can read & list
        get_a = await client.get(
            f"{API_BASE_PATH}/extensions/{ext_id}",
            headers=_headers(tenant_id="tenant-a", roles="viewer"),
        )
        assert get_a.status == 200

        list_a = await client.get(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(tenant_id="tenant-a", roles="viewer"),
        )
        assert (await list_a.json())["count"] == 1

        # Cross-tenant IDOR -> 404 (not 403!)
        get_b = await client.get(
            f"{API_BASE_PATH}/extensions/{ext_id}",
            headers=_headers(tenant_id="tenant-b", roles="admin"),
        )
        assert get_b.status == 404

        exec_b = await client.post(
            f"{API_BASE_PATH}/extensions/{ext_id}/execute",
            headers=_headers(tenant_id="tenant-b", roles="admin"),
            json={"hook_input": {}},
        )
        assert exec_b.status == 404

        list_b = await client.get(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(tenant_id="tenant-b", roles="admin"),
        )
        assert (await list_b.json())["count"] == 0


# ---------------------------------------------------------------------------
# 5. SSRF Protection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/hook",
        "http://localhost:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.5/internal",
        "http://192.168.1.10/router",
        "http://2130706433/",
        "http://0x7f000001/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@hooks.example.com/v1",
        "https://service.local/api",
        "",
    ],
)
def test_ssrf_blocks_unsafe_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_egress_url(blocked_url)


def test_ssrf_enforces_egress_allowlist() -> None:
    safe = validate_egress_url(
        "https://hooks.example.com/v1/notify",
        allowed_hosts=frozenset({"hooks.example.com"}),
    )
    assert safe == "https://hooks.example.com/v1/notify"

    with pytest.raises(SSRFValidationError, match="net:egress_allowlist"):
        validate_egress_url(
            "https://evil.example.org/exfil",
            allowed_hosts=frozenset({"hooks.example.com"}),
        )


async def test_marketplace_verify_endpoint_blocks_ssrf_registry() -> None:
    service = _make_service()
    async with _open_client(service) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/marketplace/verify",
            headers=_headers(),
            json={
                "manifest": _make_signed_manifest_dict(),
                "registry_url": "http://169.254.169.254/latest/meta-data/",
            },
        )
        assert resp.status == 400
        body = await resp.json()
        assert body["code"] == "SSRF_BLOCKED"


# ---------------------------------------------------------------------------
# 6. Circuit Breaker (5 fails / 30s), 3 Jittered Retries, & <500ms Fallback
# ---------------------------------------------------------------------------


def test_circuit_breaker_5_fails_30s_recovery() -> None:
    now = [100.0]
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0])

    assert cb.state == "closed"
    for _ in range(4):
        cb.record_failure()
        assert cb.state == "closed"
        assert cb.allow_request() is True

    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False

    now[0] += 29.9
    assert cb.state == "open"

    now[0] += 0.2
    assert cb.state == "half_open"
    assert cb.allow_request() is True

    cb.record_success()
    assert cb.state == "closed"
    assert cb.consecutive_failures == 0


async def test_marketplace_retries_on_429_and_5xx_then_fallback_under_500ms() -> None:
    attempts: list[int] = []
    schema = _load_core_unique_schema()

    async def _always_503(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        attempts.append(1)
        return (429 if len(attempts) == 1 else 503), {"error": "overloaded"}

    service = _make_service(transport=_always_503)
    async with _open_client(service) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/marketplace/verify",
            headers=_headers(correlation_id="corr-fallback-1"),
            json={
                "manifest": _make_signed_manifest_dict(),
                "registry_url": "https://marketplace.example.com/v1/verify",
            },
        )
        assert resp.status == 200
        body = await resp.json()
        assert len(attempts) == 4  # 1 initial + 3 jittered retries
        assert len(service.marketplace_client.retry_delays) == 3
        assert body["marketplace_verified"] is False
        assert body["degraded_fallback_used"] is True
        assert body["fallback_latency_ms"] < MAX_FALLBACK_SLA_MS
        assert body["fallback_output"]["verified_locally"] is True
        assert body["error"]["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert body["error"]["retryable"] is True
        assert body["error"]["degraded_fallback_used"] is True
        assert body["error"]["correlation_id"] == "corr-fallback-1"
        assert validate_cloudevent_against_schema(body["cloudevent"], schema) == []


async def test_marketplace_verify_succeeds_when_provider_recovers() -> None:
    calls = [0]

    async def _flaky_then_ok(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        calls[0] += 1
        if calls[0] < 3:
            return 502, {"error": "bad gateway"}
        return 200, {"verified": True, "publisher": "aether-verified"}

    service = _make_service(transport=_flaky_then_ok)
    async with _open_client(service) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/marketplace/verify",
            headers=_headers(),
            json={
                "manifest": _make_signed_manifest_dict(),
                "registry_url": "https://marketplace.example.com/v1/verify",
            },
        )
        assert resp.status == 200
        body = await resp.json()
        assert calls[0] == 3
        assert body["marketplace_verified"] is True
        assert body["degraded_fallback_used"] is False
        assert body["provider_response"]["publisher"] == "aether-verified"


async def test_marketplace_open_circuit_raises_when_fallback_disabled() -> None:
    cb = CircuitBreaker(failure_threshold=1, recovery_timeout_seconds=30.0)
    cb.record_failure()
    service = _make_service(
        circuit_breaker=cb,
        feature_flags=RuntimeFeatureFlags(enable_builtin_fallback=False),
    )
    async with _open_client(service) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/marketplace/verify",
            headers=_headers(),
            json={
                "manifest": _make_signed_manifest_dict(),
                "registry_url": "https://marketplace.example.com/v1/verify",
            },
        )
        assert resp.status == 503
        body = await resp.json()
        assert body["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert body["retryable"] is True
        assert body["degraded_fallback_used"] is False


# ---------------------------------------------------------------------------
# 7. SSE Progress Streaming
# ---------------------------------------------------------------------------


async def test_sse_progress_streaming_and_idor_check() -> None:
    service = _make_service()
    async with _open_client(service) as client:
        install_resp = await client.post(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(tenant_id="tenant-sse", idempotency_key="idem-sse-1"),
            json=_make_signed_manifest_dict(),
        )
        ext_id = (await install_resp.json())["extension"]["id"]

        stream_resp = await client.get(
            f"{API_BASE_PATH}/stream",
            params={"extension_id": ext_id},
            headers=_headers(tenant_id="tenant-sse", roles="viewer"),
        )
        assert stream_resp.status == 200
        assert stream_resp.headers["Content-Type"].startswith("text/event-stream")
        text = await stream_resp.text()
        assert "event: progress" in text
        assert "manifest_validated" in text
        assert "sandbox_initialized" in text
        assert "cloudevent_emitted" in text
        assert "event: complete" in text

        # Cross-tenant SSE stream request -> 404
        idor_resp = await client.get(
            f"{API_BASE_PATH}/stream",
            params={"extension_id": ext_id},
            headers=_headers(tenant_id="tenant-other", roles="admin"),
        )
        assert idor_resp.status == 404


# ---------------------------------------------------------------------------
# 8. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    authz = StandaloneRBACAuthorizer(zed_token_ttl_seconds=60.0, clock=lambda: now[0])

    viewer = AuthContext(
        tenant_id="t1",
        subject_id="u-viewer",
        roles=frozenset({"viewer"}),
        zed_token="zed-abc-123",
    )
    operator = AuthContext(
        tenant_id="t1",
        subject_id="u-op",
        roles=frozenset({"operator"}),
        zed_token="zed-op-999",
    )

    # First read populates 60s ZedToken cache
    authz.authorize(viewer, "extension:read")
    assert authz.cache_misses == 1
    assert authz.cache_hits == 0

    # Backend goes unhealthy: cached read still succeeds within 60s
    authz.set_healthy(False)
    now[0] += 30.0
    authz.authorize(viewer, "extension:read")
    assert authz.cache_hits == 1

    # Writes ALWAYS fail closed when authorizer is unhealthy
    with pytest.raises(RBACDeniedError, match="fail-closed"):
        authz.authorize(operator, "extension:install")

    # After 60s TTL expires, cached read misses and fails closed
    now[0] += 35.0
    with pytest.raises(RBACDeniedError, match="fail-closed"):
        authz.authorize(viewer, "extension:read")

    # Healthy again: viewer still denied write
    authz.set_healthy(True)
    with pytest.raises(RBACDeniedError):
        authz.authorize(viewer, "extension:execute")


# ---------------------------------------------------------------------------
# 9. Non-Blocking OTel 1000-Event Ring Buffer
# ---------------------------------------------------------------------------


async def test_otel_ring_buffer_1000_event_cap_and_endpoint() -> None:
    emitter = OTelRingBufferEmitter(max_events=1000)
    for idx in range(1050):
        emitter.emit_span(f"span.{idx}", attributes={"idx": idx})
    assert emitter.count == 1000
    snap = emitter.snapshot()
    assert snap[0].name == "span.50"
    assert snap[-1].name == "span.1049"

    service = _make_service(otel_emitter=OTelRingBufferEmitter(max_events=1000))
    async with _open_client(service) as client:
        await client.post(
            f"{API_BASE_PATH}/extensions",
            headers=_headers(idempotency_key="idem-otel-1"),
            json=_make_signed_manifest_dict(),
        )
        spans_resp = await client.get(
            f"{API_BASE_PATH}/telemetry/spans",
            headers=_headers(roles="viewer"),
        )
        assert spans_resp.status == 200
        body = await spans_resp.json()
        assert body["count"] >= 1
        assert any(s["name"] == "r13_f32.install_plugin_manifest" for s in body["spans"])
