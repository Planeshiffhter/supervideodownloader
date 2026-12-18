"""Comprehensive tests for Feature R13-F12: Typed MCP Server & Tool-Schema Contract."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from api.mcp.typed_mcp_server_tool_schema_contract_adapter import (
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_BASE,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    OTEL_RING_BUFFER_CAPACITY,
    OWNER_ID,
    POLICY_PROXY_SLA_MS,
    PROVIDER_UNAVAILABLE_CODE,
    STATUS_APPROVED,
    STATUS_DEGRADED_FALLBACK,
    STATUS_EXECUTED,
    STATUS_PENDING_APPROVAL,
    STATUS_REJECTED,
    AdapterConfig,
    ApprovalStateError,
    CapabilityTokenError,
    CircuitBreaker,
    CircuitBreakerConfig,
    IdempotencyConflictError,
    MCPInvocationRepository,
    NotFoundError,
    OTelRingBuffer,
    OTelSpan,
    ProviderUnavailableError,
    R22CapabilityTokenVerifier,
    SchemaValidationError,
    SSRFValidationError,
    StaticFeatureFlags,
    StrictJsonSchemaValidator,
    ToolSchemaDefinition,
    TypedMCPGatewayService,
    build_cloudevent,
    create_mcp_app,
    mint_capability_token,
    validate_upstream_url,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
OWN20_SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-20"
    / "com.aether.r13.typed_mcp_server_tool_schema_contract.v1.schema.json"
)
TEST_SECRET = "test-r13-f12-hmac-secret-key"


def _make_token(
    *,
    tenant_id: str = "tenant-alpha",
    principal: str = "user@alpha.example",
    allowed_tools: list[str] | None = None,
    exp: int | None = None,
    zed_token: str = "zed-v1-001",
    secret: str = TEST_SECRET,
) -> str:
    return mint_capability_token(
        secret=secret,
        tenant_id=tenant_id,
        principal=principal,
        allowed_tools=allowed_tools if allowed_tools is not None else ["*"],
        exp=exp if exp is not None else int(time.time()) + 3600,
        zed_token=zed_token,
    )


async def _noop_sleep(_: float) -> None:
    return None


# ---------------------------------------------------------------------------
# 1. OWN-20 CloudEvent Contract Schema Validation
# ---------------------------------------------------------------------------


async def test_own20_cloudevent_matches_contract_schema() -> None:
    schema = json.loads(OWN20_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = StrictJsonSchemaValidator()

    service = TypedMCPGatewayService(AdapterConfig(db_path=":memory:", hmac_secret=TEST_SECRET))
    try:
        token = _make_token()
        record, status, event = await service.invoke_tool(
            tenant_id="tenant-alpha",
            idempotency_key="idem-schema-1",
            capability_token=token,
            tool_name="video.inspect_metadata",
            arguments={"url": "https://cdn.example.com/clip.mp4", "include_streams": True, "max_streams": 5},
            correlation_id="corr-schema-1",
        )
        assert status == 201
        assert record.status == STATUS_EXECUTED
        assert event["type"] == CLOUDEVENT_TYPE
        validator.validate(event, schema)
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 2. Strict JSON-Schema Parameter Validator
# ---------------------------------------------------------------------------


def test_strict_json_schema_validator_rules() -> None:
    validator = StrictJsonSchemaValidator()
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "required": ["name", "count", "mode"],
        "properties": {
            "name": {"type": "string", "minLength": 3, "maxLength": 12, "pattern": r"^[a-z0-9_-]+$"},
            "count": {"type": "integer", "minimum": 1, "maximum": 10},
            "ratio": {"type": "number", "exclusiveMinimum": 0.0, "exclusiveMaximum": 1.0},
            "mode": {"type": "string", "enum": ["fast", "safe"]},
            "tags": {"type": "array", "minItems": 1, "maxItems": 3, "items": {"type": "string", "minLength": 2}},
            "flag": {"type": "boolean"},
        },
    }

    validator.validate(
        {"name": "job_1", "count": 5, "ratio": 0.5, "mode": "fast", "tags": ["hd"], "flag": True},
        schema,
    )

    # Rejects additionalProperties
    with pytest.raises(SchemaValidationError) as exc_extra:
        validator.validate({"name": "job_1", "count": 2, "mode": "fast", "unexpected": 1}, schema)
    assert any("additional property" in v for v in exc_extra.value.violations)

    # Rejects missing required
    with pytest.raises(SchemaValidationError) as exc_req:
        validator.validate({"name": "job_1"}, schema)
    assert any("missing required property" in v for v in exc_req.value.violations)

    # Rejects bool where integer is required
    with pytest.raises(SchemaValidationError) as exc_bool:
        validator.validate({"name": "job_1", "count": True, "mode": "fast"}, schema)
    assert any("expected type integer" in v for v in exc_bool.value.violations)

    # Rejects enum, minLength, pattern, minimum/maximum, exclusive bounds, array bounds
    with pytest.raises(SchemaValidationError) as exc_many:
        validator.validate(
            {
                "name": "A!",
                "count": 99,
                "ratio": 1.0,
                "mode": "turbo",
                "tags": [],
            },
            schema,
        )
    assert len(exc_many.value.violations) >= 5


# ---------------------------------------------------------------------------
# 3. R22 Capability Token Checker (HMAC, Expiry, Tamper, 60s ZedToken Cache, Fail-Closed Writes)
# ---------------------------------------------------------------------------


def test_r22_capability_token_verification_and_zed_cache() -> None:
    fake_wall = [1_700_000_000.0]
    fake_mono = [100.0]
    checker_calls: list[tuple[str, str]] = []
    checker_result = [True]

    def zed_checker(tenant_id: str, zed_token: str) -> bool:
        checker_calls.append((tenant_id, zed_token))
        return checker_result[0]

    verifier = R22CapabilityTokenVerifier(
        hmac_secret=TEST_SECRET,
        zed_cache_ttl_seconds=60.0,
        wall_clock=lambda: fake_wall[0],
        mono_clock=lambda: fake_mono[0],
        zed_consistency_checker=zed_checker,
    )

    token = _make_token(
        tenant_id="tenant-a",
        principal="svc-a",
        allowed_tools=["video.inspect_metadata"],
        exp=int(fake_wall[0]) + 120,
        zed_token="zed-100",
    )

    # First read: cache miss
    claims = verifier.verify(token=token, expected_tenant_id="tenant-a", tool_name="video.inspect_metadata", is_write=False)
    assert claims.principal == "svc-a"
    assert len(checker_calls) == 1
    assert verifier.cache_misses == 1
    assert verifier.cache_hits == 0

    # Second read within 60s: cache hit
    fake_mono[0] += 30.0
    verifier.verify(token=token, expected_tenant_id="tenant-a", tool_name="video.inspect_metadata", is_write=False)
    assert len(checker_calls) == 1
    assert verifier.cache_hits == 1

    # Write bypasses read cache and fails closed if checker rejects
    checker_result[0] = False
    with pytest.raises(CapabilityTokenError) as exc_write:
        verifier.verify(token=token, expected_tenant_id="tenant-a", tool_name="video.inspect_metadata", is_write=True)
    assert exc_write.value.status_code == 403
    assert len(checker_calls) == 2

    # Read after 60s TTL expires re-checks and rejects
    fake_mono[0] += 31.0
    with pytest.raises(CapabilityTokenError):
        verifier.verify(token=token, expected_tenant_id="tenant-a", tool_name="video.inspect_metadata", is_write=False)
    assert len(checker_calls) == 3

    # Restore checker and test expiry, tamper, wrong tenant, unauthorized tool
    checker_result[0] = True
    verifier.clear_read_cache()

    with pytest.raises(CapabilityTokenError) as exc_missing:
        verifier.verify(token=None, expected_tenant_id="tenant-a")
    assert exc_missing.value.status_code == 401

    tampered = token[:-4] + "dead"
    with pytest.raises(CapabilityTokenError) as exc_tamper:
        verifier.verify(token=tampered, expected_tenant_id="tenant-a")
    assert exc_tamper.value.status_code == 401

    with pytest.raises(CapabilityTokenError) as exc_tenant:
        verifier.verify(token=token, expected_tenant_id="tenant-b")
    assert exc_tenant.value.status_code == 403

    with pytest.raises(CapabilityTokenError) as exc_tool:
        verifier.verify(token=token, expected_tenant_id="tenant-a", tool_name="download.purge_tenant_cache")
    assert exc_tool.value.status_code == 403

    fake_wall[0] += 125.0
    with pytest.raises(CapabilityTokenError) as exc_exp:
        verifier.verify(token=token, expected_tenant_id="tenant-a")
    assert exc_exp.value.status_code == 401


def test_r22_fail_closed_when_zed_checker_raises() -> None:
    def broken_checker(_tenant: str, _zed: str) -> bool:
        raise RuntimeError("SpiceDB unreachable")

    verifier = R22CapabilityTokenVerifier(
        hmac_secret=TEST_SECRET,
        zed_consistency_checker=broken_checker,
    )
    token = _make_token(tenant_id="tenant-a")
    with pytest.raises(CapabilityTokenError) as exc:
        verifier.verify(token=token, expected_tenant_id="tenant-a", is_write=True)
    assert exc.value.status_code == 403
    assert "fail-closed" in exc.value.message


# ---------------------------------------------------------------------------
# 4. HITL Approval State Machine & Audit Checksum Chain
# ---------------------------------------------------------------------------


async def test_hitl_approval_state_machine_and_checksum_chain() -> None:
    schema = json.loads(OWN20_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = StrictJsonSchemaValidator()
    service = TypedMCPGatewayService(AdapterConfig(db_path=":memory:", hmac_secret=TEST_SECRET))
    try:
        token = _make_token(tenant_id="tenant-hitl")

        # 1) High-risk tool enters PENDING_APPROVAL
        pending_rec, status, pending_evt = await service.invoke_tool(
            tenant_id="tenant-hitl",
            idempotency_key="hitl-1",
            capability_token=token,
            tool_name="download.purge_tenant_cache",
            arguments={"scope": "completed", "older_than_hours": 24, "reason": "Scheduled maintenance"},
        )
        assert status == 201
        assert pending_rec.status == STATUS_PENDING_APPROVAL
        validator.validate(pending_evt, schema)

        # 2) Cannot execute before approval
        with pytest.raises(ApprovalStateError):
            await service.execute_approved_invocation(
                tenant_id="tenant-hitl",
                invocation_id=pending_rec.id,
                capability_token=token,
            )

        # 3) Approve PENDING_APPROVAL -> APPROVED
        approved_rec, approved_evt = service.approve_invocation(
            tenant_id="tenant-hitl",
            invocation_id=pending_rec.id,
            capability_token=token,
            actor="secops-lead@alpha.example",
            reason="Ticket CHG-4012 verified",
        )
        assert approved_rec.status == STATUS_APPROVED
        assert approved_rec.audit_checksum != pending_rec.audit_checksum
        validator.validate(approved_evt, schema)

        # Cannot approve twice
        with pytest.raises(ApprovalStateError):
            service.approve_invocation(
                tenant_id="tenant-hitl",
                invocation_id=pending_rec.id,
                capability_token=token,
                actor="secops-lead@alpha.example",
            )

        # 4) Execute APPROVED -> EXECUTED
        exec_rec, exec_evt = await service.execute_approved_invocation(
            tenant_id="tenant-hitl",
            invocation_id=pending_rec.id,
            capability_token=token,
        )
        assert exec_rec.status == STATUS_EXECUTED
        assert exec_rec.payload["result"]["purged"] is True
        validator.validate(exec_evt, schema)

        # Verify 3-step SHA-256 checksum chain integrity
        trail = exec_rec.payload["audit_trail"]
        assert len(trail) == 3
        assert trail[0]["to_status"] == STATUS_PENDING_APPROVAL
        assert trail[1]["prev_checksum"] == trail[0]["audit_checksum"]
        assert trail[1]["to_status"] == STATUS_APPROVED
        assert trail[2]["prev_checksum"] == trail[1]["audit_checksum"]
        assert trail[2]["to_status"] == STATUS_EXECUTED
        assert trail[2]["audit_checksum"] == exec_rec.audit_checksum

        # 5) Rejection path: PENDING_APPROVAL -> REJECTED cannot execute
        rej_pending, _, _ = await service.invoke_tool(
            tenant_id="tenant-hitl",
            idempotency_key="hitl-2",
            capability_token=token,
            tool_name="policy.rotate_gateway_key",
            arguments={"key_id": "key_2026_q4", "grace_period_seconds": 600},
        )
        rejected_rec, rejected_evt = service.reject_invocation(
            tenant_id="tenant-hitl",
            invocation_id=rej_pending.id,
            capability_token=token,
            actor="secops-lead@alpha.example",
            reason="Outside change window",
        )
        assert rejected_rec.status == STATUS_REJECTED
        validator.validate(rejected_evt, schema)

        with pytest.raises(ApprovalStateError):
            await service.execute_approved_invocation(
                tenant_id="tenant-hitl",
                invocation_id=rej_pending.id,
                capability_token=token,
            )
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 5. Policy Proxy Overhead SLA (< 8ms)
# ---------------------------------------------------------------------------


async def test_policy_proxy_overhead_under_8ms_sla() -> None:
    service = TypedMCPGatewayService(AdapterConfig(db_path=":memory:", hmac_secret=TEST_SECRET))
    try:
        token = _make_token(tenant_id="tenant-sla")
        overheads: list[float] = []
        for idx in range(10):
            record, _, _ = await service.invoke_tool(
                tenant_id="tenant-sla",
                idempotency_key=f"sla-{idx}",
                capability_token=token,
                tool_name="download.enqueue",
                arguments={"url": f"https://cdn.example.com/v{idx}.mp4", "format": "mp4", "quality": "1080p"},
            )
            overheads.append(float(record.payload["policy_overhead_ms"]))
        assert max(overheads) < POLICY_PROXY_SLA_MS
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 6. Tenant Isolation, Cross-Tenant IDOR (404), and Idempotency (201/200/409)
# ---------------------------------------------------------------------------


async def test_tenant_isolation_idor_and_idempotency() -> None:
    service = TypedMCPGatewayService(AdapterConfig(db_path=":memory:", hmac_secret=TEST_SECRET))
    try:
        token_a = _make_token(tenant_id="tenant-a")
        token_b = _make_token(tenant_id="tenant-b")

        args = {"url": "https://cdn.example.com/movie.mp4", "format": "mp4"}
        rec1, code1, _ = await service.invoke_tool(
            tenant_id="tenant-a",
            idempotency_key="shared-key-1",
            capability_token=token_a,
            tool_name="download.enqueue",
            arguments=args,
        )
        assert code1 == 201

        # Exact replay -> 200 with same ID
        rec2, code2, _ = await service.invoke_tool(
            tenant_id="tenant-a",
            idempotency_key="shared-key-1",
            capability_token=token_a,
            tool_name="download.enqueue",
            arguments=args,
        )
        assert code2 == 200
        assert rec2.id == rec1.id

        # Same key, different payload -> 409 Conflict
        with pytest.raises(IdempotencyConflictError):
            await service.invoke_tool(
                tenant_id="tenant-a",
                idempotency_key="shared-key-1",
                capability_token=token_a,
                tool_name="download.enqueue",
                arguments={"url": "https://cdn.example.com/different.mp4", "format": "mkv"},
            )

        # Different tenant may reuse same idempotency key -> 201
        rec_b, code_b, _ = await service.invoke_tool(
            tenant_id="tenant-b",
            idempotency_key="shared-key-1",
            capability_token=token_b,
            tool_name="download.enqueue",
            arguments=args,
        )
        assert code_b == 201
        assert rec_b.id != rec1.id

        # Cross-tenant IDOR -> 404 NotFoundError
        with pytest.raises(NotFoundError):
            service.get_invocation(
                tenant_id="tenant-b",
                invocation_id=rec1.id,
                capability_token=token_b,
            )
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 7. SSRF Protection
# ---------------------------------------------------------------------------


def test_ssrf_protection_blocks_private_and_metadata_targets() -> None:
    assert not issubclass(SSRFValidationError, ValueError)

    blocked_urls = [
        "",
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "http://mcp.example.com/invoke",
        "https://user:pass@mcp.example.com/invoke",
        "https://localhost/invoke",
        "https://sub.local/invoke",
        "https://service.internal/invoke",
        "https://127.0.0.1/invoke",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.5/invoke",
        "https://192.168.1.10/invoke",
        "https://[::1]/invoke",
    ]
    for bad_url in blocked_urls:
        with pytest.raises(SSRFValidationError):
            validate_upstream_url(bad_url)

    # DNS rebinding to private IP blocked
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://rebind.example.com/invoke",
            dns_resolver=lambda _host: ["172.16.0.10"],
        )

    # Public HTTPS URL with public DNS IP allowed
    validated = validate_upstream_url(
        "https://mcp.example.com/v1/invoke",
        dns_resolver=lambda _host: ["93.184.216.34"],
    )
    assert validated == "https://mcp.example.com/v1/invoke"


# ---------------------------------------------------------------------------
# 8. Circuit Breaker (5 fails / 30s), 3 Jittered Retries, <500ms Offline Fallback
# ---------------------------------------------------------------------------


async def test_circuit_breaker_retries_and_offline_fallback() -> None:
    schema = json.loads(OWN20_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = StrictJsonSchemaValidator()

    fake_mono = [0.0]
    call_count = [0]
    response_script: list[tuple[int, dict[str, Any]]] = []

    async def fake_transport(
        _url: str,
        _payload: dict[str, Any],
        _headers: dict[str, str],
    ) -> tuple[int, dict[str, Any]]:
        call_count[0] += 1
        if response_script:
            return response_script.pop(0)
        return 503, {"error": "upstream overloaded"}

    breaker = CircuitBreaker(
        CircuitBreakerConfig(failure_threshold=5, recovery_timeout_seconds=30.0, max_retries=3),
        clock=lambda: fake_mono[0],
    )
    service = TypedMCPGatewayService(
        AdapterConfig(
            db_path=":memory:",
            hmac_secret=TEST_SECRET,
            upstream_gateway_url="https://mcp.example.com/v1/invoke",
            circuit_breaker=CircuitBreakerConfig(failure_threshold=5, recovery_timeout_seconds=30.0, max_retries=3),
        ),
        circuit_breaker=breaker,
        upstream_transport=fake_transport,
        dns_resolver=lambda _h: ["93.184.216.34"],
        sleep_fn=_noop_sleep,
    )

    try:
        token = _make_token(tenant_id="tenant-cb")

        # Test retry recovery: 429, 502, then 200 (succeeds on 3rd attempt)
        response_script.extend([(429, {"err": "rate"}), (502, {"err": "gw"}), (200, {"upstream": "ok"})])
        rec_ok, status_ok, _ = await service.invoke_tool(
            tenant_id="tenant-cb",
            idempotency_key="cb-retry-ok",
            capability_token=token,
            tool_name="video.inspect_metadata",
            arguments={"url": "https://cdn.example.com/ok.mp4"},
        )
        assert status_ok == 201
        assert rec_ok.status == STATUS_EXECUTED
        assert rec_ok.payload["result"] == {"upstream": "ok"}
        assert call_count[0] == 3

        # Trigger 5 consecutive exhausted failures (each makes 1 + 3 retries = 4 attempts) -> circuit opens
        call_count[0] = 0
        for i in range(5):
            t0 = time.perf_counter()
            rec_fb, _, evt_fb = await service.invoke_tool(
                tenant_id="tenant-cb",
                idempotency_key=f"cb-fail-{i}",
                capability_token=token,
                tool_name="video.inspect_metadata",
                arguments={"url": f"https://cdn.example.com/fail{i}.mp4"},
                correlation_id=f"corr-cb-{i}",
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < FALLBACK_SLA_MS
            assert rec_fb.status == STATUS_DEGRADED_FALLBACK
            assert rec_fb.payload["degraded_fallback_used"] is True
            err = rec_fb.payload["error"]
            assert err["code"] == PROVIDER_UNAVAILABLE_CODE
            assert err["retryable"] is True
            assert err["degraded_fallback_used"] is True
            assert err["correlation_id"] == f"corr-cb-{i}"
            validator.validate(evt_fb, schema)

        assert call_count[0] == 20  # 5 invocations * (1 initial + 3 retries)
        assert breaker.state == "OPEN"
        assert breaker.total_trips == 1

        # 6th call short-circuits immediately without hitting upstream
        rec_open, _, _ = await service.invoke_tool(
            tenant_id="tenant-cb",
            idempotency_key="cb-open-shortcircuit",
            capability_token=token,
            tool_name="video.inspect_metadata",
            arguments={"url": "https://cdn.example.com/open.mp4"},
        )
        assert call_count[0] == 20
        assert rec_open.status == STATUS_DEGRADED_FALLBACK
        assert rec_open.payload["error"]["details"]["attempts"] == 0

        # Advance 30s -> HALF_OPEN -> probe succeeds -> CLOSED
        fake_mono[0] += 30.0
        assert breaker.state == "HALF_OPEN"
        response_script.append((200, {"upstream": "recovered"}))
        rec_recov, _, _ = await service.invoke_tool(
            tenant_id="tenant-cb",
            idempotency_key="cb-recovered",
            capability_token=token,
            tool_name="video.inspect_metadata",
            arguments={"url": "https://cdn.example.com/recovered.mp4"},
        )
        assert rec_recov.status == STATUS_EXECUTED
        assert breaker.state == "CLOSED"
    finally:
        await service.close()


async def test_provider_unavailable_raises_when_fallback_disabled() -> None:
    async def failing_transport(
        _url: str,
        _payload: dict[str, Any],
        _headers: dict[str, str],
    ) -> tuple[int, dict[str, Any]]:
        return 503, {"error": "down"}

    service = TypedMCPGatewayService(
        AdapterConfig(
            db_path=":memory:",
            hmac_secret=TEST_SECRET,
            upstream_gateway_url="https://mcp.example.com/v1/invoke",
            feature_flags=StaticFeatureFlags(enable_offline_fallback=False),
            circuit_breaker=CircuitBreakerConfig(max_retries=1),
        ),
        upstream_transport=failing_transport,
        dns_resolver=lambda _h: ["93.184.216.34"],
        sleep_fn=_noop_sleep,
    )
    try:
        token = _make_token(tenant_id="tenant-nofb")
        with pytest.raises(ProviderUnavailableError) as exc:
            await service.invoke_tool(
                tenant_id="tenant-nofb",
                idempotency_key="nofb-1",
                capability_token=token,
                tool_name="video.inspect_metadata",
                arguments={"url": "https://cdn.example.com/x.mp4"},
                correlation_id="corr-nofb-1",
            )
        env = exc.value.error_envelope.to_dict()
        assert env["code"] == PROVIDER_UNAVAILABLE_CODE
        assert env["retryable"] is True
        assert env["degraded_fallback_used"] is False
        assert env["correlation_id"] == "corr-nofb-1"
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 9. OTel 1000-Event Ring Buffer [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_bounded_to_1000_events() -> None:
    buf = OTelRingBuffer(maxlen=OTEL_RING_BUFFER_CAPACITY, enabled=True)
    for i in range(1200):
        buf.emit(
            OTelSpan(
                trace_id=f"trace-{i}",
                span_id=f"span-{i:04d}",
                name="mcp.test",
                tenant_id="tenant-otel",
                status="OK",
                start_time_ns=i * 1000,
                end_time_ns=(i + 1) * 1000,
                duration_ms=0.001,
                attributes={"seq": i},
            )
        )
    assert buf.count == 1000
    snap = buf.snapshot()
    assert snap[0]["attributes"]["seq"] == 200
    assert snap[-1]["attributes"]["seq"] == 1199

    buf.clear()
    assert buf.count == 0


# ---------------------------------------------------------------------------
# 10. aiohttp REST + SSE + JSON-RPC 2.0 End-to-End Integration
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_sse_and_jsonrpc_endpoints() -> None:
    service = TypedMCPGatewayService(AdapterConfig(db_path=":memory:", hmac_secret=TEST_SECRET))
    app = create_mcp_app(service)
    token_a = _make_token(tenant_id="tenant-http")
    token_b = _make_token(tenant_id="tenant-other")

    async with TestClient(TestServer(app)) as client:
        # Health & metadata
        resp_health = await client.get(f"{ENDPOINT_BASE}/health")
        assert resp_health.status == 200
        health_body = await resp_health.json()
        assert health_body["feature_id"] == FEATURE_ID
        assert health_body["owner"] == OWNER_ID
        assert health_body["contract"] == CONTRACT_ID

        # List tools
        resp_tools = await client.get(
            f"{ENDPOINT_BASE}/tools",
            headers={"X-Tenant-Id": "tenant-http", "X-Capability-Token": token_a},
        )
        assert resp_tools.status == 200
        tools_body = await resp_tools.json()
        tool_names = {t["name"] for t in tools_body["tools"]}
        assert "video.inspect_metadata" in tool_names
        assert "download.purge_tenant_cache" in tool_names

        # REST invocation (201) + replay (200) + conflict (409)
        headers_a = {
            "X-Tenant-Id": "tenant-http",
            "X-Capability-Token": token_a,
            "Idempotency-Key": "http-idem-1",
            "X-Correlation-Id": "corr-http-1",
        }
        payload = {
            "tool_name": "download.purge_tenant_cache",
            "arguments": {"scope": "failed", "reason": "Cleanup after incident"},
        }
        r1 = await client.post(f"{ENDPOINT_BASE}/invocations", headers=headers_a, json=payload)
        assert r1.status == 201
        inv_id = (await r1.json())["invocation"]["id"]

        r2 = await client.post(f"{ENDPOINT_BASE}/invocations", headers=headers_a, json=payload)
        assert r2.status == 200

        r_conflict = await client.post(
            f"{ENDPOINT_BASE}/invocations",
            headers=headers_a,
            json={"tool_name": "download.purge_tenant_cache", "arguments": {"scope": "all", "reason": "Different"}},
        )
        assert r_conflict.status == 409

        # Cross-tenant IDOR -> 404
        r_idor = await client.get(
            f"{ENDPOINT_BASE}/invocations/{inv_id}",
            headers={"X-Tenant-Id": "tenant-other", "X-Capability-Token": token_b},
        )
        assert r_idor.status == 404

        # Unapproved execute -> 409
        r_unapproved = await client.post(
            f"{ENDPOINT_BASE}/invocations/{inv_id}/execute",
            headers={"X-Tenant-Id": "tenant-http", "X-Capability-Token": token_a},
            json={},
        )
        assert r_unapproved.status == 409

        # Approve -> 200
        r_approve = await client.post(
            f"{ENDPOINT_BASE}/invocations/{inv_id}/approve",
            headers={"X-Tenant-Id": "tenant-http", "X-Capability-Token": token_a},
            json={"actor": "approver@alpha.example", "reason": "LGTM"},
        )
        assert r_approve.status == 200
        assert (await r_approve.json())["invocation"]["status"] == STATUS_APPROVED

        # Execute approved -> 200
        r_exec = await client.post(
            f"{ENDPOINT_BASE}/invocations/{inv_id}/execute",
            headers={"X-Tenant-Id": "tenant-http", "X-Capability-Token": token_a},
            json={},
        )
        assert r_exec.status == 200
        assert (await r_exec.json())["invocation"]["status"] == STATUS_EXECUTED

        # SSE progress stream -> text/event-stream with CloudEvent frames
        r_sse = await client.get(
            f"{ENDPOINT_BASE}/invocations/{inv_id}/events",
            headers={"X-Tenant-Id": "tenant-http", "X-Capability-Token": token_a},
        )
        assert r_sse.status == 200
        assert r_sse.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await r_sse.text()
        assert f"event: {CLOUDEVENT_TYPE}" in sse_text
        data_lines = [line[len("data: "):] for line in sse_text.splitlines() if line.startswith("data: ")]
        assert len(data_lines) >= 4  # 3 audit steps + final CloudEvent
        final_event = json.loads(data_lines[-1])
        assert final_event["type"] == CLOUDEVENT_TYPE
        assert final_event["data"]["status"] == STATUS_EXECUTED

        # JSON-RPC 2.0: tools/list, tools/call, tools/status, unknown method
        rpc_headers = {"X-Tenant-Id": "tenant-http", "X-Capability-Token": token_a}
        r_rpc_list = await client.post(
            f"{ENDPOINT_BASE}/rpc",
            headers=rpc_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert r_rpc_list.status == 200
        assert len((await r_rpc_list.json())["result"]["tools"]) >= 4

        r_rpc_call = await client.post(
            f"{ENDPOINT_BASE}/rpc",
            headers={**rpc_headers, "Idempotency-Key": "rpc-idem-1"},
            json={
                "jsonrpc": "2.0",
                "id": "call-2",
                "method": "tools/call",
                "params": {
                    "name": "video.inspect_metadata",
                    "arguments": {"url": "https://cdn.example.com/rpc.mp4"},
                },
            },
        )
        rpc_call_body = await r_rpc_call.json()
        assert rpc_call_body["id"] == "call-2"
        assert rpc_call_body["result"]["invocation"]["status"] == STATUS_EXECUTED
        rpc_inv_id = rpc_call_body["result"]["invocation"]["id"]

        r_rpc_status = await client.post(
            f"{ENDPOINT_BASE}/rpc",
            headers=rpc_headers,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/status", "params": {"invocation_id": rpc_inv_id}},
        )
        assert (await r_rpc_status.json())["result"]["invocation"]["id"] == rpc_inv_id

        r_rpc_bad = await client.post(
            f"{ENDPOINT_BASE}/rpc",
            headers=rpc_headers,
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/nonexistent", "params": {}},
        )
        assert (await r_rpc_bad.json())["error"]["code"] == -32601

        # Telemetry endpoint shows recorded OTel spans
        r_tel = await client.get(f"{ENDPOINT_BASE}/telemetry")
        assert r_tel.status == 200
        tel_body = await r_tel.json()
        assert tel_body["otel_spans_count"] > 0
        assert tel_body["otel_ring_capacity"] == OTEL_RING_BUFFER_CAPACITY


def test_custom_tool_registration_and_repository_listing() -> None:
    repo = MCPInvocationRepository(":memory:")
    service = TypedMCPGatewayService(AdapterConfig(db_path=":memory:", hmac_secret=TEST_SECRET), repository=repo)
    try:
        custom = ToolSchemaDefinition(
            name="custom.ping",
            description="Custom typed ping tool",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["msg"],
                "properties": {"msg": {"type": "string", "minLength": 1}},
            },
        )
        service.register_tool(custom)
        assert service.get_tool("custom.ping").name == "custom.ping"
        assert repo.list_by_tenant("tenant-empty") == []
    finally:
        repo.close()
