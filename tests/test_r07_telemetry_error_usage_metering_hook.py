"""Comprehensive tests for R13-F11: R07 Telemetry, Error & Usage Metering Hook."""

from __future__ import annotations

import asyncio
import json
import random
import socket
import time
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

import telemetry
from telemetry.otel import (
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    DEFAULT_RING_BUFFER_CAPACITY,
    ENDPOINT_PATH,
    FEATURE_ID,
    OWN_CONTRACT,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    SQLITE_TABLE,
    AuthPrincipal,
    AuthorizationError,
    CircuitBreaker,
    CollectorConfig,
    HeadTailAdaptiveSampler,
    LocalRingBuffer,
    OtlpCollectorClient,
    R07TelemetryHookService,
    RbacAuthorizer,
    SamplingPolicyConfig,
    SsrfBlockedError,
    TelemetrySloWindowStore,
    TelemetrySpanRecord,
    TenantSloWindowTracker,
    compute_audit_checksum,
    create_telemetry_hook_app,
    validate_cloudevent_against_own14,
    validate_collector_url,
)
from telemetry.otel.r07_telemetry_error_usage_metering_hook_adapter import (
    ValidationError,
    verify_audit_checksum,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-14"
    / "com.aether.r13.r07_telemetry_error_usage_metering_hook.v1.schema.json"
)


def _public_resolver(_host: str, _port: int) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


def _private_resolver(_host: str, _port: int) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 443))]


class _FakeClock:
    def __init__(self, start: float = 1_760_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _ok_transport(
    _url: str, _payload: dict[str, Any], _headers: dict[str, str], _timeout: float
) -> tuple[int, str]:
    return 202, "accepted"


def _make_service(
    tmp_path: Path,
    *,
    policy: SamplingPolicyConfig | None = None,
    collector_config: CollectorConfig | None = None,
    transport: Any = _ok_transport,
    authorizer: RbacAuthorizer | None = None,
    clock: _FakeClock | None = None,
    monotonic: _FakeClock | None = None,
    sleep_fn: Any = None,
) -> R07TelemetryHookService:
    eff_policy = policy or SamplingPolicyConfig()
    eff_clock = clock or _FakeClock()
    eff_mono = monotonic or _FakeClock(100.0)
    eff_cfg = collector_config or CollectorConfig(
        collector_url="https://otel.r07.aether.example/v1/traces",
        timeout_s=0.1,
        max_retries=3,
        base_backoff_s=0.005,
        max_backoff_s=0.02,
        fallback_budget_s=0.45,
        cb_failure_threshold=5,
        cb_recovery_timeout_s=30.0,
        ring_buffer_capacity=DEFAULT_RING_BUFFER_CAPACITY,
    )
    store = TelemetrySloWindowStore(tmp_path / "r13_f11.sqlite3")
    sampler = HeadTailAdaptiveSampler(eff_policy)
    tracker = TenantSloWindowTracker(eff_policy, clock=eff_clock)
    collector = OtlpCollectorClient(
        eff_cfg,
        transport=transport,
        resolver=_public_resolver,
        rng=random.Random(42),
        sleep_fn=sleep_fn,
        monotonic_clock=eff_mono,
    )
    auth = authorizer or RbacAuthorizer(monotonic_clock=eff_mono)
    return R07TelemetryHookService(
        store=store,
        sampler=sampler,
        tracker=tracker,
        collector=collector,
        authorizer=auth,
        clock=eff_clock,
    )


def _headers(
    *,
    tenant: str = "tenant-a",
    subject: str = "svc-user",
    roles: str = "operator",
    idem_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str | None = None,
    principal_tenant: str | None = None,
) -> dict[str, str]:
    hdrs: dict[str, str] = {
        "X-Tenant-Id": tenant,
        "X-Subject": subject,
        "X-Roles": roles,
    }
    if idem_key is not None:
        hdrs["Idempotency-Key"] = idem_key
    if zed_token is not None:
        hdrs["X-Zed-Token"] = zed_token
    if correlation_id is not None:
        hdrs["X-Correlation-Id"] = correlation_id
    if principal_tenant is not None:
        hdrs["X-Principal-Tenant-Id"] = principal_tenant
    return hdrs


def _span_body(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "trace_id": "trace-0001",
        "span_id": "span-0001",
        "operation_name": "download.segment.fetch",
        "status": "OK",
        "duration_ms": 42.5,
        "usage_cost_usd": 0.02,
        "metered_bytes": 4096,
        "metered_tokens": 120,
        "metered_requests": 1,
        "error_code": None,
        "attributes": {"region": "in-north"},
    }
    base.update(overrides)
    return base


def test_package_exports_and_own14_schema_file() -> None:
    assert telemetry.FEATURE_ID == FEATURE_ID == "R13-F11"
    assert telemetry.OWNER_ID == OWNER_ID == "R07"
    assert telemetry.OWN_CONTRACT == OWN_CONTRACT == "OWN-14"
    assert telemetry.CONTRACT_ID == CONTRACT_ID == "contracts.telemetry.otel.v1"
    assert telemetry.CLOUDEVENT_TYPE == CLOUDEVENT_TYPE
    assert telemetry.ENDPOINT_PATH == ENDPOINT_PATH
    assert telemetry.SQLITE_TABLE == SQLITE_TABLE
    assert telemetry.PROVIDER_UNAVAILABLE_CODE == PROVIDER_UNAVAILABLE_CODE

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["source"]["const"] == ENDPOINT_PATH
    data_props = schema["properties"]["data"]["properties"]
    assert data_props["contract"]["const"] == CONTRACT_ID
    assert data_props["owner"]["const"] == OWNER_ID
    assert data_props["feature_id"]["const"] == FEATURE_ID
    assert data_props["error"]["properties"]["code"]["const"] == PROVIDER_UNAVAILABLE_CODE


def test_head_tail_adaptive_sampling_100pct_anomalies_and_baseline_downsampling() -> None:
    policy = SamplingPolicyConfig(
        head_sample_rate=0.10,
        latency_threshold_ms=500.0,
        cost_anomaly_threshold_usd=0.75,
    )
    sampler = HeadTailAdaptiveSampler(policy)

    # 100% error trace preservation across 200 distinct trace_ids
    for i in range(200):
        span = TelemetrySpanRecord(
            trace_id=f"err-trace-{i}",
            span_id=f"sp-{i}",
            operation_name="op.err",
            status="ERROR",
            duration_ms=10.0,
            usage_cost_usd=0.0,
            error_code="E_UPSTREAM",
        )
        decision = sampler.evaluate(span)
        assert decision.sampled is True
        assert decision.policy_reason == "TAIL_ERROR"

    # 100% high-latency trace preservation across 200 distinct trace_ids
    for i in range(200):
        span = TelemetrySpanRecord(
            trace_id=f"lat-trace-{i}",
            span_id=f"sp-{i}",
            operation_name="op.slow",
            status="OK",
            duration_ms=500.0 + i,
            usage_cost_usd=0.01,
        )
        decision = sampler.evaluate(span)
        assert decision.sampled is True
        assert decision.policy_reason == "TAIL_HIGH_LATENCY"

    # 100% cost-anomaly trace preservation across 200 distinct trace_ids
    for i in range(200):
        span = TelemetrySpanRecord(
            trace_id=f"cost-trace-{i}",
            span_id=f"sp-{i}",
            operation_name="op.cost",
            status="OK",
            duration_ms=25.0,
            usage_cost_usd=0.75 + (i * 0.01),
        )
        decision = sampler.evaluate(span)
        assert decision.sampled is True
        assert decision.policy_reason == "TAIL_COST_ANOMALY"

    # Baseline normal traffic downsampled near 10% deterministically
    sampled_normal = 0
    for i in range(1000):
        span = TelemetrySpanRecord(
            trace_id=f"normal-trace-{i}",
            span_id=f"sp-{i}",
            operation_name="op.ok",
            status="OK",
            duration_ms=20.0,
            usage_cost_usd=0.01,
        )
        d1 = sampler.evaluate(span)
        d2 = sampler.evaluate(span)
        assert d1 == d2  # Deterministic by trace_id
        if d1.sampled:
            assert d1.policy_reason == "HEAD_BASELINE"
            sampled_normal += 1
        else:
            assert d1.policy_reason == "HEAD_DROPPED"

    assert 50 <= sampled_normal <= 160


def test_lightweight_slots_and_instrumentation_overhead() -> None:
    policy = SamplingPolicyConfig(head_sample_rate=0.10)
    sampler = HeadTailAdaptiveSampler(policy)
    tracker = TenantSloWindowTracker(policy)
    buf = LocalRingBuffer(capacity=DEFAULT_RING_BUFFER_CAPACITY)
    cb = CircuitBreaker()

    for obj in (sampler, tracker, buf, cb):
        assert not hasattr(obj, "__dict__")

    span = TelemetrySpanRecord(
        trace_id="perf-trace-1",
        span_id="perf-span-1",
        operation_name="op.fast",
        status="OK",
        duration_ms=12.0,
    )
    assert not hasattr(span, "__dict__")

    t0 = time.perf_counter()
    for i in range(500):
        rec = TelemetrySpanRecord(
            trace_id=f"perf-{i}",
            span_id=f"sp-{i}",
            operation_name="op.fast",
            status="OK",
            duration_ms=10.0 + (i % 20),
            metered_bytes=256,
            metered_tokens=10,
        )
        dec = sampler.evaluate(rec)
        tracker.record("tenant-perf", rec, dec)
    elapsed_s = time.perf_counter() - t0
    # 500 spans must execute comfortably within < 0.5s in Python
    assert elapsed_s < 0.5


def test_slo_window_aggregation_metering_and_sliding_expiry() -> None:
    clock = _FakeClock(1_760_000_000.0)
    policy = SamplingPolicyConfig(
        head_sample_rate=0.0,
        latency_threshold_ms=500.0,
        cost_anomaly_threshold_usd=5.0,
        slo_target_availability=0.99,
        slo_window_seconds=60,
    )
    sampler = HeadTailAdaptiveSampler(policy)
    tracker = TenantSloWindowTracker(policy, clock=clock)

    # 9 OK spans (10ms..90ms) + 1 ERROR span (600ms) -> 10% error rate, burn_rate = 10.0
    for i in range(9):
        sp = TelemetrySpanRecord(
            trace_id=f"t-{i}",
            span_id=f"s-{i}",
            operation_name="dl",
            status="OK",
            duration_ms=float((i + 1) * 10),
            usage_cost_usd=0.1,
            metered_bytes=1000,
            metered_tokens=50,
            metered_requests=1,
        )
        tracker.record("t-1", sp, sampler.evaluate(sp))

    err_sp = TelemetrySpanRecord(
        trace_id="t-err",
        span_id="s-err",
        operation_name="dl",
        status="ERROR",
        duration_ms=600.0,
        usage_cost_usd=0.25,
        metered_bytes=500,
        metered_tokens=20,
        metered_requests=2,
        error_code="E500",
    )
    snap = tracker.record("t-1", err_sp, sampler.evaluate(err_sp))
    assert snap.total_requests == 10
    assert snap.error_requests == 1
    assert snap.error_rate == pytest.approx(0.1)
    assert snap.error_budget_burn_rate == pytest.approx(10.0)
    assert snap.p95_latency_ms == pytest.approx(600.0)
    assert snap.total_metered_bytes == 9500
    assert snap.total_metered_tokens == 470
    assert snap.total_metered_requests == 11
    assert snap.total_usage_cost_usd == pytest.approx(1.15)
    assert snap.sampled_spans == 1
    assert snap.preserved_anomaly_spans == 1

    # Advance past 60s window -> previous entries slide out cleanly
    clock.advance(61.0)
    expired = tracker.snapshot("t-1")
    assert expired.total_requests == 0
    assert expired.error_requests == 0
    assert expired.p95_latency_ms == 0.0
    assert expired.total_metered_bytes == 0


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://otel.r07.aether.example/v1/traces",
        "file:///etc/passwd",
        "ftp://otel.r07.aether.example/v1/traces",
        "https://user:pass@otel.r07.aether.example/v1/traces",
        "https://localhost/v1/traces",
        "https://sub.localhost/v1/traces",
        "https://collector.internal/v1/traces",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/v1/traces",
        "https://10.0.0.5/v1/traces",
        "https://172.16.0.1/v1/traces",
        "https://192.168.1.10/v1/traces",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/v1/traces",
        "https://[::ffff:127.0.0.1]/v1/traces",
    ],
)
def test_ssrf_protection_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SsrfBlockedError):
        validate_collector_url(bad_url, resolver=_public_resolver)


def test_ssrf_protection_blocks_dns_rebinding_and_allows_public_https() -> None:
    with pytest.raises(SsrfBlockedError):
        validate_collector_url(
            "https://rebind.attacker.example/v1/traces",
            resolver=_private_resolver,
        )
    valid = validate_collector_url(
        "https://otel.r07.aether.example/v1/traces",
        resolver=_public_resolver,
    )
    assert valid == "https://otel.r07.aether.example/v1/traces"


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    mono = _FakeClock(50.0)
    calls: list[tuple[str, str, str]] = []
    should_fail = False

    def policy_backend(principal: AuthPrincipal, permission: str, tenant_id: str) -> bool:
        calls.append((principal.subject, permission, tenant_id))
        if should_fail:
            raise RuntimeError("policy service unreachable")
        if principal.tenant_id != tenant_id:
            return False
        if permission == "telemetry:read":
            return "viewer" in principal.roles or "operator" in principal.roles
        if permission == "telemetry:write":
            return "operator" in principal.roles
        return False

    auth = RbacAuthorizer(zed_token_ttl_s=60.0, monotonic_clock=mono, policy_backend=policy_backend)
    viewer = AuthPrincipal(subject="u-1", tenant_id="t-1", roles=frozenset({"viewer"}), zed_token="zed-abc")
    operator = AuthPrincipal(subject="u-2", tenant_id="t-1", roles=frozenset({"operator"}), zed_token="zed-op")

    # First read evaluates backend; second read within 60s hits ZedToken cache
    auth.authorize(viewer, "telemetry:read", "t-1")
    auth.authorize(viewer, "telemetry:read", "t-1")
    assert len(calls) == 1
    assert auth.read_cache_hits == 1

    # After 60s TTL, cache expires and backend is called again
    mono.advance(60.5)
    auth.authorize(viewer, "telemetry:read", "t-1")
    assert len(calls) == 2

    # Viewer cannot write
    with pytest.raises(AuthorizationError):
        auth.authorize(viewer, "telemetry:write", "t-1")

    # Writes NEVER use cache even when zed_token is present
    auth.authorize(operator, "telemetry:write", "t-1")
    auth.authorize(operator, "telemetry:write", "t-1")
    write_calls = [c for c in calls if c[1] == "telemetry:write" and c[0] == "u-2"]
    assert len(write_calls) == 2

    # Fail-closed writes when backend raises
    should_fail = True
    with pytest.raises(AuthorizationError, match="fail-closed"):
        auth.authorize(operator, "telemetry:write", "t-1")


async def test_circuit_breaker_retries_and_fast_ring_buffer_fallback() -> None:
    mono = _FakeClock(1000.0)
    sleep_calls: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleep_calls.append(delay)
        mono.advance(delay)

    # 1) Retries on 429 and 503 then succeeds on 3rd attempt
    responses = iter([(429, "rate limited"), (503, "unavailable"), (200, "ok")])

    async def flaky_transport(
        _url: str, _payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        return next(responses)

    cfg = CollectorConfig(
        collector_url="https://otel.r07.aether.example/v1/traces",
        max_retries=3,
        base_backoff_s=0.01,
        max_backoff_s=0.05,
        fallback_budget_s=0.45,
        cb_failure_threshold=5,
        cb_recovery_timeout_s=30.0,
        ring_buffer_capacity=1000,
    )
    client = OtlpCollectorClient(
        cfg,
        transport=flaky_transport,
        resolver=_public_resolver,
        rng=random.Random(7),
        sleep_fn=fake_sleep,
        monotonic_clock=mono,
    )
    res_ok = await client.dispatch({"id": "ev-ok", "tenantid": "t-1"}, correlation_id="corr-ok")
    assert res_ok.delivered is True
    assert res_ok.degraded_fallback_used is False
    assert res_ok.attempts == 3
    assert len(sleep_calls) == 2

    # 2) Persistent 503 triggers 3 retries (4 attempts), <500ms ring-buffer fallback, and opens CB after 5 failures
    async def failing_transport(
        _url: str, _payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        return 503, "backend down"

    failing_client = OtlpCollectorClient(
        cfg,
        transport=failing_transport,
        resolver=_public_resolver,
        rng=random.Random(7),
        sleep_fn=fake_sleep,
        monotonic_clock=mono,
    )

    for i in range(5):
        t_start = time.perf_counter()
        res = await failing_client.dispatch(
            {"id": f"ev-fail-{i}", "tenantid": "t-1"}, correlation_id=f"corr-{i}"
        )
        wall_ms = (time.perf_counter() - t_start) * 1000.0
        assert wall_ms < 500.0
        assert res.delivered is False
        assert res.degraded_fallback_used is True
        assert res.attempts == 4
        assert res.error_envelope is not None
        env = res.error_envelope.to_dict()
        assert env["code"] == PROVIDER_UNAVAILABLE_CODE
        assert env["retryable"] is True
        assert env["degraded_fallback_used"] is True
        assert env["correlation_id"] == f"corr-{i}"

    assert failing_client.circuit_breaker.state == "OPEN"
    assert len(failing_client.ring_buffer) == 5

    # 6th call short-circuits immediately with 0 upstream attempts
    res_open = await failing_client.dispatch({"id": "ev-open", "tenantid": "t-1"}, correlation_id="corr-open")
    assert res_open.attempts == 0
    assert res_open.degraded_fallback_used is True
    assert res_open.error_envelope is not None
    assert res_open.error_envelope.to_dict()["details"]["reason"] == "circuit_breaker_open"

    # Advance 30s -> HALF_OPEN -> allow_request returns True
    mono.advance(30.1)
    assert failing_client.circuit_breaker.state == "HALF_OPEN"
    assert failing_client.circuit_breaker.allow_request() is True
    failing_client.circuit_breaker.record_success()
    assert failing_client.circuit_breaker.state == "CLOSED"

    await client.close()
    await failing_client.close()


def test_ring_buffer_1000_capacity_non_blocking_overflow_and_drain() -> None:
    buf = LocalRingBuffer(capacity=1000)
    for i in range(1050):
        buf.push({"id": f"e-{i}", "tenantid": "t-a" if i % 2 == 0 else "t-b"})
    assert len(buf) == 1000
    assert buf.dropped_count == 50
    assert buf.total_buffered == 1050

    t_a_events = buf.drain(tenant_id="t-a")
    assert len(t_a_events) == 500
    assert len(buf) == 500
    assert all(e["tenantid"] == "t-b" for e in buf.snapshot())


async def test_rest_idempotency_tenant_isolation_idor_and_cloudevent_schema(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    app = create_telemetry_hook_app(service)

    async with TestClient(TestServer(app)) as client:
        # 201 Created for Tenant A (ERROR span -> 100% tail sampled)
        payload = _span_body(trace_id="trace-err-1", status="ERROR", error_code="E_TIMEOUT")
        resp1 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_headers(tenant="tenant-a", idem_key="idem-1", correlation_id="corr-a1"),
        )
        assert resp1.status == 201
        body1 = await resp1.json()
        assert body1["status"] == "RECORDED"
        assert body1["idempotent_replay"] is False
        assert body1["sampling_decision"]["policy_reason"] == "TAIL_ERROR"
        assert body1["degraded_fallback_used"] is False
        assert validate_cloudevent_against_own14(body1["cloudevent"]) == []
        record_id = body1["id"]

        # 200 OK replay on identical Idempotency-Key + identical payload
        resp2 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_headers(tenant="tenant-a", idem_key="idem-1"),
        )
        assert resp2.status == 200
        body2 = await resp2.json()
        assert body2["id"] == record_id
        assert body2["idempotent_replay"] is True

        # 409 Conflict on same Idempotency-Key + different payload
        mutated = _span_body(trace_id="trace-err-1", status="ERROR", duration_ms=999.0)
        resp3 = await client.post(
            ENDPOINT_PATH,
            json=mutated,
            headers=_headers(tenant="tenant-a", idem_key="idem-1"),
        )
        assert resp3.status == 409
        body3 = await resp3.json()
        assert body3["code"] == "IDEMPOTENCY_CONFLICT"

        # Tenant A can fetch its own record (200)
        resp_own = await client.get(
            f"{ENDPOINT_PATH}/{record_id}",
            headers=_headers(tenant="tenant-a", roles="viewer", zed_token="zt-1"),
        )
        assert resp_own.status == 200
        own_body = await resp_own.json()
        assert own_body["id"] == record_id

        # Tenant B attempting to fetch Tenant A's record gets 404 (IDOR protection)
        resp_idor = await client.get(
            f"{ENDPOINT_PATH}/{record_id}",
            headers=_headers(tenant="tenant-b", roles="viewer", zed_token="zt-2"),
        )
        assert resp_idor.status == 404

        # Cross-tenant principal mismatch returns 403
        resp_mismatch = await client.get(
            ENDPOINT_PATH,
            headers=_headers(tenant="tenant-a", principal_tenant="tenant-b", roles="viewer"),
        )
        assert resp_mismatch.status == 403

        # Viewer role cannot POST (403)
        resp_forbidden = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_headers(tenant="tenant-a", roles="viewer", idem_key="idem-viewer"),
        )
        assert resp_forbidden.status == 403

        # Query SLO window for Tenant A vs Tenant B
        resp_win_a = await client.get(
            ENDPOINT_PATH,
            headers=_headers(tenant="tenant-a", roles="viewer", zed_token="zt-1"),
        )
        assert resp_win_a.status == 200
        win_a = await resp_win_a.json()
        assert win_a["slo_window"]["total_requests"] == 1
        assert win_a["slo_window"]["error_requests"] == 1
        assert len(win_a["records"]) == 1

        resp_win_b = await client.get(
            ENDPOINT_PATH,
            headers=_headers(tenant="tenant-b", roles="viewer"),
        )
        assert resp_win_b.status == 200
        win_b = await resp_win_b.json()
        assert win_b["slo_window"]["total_requests"] == 0
        assert win_b["records"] == []


async def test_rest_degraded_fallback_envelope_and_sse_tenant_isolation(tmp_path: Path) -> None:
    async def down_transport(
        _url: str, _payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        return 503, "collector unavailable"

    async def fast_sleep(_delay: float) -> None:
        await asyncio.sleep(0)

    service = _make_service(tmp_path, transport=down_transport, sleep_fn=fast_sleep)
    app = create_telemetry_hook_app(service)

    async with TestClient(TestServer(app)) as client:
        # Start SSE subscriber for tenant-a (expects 1 event)
        async def _consume_sse() -> str:
            async with client.get(
                f"{ENDPOINT_PATH}/stream?max_events=1&timeout_s=3.0",
                headers=_headers(tenant="tenant-a", roles="viewer", zed_token="zt-sse"),
            ) as resp:
                assert resp.status == 200
                assert "text/event-stream" in resp.headers["Content-Type"]
                return await resp.text()

        sse_task = asyncio.create_task(_consume_sse())
        await asyncio.sleep(0.05)

        # Ingest event for tenant-b first (must NOT leak to tenant-a SSE stream)
        resp_b = await client.post(
            ENDPOINT_PATH,
            json=_span_body(trace_id="trace-b-only", status="ERROR"),
            headers=_headers(tenant="tenant-b", idem_key="idem-b1"),
        )
        assert resp_b.status == 201

        # Ingest event for tenant-a (collector is down -> DEGRADED_BUFFERED + OWN14_PROVIDER_UNAVAILABLE)
        resp_a = await client.post(
            ENDPOINT_PATH,
            json=_span_body(trace_id="trace-a-sse", status="ERROR", error_code="E_DOWN"),
            headers=_headers(tenant="tenant-a", idem_key="idem-a1", correlation_id="corr-sse-1"),
        )
        assert resp_a.status == 201
        body_a = await resp_a.json()
        assert body_a["status"] == "DEGRADED_BUFFERED"
        assert body_a["degraded_fallback_used"] is True
        assert body_a["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert body_a["error"]["degraded_fallback_used"] is True
        assert body_a["error"]["correlation_id"] == "corr-sse-1"
        assert validate_cloudevent_against_own14(body_a["cloudevent"]) == []

        sse_text = await sse_task
        assert f"event: {CLOUDEVENT_TYPE}" in sse_text
        assert "trace-a-sse" in sse_text
        assert "trace-b-only" not in sse_text


def test_validation_and_checksum_helpers() -> None:
    digest = compute_audit_checksum({"a": 1, "b": 2})
    assert len(digest) == 64
    assert verify_audit_checksum({"b": 2, "a": 1}, digest) is True
    assert verify_audit_checksum({"a": 99}, digest) is False

    with pytest.raises(ValidationError):
        SamplingPolicyConfig(head_sample_rate=1.5)
    with pytest.raises(ValidationError):
        TelemetrySpanRecord(
            trace_id="t", span_id="s", operation_name="op", status="INVALID", duration_ms=1.0
        )

    errors = validate_cloudevent_against_own14({"specversion": "0.3", "data": "bad"})
    assert len(errors) >= 3
