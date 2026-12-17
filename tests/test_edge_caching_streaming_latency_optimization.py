"""Comprehensive test suite for R13-F21 Edge Caching, Streaming & Latency Optimization."""

from __future__ import annotations

import asyncio
import json
import random
import re
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from core.perf import (
    API_BASE_PATH,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_TIER,
    CONTRACT_VERSION,
    CORE_PROVIDER_UNAVAILABLE_CODE,
    FEATURE_ID,
    FEATURE_OWNER,
    OTEL_RING_BUFFER_SIZE,
    SLA_FALLBACK_MAX_MS,
    SLA_P95_REDUCTION_MIN_PCT,
    SQLITE_TABLE,
    AdaptiveTenantLRUCache,
    CircuitBreaker,
    EdgeCachingOptimizationService,
    IdempotencyConflictError,
    NonBlockingOTelSpanEmitter,
    OriginFetchResponse,
    OriginTransientError,
    PerfBenchmarkRepository,
    PerfFeatureFlags,
    PermissionDeniedError,
    ProviderUnavailableError,
    SingleflightGroup,
    SSRFValidationError,
    StandaloneRBACAuthorizer,
    TenantValidationError,
    build_cloudevent,
    compute_percentile,
    compute_sha256_bytes,
    create_edge_caching_app,
    validate_origin_url,
    validate_tenant_id,
    verify_audit_checksum,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "contracts"
    / "core-unique"
    / "com.aether.r13.edge_caching_streaming_latency_optimization.v1.schema.json"
)


class FakeClock:
    """Deterministic monotonic clock for TTL, SWR, ZedToken, and circuit breaker tests."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class StubOriginFetcher:
    """Controllable origin fetcher supporting delays, failures, and call counting."""

    def __init__(
        self,
        *,
        payload: bytes = b"video-segment-payload-v1",
        content_type: str = "video/mp2t",
        delay_seconds: float = 0.0,
        simulated_clock: FakeClock | None = None,
        simulated_origin_ms: float = 0.0,
        fail_first_n: int = 0,
        fail_status_code: int = 503,
        always_fail: bool = False,
    ) -> None:
        self.payload = payload
        self.content_type = content_type
        self.delay_seconds = delay_seconds
        self.simulated_clock = simulated_clock
        self.simulated_origin_ms = simulated_origin_ms
        self.fail_first_n = fail_first_n
        self.fail_status_code = fail_status_code
        self.always_fail = always_fail
        self.calls: list[str] = []

    async def fetch(self, url: str, *, correlation_id: str) -> OriginFetchResponse:
        self.calls.append(url)
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)
        if self.simulated_clock is not None and self.simulated_origin_ms > 0:
            self.simulated_clock.advance(self.simulated_origin_ms / 1000.0)
        if self.always_fail or len(self.calls) <= self.fail_first_n:
            raise OriginTransientError(
                f"Simulated origin HTTP {self.fail_status_code}",
                status_code=self.fail_status_code,
                retryable=True,
            )
        return OriginFetchResponse(
            payload=self.payload,
            content_type=self.content_type,
            status_code=200,
        )


class StubEdgeTierCache:
    """In-memory Redis-like edge tier cache with injectable failure mode."""

    def __init__(self, *, fail_reads: bool = False, fail_writes: bool = False) -> None:
        self.store: dict[str, bytes] = {}
        self.fail_reads = fail_reads
        self.fail_writes = fail_writes

    async def get(self, namespaced_key: str) -> bytes | None:
        if self.fail_reads:
            raise RuntimeError("Redis edge tier timeout")
        return self.store.get(namespaced_key)

    async def set(self, namespaced_key: str, value: bytes, ttl_seconds: float) -> None:
        if self.fail_writes:
            raise RuntimeError("Redis edge tier write failure")
        self.store[namespaced_key] = value


async def _noop_sleep(_: float) -> None:
    await asyncio.sleep(0)


def _auth_headers(
    tenant_id: str = "tenant-alpha",
    role: str = "operator",
    principal_id: str = "user-1",
    zed_token: str = "",
    idempotency_key: str = "",
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Role": role,
        "X-Principal-Id": principal_id,
    }
    if zed_token:
        headers["X-Zed-Token"] = zed_token
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    return headers


# ---------------------------------------------------------------------------
# 1. Core-Unique JSON Schema & CloudEvent Contract Validation
# ---------------------------------------------------------------------------


def test_core_unique_schema_contract_and_cloudevent_compliance() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["x-aether-feature-id"] == FEATURE_ID
    assert schema["x-aether-owner"] == FEATURE_OWNER
    assert schema["x-aether-canonical-owner"] is True
    assert schema["x-aether-contract-tier"] == CONTRACT_TIER
    assert schema["x-aether-contract-version"] == CONTRACT_VERSION
    assert schema["x-aether-endpoint"] == API_BASE_PATH
    assert schema["x-aether-sqlite-entity"] == SQLITE_TABLE

    cache = AdaptiveTenantLRUCache()
    cache.record_origin_fetch("tenant-alpha", 100.0)
    cache.record_optimized_latency("tenant-alpha", 5.0)
    stats = cache.stats("tenant-alpha", coalesced_requests=3)

    checksum = compute_sha256_bytes(b"canonical-payload")
    assert verify_audit_checksum(b"canonical-payload", checksum) is True
    assert verify_audit_checksum(b"tampered-payload", checksum) is False

    event = build_cloudevent(
        run_id="run_12345678",
        tenant_id="tenant-alpha",
        idempotency_key="idem-schema-1",
        status="completed",
        origin_url="https://cdn.example.com/video/seg1.ts",
        cache_key="seg1",
        cache_source="lru_fresh",
        singleflight_coalesced=True,
        degraded_fallback_used=False,
        sla_met=True,
        stats=stats,
        fallback_latency_ms=0.0,
        audit_checksum=checksum,
        correlation_id="corr-123",
    )

    for required_field in schema["required"]:
        assert required_field in event
    assert event["specversion"] == "1.0"
    assert event["source"] == CLOUDEVENT_SOURCE
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["datacontenttype"] == "application/json"

    data_schema = schema["properties"]["data"]
    data = event["data"]
    for required_data_field in data_schema["required"]:
        assert required_data_field in data
    assert data["status"] in data_schema["properties"]["status"]["enum"]
    assert data["cache_source"] in data_schema["properties"]["cache_source"]["enum"]
    assert re.match(data_schema["properties"]["audit_checksum"]["pattern"], data["audit_checksum"])

    metrics_schema = data_schema["properties"]["metrics"]
    for required_metric in metrics_schema["required"]:
        assert required_metric in data["metrics"]
    assert data["metrics"]["p95_latency_reduction_pct"] >= SLA_P95_REDUCTION_MIN_PCT
    assert data["metrics"]["fallback_latency_ms"] <= SLA_FALLBACK_MAX_MS


# ---------------------------------------------------------------------------
# 2. Singleflight Request Coalescing (N concurrent callers -> 1 origin call)
# ---------------------------------------------------------------------------


async def test_singleflight_coalesces_concurrent_callers_per_tenant() -> None:
    fetcher = StubOriginFetcher(payload=b"shared-segment-bytes", delay_seconds=0.03)
    service = EdgeCachingOptimizationService(origin_fetcher=fetcher, sleep_fn=_noop_sleep)
    try:
        callers = [
            service.edge_fetch(
                tenant_id="tenant-alpha",
                origin_url="https://cdn.example.com/hls/chunk01.ts",
                cache_key="hls:chunk01",
            )
            for _ in range(12)
        ]
        results = await asyncio.gather(*callers)

        assert len(fetcher.calls) == 1
        leaders = [r for r in results if not r.singleflight_coalesced]
        waiters = [r for r in results if r.singleflight_coalesced]
        assert len(leaders) == 1
        assert len(waiters) == 11
        assert all(r.payload == b"shared-segment-bytes" for r in results)
        assert service.singleflight.coalesced_count("tenant-alpha") == 11
        assert service.singleflight.in_flight_count == 0
    finally:
        await service.close()


async def test_singleflight_isolates_different_tenants_and_recovers_after_error() -> None:
    sf = SingleflightGroup()
    calls: list[str] = []

    async def _run(label: str, should_fail: bool = False) -> str:
        calls.append(label)
        await asyncio.sleep(0.01)
        if should_fail:
            raise RuntimeError("boom")
        return f"val:{label}"

    # Concurrent identical key across two tenants must NOT share in-flight result.
    res_a, res_b = await asyncio.gather(
        sf.do("tenant-a", "same-key", lambda: _run("a")),
        sf.do("tenant-b", "same-key", lambda: _run("b")),
    )
    assert res_a == ("val:a", False)
    assert res_b == ("val:b", False)
    assert len(calls) == 2

    # Failure cleans up flight so subsequent call can succeed.
    with pytest.raises(RuntimeError, match="boom"):
        await sf.do("tenant-a", "fail-key", lambda: _run("fail", should_fail=True))
    assert sf.in_flight_count == 0
    recovered, shared = await sf.do("tenant-a", "fail-key", lambda: _run("ok"))
    assert recovered == "val:ok"
    assert shared is False


# ---------------------------------------------------------------------------
# 3. Adaptive Tenant-Isolated LRU Eviction & Stale-While-Revalidate
# ---------------------------------------------------------------------------


def test_tenant_isolated_lru_eviction_and_adaptive_admission() -> None:
    clock = FakeClock()
    cache = AdaptiveTenantLRUCache(
        max_entries_per_tenant=2,
        max_bytes_per_tenant=100,
        max_entry_bytes=80,
        default_ttl_seconds=10.0,
        default_swr_window_seconds=20.0,
        adaptive_admission_enabled=True,
        clock=clock,
    )

    assert cache.put(
        tenant_id="tenant-a",
        cache_key="k1",
        payload=b"a" * 30,
        content_type="application/octet-stream",
        origin_url="https://cdn.example.com/1",
    )
    assert cache.put(
        tenant_id="tenant-a",
        cache_key="k2",
        payload=b"b" * 30,
        content_type="application/octet-stream",
        origin_url="https://cdn.example.com/2",
    )

    # Tenant B cannot read Tenant A's key.
    cross_tenant = cache.get("tenant-b", "k1")
    assert cross_tenant.state == "miss"
    assert cross_tenant.entry is None

    # Promote k1 repeatedly so it becomes hot (access_count > 3).
    for _ in range(4):
        hit = cache.get("tenant-a", "k1")
        assert hit.state == "fresh"

    # Large one-hit payload (> max_bytes_per_tenant // 2) rejected when victim is hot.
    # First make k2 hot too so the LRU victim is hot.
    for _ in range(4):
        cache.get("tenant-a", "k2")
    admitted_huge = cache.put(
        tenant_id="tenant-a",
        cache_key="k_huge",
        payload=b"x" * 60,
        content_type="application/octet-stream",
        origin_url="https://cdn.example.com/huge",
    )
    assert admitted_huge is False

    # Oversized entry (> max_entry_bytes) rejected.
    assert (
        cache.put(
            tenant_id="tenant-a",
            cache_key="k_too_big",
            payload=b"z" * 90,
            content_type="application/octet-stream",
            origin_url="https://cdn.example.com/too-big",
        )
        is False
    )

    # Normal-sized entry triggers O(1) LRU eviction of least recently used key (k1).
    assert cache.put(
        tenant_id="tenant-a",
        cache_key="k3",
        payload=b"c" * 30,
        content_type="application/octet-stream",
        origin_url="https://cdn.example.com/3",
    )
    assert cache.get("tenant-a", "k1").state == "miss"
    assert cache.get("tenant-a", "k2").state == "fresh"
    assert cache.get("tenant-a", "k3").state == "fresh"

    stats = cache.stats("tenant-a")
    assert stats.evictions >= 1
    assert stats.admissions_rejected >= 2
    assert stats.entries == 2


async def test_stale_while_revalidate_serves_stale_and_refreshes_in_background() -> None:
    clock = FakeClock()
    fetcher = StubOriginFetcher(payload=b"version-1")
    cache = AdaptiveTenantLRUCache(
        default_ttl_seconds=10.0,
        default_swr_window_seconds=30.0,
        clock=clock,
    )
    service = EdgeCachingOptimizationService(
        cache=cache,
        origin_fetcher=fetcher,
        clock=clock,
        sleep_fn=_noop_sleep,
    )
    try:
        # Initial miss -> origin fetch v1
        first = await service.edge_fetch(
            tenant_id="tenant-swr",
            origin_url="https://cdn.example.com/manifest.m3u8",
            cache_key="manifest",
        )
        assert first.cache_source == "origin"
        assert first.payload == b"version-1"

        # Advance into SWR window (age=15s, ttl=10s, swr=30s) and update origin to v2
        clock.advance(15.0)
        fetcher.payload = b"version-2"

        stale_resp = await service.edge_fetch(
            tenant_id="tenant-swr",
            origin_url="https://cdn.example.com/manifest.m3u8",
            cache_key="manifest",
        )
        assert stale_resp.cache_source == "lru_swr"
        assert stale_resp.payload == b"version-1"

        # Allow background SWR task to finish
        await asyncio.sleep(0.02)

        refreshed = await service.edge_fetch(
            tenant_id="tenant-swr",
            origin_url="https://cdn.example.com/manifest.m3u8",
            cache_key="manifest",
        )
        assert refreshed.cache_source == "lru_fresh"
        assert refreshed.payload == b"version-2"
        assert len(fetcher.calls) == 2
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 4. >= 40% P95 Latency Reduction SLA Benchmark
# ---------------------------------------------------------------------------


async def test_benchmark_achieves_at_least_40_percent_p95_latency_reduction() -> None:
    clock = FakeClock()
    # Uncached origin takes 60ms; cached lookups take ~0ms on fake clock.
    fetcher = StubOriginFetcher(
        payload=b"4k-media-chunk",
        simulated_clock=clock,
        simulated_origin_ms=60.0,
    )
    service = EdgeCachingOptimizationService(
        origin_fetcher=fetcher,
        clock=clock,
        sleep_fn=_noop_sleep,
    )
    try:
        record, created = await service.execute_benchmark_run(
            tenant_id="tenant-bench",
            idempotency_key="bench-sla-1",
            origin_url="https://cdn.example.com/4k/chunk.ts",
            cache_key="4k-chunk",
            iterations=20,
            concurrency=5,
        )
        assert created is True
        assert record.status == "completed"
        payload = json.loads(record.payload_json)
        metrics = payload["metrics"]
        assert metrics["baseline_p95_ms"] >= 59.0
        assert metrics["p95_latency_reduction_pct"] >= SLA_P95_REDUCTION_MIN_PCT
        assert payload["sla_met"] is True
        assert metrics["origin_fetches"] == 1
        assert metrics["hit_ratio"] >= 0.7
        assert compute_percentile([10.0, 20.0, 30.0, 40.0, 100.0], 95.0) > 80.0
        assert compute_percentile([], 95.0) == 0.0
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 5. SSRF Protection (Unit + HTTP)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://cdn.example.com/video.mp4",
        "http://user:secret@cdn.example.com/video.mp4",
        "http://localhost/admin",
        "http://sub.localhost/internal",
        "http://service.internal/metrics",
        "http://printer.local/status",
        "http://127.0.0.1/secret",
        "http://10.0.0.5/private",
        "http://172.16.10.2/private",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.64.0.10/cgnat",
        "http://[::1]/loopback",
        "http://[::ffff:127.0.0.1]/mapped",
        "http://0.0.0.0/unspecified",
    ],
)
def test_ssrf_blocks_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_origin_url(bad_url)


def test_ssrf_blocks_dns_rebinding_and_allows_public_urls() -> None:
    assert (
        validate_origin_url(
            "https://cdn.example.com/media/1080p.mp4",
            dns_resolver=lambda _: ["93.184.216.34"],
        )
        == "https://cdn.example.com/media/1080p.mp4"
    )
    assert validate_origin_url("https://93.184.216.34/clip.ts") == "https://93.184.216.34/clip.ts"

    with pytest.raises(SSRFValidationError):
        validate_origin_url(
            "https://rebind.example.com/video.mp4",
            dns_resolver=lambda _: ["10.20.30.40"],
        )
    with pytest.raises(SSRFValidationError):
        validate_origin_url(
            "https://empty.example.com/video.mp4",
            dns_resolver=lambda _: [],
        )


def test_tenant_validation_rejects_invalid_ids() -> None:
    assert validate_tenant_id("tenant_01:prod") == "tenant_01:prod"
    with pytest.raises(TenantValidationError):
        validate_tenant_id(None)
    with pytest.raises(TenantValidationError):
        validate_tenant_id("   ")
    with pytest.raises(TenantValidationError):
        validate_tenant_id("../escape")


# ---------------------------------------------------------------------------
# 6. Circuit Breaker, 3 Jittered Retries, & <500ms Stale/Local Fallback
# ---------------------------------------------------------------------------


def test_circuit_breaker_opens_after_5_failures_and_recovers_after_30s() -> None:
    clock = FakeClock()
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_s=30.0, clock=clock)

    assert cb.state == "CLOSED"
    for _ in range(4):
        cb.record_failure()
        assert cb.state == "CLOSED"
        assert cb.allow_request() is True

    cb.record_failure()
    assert cb.state == "OPEN"
    assert cb.allow_request() is False

    clock.advance(29.9)
    assert cb.state == "OPEN"
    assert cb.allow_request() is False

    clock.advance(0.2)
    assert cb.state == "HALF_OPEN"
    assert cb.allow_request() is True

    # Failed probe re-opens circuit
    cb.record_failure()
    assert cb.state == "OPEN"

    # After another 30s, successful probe closes circuit
    clock.advance(30.0)
    assert cb.state == "HALF_OPEN"
    cb.record_success()
    assert cb.state == "CLOSED"
    assert cb.failure_count == 0


async def test_jittered_retries_on_429_and_5xx_recover_before_exhaustion() -> None:
    sleep_delays: list[float] = []

    async def _record_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    fetcher = StubOriginFetcher(
        payload=b"recovered-after-429",
        fail_first_n=2,
        fail_status_code=429,
    )
    service = EdgeCachingOptimizationService(
        origin_fetcher=fetcher,
        sleep_fn=_record_sleep,
        rng=random.Random(42),
        retry_base_delay_s=0.01,
    )
    try:
        result = await service.edge_fetch(
            tenant_id="tenant-retry",
            origin_url="https://cdn.example.com/retry.ts",
            cache_key="retry-key",
        )
        assert result.payload == b"recovered-after-429"
        assert result.cache_source == "origin"
        assert result.degraded_fallback_used is False
        assert len(fetcher.calls) == 3
        assert len(sleep_delays) == 2
        assert all(d > 0 for d in sleep_delays)
    finally:
        await service.close()


async def test_stale_cache_and_local_deterministic_fallback_under_500ms() -> None:
    clock = FakeClock()
    fetcher = StubOriginFetcher(payload=b"cached-good-payload")
    cache = AdaptiveTenantLRUCache(
        default_ttl_seconds=5.0,
        default_swr_window_seconds=5.0,
        clock=clock,
    )
    service = EdgeCachingOptimizationService(
        cache=cache,
        origin_fetcher=fetcher,
        clock=clock,
        sleep_fn=_noop_sleep,
        retry_base_delay_s=0.001,
    )
    try:
        # Populate cache
        initial = await service.edge_fetch(
            tenant_id="tenant-fb",
            origin_url="https://cdn.example.com/stream.ts",
            cache_key="stream-1",
        )
        assert initial.cache_source == "origin"

        # Expire past TTL + SWR window and make origin fail continuously
        clock.advance(25.0)
        fetcher.always_fail = True

        stale_fb = await service.edge_fetch(
            tenant_id="tenant-fb",
            origin_url="https://cdn.example.com/stream.ts",
            cache_key="stream-1",
        )
        assert stale_fb.cache_source == "stale_cache"
        assert stale_fb.degraded_fallback_used is True
        assert stale_fb.payload == b"cached-good-payload"
        assert stale_fb.latency_ms < SLA_FALLBACK_MAX_MS
        assert stale_fb.error is not None
        assert stale_fb.error.code == CORE_PROVIDER_UNAVAILABLE_CODE
        assert stale_fb.error.retryable is True
        assert stale_fb.error.degraded_fallback_used is True

        # Uncached key while origin degraded -> local deterministic fallback (<500ms)
        local_fb = await service.edge_fetch(
            tenant_id="tenant-fb",
            origin_url="https://cdn.example.com/never-cached.ts",
            cache_key="never-cached",
        )
        assert local_fb.cache_source == "local_deterministic_fallback"
        assert local_fb.degraded_fallback_used is True
        assert local_fb.latency_ms < SLA_FALLBACK_MAX_MS
        assert local_fb.error is not None
        assert local_fb.error.code == CORE_PROVIDER_UNAVAILABLE_CODE

        # With allow_fallback=False -> ProviderUnavailableError with structured envelope
        with pytest.raises(ProviderUnavailableError) as exc_info:
            await service.edge_fetch(
                tenant_id="tenant-fb",
                origin_url="https://cdn.example.com/no-fallback.ts",
                cache_key="no-fallback",
                allow_fallback=False,
            )
        envelope = exc_info.value.envelope
        assert envelope.code == CORE_PROVIDER_UNAVAILABLE_CODE
        assert envelope.degraded_fallback_used is False
        assert envelope.retryable is True
    finally:
        await service.close()


async def test_edge_redis_tier_hit_and_degraded_edge_tier_resilience() -> None:
    edge_tier = StubEdgeTierCache()
    edge_tier.store["tenant-edge:edge-key"] = b"from-redis-edge"
    fetcher = StubOriginFetcher(payload=b"from-origin")
    service = EdgeCachingOptimizationService(
        origin_fetcher=fetcher,
        edge_tier=edge_tier,
        sleep_fn=_noop_sleep,
    )
    try:
        res = await service.edge_fetch(
            tenant_id="tenant-edge",
            origin_url="https://cdn.example.com/edge.ts",
            cache_key="edge-key",
        )
        assert res.cache_source == "edge_redis"
        assert res.payload == b"from-redis-edge"
        assert len(fetcher.calls) == 0

        # Degraded edge tier falls back to origin without failing
        edge_tier.fail_reads = True
        edge_tier.fail_writes = True
        origin_res = await service.edge_fetch(
            tenant_id="tenant-edge",
            origin_url="https://cdn.example.com/miss.ts",
            cache_key="miss-key",
        )
        assert origin_res.cache_source == "origin"
        assert origin_res.payload == b"from-origin"
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 7. Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zed_token_read_cache_and_fail_closed_writes() -> None:
    clock = FakeClock()
    eval_calls: list[tuple[str, str, str, str]] = []
    should_raise = False

    def _policy(tenant_id: str, principal_id: str, role: str, permission: str) -> bool:
        eval_calls.append((tenant_id, principal_id, role, permission))
        if should_raise:
            raise RuntimeError("policy backend unreachable")
        if role == "viewer":
            return permission == "perf:read"
        return role in ("operator", "admin")

    rbac = StandaloneRBACAuthorizer(
        zed_token_ttl_seconds=60.0,
        clock=clock,
        policy_evaluator=_policy,
    )

    # First read evaluates live and caches under ZedToken
    d1 = rbac.authorize(
        tenant_id="tenant-a",
        principal_id="u1",
        role="viewer",
        permission="perf:read",
        zed_token="zt_abc123",
    )
    assert d1.allowed is True
    assert d1.cached is False
    assert len(eval_calls) == 1

    # Second read within 60s hits ZedToken read cache
    clock.advance(30.0)
    d2 = rbac.authorize(
        tenant_id="tenant-a",
        principal_id="u1",
        role="viewer",
        permission="perf:read",
        zed_token="zt_abc123",
    )
    assert d2.allowed is True
    assert d2.cached is True
    assert len(eval_calls) == 1

    # After 60s TTL, cache expires and re-evaluates live
    clock.advance(31.0)
    d3 = rbac.authorize(
        tenant_id="tenant-a",
        principal_id="u1",
        role="viewer",
        permission="perf:read",
        zed_token="zt_abc123",
    )
    assert d3.cached is False
    assert len(eval_calls) == 2

    # Writes ALWAYS bypass ZedToken cache
    w1 = rbac.authorize(
        tenant_id="tenant-a",
        principal_id="op1",
        role="operator",
        permission="perf:write",
        zed_token="zt_write",
    )
    w2 = rbac.authorize(
        tenant_id="tenant-a",
        principal_id="op1",
        role="operator",
        permission="perf:write",
        zed_token="zt_write",
    )
    assert w1.cached is False
    assert w2.cached is False
    assert len(eval_calls) == 4

    # Writes fail closed when evaluator errors
    should_raise = True
    with pytest.raises(PermissionDeniedError):
        rbac.authorize(
            tenant_id="tenant-a",
            principal_id="op1",
            role="operator",
            permission="perf:write",
            zed_token="zt_write",
        )


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_events() -> None:
    emitter = NonBlockingOTelSpanEmitter(max_events=OTEL_RING_BUFFER_SIZE, enabled=True)
    for idx in range(1250):
        emitter.emit(
            name=f"span.{idx}",
            tenant_id="tenant-a" if idx % 2 == 0 else "tenant-b",
            correlation_id=f"corr-{idx}",
            duration_ms=1.25,
            attributes={"idx": idx},
        )
    assert emitter.buffer_len == OTEL_RING_BUFFER_SIZE
    assert emitter.total_emitted == 1250
    all_spans = emitter.snapshot()
    assert all_spans[0].name == "span.250"
    assert all_spans[-1].name == "span.1249"
    assert len(emitter.snapshot(tenant_id="tenant-a")) == 500

    disabled = NonBlockingOTelSpanEmitter(enabled=False)
    assert (
        disabled.emit(
            name="ignored",
            tenant_id="tenant-a",
            correlation_id="c1",
            duration_ms=0.5,
        )
        is None
    )


# ---------------------------------------------------------------------------
# 9. aiohttp REST + Idempotency (201/200/409) + IDOR (404) + SSE Streaming
# ---------------------------------------------------------------------------


async def test_http_rest_idempotency_idor_rbac_ssrf_and_sse_streaming(tmp_path: Path) -> None:
    clock = FakeClock()
    db_file = tmp_path / "r13_f21.sqlite3"
    repo = PerfBenchmarkRepository(db_file)
    fetcher = StubOriginFetcher(
        payload=b"hls-media-data",
        simulated_clock=clock,
        simulated_origin_ms=50.0,
    )
    service = EdgeCachingOptimizationService(
        repository=repo,
        origin_fetcher=fetcher,
        clock=clock,
        sleep_fn=_noop_sleep,
    )
    app = create_edge_caching_app(service)

    async with TestClient(TestServer(app)) as client:
        # 1. RBAC: viewer denied on POST write
        viewer_resp = await client.post(
            API_BASE_PATH,
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer", idempotency_key="k-v"),
            json={"origin_url": "https://cdn.example.com/v.ts"},
        )
        assert viewer_resp.status == 403

        # 2. SSRF blocked with 400
        ssrf_resp = await client.post(
            API_BASE_PATH,
            headers=_auth_headers(tenant_id="tenant-alpha", role="operator", idempotency_key="k-s"),
            json={"origin_url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert ssrf_resp.status == 400
        ssrf_body: dict[str, Any] = await ssrf_resp.json()
        assert ssrf_body["code"] == "SSRF_BLOCKED"

        # 3. POST new benchmark run -> 201 Created
        req_body = {
            "origin_url": "https://cdn.example.com/hls/seg1.ts",
            "cache_key": "seg1",
            "iterations": 12,
            "concurrency": 4,
        }
        create_resp = await client.post(
            API_BASE_PATH,
            headers=_auth_headers(
                tenant_id="tenant-alpha", role="operator", idempotency_key="idem-http-1"
            ),
            json=req_body,
        )
        assert create_resp.status == 201
        assert create_resp.headers["X-Idempotent-Replay"] == "false"
        created_data = await create_resp.json()
        run_id = created_data["id"]
        assert created_data["status"] == "completed"
        assert created_data["payload"]["sla_met"] is True

        # 4. Replay identical Idempotency-Key + payload -> 200 OK
        replay_resp = await client.post(
            API_BASE_PATH,
            headers=_auth_headers(
                tenant_id="tenant-alpha", role="operator", idempotency_key="idem-http-1"
            ),
            json=req_body,
        )
        assert replay_resp.status == 200
        assert replay_resp.headers["X-Idempotent-Replay"] == "true"
        replay_data = await replay_resp.json()
        assert replay_data["id"] == run_id
        assert replay_data["audit_checksum"] == created_data["audit_checksum"]

        # 5. Reuse Idempotency-Key with different payload -> 409 Conflict
        conflict_resp = await client.post(
            API_BASE_PATH,
            headers=_auth_headers(
                tenant_id="tenant-alpha", role="operator", idempotency_key="idem-http-1"
            ),
            json={**req_body, "iterations": 25},
        )
        assert conflict_resp.status == 409
        conflict_body = await conflict_resp.json()
        assert conflict_body["code"] == "IDEMPOTENCY_CONFLICT"

        # 6. Cross-tenant IDOR on GET /{run_id} and GET /{run_id}/stream -> 404
        idor_get = await client.get(
            f"{API_BASE_PATH}/{run_id}",
            headers=_auth_headers(tenant_id="tenant-beta", role="admin"),
        )
        assert idor_get.status == 404

        idor_sse = await client.get(
            f"{API_BASE_PATH}/{run_id}/stream",
            headers=_auth_headers(tenant_id="tenant-beta", role="admin"),
        )
        assert idor_sse.status == 404

        # 7. Same-tenant GET /{run_id} and GET list with ZedToken read cache
        ok_get = await client.get(
            f"{API_BASE_PATH}/{run_id}",
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer", zed_token="zt-read-1"),
        )
        assert ok_get.status == 200

        list_resp = await client.get(
            API_BASE_PATH,
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer", zed_token="zt-read-1"),
        )
        assert list_resp.status == 200
        list_body = await list_resp.json()
        assert list_body["count"] == 1
        assert list_body["rbac_cached"] is True

        # 8. Direct /fetch endpoint + /metrics endpoint
        fetch_resp = await client.post(
            f"{API_BASE_PATH}/fetch",
            headers=_auth_headers(tenant_id="tenant-alpha", role="operator"),
            json={"origin_url": "https://cdn.example.com/hls/seg1.ts", "cache_key": "seg1"},
        )
        assert fetch_resp.status == 200
        fetch_body = await fetch_resp.json()
        assert fetch_body["cache_source"] == "lru_fresh"

        metrics_resp = await client.get(
            f"{API_BASE_PATH}/metrics",
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer"),
        )
        assert metrics_resp.status == 200
        metrics_body = await metrics_resp.json()
        assert metrics_body["feature_id"] == FEATURE_ID
        assert metrics_body["otel"]["max_events"] == OTEL_RING_BUFFER_SIZE
        assert metrics_body["feature_flags"]["singleflight_enabled"] is True

        # 9. SSE progress streaming endpoint
        sse_resp = await client.get(
            f"{API_BASE_PATH}/{run_id}/stream",
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await sse_resp.text()
        assert "event: progress\n" in sse_text
        assert "event: metric\n" in sse_text
        assert "event: cloudevent\n" in sse_text
        assert "event: complete\n" in sse_text
        assert CLOUDEVENT_TYPE in sse_text
        assert created_data["audit_checksum"] in sse_text


async def test_http_503_when_origin_unavailable_and_fallback_disabled_and_sse_disabled() -> None:
    fetcher = StubOriginFetcher(always_fail=True, fail_status_code=503)
    flags = PerfFeatureFlags(sse_streaming_enabled=False)
    service = EdgeCachingOptimizationService(
        origin_fetcher=fetcher,
        feature_flags=flags,
        sleep_fn=_noop_sleep,
        retry_base_delay_s=0.001,
    )
    app = create_edge_caching_app(service)

    async with TestClient(TestServer(app)) as client:
        # 503 structured error envelope when allow_fallback=False
        resp = await client.post(
            f"{API_BASE_PATH}/fetch",
            headers=_auth_headers(tenant_id="tenant-err", role="operator"),
            json={
                "origin_url": "https://cdn.example.com/down.ts",
                "cache_key": "down-1",
                "allow_fallback": False,
            },
        )
        assert resp.status == 503
        body = await resp.json()
        assert body["code"] == CORE_PROVIDER_UNAVAILABLE_CODE
        assert body["retryable"] is True
        assert body["degraded_fallback_used"] is False
        assert "correlation_id" in body

        # Create degraded run (fallback allowed) then verify SSE disabled returns 503
        create_resp = await client.post(
            API_BASE_PATH,
            headers=_auth_headers(
                tenant_id="tenant-err", role="operator", idempotency_key="idem-deg-1"
            ),
            json={
                "origin_url": "https://cdn.example.com/down.ts",
                "cache_key": "down-2",
                "iterations": 2,
                "concurrency": 1,
                "allow_fallback": True,
            },
        )
        assert create_resp.status == 201
        run_id = (await create_resp.json())["id"]

        sse_disabled = await client.get(
            f"{API_BASE_PATH}/{run_id}/stream",
            headers=_auth_headers(tenant_id="tenant-err", role="viewer"),
        )
        assert sse_disabled.status == 503


async def test_service_idempotency_conflict_raises_directly() -> None:
    fetcher = StubOriginFetcher(payload=b"ok")
    service = EdgeCachingOptimizationService(origin_fetcher=fetcher, sleep_fn=_noop_sleep)
    try:
        _, created = await service.execute_benchmark_run(
            tenant_id="tenant-c",
            idempotency_key="direct-idem",
            origin_url="https://cdn.example.com/a.ts",
            iterations=2,
            concurrency=1,
        )
        assert created is True
        with pytest.raises(IdempotencyConflictError):
            await service.execute_benchmark_run(
                tenant_id="tenant-c",
                idempotency_key="direct-idem",
                origin_url="https://cdn.example.com/b.ts",
                iterations=2,
                concurrency=1,
            )
    finally:
        await service.close()
