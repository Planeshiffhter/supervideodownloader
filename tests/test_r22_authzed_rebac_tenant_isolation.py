"""Comprehensive tests for R13-F09: R22 Authzed ReBAC & Tenant Isolation (OWN-19)."""

from __future__ import annotations

import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from auth.rebac import (
    CLOUD_EVENT_TYPE,
    CONTRACT_NAME,
    ENDPOINT_PATH,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    SCHEMA_PATH,
    AdaptiveRateLimitConfig,
    AdaptiveTokenBucketLimiter,
    AiohttpR22Transport,
    CheckPermissionRequest,
    CircuitBreakerConfig,
    CircuitState,
    FeatureFlags,
    IdempotencyConflictError,
    LocalRBACFallbackPolicy,
    OTelRingBufferEmitter,
    R22AdapterConfig,
    R22AuthzedRebacAdapter,
    RateLimitExceededError,
    RelationshipMutation,
    SQLiteRebacStore,
    SSRFValidationError,
    SlidingWindowCircuitBreaker,
    UpstreamCheckResponse,
    UpstreamTransportError,
    UpstreamWriteResponse,
    WriteRelationshipsRequest,
    build_r22_rebac_app,
    compute_audit_checksum,
    validate_cloudevent_against_schema,
    validate_upstream_endpoint,
    verify_audit_checksum,
)


class FakeClock:
    """Deterministic monotonic clock for unit tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class StubR22Transport:
    """Deterministic in-memory transport implementing R22RebacTransport."""

    def __init__(self) -> None:
        self.check_calls = 0
        self.write_calls = 0
        self.healthz_calls = 0
        self.healthy = True
        self.fail_mode: tuple[int, bool] | None = None
        self.transient_failures_remaining = 0
        self.transient_status = 503
        self.check_decision = True
        self.zed_counter = 0
        self.applied_write_keys: list[tuple[str, str]] = []
        self.closed = False

    async def check_permission(
        self,
        request: CheckPermissionRequest,
        correlation_id: str,
    ) -> UpstreamCheckResponse:
        self.check_calls += 1
        if self.transient_failures_remaining > 0:
            self.transient_failures_remaining -= 1
            raise UpstreamTransportError(
                "transient check error",
                status_code=self.transient_status,
                retryable=True,
            )
        if self.fail_mode is not None:
            status, retryable = self.fail_mode
            raise UpstreamTransportError(
                f"forced error {status}",
                status_code=status,
                retryable=retryable,
            )
        self.zed_counter += 1
        return UpstreamCheckResponse(
            allowed=self.check_decision,
            zed_token=f"zt-{self.zed_counter}",
        )

    async def write_relationships(
        self,
        request: WriteRelationshipsRequest,
        correlation_id: str,
    ) -> UpstreamWriteResponse:
        self.write_calls += 1
        if self.transient_failures_remaining > 0:
            self.transient_failures_remaining -= 1
            raise UpstreamTransportError(
                "transient write error",
                status_code=self.transient_status,
                retryable=True,
            )
        if self.fail_mode is not None:
            status, retryable = self.fail_mode
            raise UpstreamTransportError(
                f"forced write error {status}",
                status_code=status,
                retryable=retryable,
            )
        self.zed_counter += 1
        self.applied_write_keys.append((request.tenant_id, request.idempotency_key))
        return UpstreamWriteResponse(
            written_at_token=f"zt-w-{self.zed_counter}",
            applied_count=len(request.mutations),
        )

    async def healthz(self, correlation_id: str) -> bool:
        self.healthz_calls += 1
        return self.healthy

    async def close(self) -> None:
        self.closed = True


async def _noop_sleep(_seconds: float) -> None:
    return None


def _make_adapter(
    *,
    db_path: str | Path = ":memory:",
    transport: StubR22Transport | None = None,
    clock: FakeClock | None = None,
    config: R22AdapterConfig | None = None,
) -> tuple[R22AuthzedRebacAdapter, StubR22Transport, FakeClock]:
    tr = transport or StubR22Transport()
    clk = clock or FakeClock()
    store = SQLiteRebacStore(db_path)
    adapter = R22AuthzedRebacAdapter(
        store=store,
        transport=tr,
        config=config or R22AdapterConfig(),
        clock=clk,
        sleep=_noop_sleep,
        rng=random.Random(42),
    )
    return adapter, tr, clk


# ---------------------------------------------------------------------------
# 1. OWN-19 CloudEvent Schema & Audit Checksum Validation
# ---------------------------------------------------------------------------


async def test_own19_cloudevent_schema_validation_passes_for_emitted_events() -> None:
    assert SCHEMA_PATH.exists()
    adapter, transport, _ = _make_adapter()
    try:
        req = CheckPermissionRequest(
            tenant_id="tenant-alpha",
            subject_id="user:alice",
            permission="read",
            resource_type="video",
            resource_id="tenant:tenant-alpha/video-1",
            subject_roles=("viewer",),
        )
        await adapter.check_permission(req, correlation_id="corr-schema-1")

        # Also emit a degraded event with error_envelope
        transport.fail_mode = (503, True)
        await adapter.check_permission(
            CheckPermissionRequest(
                tenant_id="tenant-alpha",
                subject_id="user:alice",
                permission="view",
                resource_type="video",
                resource_id="tenant:tenant-alpha/video-2",
                subject_roles=("viewer",),
            ),
            correlation_id="corr-schema-2",
        )

        events = adapter.recent_events("tenant-alpha")
        assert len(events) == 2
        for event in events:
            errors = validate_cloudevent_against_schema(event.to_dict())
            assert errors == [], f"Schema validation errors: {errors}"
            assert event.type == CLOUD_EVENT_TYPE
            assert event.contract == CONTRACT_NAME
    finally:
        await adapter.close()


def test_own19_schema_rejects_invalid_cloudevent_and_checksum_verification() -> None:
    payload = {"action": "sync", "count": 2}
    checksum = compute_audit_checksum(payload)
    assert len(checksum) == 64
    assert verify_audit_checksum(payload, checksum)
    assert not verify_audit_checksum({"action": "sync", "count": 3}, checksum)

    bad_event: dict[str, Any] = {
        "specversion": "2.0",
        "id": "",
        "source": "/wrong",
        "type": "wrong.type",
        "time": "not-a-timestamp",
        "datacontenttype": "text/plain",
        "subject": "sub",
        "tenantid": "t1",
        "correlationid": "c1",
        "contract": "wrong",
        "owner": "R99",
        "unexpected_extra": True,
        "data": {
            "operation": "unknown_op",
            "tenant_id": "t1",
            "status": "UNKNOWN",
            "degraded_fallback_used": "nope",
            "audit_checksum": "short",
        },
    }
    errors = validate_cloudevent_against_schema(bad_event)
    assert len(errors) >= 8


# ---------------------------------------------------------------------------
# 2. SSRF Validation [SES-1]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://authzed.r22.aether.example",
        "file:///etc/passwd",
        "ftp://authzed.r22.aether.example",
        "https://user:pass@authzed.r22.aether.example",
        "https://localhost/api",
        "https://sub.localhost/api",
        "https://service.local/api",
        "https://authzed.internal/api",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://127.0.0.1/api",
        "https://10.0.0.15/api",
        "https://172.16.0.5/api",
        "https://192.168.1.10/api",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/api",
        "https://0.0.0.0/api",
    ],
)
def test_ssrf_validation_blocks_unsafe_endpoints(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_endpoint(bad_url)


def test_ssrf_validation_allows_public_https_and_enforces_allowlist() -> None:
    normalized = validate_upstream_endpoint(
        "https://authzed.r22.aether.example/",
        allowed_hosts=frozenset({"authzed.r22.aether.example"}),
    )
    assert normalized == "https://authzed.r22.aether.example"

    with pytest.raises(SSRFValidationError):
        validate_upstream_endpoint(
            "https://evil.example.com",
            allowed_hosts=frozenset({"authzed.r22.aether.example"}),
        )


def test_adapter_init_enforces_ssrf_guard() -> None:
    store = SQLiteRebacStore(":memory:")
    transport = StubR22Transport()
    try:
        with pytest.raises(SSRFValidationError):
            R22AuthzedRebacAdapter(
                store=store,
                transport=transport,
                config=R22AdapterConfig(upstream_endpoint="https://169.254.169.254"),
            )
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 3. 60s ZedToken Read Cache & Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


async def test_zedtoken_60s_read_cache_ttl_and_write_invalidation() -> None:
    adapter, transport, clock = _make_adapter()
    try:
        read_req = CheckPermissionRequest(
            tenant_id="tenant-a",
            subject_id="user:1",
            permission="read",
            resource_type="download",
            resource_id="tenant:tenant-a/dl-42",
            zed_token="zt-0",
        )
        r1 = await adapter.check_permission(read_req)
        assert r1.allowed is True
        assert r1.cache_hit is False
        assert transport.check_calls == 1

        # Within 60s -> cache hit, no upstream call
        clock.advance(59.0)
        r2 = await adapter.check_permission(read_req)
        assert r2.allowed is True
        assert r2.cache_hit is True
        assert transport.check_calls == 1

        # After 60s -> cache expired, upstream called again
        clock.advance(2.0)
        r3 = await adapter.check_permission(read_req)
        assert r3.cache_hit is False
        assert transport.check_calls == 2

        # Write relationships invalidates cached resource immediately
        write_req = WriteRelationshipsRequest(
            tenant_id="tenant-a",
            idempotency_key="w-inv-1",
            mutations=(
                RelationshipMutation(
                    operation="TOUCH",
                    resource_type="download",
                    resource_id="tenant:tenant-a/dl-42",
                    relation="viewer",
                    subject_id="user:1",
                ),
            ),
        )
        wres = await adapter.write_relationships(write_req)
        assert wres.written is True
        r4 = await adapter.check_permission(read_req)
        assert r4.cache_hit is False
        assert transport.check_calls == 3
    finally:
        await adapter.close()


async def test_fail_closed_write_authorization_never_uses_cache_or_local_allow() -> None:
    adapter, transport, _ = _make_adapter()
    try:
        write_check = CheckPermissionRequest(
            tenant_id="tenant-a",
            subject_id="user:admin",
            permission="delete",
            resource_type="download",
            resource_id="tenant:tenant-a/dl-1",
            subject_roles=("admin",),
        )
        # First write check succeeds upstream, must NOT be cached
        ok_res = await adapter.check_permission(write_check)
        assert ok_res.allowed is True
        assert ok_res.cache_hit is False
        assert adapter.cache.size() == 0

        # Upstream fails -> write check MUST fail closed even for admin role
        transport.fail_mode = (503, True)
        fail_res = await adapter.check_permission(write_check)
        assert fail_res.allowed is False
        assert fail_res.degraded_fallback_used is True
        assert fail_res.error_envelope is not None
        assert fail_res.error_envelope.code == ERROR_CODE_PROVIDER_UNAVAILABLE

        # Policy itself also refuses write permissions
        policy = LocalRBACFallbackPolicy({"admin": frozenset({"read", "delete", "write"})})
        assert policy.evaluate_read(write_check) is False
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 4. Adaptive Token-Bucket Rate Limiter
# ---------------------------------------------------------------------------


def test_adaptive_token_bucket_reduces_rate_under_pressure_and_recovers() -> None:
    clock = FakeClock()
    limiter = AdaptiveTokenBucketLimiter(
        AdaptiveRateLimitConfig(
            capacity=3.0,
            base_refill_rate=10.0,
            min_refill_rate=2.0,
            max_refill_rate=12.0,
            decrease_factor=0.5,
            recovery_step=2.0,
            recovery_success_threshold=3,
        ),
        clock=clock,
    )
    # Consume burst capacity for tenant-a
    for _ in range(3):
        assert limiter.allow("tenant-a").allowed is True

    # 4th immediate request hits burst limit and cuts refill rate 10 -> 5
    rejected = limiter.allow("tenant-a")
    assert rejected.allowed is False
    assert rejected.current_refill_rate == pytest.approx(5.0)
    assert rejected.retry_after_seconds > 0.0

    # Tenant isolation: tenant-b is completely unaffected
    assert limiter.allow("tenant-b").allowed is True
    assert limiter.get_tenant_rate("tenant-b") == pytest.approx(10.0)

    # Upstream error pressure cuts tenant-a rate further 5 -> 2.5
    new_rate = limiter.record_upstream_error("tenant-a")
    assert new_rate == pytest.approx(2.5)

    # Advance clock to refill and send 3 clean successes -> recovers 2.5 -> 4.5
    clock.advance(2.0)
    for _ in range(3):
        assert limiter.allow("tenant-a").allowed is True
    assert limiter.get_tenant_rate("tenant-a") == pytest.approx(4.5)


# ---------------------------------------------------------------------------
# 5. Sliding-Window Circuit Breaker (5 fails / 30s, 15s /healthz probe) & <500ms Fallback
# ---------------------------------------------------------------------------


async def test_sliding_window_circuit_breaker_pruning_probe_and_fast_fallback() -> None:
    clock = FakeClock()
    cb = SlidingWindowCircuitBreaker(
        CircuitBreakerConfig(
            failure_threshold=5,
            window_seconds=30.0,
            probe_interval_seconds=15.0,
        ),
        clock=clock,
    )
    # 4 failures at t=1000 do not trip
    for _ in range(4):
        assert cb.record_failure() == CircuitState.CLOSED
    # Advance past 30s window -> old failures pruned
    clock.advance(31.0)
    assert cb.failure_count == 0
    assert cb.record_failure() == CircuitState.CLOSED

    # 4 more failures inside window -> 5th trips OPEN
    for _ in range(3):
        assert cb.record_failure() == CircuitState.CLOSED
    assert cb.record_failure() == CircuitState.OPEN

    # Before 15s -> neither call nor probe allowed
    allow, probe = cb.check_state()
    assert (allow, probe) == (False, False)

    # After 15s -> probe triggered
    clock.advance(15.0)
    allow, probe = cb.check_state()
    assert (allow, probe) == (False, True)

    # Failed probe keeps OPEN and resets timer
    cb.on_probe_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.check_state() == (False, False)

    # After another 15s -> successful probe transitions to HALF_OPEN, then CLOSED on success
    clock.advance(15.0)
    assert cb.check_state() == (False, True)
    cb.on_probe_success()
    assert cb.state == CircuitState.HALF_OPEN
    cb.record_success()
    assert cb.state == CircuitState.CLOSED


async def test_retries_circuit_open_and_under_500ms_local_rbac_fallback() -> None:
    adapter, transport, clock = _make_adapter(
        config=R22AdapterConfig(
            max_retries=3,
            circuit_breaker=CircuitBreakerConfig(
                failure_threshold=5,
                window_seconds=30.0,
                probe_interval_seconds=15.0,
            ),
        )
    )
    try:
        # 2 transient 429s followed by success -> succeeds on 3rd attempt (2 retries)
        transport.transient_failures_remaining = 2
        transport.transient_status = 429
        req = CheckPermissionRequest(
            tenant_id="tenant-a",
            subject_id="user:viewer1",
            permission="read",
            resource_type="video",
            resource_id="tenant:tenant-a/v1",
            subject_roles=("viewer",),
        )
        res = await adapter.check_permission(req)
        assert res.allowed is True
        assert res.degraded_fallback_used is False
        assert transport.check_calls == 3

        # Continuous 503 outage trips circuit breaker after 5 failures
        transport.fail_mode = (503, True)
        req2 = CheckPermissionRequest(
            tenant_id="tenant-a",
            subject_id="user:viewer1",
            permission="view",
            resource_type="video",
            resource_id="tenant:tenant-a/v2",
            subject_roles=("viewer",),
        )
        t0 = time.perf_counter()
        degraded1 = await adapter.check_permission(req2)
        degraded2 = await adapter.check_permission(req2)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert elapsed_ms < 500.0
        assert adapter.circuit_breaker.state == CircuitState.OPEN
        assert degraded1.degraded_fallback_used is True
        assert degraded1.allowed is True  # viewer read allowed by deterministic local RBAC
        assert degraded1.error_envelope is not None
        assert degraded1.error_envelope.code == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert degraded2.degraded_fallback_used is True

        # Non-viewer role denied by deterministic local RBAC fallback
        req_guest = CheckPermissionRequest(
            tenant_id="tenant-a",
            subject_id="user:guest",
            permission="read",
            resource_type="video",
            resource_id="tenant:tenant-a/v3",
            subject_roles=("guest",),
        )
        guest_res = await adapter.check_permission(req_guest)
        assert guest_res.allowed is False
        assert guest_res.degraded_fallback_used is True

        # Advance 15s and recover upstream -> /healthz probe succeeds and closes circuit
        transport.fail_mode = None
        transport.healthy = True
        clock.advance(15.0)
        recovered = await adapter.check_permission(req2)
        assert recovered.degraded_fallback_used is False
        assert recovered.allowed is True
        assert transport.healthz_calls == 1
        assert adapter.circuit_breaker.state == CircuitState.CLOSED
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 6. Transactional Outbox Replay with Zero Duplicates
# ---------------------------------------------------------------------------


async def test_transactional_outbox_replay_zero_duplicates(tmp_path: Path) -> None:
    db_file = tmp_path / "rebac_f09.sqlite"
    adapter, transport, clock = _make_adapter(db_path=db_file)
    try:
        # Outage during write -> fail-closed + atomically enqueued to outbox
        transport.fail_mode = (503, True)
        wreq = WriteRelationshipsRequest(
            tenant_id="tenant-a",
            idempotency_key="rel-sync-001",
            mutations=(
                RelationshipMutation(
                    operation="TOUCH",
                    resource_type="playlist",
                    resource_id="tenant:tenant-a/pl-9",
                    relation="owner",
                    subject_id="user:alice",
                ),
            ),
            enqueue_on_outage=True,
        )
        wres = await adapter.write_relationships(wreq)
        assert wres.written is False
        assert wres.status == "PENDING_OUTBOX"
        assert wres.outbox_id is not None
        assert wres.error_envelope is not None
        assert wres.error_envelope.code == ERROR_CODE_PROVIDER_UNAVAILABLE

        # Also record an incident with atomic outbox entry
        inc, created = adapter.record_incident(
            tenant_id="tenant-a",
            idempotency_key="inc-outbox-001",
            payload={"kind": "degraded_write", "resource": "pl-9"},
            enqueue_outbox=True,
        )
        assert created is True
        assert adapter.store.count_pending_outbox("tenant-a") == 2

        # Replay while still down -> 0 replayed, 2 remain pending
        summary_down = await adapter.replay_outbox(tenant_id="tenant-a")
        assert summary_down.replayed == 0
        assert summary_down.failed == 2
        assert summary_down.remaining == 2

        # Recover upstream and advance past 15s probe interval
        transport.fail_mode = None
        transport.healthy = True
        clock.advance(16.0)

        # Trigger concurrent replays -> must apply each event EXACTLY once (0 duplicates)
        s1, s2 = await asyncio.gather(
            adapter.replay_outbox(tenant_id="tenant-a"),
            adapter.replay_outbox(tenant_id="tenant-a"),
        )
        assert s1.replayed + s2.replayed == 2
        assert adapter.store.count_pending_outbox("tenant-a") == 0
        assert len(transport.applied_write_keys) == 2
        assert len(set(transport.applied_write_keys)) == 2

        # Incident status updated to REPLAYED
        refreshed = adapter.get_incident("tenant-a", inc.id)
        assert refreshed is not None
        assert refreshed.status == "REPLAYED"

        # Subsequent replay is a clean no-op
        s3 = await adapter.replay_outbox(tenant_id="tenant-a")
        assert s3.attempted == 0
        assert s3.replayed == 0
        assert len(transport.applied_write_keys) == 2
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 7. HTTP REST + Idempotency (201/200/409) + Cross-Tenant IDOR (404) + SSE
# ---------------------------------------------------------------------------


async def test_http_endpoints_idempotency_idor_404_and_sse_isolation() -> None:
    adapter, transport, _ = _make_adapter()
    app = build_r22_rebac_app(adapter, close_adapter_on_cleanup=True)

    async with TestClient(TestServer(app)) as client:
        # 201 Created
        resp1 = await client.post(
            ENDPOINT_PATH,
            headers={"X-Tenant-Id": "tenant-1", "Idempotency-Key": "idem-1"},
            json={"payload": {"severity": "high", "reason": "r22_timeout"}},
        )
        assert resp1.status == 201
        inc1 = await resp1.json()
        incident_id = inc1["id"]

        # 200 Idempotent Replay (same tenant, key, payload)
        resp2 = await client.post(
            ENDPOINT_PATH,
            headers={"X-Tenant-Id": "tenant-1", "Idempotency-Key": "idem-1"},
            json={"payload": {"severity": "high", "reason": "r22_timeout"}},
        )
        assert resp2.status == 200
        inc2 = await resp2.json()
        assert inc2["id"] == incident_id

        # 409 Conflict (same tenant & key, different payload)
        resp3 = await client.post(
            ENDPOINT_PATH,
            headers={"X-Tenant-Id": "tenant-1", "Idempotency-Key": "idem-1"},
            json={"payload": {"severity": "low", "reason": "changed"}},
        )
        assert resp3.status == 409

        # Same idempotency key in a different tenant -> 201 Created
        resp_other_tenant = await client.post(
            ENDPOINT_PATH,
            headers={"X-Tenant-Id": "tenant-2", "Idempotency-Key": "idem-1"},
            json={"payload": {"severity": "low", "reason": "other_tenant"}},
        )
        assert resp_other_tenant.status == 201

        # Cross-tenant IDOR on GET /{incident_id} -> 404 identical to missing resource
        idor_resp = await client.get(
            f"{ENDPOINT_PATH}/{incident_id}",
            headers={"X-Tenant-Id": "tenant-2"},
        )
        missing_resp = await client.get(
            f"{ENDPOINT_PATH}/inc-does-not-exist",
            headers={"X-Tenant-Id": "tenant-2"},
        )
        assert idor_resp.status == 404
        assert missing_resp.status == 404
        assert await idor_resp.json() == await missing_resp.json()

        # Owner tenant can read it -> 200
        own_resp = await client.get(
            f"{ENDPOINT_PATH}/{incident_id}",
            headers={"X-Tenant-Id": "tenant-1"},
        )
        assert own_resp.status == 200
        assert (await own_resp.json())["id"] == incident_id

        # Cross-tenant CheckPermission -> 404 without calling upstream
        calls_before = transport.check_calls
        cross_check = await client.post(
            f"{ENDPOINT_PATH}/check-permission",
            headers={"X-Tenant-Id": "tenant-1"},
            json={
                "subject_id": "user:1",
                "permission": "read",
                "resource_type": "video",
                "resource_id": "tenant:tenant-2/secret-video",
                "resource_tenant_id": "tenant-2",
            },
        )
        assert cross_check.status == 404
        assert transport.check_calls == calls_before

        # Cross-tenant WriteRelationships -> 404
        cross_write = await client.post(
            f"{ENDPOINT_PATH}/write-relationships",
            headers={"X-Tenant-Id": "tenant-1", "Idempotency-Key": "w-cross-1"},
            json={
                "mutations": [
                    {
                        "operation": "TOUCH",
                        "resource_type": "video",
                        "resource_id": "tenant:tenant-2/secret-video",
                        "relation": "owner",
                        "subject_id": "user:1",
                    }
                ]
            },
        )
        assert cross_write.status == 404

        # Valid WriteRelationships during outage -> 503 with OWN19_PROVIDER_UNAVAILABLE
        transport.fail_mode = (503, True)
        fail_write = await client.post(
            f"{ENDPOINT_PATH}/write-relationships",
            headers={"X-Tenant-Id": "tenant-1", "Idempotency-Key": "w-outage-1"},
            json={
                "mutations": [
                    {
                        "operation": "TOUCH",
                        "resource_type": "video",
                        "resource_id": "tenant:tenant-1/vid-1",
                        "relation": "owner",
                        "subject_id": "user:1",
                    }
                ]
            },
        )
        assert fail_write.status == 503
        fail_body = await fail_write.json()
        assert fail_body["written"] is False
        assert fail_body["error_envelope"]["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE

        # SSE stream for tenant-1 returns only tenant-1 CloudEvents
        sse_resp = await client.get(
            f"{ENDPOINT_PATH}/events?max_events=2&timeout=0.05",
            headers={"X-Tenant-Id": "tenant-1"},
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        raw_sse = await sse_resp.text()
        data_lines = [
            line[len("data: ") :]
            for line in raw_sse.splitlines()
            if line.startswith("data: ")
        ]
        assert len(data_lines) >= 1
        for raw_json in data_lines:
            evt = json.loads(raw_json)
            assert evt["tenantid"] == "tenant-1"
            assert evt["type"] == CLOUD_EVENT_TYPE
            assert validate_cloudevent_against_schema(evt) == []

        # Healthz & list endpoints
        health_resp = await client.get(f"{ENDPOINT_PATH}/healthz")
        assert health_resp.status == 200
        health = await health_resp.json()
        assert health["feature"] == "R13-F09"
        assert health["feature_flags"]["enable_zedtoken_cache"] is True

        list_resp = await client.get(
            ENDPOINT_PATH,
            headers={"X-Tenant-Id": "tenant-1"},
        )
        assert list_resp.status == 200
        assert len((await list_resp.json())["items"]) == 1


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_non_blocking() -> None:
    emitter = OTelRingBufferEmitter(max_events=1000)
    for i in range(1250):
        emitter.emit(
            "r22.check_permission",
            status="OK",
            duration_ms=0.5,
            attributes={"seq": i},
        )
    assert emitter.count == 1000
    assert emitter.dropped_count == 250
    spans = emitter.snapshot()
    assert len(spans) == 1000
    # Oldest retained span is seq=250
    assert dict(spans[0].attributes)["seq"] == "250"
    assert dict(spans[-1].attributes)["seq"] == "1249"


# ---------------------------------------------------------------------------
# 9. AiohttpR22Transport Integration Test (Real Loopback TestServer)
# ---------------------------------------------------------------------------


async def test_aiohttp_r22_transport_roundtrip_and_error_mapping() -> None:
    state = {"mode": "ok"}

    async def handle_check(request: web.Request) -> web.Response:
        if state["mode"] == "429":
            return web.Response(status=429, text="rate limited")
        if state["mode"] == "400":
            return web.Response(status=400, text="bad request")
        return web.json_response({"allowed": True, "zed_token": "zt-live-1"})

    async def handle_write(request: web.Request) -> web.Response:
        if state["mode"] == "500":
            return web.Response(status=500, text="server error")
        return web.json_response({"written_at_token": "zt-live-2", "applied_count": 1})

    async def handle_healthz(request: web.Request) -> web.Response:
        return web.Response(status=200 if state["mode"] == "ok" else 503)

    upstream_app = web.Application()
    upstream_app.router.add_post(
        f"/{CONTRACT_NAME}.PermissionsService/CheckPermission",
        handle_check,
    )
    upstream_app.router.add_post(
        f"/{CONTRACT_NAME}.PermissionsService/WriteRelationships",
        handle_write,
    )
    upstream_app.router.add_get("/healthz", handle_healthz)

    async with TestServer(upstream_app) as server:
        base_url = str(server.make_url("")).rstrip("/")
        transport = AiohttpR22Transport(
            base_url,
            enable_ssrf_guard=False,
            timeout_seconds=2.0,
        )
        try:
            assert await transport.healthz("c-1") is True
            chk = await transport.check_permission(
                CheckPermissionRequest(
                    tenant_id="t1",
                    subject_id="u1",
                    permission="read",
                    resource_type="video",
                    resource_id="tenant:t1/v1",
                ),
                "c-2",
            )
            assert chk.allowed is True
            assert chk.zed_token == "zt-live-1"

            wrt = await transport.write_relationships(
                WriteRelationshipsRequest(
                    tenant_id="t1",
                    idempotency_key="k1",
                    mutations=(
                        RelationshipMutation("TOUCH", "video", "tenant:t1/v1", "owner", "u1"),
                    ),
                ),
                "c-3",
            )
            assert wrt.written_at_token == "zt-live-2"

            state["mode"] = "429"
            with pytest.raises(UpstreamTransportError) as exc_429:
                await transport.check_permission(
                    CheckPermissionRequest("t1", "u1", "read", "video", "tenant:t1/v1"),
                    "c-4",
                )
            assert exc_429.value.retryable is True
            assert exc_429.value.status_code == 429

            state["mode"] = "400"
            with pytest.raises(UpstreamTransportError) as exc_400:
                await transport.check_permission(
                    CheckPermissionRequest("t1", "u1", "read", "video", "tenant:t1/v1"),
                    "c-5",
                )
            assert exc_400.value.retryable is False
            assert exc_400.value.status_code == 400

            state["mode"] = "500"
            assert await transport.healthz("c-6") is False
        finally:
            await transport.close()


# ---------------------------------------------------------------------------
# 10. >=99.95% Simulated Availability SLA Verification
# ---------------------------------------------------------------------------


async def test_simulated_availability_exceeds_99_95_percent_sla() -> None:
    """Verify >=99.95% effective availability across 2,000 requests with transient faults."""
    rng = random.Random(2026)

    class FlakyTransport(StubR22Transport):
        async def check_permission(
            self,
            request: CheckPermissionRequest,
            correlation_id: str,
        ) -> UpstreamCheckResponse:
            self.check_calls += 1
            if rng.random() < 0.08:
                raise UpstreamTransportError("simulated transient 503", status_code=503, retryable=True)
            return UpstreamCheckResponse(allowed=True, zed_token="zt-sla")

    clock = FakeClock()
    transport = FlakyTransport()
    adapter, _, _ = _make_adapter(
        transport=transport,
        clock=clock,
        config=R22AdapterConfig(
            max_retries=3,
            rate_limit=AdaptiveRateLimitConfig(
                capacity=5000.0,
                base_refill_rate=5000.0,
                max_refill_rate=5000.0,
            ),
            feature_flags=FeatureFlags(enable_zedtoken_cache=False),
        ),
    )
    try:
        total = 2000
        served = 0
        max_fallback_ms = 0.0
        for i in range(total):
            if adapter.circuit_breaker.state == CircuitState.OPEN:
                clock.advance(15.0)
            t0 = time.perf_counter()
            res = await adapter.check_permission(
                CheckPermissionRequest(
                    tenant_id="tenant-sla",
                    subject_id="user:viewer",
                    permission="read",
                    resource_type="video",
                    resource_id=f"tenant:tenant-sla/vid-{i}",
                    subject_roles=("viewer",),
                )
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if res.degraded_fallback_used:
                max_fallback_ms = max(max_fallback_ms, elapsed_ms)
            if res.allowed:
                served += 1

        availability = served / total
        assert availability >= 0.9995, f"Availability {availability:.5f} < 0.9995"
        assert max_fallback_ms < 500.0
    finally:
        await adapter.close()
