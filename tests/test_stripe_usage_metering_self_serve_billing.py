"""Comprehensive tests for R13-F20: Stripe/Usage Metering & Self-Serve Billing."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from billing.metering.stripe_usage_metering_self_serve_billing_adapter import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_TYPE,
    CONTRACT_NAME,
    ENDPOINT_PREFIX,
    ENTITY_TABLE,
    FEATURE_ID,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    BillingRepository,
    CachedEntitlementEvaluator,
    CircuitBreaker,
    CircuitBreakerState,
    HttpStripeBillingProviderClient,
    MeteredMetric,
    OTelSpanRingBuffer,
    PlanTier,
    ProviderCallError,
    RBACAuthorizer,
    RBACDeniedError,
    SSRFValidationError,
    StaticFeatureFlags,
    StripeUsageMeteringSelfServeBillingAdapter,
    StripeWebhookVerifier,
    UsageEventInput,
    WebhookSignatureError,
    WindowMode,
    WindowedUsageAggregationEngine,
    create_billing_app,
    validate_upstream_url,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-14"
    / "com.aether.r13.stripe_usage_metering_self_serve_billing.v1.schema.json"
)


class StubBillingProvider:
    """Deterministic in-memory provider double for testing retries, circuit breaker, and fallback."""

    def __init__(
        self,
        *,
        fail_times: int = 0,
        status_code: int = 503,
        retryable: bool = True,
        always_fail: bool = False,
    ) -> None:
        self.fail_times = fail_times
        self.status_code = status_code
        self.retryable = retryable
        self.always_fail = always_fail
        self.usage_calls: list[dict[str, Any]] = []
        self.plan_calls: list[dict[str, Any]] = []
        self.closed = False

    async def report_usage(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        metric: str,
        quantity: int,
        correlation_id: str,
    ) -> dict[str, Any]:
        self.usage_calls.append(
            {
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "metric": metric,
                "quantity": quantity,
                "correlation_id": correlation_id,
            }
        )
        if self.always_fail or len(self.usage_calls) <= self.fail_times:
            raise ProviderCallError(
                self.status_code,
                retryable=self.retryable,
                detail=f"Simulated provider HTTP {self.status_code}",
            )
        return {"ok": True, "provider_event_id": f"strp_{len(self.usage_calls)}"}

    async def update_subscription_plan(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        plan_tier: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        self.plan_calls.append(
            {
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "plan_tier": plan_tier,
                "correlation_id": correlation_id,
            }
        )
        if self.always_fail or len(self.plan_calls) <= self.fail_times:
            raise ProviderCallError(
                self.status_code,
                retryable=self.retryable,
                detail=f"Simulated plan update HTTP {self.status_code}",
            )
        return {"ok": True, "plan_tier": plan_tier}

    async def close(self) -> None:
        self.closed = True


def _validate_cloudevent_against_schema(
    event: dict[str, Any], schema: dict[str, Any]
) -> None:
    """Validate an emitted CloudEvent against the OWN-14 JSON Schema using stdlib."""
    required = schema["required"]
    props = schema["properties"]
    assert set(required).issubset(event.keys())
    if schema.get("additionalProperties") is False:
        assert set(event.keys()).issubset(props.keys())
    for key, spec in props.items():
        if key not in event:
            continue
        val = event[key]
        if "const" in spec:
            assert val == spec["const"], f"Field {key}: expected {spec['const']}, got {val}"
        if "pattern" in spec:
            assert isinstance(val, str)
            assert re.match(spec["pattern"], val), f"Field {key}={val} failed pattern"
    data_schema = props["data"]
    data = event["data"]
    assert isinstance(data, dict)
    assert set(data_schema["required"]).issubset(data.keys())
    assert set(data.keys()).issubset(data_schema["properties"].keys())
    for dkey, dspec in data_schema["properties"].items():
        if dkey not in data:
            continue
        dval = data[dkey]
        if "enum" in dspec:
            assert dval in dspec["enum"], f"data.{dkey}={dval} not in {dspec['enum']}"
        if "pattern" in dspec and dval is not None:
            assert isinstance(dval, str)
            assert re.match(dspec["pattern"], dval)


def _auth_headers(
    tenant_id: str = "tenant-alpha",
    *,
    role: str = "billing_admin",
    principal_id: str = "user-1",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Principal-Id": principal_id,
        "X-RBAC-Role": role,
        "X-Correlation-Id": "corr-test-001",
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    return headers


def test_own14_schema_file_contract_and_cloudevent_validation() -> None:
    assert SCHEMA_PATH.is_file()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_NAME
    assert schema["properties"]["owner"]["const"] == OWNER_ID
    assert schema["properties"]["feature_id"]["const"] == FEATURE_ID
    assert schema["properties"]["source"]["const"] == ENDPOINT_PREFIX


def test_sqlite_entity_schema_and_unique_constraint(tmp_path: Path) -> None:
    db_file = tmp_path / "billing_f20.sqlite"
    with BillingRepository(db_file) as repo:
        rec, created = repo.insert_or_get_idempotent(
            record_id="mtr_001",
            tenant_id="tenant-a",
            idempotency_key="idem-1",
            status="synced",
            payload={"record_type": "usage_meter", "metric": "api_calls", "quantity": 5},
        )
        assert created is True
        assert rec.id == "mtr_001"
        assert len(rec.audit_checksum) == 64

    conn = sqlite3.connect(db_file)
    try:
        cols = [
            row[1]
            for row in conn.execute(f"PRAGMA table_info({ENTITY_TABLE})").fetchall()
        ]
        assert cols == [
            "id",
            "tenant_id",
            "idempotency_key",
            "status",
            "payload_json",
            "audit_checksum",
            "created_at",
            "updated_at",
        ]
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                f"""
                INSERT INTO {ENTITY_TABLE}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
                VALUES ('mtr_dup', 'tenant-a', 'idem-1', 'synced', '{{}}', 'abc', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
                """
            )
    finally:
        conn.close()


async def test_windowed_usage_aggregation_zero_double_billing_and_decimal_math() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    ref_time = datetime(2026, 12, 18, 12, 30, 0, tzinfo=UTC)
    repo = BillingRepository(":memory:")
    agg_engine = WindowedUsageAggregationEngine(repo, now_provider=lambda: ref_time)
    adapter = StripeUsageMeteringSelfServeBillingAdapter(
        repository=repo,
        aggregation_engine=agg_engine,
    )
    try:
        # Ingest 4 distinct metrics within the current hour
        events = [
            UsageEventInput(
                tenant_id="tenant-alpha",
                idempotency_key="k-bytes-1",
                metric=MeteredMetric.BYTES_DOWNLOADED,
                quantity=10_000_000_000,
                occurred_at=ref_time - timedelta(minutes=10),
                correlation_id="corr-1",
            ),
            UsageEventInput(
                tenant_id="tenant-alpha",
                idempotency_key="k-quic-1",
                metric=MeteredMetric.QUIC_STREAMS,
                quantity=7,
                occurred_at=ref_time - timedelta(minutes=5),
                correlation_id="corr-2",
            ),
            UsageEventInput(
                tenant_id="tenant-alpha",
                idempotency_key="k-ai-1",
                metric=MeteredMetric.AI_TOKENS,
                quantity=1_500,
                occurred_at=ref_time - timedelta(minutes=2),
                correlation_id="corr-3",
            ),
            UsageEventInput(
                tenant_id="tenant-alpha",
                idempotency_key="k-api-1",
                metric=MeteredMetric.API_CALLS,
                quantity=3,
                occurred_at=ref_time - timedelta(minutes=1),
                correlation_id="corr-4",
            ),
            # Out-of-window event (2 hours earlier)
            UsageEventInput(
                tenant_id="tenant-alpha",
                idempotency_key="k-api-old",
                metric=MeteredMetric.API_CALLS,
                quantity=999,
                occurred_at=ref_time - timedelta(hours=2),
                correlation_id="corr-old",
            ),
        ]
        for ev in events:
            body, code = await adapter.ingest_usage_event(
                ev, principal_id="op-1", role="billing_operator"
            )
            assert code == 201
            assert body["deduplicated"] is False
            _validate_cloudevent_against_schema(body["cloudevent"], schema)

        # Retry exact same event 3 times -> 200 replay, ZERO double-billing
        for _ in range(3):
            replay_body, replay_code = await adapter.ingest_usage_event(
                events[1], principal_id="op-1", role="billing_operator"
            )
            assert replay_code == 200
            assert replay_body["deduplicated"] is True

        sliding = agg_engine.aggregate(
            tenant_id="tenant-alpha",
            window_mode=WindowMode.SLIDING,
            window_seconds=3600,
            reference_time=ref_time,
        )
        assert sliding.event_count == 4
        assert sliding.totals[MeteredMetric.BYTES_DOWNLOADED.value] == 10_000_000_000
        assert sliding.totals[MeteredMetric.QUIC_STREAMS.value] == 7
        assert sliding.totals[MeteredMetric.AI_TOKENS.value] == 1_500
        assert sliding.totals[MeteredMetric.API_CALLS.value] == 3
        # Exact Decimal check: 1.000000 + 0.007000 + 0.003000 + 0.001500 = 1.011500
        assert sliding.total_cost_usd == Decimal("1.011500")

        tumbling = agg_engine.aggregate(
            tenant_id="tenant-alpha",
            window_mode=WindowMode.TUMBLING,
            window_seconds=3600,
            reference_time=ref_time,
        )
        assert tumbling.event_count == 4
        assert tumbling.window_start == "2026-12-18T12:00:00+00:00"
        assert tumbling.window_end == "2026-12-18T13:00:00+00:00"
        assert tumbling.total_cost_usd == Decimal("1.011500")
    finally:
        await adapter.close()


async def test_entitlement_tiers_quota_caps_and_sub_10ms_cached_sla() -> None:
    repo = BillingRepository(":memory:")
    agg_engine = WindowedUsageAggregationEngine(repo)
    evaluator = CachedEntitlementEvaluator(repo, agg_engine, cache_ttl_seconds=30.0)
    adapter = StripeUsageMeteringSelfServeBillingAdapter(
        repository=repo,
        aggregation_engine=agg_engine,
        entitlement_evaluator=evaluator,
    )
    try:
        # Default FREE tier: basic_downloads allowed, quic_multistream denied
        free_gate = evaluator.evaluate(
            tenant_id="tenant-sla", feature="quic_multistream"
        )
        assert free_gate.plan_tier is PlanTier.FREE
        assert free_gate.allowed is False
        assert free_gate.cache_hit is False

        # Warm-cache SLA check: 20 consecutive cached lookups must all be < 10ms
        for _ in range(20):
            cached = evaluator.evaluate(
                tenant_id="tenant-sla",
                feature="basic_downloads",
                metric=MeteredMetric.API_CALLS.value,
                requested_units=10,
            )
            assert cached.cache_hit is True
            assert cached.allowed is True
            assert cached.latency_ms < 10.0

        # Ingest 850 API calls -> exceeds FREE soft cap (800) but under hard cap (1000)
        await adapter.ingest_usage_event(
            UsageEventInput(
                tenant_id="tenant-sla",
                idempotency_key="calls-850",
                metric=MeteredMetric.API_CALLS,
                quantity=850,
                occurred_at=datetime.now(UTC),
                correlation_id="corr-soft",
            ),
            principal_id="op-1",
            role="billing_operator",
        )
        soft_decision = evaluator.evaluate(
            tenant_id="tenant-sla",
            metric=MeteredMetric.API_CALLS.value,
            requested_units=10,
        )
        assert soft_decision.allowed is True
        assert soft_decision.soft_cap_exceeded is True
        assert soft_decision.hard_cap_exceeded is False
        assert soft_decision.reason == "soft_quota_warning"
        assert soft_decision.remaining_units == 150

        # Request 200 more -> exceeds FREE hard cap (1000) -> denied
        hard_decision = evaluator.evaluate(
            tenant_id="tenant-sla",
            metric=MeteredMetric.API_CALLS.value,
            requested_units=200,
        )
        assert hard_decision.allowed is False
        assert hard_decision.hard_cap_exceeded is True
        assert hard_decision.reason == "hard_quota_exceeded"

        # Upgrade to ENTERPRISE -> cache invalidated, sso_saml enabled, unlimited hard cap
        _, status_code = await adapter.change_plan(
            tenant_id="tenant-sla",
            idempotency_key="plan-ent-1",
            plan_tier=PlanTier.ENTERPRISE,
            principal_id="admin-1",
            role="billing_admin",
            correlation_id="corr-ent",
        )
        assert status_code == 201
        ent_decision = evaluator.evaluate(
            tenant_id="tenant-sla",
            feature="sso_saml",
            metric=MeteredMetric.API_CALLS.value,
            requested_units=50_000_000,
        )
        assert ent_decision.plan_tier is PlanTier.ENTERPRISE
        assert ent_decision.allowed is True
        assert ent_decision.hard_cap is None
        assert ent_decision.remaining_units is None
        assert ent_decision.cache_hit is False
    finally:
        await adapter.close()


def test_stripe_webhook_hmac_sha256_and_replay_protection() -> None:
    now = [1_750_000_000.0]
    verifier = StripeWebhookVerifier(
        "whsec_test_secret_r13_f20",
        tolerance_seconds=300,
        time_provider=lambda: now[0],
    )
    payload = b'{"id":"evt_1","type":"customer.subscription.updated"}'
    sig = verifier.sign(payload, timestamp=int(now[0]))

    # First verification succeeds
    assert verifier.verify(payload, sig, event_id="evt_1") == int(now[0])

    # Replay of same event fails
    with pytest.raises(WebhookSignatureError, match="replay"):
        verifier.verify(payload, sig, event_id="evt_1")

    # Tampered payload fails
    with pytest.raises(WebhookSignatureError, match="mismatch"):
        verifier.verify(payload + b" ", sig, event_id="evt_2")

    # Expired timestamp outside 300s window fails
    stale_sig = verifier.sign(payload, timestamp=int(now[0]) - 600)
    with pytest.raises(WebhookSignatureError, match="tolerance"):
        verifier.verify(payload, stale_sig, event_id="evt_3")

    # Malformed or missing header fails
    with pytest.raises(WebhookSignatureError):
        verifier.verify(payload, None)
    with pytest.raises(WebhookSignatureError):
        verifier.verify(payload, "t=notanint,v1=deadbeef")


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.stripe.com/v1/meter_events",
        "file:///etc/passwd",
        "ftp://api.stripe.com/file",
        "https://user:secret@api.stripe.com/v1/meter_events",
        "https://localhost/v1/meter_events",
        "https://127.0.0.1/v1/meter_events",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://192.168.1.10/internal",
        "https://172.16.0.1/internal",
        "https://[::1]/v1/meter_events",
        "https://[::ffff:127.0.0.1]/v1/meter_events",
        "https://100.64.0.1/cgnat",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://billing.svc.local/api",
        "https://2130706433/v1/meter_events",
    ],
)
def test_ssrf_validation_blocks_unsafe_upstream_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url)
    with pytest.raises(SSRFValidationError):
        HttpStripeBillingProviderClient(bad_url)


def test_ssrf_validation_allows_public_https_urls() -> None:
    assert (
        validate_upstream_url("https://api.stripe.com/v1/billing/meter_events")
        == "https://api.stripe.com/v1/billing/meter_events"
    )
    client = HttpStripeBillingProviderClient("https://billing.r07.aether.dev")
    assert client.base_url == "https://billing.r07.aether.dev"


async def test_circuit_breaker_retries_and_sub_500ms_fallback() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    now = [100.0]

    async def no_op_sleep(_: float) -> None:
        return None

    # 1. Transient 429 fails twice, succeeds on 3rd attempt (within 3 retries)
    transient_provider = StubBillingProvider(fail_times=2, status_code=429, retryable=True)
    repo1 = BillingRepository(":memory:")
    adapter1 = StripeUsageMeteringSelfServeBillingAdapter(
        repository=repo1,
        provider_client=transient_provider,
        circuit_breaker=CircuitBreaker(
            failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0]
        ),
        sleep_fn=no_op_sleep,
    )
    try:
        res, code = await adapter1.ingest_usage_event(
            UsageEventInput(
                tenant_id="tenant-retry",
                idempotency_key="retry-ok-1",
                metric=MeteredMetric.QUIC_STREAMS,
                quantity=4,
                occurred_at=datetime.now(UTC),
                correlation_id="corr-retry",
            ),
            principal_id="op-1",
            role="billing_operator",
        )
        assert code == 201
        assert res["degraded_fallback_used"] is False
        assert res["record"]["status"] == "synced"
        assert len(transient_provider.usage_calls) == 3
        assert adapter1.circuit_breaker.state is CircuitBreakerState.CLOSED
    finally:
        await adapter1.close()

    # 2. Persistent 503 trips circuit breaker (5 fails / 30s) and triggers <500ms fallback
    failing_provider = StubBillingProvider(always_fail=True, status_code=503, retryable=True)
    repo2 = BillingRepository(":memory:")
    cb = CircuitBreaker(
        failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0]
    )
    adapter2 = StripeUsageMeteringSelfServeBillingAdapter(
        repository=repo2,
        provider_client=failing_provider,
        circuit_breaker=cb,
        sleep_fn=no_op_sleep,
    )
    try:
        # First event: 1 initial + 3 retries = 4 failures -> buffers locally <500ms
        t0 = time.perf_counter()
        res1, code1 = await adapter2.ingest_usage_event(
            UsageEventInput(
                tenant_id="tenant-cb",
                idempotency_key="cb-1",
                metric=MeteredMetric.AI_TOKENS,
                quantity=500,
                occurred_at=datetime.now(UTC),
                correlation_id="corr-cb-1",
            ),
            principal_id="op-1",
            role="billing_operator",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0
        assert code1 == 201
        assert res1["degraded_fallback_used"] is True
        assert res1["record"]["status"] == "buffered_local"
        assert res1["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert res1["error"]["retryable"] is True
        assert res1["error"]["degraded_fallback_used"] is True
        assert res1["error"]["correlation_id"] == "corr-cb-1"
        _validate_cloudevent_against_schema(res1["cloudevent"], schema)

        # Second event pushes consecutive failures to 5 -> circuit opens immediately
        res2, _ = await adapter2.ingest_usage_event(
            UsageEventInput(
                tenant_id="tenant-cb",
                idempotency_key="cb-2",
                metric=MeteredMetric.AI_TOKENS,
                quantity=250,
                occurred_at=datetime.now(UTC),
                correlation_id="corr-cb-2",
            ),
            principal_id="op-1",
            role="billing_operator",
        )
        assert cb.state is CircuitBreakerState.OPEN
        assert res2["error"]["code"] == PROVIDER_UNAVAILABLE_CODE

        # Entitlement check while OPEN returns cached local entitlement + degraded envelope <500ms
        t1 = time.perf_counter()
        ent_res = adapter2.evaluate_entitlement(
            tenant_id="tenant-cb",
            principal_id="viewer-1",
            role="billing_viewer",
            metric=MeteredMetric.AI_TOKENS.value,
            requested_units=100,
        )
        assert (time.perf_counter() - t1) * 1000.0 < 500.0
        assert ent_res["entitlement"]["degraded_fallback_used"] is True
        assert ent_res["error"]["code"] == PROVIDER_UNAVAILABLE_CODE

        # Advance clock past 30s -> HALF_OPEN -> provider recovers -> CLOSED
        now[0] += 31.0
        assert cb.state is CircuitBreakerState.HALF_OPEN
        failing_provider.always_fail = False
        res3, _ = await adapter2.ingest_usage_event(
            UsageEventInput(
                tenant_id="tenant-cb",
                idempotency_key="cb-3",
                metric=MeteredMetric.AI_TOKENS,
                quantity=100,
                occurred_at=datetime.now(UTC),
                correlation_id="corr-cb-3",
            ),
            principal_id="op-1",
            role="billing_operator",
        )
        assert res3["degraded_fallback_used"] is False
        assert cb.state is CircuitBreakerState.CLOSED
    finally:
        await adapter2.close()


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    eval_calls = 0
    should_raise = False

    def policy_fn(tenant: str, principal: str, role: str, perm: str) -> bool:
        nonlocal eval_calls
        eval_calls += 1
        if should_raise:
            raise RuntimeError("Policy backend unreachable")
        return role == "billing_admin" or perm == "billing:read"

    rbac = RBACAuthorizer(
        zed_token_ttl_seconds=60.0,
        policy_evaluator=policy_fn,
        clock=lambda: now[0],
    )
    # First read evaluates policy and populates 60s ZedToken cache
    hit1 = rbac.authorize_read(
        tenant_id="t1",
        principal_id="u1",
        role="billing_viewer",
        zed_token="zt_abc",
    )
    assert hit1 is False
    assert eval_calls == 1

    # Second read within 60s hits cache without calling policy_fn
    now[0] += 30.0
    hit2 = rbac.authorize_read(
        tenant_id="t1",
        principal_id="u1",
        role="billing_viewer",
        zed_token="zt_abc",
    )
    assert hit2 is True
    assert eval_calls == 1

    # After 60s TTL expiry, re-evaluates policy
    now[0] += 31.0
    hit3 = rbac.authorize_read(
        tenant_id="t1",
        principal_id="u1",
        role="billing_viewer",
        zed_token="zt_abc",
    )
    assert hit3 is False
    assert eval_calls == 2

    # Fail-closed write when policy backend raises
    should_raise = True
    with pytest.raises(RBACDeniedError):
        rbac.authorize_write(
            tenant_id="t1",
            principal_id="u1",
            role="billing_admin",
            permission="billing:plan:write",
        )


def test_otel_1000_event_ring_buffer_non_blocking() -> None:
    buf = OTelSpanRingBuffer(max_size=1000)
    start_perf = time.perf_counter()
    for idx in range(1250):
        buf.record(
            f"span.{idx}",
            start_perf=start_perf,
            attributes={"index": idx},
        )
    assert len(buf) == 1000
    assert buf.total_emitted == 1250
    assert buf.dropped_count == 250
    snap = buf.snapshot()
    assert snap[0].name == "span.250"
    assert snap[-1].name == "span.1249"


async def test_http_rest_idor_idempotency_webhook_and_sse_streaming() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    webhook_verifier = StripeWebhookVerifier("whsec_http_e2e_secret")
    repo = BillingRepository(":memory:")
    adapter = StripeUsageMeteringSelfServeBillingAdapter(
        repository=repo,
        webhook_verifier=webhook_verifier,
    )
    app = create_billing_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    async with TestClient(TestServer(app)) as client:
        # 1. Health endpoint
        health_resp = await client.get(f"{ENDPOINT_PREFIX}/health")
        assert health_resp.status == 200
        health_json = await health_resp.json()
        assert health_json["feature_id"] == FEATURE_ID
        assert health_json["cloudevent_type"] == CLOUDEVENT_TYPE
        assert health_json["feature_flags"]["enable_usage_metering"] is True

        # 2. RBAC viewer cannot write usage (fail-closed 403)
        denied_resp = await client.post(
            ENDPOINT_PREFIX,
            headers=_auth_headers(
                "tenant-a", role="billing_viewer", idempotency_key="idem-denied"
            ),
            json={"metric": "api_calls", "quantity": 10},
        )
        assert denied_resp.status == 403

        # 3. Tenant A ingests usage -> 201
        create_resp = await client.post(
            ENDPOINT_PREFIX,
            headers=_auth_headers(
                "tenant-a", role="billing_operator", idempotency_key="idem-a-1"
            ),
            json={"metric": "api_calls", "quantity": 42, "metadata": {"region": "in"}},
        )
        assert create_resp.status == 201
        created_data = await create_resp.json()
        record_id = created_data["record"]["id"]
        _validate_cloudevent_against_schema(created_data["cloudevent"], schema)

        # 4. Identical replay -> 200
        replay_resp = await client.post(
            ENDPOINT_PREFIX,
            headers=_auth_headers(
                "tenant-a", role="billing_operator", idempotency_key="idem-a-1"
            ),
            json={
                "metric": "api_calls",
                "quantity": 42,
                "occurred_at": created_data["record"]["payload"]["occurred_at"],
                "metadata": {"region": "in"},
            },
        )
        assert replay_resp.status == 200
        assert (await replay_resp.json())["deduplicated"] is True

        # 5. Same idempotency key with different quantity -> 409 conflict
        conflict_resp = await client.post(
            ENDPOINT_PREFIX,
            headers=_auth_headers(
                "tenant-a", role="billing_operator", idempotency_key="idem-a-1"
            ),
            json={"metric": "api_calls", "quantity": 999},
        )
        assert conflict_resp.status == 409

        # 6. Tenant A can fetch its own record -> 200
        own_resp = await client.get(
            f"{ENDPOINT_PREFIX}/{record_id}",
            headers=_auth_headers("tenant-a", role="billing_viewer", zed_token="zt-1"),
        )
        assert own_resp.status == 200

        # 7. Cross-tenant IDOR: Tenant B gets 404 (not 403)
        idor_resp = await client.get(
            f"{ENDPOINT_PREFIX}/{record_id}",
            headers=_auth_headers("tenant-b", role="billing_admin"),
        )
        assert idor_resp.status == 404

        # Tenant B list is empty
        list_b = await client.get(
            ENDPOINT_PREFIX,
            headers=_auth_headers("tenant-b", role="billing_viewer"),
        )
        assert list_b.status == 200
        assert (await list_b.json())["count"] == 0

        # 8. Usage summary endpoint
        usage_resp = await client.get(
            f"{ENDPOINT_PREFIX}/usage?window_mode=sliding&window_seconds=3600",
            headers=_auth_headers("tenant-a", role="billing_viewer"),
        )
        assert usage_resp.status == 200
        usage_json = await usage_resp.json()
        assert usage_json["totals"]["api_calls"] == 42

        # 9. Signed Stripe webhook upgrades Tenant A to TEAM tier
        webhook_payload = json.dumps(
            {
                "id": "evt_stripe_upgrade_001",
                "type": "customer.subscription.updated",
                "data": {
                    "object": {
                        "metadata": {
                            "tenant_id": "tenant-a",
                            "plan_tier": "team",
                        }
                    }
                },
            }
        ).encode("utf-8")
        sig = webhook_verifier.sign(webhook_payload)
        wh_resp = await client.post(
            f"{ENDPOINT_PREFIX}/webhooks/stripe",
            headers={"Stripe-Signature": sig, "Content-Type": "application/json"},
            data=webhook_payload,
        )
        assert wh_resp.status == 201
        wh_json = await wh_resp.json()
        assert wh_json["plan_tier"] == "team"
        _validate_cloudevent_against_schema(wh_json["cloudevent"], schema)

        # Replay same webhook -> 401
        wh_replay = await client.post(
            f"{ENDPOINT_PREFIX}/webhooks/stripe",
            headers={"Stripe-Signature": sig, "Content-Type": "application/json"},
            data=webhook_payload,
        )
        assert wh_replay.status == 401

        # 10. Entitlements endpoint reflects upgraded TEAM tier
        ent_resp = await client.get(
            f"{ENDPOINT_PREFIX}/entitlements?feature=team_workspaces&metric=api_calls&requested_units=100",
            headers=_auth_headers("tenant-a", role="billing_viewer"),
        )
        assert ent_resp.status == 200
        ent_json = await ent_resp.json()
        assert ent_json["entitlement"]["plan_tier"] == "team"
        assert ent_json["entitlement"]["allowed"] is True

        # 11. Plan-change endpoint
        plan_resp = await client.post(
            f"{ENDPOINT_PREFIX}/plan-change",
            headers=_auth_headers(
                "tenant-a", role="billing_admin", idempotency_key="plan-pro-1"
            ),
            json={"plan_tier": "pro"},
        )
        assert plan_resp.status == 201
        assert (await plan_resp.json())["plan_tier"] == "pro"

        # 12. SSE progress stream for Tenant A
        sse_resp = await client.get(
            f"{ENDPOINT_PREFIX}/stream",
            headers=_auth_headers("tenant-a", role="billing_viewer"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_body = await sse_resp.text()
        assert "retry: 3000" in sse_body
        assert f"event: {CLOUDEVENT_TYPE}" in sse_body
        assert "event: billing.progress" in sse_body
        assert '"status":"stream_complete"' in sse_body


async def test_http_degraded_plan_change_and_disabled_fallback_503() -> None:
    async def no_op_sleep(_: float) -> None:
        return None

    failing_provider = StubBillingProvider(always_fail=True, status_code=503, retryable=True)
    repo = BillingRepository(":memory:")
    adapter = StripeUsageMeteringSelfServeBillingAdapter(
        repository=repo,
        provider_client=failing_provider,
        feature_flags=StaticFeatureFlags(
            enable_degraded_fallback=False,
            enable_sse_streaming=False,
        ),
        sleep_fn=no_op_sleep,
    )
    app = create_billing_app(adapter)

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            ENDPOINT_PREFIX,
            headers=_auth_headers(
                "tenant-x", role="billing_operator", idempotency_key="nofb-1"
            ),
            json={"metric": "quic_streams", "quantity": 2},
        )
        assert resp.status == 503
        err = await resp.json()
        assert err["code"] == PROVIDER_UNAVAILABLE_CODE
        assert err["degraded_fallback_used"] is False
        assert err["retryable"] is True

        sse_resp = await client.get(
            f"{ENDPOINT_PREFIX}/stream",
            headers=_auth_headers("tenant-x", role="billing_viewer"),
        )
        assert sse_resp.status == 503
