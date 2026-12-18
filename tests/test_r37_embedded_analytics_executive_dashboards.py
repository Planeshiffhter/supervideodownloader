"""Comprehensive test suite for R13-F23 R37 Embedded Analytics & Executive Dashboards."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from analytics.bi import (
    ADAPTER_APP_KEY,
    BASE_ENDPOINT,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CircuitBreaker,
    CircuitBreakerState,
    EmbedJWTEngine,
    ExecutiveKPIWidgetAggregator,
    FeatureFlags,
    IdempotencyConflictError,
    JTIRevocationList,
    JWTValidationError,
    KeyRing,
    OTelSpanRingBuffer,
    R37EmbeddedAnalyticsAdapter,
    RBACAuthorizer,
    RBACError,
    ReportScheduleStore,
    SSRFValidationError,
    TelemetrySample,
    UpstreamBIProviderClient,
    ZedTokenCache,
    create_app,
    generate_rsa_keypair,
    validate_upstream_embed_url,
)
from analytics.bi.r37_embedded_analytics_executive_dashboards_adapter import (
    SQLITE_TABLE_NAME,
    UpstreamProviderUnavailableError,
    UpstreamResponse,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-15"
    / "com.aether.r13.r37_embedded_analytics_executive_dashboards.v1.schema.json"
)


class ManualClock:
    """Deterministic injectable clock for JWT expiry, ZedToken TTL, and Circuit Breaker tests."""

    def __init__(self, initial: float = 1_750_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _noop_sleep(_delay: float) -> None:
    return None


def _headers(
    *,
    tenant_id: str = "tenant-alpha",
    principal_id: str = "user-exec-1",
    role: str = "bi_admin",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, str]:
    hdrs = {
        "X-Tenant-ID": tenant_id,
        "X-Principal-ID": principal_id,
        "X-Principal-Role": role,
    }
    if idempotency_key is not None:
        hdrs["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        hdrs["X-Zed-Token"] = zed_token
    if correlation_id is not None:
        hdrs["X-Correlation-ID"] = correlation_id
    return hdrs


# ---------------------------------------------------------------------------
# 1. OWN-15 Contract JSON Schema Validation
# ---------------------------------------------------------------------------


def test_own15_schema_file_structure_and_cloudevent_conformance() -> None:
    assert SCHEMA_PATH.is_file(), f"Missing schema file at {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_ID
    assert schema["properties"]["owner"]["const"] == "R37"
    assert schema["properties"]["domain"]["const"] == "OWN-15"

    data_props = schema["properties"]["data"]["properties"]
    assert data_props["embed_jwt_metadata"]["properties"]["ttl_seconds"]["maximum"] == 900
    assert data_props["error_envelope"]["properties"]["code"]["const"] == "OWN15_PROVIDER_UNAVAILABLE"

    with ReportScheduleStore(":memory:") as store:
        adapter = R37EmbeddedAnalyticsAdapter(store=store)
        _, claims = adapter.jwt_engine.mint(
            tenant_id="tenant-alpha",
            dashboard_id="exec-overview",
            ttl_seconds=300,
        )
        snapshot = adapter.aggregator.compute_snapshot("tenant-alpha", "exec-overview")
        event = adapter.build_cloudevent(
            schedule_id="sched_12345",
            tenant_id="tenant-alpha",
            dashboard_id="exec-overview",
            status="scheduled",
            audit_checksum="a" * 64,
            correlation_id="corr-001",
            embed_jwt_metadata=claims.to_metadata_dict(),
            widget_snapshot=snapshot,
        ).to_dict()

        for req_key in schema["required"]:
            assert req_key in event
        assert event["specversion"] == "1.0"
        assert event["type"] == CLOUDEVENT_TYPE
        assert re.match(schema["properties"]["source"]["pattern"], event["source"])
        assert event["contract"] == CONTRACT_ID
        assert event["owner"] == "R37"
        assert event["domain"] == "OWN-15"

        for data_req in schema["properties"]["data"]["required"]:
            assert data_req in event["data"]
        assert re.match(data_props["audit_checksum"]["pattern"], event["data"]["audit_checksum"])
        assert event["data"]["embed_jwt_metadata"]["ttl_seconds"] <= 900
        assert event["data"]["embed_jwt_metadata"]["row_level_security"]["tenant_id"] == "tenant-alpha"
        # Ensure raw JWT is never embedded in CloudEvent metadata
        assert "embed_token" not in event["data"]
        assert "raw_token" not in event["data"]["embed_jwt_metadata"]


# ---------------------------------------------------------------------------
# 2. Short-Lived Embed JWT Engine (RS256, HS256, Rotation, Expiry, Tamper, Revocation, RLS)
# ---------------------------------------------------------------------------


def test_jwt_rs256_mint_verify_rotation_and_retirement() -> None:
    clock = ManualClock()
    ring = KeyRing()
    k1 = generate_rsa_keypair("rsa-v1", bits=1024)
    ring.add_rsa_key(k1, make_active=True)

    engine = EmbedJWTEngine(key_ring=ring, clock=clock)
    token1, claims1 = engine.mint(
        tenant_id="tenant-a",
        dashboard_id="dash-exec",
        row_level_security={"region": "ap-south-1"},
        ttl_seconds=600,
    )
    assert claims1.alg == "RS256"
    assert claims1.kid == "rsa-v1"
    assert claims1.ttl_seconds == 600
    assert claims1.row_level_security["tenant_id"] == "tenant-a"
    assert claims1.row_level_security["region"] == "ap-south-1"

    verified1 = engine.verify(token1, expected_tenant_id="tenant-a", expected_dashboard_id="dash-exec")
    assert verified1.jti == claims1.jti
    assert verified1.kid == "rsa-v1"

    # Rotate to rsa-v2; old token still verifies while rsa-v1 is active in ring
    ring.rotate_rsa_key("rsa-v2", bits=1024)
    token2, claims2 = engine.mint(tenant_id="tenant-a", dashboard_id="dash-exec", ttl_seconds=300)
    assert claims2.kid == "rsa-v2"
    assert engine.verify(token1).kid == "rsa-v1"
    assert engine.verify(token2).kid == "rsa-v2"

    # Retire rsa-v1; token1 must now be rejected while token2 remains valid
    ring.retire_key("rsa-v1")
    with pytest.raises(JWTValidationError, match="retired"):
        engine.verify(token1)
    assert engine.verify(token2).kid == "rsa-v2"


def test_jwt_hs256_expiry_nbf_tamper_revocation_and_rls_binding() -> None:
    clock = ManualClock()
    ring = KeyRing()
    ring.add_hmac_key("hmac-k1", b"0123456789abcdef0123456789abcdef", make_active=True)
    revocations = JTIRevocationList(clock=clock)
    engine = EmbedJWTEngine(key_ring=ring, revocation_list=revocations, clock=clock)

    # Strict exp <= 900s enforcement
    with pytest.raises(JWTValidationError, match="900"):
        engine.mint(tenant_id="tenant-a", dashboard_id="dash-1", ttl_seconds=901)
    with pytest.raises(JWTValidationError, match="900"):
        engine.mint(tenant_id="tenant-a", dashboard_id="dash-1", ttl_seconds=0)

    # RLS tenant_id mismatch rejected on mint
    with pytest.raises(JWTValidationError, match="row_level_security"):
        engine.mint(
            tenant_id="tenant-a",
            dashboard_id="dash-1",
            row_level_security={"tenant_id": "tenant-b"},
            ttl_seconds=300,
        )

    # Mint valid token with nbf offset
    token, claims = engine.mint(
        tenant_id="tenant-a",
        dashboard_id="dash-1",
        ttl_seconds=120,
        not_before_offset_seconds=10,
    )
    assert claims.alg == "HS256"

    # Before nbf -> rejected
    with pytest.raises(JWTValidationError, match="not yet valid"):
        engine.verify(token)

    # Advance into valid window
    clock.advance(15)
    verified = engine.verify(token, expected_tenant_id="tenant-a", expected_dashboard_id="dash-1")
    assert verified.jti == claims.jti

    # Wrong expected tenant or dashboard -> rejected
    with pytest.raises(JWTValidationError, match="tenant_id"):
        engine.verify(token, expected_tenant_id="tenant-other")
    with pytest.raises(JWTValidationError, match="dashboard_id"):
        engine.verify(token, expected_dashboard_id="dash-other")

    # Tampered payload -> signature verification fails
    parts = token.split(".")
    tampered_payload = parts[1][:-1] + ("A" if parts[1][-1] != "A" else "B")
    with pytest.raises(JWTValidationError):
        engine.verify(f"{parts[0]}.{tampered_payload}.{parts[2]}")

    # Alg=none tamper -> rejected
    import base64

    none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT","kid":"hmac-k1"}').rstrip(b"=").decode()
    with pytest.raises(JWTValidationError, match="Disallowed"):
        engine.verify(f"{none_hdr}.{parts[1]}.{parts[2]}")

    # Revocation -> rejected
    engine.revoke(claims.jti, exp=claims.exp)
    assert revocations.count() == 1
    with pytest.raises(JWTValidationError, match="revoked"):
        engine.verify(token)

    # Expiry -> rejected and revocation list prunes expired jti
    clock.advance(200)
    assert revocations.count() == 0
    token_short, _ = engine.mint(tenant_id="tenant-a", dashboard_id="dash-1", ttl_seconds=10)
    clock.advance(11)
    with pytest.raises(JWTValidationError, match="expired"):
        engine.verify(token_short)


# ---------------------------------------------------------------------------
# 3. Executive KPI Widget Aggregator & <250ms P95 SLA
# ---------------------------------------------------------------------------


def test_widget_aggregator_tenant_isolation_metrics_and_p95_sla() -> None:
    agg = ExecutiveKPIWidgetAggregator(slo_target_pct=99.0)
    now = datetime.now(UTC)

    samples = [
        TelemetrySample("tenant-a", "exec-1", f"u-{i % 10}", float(50 + i), succeeded=(i % 100 != 0), timestamp=now)
        for i in range(200)
    ]
    samples.append(TelemetrySample("tenant-b", "exec-1", "u-b-1", 9999.0, succeeded=False, timestamp=now))
    agg.record_samples(samples)

    latencies_ms: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        snap_a = agg.compute_snapshot("tenant-a", "exec-1")
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p95_latency_ms = latencies_ms[math.ceil(0.95 * len(latencies_ms)) - 1]
    assert p95_latency_ms < 250.0, f"Widget render P95 {p95_latency_ms:.2f}ms exceeded 250ms SLA"

    assert snap_a.tenant_id == "tenant-a"
    assert snap_a.downloads_per_day == 200.0
    assert snap_a.active_seats == 10
    assert snap_a.throughput_mbps_p50 < snap_a.throughput_mbps_p95 <= snap_a.throughput_mbps_p99
    assert snap_a.throughput_mbps_p99 < 500.0  # tenant-b's 9999.0 did NOT leak
    assert 0.0 <= snap_a.error_budget_remaining_pct <= 100.0

    snap_b = agg.compute_snapshot("tenant-b", "exec-1")
    assert snap_b.downloads_per_day == 1.0
    assert snap_b.active_seats == 1
    assert snap_b.throughput_mbps_p50 == 9999.0
    assert snap_b.error_budget_remaining_pct == 0.0


# ---------------------------------------------------------------------------
# 4. SQLite Schema & Idempotency Store Unit Verification
# ---------------------------------------------------------------------------


def test_sqlite_store_table_schema_and_idempotency_conflict(tmp_path: Path) -> None:
    db_file = tmp_path / "r37_f23.sqlite3"
    with ReportScheduleStore(db_file) as store:
        rec1, created1 = store.create_idempotent(
            tenant_id="tenant-x",
            idempotency_key="idem-1",
            status="scheduled",
            payload={"dashboard_id": "d1", "cron": "0 6 * * *"},
        )
        assert created1 is True
        assert len(rec1.audit_checksum) == 64

        # Exact replay -> created=False, same id
        rec2, created2 = store.create_idempotent(
            tenant_id="tenant-x",
            idempotency_key="idem-1",
            status="scheduled",
            payload={"cron": "0 6 * * *", "dashboard_id": "d1"},
        )
        assert created2 is False
        assert rec2.id == rec1.id

        # Different payload with same idempotency_key -> conflict
        with pytest.raises(IdempotencyConflictError):
            store.create_idempotent(
                tenant_id="tenant-x",
                idempotency_key="idem-1",
                status="scheduled",
                payload={"dashboard_id": "d2", "cron": "0 6 * * *"},
            )

        # Cross-tenant isolation: tenant-y cannot read or delete tenant-x's schedule
        assert store.get_by_id("tenant-y", rec1.id) is None
        assert store.delete_for_tenant("tenant-y", rec1.id) is False
        assert store.get_by_id("tenant-x", rec1.id) is not None

    # Verify exact SQLite table name and column definitions
    conn = sqlite3.connect(db_file)
    try:
        cols = [row[1] for row in conn.execute(f"PRAGMA table_info({SQLITE_TABLE_NAME})").fetchall()]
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
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 5. SSRF Protection Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://bi.aether.example/embed",
        "file:///etc/passwd",
        "https://user:pass@bi.aether.example/embed",
        "https://localhost/embed",
        "https://127.0.0.1/embed",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.12/embed",
        "https://192.168.1.50/embed",
        "https://[::1]/embed",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://bi.corp.internal/embed",
        "https://printer.local/embed",
    ],
)
def test_ssrf_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_embed_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip_and_allows_public_host() -> None:
    def private_dns(_host: str, _port: int) -> list[str]:
        return ["10.20.30.40"]

    with pytest.raises(SSRFValidationError, match="forbidden IP"):
        validate_upstream_embed_url("https://bi.aether.example/embed", dns_resolver=private_dns)

    def public_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    validated = validate_upstream_embed_url(
        "https://bi.aether.example/embed",
        allowed_hosts=frozenset({"bi.aether.example"}),
        dns_resolver=public_dns,
    )
    assert validated == "https://bi.aether.example/embed"

    with pytest.raises(SSRFValidationError, match="allowed BI host list"):
        validate_upstream_embed_url(
            "https://evil.example/embed",
            allowed_hosts=frozenset({"bi.aether.example"}),
            dns_resolver=public_dns,
        )


# ---------------------------------------------------------------------------
# 6. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zed_token_read_cache_and_fail_closed_writes() -> None:
    clock = ManualClock(initial=100.0)
    calls: list[str] = []

    def evaluator(tenant_id: str, principal_id: str, role: str, permission: str, resource: str) -> bool:
        calls.append(permission)
        if role == "explode":
            raise RuntimeError("Policy backend unreachable")
        return role == "bi_admin" or (role == "bi_viewer" and permission.endswith(":read"))

    authorizer = RBACAuthorizer(
        policy_evaluator=evaluator,
        zed_cache=ZedTokenCache(ttl_seconds=60.0, clock=clock),
        enable_zed_cache=True,
    )

    # First read populates 60s ZedToken cache
    assert authorizer.authorize(
        tenant_id="t1",
        principal_id="u1",
        role="bi_viewer",
        permission="bi:widget:read",
        resource="dash:1",
        zed_token="zed-123",
    )
    assert len(calls) == 1

    # Second read within 60s hits cache (evaluator not called again)
    clock.advance(30.0)
    assert authorizer.authorize(
        tenant_id="t1",
        principal_id="u1",
        role="bi_viewer",
        permission="bi:widget:read",
        resource="dash:1",
        zed_token="zed-123",
    )
    assert len(calls) == 1
    assert authorizer.zed_cache.hits == 1

    # After 60s TTL expires -> cache miss, re-evaluates
    clock.advance(35.0)
    assert authorizer.authorize(
        tenant_id="t1",
        principal_id="u1",
        role="bi_viewer",
        permission="bi:widget:read",
        resource="dash:1",
        zed_token="zed-123",
    )
    assert len(calls) == 2

    # Write permissions ALWAYS bypass ZedToken cache
    assert authorizer.authorize(
        tenant_id="t1",
        principal_id="u2",
        role="bi_admin",
        permission="bi:schedule:write",
        resource="sched:1",
        zed_token="zed-123",
    )
    assert authorizer.authorize(
        tenant_id="t1",
        principal_id="u2",
        role="bi_admin",
        permission="bi:schedule:write",
        resource="sched:1",
        zed_token="zed-123",
    )
    assert len(calls) == 4

    # Fail-closed when evaluator throws
    with pytest.raises(RBACError, match="failed closed"):
        authorizer.authorize(
            tenant_id="t1",
            principal_id="u2",
            role="explode",
            permission="bi:schedule:write",
            resource="sched:1",
        )


# ---------------------------------------------------------------------------
# 7. Circuit Breaker (5 fails / 30s) & 3 Jittered Retries on 429/5xx
# ---------------------------------------------------------------------------


async def test_circuit_breaker_and_three_jittered_retries() -> None:
    clock = ManualClock(initial=500.0)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)

    attempts = 0

    async def flaky_then_ok(
        _method: str, _url: str, _headers: dict[str, str], _payload: dict[str, Any] | None
    ) -> UpstreamResponse:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return UpstreamResponse(status=429, body={"error": "rate limited"})
        if attempts in (2, 3):
            return UpstreamResponse(status=503, body={"error": "unavailable"})
        return UpstreamResponse(status=200, body={"downloads_per_day": 420.0, "active_seats": 15})

    client = UpstreamBIProviderClient(
        circuit_breaker=cb,
        max_retries=3,
        transport=flaky_then_ok,
        sleep_fn=_noop_sleep,
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    data = await client.fetch_widget_snapshot(
        upstream_url="https://bi.aether.example/widgets",
        tenant_id="t1",
        dashboard_id="exec",
        correlation_id="corr-retry",
    )
    assert attempts == 4  # 1 initial + 3 retries
    assert data["downloads_per_day"] == 420.0
    assert cb.state == CircuitBreakerState.CLOSED

    # Now trigger 5 failures to open the circuit breaker
    async def always_500(
        _method: str, _url: str, _headers: dict[str, str], _payload: dict[str, Any] | None
    ) -> UpstreamResponse:
        return UpstreamResponse(status=500, body={"error": "boom"})

    failing_client = UpstreamBIProviderClient(
        circuit_breaker=cb,
        max_retries=1,
        transport=always_500,
        sleep_fn=_noop_sleep,
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    for _ in range(3):
        with pytest.raises(UpstreamProviderUnavailableError):
            await failing_client.fetch_widget_snapshot(
                upstream_url="https://bi.aether.example/widgets",
                tenant_id="t1",
                dashboard_id="exec",
                correlation_id="corr-fail",
            )
    assert cb.state == CircuitBreakerState.OPEN

    # Advance 30s -> HALF_OPEN -> probe succeeds -> CLOSED
    clock.advance(30.0)
    assert cb.state == CircuitBreakerState.HALF_OPEN
    cb.record_success()
    assert cb.state == CircuitBreakerState.CLOSED


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer & Zero JWT Leakage
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_capacity_and_zero_jwt_leakage() -> None:
    otel = OTelSpanRingBuffer(capacity=1000)
    engine = EmbedJWTEngine(enable_rs256=False)
    raw_jwt, claims = engine.mint(tenant_id="t1", dashboard_id="d1", ttl_seconds=300)

    otel.emit(
        "test.span",
        attributes={
            "embed_token": raw_jwt,
            "authorization": f"Bearer {raw_jwt}",
            "freeform_note": f"leaked={raw_jwt}",
            "jti": claims.jti,
            "kid": claims.kid,
        },
    )

    serialized = json.dumps([s.to_dict() for s in otel.snapshot()])
    assert raw_jwt not in serialized
    assert claims.jti in serialized
    assert claims.kid in serialized

    for idx in range(1200):
        otel.emit(f"span.{idx}")
    assert len(otel) == 1000
    assert otel.snapshot()[0].name == "span.200"
    assert otel.snapshot()[-1].name == "span.1199"


# ---------------------------------------------------------------------------
# 9. End-to-End aiohttp REST, JWT, Widget Fallback, SSE, IDOR & Health Tests
# ---------------------------------------------------------------------------


async def test_e2e_rest_idempotency_idor_jwt_and_sse() -> None:
    adapter = R37EmbeddedAnalyticsAdapter()
    adapter.aggregator.record_samples(
        [
            TelemetrySample("tenant-alpha", "exec-q4", "u1", 120.5, True),
            TelemetrySample("tenant-alpha", "exec-q4", "u2", 240.0, True),
        ]
    )
    app = create_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    async with TestClient(TestServer(app)) as client:
        # 1. Create schedule -> 201
        payload = {
            "dashboard_id": "exec-q4",
            "cron": "0 7 * * *",
            "ttl_seconds": 300,
            "row_level_security": {"region": "us-east-1"},
        }
        resp1 = await client.post(
            BASE_ENDPOINT,
            json=payload,
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-e2e-1"),
        )
        assert resp1.status == 201
        body1 = await resp1.json()
        sched_id = body1["schedule"]["id"]
        embed_token = body1["embed_token"]
        assert body1["cloudevent"]["type"] == CLOUDEVENT_TYPE
        assert body1["widget_snapshot"]["active_seats"] == 2

        # 2. Identical replay -> 200
        resp2 = await client.post(
            BASE_ENDPOINT,
            json=payload,
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-e2e-1"),
        )
        assert resp2.status == 200
        body2 = await resp2.json()
        assert body2["schedule"]["id"] == sched_id

        # 3. Conflicting payload with same key -> 409
        resp_conflict = await client.post(
            BASE_ENDPOINT,
            json={**payload, "cron": "0 9 * * *"},
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-e2e-1"),
        )
        assert resp_conflict.status == 409

        # 4. Cross-tenant IDOR GET & DELETE -> 404
        resp_idor_get = await client.get(
            f"{BASE_ENDPOINT}/{sched_id}",
            headers=_headers(tenant_id="tenant-beta", role="bi_admin"),
        )
        assert resp_idor_get.status == 404

        resp_idor_del = await client.delete(
            f"{BASE_ENDPOINT}/{sched_id}",
            headers=_headers(tenant_id="tenant-beta", role="bi_admin"),
        )
        assert resp_idor_del.status == 404

        # 5. Same-tenant GET & LIST -> 200
        resp_get = await client.get(
            f"{BASE_ENDPOINT}/{sched_id}",
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer", zed_token="zt-1"),
        )
        assert resp_get.status == 200

        resp_list = await client.get(
            BASE_ENDPOINT,
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer", zed_token="zt-1"),
        )
        assert resp_list.status == 200
        assert len((await resp_list.json())["schedules"]) == 1

        # 6. Viewer attempting write -> 403
        resp_viewer_write = await client.post(
            BASE_ENDPOINT,
            json=payload,
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer", idempotency_key="idem-denied"),
        )
        assert resp_viewer_write.status == 403

        # 7. SSRF URL on POST -> 400
        resp_ssrf = await client.post(
            BASE_ENDPOINT,
            json={**payload, "upstream_embed_url": "https://169.254.169.254/latest/meta-data"},
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-ssrf"),
        )
        assert resp_ssrf.status == 400

        # 8. Embed token verify -> revoke -> verify (401)
        resp_verify = await client.post(
            f"{BASE_ENDPOINT}/embed-token/verify",
            json={"embed_token": embed_token, "dashboard_id": "exec-q4"},
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer"),
        )
        assert resp_verify.status == 200
        jti = (await resp_verify.json())["claims"]["jti"]

        resp_revoke = await client.post(
            f"{BASE_ENDPOINT}/embed-token/revoke",
            json={"jti": jti},
            headers=_headers(tenant_id="tenant-alpha", role="bi_admin"),
        )
        assert resp_revoke.status == 200

        resp_verify_revoked = await client.post(
            f"{BASE_ENDPOINT}/embed-token/verify",
            json={"embed_token": embed_token},
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer"),
        )
        assert resp_verify_revoked.status == 401

        # 9. SSE progress streaming -> 200, CloudEvents frames, zero raw JWTs
        resp_sse = await client.get(
            f"{BASE_ENDPOINT}/{sched_id}/events",
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer"),
        )
        assert resp_sse.status == 200
        assert resp_sse.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await resp_sse.text()
        assert f"event: {CLOUDEVENT_TYPE}" in sse_text
        assert '"status":"scheduled"' in sse_text
        assert '"status":"rendering"' in sse_text
        assert '"status":"completed"' in sse_text
        assert embed_token not in sse_text

        # Cross-tenant SSE -> 404
        resp_sse_idor = await client.get(
            f"{BASE_ENDPOINT}/{sched_id}/events",
            headers=_headers(tenant_id="tenant-beta", role="bi_admin"),
        )
        assert resp_sse_idor.status == 404

        # 10. Health endpoint
        resp_health = await client.get(f"{BASE_ENDPOINT}/health")
        assert resp_health.status == 200
        health_body = await resp_health.json()
        assert health_body["owner"] == "R37"
        assert health_body["domain"] == "OWN-15"
        assert health_body["contract"] == CONTRACT_ID

        # 11. Verify zero raw JWT leakage across all emitted OTel spans
        all_spans_json = json.dumps([s.to_dict() for s in adapter.otel.snapshot()])
        assert embed_token not in all_spans_json

        # 12. Delete schedule by owning admin -> 200
        resp_del = await client.delete(
            f"{BASE_ENDPOINT}/{sched_id}",
            headers=_headers(tenant_id="tenant-alpha", role="bi_admin"),
        )
        assert resp_del.status == 200


async def test_e2e_widget_snapshot_degraded_fallback_under_500ms_and_503_when_fresh_required() -> None:
    async def dead_upstream(
        _method: str, _url: str, _headers: dict[str, str], _payload: dict[str, Any] | None
    ) -> UpstreamResponse:
        return UpstreamResponse(status=503, body={"error": "r37 down"})

    upstream_client = UpstreamBIProviderClient(
        base_url="https://bi.aether.example/widgets",
        allowed_hosts=frozenset({"bi.aether.example"}),
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
        max_retries=3,
        transport=dead_upstream,
        sleep_fn=_noop_sleep,
    )
    adapter = R37EmbeddedAnalyticsAdapter(
        upstream_client=upstream_client,
        feature_flags=FeatureFlags(enable_executive_widget_fallback=True),
    )
    adapter.aggregator.record_samples(
        [TelemetrySample("tenant-alpha", "exec-overview", "u1", 310.0, True)]
    )
    # Prime local cache
    adapter.aggregator.compute_snapshot("tenant-alpha", "exec-overview")

    app = create_app(adapter)
    async with TestClient(TestServer(app)) as client:
        t0 = time.perf_counter()
        resp_fallback = await client.get(
            f"{BASE_ENDPOINT}/widgets/snapshot?dashboard_id=exec-overview",
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer", correlation_id="corr-fb-1"),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0, f"Fallback took {elapsed_ms:.2f}ms (>500ms SLA)"
        assert resp_fallback.status == 200
        fb_body = await resp_fallback.json()
        assert fb_body["widget_snapshot"]["degraded_fallback_used"] is True
        assert fb_body["widget_snapshot"]["downloads_per_day"] == 1.0
        assert fb_body["error"] == {
            "code": "OWN15_PROVIDER_UNAVAILABLE",
            "retryable": True,
            "degraded_fallback_used": True,
            "correlation_id": "corr-fb-1",
            "details": fb_body["error"]["details"],
        }

        # When require_fresh=true, returns 503 with structured OWN15_PROVIDER_UNAVAILABLE envelope
        resp_503 = await client.get(
            f"{BASE_ENDPOINT}/widgets/snapshot?dashboard_id=exec-overview&require_fresh=true",
            headers=_headers(tenant_id="tenant-alpha", role="bi_viewer", correlation_id="corr-503"),
        )
        assert resp_503.status == 503
        err_body = await resp_503.json()
        assert err_body["code"] == "OWN15_PROVIDER_UNAVAILABLE"
        assert err_body["retryable"] is True
        assert err_body["degraded_fallback_used"] is False
        assert err_body["correlation_id"] == "corr-503"
