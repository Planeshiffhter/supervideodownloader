"""Comprehensive pytest suite for Feature R13-F40 (Final Platform Integration)."""

from __future__ import annotations

import asyncio
import base64
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from packages.platform_adapter import (
    ADAPTER_KEY,
    BILLING_TIERS,
    BINDINGS_TABLE,
    CLOUDEVENTS_SPEC_VERSION,
    CONTRACT_ID,
    DEFAULT_SIGNING_SECRET,
    MAX_EVENT_HOP_OVERHEAD_MS,
    P8_WORKFLOW_STAGES,
    PLATFORM_ID,
    PRIMARY_EVENT_TYPE,
    SDK_PACKAGE_NAME,
    CircuitBreakerConfig,
    CircuitState,
    CloudEvent,
    CloudEventsEmitter,
    FallbackEnvelope,
    OIDCAuthError,
    OIDCReBACValidator,
    PlatformAdapter,
    ServiceCircuitBreaker,
    StandaloneFallbackGuard,
    W3CTraceContext,
    compute_billing_rollover,
    compute_payload_sha256,
    create_p8_app,
    mint_oidc_token,
    resolve_error_code,
    resolve_service_metadata,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "col-23"
    / "contracts.platform.sdk.p1_p8.v1.schema.json"
)


def test_shim_registers_modules_and_exports_symbols() -> None:
    assert "packages.platform_adapter.fallback_guard" in sys.modules
    assert "packages.platform_adapter.cloudevents_emitter" in sys.modules
    assert "packages.platform_adapter.p8_bridge" in sys.modules
    assert SDK_PACKAGE_NAME == "@aether/r13-download-sdk"
    assert CONTRACT_ID == "contracts.platform.sdk.p1_p8.v1"
    assert PLATFORM_ID == "P8"
    assert "p8_platform_adapter" in repr(ADAPTER_KEY)


def test_bootstrap_and_sqlite_bindings_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "p8_bindings.sqlite3"
    token_v1 = mint_oidc_token(
        tenant_id="tenant-alpha",
        zed_token="zed_r22_001",
        tier="aether_pro",
    )
    boot = PlatformAdapter.bootstrap(
        token_v1,
        db_path=db_file,
        primary_seats=2,
        secondary_seats=5,
        l1_credit_usd=40.0,
    )
    try:
        payload = boot.to_dict()
        assert payload["sdk_package"] == "@aether/r13-download-sdk"
        assert payload["standalone_ready"] is True
        assert payload["binding"]["tenant_id"] == "tenant-alpha"
        assert payload["binding"]["platform_id"] == "P8"
        assert payload["binding"]["binding_status"] == "active"
        assert payload["binding"]["zed_token"] == "zed_r22_001"
        assert payload["billing"]["plan_name"] == "Aether Pro"
        assert payload["billing"]["monthly_usd_per_seat"] == 69
        assert payload["billing"]["secondary_seat_fee_usd"] == 0
        assert payload["billing"]["rollover_applied_usd"] == 40.0
        assert payload["billing"]["net_monthly_usd"] == 98.0

        assert boot.adapter.store.get_binding(tenant_id="tenant-missing") is None
        fetched = boot.adapter.store.get_binding(tenant_id="tenant-alpha")
        assert fetched is not None
        assert fetched.zed_token == "zed_r22_001"
    finally:
        boot.adapter.close()

    # Re-bootstrap using alias and verify upsert into exact SQLite table
    token_v2 = mint_oidc_token(
        tenant_id="tenant-alpha",
        zed_token="zed_r22_002",
        tier="aether_command_enterprise",
    )
    boot2 = PlatformAdapter.bootstrap_oidc(
        token_v2,
        db_path=db_file,
        primary_seats=1,
        secondary_seats=10,
        l1_credit_usd=300.0,
    )
    try:
        assert boot2.billing["plan_name"] == "Aether Command Enterprise"
        assert boot2.billing["monthly_usd_per_seat"] == 249
        assert boot2.billing["secondary_seat_fee_usd"] == 0
        assert boot2.billing["rollover_applied_usd"] == 249.0
        assert boot2.billing["remaining_credit_usd"] == 51.0
        assert boot2.billing["net_monthly_usd"] == 0.0
    finally:
        boot2.adapter.close()

    conn = sqlite3.connect(db_file)
    try:
        rows = conn.execute(
            f"SELECT tenant_id, platform_id, binding_status, zed_token, updated_at FROM {BINDINGS_TABLE}"
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == "tenant-alpha"
        assert rows[0][1] == "P8"
        assert rows[0][2] == "active"
        assert rows[0][3] == "zed_r22_002"
        assert rows[0][4].endswith("Z")
    finally:
        conn.close()


def test_billing_rollover_validation() -> None:
    assert BILLING_TIERS["aether_pro"]["monthly_usd_per_seat"] == 69
    assert BILLING_TIERS["aether_command_enterprise"]["monthly_usd_per_seat"] == 249
    pro = compute_billing_rollover(
        tier="aether_pro",
        primary_seats=1,
        secondary_seats=3,
        l1_credit_usd=25.0,
    )
    assert pro["secondary_seat_fee_usd"] == 0
    assert pro["net_monthly_usd"] == 44.0

    with pytest.raises(ValueError, match="Unsupported billing tier"):
        compute_billing_rollover(tier="unknown_plan")


async def test_end_to_end_p8_workflow_and_cloudevents_overhead() -> None:
    token = mint_oidc_token(tenant_id="tenant-geo-01", zed_token="zed_r22_geo")
    boot = PlatformAdapter.bootstrap(token)
    with boot.adapter as adapter:
        incoming_trace = W3CTraceContext.create(
            repo_id="r28",
            tracestate="vendor=edge,aether_repo=r28",
        )
        wf = await adapter.run_p8_workflow(
            oidc_token=token,
            media_url="https://cdn.example.invalid/streams/kalighat.m3u8",
            connections=12,
            region="ap-south-1",
            geo_coordinates={"lat": 30.901, "lon": 75.8573},
            alert_channel="p8-geo-alerts",
            trace_context=incoming_trace,
            l1_credit_usd=19.0,
        )

        assert wf.status == "completed"
        assert wf.standalone_fallback_active is False
        assert [s.service_id for s in wf.stages] == [
            "R28",
            "R25",
            "R13",
            "R31",
            "R32",
            "R03",
        ]
        assert [s.stage_key for s in wf.stages] == [
            stage[1] for stage in P8_WORKFLOW_STAGES
        ]
        assert all(stage.ok and not stage.degraded for stage in wf.stages)

        # W3C traceparent preserves trace_id and updates tracestate
        assert incoming_trace.trace_id in wf.traceparent
        assert "aether_repo=r13" in wf.tracestate
        assert "vendor=edge" in wf.tracestate

        # CloudEvents 1.0 conformance & < 25ms hop overhead SLA
        ce = wf.cloudevent
        assert ce.specversion == CLOUDEVENTS_SPEC_VERSION
        assert ce.type == PRIMARY_EVENT_TYPE
        assert ce.tenantid == "tenant-geo-01"
        assert ce.platformid == "P8"
        assert ce.verify_digest() is True
        assert ce.hopoverheadms < MAX_EVENT_HOP_OVERHEAD_MS

        metrics = adapter.emitter.metrics()
        assert metrics["count"] == 1
        assert metrics["within_budget"] is True
        assert metrics["max_hop_overhead_ms"] < 25.0

        # Verify custom peer handler registration and removal
        adapter.set_peer_handler(
            "R28",
            lambda ctx: {"transport": "wireguard_custom", "region": ctx["region"]},
        )
        wf_custom = await adapter.run_p8_workflow(
            oidc_token=token,
            media_url="https://cdn.example.invalid/streams/custom.m3u8",
        )
        assert wf_custom.stages[0].output["transport"] == "wireguard_custom"
        assert wf_custom.stages[2].output["egress_mode"] == "wireguard_custom"
        adapter.set_peer_handler("R28", None)


async def test_chaos_drill_single_and_total_peer_outages_fallback_under_500ms() -> None:
    token = mint_oidc_token(tenant_id="tenant-chaos", zed_token="zed_r22_chaos")
    fast_guard = StandaloneFallbackGuard(
        config=CircuitBreakerConfig(
            failure_threshold=2,
            recovery_timeout_s=30.0,
            max_retries=1,
            base_backoff_ms=5.0,
            max_backoff_ms=15.0,
            call_timeout_ms=40.0,
            fallback_budget_ms=500.0,
        ),
        rng_seed=42,
    )

    async def slow_timeout(_ctx: dict[str, Any]) -> dict[str, Any]:
        await asyncio.sleep(0.5)
        return {"never": True}

    def hard_crash(_ctx: dict[str, Any]) -> dict[str, Any]:
        raise ConnectionError("peer unreachable")

    peer_handlers = {
        "R28": hard_crash,
        "R25": slow_timeout,
        "R31": hard_crash,
        "R32": hard_crash,
        "R03": hard_crash,
    }
    boot = PlatformAdapter.bootstrap(
        token,
        fallback_guard=fast_guard,
        peer_handlers=peer_handlers,
    )
    with boot.adapter as adapter:
        wf = await adapter.run_p8_workflow(
            oidc_token=token,
            media_url="https://cdn.example.invalid/streams/resilient.mp4",
        )
        assert wf.status == "degraded_standalone"
        assert wf.standalone_fallback_active is True

        expected_codes = {
            "R28": "OWN28_PROVIDER_UNAVAILABLE",
            "R25": "OWN25_PROVIDER_UNAVAILABLE",
            "R31": "OWN31_PROVIDER_UNAVAILABLE",
            "R32": "OWN32_PROVIDER_UNAVAILABLE",
            "R03": "OWN03_PROVIDER_UNAVAILABLE",
        }
        for stage in wf.stages:
            assert stage.ok is True
            if stage.service_id == "R13":
                assert stage.degraded is False
                assert stage.output["engine"] == "ghost-downloader-3"
                assert stage.output["standalone_capable"] is True
                assert stage.output["status"] == "completed"
            else:
                assert stage.degraded is True
                assert stage.fallback_envelope is not None
                assert stage.fallback_envelope["error_code"] == expected_codes[stage.service_id]
                assert stage.fallback_envelope["standalone_mode"] is True
                assert stage.fallback_envelope["fallback_latency_ms"] < 500.0
                assert stage.output["continuity"] is True

        # Second call hits OPEN circuits immediately with fast fallback (< 50ms)
        t0 = time.perf_counter()
        wf_fast = await adapter.run_p8_workflow(
            oidc_token=token,
            media_url="https://cdn.example.invalid/streams/resilient2.mp4",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0
        for stage in wf_fast.stages:
            if stage.service_id != "R13":
                assert stage.fallback_envelope is not None
                assert stage.fallback_envelope["reason"] == "circuit_open_fast_fallback"
                assert stage.fallback_envelope["attempts"] == 0


async def test_fallback_guard_all_sibling_codes_and_circuit_fsm() -> None:
    for service_id, expected_code in [
        ("R28", "OWN28_PROVIDER_UNAVAILABLE"),
        ("R25", "OWN25_PROVIDER_UNAVAILABLE"),
        ("R31", "OWN31_PROVIDER_UNAVAILABLE"),
        ("R32", "OWN32_PROVIDER_UNAVAILABLE"),
        ("R03", "OWN03_PROVIDER_UNAVAILABLE"),
        ("R38", "OWN38_PROVIDER_UNAVAILABLE"),
        ("R22/R08", "OWN22_PROVIDER_UNAVAILABLE"),
        ("R07/R16", "OWN07_PROVIDER_UNAVAILABLE"),
        ("R24", "OWN24_PROVIDER_UNAVAILABLE"),
        ("R99", "OWN99_PROVIDER_UNAVAILABLE"),
        ("CUSTOM", "OWN00_PROVIDER_UNAVAILABLE"),
    ]:
        assert resolve_error_code(service_id) == expected_code
        assert resolve_service_metadata(service_id)["error_code"] == expected_code

    fake_now = [100.0]
    breaker = ServiceCircuitBreaker(
        "R38",
        failure_threshold=2,
        recovery_timeout_s=10.0,
        clock=lambda: fake_now[0],
    )
    assert breaker.state is CircuitState.CLOSED
    breaker.record_failure()
    assert breaker.state is CircuitState.CLOSED
    breaker.record_failure()
    assert breaker.state is CircuitState.OPEN
    assert breaker.allow_request() is False

    fake_now[0] = 111.0
    assert breaker.state is CircuitState.HALF_OPEN
    assert breaker.allow_request() is True
    breaker.record_failure()
    assert breaker.state is CircuitState.OPEN

    fake_now[0] = 122.0
    assert breaker.state is CircuitState.HALF_OPEN
    breaker.record_success()
    assert breaker.state is CircuitState.CLOSED

    # Even if both operation and local_fallback raise, 0 unhandled exceptions escape
    guard = StandaloneFallbackGuard(
        config=CircuitBreakerConfig(max_retries=0, failure_threshold=2),
        clock=lambda: fake_now[0],
        rng_seed=7,
    )

    def broken_op() -> dict[str, Any]:
        raise RuntimeError("remote boom")

    def broken_fallback() -> dict[str, Any]:
        raise ValueError("local boom")

    res = await guard.execute("R24", broken_op, local_fallback=broken_fallback)
    assert res.ok is True
    assert res.degraded is True
    assert res.fallback_envelope is not None
    assert res.fallback_envelope.error_code == "OWN24_PROVIDER_UNAVAILABLE"
    assert res.data["continuity"] is True
    assert "fallback_recovery_note" in res.data
    assert "R24" in guard.circuit_snapshot()
    assert res.to_dict()["degraded"] is True

    # Default local_fallback=None path and reset_all
    res_default = await guard.execute("R38", broken_op)
    assert res_default.degraded is True
    assert res_default.data["mode"] == "standalone_local"
    guard.reset_all()
    assert guard.get_breaker("R24").state is CircuitState.CLOSED


async def test_cloudevents_emitter_headers_tamper_and_http_delivery() -> None:
    received: list[dict[str, Any]] = []

    async def ingest(request: web.Request) -> web.Response:
        received.append(await request.json())
        return web.json_response({"accepted": True})

    sink_events: list[CloudEvent] = []
    app = web.Application()
    app.router.add_post("/events", ingest)

    async with TestServer(app) as server, TestClient(server) as client:
        endpoint = str(server.make_url("/events"))
        emitter = CloudEventsEmitter(
            sink=lambda ev: sink_events.append(ev),
            http_endpoint=endpoint,
        )
        assert emitter.metrics()["count"] == 0

        # W3CTraceContext.from_headers edge cases
        valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        parsed = W3CTraceContext.from_headers(
            {"TraceParent": valid_tp, "TraceState": "aether_repo=r25"}
        )
        assert parsed.traceparent == valid_tp
        assert parsed.tracestate == "aether_repo=r25"

        zero_ctx = W3CTraceContext.from_headers(
            {"traceparent": "00-" + ("0" * 32) + "-" + ("0" * 16) + "-01"}
        )
        assert zero_ctx.trace_id != "0" * 32

        bad_ctx = W3CTraceContext.from_headers({"traceparent": "invalid"})
        assert len(bad_ctx.trace_id) == 32
        none_ctx = W3CTraceContext.from_headers(None)
        assert len(none_ctx.span_id) == 16

        # Emit with provided aiohttp ClientSession
        ev1 = await emitter.emit(
            data={"stage": "r13", "bytes": 4096},
            tenant_id="tenant-ce",
            subject="job-1",
            trace_context=parsed,
            session=client.session,
        )
        assert ev1.verify_digest() is True
        assert ev1.datasha256 == compute_payload_sha256({"stage": "r13", "bytes": 4096})
        headers = ev1.to_http_headers()
        assert headers["ce-specversion"] == "1.0"
        assert headers["ce-type"] == PRIMARY_EVENT_TYPE
        assert headers["ce-subject"] == "job-1"
        assert headers["traceparent"] == valid_tp

        # Emit with owned aiohttp ClientSession
        ev2 = await emitter.emit(
            data={"stage": "r03", "alert": "ok"},
            tenant_id="tenant-ce",
        )
        assert ev2.verify_digest() is True
        assert len(sink_events) == 2
        assert len(received) == 2
        assert len(emitter.emitted_events) == 2

        # Tamper detection
        ev1.data["bytes"] = 9999
        assert ev1.verify_digest() is False

        # Validation errors
        with pytest.raises(ValueError, match="com.aether.r13."):
            emitter.build_event(
                data={"x": 1},
                tenant_id="tenant-ce",
                event_type="com.other.event.v1",
            )
        with pytest.raises(ValueError, match="tenant_id"):
            emitter.build_event(data={"x": 1}, tenant_id="   ")

        emitter.clear()
        assert emitter.emitted_events == []


def test_oidc_rebac_fail_closed_and_idor_isolation() -> None:
    validator = OIDCReBACValidator(signing_secret=DEFAULT_SIGNING_SECRET)

    # Empty signing secret fails closed
    with pytest.raises(OIDCAuthError) as exc_info:
        OIDCReBACValidator(signing_secret="").validate("a.b.c")
    assert exc_info.value.code == "OIDC_SIGNING_SECRET_UNSET"

    # Missing / malformed / undecodable token
    for bad, expected_code in [
        ("", "OIDC_TOKEN_MISSING"),
        ("only-two.segments", "OIDC_TOKEN_MALFORMED"),
        ("!!!.@@@.###", "OIDC_TOKEN_DECODE_FAILED"),
    ]:
        with pytest.raises(OIDCAuthError) as err:
            validator.validate(bad)
        assert err.value.code == expected_code
        assert err.value.status_code == 401

    # alg=none rejected fail-closed
    none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    none_pay = base64.urlsafe_b64encode(b'{"tenant_id":"t1"}').rstrip(b"=").decode()
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(f"{none_hdr}.{none_pay}.")
    assert err.value.code == "OIDC_UNSUPPORTED_ALG"

    # Invalid signature
    wrong_sig_token = mint_oidc_token(tenant_id="t1", signing_secret="wrong-secret")
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(wrong_sig_token)
    assert err.value.code == "OIDC_INVALID_SIGNATURE"

    # Expired token
    expired_token = mint_oidc_token(tenant_id="t1", ttl_seconds=-10)
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(expired_token)
    assert err.value.code == "OIDC_TOKEN_EXPIRED"

    # Wrong issuer
    bad_iss = mint_oidc_token(tenant_id="t1", issuer="https://evil.example")
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(bad_iss)
    assert err.value.code == "OIDC_ISSUER_MISMATCH"

    # Wrong audience
    bad_aud = mint_oidc_token(tenant_id="t1", audience="other-sdk")
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(bad_aud)
    assert err.value.code == "OIDC_AUDIENCE_MISMATCH"
    assert err.value.status_code == 403

    # Missing zed_token
    no_zed = mint_oidc_token(tenant_id="t1", zed_token="")
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(no_zed)
    assert err.value.code == "REBAC_ZED_TOKEN_MISSING"

    # Cross-platform scope denied (P1 token cannot bootstrap P8)
    wrong_platform = mint_oidc_token(tenant_id="t1", platform_id="P1")
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(wrong_platform)
    assert err.value.code == "CROSS_PLATFORM_SCOPE_DENIED"

    # Cross-repo scope denied (token scoped only to R25 cannot access R13)
    wrong_repo = mint_oidc_token(tenant_id="t1", repo_scopes=("R25", "R28"))
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(wrong_repo)
    assert err.value.code == "CROSS_REPO_SCOPE_DENIED"

    # Missing ReBAC permission denied
    no_perm = mint_oidc_token(tenant_id="t1", rebac_permissions=("p8:bindings:read",))
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(no_perm, required_permission="p8:bootstrap")
    assert err.value.code == "REBAC_PERMISSION_DENIED"

    # IDOR isolation: tenant-a token cannot target tenant-b
    tenant_a = mint_oidc_token(tenant_id="tenant-a")
    with pytest.raises(OIDCAuthError) as err:
        validator.validate(tenant_a, requested_tenant_id="tenant-b")
    assert err.value.code == "IDOR_TENANT_MISMATCH"
    assert err.value.status_code == 403

    # Verify claims serialization and tenant isolation in PlatformAdapter.bootstrap
    claims = validator.validate(tenant_a, requested_tenant_id="tenant-a")
    assert claims.to_dict()["tenant_id"] == "tenant-a"

    with pytest.raises(OIDCAuthError):
        PlatformAdapter.bootstrap(wrong_sig_token)


async def test_col23_json_schema_conformance() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    defs = schema["$defs"]
    for key in (
        "BootstrapRequest",
        "BootstrapResponse",
        "WorkflowRequest",
        "WorkflowResponse",
        "WorkflowStageResult",
        "CloudEventR13P8",
        "FallbackEnvelope",
        "IntegrationBinding",
        "BillingRollover",
    ):
        assert key in defs

    token = mint_oidc_token(tenant_id="tenant-schema", zed_token="zed_schema_1")
    boot = PlatformAdapter.bootstrap(
        token,
        peer_handlers={"R28": lambda _ctx: (_ for _ in ()).throw(RuntimeError("down"))},
        fallback_guard=StandaloneFallbackGuard(
            config=CircuitBreakerConfig(max_retries=0, call_timeout_ms=50.0)
        ),
    )
    with boot.adapter as adapter:
        boot_dict = boot.to_dict()
        assert set(defs["BootstrapResponse"]["required"]).issubset(boot_dict.keys())
        assert boot_dict["sdk_package"] == defs["BootstrapResponse"]["properties"]["sdk_package"]["const"]

        wf = await adapter.run_p8_workflow(
            oidc_token=token,
            media_url="https://cdn.example.invalid/schema-check.m3u8",
        )
        wf_dict = wf.to_dict()
        assert set(defs["WorkflowResponse"]["required"]).issubset(wf_dict.keys())
        assert len(wf_dict["stages"]) == 6

        ce_dict = wf_dict["cloudevent"]
        assert set(defs["CloudEventR13P8"]["required"]).issubset(ce_dict.keys())
        assert re.match(defs["TraceParent"]["pattern"], ce_dict["traceparent"])
        assert re.match(defs["Sha256Hex"]["pattern"], ce_dict["datasha256"])
        assert 0.0 <= ce_dict["hopoverheadms"] <= defs["CloudEventR13P8"]["properties"]["hopoverheadms"]["maximum"]

        fb_dict = wf_dict["stages"][0]["fallback_envelope"]
        assert set(defs["FallbackEnvelope"]["required"]).issubset(fb_dict.keys())
        assert re.match(defs["OwnerUnavailableCode"]["pattern"], fb_dict["error_code"])
        assert fb_dict["standalone_mode"] is True
        assert 0.0 <= fb_dict["fallback_latency_ms"] <= 500.0


async def test_aiohttp_rest_endpoints_and_idor_guards() -> None:
    token_a = mint_oidc_token(tenant_id="tenant-api-a", zed_token="zed_api_a")
    token_b = mint_oidc_token(tenant_id="tenant-api-b", zed_token="zed_api_b")

    with PlatformAdapter() as adapter:
        app = create_p8_app(adapter)
        async with TestServer(app) as server, TestClient(server) as client:
            # GET and HEAD /api/v2/platform/p8/health
            resp_health = await client.get("/api/v2/platform/p8/health")
            assert resp_health.status == 200
            health_json = await resp_health.json()
            assert health_json["status"] == "ok"
            assert health_json["standalone_ready"] is True
            assert health_json["billing_tiers"]["aether_pro"]["monthly_usd_per_seat"] == 69

            resp_head = await client.head("/api/v2/platform/p8/health")
            assert resp_head.status == 200

            # POST /api/v2/platform/p8/bootstrap (success via body oidcToken)
            resp_boot = await client.post(
                "/api/v2/platform/p8/bootstrap",
                json={
                    "oidcToken": token_a,
                    "tenant_id": "tenant-api-a",
                    "l1_credit_usd": 15.0,
                },
            )
            assert resp_boot.status == 200
            assert "traceparent" in resp_boot.headers
            boot_json = await resp_boot.json()
            assert boot_json["binding"]["tenant_id"] == "tenant-api-a"
            assert boot_json["billing"]["net_monthly_usd"] == 54.0

            # Bootstrap tenant B via Authorization header
            resp_boot_b = await client.post(
                "/api/v2/platform/p8/bootstrap",
                headers={"Authorization": f"Bearer {token_b}"},
                json={},
            )
            assert resp_boot_b.status == 200

            # Invalid JSON -> 400
            resp_bad_json = await client.post(
                "/api/v2/platform/p8/bootstrap",
                data="not-json",
                headers={"Content-Type": "application/json"},
            )
            assert resp_bad_json.status == 400

            # Non-object JSON -> 400
            resp_list_json = await client.post(
                "/api/v2/platform/p8/bootstrap",
                json=["not", "an", "object"],
            )
            assert resp_list_json.status == 400

            # Bootstrap IDOR -> 403
            resp_idor_boot = await client.post(
                "/api/v2/platform/p8/bootstrap",
                headers={"Authorization": f"Bearer {token_a}"},
                json={"tenant_id": "tenant-api-b"},
            )
            assert resp_idor_boot.status == 403

            # GET /api/v2/platform/p8/bindings returns ONLY tenant-api-a bindings
            resp_bind = await client.get(
                "/api/v2/platform/p8/bindings",
                headers={"Authorization": f"Bearer {token_a}"},
            )
            assert resp_bind.status == 200
            bind_json = await resp_bind.json()
            assert bind_json["count"] == 1
            assert bind_json["bindings"][0]["tenant_id"] == "tenant-api-a"

            # GET /api/v2/platform/p8/bindings cross-tenant IDOR -> 403
            resp_bind_idor = await client.get(
                "/api/v2/platform/p8/bindings?tenant_id=tenant-api-b",
                headers={"Authorization": f"Bearer {token_a}"},
            )
            assert resp_bind_idor.status == 403

            # Unauthenticated bindings -> 401
            resp_bind_unauth = await client.get("/api/v2/platform/p8/bindings")
            assert resp_bind_unauth.status == 401

            # POST /api/v2/platform/p8/workflow (missing media_url -> 400)
            resp_wf_missing = await client.post(
                "/api/v2/platform/p8/workflow",
                headers={"Authorization": f"Bearer {token_a}"},
                json={},
            )
            assert resp_wf_missing.status == 400

            # POST /api/v2/platform/p8/workflow (IDOR -> 403)
            resp_wf_idor = await client.post(
                "/api/v2/platform/p8/workflow",
                headers={"Authorization": f"Bearer {token_a}"},
                json={
                    "media_url": "https://cdn.example.invalid/video.mp4",
                    "tenant_id": "tenant-api-b",
                },
            )
            assert resp_wf_idor.status == 403

            # POST /api/v2/platform/p8/workflow (healthy 200 with traceparent propagation)
            incoming_tp = "00-11111111111111111111111111111111-2222222222222222-01"
            resp_wf = await client.post(
                "/api/v2/platform/p8/workflow",
                headers={
                    "Authorization": f"Bearer {token_a}",
                    "traceparent": incoming_tp,
                    "tracestate": "edge=cf",
                },
                json={
                    "media_url": "https://cdn.example.invalid/live.m3u8",
                    "connections": 6,
                },
            )
            assert resp_wf.status == 200
            assert "11111111111111111111111111111111" in resp_wf.headers["traceparent"]
            wf_json = await resp_wf.json()
            assert wf_json["status"] == "completed"
            assert wf_json["cloudevent"]["type"] == PRIMARY_EVENT_TYPE
            assert wf_json["cloudevent"]["hopoverheadms"] < 25.0

            # Ensure ValueError raised on empty media_url in direct call
            with pytest.raises(ValueError, match="media_url"):
                await adapter.run_p8_workflow(oidc_token=token_a, media_url="   ")
