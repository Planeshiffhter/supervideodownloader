"""Comprehensive pytest suite for Feature R13-F35 (Self-Optimizing Autonomous Domain Agent v2)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
from typing import Any

from aiohttp.test_utils import TestClient, TestServer
import pytest

import ai.autonomous_v2 as autonomous_v2
from ai.autonomous_v2 import (
    AgentState,
    AuthorizationError,
    AutonomousAgentSQLiteStore,
    AutonomousDomainAgentV2Service,
    BASE_API_PATH,
    CLOUDEVENT_SPECVERSION,
    CLOUDEVENT_TYPE,
    CORE_PROVIDER_UNAVAILABLE,
    CircuitBreaker,
    CircuitState,
    ExecutionBudget,
    FALLBACK_SLA_MS,
    FEATURE_CATEGORY,
    FEATURE_ID,
    InvalidTransitionError,
    IsolatedSandboxController,
    PORT_LISTENER_MODULE,
    PortListenerBridge,
    ReBACAuthorizer,
    ResilientPlannerGateway,
    RunNotFoundError,
    SANDBOX_SPINUP_SLA_MS,
    SQLITE_TABLE_NAME,
    SSRFValidationError,
    SandboxCapabilityError,
    SandboxResourceLimits,
    SandboxSLAError,
    SelfOptimizingPolicyTuner,
    SignedCloudEventEmitter,
    TIER,
    ToolExecutionOutcome,
    VALID_EVENT_KINDS,
    create_app,
    validate_egress_url,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "contracts"
    / "core-unique"
    / "com.aether.r13.self_optimizing_autonomous_domain_agent_v2.v1.schema.json"
)


def _assert_conforms_to_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a CloudEvent dict against the strict draft 2020-12 JSON Schema."""
    allowed_top = set(schema["properties"].keys())
    required_top = set(schema["required"])
    assert set(event.keys()).issubset(allowed_top)
    assert required_top.issubset(set(event.keys()))

    assert event["specversion"] == schema["properties"]["specversion"]["const"]
    assert event["type"] == schema["properties"]["type"]["const"]
    assert event["datacontenttype"] == schema["properties"]["datacontenttype"]["const"]
    assert re.match(schema["properties"]["integrityhash"]["pattern"], event["integrityhash"])
    assert re.match(schema["properties"]["signature"]["pattern"], event["signature"])

    data = event["data"]
    data_schema = schema["properties"]["data"]
    allowed_data = set(data_schema["properties"].keys())
    required_data = set(data_schema["required"])
    assert set(data.keys()).issubset(allowed_data)
    assert required_data.issubset(set(data.keys()))
    assert data["event_kind"] in data_schema["properties"]["event_kind"]["enum"]
    assert data["state"] in data_schema["properties"]["state"]["enum"]
    assert data["feature_id"] == data_schema["properties"]["feature_id"]["const"]
    assert data["category"] == data_schema["properties"]["category"]["const"]
    assert data["tier"] == data_schema["properties"]["tier"]["const"]
    assert isinstance(data["step_index"], int) and data["step_index"] >= 0


def test_import_shim_registers_module_and_exports_symbols() -> None:
    expected_mod = "ai.autonomous_v2.self_optimizing_autonomous_domain_agent_v2_adapter"
    assert expected_mod in sys.modules
    assert autonomous_v2.FEATURE_ID == FEATURE_ID
    assert autonomous_v2.BASE_API_PATH == BASE_API_PATH
    assert autonomous_v2.SQLITE_TABLE_NAME == SQLITE_TABLE_NAME
    assert autonomous_v2.CLOUDEVENT_TYPE == CLOUDEVENT_TYPE


def test_ssrf_validation_allows_public_and_blocks_private_targets() -> None:
    assert validate_egress_url("https://cdn.example.com/video/master.m3u8").startswith("https://")
    assert validate_egress_url("http://93.184.216.34/stream.mp4").startswith("http://")

    blocked_urls = [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://cdn.example.com/file.mp4",
        "https://user:pass@cdn.example.com/stream.m3u8",
        "https://localhost/admin",
        "http://127.0.0.1:8080/internal",
        "http://10.0.0.5/meta",
        "http://172.16.0.10/meta",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[::1]:8000/",
        "http://[::ffff:127.0.0.1]/",
        "https:///no-host",
    ]
    for bad in blocked_urls:
        with pytest.raises(SSRFValidationError):
            validate_egress_url(bad)

    with pytest.raises(SSRFValidationError):
        validate_egress_url(
            "https://rebind.example.com/video.mp4",
            dns_resolver=lambda _host: ["10.1.2.3"],
        )

    with pytest.raises(SSRFValidationError):
        validate_egress_url(
            "https://broken.example.com/video.mp4",
            dns_resolver=lambda _host: ["not-an-ip"],
        )

    assert (
        validate_egress_url(
            "https://public.example.com/video.mp4",
            dns_resolver=lambda _host: ["93.184.216.34"],
        )
        == "https://public.example.com/video.mp4"
    )


def test_sandbox_controller_sla_capabilities_and_limits() -> None:
    controller = IsolatedSandboxController()
    handle = controller.spin_up(
        tenant_id="tenant-a",
        run_id="run-1",
        capabilities=["probe_stream", "extract_manifest"],
        egress_urls=["https://cdn.example.com/stream.m3u8"],
        limits=SandboxResourceLimits(max_memory_mb=256, max_cpu_ms=500, max_concurrency=4),
    )
    assert handle.sla_met is True
    assert handle.spinup_ms < SANDBOX_SPINUP_SLA_MS
    assert controller.active_count() == 1

    outcome = controller.execute_action(
        handle,
        tool_name="probe_stream",
        target_url="https://cdn.example.com/stream.m3u8",
    )
    assert outcome.success is True
    assert outcome.domain == "cdn.example.com"
    assert outcome.output["sandbox_id"] == handle.sandbox_id

    with pytest.raises(SandboxCapabilityError):
        controller.execute_action(
            handle,
            tool_name="plan_segments",
            target_url="https://cdn.example.com/stream.m3u8",
        )

    with pytest.raises(SandboxCapabilityError):
        controller.spin_up(
            tenant_id="tenant-a",
            run_id="run-2",
            capabilities=["shell_exec"],
            egress_urls=["https://cdn.example.com/stream.m3u8"],
        )

    with pytest.raises(SandboxCapabilityError):
        controller.spin_up(
            tenant_id="tenant-a",
            run_id="run-3",
            capabilities=[],
            egress_urls=["https://cdn.example.com/stream.m3u8"],
        )

    assert controller.tear_down(handle.sandbox_id) is True
    assert controller.active_count() == 0

    tight_controller = IsolatedSandboxController(spinup_sla_ms=0.0)
    with pytest.raises(SandboxSLAError):
        tight_controller.spin_up(
            tenant_id="tenant-a",
            run_id="run-sla",
            capabilities=["probe_stream"],
            egress_urls=["https://cdn.example.com/stream.m3u8"],
        )

    with pytest.raises(ValueError):
        SandboxResourceLimits(max_memory_mb=4)
    with pytest.raises(ValueError):
        SandboxResourceLimits(max_cpu_ms=10)
    with pytest.raises(ValueError):
        SandboxResourceLimits(max_concurrency=0)
    with pytest.raises(ValueError):
        SandboxResourceLimits(max_payload_bytes=128)


def test_policy_tuner_optimization_and_regression_rollback() -> None:
    tuner = SelfOptimizingPolicyTuner(regression_threshold=0.05, min_eval_samples=2)
    tenant = "tenant-opt"
    domain = "video.example.com"

    # Initial optimization with no outcomes retains baseline
    initial = tuner.optimize(tenant, domain)
    assert initial.policy_version == 1
    assert initial.rollback_applied is False

    # Record strong baseline outcomes
    for _ in range(3):
        tuner.record_outcome(
            tenant,
            ToolExecutionOutcome(
                tool_name="probe_stream",
                domain=domain,
                target_url="https://video.example.com/a.m3u8",
                success=True,
                latency_ms=40.0,
                throughput_mbps=90.0,
                retry_cost=0.0,
                tokens_consumed=100,
            ),
        )

    # Optimize under stable performance -> shifts throughput weight
    opt1 = tuner.optimize(tenant, domain)
    assert opt1.policy_version == 2
    assert opt1.rollback_applied is False
    weights_before_regression = opt1.weights

    # Introduce severe regression after optimization
    for _ in range(3):
        tuner.record_outcome(
            tenant,
            ToolExecutionOutcome(
                tool_name="probe_stream",
                domain=domain,
                target_url="https://video.example.com/a.m3u8",
                success=False,
                latency_ms=1200.0,
                throughput_mbps=2.0,
                retry_cost=4.0,
                tokens_consumed=100,
            ),
        )

    opt2 = tuner.optimize(tenant, domain)
    assert opt2.rollback_applied is True
    assert tuner.rollback_count(tenant, domain) == 1
    assert opt2.weights != weights_before_regression

    # Test high-latency and high-retry optimization branches
    tuner_lat = SelfOptimizingPolicyTuner()
    tuner_lat.record_outcome(
        tenant,
        ToolExecutionOutcome(
            tool_name="extract_manifest",
            domain="slow.example.com",
            target_url="https://slow.example.com/m.mpd",
            success=True,
            latency_ms=650.0,
            throughput_mbps=40.0,
            retry_cost=0.2,
            tokens_consumed=80,
        ),
    )
    lat_res = tuner_lat.optimize(tenant, "slow.example.com")
    assert "latency_weight" in lat_res.reason

    tuner_retry = SelfOptimizingPolicyTuner()
    tuner_retry.record_outcome(
        tenant,
        ToolExecutionOutcome(
            tool_name="extract_manifest",
            domain="retry.example.com",
            target_url="https://retry.example.com/m.mpd",
            success=True,
            latency_ms=80.0,
            throughput_mbps=50.0,
            retry_cost=3.0,
            tokens_consumed=80,
        ),
    )
    retry_res = tuner_retry.optimize(tenant, "retry.example.com")
    assert "retry_cost_weight" in retry_res.reason

    best, scores = tuner.select_tool(
        tenant, domain, ["probe_stream", "extract_manifest"], step_seed=1
    )
    assert best in scores
    with pytest.raises(ValueError):
        tuner.select_tool(tenant, domain, [])


def test_sqlite_store_wal_persistence_and_tenant_isolation(tmp_path: Path) -> None:
    db_file = tmp_path / "agent_f35.sqlite3"
    with AutonomousAgentSQLiteStore(str(db_file)) as store:
        # Verify WAL mode is active on file-backed DB
        conn = sqlite3.connect(str(db_file))
        try:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            assert str(mode).lower() == "wal"
        finally:
            conn.close()

        rec = {
            "run_id": "run-db-1",
            "tenant_id": "tenant-1",
            "goal": "Optimize HLS stream download",
            "state": AgentState.INIT.value,
            "graph": {"domain": "cdn.example.com"},
            "metrics": {"success_count": 0},
            "budget": ExecutionBudget().to_dict(),
            "created_at": "2026-12-18T00:00:00+00:00",
            "updated_at": "2026-12-18T00:00:00+00:00",
        }
        store.insert_run(rec)

        fetched = store.get_run("tenant-1", "run-db-1")
        assert fetched is not None
        assert fetched["goal"] == "Optimize HLS stream download"

        # Cross-tenant lookup returns None
        assert store.get_run("tenant-2", "run-db-1") is None

        # Cross-tenant update raises RunNotFoundError
        with pytest.raises(RunNotFoundError):
            store.update_run({**rec, "tenant_id": "tenant-2"})

        rec["state"] = AgentState.COMPLETE.value
        store.update_run(rec)
        listed = store.list_runs("tenant-1", state=AgentState.COMPLETE.value)
        assert len(listed) == 1
        assert listed[0]["run_id"] == "run-db-1"


def test_rebac_authorizer_tokens_and_permissions() -> None:
    authz = ReBACAuthorizer("super-secret-hmac-key-for-r13-f35")
    token = authz.issue_token(
        tenant_id="tenant-alpha", subject_id="user-1", role="agent_admin", ttl_seconds=120
    )
    ctx = authz.verify_token(token, header_tenant_id="tenant-alpha")
    assert ctx.tenant_id == "tenant-alpha"
    assert ctx.subject_id == "user-1"
    authz.authorize(ctx, "run:create")

    # Cross-tenant header mismatch -> 403
    with pytest.raises(AuthorizationError) as exc_mismatch:
        authz.verify_token(token, header_tenant_id="tenant-beta")
    assert exc_mismatch.value.status == 403
    assert exc_mismatch.value.code == "TENANT_MISMATCH"

    # Tampered signature -> 401
    with pytest.raises(AuthorizationError) as exc_tampered:
        authz.verify_token(token[:-4] + "0000")
    assert exc_tampered.value.status == 401

    # Expired token -> 401
    expired = authz.issue_token(
        tenant_id="tenant-alpha", subject_id="user-1", role="agent_viewer", ttl_seconds=-10
    )
    with pytest.raises(AuthorizationError) as exc_expired:
        authz.verify_token(expired)
    assert exc_expired.value.status == 401
    assert exc_expired.value.code == "TOKEN_EXPIRED"

    # Viewer lacks run:create -> 403
    viewer_tok = authz.issue_token(
        tenant_id="tenant-alpha", subject_id="viewer-1", role="agent_viewer"
    )
    viewer_ctx = authz.verify_token(viewer_tok)
    with pytest.raises(AuthorizationError) as exc_perm:
        authz.authorize(viewer_ctx, "run:create")
    assert exc_perm.value.status == 403


async def test_state_graph_execution_budget_bounds_and_cycle_detection() -> None:
    service = AutonomousDomainAgentV2Service()
    try:
        tok = service.authorizer.issue_token(
            tenant_id="tenant-1", subject_id="op-1", role="agent_operator"
        )
        auth = service.authorizer.verify_token(tok)

        # Full bounded auto execution
        completed = await service.create_run(
            auth,
            goal="Extract and optimize DASH stream",
            target_urls=["https://media.example.com/live/manifest.mpd"],
            auto_execute=True,
        )
        assert completed["state"] == AgentState.COMPLETE.value
        assert len(completed["graph"]["executed_steps"]) == 3
        transition_states = [t["to"] for t in completed["graph"]["transitions"]]
        assert "PLAN" in transition_states
        assert "ACT" in transition_states
        assert "OBSERVE" in transition_states
        assert "REFLECT" in transition_states
        assert "OPTIMIZE" in transition_states
        assert transition_states[-1] == "COMPLETE"

        # Budget exhaustion via max_steps=1
        bounded = await service.create_run(
            auth,
            goal="Strict step budget test",
            target_urls=["https://media.example.com/a.m3u8"],
            budget=ExecutionBudget(max_steps=1, max_wall_ms=10000.0, max_tokens=4096),
            auto_execute=True,
        )
        assert bounded["state"] == AgentState.BUDGET_EXHAUSTED.value
        assert bounded["graph"]["error_code"] == "MAX_STEPS_REACHED"

        # Budget exhaustion via max_tokens=64
        token_bounded = await service.create_run(
            auth,
            goal="Strict token budget test",
            target_urls=["https://media.example.com/b.m3u8"],
            budget=ExecutionBudget(max_steps=8, max_wall_ms=10000.0, max_tokens=64),
            auto_execute=True,
        )
        assert token_bounded["state"] == AgentState.BUDGET_EXHAUSTED.value
        assert token_bounded["graph"]["error_code"] == "MAX_TOKENS_REACHED"

        # Cycle detection via forced repeated action
        cycle_run = await service.create_run(
            auth,
            goal="Cycle detection drill",
            target_urls=["https://media.example.com/loop.m3u8"],
            auto_execute=False,
        )
        repeated = {
            "tool_name": "probe_stream",
            "target_url": "https://media.example.com/loop.m3u8",
        }
        r1 = await service.step_run(auth, cycle_run["run_id"], forced_action=repeated)
        assert r1["state"] == AgentState.PLAN.value
        r2 = await service.step_run(auth, cycle_run["run_id"], forced_action=repeated)
        assert r2["state"] == AgentState.PLAN.value
        r3 = await service.step_run(auth, cycle_run["run_id"], forced_action=repeated)
        assert r3["state"] == AgentState.FAILED.value
        assert r3["graph"]["error_code"] == "CYCLE_DETECTED"

        # Invalid transition on terminal run
        with pytest.raises(InvalidTransitionError):
            service.cancel_run(auth, cycle_run["run_id"])
    finally:
        service.close()


async def test_circuit_breaker_and_sub_500ms_deterministic_fallback_drill() -> None:
    r38_calls = 0

    async def failing_r38(_tid: str, _goal: str, _urls: list[str]) -> list[dict[str, Any]]:
        nonlocal r38_calls
        r38_calls += 1
        raise RuntimeError("R38 upstream timeout")

    breaker = CircuitBreaker(
        provider_name="R38",
        failure_threshold=2,
        recovery_timeout_s=0.05,
        max_retries=2,
        base_backoff_ms=1.0,
    )
    gateway = ResilientPlannerGateway(
        ai_router_provider=failing_r38,
        r38_breaker=breaker,
    )
    service = AutonomousDomainAgentV2Service(planner_gateway=gateway)
    try:
        tok = service.authorizer.issue_token(
            tenant_id="tenant-resilience", subject_id="sre-1", role="agent_admin"
        )
        auth = service.authorizer.verify_token(tok)

        t0 = time.perf_counter()
        run = await service.create_run(
            auth,
            goal="Fallback resilience test for R38 outage",
            target_urls=["https://cdn.example.com/vod/index.m3u8"],
            auto_execute=True,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert run["state"] == AgentState.COMPLETE.value
        assert run["graph"]["degraded_mode"] is True
        assert run["metrics"]["fallback_latency_ms"] < FALLBACK_SLA_MS
        assert elapsed_ms < FALLBACK_SLA_MS
        assert breaker.state == CircuitState.OPEN
        assert r38_calls == 2

        envelope = run["graph"]["error_envelope"]
        assert envelope is not None
        assert envelope["error"]["code"] == CORE_PROVIDER_UNAVAILABLE
        assert envelope["error"]["provider"] == "R38"
        assert envelope["error"]["degraded_mode"] is True

        events = service.get_events(auth, run_id=run["run_id"])
        fallback_events = [e for e in events if e["data"]["event_kind"] == "fallback_triggered"]
        assert len(fallback_events) == 1
        assert fallback_events[0]["data"]["error_code"] == CORE_PROVIDER_UNAVAILABLE

        # Verify HALF_OPEN transition after recovery timeout
        await asyncio.sleep(0.06)
        assert breaker.state == CircuitState.HALF_OPEN
    finally:
        service.close()

    # Also test R11 collaborative state outage fallback
    async def failing_r11(_tid: str, _goal: str) -> dict[str, Any]:
        raise RuntimeError("R11 state bus unreachable")

    r11_gateway = ResilientPlannerGateway(collab_state_provider=failing_r11)
    decision = await r11_gateway.generate_plan(
        tenant_id="tenant-resilience",
        goal="R11 outage drill",
        target_urls=["https://cdn.example.com/a.mp4"],
        capabilities=["probe_stream", "extract_manifest"],
        correlation_id="corr-r11",
    )
    assert decision.degraded is True
    assert decision.provider == "R11"
    assert decision.fallback_latency_ms < FALLBACK_SLA_MS
    assert decision.error_envelope is not None
    assert decision.error_envelope["error"]["code"] == CORE_PROVIDER_UNAVAILABLE


async def test_cloudevents_schema_conformance_and_signatures() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    emitter = SignedCloudEventEmitter("event-signing-secret-r13-f35-key")

    for kind in sorted(VALID_EVENT_KINDS):
        event = emitter.emit(
            event_kind=kind,
            run_id="run-evt-1",
            tenant_id="tenant-evt",
            state=AgentState.PLAN,
            step_index=1,
            correlation_id="corr-evt-1",
            extra_data={
                "domain": "cdn.example.com",
                "tool_name": "probe_stream",
                "policy_version": 2,
                "rollback_applied": False,
                "degraded": kind == "fallback_triggered",
            },
        )
        _assert_conforms_to_schema(event, schema)
        assert emitter.verify_event(event) is True

        # Tampered data must fail integrity/signature verification
        tampered = json.loads(json.dumps(event))
        tampered["data"]["step_index"] = 999
        assert emitter.verify_event(tampered) is False


async def test_port_listener_bridge_metadata_and_stream_handler() -> None:
    service = AutonomousDomainAgentV2Service()
    try:
        tok = service.authorizer.issue_token(
            tenant_id="tenant-port", subject_id="desktop-1", role="agent_admin"
        )
        auth = service.authorizer.verify_token(tok)
        bridge = PortListenerBridge(port=14370, status="listening")
        meta = bridge.metadata()
        assert meta["module"] == PORT_LISTENER_MODULE
        assert meta["qt_runtime_required"] is False
        assert meta["port"] == 14370

        handler = bridge.create_stream_handler(service, auth=auth)
        server = await asyncio.start_server(handler, host="127.0.0.1", port=0)
        sock_port = server.sockets[0].getsockname()[1]
        try:
            for payload, expected_ok in [
                (b'{"action":"health"}\n', True),
                (b'{"action":"list_runs"}\n', True),
                (b'{"action":"unknown"}\n', False),
                (b"not-json\n", False),
            ]:
                reader, writer = await asyncio.open_connection("127.0.0.1", sock_port)
                try:
                    writer.write(payload)
                    await writer.drain()
                    resp_line = await reader.readline()
                    resp = json.loads(resp_line.decode("utf-8"))
                    assert resp["ok"] is expected_ok
                finally:
                    writer.close()
                    await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
    finally:
        service.close()


async def test_aiohttp_rest_api_routes_and_tenant_isolation() -> None:
    service = AutonomousDomainAgentV2Service()
    app = create_app(service, close_service_on_cleanup=True)

    token_a = service.authorizer.issue_token(
        tenant_id="tenant-a", subject_id="admin-a", role="agent_admin"
    )
    token_b = service.authorizer.issue_token(
        tenant_id="tenant-b", subject_id="admin-b", role="agent_admin"
    )
    viewer_a = service.authorizer.issue_token(
        tenant_id="tenant-a", subject_id="viewer-a", role="agent_viewer"
    )
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Tenant-Id": "tenant-a"}
    headers_b = {"Authorization": f"Bearer {token_b}", "X-Tenant-Id": "tenant-b"}
    headers_viewer = {"Authorization": f"Bearer {viewer_a}", "X-Tenant-Id": "tenant-a"}

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    async with TestClient(TestServer(app)) as client:
        # Health GET and HEAD
        resp_health = await client.get(f"{BASE_API_PATH}/health")
        assert resp_health.status == 200
        health_body = await resp_health.json()
        assert health_body["feature_id"] == FEATURE_ID
        assert health_body["category"] == FEATURE_CATEGORY
        assert health_body["tier"] == TIER

        resp_head = await client.head(f"{BASE_API_PATH}/health")
        assert resp_head.status == 200

        # Unauthorized without Bearer
        resp_unauth = await client.get(f"{BASE_API_PATH}/runs")
        assert resp_unauth.status == 401

        # Cross-tenant header mismatch -> 403
        resp_mismatch = await client.get(
            f"{BASE_API_PATH}/runs",
            headers={"Authorization": f"Bearer {token_a}", "X-Tenant-Id": "tenant-b"},
        )
        assert resp_mismatch.status == 403

        # Viewer denied creating a run -> 403
        resp_viewer_create = await client.post(
            f"{BASE_API_PATH}/runs",
            headers=headers_viewer,
            json={
                "goal": "Denied create",
                "target_urls": ["https://cdn.example.com/v.mp4"],
            },
        )
        assert resp_viewer_create.status == 403

        # SSRF blocked on create -> 400
        resp_ssrf = await client.post(
            f"{BASE_API_PATH}/runs",
            headers=headers_a,
            json={
                "goal": "SSRF attempt",
                "target_urls": ["http://169.254.169.254/latest/meta-data/"],
            },
        )
        assert resp_ssrf.status == 400
        assert (await resp_ssrf.json())["error"]["code"] == "SSRF_EGRESS_BLOCKED"

        # Create manual-step run for tenant-a
        resp_create = await client.post(
            f"{BASE_API_PATH}/runs",
            headers=headers_a,
            json={
                "goal": "Manual stepped HLS optimization",
                "target_urls": ["https://cdn.example.com/hls/master.m3u8"],
                "auto_execute": False,
            },
        )
        assert resp_create.status == 201
        created = await resp_create.json()
        run_id = created["run_id"]
        assert created["state"] == AgentState.INIT.value

        # Tenant B cannot read Tenant A's run (IDOR -> 404)
        resp_idor = await client.get(f"{BASE_API_PATH}/runs/{run_id}", headers=headers_b)
        assert resp_idor.status == 404

        # Step, optimize, pause, resume, cancel
        resp_step = await client.post(
            f"{BASE_API_PATH}/runs/{run_id}/step", headers=headers_a
        )
        assert resp_step.status == 200
        assert (await resp_step.json())["budget"]["steps_used"] == 1

        resp_opt = await client.post(
            f"{BASE_API_PATH}/runs/{run_id}/optimize", headers=headers_a
        )
        assert resp_opt.status == 200
        assert (await resp_opt.json())["policy_version"] >= 2

        resp_pause = await client.post(
            f"{BASE_API_PATH}/runs/{run_id}/pause", headers=headers_a
        )
        assert resp_pause.status == 200
        assert (await resp_pause.json())["state"] == AgentState.PAUSED.value

        # Stepping while paused returns 409
        resp_step_paused = await client.post(
            f"{BASE_API_PATH}/runs/{run_id}/step", headers=headers_a
        )
        assert resp_step_paused.status == 409

        resp_resume = await client.post(
            f"{BASE_API_PATH}/runs/{run_id}/resume", headers=headers_a
        )
        assert resp_resume.status == 200
        assert (await resp_resume.json())["state"] == AgentState.PLAN.value

        resp_cancel = await client.post(
            f"{BASE_API_PATH}/runs/{run_id}/cancel", headers=headers_a
        )
        assert resp_cancel.status == 200
        assert (await resp_cancel.json())["state"] == AgentState.CANCELLED.value

        # List runs, metrics, and CloudEvents feed
        resp_list = await client.get(f"{BASE_API_PATH}/runs", headers=headers_a)
        assert resp_list.status == 200
        assert (await resp_list.json())["count"] == 1

        resp_metrics = await client.get(f"{BASE_API_PATH}/metrics", headers=headers_a)
        assert resp_metrics.status == 200
        metrics_body = await resp_metrics.json()
        assert metrics_body["total_runs"] == 1
        assert metrics_body["runs_by_state"][AgentState.CANCELLED.value] == 1

        resp_events = await client.get(
            f"{BASE_API_PATH}/events?run_id={run_id}", headers=headers_a
        )
        assert resp_events.status == 200
        events_body = await resp_events.json()
        assert events_body["count"] >= 4
        for evt in events_body["events"]:
            _assert_conforms_to_schema(evt, schema)
            assert service.event_emitter.verify_event(evt) is True
