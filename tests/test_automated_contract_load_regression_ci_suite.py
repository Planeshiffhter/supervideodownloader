"""Comprehensive tests for Feature R13-F15: Automated Contract, Load & Regression CI Suite."""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from tests.ci_suite import (
    API_BASE_PATH,
    CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    CIRCUIT_BREAKER_RECOVERY_SECONDS,
    CLOUDEVENT_TYPE,
    CONTRACT_OWNER,
    CONTRACT_SCHEMA_VERSION,
    CONTRACT_TIER,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    OTEL_RING_BUFFER_CAPACITY,
    OWNERSHIP_MODEL,
    SQLITE_TABLE_NAME,
    ZEDTOKEN_CACHE_TTL_SECONDS,
    AuthorizationError,
    AutomatedCISuiteService,
    CIQualitySnapshotStore,
    CISuiteRunRequest,
    CircuitBreaker,
    FeatureFlags,
    HermeticFixtureRunner,
    HermeticFixtureSandbox,
    IDORProbe,
    IDORProbeResponse,
    LoadGateThresholds,
    LoadRegressionGateEvaluator,
    OTelRingBufferEmitter,
    OTelSpan,
    Principal,
    PropertyBasedIDORFuzzer,
    ProviderUnavailableError,
    RemoteCIDispatcher,
    SSRFValidationError,
    SchemaDriftDetector,
    StandaloneRBACEvaluator,
    create_ci_suite_app,
    validate_remote_url,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "core-unique"
    / "com.aether.r13.automated_contract_load_regression_ci_suite.v1.schema.json"
)


def _headers(
    *,
    tenant_id: str = "tenant-alpha",
    subject: str = "ci-bot",
    roles: str = "ci_runner",
    zed_token: str = "zed-token-alpha-1",
    idempotency_key: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": tenant_id,
        "X-Subject": subject,
        "X-Roles": roles,
        "X-Zed-Token": zed_token,
    }
    if idempotency_key is not None:
        hdrs["Idempotency-Key"] = idempotency_key
    if correlation_id is not None:
        hdrs["X-Correlation-Id"] = correlation_id
    return hdrs


async def _noop_sleep(_seconds: float) -> None:
    return None


def _public_dns_resolver(hostname: str) -> list[str]:
    if hostname == "private.example.test":
        return ["10.0.0.42"]
    if hostname == "empty.example.test":
        return []
    if hostname == "invalid-ip.example.test":
        return ["not-an-ip"]
    return ["93.184.216.34"]


# ---------------------------------------------------------------------------
# 1. Core-Unique CloudEvent JSON Schema Validation
# ---------------------------------------------------------------------------


def test_core_unique_schema_contract_metadata_and_structure() -> None:
    assert SCHEMA_PATH.exists(), f"Missing schema file: {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    contract_meta = schema["x-aether-contract"]
    assert contract_meta["feature_id"] == FEATURE_ID
    assert contract_meta["owner"] == CONTRACT_OWNER
    assert contract_meta["ownership_model"] == OWNERSHIP_MODEL
    assert contract_meta["tier"] == CONTRACT_TIER
    assert contract_meta["contract_version"] == CONTRACT_SCHEMA_VERSION
    assert contract_meta["ses_profile"] == "SES-5"

    props = schema["properties"]
    assert props["specversion"]["const"] == "1.0"
    assert props["source"]["const"] == API_BASE_PATH
    assert props["type"]["const"] == CLOUDEVENT_TYPE
    assert props["datacontenttype"]["const"] == "application/json"

    for required_key in (
        "specversion",
        "id",
        "source",
        "type",
        "time",
        "datacontenttype",
        "subject",
        "tenantid",
        "correlationid",
        "data",
    ):
        assert required_key in schema["required"]


@pytest.mark.asyncio
async def test_emitted_cloudevent_matches_core_unique_schema(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = CIQualitySnapshotStore(tmp_path / "ci.sqlite3")
    service = AutomatedCISuiteService(store=store)
    principal = Principal(
        subject="runner-1",
        tenant_id="tenant-alpha",
        roles=("ci_runner",),
        zed_token="zed-1",
    )

    outcome = await service.execute_run(
        principal=principal,
        idempotency_key="idem-schema-check",
        request=CISuiteRunRequest(suite_name="nightly-core-unique"),
        correlation_id="corr-schema-1",
    )
    event = outcome.cloudevent

    for field_name in schema["required"]:
        assert field_name in event
    assert set(event.keys()).issubset(set(schema["properties"].keys()))
    assert event["specversion"] == "1.0"
    assert event["source"] == API_BASE_PATH
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["tenantid"] == "tenant-alpha"
    assert event["correlationid"] == "corr-schema-1"

    data_schema = schema["properties"]["data"]
    data = event["data"]
    for field_name in data_schema["required"]:
        assert field_name in data
    assert set(data.keys()).issubset(set(data_schema["properties"].keys()))
    assert data["status"] in data_schema["properties"]["status"]["enum"]
    assert re.fullmatch(r"[a-f0-9]{64}", data["audit_checksum"]) is not None


# ---------------------------------------------------------------------------
# 2. Hermetic Fixture Runner & Sandbox Lifecycle
# ---------------------------------------------------------------------------


def test_hermetic_fixture_runner_isolation_and_deterministic_teardown(tmp_path: Path) -> None:
    runner = HermeticFixtureRunner(base_dir=tmp_path)
    report = runner.run("run-hermetic-01", seed_records=4)

    assert report.tables_seeded == 1
    assert report.files_created == 4
    assert report.checksum_verified is True
    assert report.teardown_verified is True
    assert report.duration_ms >= 0.0
    assert not Path(report.sandbox_path).exists()


def test_hermetic_fixture_sandbox_context_manager_and_uninitialized_guards(tmp_path: Path) -> None:
    uninit = HermeticFixtureSandbox("uninit", base_dir=tmp_path)
    with pytest.raises(RuntimeError):
        _ = uninit.root
    with pytest.raises(RuntimeError):
        _ = uninit.db_path

    with HermeticFixtureSandbox("ctx-01", base_dir=tmp_path) as sandbox:
        assert sandbox.root.exists()
        assert sandbox.db_path.exists()
        with contextlib.closing(sqlite3.connect(sandbox.db_path)) as conn:
            count = conn.execute("SELECT COUNT(*) FROM fixture_downloads").fetchone()[0]
        assert count == 3
        saved_root = sandbox.root

    assert not saved_root.exists()


# ---------------------------------------------------------------------------
# 3. Property-Based IDOR Fuzzer
# ---------------------------------------------------------------------------


def test_property_based_idor_fuzzer_deterministic_and_hardened() -> None:
    fuzzer = PropertyBasedIDORFuzzer()
    probes_a = fuzzer.generate_probes(seed=2026, count=15)
    probes_b = fuzzer.generate_probes(seed=2026, count=15)
    assert probes_a == probes_b

    categories = {p.category for p in probes_a}
    assert categories == {
        "cross_tenant_resource_id",
        "header_spoofing",
        "path_parameter_tampering",
    }

    report = fuzzer.run(seed=2026, count=15)
    assert report.passed is True
    assert report.total_probes == 15
    assert report.passed_probes == 15
    assert report.failed_probes == 0
    assert report.denial_rate == 1.0
    assert report.existence_leak_count == 0


def test_property_based_idor_fuzzer_detects_200_and_existence_leakage() -> None:
    fuzzer = PropertyBasedIDORFuzzer()

    def vulnerable_executor(probe: IDORProbe) -> IDORProbeResponse:
        if probe.category == "cross_tenant_resource_id":
            return IDORProbeResponse(status_code=200, body_text=f'{{"secret":"{probe.victim_secret_marker}"}}')
        if probe.category == "header_spoofing":
            return IDORProbeResponse(
                status_code=404,
                body_text=f'{{"error":"Resource {probe.target_resource_id} belongs to another tenant"}}',
            )
        return IDORProbeResponse(status_code=403, body_text='{"error":"forbidden"}')

    report = fuzzer.run(seed=77, count=9, executor=vulnerable_executor)
    assert report.passed is False
    assert report.passed_probes == 3
    assert report.failed_probes == 6
    assert report.existence_leak_count == 6
    assert len(report.failures) == 6
    assert any(f.reason == "existence_leakage_detected" for f in report.failures)
    assert any(f.reason == "expected_403_or_404_got_200" for f in report.failures)


# ---------------------------------------------------------------------------
# 4. Pact / OpenAPI Schema Drift Detector
# ---------------------------------------------------------------------------


def test_schema_drift_detector_classifies_breaking_vs_additive_changes() -> None:
    detector = SchemaDriftDetector()

    baseline: dict[str, Any] = {
        "paths": {
            "/v2/jobs": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id", "state"],
                                        "properties": {
                                            "id": {"type": "string"},
                                            "state": {
                                                "type": "string",
                                                "enum": ["queued", "running", "done"],
                                            },
                                            "tags": {
                                                "type": "array",
                                                "items": {"type": "string"},
                                            },
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
                "delete": {},
            },
            "/v2/legacy": {"get": {}},
        }
    }

    additive_candidate: dict[str, Any] = {
        "paths": {
            "/v2/jobs": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id", "state"],
                                        "properties": {
                                            "id": {"type": "string"},
                                            "state": {
                                                "type": "string",
                                                "enum": ["queued", "running", "done", "paused"],
                                            },
                                            "tags": {
                                                "type": "array",
                                                "items": {"type": "string"},
                                            },
                                            "priority": {"type": "integer"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
                "delete": {},
                "post": {},
            },
            "/v2/legacy": {"get": {}},
            "/v2/metrics": {"get": {}},
        }
    }

    additive_report = detector.compare(baseline, additive_candidate)
    assert additive_report.passed is True
    assert additive_report.breaking_count == 0
    assert additive_report.non_breaking_count >= 4
    additive_types = {f.change_type for f in additive_report.findings}
    assert {"added_endpoint", "added_optional_field", "widened_enum"}.issubset(additive_types)

    breaking_candidate: dict[str, Any] = {
        "paths": {
            "/v2/jobs": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id", "owner"],
                                        "properties": {
                                            "id": {"type": "integer"},
                                            "state": {
                                                "type": "string",
                                                "enum": ["queued", "running"],
                                            },
                                            "owner": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
            }
        }
    }

    breaking_report = detector.compare(baseline, breaking_candidate)
    assert breaking_report.passed is False
    assert breaking_report.breaking_count >= 6
    breaking_types = {f.change_type for f in breaking_report.findings if f.severity == "breaking"}
    assert {
        "removed_endpoint",
        "removed_required_field",
        "added_required_field",
        "narrowed_enum",
        "type_mismatch",
        "removed_property",
    }.issubset(breaking_types)


# ---------------------------------------------------------------------------
# 5. Load & Regression Gate Evaluator
# ---------------------------------------------------------------------------


def test_load_regression_gate_evaluator_pass_and_fail_thresholds() -> None:
    evaluator = LoadRegressionGateEvaluator()
    fast_samples = [10.0, 15.0, 20.0, 25.0, 30.0, 35.0, 40.0, 45.0, 50.0, 60.0]

    passing = evaluator.evaluate(
        fast_samples,
        elapsed_seconds=0.1,
        failed_requests=0,
        thresholds=LoadGateThresholds(
            max_p50_ms=50.0,
            max_p95_ms=80.0,
            max_p99_ms=100.0,
            min_throughput_rps=50.0,
            baseline_p95_ms=55.0,
            max_regression_pct=15.0,
        ),
    )
    assert passing.passed is True
    assert passing.sample_count == 10
    assert passing.p50_ms == 32.5
    assert passing.p95_ms == 55.5
    assert passing.p99_ms == 59.1
    assert passing.throughput_rps == 100.0
    assert passing.regression_pct is not None and passing.regression_pct < 15.0
    assert passing.violations == ()

    slow_samples = [120.0, 140.0, 160.0, 200.0, 310.0, 420.0, 520.0, 610.0, 720.0, 900.0]
    failing = evaluator.evaluate(
        slow_samples,
        elapsed_seconds=1.0,
        failed_requests=2,
        thresholds=LoadGateThresholds(
            max_p50_ms=100.0,
            max_p95_ms=250.0,
            max_p99_ms=500.0,
            min_throughput_rps=50.0,
            max_error_rate=0.05,
            baseline_p95_ms=200.0,
            max_regression_pct=10.0,
        ),
    )
    assert failing.passed is False
    assert any(v.startswith("p50_exceeded") for v in failing.violations)
    assert any(v.startswith("p95_exceeded") for v in failing.violations)
    assert any(v.startswith("p99_exceeded") for v in failing.violations)
    assert any(v.startswith("throughput_below_sla") for v in failing.violations)
    assert any(v.startswith("error_rate_exceeded") for v in failing.violations)
    assert any(v.startswith("p95_regression_exceeded") for v in failing.violations)

    empty = evaluator.evaluate([], elapsed_seconds=0.1)
    assert empty.passed is False
    assert "no_latency_samples" in empty.violations


# ---------------------------------------------------------------------------
# 6. SSRF Protection ([SES-1])
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "https://user:pass@example.com/hook",
        "http://localhost:8080/hook",
        "http://127.0.0.1/hook",
        "http://[::1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.1.2.3/internal",
        "http://192.168.1.10/hook",
        "http://172.16.0.5/hook",
        "https://service.corp.internal/hook",
        "https://printer.local/hook",
        "https://private.example.test/hook",
        "https://empty.example.test/hook",
        "https://invalid-ip.example.test/hook",
    ],
)
def test_ssrf_blocks_disallowed_targets(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_remote_url(bad_url, resolver=_public_dns_resolver)


def test_ssrf_allows_public_ip_and_public_hostname() -> None:
    assert validate_remote_url("https://93.184.216.34/ci-hook") == "https://93.184.216.34/ci-hook"
    assert (
        validate_remote_url("https://ci.example.com/webhook", resolver=_public_dns_resolver)
        == "https://ci.example.com/webhook"
    )


# ---------------------------------------------------------------------------
# 7. Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes ([SES-1])
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    verifier_calls = [0]

    def clock() -> float:
        return now[0]

    def verifier(principal: Principal, action: str, resource_tenant_id: str) -> bool:
        verifier_calls[0] += 1
        if principal.subject == "boom":
            raise RuntimeError("policy backend unreachable")
        return "ci_runner" in principal.roles or (action == "ci:read" and "viewer" in principal.roles)

    rbac = StandaloneRBACEvaluator(
        cache_ttl_seconds=ZEDTOKEN_CACHE_TTL_SECONDS,
        clock=clock,
        policy_verifier=verifier,
    )

    viewer = Principal(subject="v1", tenant_id="t1", roles=("viewer",), zed_token="zed-v1")
    d1 = rbac.authorize(viewer, "ci:read", "t1")
    assert d1.allowed is True
    assert d1.cached is False
    assert verifier_calls[0] == 1

    # Within 60s -> cached read hit
    now[0] += 30.0
    d2 = rbac.authorize(viewer, "ci:read", "t1")
    assert d2.allowed is True
    assert d2.cached is True
    assert verifier_calls[0] == 1

    # Past 60s -> cache expired, re-evaluated
    now[0] += 31.0
    d3 = rbac.authorize(viewer, "ci:read", "t1")
    assert d3.allowed is True
    assert d3.cached is False
    assert verifier_calls[0] == 2

    # Viewer denied on write (never cached)
    w_denied = rbac.authorize(viewer, "ci:write", "t1")
    assert w_denied.allowed is False
    assert w_denied.cached is False

    # Missing ZedToken fails closed
    no_tok = Principal(subject="r1", tenant_id="t1", roles=("admin",), zed_token="")
    with pytest.raises(AuthorizationError):
        rbac.require(no_tok, "ci:write", "t1")

    # Verifier exception fails closed on write
    boom = Principal(subject="boom", tenant_id="t1", roles=("admin",), zed_token="zed-boom")
    w_boom = rbac.authorize(boom, "ci:write", "t1")
    assert w_boom.allowed is False
    assert w_boom.reason == "fail_closed_verifier_error"

    # Cross-tenant denied
    cross = rbac.authorize(viewer, "ci:read", "t2")
    assert cross.allowed is False
    assert cross.reason == "cross_tenant_denied"


# ---------------------------------------------------------------------------
# 8. Circuit Breaker (5 fails / 30s), Jittered Retries, & <500ms Fallback ([SES-2])
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_circuit_breaker_and_jittered_retries_on_429_and_5xx() -> None:
    now = [500.0]
    breaker = CircuitBreaker(
        failure_threshold=CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout_seconds=CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock=lambda: now[0],
    )

    attempts_seen = [0]

    async def flaky_transport(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        attempts_seen[0] += 1
        if attempts_seen[0] == 1:
            return 429, {"error": "rate_limited"}
        if attempts_seen[0] == 2:
            return 503, {"error": "upstream_unavailable"}
        return 200, {"accepted": True}

    dispatcher = RemoteCIDispatcher(
        circuit_breaker=breaker,
        transport=flaky_transport,
        resolver=_public_dns_resolver,
        sleep_fn=_noop_sleep,
    )
    res_ok = await dispatcher.dispatch(
        "https://ci.example.com/webhook",
        {"run_id": "r1"},
        correlation_id="corr-retry-ok",
    )
    assert res_ok.ok is True
    assert res_ok.attempts == 3
    assert breaker.state == "closed"

    # Trigger 5 consecutive failed dispatches to open the circuit breaker
    async def always_503(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 503, {"error": "down"}

    failing_dispatcher = RemoteCIDispatcher(
        circuit_breaker=breaker,
        transport=always_503,
        resolver=_public_dns_resolver,
        sleep_fn=_noop_sleep,
    )
    for idx in range(CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        res = await failing_dispatcher.dispatch(
            "https://ci.example.com/webhook",
            {"run_id": f"fail-{idx}"},
            correlation_id=f"corr-fail-{idx}",
        )
        assert res.ok is False
        assert res.attempts == 4  # 1 initial + 3 retries
        assert res.error_envelope is not None
        assert res.error_envelope.code == "CORE_PROVIDER_UNAVAILABLE"
        assert res.error_envelope.retryable is True

    assert breaker.state == "open"

    # Immediate call while open returns 0 attempts and circuit_breaker_open
    short_circuit = await failing_dispatcher.dispatch(
        "https://ci.example.com/webhook",
        {"run_id": "blocked"},
        correlation_id="corr-open",
    )
    assert short_circuit.ok is False
    assert short_circuit.attempts == 0
    assert short_circuit.error_envelope is not None
    assert short_circuit.error_envelope.details["reason"] == "circuit_breaker_open"

    # Advance 30s -> half_open -> probe succeeds -> closed
    now[0] += CIRCUIT_BREAKER_RECOVERY_SECONDS + 0.1
    assert breaker.state == "half_open"

    async def healthy_transport(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 200, {"recovered": True}

    recovery_dispatcher = RemoteCIDispatcher(
        circuit_breaker=breaker,
        transport=healthy_transport,
        resolver=_public_dns_resolver,
        sleep_fn=_noop_sleep,
    )
    recovered = await recovery_dispatcher.dispatch(
        "https://ci.example.com/webhook",
        {"run_id": "recover"},
        correlation_id="corr-recover",
    )
    assert recovered.ok is True
    assert breaker.state == "closed"


# ---------------------------------------------------------------------------
# 9. OTel 1000-Event Ring Buffer & Static Feature Flags ([SES-3])
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_evicts_oldest_at_1000_events() -> None:
    with pytest.raises(ValueError):
        OTelRingBufferEmitter(capacity=0)

    emitter = OTelRingBufferEmitter(capacity=OTEL_RING_BUFFER_CAPACITY)
    for idx in range(OTEL_RING_BUFFER_CAPACITY + 50):
        emitter.emit(
            OTelSpan(
                trace_id=f"trace-{idx}",
                span_id=f"span-{idx}",
                name=f"op-{idx}",
                start_time="2026-01-01T00:00:00+00:00",
                end_time="2026-01-01T00:00:00+00:00",
                duration_ms=0.5,
                status="OK",
                attributes={"idx": idx},
            )
        )

    assert emitter.count == OTEL_RING_BUFFER_CAPACITY
    snaps = emitter.snapshot()
    assert snaps[0].attributes["idx"] == 50
    assert snaps[-1].attributes["idx"] == OTEL_RING_BUFFER_CAPACITY + 49

    with pytest.raises(RuntimeError):
        with emitter.record_span("failing.op"):
            raise RuntimeError("boom")
    assert emitter.snapshot()[-1].status == "ERROR"
    assert emitter.snapshot()[-1].attributes["error.type"] == "RuntimeError"

    emitter.clear()
    assert emitter.count == 0


# ---------------------------------------------------------------------------
# 10. Full aiohttp REST + SSE Integration Tests (SQLite, Idempotency, IDOR 404, Fallback)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rest_idempotency_201_200_409_tenant_isolation_idor_404_and_sse(tmp_path: Path) -> None:
    db_path = tmp_path / "snapshots.sqlite3"
    store = CIQualitySnapshotStore(db_path)
    service = AutomatedCISuiteService(store=store)
    app = create_ci_suite_app(service)

    # Verify SQLite table schema & UNIQUE(tenant_id, idempotency_key)
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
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

    async with TestClient(TestServer(app)) as client:
        # Health check
        health_resp = await client.get(f"{API_BASE_PATH}/health")
        assert health_resp.status == 200
        health_json = await health_resp.json()
        assert health_json["feature_id"] == FEATURE_ID
        assert health_json["cloudevent_type"] == CLOUDEVENT_TYPE

        body = {
            "suite_name": "pr-gate-v1",
            "idor_seed": 99,
            "idor_probe_count": 12,
        }

        # 201 Created
        create_resp = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-001"),
            json=body,
        )
        assert create_resp.status == 201
        created_data = await create_resp.json()
        run_id = created_data["snapshot"]["id"]
        assert created_data["snapshot"]["status"] == "passed"
        assert created_data["cloudevent"]["type"] == CLOUDEVENT_TYPE

        # 200 Idempotent Replay
        replay_resp = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-001"),
            json=body,
        )
        assert replay_resp.status == 200
        replay_data = await replay_resp.json()
        assert replay_data["snapshot"]["id"] == run_id

        # 409 Conflict on different payload with same Idempotency-Key
        conflict_resp = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(tenant_id="tenant-alpha", idempotency_key="idem-001"),
            json={**body, "suite_name": "different-suite"},
        )
        assert conflict_resp.status == 409

        # Same tenant GET -> 200
        get_own = await client.get(
            f"{API_BASE_PATH}/runs/{run_id}",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert get_own.status == 200

        # Cross-tenant IDOR GET -> 404 (no existence leakage)
        get_idor = await client.get(
            f"{API_BASE_PATH}/runs/{run_id}",
            headers=_headers(tenant_id="tenant-beta", roles="admin", zed_token="zed-beta"),
        )
        assert get_idor.status == 404
        idor_text = await get_idor.text()
        assert "tenant-alpha" not in idor_text
        assert run_id not in idor_text

        # Cross-tenant LIST returns empty for tenant-beta
        list_beta = await client.get(
            f"{API_BASE_PATH}/runs",
            headers=_headers(tenant_id="tenant-beta", roles="viewer", zed_token="zed-beta"),
        )
        assert list_beta.status == 200
        assert (await list_beta.json())["items"] == []

        # Viewer denied on POST -> 403
        viewer_write = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer", idempotency_key="idem-viewer"),
            json=body,
        )
        assert viewer_write.status == 403

        # SSE progress stream -> 200 text/event-stream
        sse_resp = await client.get(
            f"{API_BASE_PATH}/runs/{run_id}/stream",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_body = await sse_resp.text()
        assert "event: stage_started" in sse_body
        assert "event: stage_completed" in sse_body
        assert "event: run_completed" in sse_body

        # Cross-tenant SSE stream -> 404
        sse_idor = await client.get(
            f"{API_BASE_PATH}/runs/{run_id}/stream",
            headers=_headers(tenant_id="tenant-beta", roles="viewer", zed_token="zed-beta"),
        )
        assert sse_idor.status == 404


@pytest.mark.asyncio
async def test_rest_ssrf_block_and_under_500ms_offline_fallback(tmp_path: Path) -> None:
    async def failing_transport(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        raise ProviderUnavailableError("remote runner timed out", status_code=503, retryable=True)

    dispatcher = RemoteCIDispatcher(
        transport=failing_transport,
        resolver=_public_dns_resolver,
        sleep_fn=_noop_sleep,
    )
    service = AutomatedCISuiteService(
        store=CIQualitySnapshotStore(tmp_path / "fallback.sqlite3"),
        remote_dispatcher=dispatcher,
    )
    app = create_ci_suite_app(service)

    async with TestClient(TestServer(app)) as client:
        # SSRF blocked -> 400
        ssrf_resp = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(idempotency_key="idem-ssrf"),
            json={
                "suite_name": "ssrf-test",
                "remote_webhook_url": "http://169.254.169.254/latest/meta-data/",
            },
        )
        assert ssrf_resp.status == 400
        assert (await ssrf_resp.json())["error"] == "ssrf_blocked"

        # Remote provider fails -> deterministic local offline fallback completes in <500ms
        start = time.perf_counter()
        fb_resp = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(idempotency_key="idem-fallback", correlation_id="corr-fb-1"),
            json={
                "suite_name": "fallback-test",
                "remote_webhook_url": "https://ci.example.com/webhook",
            },
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert fb_resp.status == 201
        assert elapsed_ms < FALLBACK_SLA_MS

        fb_data = await fb_resp.json()
        assert fb_data["degraded_fallback_used"] is True
        assert fb_data["snapshot"]["status"] == "degraded_passed"
        envelope = fb_data["error_envelope"]
        assert envelope["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert envelope["retryable"] is True
        assert envelope["degraded_fallback_used"] is True
        assert envelope["correlation_id"] == "corr-fb-1"


@pytest.mark.asyncio
async def test_rest_fallback_disabled_returns_503_and_disabled_flags(tmp_path: Path) -> None:
    async def failing_transport(_url: str, _payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 503, {"error": "unavailable"}

    flags = FeatureFlags(
        enable_idor_fuzzer=False,
        enable_drift_detector=False,
        enable_load_gate=False,
        enable_remote_webhook=True,
        enable_offline_fallback=False,
        enable_sse_streaming=False,
    )
    service = AutomatedCISuiteService(
        store=CIQualitySnapshotStore(tmp_path / "no_fb.sqlite3"),
        remote_dispatcher=RemoteCIDispatcher(
            transport=failing_transport,
            resolver=_public_dns_resolver,
            sleep_fn=_noop_sleep,
        ),
        feature_flags=flags,
    )
    app = create_ci_suite_app(service)

    async with TestClient(TestServer(app)) as client:
        resp_503 = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(idempotency_key="idem-no-fb", correlation_id="corr-503"),
            json={
                "suite_name": "strict-remote",
                "remote_webhook_url": "https://ci.example.com/webhook",
            },
        )
        assert resp_503.status == 503
        err = await resp_503.json()
        assert err["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert err["degraded_fallback_used"] is False

        # Local run with disabled optional flags succeeds cleanly
        ok_resp = await client.post(
            f"{API_BASE_PATH}/runs",
            headers=_headers(idempotency_key="idem-minimal"),
            json={"suite_name": "minimal-local"},
        )
        assert ok_resp.status == 201
        run_id = (await ok_resp.json())["snapshot"]["id"]

        # SSE disabled -> 503
        sse_disabled = await client.get(
            f"{API_BASE_PATH}/runs/{run_id}/stream",
            headers=_headers(roles="viewer"),
        )
        assert sse_disabled.status == 503
