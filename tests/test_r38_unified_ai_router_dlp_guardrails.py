"""Comprehensive test suite for R13-F10: R38 Unified AI Router & DLP Guardrails."""

from __future__ import annotations

import json
from pathlib import Path
import random
import time
from typing import Any

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
import pytest

from ai.router import (
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    PROVIDER_UNAVAILABLE_CODE,
    SQLITE_TABLE,
    AuthPrincipal,
    CircuitBreaker,
    CircuitState,
    DLPCategory,
    DLPGuardrailsEngine,
    DLPPolicy,
    ModelCandidate,
    NoEligibleModelError,
    OTelRingBufferEmitter,
    Permission,
    R38UnifiedAIRouterAdapter,
    RBACAuthorizer,
    RouterConfig,
    RouterFeatureFlags,
    RoutingPreferences,
    RoutingTraceRepository,
    SSRFValidationError,
    compute_audit_checksum,
    compute_pareto_frontier,
    create_web_app,
    is_valid_luhn,
    select_optimal_route,
    validate_cloudevent_against_schema,
    validate_upstream_url,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "own-04"
    / "com.aether.r13.r38_unified_ai_router_dlp_guardrails.v1.schema.json"
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _noop_sleep(_delay: float) -> None:
    return None


def _make_openai_ok(content: str, model: str = "r38-balanced-pro") -> dict[str, Any]:
    return {
        "id": "chatcmpl-test-001",
        "object": "chat.completion",
        "created": 1734500000,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
    }


def _operator(tenant_id: str = "tenant-alpha", zed_token: str | None = "zt-1") -> AuthPrincipal:
    return AuthPrincipal(
        subject="user-op-1",
        tenant_id=tenant_id,
        roles=frozenset({"operator"}),
        zed_token=zed_token,
    )


# ---------------------------------------------------------------------------
# 1. OWN-04 Schema Validation
# ---------------------------------------------------------------------------


def test_own04_schema_file_structure() -> None:
    assert SCHEMA_PATH.is_file()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_ID
    assert "audit_checksum" in schema["properties"]["data"]["required"]


async def test_emitted_cloudevent_validates_against_own04_schema() -> None:
    async def upstream(
        _url: str, payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, dict[str, Any]]:
        return 200, _make_openai_ok("Clean assistant response", model=payload["model"])

    with RoutingTraceRepository(":memory:") as repo:
        adapter = R38UnifiedAIRouterAdapter(
            config=RouterConfig(),
            repository=repo,
            upstream_caller=upstream,
            sleep_fn=_noop_sleep,
        )
        status, body = await adapter.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-schema-1",
            messages=[{"role": "user", "content": "Explain HLS streams."}],
        )
        assert status == 201
        errors = validate_cloudevent_against_schema(body["cloudevent"])
        assert errors == []

        # Negative validation test
        bad_event = dict(body["cloudevent"])
        bad_event["type"] = "com.aether.wrong.type"
        bad_errors = validate_cloudevent_against_schema(bad_event)
        assert len(bad_errors) >= 1


# ---------------------------------------------------------------------------
# 2. Pareto Frontier Dominance, Optimal Selection & P99 < 10ms SLA
# ---------------------------------------------------------------------------


def test_pareto_frontier_filters_dominated_candidates_and_respects_weights() -> None:
    cheap_fast = ModelCandidate(
        model_id="m-cheap-fast",
        provider="r38",
        endpoint_url="https://api.example.com/v1/chat/completions",
        cost_per_1k_tokens=0.001,
        p95_latency_ms=100.0,
        quality_score=0.75,
    )
    balanced = ModelCandidate(
        model_id="m-balanced",
        provider="r38",
        endpoint_url="https://api.example.com/v1/chat/completions",
        cost_per_1k_tokens=0.004,
        p95_latency_ms=220.0,
        quality_score=0.90,
    )
    high_quality = ModelCandidate(
        model_id="m-quality",
        provider="r38",
        endpoint_url="https://api.example.com/v1/chat/completions",
        cost_per_1k_tokens=0.015,
        p95_latency_ms=480.0,
        quality_score=0.98,
    )
    dominated = ModelCandidate(
        model_id="m-dominated",
        provider="r38",
        endpoint_url="https://api.example.com/v1/chat/completions",
        cost_per_1k_tokens=0.006,
        p95_latency_ms=300.0,
        quality_score=0.82,
    )

    candidates = (cheap_fast, balanced, high_quality, dominated)
    frontier = compute_pareto_frontier(candidates)
    frontier_ids = {c.model_id for c in frontier}
    assert frontier_ids == {"m-cheap-fast", "m-balanced", "m-quality"}
    assert "m-dominated" not in frontier_ids

    cost_decision = select_optimal_route(
        candidates, RoutingPreferences(cost_weight=0.9, latency_weight=0.05, quality_weight=0.05)
    )
    assert cost_decision.selected.model_id == "m-cheap-fast"
    assert cost_decision.dominated_count == 1

    quality_decision = select_optimal_route(
        candidates, RoutingPreferences(cost_weight=0.05, latency_weight=0.05, quality_weight=0.9)
    )
    assert quality_decision.selected.model_id == "m-quality"

    constrained = select_optimal_route(
        candidates,
        RoutingPreferences(max_cost_per_1k_tokens=0.005, min_quality_score=0.85),
    )
    assert constrained.selected.model_id == "m-balanced"

    with pytest.raises(NoEligibleModelError):
        select_optimal_route(candidates, RoutingPreferences(max_p95_latency_ms=50.0))

    with pytest.raises(ValueError):
        ModelCandidate(
            model_id="bad",
            provider="r38",
            endpoint_url="https://api.example.com/v1",
            cost_per_1k_tokens=-1.0,
            p95_latency_ms=100.0,
            quality_score=0.5,
        )


def test_pareto_router_overhead_p99_under_10ms() -> None:
    rng = random.Random(1337)
    candidates = tuple(
        ModelCandidate(
            model_id=f"model-{i}",
            provider="r38",
            endpoint_url="https://api.example.com/v1/chat/completions",
            cost_per_1k_tokens=round(rng.uniform(0.0002, 0.03), 5),
            p95_latency_ms=round(rng.uniform(80.0, 900.0), 2),
            quality_score=round(rng.uniform(0.6, 0.99), 4),
        )
        for i in range(25)
    )
    prefs = RoutingPreferences(cost_weight=0.35, latency_weight=0.30, quality_weight=0.35)

    overheads_ms: list[float] = []
    for _ in range(200):
        decision = select_optimal_route(candidates, prefs)
        overheads_ms.append(decision.router_overhead_ms)

    overheads_ms.sort()
    p99_ms = overheads_ms[int(len(overheads_ms) * 0.99) - 1]
    assert p99_ms < 10.0, f"Router P99 overhead {p99_ms}ms exceeded 10ms SLA"


# ---------------------------------------------------------------------------
# 3. DLP Guardrails (Luhn, Redaction, BLOCK mode, Zero Raw Secrets in DB/OTel)
# ---------------------------------------------------------------------------


def test_luhn_and_dlp_categories() -> None:
    assert is_valid_luhn("4111-1111-1111-1111") is True
    assert is_valid_luhn("4111-1111-1111-1112") is False
    assert is_valid_luhn("12345") is False

    engine = DLPGuardrailsEngine(default_policy=DLPPolicy.REDACT)
    sample = (
        "Email alice@example.com, card 4111-1111-1111-1111, invalid 4111-1111-1111-1112, "
        "ssn 123-45-6789, auth Bearer eyJhbGciOiJIUzI1NiJ9.supersecrettokenvalue, "
        "key sk-proj-AbCdEf1234567890XyZ, and "
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA12345\n-----END RSA PRIVATE KEY-----"
    )
    result = engine.scan_text(sample, tenant_id="t1")
    categories = {f.category for f in result.findings}
    assert categories == {
        DLPCategory.EMAIL,
        DLPCategory.CREDIT_CARD,
        DLPCategory.SSN,
        DLPCategory.BEARER_TOKEN,
        DLPCategory.API_KEY,
        DLPCategory.PRIVATE_KEY,
    }
    assert result.blocked is False
    assert "alice@example.com" not in result.sanitized_text
    assert "4111-1111-1111-1111" not in result.sanitized_text
    assert "4111-1111-1111-1112" in result.sanitized_text  # non-Luhn preserved
    assert "123-45-6789" not in result.sanitized_text
    assert "supersecrettokenvalue" not in result.sanitized_text
    assert "sk-proj-AbCdEf1234567890XyZ" not in result.sanitized_text
    assert "MIIEowIBAAKCAQEA12345" not in result.sanitized_text


async def test_dlp_redact_and_block_never_persist_raw_secrets_in_db_or_otel(tmp_path: Path) -> None:
    captured_upstream_messages: list[Any] = []
    raw_secret_in = "sk-proj-UltraSecretKey9876543210"
    raw_secret_out = "bob.leaked@corp.example.org"
    raw_ssn = "123-45-6789"

    async def upstream(
        _url: str, payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, dict[str, Any]]:
        captured_upstream_messages.append(payload["messages"])
        return 200, _make_openai_ok(
            f"Contact {raw_secret_out} with SSN {raw_ssn}",
            model=payload["model"],
        )

    db_file = tmp_path / "r38_traces.sqlite3"
    with RoutingTraceRepository(db_file) as repo:
        dlp = DLPGuardrailsEngine(
            default_policy=DLPPolicy.REDACT,
            tenant_policies={"tenant-strict": DLPPolicy.BLOCK},
        )
        otel = OTelRingBufferEmitter(max_events=1000, dlp_engine=dlp)
        adapter = R38UnifiedAIRouterAdapter(
            config=RouterConfig(),
            repository=repo,
            dlp_engine=dlp,
            otel_emitter=otel,
            upstream_caller=upstream,
            sleep_fn=_noop_sleep,
        )

        # 1. REDACT mode (pre-dispatch + post-response)
        status, body = await adapter.route_chat_completion(
            principal=_operator("tenant-redact"),
            idempotency_key="idem-dlp-redact",
            messages=[{"role": "user", "content": f"Use my key {raw_secret_in} please"}],
        )
        assert status == 201
        assert body["dlp"]["action_taken"] == "REDACTED"
        assert body["dlp"]["pre_dispatch_findings"] == 1
        assert body["dlp"]["post_response_findings"] == 2
        assert raw_secret_in not in json.dumps(captured_upstream_messages)
        reply_text = body["openai_response"]["choices"][0]["message"]["content"]
        assert raw_secret_out not in reply_text
        assert raw_ssn not in reply_text
        assert "[REDACTED:EMAIL]" in reply_text
        assert "[REDACTED:SSN]" in reply_text

        # 2. BLOCK mode (pre-dispatch) -> upstream must NOT be called
        calls_before = len(captured_upstream_messages)
        status_block, body_block = await adapter.route_chat_completion(
            principal=_operator("tenant-strict"),
            idempotency_key="idem-dlp-block-pre",
            messages=[{"role": "user", "content": f"My key is {raw_secret_in}"}],
        )
        assert status_block == 422
        assert body_block["status"] == "BLOCKED_BY_DLP"
        assert body_block["openai_response"] is None
        assert len(captured_upstream_messages) == calls_before
        assert validate_cloudevent_against_schema(body_block["cloudevent"]) == []

        # 3. BLOCK mode (post-response)
        status_post_block, body_post_block = await adapter.route_chat_completion(
            principal=_operator("tenant-strict"),
            idempotency_key="idem-dlp-block-post",
            messages=[{"role": "user", "content": "Give me a clean summary"}],
        )
        assert status_post_block == 422
        assert body_post_block["status"] == "BLOCKED_BY_DLP"
        assert body_post_block["openai_response"] is None

        # Verify ZERO raw secrets persisted in SQLite DB or OTel spans
        all_db_text = "\n".join(repo.dump_all_payloads())
        all_otel_text = "\n".join(str(span) for span in otel.snapshot())
        for secret in (raw_secret_in, raw_secret_out, raw_ssn):
            assert secret not in all_db_text
            assert secret not in all_otel_text


# ---------------------------------------------------------------------------
# 4. Tenant Isolation, Cross-Tenant IDOR (404), and Idempotency (201/200/409)
# ---------------------------------------------------------------------------


async def test_tenant_isolation_idor_and_idempotency() -> None:
    call_count = 0

    async def upstream(
        _url: str, payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, dict[str, Any]]:
        nonlocal call_count
        call_count += 1
        return 200, _make_openai_ok(f"Response #{call_count}", model=payload["model"])

    with RoutingTraceRepository(":memory:") as repo:
        adapter = R38UnifiedAIRouterAdapter(
            config=RouterConfig(),
            repository=repo,
            upstream_caller=upstream,
            sleep_fn=_noop_sleep,
        )
        p_alpha = _operator("tenant-alpha")
        p_beta = _operator("tenant-beta")
        msgs = [{"role": "user", "content": "Hello router"}]

        # 201 Created
        s1, b1 = await adapter.route_chat_completion(
            principal=p_alpha, idempotency_key="k-1", messages=msgs
        )
        assert s1 == 201
        assert b1["idempotent_replay"] is False
        assert call_count == 1

        # Verify audit_checksum matches stored record
        record = repo.get_by_id("tenant-alpha", b1["trace_id"])
        assert record is not None
        expected_checksum = compute_audit_checksum(
            trace_id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            payload_json=record.payload_json,
        )
        assert record.audit_checksum == expected_checksum
        assert b1["audit_checksum"] == expected_checksum

        # 200 Idempotent replay (does not re-invoke upstream)
        s2, b2 = await adapter.route_chat_completion(
            principal=p_alpha, idempotency_key="k-1", messages=msgs
        )
        assert s2 == 200
        assert b2["idempotent_replay"] is True
        assert b2["trace_id"] == b1["trace_id"]
        assert b2["audit_checksum"] == expected_checksum
        assert call_count == 1

        # 409 Conflict when same key reused with different payload
        s3, b3 = await adapter.route_chat_completion(
            principal=p_alpha,
            idempotency_key="k-1",
            messages=[{"role": "user", "content": "Different prompt"}],
        )
        assert s3 == 409
        assert b3["error"]["code"] == "IDEMPOTENCY_CONFLICT"

        # Same idempotency_key in tenant-beta succeeds with 201
        s_beta, b_beta = await adapter.route_chat_completion(
            principal=p_beta, idempotency_key="k-1", messages=msgs
        )
        assert s_beta == 201
        assert b_beta["trace_id"] != b1["trace_id"]
        assert call_count == 2

        # Cross-tenant IDOR -> 404
        g_ok, g_body = adapter.get_trace(principal=p_alpha, trace_id=b1["trace_id"])
        assert g_ok == 200
        assert g_body["trace_id"] == b1["trace_id"]

        g_idor, _ = adapter.get_trace(principal=p_beta, trace_id=b1["trace_id"])
        assert g_idor == 404


# ---------------------------------------------------------------------------
# 5. SSRF Protection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.example.com/v1",
        "file:///etc/passwd",
        "https://localhost/v1",
        "https://127.0.0.1:8080/v1",
        "https://[::1]/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.1/v1",
        "https://172.16.0.5/v1",
        "https://192.168.1.10/v1",
        "https://user:pass@api.example.com/v1",
        "https://service.local/v1",
    ],
)
def test_ssrf_blocks_forbidden_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://rebind.example.com/v1",
            dns_resolver=lambda _host: ["10.20.30.40"],
        )
    assert (
        validate_upstream_url(
            "https://public.example.com/v1/",
            dns_resolver=lambda _host: ["93.184.216.34"],
        )
        == "https://public.example.com/v1"
    )


async def test_ssrf_blocked_on_request_override() -> None:
    with RoutingTraceRepository(":memory:") as repo:
        adapter = R38UnifiedAIRouterAdapter(
            config=RouterConfig(),
            repository=repo,
            sleep_fn=_noop_sleep,
        )
        status, body = await adapter.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-ssrf-1",
            messages=[{"role": "user", "content": "Ping"}],
            upstream_base_url_override="https://169.254.169.254/latest/meta-data",
        )
        assert status == 400
        assert body["error"]["code"] == "SSRF_BLOCKED"


# ---------------------------------------------------------------------------
# 6. Circuit Breaker (5 failures / 30s), 3 Jittered Retries, <500ms Fallback
# ---------------------------------------------------------------------------


def test_circuit_breaker_transitions() -> None:
    clock = FakeClock(500.0)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)
    assert cb.state == CircuitState.CLOSED
    for _ in range(4):
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    clock.advance(29.9)
    assert cb.allow_request() is False
    clock.advance(0.2)
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.allow_request() is True

    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0


async def test_retries_on_429_and_5xx_then_succeeds() -> None:
    attempts = 0
    sleep_delays: list[float] = []

    async def record_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    async def flaky_upstream(
        _url: str, payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, dict[str, Any]]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return 429, {"error": "rate limited"}
        if attempts == 2:
            return 503, {"error": "temporarily unavailable"}
        return 200, _make_openai_ok("Recovered on attempt 3", model=payload["model"])

    with RoutingTraceRepository(":memory:") as repo:
        adapter = R38UnifiedAIRouterAdapter(
            config=RouterConfig(max_retries=3),
            repository=repo,
            upstream_caller=flaky_upstream,
            sleep_fn=record_sleep,
        )
        status, body = await adapter.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-retry-ok",
            messages=[{"role": "user", "content": "Retry test"}],
        )
        assert status == 201
        assert body["status"] == "COMPLETED"
        assert attempts == 3
        assert len(sleep_delays) == 2
        assert all(d >= 0.05 for d in sleep_delays)


async def test_circuit_breaker_and_local_fallback_under_500ms() -> None:
    clock = FakeClock(100.0)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)
    upstream_calls = 0

    async def always_down(
        _url: str, _payload: dict[str, Any], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, dict[str, Any]]:
        nonlocal upstream_calls
        upstream_calls += 1
        return 503, {"error": "down"}

    with RoutingTraceRepository(":memory:") as repo:
        adapter = R38UnifiedAIRouterAdapter(
            config=RouterConfig(max_retries=3),
            repository=repo,
            circuit_breaker=cb,
            upstream_caller=always_down,
            sleep_fn=_noop_sleep,
        )

        # Call 1 makes 4 attempts (4 failures); Call 2 hits 5th failure and opens circuit.
        t0 = time.perf_counter()
        s1, b1 = await adapter.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-fb-1",
            messages=[{"role": "user", "content": "Download video playlist"}],
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0
        assert s1 == 201
        assert b1["status"] == "DEGRADED_FALLBACK"
        assert b1["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert b1["error"]["retryable"] is True
        assert b1["error"]["degraded_fallback_used"] is True
        assert b1["openai_response"]["model"] == "local-rule-fallback-v1"
        assert validate_cloudevent_against_schema(b1["cloudevent"]) == []

        s2, b2 = await adapter.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-fb-2",
            messages=[{"role": "user", "content": "Summarize video"}],
        )
        assert s2 == 201
        assert cb.state == CircuitState.OPEN
        calls_when_opened = upstream_calls

        # Call 3 while OPEN must short-circuit without calling upstream
        s3, b3 = await adapter.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-fb-3",
            messages=[{"role": "user", "content": "General query"}],
        )
        assert s3 == 201
        assert upstream_calls == calls_when_opened
        assert b3["error"]["details"]["reason"] == "circuit_breaker_open"

    # Fallback disabled -> HTTP 503 with degraded_fallback_used=False
    with RoutingTraceRepository(":memory:") as repo2:
        adapter_no_fb = R38UnifiedAIRouterAdapter(
            config=RouterConfig(max_retries=1),
            repository=repo2,
            feature_flags=RouterFeatureFlags(enable_local_fallback=False),
            upstream_caller=always_down,
            sleep_fn=_noop_sleep,
        )
        s503, b503 = await adapter_no_fb.route_chat_completion(
            principal=_operator(),
            idempotency_key="idem-no-fb",
            messages=[{"role": "user", "content": "No fallback"}],
        )
        assert s503 == 503
        assert b503["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert b503["error"]["degraded_fallback_used"] is False


# ---------------------------------------------------------------------------
# 7. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_read_cache_and_fail_closed_writes() -> None:
    clock = FakeClock(10.0)
    eval_calls = 0

    def counting_evaluator(principal: AuthPrincipal, permission: Permission) -> bool:
        nonlocal eval_calls
        eval_calls += 1
        if "broken" in principal.roles:
            raise RuntimeError("authz backend unreachable")
        if "viewer" in principal.roles:
            return permission == Permission.TRACE_READ
        return "operator" in principal.roles

    authz = RBACAuthorizer(
        read_cache_ttl_seconds=60.0,
        clock=clock,
        live_evaluator=counting_evaluator,
    )

    viewer = AuthPrincipal(
        subject="u-view", tenant_id="t1", roles=frozenset({"viewer"}), zed_token="zt-abc"
    )
    d1 = authz.authorize(viewer, Permission.TRACE_READ)
    assert d1.allowed is True
    assert d1.cached is False
    assert eval_calls == 1

    # Within 60s -> cache hit
    clock.advance(30.0)
    d2 = authz.authorize(viewer, Permission.TRACE_READ)
    assert d2.allowed is True
    assert d2.cached is True
    assert eval_calls == 1

    # Past 60s -> cache expired, re-evaluates live
    clock.advance(31.0)
    d3 = authz.authorize(viewer, Permission.TRACE_READ)
    assert d3.allowed is True
    assert d3.cached is False
    assert eval_calls == 2

    # Write permission NEVER cached
    op = _operator("t1", zed_token="zt-write")
    w1 = authz.authorize(op, Permission.ROUTE_INVOKE)
    w2 = authz.authorize(op, Permission.ROUTE_INVOKE)
    assert w1.allowed is True and w1.cached is False
    assert w2.allowed is True and w2.cached is False
    assert eval_calls == 4

    # Fail-closed on evaluator error
    broken = AuthPrincipal(
        subject="u-err", tenant_id="t1", roles=frozenset({"broken"}), zed_token="zt-err"
    )
    wf = authz.authorize(broken, Permission.ROUTE_INVOKE)
    assert wf.allowed is False
    assert wf.reason == "fail_closed_evaluator_error"


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_capacity_and_secret_scrubbing() -> None:
    emitter = OTelRingBufferEmitter(max_events=1000)
    for i in range(1200):
        emitter.emit(
            trace_id=f"trc-{i}",
            name="r38.span",
            start_time_ns=i * 1_000_000,
            end_time_ns=(i + 1) * 1_000_000,
            attributes={"note": f"user{i}@example.com", "seq": i},
        )
    assert len(emitter) == 1000
    snap = emitter.snapshot()
    assert snap[0].trace_id == "trc-200"
    assert snap[-1].trace_id == "trc-1199"
    assert "user1199@example.com" not in str(snap[-1].attributes)
    assert "[REDACTED:EMAIL]" in str(snap[-1].attributes)


# ---------------------------------------------------------------------------
# 9. aiohttp REST + SSE Streaming + Real Upstream HTTP Integration
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_sse_streaming_and_real_upstream() -> None:
    # Spin up a real local mock R38 upstream aiohttp server
    upstream_app = web.Application()

    async def handle_upstream_chat(request: web.Request) -> web.Response:
        req_json = await request.json()
        return web.json_response(
            _make_openai_ok(
                "Streamed reply with leaked email secret@internal.example.com done",
                model=req_json["model"],
            )
        )

    upstream_app.router.add_post("/v1/chat/completions", handle_upstream_chat)

    async with TestServer(upstream_app) as upstream_server:
        upstream_base = f"http://127.0.0.1:{upstream_server.port}"
        with RoutingTraceRepository(":memory:") as repo:
            adapter = R38UnifiedAIRouterAdapter(
                config=RouterConfig(
                    upstream_base_url=upstream_base,
                    allow_insecure_test_urls=True,
                    allowed_test_hosts=frozenset({"127.0.0.1"}),
                ),
                repository=repo,
                sleep_fn=_noop_sleep,
            )
            app = create_web_app(adapter)

            async with TestClient(TestServer(app)) as client:
                # Health check
                health_resp = await client.get(f"{ENDPOINT_PATH}/health")
                assert health_resp.status == 200
                health_data = await health_resp.json()
                assert health_data["contract"] == CONTRACT_ID
                assert health_data["circuit_state"] == "CLOSED"

                headers = {
                    "X-Tenant-Id": "tenant-http",
                    "X-Subject": "alice",
                    "X-Roles": "operator",
                    "X-Zed-Token": "zt-http-1",
                    "Idempotency-Key": "http-sse-1",
                }
                # SSE Streaming request with post-response DLP redaction
                sse_resp = await client.post(
                    ENDPOINT_PATH,
                    headers=headers,
                    json={
                        "messages": [{"role": "user", "content": "Stream this answer"}],
                        "stream": True,
                    },
                )
                assert sse_resp.status == 201
                assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
                raw_sse = await sse_resp.text()
                assert "data: [DONE]" in raw_sse
                assert "chat.completion.chunk" in raw_sse
                assert "secret@internal.example.com" not in raw_sse
                assert "[REDACTED:EMAIL]" in raw_sse

                trace_id = sse_resp.headers["X-Trace-Id"]

                # GET trace (first miss, second ZedToken cache hit)
                g1 = await client.get(f"{ENDPOINT_PATH}/traces/{trace_id}", headers=headers)
                assert g1.status == 200
                g1_data = await g1.json()
                assert g1_data["authz_cached"] is False

                g2 = await client.get(f"{ENDPOINT_PATH}/traces/{trace_id}", headers=headers)
                assert g2.status == 200
                g2_data = await g2.json()
                assert g2_data["authz_cached"] is True

                # Viewer denied on POST (403)
                viewer_headers = {
                    "X-Tenant-Id": "tenant-http",
                    "X-Subject": "bob-viewer",
                    "X-Roles": "viewer",
                    "Idempotency-Key": "http-viewer-1",
                }
                v_post = await client.post(
                    ENDPOINT_PATH,
                    headers=viewer_headers,
                    json={"messages": [{"role": "user", "content": "Hello"}]},
                )
                assert v_post.status == 403

                # Missing tenant header -> 400
                no_tenant = await client.post(
                    ENDPOINT_PATH,
                    json={"messages": [{"role": "user", "content": "Hi"}]},
                )
                assert no_tenant.status == 400
                assert SQLITE_TABLE == "supervideodownloader_ai_routing_traces_f10"
