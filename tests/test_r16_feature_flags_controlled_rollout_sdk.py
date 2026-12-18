"""Comprehensive test suite for R13-F25: R16 Feature Flags & Controlled Rollout SDK."""

from __future__ import annotations

import json
import random
import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from flags.growthbook.r16_feature_flags_controlled_rollout_sdk_adapter import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_BASE_PATH,
    FEATURE_ID,
    OWN14_PROVIDER_UNAVAILABLE,
    OWNER_ID,
    SQLITE_TABLE_NAME,
    AssignmentRepository,
    CircuitBreaker,
    CircuitState,
    ExperimentVariant,
    FeatureFlagDefinition,
    FlagEvaluator,
    OTelRingBufferEmitter,
    R16FeatureFlagsAdapter,
    RBACAuthorizationError,
    RBACAuthorizer,
    RetryPolicy,
    SSRFValidationError,
    TargetingCondition,
    TargetingRule,
    build_application,
    compute_sticky_bucket,
    murmurhash3_x86_32,
    validate_upstream_url,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "own-14"
    / "com.aether.r13.r16_feature_flags_controlled_rollout_sdk.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _assert_matches_own14_schema(event: Mapping[str, Any], schema: Mapping[str, Any]) -> None:
    """Validate a CloudEvent dict against the OWN-14 JSON schema using stdlib only."""
    for req_key in schema["required"]:
        assert req_key in event, f"Missing required CloudEvent field: {req_key}"

    props = schema["properties"]
    assert set(event.keys()) <= set(props.keys()), "Unexpected top-level CloudEvent properties"
    assert event["specversion"] == props["specversion"]["const"]
    assert event["source"] == props["source"]["const"]
    assert event["type"] == props["type"]["const"]
    assert event["datacontenttype"] == props["datacontenttype"]["const"]
    assert re.match(props["traceparent"]["pattern"], event["traceparent"])

    data = event["data"]
    data_schema = props["data"]
    data_props = data_schema["properties"]
    for req_key in data_schema["required"]:
        assert req_key in data, f"Missing required data field: {req_key}"
    assert set(data.keys()) <= set(data_props.keys()), "Unexpected data properties"

    assert data["feature_id"] == FEATURE_ID
    assert data["owner"] == OWNER_ID
    assert data["contract"] == CONTRACT_ID
    assert data["event_kind"] in data_props["event_kind"]["enum"]
    assert data["reason"] in data_props["reason"]["enum"]
    assert 0.0 <= data["bucket"] < 1.0
    assert isinstance(data["degraded_fallback_used"], bool)
    assert data["latency_ms"] >= 0.0
    assert re.match(data_props["audit_checksum"]["pattern"], data["audit_checksum"])

    if data.get("error") is not None:
        err = data["error"]
        err_schema = data_props["error"]
        for req_key in err_schema["required"]:
            assert req_key in err, f"Missing required error field: {req_key}"
        assert err["code"] == OWN14_PROVIDER_UNAVAILABLE
        assert isinstance(err["retryable"], bool)
        assert isinstance(err["degraded_fallback_used"], bool)
        assert isinstance(err["correlation_id"], str) and len(err["correlation_id"]) > 0
        assert isinstance(err["details"], dict)


def _auth_headers(
    tenant_id: str = "tenant-alpha",
    principal_id: str = "user-1",
    role: str = "operator",
    zed_token: str | None = None,
    idempotency_key: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-ID": tenant_id,
        "X-Principal-ID": principal_id,
        "X-Role": role,
    }
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if correlation_id is not None:
        headers["X-Correlation-ID"] = correlation_id
    return headers


def _sample_flags() -> dict[str, FeatureFlagDefinition]:
    return {
        "fast_muxer": FeatureFlagDefinition(
            flag_key="fast_muxer",
            default_value=False,
            rollout_percentage=0.5,
            rollout_value=True,
            salt="v1",
        ),
        "ab_player_ui": FeatureFlagDefinition(
            flag_key="ab_player_ui",
            default_value="classic",
            rollout_percentage=1.0,
            salt="exp-2026",
            variants=(
                ExperimentVariant(key="control", weight=0.2, value="classic"),
                ExperimentVariant(key="compact", weight=0.3, value="compact_v2"),
                ExperimentVariant(key="cinema", weight=0.5, value="cinema_v3"),
            ),
        ),
        "pro_codec": FeatureFlagDefinition(
            flag_key="pro_codec",
            default_value="h264",
            rollout_percentage=0.0,
            targeting_rules=(
                TargetingRule(
                    name="pro_tier_desktop",
                    conditions=(
                        TargetingCondition("plan", "eq", "pro"),
                        TargetingCondition("region", "in", ["US", "IN", "DE"]),
                        TargetingCondition("app_version", "gte", 4),
                        TargetingCondition("risk_score", "lte", 20),
                    ),
                    value="av1",
                    variant="pro_av1",
                ),
            ),
            force_overrides={"vip-user": "hevc_forced"},
        ),
        "killed_flag": FeatureFlagDefinition(
            flag_key="killed_flag",
            default_value="safe_default",
            enabled=True,
            kill_switch=True,
            rollout_percentage=1.0,
            rollout_value="dangerous_new",
            force_overrides={"vip-user": "should_not_apply"},
        ),
    }


# ---------------------------------------------------------------------------
# 1. OWN-14 Schema Validation
# ---------------------------------------------------------------------------


def test_own14_schema_contract_and_cloudevent_validation() -> None:
    assert SCHEMA_PATH.is_file(), f"Schema file missing at {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["source"]["const"] == ENDPOINT_BASE_PATH

    adapter = R16FeatureFlagsAdapter(static_defaults=_sample_flags())
    try:
        _, eval_event = adapter.evaluate_flag(
            tenant_id="tenant-a",
            flag_key="fast_muxer",
            subject_id="subj-100",
            correlation_id="corr-001",
        )
        _assert_matches_own14_schema(eval_event, schema)
        assert eval_event["data"]["event_kind"] == "flag.evaluated"

        _, status_code, assign_event = adapter.assign_rollout(
            tenant_id="tenant-a",
            flag_key="ab_player_ui",
            subject_id="subj-100",
            idempotency_key="idem-schema-1",
            correlation_id="corr-002",
        )
        assert status_code == 201
        _assert_matches_own14_schema(assign_event, schema)
        assert assign_event["data"]["event_kind"] == "assignment.created"
    finally:
        adapter.repository.close()


# ---------------------------------------------------------------------------
# 2. MurmurHash3_x86_32 Determinism & Uniform Distribution
# ---------------------------------------------------------------------------


def test_murmurhash3_x86_32_canonical_vectors_and_tails() -> None:
    assert murmurhash3_x86_32(b"", seed=0) == 0
    assert murmurhash3_x86_32(b"", seed=1) == 0x514E28B7
    # Exercise tail sizes 1, 2, 3, and multi-block bodies
    hashes = {
        murmurhash3_x86_32(sample, seed=0)
        for sample in ("a", "ab", "abc", "abcd", "abcde", "abcdef", "abcdefg", "abcdefgh")
    }
    assert len(hashes) == 8
    for h in hashes:
        assert 0 <= h <= 0xFFFFFFFF


def test_sticky_bucket_determinism_and_uniform_distribution() -> None:
    b1 = compute_sticky_bucket("tenant-1", "flag-x", "user-42", salt="s1")
    b2 = compute_sticky_bucket("tenant-1", "flag-x", "user-42", salt="s1")
    b_diff_tenant = compute_sticky_bucket("tenant-2", "flag-x", "user-42", salt="s1")
    b_diff_salt = compute_sticky_bucket("tenant-1", "flag-x", "user-42", salt="s2")

    assert b1 == b2
    assert b1 != b_diff_tenant
    assert b1 != b_diff_salt

    sample_size = 5000
    deciles = [0] * 10
    total = 0.0
    for i in range(sample_size):
        bucket = compute_sticky_bucket("tenant-uniform", "rollout-flag", f"subject-{i}", salt="v1")
        assert 0.0 <= bucket < 1.0
        deciles[int(bucket * 10)] += 1
        total += bucket

    mean = total / sample_size
    assert 0.48 <= mean <= 0.52, f"Bucket mean out of uniform range: {mean}"
    for idx, count in enumerate(deciles):
        proportion = count / sample_size
        assert 0.075 <= proportion <= 0.125, f"Decile {idx} skewed: {proportion}"


# ---------------------------------------------------------------------------
# 3. Rollouts, Multi-Variant Experiments, Targeting Rules, Kill-Switch, Overrides
# ---------------------------------------------------------------------------


def test_flag_evaluator_kill_switch_disabled_and_force_overrides() -> None:
    evaluator = FlagEvaluator()
    flags = _sample_flags()

    # Kill-switch overrides force_overrides and rollout
    killed = evaluator.evaluate(
        flags["killed_flag"],
        tenant_id="t1",
        flag_key="killed_flag",
        subject_id="vip-user",
    )
    assert killed.value == "safe_default"
    assert killed.reason == "kill_switch"
    assert killed.variant == "kill_switch_off"

    # Disabled flag returns default
    disabled_flag = FeatureFlagDefinition(
        flag_key="off_flag", default_value="fallback", enabled=False, rollout_percentage=1.0
    )
    disabled = evaluator.evaluate(
        disabled_flag, tenant_id="t1", flag_key="off_flag", subject_id="u1"
    )
    assert disabled.value == "fallback"
    assert disabled.reason == "disabled"

    # Force override bypasses targeting and rollout
    forced = evaluator.evaluate(
        flags["pro_codec"],
        tenant_id="t1",
        flag_key="pro_codec",
        subject_id="vip-user",
        attributes={"plan": "free"},
    )
    assert forced.value == "hevc_forced"
    assert forced.reason == "force_override"
    assert forced.variant == "override:vip-user"

    # Unknown flag falls back cleanly
    unknown = evaluator.evaluate(None, tenant_id="t1", flag_key="missing", subject_id="u1")
    assert unknown.value is False
    assert unknown.reason == "default_fallback"


def test_flag_evaluator_targeting_rules_all_operators() -> None:
    evaluator = FlagEvaluator()
    flag = _sample_flags()["pro_codec"]

    matched = evaluator.evaluate(
        flag,
        tenant_id="t1",
        flag_key="pro_codec",
        subject_id="regular-user",
        attributes={"plan": "pro", "region": "IN", "app_version": 5, "risk_score": 10},
    )
    assert matched.value == "av1"
    assert matched.reason == "targeting_rule"
    assert matched.rule_matched == "pro_tier_desktop"

    # Fails lte condition
    high_risk = evaluator.evaluate(
        flag,
        tenant_id="t1",
        flag_key="pro_codec",
        subject_id="regular-user",
        attributes={"plan": "pro", "region": "IN", "app_version": 5, "risk_score": 25},
    )
    assert high_risk.value == "h264"
    assert high_risk.reason == "rollout_excluded"

    # Fails gte condition / bool vs int guard
    bool_version = evaluator.evaluate(
        flag,
        tenant_id="t1",
        flag_key="pro_codec",
        subject_id="regular-user",
        attributes={"plan": "pro", "region": "IN", "app_version": True, "risk_score": 5},
    )
    assert bool_version.value == "h264"

    # Invalid operator rejected
    with pytest.raises(ValueError, match="Unsupported targeting operator"):
        TargetingCondition("plan", "regex", "pro.*")


def test_flag_evaluator_sticky_rollout_and_multi_variant_experiments() -> None:
    evaluator = FlagEvaluator()
    flags = _sample_flags()

    # Sticky 50% rollout distribution
    enabled_count = sum(
        1
        for i in range(2000)
        if evaluator.evaluate(
            flags["fast_muxer"],
            tenant_id="t1",
            flag_key="fast_muxer",
            subject_id=f"u-{i}",
        ).value
        is True
    )
    assert 0.45 <= (enabled_count / 2000) <= 0.55

    # Multi-variant weights (0.2 / 0.3 / 0.5)
    counts: dict[str, int] = {"control": 0, "compact": 0, "cinema": 0}
    for i in range(3000):
        res = evaluator.evaluate(
            flags["ab_player_ui"],
            tenant_id="t1",
            flag_key="ab_player_ui",
            subject_id=f"u-{i}",
        )
        assert res.reason == "experiment_variant"
        counts[res.variant] += 1

    assert 0.17 <= counts["control"] / 3000 <= 0.23
    assert 0.27 <= counts["compact"] / 3000 <= 0.33
    assert 0.47 <= counts["cinema"] / 3000 <= 0.53

    # Variant weights must sum to 1.0
    with pytest.raises(ValueError, match="must sum to 1.0"):
        FeatureFlagDefinition(
            flag_key="bad_exp",
            default_value="a",
            variants=(
                ExperimentVariant("a", 0.4, "a"),
                ExperimentVariant("b", 0.4, "b"),
            ),
        )


def test_flag_definition_from_dict() -> None:
    raw = {
        "flag_key": "dynamic_flag",
        "default_value": "off",
        "rollout_percentage": 0.5,
        "variants": [
            {"key": "v1", "weight": 0.5, "value": "one"},
            {"key": "v2", "weight": 0.5, "value": "two"},
        ],
        "targeting_rules": [
            {
                "name": "beta_users",
                "conditions": [{"attribute": "tier", "operator": "eq", "value": "beta"}],
                "value": "beta_val",
                "variant": "beta",
            }
        ],
        "force_overrides": {"admin-1": "override_val"},
    }
    parsed = FeatureFlagDefinition.from_dict(raw)
    assert parsed.flag_key == "dynamic_flag"
    assert len(parsed.variants) == 2
    assert len(parsed.targeting_rules) == 1
    assert parsed.force_overrides["admin-1"] == "override_val"


# ---------------------------------------------------------------------------
# 4. <2ms Local SDK Evaluation SLA
# ---------------------------------------------------------------------------


def test_local_sdk_evaluation_under_2ms_sla() -> None:
    adapter = R16FeatureFlagsAdapter(static_defaults=_sample_flags())
    try:
        latencies_ms: list[float] = []
        for i in range(500):
            res, _ = adapter.evaluate_flag(
                tenant_id="tenant-perf",
                flag_key="pro_codec",
                subject_id=f"user-{i}",
                attributes={"plan": "pro", "region": "US", "app_version": 5, "risk_score": 5},
            )
            latencies_ms.append(res.latency_ms)

        latencies_ms.sort()
        p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
        avg = sum(latencies_ms) / len(latencies_ms)
        assert avg < 2.0, f"Average evaluation latency exceeded 2ms SLA: {avg:.4f}ms"
        assert p95 < 2.0, f"P95 evaluation latency exceeded 2ms SLA: {p95:.4f}ms"
    finally:
        adapter.repository.close()


# ---------------------------------------------------------------------------
# 5. SSRF Protection [SES-1]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://flags.example.com/api/features",
        "file:///etc/passwd",
        "ftp://flags.example.com/features",
        "https://user:secret@flags.example.com/features",
        "https://localhost/features",
        "https://127.0.0.1/features",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.5/features",
        "https://172.16.0.1/features",
        "https://192.168.1.10/features",
        "https://[::1]/features",
        "https://[::ffff:127.0.0.1]/features",
        "https://service.internal/features",
        "https://printer.local/features",
    ],
)
def test_ssrf_blocks_forbidden_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url)


def test_ssrf_allows_public_https_and_blocks_private_dns_rebinding() -> None:
    valid = validate_upstream_url("https://flags.growthbook.example.com/api/v1/features")
    assert valid == "https://flags.growthbook.example.com/api/v1/features"

    # Allowlist enforcement
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://evil.example.com/features",
            allowed_hosts=frozenset({"flags.growthbook.example.com"}),
        )

    # DNS resolution returning private IP is blocked
    def _private_dns(_host: str, _port: int) -> list[tuple[Any, ...]]:
        return [(2, 1, 6, "", ("10.20.30.40", 443))]

    with pytest.raises(SSRFValidationError, match="forbidden IP"):
        validate_upstream_url(
            "https://rebind.example.com/features",
            dns_resolver=_private_dns,
        )

    # DNS resolution returning public IP is allowed
    def _public_dns(_host: str, _port: int) -> list[tuple[Any, ...]]:
        return [(2, 1, 6, "", ("93.184.216.34", 443))]

    assert (
        validate_upstream_url(
            "https://flags.growthbook.example.com/api/v1/features",
            dns_resolver=_public_dns,
        )
        == "https://flags.growthbook.example.com/api/v1/features"
    )


# ---------------------------------------------------------------------------
# 6. Circuit Breaker, Jittered Retries, and Static Fallback [SES-2]
# ---------------------------------------------------------------------------


def test_circuit_breaker_5_failures_and_30s_recovery() -> None:
    now = [100.0]
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0])

    for _ in range(4):
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED
        assert cb.allow_request() is True

    # 5th failure opens the circuit
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    # Still open at +29.9s
    now[0] += 29.9
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    # Transitions to HALF_OPEN at +30.0s
    now[0] += 0.1
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.allow_request() is True

    # Probe failure re-opens circuit
    cb.record_failure()
    assert cb.state == CircuitState.OPEN

    # After another 30s, probe success closes circuit
    now[0] += 30.0
    assert cb.state == CircuitState.HALF_OPEN
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.failure_count == 0


async def test_jittered_retries_recover_on_fourth_attempt() -> None:
    statuses = [429, 503, 500, 200]
    calls = 0
    sleeps: list[float] = []

    async def _fetcher(_url: str, _headers: Mapping[str, str]) -> tuple[int, dict[str, Any]]:
        nonlocal calls
        status = statuses[calls]
        calls += 1
        if status == 200:
            return 200, {
                "flags": [
                    {
                        "flag_key": "remote_flag",
                        "default_value": False,
                        "rollout_percentage": 1.0,
                        "rollout_value": True,
                    }
                ]
            }
        return status, {}

    async def _fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    adapter = R16FeatureFlagsAdapter(
        static_defaults=_sample_flags(),
        upstream_url="https://flags.growthbook.example.com/api/v1/features",
        upstream_fetcher=_fetcher,
        retry_policy=RetryPolicy(max_retries=3, base_delay_seconds=0.01, max_delay_seconds=0.1),
        sleep_fn=_fake_sleep,
        rng=random.Random(12345),
    )
    try:
        sync_result = await adapter.sync_from_upstream(tenant_id="tenant-a")
        assert sync_result.synced is True
        assert sync_result.attempts == 4
        assert sync_result.degraded_fallback_used is False
        assert len(sleeps) == 3
        assert all(0.0 <= d <= 0.1 for d in sleeps)
        assert adapter.get_flag("remote_flag") is not None
    finally:
        await adapter.aclose()


async def test_circuit_breaker_trips_and_static_fallback_under_500ms() -> None:
    now = [500.0]
    upstream_calls = 0

    async def _failing_fetcher(_url: str, _headers: Mapping[str, str]) -> tuple[int, dict[str, Any]]:
        nonlocal upstream_calls
        upstream_calls += 1
        return 503, {}

    async def _noop_sleep(_delay: float) -> None:
        return None

    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0])
    adapter = R16FeatureFlagsAdapter(
        static_defaults=_sample_flags(),
        circuit_breaker=cb,
        upstream_url="https://flags.growthbook.example.com/api/v1/features",
        upstream_fetcher=_failing_fetcher,
        retry_policy=RetryPolicy(max_retries=3),
        sleep_fn=_noop_sleep,
    )
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        # 5 failed syncs (each doing 1 + 3 = 4 attempts) trip the circuit breaker
        for _ in range(5):
            res = await adapter.sync_from_upstream(tenant_id="tenant-a", correlation_id="corr-cb")
            assert res.synced is False
            assert res.degraded_fallback_used is True
            assert res.error is not None
            assert res.error.code == OWN14_PROVIDER_UNAVAILABLE
            assert res.error.retryable is True

        assert upstream_calls == 20
        assert cb.state == CircuitState.OPEN

        # 6th call with open circuit must short-circuit with 0 upstream calls and <500ms fallback
        t0 = time.perf_counter()
        eval_res, event, err_env = await adapter.evaluate_with_fallback(
            tenant_id="tenant-a",
            flag_key="fast_muxer",
            subject_id="subj-fallback",
            refresh_upstream=True,
            correlation_id="corr-open",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert upstream_calls == 20  # No additional upstream calls while open
        assert elapsed_ms < 500.0
        assert eval_res.degraded_fallback_used is True
        assert err_env is not None
        assert err_env.code == OWN14_PROVIDER_UNAVAILABLE
        assert err_env.degraded_fallback_used is True
        assert err_env.details["reason"] == "circuit_breaker_open"
        _assert_matches_own14_schema(event, schema)
    finally:
        await adapter.aclose()


# ---------------------------------------------------------------------------
# 7. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    policy_calls = 0
    backend_down = False

    def _policy(_tenant: str, _principal: str, role: str, permission: str) -> bool:
        nonlocal policy_calls
        policy_calls += 1
        if backend_down:
            raise RuntimeError("authz backend timeout")
        if role == "viewer":
            return permission in {"flags:evaluate", "assignments:read"}
        if role == "operator":
            return True
        return False

    rbac = RBACAuthorizer(policy_fn=_policy, zed_token_ttl_seconds=60.0, clock=lambda: now[0])

    # First read populates ZedToken cache
    d1 = rbac.authorize(
        tenant_id="t1",
        principal_id="u1",
        role="viewer",
        permission="flags:evaluate",
        zed_token="zed-abc",
    )
    assert d1.allowed is True and d1.cache_hit is False
    assert policy_calls == 1

    # Second read within 60s hits cache even if backend is down
    backend_down = True
    now[0] += 30.0
    d2 = rbac.authorize(
        tenant_id="t1",
        principal_id="u1",
        role="viewer",
        permission="flags:evaluate",
        zed_token="zed-abc",
    )
    assert d2.allowed is True and d2.cache_hit is True
    assert policy_calls == 1

    # Write operation NEVER uses cache and MUST fail closed when backend is down
    with pytest.raises(RBACAuthorizationError, match="failed closed"):
        rbac.authorize(
            tenant_id="t1",
            principal_id="u2",
            role="operator",
            permission="assignments:write",
            zed_token="zed-abc",
        )

    # After 60s TTL expires, cached read expires and fails closed too
    now[0] += 30.1
    assert rbac.purge_expired() == 1
    with pytest.raises(RBACAuthorizationError, match="failed closed"):
        rbac.authorize(
            tenant_id="t1",
            principal_id="u1",
            role="viewer",
            permission="flags:evaluate",
            zed_token="zed-abc",
        )


# ---------------------------------------------------------------------------
# 8. OTel Non-Blocking 1000-Event Ring Buffer [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_events() -> None:
    otel = OTelRingBufferEmitter(max_events=1000)
    for idx in range(1250):
        otel.record_span(f"op.{idx}", status="OK", attributes={"seq": idx})

    assert len(otel) == 1000
    assert otel.capacity == 1000
    assert otel.total_emitted == 1250
    assert otel.dropped_count == 250

    spans = otel.snapshot()
    assert spans[0].attributes["seq"] == 250
    assert spans[-1].attributes["seq"] == 1249
    assert re.match(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$", spans[-1].traceparent)

    drained = otel.drain()
    assert len(drained) == 1000
    assert len(otel) == 0


# ---------------------------------------------------------------------------
# 9. aiohttp REST API, Tenant Isolation, IDOR (404), Idempotency (201/200/409), SSE
# ---------------------------------------------------------------------------


async def test_http_assignments_idempotency_and_cross_tenant_idor() -> None:
    repo = AssignmentRepository(":memory:")
    adapter = R16FeatureFlagsAdapter(repository=repo, static_defaults=_sample_flags())
    app = build_application(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    async with TestClient(TestServer(app)) as client:
        # Health check
        health = await client.get(f"{ENDPOINT_BASE_PATH}/health")
        assert health.status == 200
        health_body = await health.json()
        assert health_body["feature_id"] == FEATURE_ID
        assert health_body["circuit_state"] == "closed"

        # 201 Created on new assignment
        r1 = await client.post(
            f"{ENDPOINT_BASE_PATH}/assignments",
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="idem-1"),
            json={"flag_key": "ab_player_ui", "subject_id": "user-7"},
        )
        assert r1.status == 201
        b1 = await r1.json()
        assert b1["idempotent_replay"] is False
        assignment_id = b1["assignment"]["id"]

        # 200 OK on identical idempotent replay
        r2 = await client.post(
            f"{ENDPOINT_BASE_PATH}/assignments",
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="idem-1"),
            json={"flag_key": "ab_player_ui", "subject_id": "user-7"},
        )
        assert r2.status == 200
        b2 = await r2.json()
        assert b2["idempotent_replay"] is True
        assert b2["assignment"]["id"] == assignment_id

        # 409 Conflict when same Idempotency-Key is reused with different payload
        r3 = await client.post(
            f"{ENDPOINT_BASE_PATH}/assignments",
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="idem-1"),
            json={"flag_key": "ab_player_ui", "subject_id": "user-DIFFERENT"},
        )
        assert r3.status == 409
        b3 = await r3.json()
        assert b3["error"]["code"] == "IDEMPOTENCY_CONFLICT"

        # Different tenant can use the same Idempotency-Key -> 201 Created
        r_other = await client.post(
            f"{ENDPOINT_BASE_PATH}/assignments",
            headers=_auth_headers(tenant_id="tenant-b", idempotency_key="idem-1"),
            json={"flag_key": "ab_player_ui", "subject_id": "user-99"},
        )
        assert r_other.status == 201

        # Cross-tenant IDOR GET must return 404 (not 403)
        idor = await client.get(
            f"{ENDPOINT_BASE_PATH}/assignments/{assignment_id}",
            headers=_auth_headers(tenant_id="tenant-b", role="viewer", zed_token="z1"),
        )
        assert idor.status == 404

        # Same-tenant GET succeeds (200) and lists only tenant-a records
        own_get = await client.get(
            f"{ENDPOINT_BASE_PATH}/assignments/{assignment_id}",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="z1"),
        )
        assert own_get.status == 200
        own_list = await client.get(
            f"{ENDPOINT_BASE_PATH}/assignments",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="z1"),
        )
        assert own_list.status == 200
        list_body = await own_list.json()
        assert list_body["count"] == 1
        assert list_body["assignments"][0]["tenant_id"] == "tenant-a"

        # Verify SQLite table name & schema directly
        row_count = repo._conn.execute(f"SELECT COUNT(*) FROM {SQLITE_TABLE_NAME}").fetchone()[0]
        assert row_count == 2


async def test_http_evaluate_rbac_ssrf_sync_and_sse_streaming() -> None:
    async def _failing_fetcher(_url: str, _headers: Mapping[str, str]) -> tuple[int, dict[str, Any]]:
        return 503, {}

    async def _noop_sleep(_delay: float) -> None:
        return None

    adapter = R16FeatureFlagsAdapter(
        static_defaults=_sample_flags(),
        upstream_url="https://flags.growthbook.example.com/api/v1/features",
        upstream_fetcher=_failing_fetcher,
        retry_policy=RetryPolicy(max_retries=1),
        sleep_fn=_noop_sleep,
    )
    app = build_application(adapter)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    async with TestClient(TestServer(app)) as client:
        # Viewer can evaluate (with ZedToken cache hit on second call)
        ev1 = await client.post(
            f"{ENDPOINT_BASE_PATH}/evaluate",
            headers=_auth_headers(role="viewer", zed_token="zed-read-1"),
            json={"flag_key": "fast_muxer", "subject_id": "user-10"},
        )
        assert ev1.status == 200
        ev1_body = await ev1.json()
        assert ev1_body["rbac_cache_hit"] is False
        _assert_matches_own14_schema(ev1_body["cloudevent"], schema)

        ev2 = await client.post(
            f"{ENDPOINT_BASE_PATH}/evaluate",
            headers=_auth_headers(role="viewer", zed_token="zed-read-1"),
            json={"flag_key": "fast_muxer", "subject_id": "user-10"},
        )
        assert ev2.status == 200
        assert (await ev2.json())["rbac_cache_hit"] is True

        # Viewer denied on write/sync (403)
        denied = await client.post(
            f"{ENDPOINT_BASE_PATH}/sync",
            headers=_auth_headers(role="viewer"),
        )
        assert denied.status == 403

        # SSRF URL blocked on /sync (400)
        ssrf_resp = await client.post(
            f"{ENDPOINT_BASE_PATH}/sync",
            headers=_auth_headers(role="operator"),
            json={"upstream_url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert ssrf_resp.status == 400
        assert (await ssrf_resp.json())["error"]["code"] == "SSRF_BLOCKED"

        # Upstream 503 on /sync returns 503 with OWN14_PROVIDER_UNAVAILABLE & fallback
        sync_resp = await client.post(
            f"{ENDPOINT_BASE_PATH}/sync",
            headers=_auth_headers(role="operator", correlation_id="corr-sync-503"),
        )
        assert sync_resp.status == 503
        sync_body = await sync_resp.json()
        assert sync_body["degraded_fallback_used"] is True
        assert sync_body["error"]["code"] == OWN14_PROVIDER_UNAVAILABLE
        assert sync_body["error"]["correlation_id"] == "corr-sync-503"

        # SSE progress streaming
        sse_resp = await client.get(
            f"{ENDPOINT_BASE_PATH}/stream?subject_id=user-55&flags=fast_muxer,ab_player_ui",
            headers=_auth_headers(role="viewer", zed_token="zed-sse"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        raw_stream = await sse_resp.text()
        events = [block for block in raw_stream.strip().split("\n\n") if block.strip()]
        assert len(events) == 4  # started + 2 evaluations + complete
        assert events[0].startswith("event: progress\n")
        assert events[1].startswith("event: evaluation\n")
        assert events[2].startswith("event: evaluation\n")
        assert events[3].startswith("event: complete\n")

        first_eval_data = json.loads(events[1].split("data: ", 1)[1])
        _assert_matches_own14_schema(first_eval_data["cloudevent"], schema)
        complete_data = json.loads(events[3].split("data: ", 1)[1])
        assert complete_data["progress_pct"] == 100
        assert complete_data["completed"] == 2
