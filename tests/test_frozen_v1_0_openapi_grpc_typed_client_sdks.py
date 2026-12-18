"""Comprehensive tests for R13-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import copy
import json
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from sdk.v1 import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    CONTRACT_TIER,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    FROZEN_SPEC_VERSION,
    GATEWAY_AUTH_SLA_MS,
    OTEL_RING_BUFFER_CAPACITY,
    OWNER_REPO,
    SQLITE_TABLE,
    ApiGatewayAuthEngine,
    ApiKeyGrantStore,
    AuthorizationError,
    AuthPrincipal,
    CircuitBreaker,
    CircuitBreakerConfig,
    FeatureFlags,
    FrozenSdkGatewayService,
    FrozenSpecCodegenEngine,
    FrozenSpecViolationError,
    OTelSpanRingBuffer,
    ProviderUnavailableError,
    SchemaValidationError,
    SSRFValidationError,
    StandaloneRBACEngine,
    UpstreamRetryableError,
    build_default_frozen_v1_contract,
    compute_spec_fingerprint,
    create_app,
    validate_upstream_url,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "core-unique"
    / "com.aether.r13.frozen_v1_0_openapi_grpc_typed_client_sdks.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Pure-Stdlib JSON Schema Validator Helper for Core-Unique Contract Verification
# ---------------------------------------------------------------------------


def _validate_against_schema(instance: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a CloudEvent dict against the R13-F16 Core-Unique JSON Schema."""

    def _check_obj(obj: dict[str, Any], subschema: dict[str, Any], path: str) -> None:
        assert isinstance(obj, dict), f"{path} must be an object"
        for req in subschema.get("required", ()):
            assert req in obj, f"{path} missing required key '{req}'"

        props = subschema.get("properties", {})
        if subschema.get("additionalProperties") is False:
            extra = set(obj.keys()) - set(props.keys())
            assert not extra, f"{path} has unexpected keys: {extra}"

        if "not" in subschema and "anyOf" in subschema["not"]:
            for forbidden in subschema["not"]["anyOf"]:
                req_forbidden = forbidden.get("required", ())
                assert not all(k in obj for k in req_forbidden), (
                    f"{path} contains forbidden secret keys: {req_forbidden}"
                )

        for key, val in obj.items():
            if key not in props:
                continue
            rule = props[key]
            _check_value(val, rule, f"{path}.{key}")

    def _check_value(val: Any, rule: dict[str, Any], path: str) -> None:
        allowed_types = rule.get("type")
        if isinstance(allowed_types, str):
            allowed_types = [allowed_types]

        if val is None:
            assert allowed_types and "null" in allowed_types, f"{path} cannot be null"
            return

        if allowed_types:
            type_ok = False
            for t in allowed_types:
                if t == "string" and isinstance(val, str):
                    type_ok = True
                elif t == "object" and isinstance(val, dict):
                    type_ok = True
                elif t == "array" and isinstance(val, list):
                    type_ok = True
                elif t == "boolean" and isinstance(val, bool):
                    type_ok = True
                elif t == "number" and not isinstance(val, bool) and isinstance(val, (int, float)):
                    type_ok = True
            assert type_ok, f"{path} value {val!r} does not match types {allowed_types}"

        if "const" in rule:
            assert val == rule["const"], f"{path}: expected const {rule['const']!r}, got {val!r}"
        if "enum" in rule:
            assert val in rule["enum"], f"{path}: {val!r} not in enum {rule['enum']}"
        if "pattern" in rule and isinstance(val, str):
            assert re.match(rule["pattern"], val), f"{path}: {val!r} does not match {rule['pattern']}"
        if "minLength" in rule and isinstance(val, str):
            assert len(val) >= rule["minLength"], f"{path} shorter than {rule['minLength']}"
        if "maxLength" in rule and isinstance(val, str):
            assert len(val) <= rule["maxLength"], f"{path} longer than {rule['maxLength']}"
        if "minimum" in rule and isinstance(val, (int, float)):
            assert val >= rule["minimum"], f"{path} < {rule['minimum']}"
        if isinstance(val, list):
            if rule.get("uniqueItems"):
                assert len(val) == len(set(val)), f"{path} has duplicate items"
            item_rule = rule.get("items")
            if item_rule:
                for idx, item in enumerate(val):
                    _check_value(item, item_rule, f"{path}[{idx}]")
        if isinstance(val, dict):
            _check_obj(val, rule, path)

    _check_obj(instance, schema, "$")


# ---------------------------------------------------------------------------
# 1. Core-Unique Contract Schema Validation
# ---------------------------------------------------------------------------


def test_core_unique_schema_file_and_cloudevent_validation() -> None:
    assert SCHEMA_PATH.exists(), f"Missing schema file at {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["data"]["properties"]["contract_tier"]["const"] == CONTRACT_TIER
    assert schema["properties"]["data"]["properties"]["owner_repo"]["const"] == OWNER_REPO
    assert schema["properties"]["data"]["properties"]["feature_id"]["const"] == FEATURE_ID

    with ApiKeyGrantStore(":memory:") as store:
        service = FrozenSdkGatewayService(store=store)
        principal = AuthPrincipal(tenant_id="tenant-alpha", subject="admin-1", roles=frozenset({"admin"}))
        issued, grant_evt = service.issue_api_key(
            principal=principal,
            idempotency_key="idem-schema-1",
            subject="ci-bot",
            scopes=["downloads:write", "downloads:read"],
        )
        _validate_against_schema(grant_evt, schema)

        _, verify_evt = service.verify_gateway_request(
            tenant_id="tenant-alpha",
            raw_api_key=issued.raw_api_key or "",
            required_scope="downloads:write",
            request_payload={"source_url": "https://cdn.example.com/v.mp4", "format_id": "1080p"},
            schema_name="DownloadJobRequest",
        )
        _validate_against_schema(verify_evt, schema)

        _, revoke_evt = service.revoke_api_key(principal=principal, grant_id=issued.record.id)
        _validate_against_schema(revoke_evt, schema)

        # Ensure schema rejects any accidental plaintext secret field
        bad_evt = copy.deepcopy(grant_evt)
        bad_evt["data"]["plaintext_secret"] = "leaked"
        with pytest.raises(AssertionError):
            _validate_against_schema(bad_evt, schema)


# ---------------------------------------------------------------------------
# 2. Schema-First Python, TypeScript & gRPC Codegen + Frozen Fingerprint Lock
# ---------------------------------------------------------------------------


def test_schema_first_codegen_determinism_and_immutability() -> None:
    engine = FrozenSpecCodegenEngine(strict_lock=True)
    bundle_1 = engine.generate_bundle(languages=("python", "typescript", "grpc"))
    bundle_2 = engine.generate_bundle(languages=("python", "typescript", "grpc"))

    assert bundle_1.spec_version == FROZEN_SPEC_VERSION
    assert bundle_1.spec_fingerprint_sha256 == bundle_2.spec_fingerprint_sha256
    assert bundle_1.artifacts == bundle_2.artifacts
    assert bundle_1.artifact_checksums == bundle_2.artifact_checksums

    # Python SDK must compile cleanly under Python 3.13
    py_code = bundle_1.artifacts["python"]
    compile(py_code, "<generated_python_sdk>", "exec")
    assert "@dataclass(frozen=True, slots=True)" in py_code
    assert "class DownloadJobRequest:" in py_code
    assert "class SuperVideoDownloaderV1Client:" in py_code
    assert "async def create_download_job(" in py_code
    assert bundle_1.spec_fingerprint_sha256 in py_code

    # TypeScript SDK must contain interfaces, typed fetch client, and fingerprint
    ts_code = bundle_1.artifacts["typescript"]
    assert "export interface DownloadJobRequest {" in ts_code
    assert "export class SuperVideoDownloaderV1Client {" in ts_code
    assert "async createDownloadJob(" in ts_code
    assert "await fetch(" in ts_code
    assert bundle_1.spec_fingerprint_sha256 in ts_code

    # gRPC proto3 stub
    proto_code = bundle_1.artifacts["grpc"]
    assert 'syntax = "proto3";' in proto_code
    assert "package aether.supervideodownloader.v1;" in proto_code
    assert "service SuperVideoDownloaderV1Service {" in proto_code

    # Frozen v1.0 immutability: mutating the contract must fail fingerprint check
    mutated = build_default_frozen_v1_contract()
    mutated["info"]["version"] = "1.0.1-drift"
    assert compute_spec_fingerprint(mutated) != engine.fingerprint
    with pytest.raises(FrozenSpecViolationError):
        engine.generate_bundle(spec=mutated)

    # Unsupported language raises SchemaValidationError
    with pytest.raises(SchemaValidationError):
        engine.generate_bundle(languages=("cobol",))


# ---------------------------------------------------------------------------
# 3. API Key Grant/Verify/Revoke, Zero-Plaintext-At-Rest & <15ms Gateway SLA
# ---------------------------------------------------------------------------


def test_api_key_lifecycle_zero_plaintext_and_gateway_sla(tmp_path: Path) -> None:
    db_file = tmp_path / "grants_f16.sqlite3"
    clock_state = [datetime.now(UTC)]

    with ApiKeyGrantStore(db_file) as store:
        codegen = FrozenSpecCodegenEngine()
        auth = ApiGatewayAuthEngine(store, codegen, now_provider=lambda: clock_state[0])
        service = FrozenSdkGatewayService(store=store, codegen_engine=codegen, auth_engine=auth)
        admin = AuthPrincipal(tenant_id="tenant-1", subject="ops-admin", roles=frozenset({"admin"}))

        issued, event = service.issue_api_key(
            principal=admin,
            idempotency_key="idem-key-001",
            subject="worker-svc",
            scopes=["downloads:write", "downloads:read"],
            expires_in_seconds=300,
        )
        assert issued.http_status == 201
        assert issued.replayed is False
        assert issued.raw_api_key is not None
        raw_key = issued.raw_api_key

        # ZERO plaintext secret at rest: check SQLite dump, public dict, CloudEvent, and OTel spans
        raw_db_text = store.raw_dump_all_text()
        assert raw_key not in raw_db_text
        assert raw_key not in json.dumps(issued.record.to_public_dict())
        assert raw_key not in json.dumps(event)
        for span in service.otel.snapshot():
            assert raw_key not in json.dumps(span.attributes)
        assert SQLITE_TABLE == "supervideodownloader_api_key_grants_f16"

        # <15ms gateway auth + schema validation SLA across 50 requests
        latencies: list[float] = []
        valid_payload = {
            "source_url": "https://cdn.example.com/clip.mp4",
            "format_id": "bestvideo",
            "max_bitrate_kbps": 8000,
            "extract_audio": False,
            "tags": ["hd", "v1"],
        }
        for _ in range(50):
            res, _ = service.verify_gateway_request(
                tenant_id="tenant-1",
                raw_api_key=raw_key,
                required_scope="downloads:write",
                request_payload=valid_payload,
                schema_name="DownloadJobRequest",
            )
            assert res.authenticated is True
            assert res.authorized is True
            assert res.schema_valid is True
            assert res.latency_ms < GATEWAY_AUTH_SLA_MS
            latencies.append(res.latency_ms)
        assert (sum(latencies) / len(latencies)) < GATEWAY_AUTH_SLA_MS

        # Missing scope -> authenticated=True, authorized=False
        res_scope, _ = service.verify_gateway_request(
            tenant_id="tenant-1",
            raw_api_key=raw_key,
            required_scope="keys:revoke",
        )
        assert res_scope.authenticated is True
        assert res_scope.authorized is False

        # Invalid schema payload -> authenticated=True, authorized=True, schema_valid=False
        res_bad_schema, _ = service.verify_gateway_request(
            tenant_id="tenant-1",
            raw_api_key=raw_key,
            required_scope="downloads:write",
            request_payload={"source_url": 12345, "format_id": "mp4"},
            schema_name="DownloadJobRequest",
        )
        assert res_bad_schema.authenticated is True
        assert res_bad_schema.authorized is True
        assert res_bad_schema.schema_valid is False

        # Unknown extra field -> schema_valid=False
        res_extra, _ = service.verify_gateway_request(
            tenant_id="tenant-1",
            raw_api_key=raw_key,
            required_scope="downloads:write",
            request_payload={"source_url": "https://a.com/x", "format_id": "mp4", "evil": True},
            schema_name="DownloadJobRequest",
        )
        assert res_extra.schema_valid is False

        # Wrong secret with same prefix -> authenticated=False
        tampered_key = f"{issued.record.key_prefix}_tampered_secret_value"
        res_tampered, _ = service.verify_gateway_request(
            tenant_id="tenant-1",
            raw_api_key=tampered_key,
            required_scope="downloads:write",
        )
        assert res_tampered.authenticated is False
        assert res_tampered.reason == "invalid_credentials"

        # Expiry check via injected clock
        clock_state[0] = clock_state[0] + timedelta(seconds=301)
        res_expired, _ = service.verify_gateway_request(
            tenant_id="tenant-1",
            raw_api_key=raw_key,
            required_scope="downloads:write",
        )
        assert res_expired.authenticated is False
        assert res_expired.reason == "key_expired"

        # Restore clock and test revocation
        clock_state[0] = clock_state[0] - timedelta(seconds=301)
        revoked, _ = service.revoke_api_key(principal=admin, grant_id=issued.record.id)
        assert revoked.status == "REVOKED"
        res_revoked, _ = service.verify_gateway_request(
            tenant_id="tenant-1",
            raw_api_key=raw_key,
            required_scope="downloads:write",
        )
        assert res_revoked.authenticated is False


# ---------------------------------------------------------------------------
# 4. SSRF Protection ([SES-1])
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://registry.example.com/spec",
        "file:///etc/passwd",
        "https://user:pass@registry.example.com/spec",
        "https://localhost/spec",
        "https://127.0.0.1/spec",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.5/spec",
        "https://172.16.0.10/spec",
        "https://192.168.1.1/spec",
        "https://[::1]/spec",
        "https://service.internal/spec",
        "https://printer.local/spec",
    ],
)
def test_ssrf_blocks_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url, resolver=lambda _h: ["93.184.216.34"])


def test_ssrf_blocks_dns_rebinding_to_private_ip_and_allows_public_https() -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://rebind.example.com/v1/spec",
            resolver=lambda _h: ["10.20.30.40"],
        )

    valid = validate_upstream_url(
        "https://registry.example.com/v1/spec",
        allowed_hosts=frozenset({"registry.example.com"}),
        resolver=lambda _h: ["93.184.216.34"],
    )
    assert valid == "https://registry.example.com/v1/spec"


# ---------------------------------------------------------------------------
# 5. Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes ([SES-1])
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    eval_calls = {"count": 0}
    should_crash = [False]

    def evaluator(principal: AuthPrincipal, permission: str) -> bool:
        eval_calls["count"] += 1
        if should_crash[0]:
            raise RuntimeError("Policy backend unreachable")
        return "admin" in principal.roles or permission == "keys:read"

    rbac = StandaloneRBACEngine(
        zed_cache_ttl_s=60.0,
        clock=lambda: now[0],
        policy_evaluator=evaluator,
    )
    viewer = AuthPrincipal(
        tenant_id="tenant-rbac",
        subject="viewer-1",
        roles=frozenset({"viewer"}),
        zed_token="zed-tok-abc",
    )

    # First read populates 60s ZedToken cache
    assert rbac.authorize(viewer, "keys:read") is True
    assert eval_calls["count"] == 1
    assert rbac.cache_misses == 1

    # Second read within 60s hits cache even if backend crashes
    should_crash[0] = True
    now[0] += 30.0
    assert rbac.authorize(viewer, "keys:read") is True
    assert eval_calls["count"] == 1
    assert rbac.cache_hits == 1

    # Write operations ALWAYS bypass cache and fail closed when evaluator fails
    admin = AuthPrincipal(
        tenant_id="tenant-rbac",
        subject="admin-1",
        roles=frozenset({"admin"}),
        zed_token="zed-tok-admin",
    )
    assert rbac.authorize(admin, "keys:write") is False
    with pytest.raises(AuthorizationError):
        rbac.require(admin, "keys:write")

    # After 60s TTL expires, cached read misses and fails closed when evaluator is down
    now[0] += 31.0
    assert rbac.authorize(viewer, "keys:read") is False


# ---------------------------------------------------------------------------
# 6. Circuit Breaker (5 fails / 30s), 3 Jittered Retries & <500ms Fallback
# ---------------------------------------------------------------------------


async def test_circuit_breaker_retries_open_recovery_and_fallback() -> None:
    clock = [0.0]
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    cb = CircuitBreaker(
        CircuitBreakerConfig(failure_threshold=5, recovery_timeout_s=30.0, max_retries=3),
        clock=lambda: clock[0],
        rng=lambda lo, hi: (lo + hi) / 2.0,
        sleeper=fake_sleep,
    )

    attempts = {"n": 0}

    async def always_503(_url: str, _langs: Any) -> dict[str, Any]:
        attempts["n"] += 1
        raise UpstreamRetryableError(503, "Upstream overloaded")

    with ApiKeyGrantStore(":memory:") as store:
        service = FrozenSdkGatewayService(
            store=store,
            circuit_breaker=cb,
            upstream_codegen_client=always_503,
            dns_resolver=lambda _h: ["93.184.216.34"],
        )
        dev = AuthPrincipal(tenant_id="tenant-cb", subject="dev-1", roles=frozenset({"developer"}))

        start = time.perf_counter()
        bundle, evt, err_env = await service.generate_sdks(
            principal=dev,
            languages=("python", "typescript"),
            upstream_registry_url="https://registry.example.com/v1/spec",
            allow_fallback=True,
            correlation_id="corr-cb-1",
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        # 1 initial attempt + 3 jittered retries = 4 failures
        assert attempts["n"] == 4
        assert len(sleeps) == 3
        assert bundle.degraded_fallback_used is True
        assert elapsed_ms < FALLBACK_SLA_MS
        assert evt["data"]["degraded_fallback_used"] is True
        assert err_env is not None
        assert err_env.code == "CORE_PROVIDER_UNAVAILABLE"
        assert err_env.retryable is True
        assert err_env.degraded_fallback_used is True
        assert err_env.correlation_id == "corr-cb-1"

        # One more failure pushes consecutive_failures to 5 -> circuit OPENS
        with pytest.raises(ProviderUnavailableError):
            await service.generate_sdks(
                principal=dev,
                languages=("python",),
                upstream_registry_url="https://registry.example.com/v1/spec",
                allow_fallback=False,
            )
        assert cb.state == "OPEN"
        prev_attempts = attempts["n"]

        # While OPEN, upstream is NOT called at all (immediate fallback)
        bundle_open, _, err_open = await service.generate_sdks(
            principal=dev,
            languages=("python",),
            upstream_registry_url="https://registry.example.com/v1/spec",
            allow_fallback=True,
        )
        assert attempts["n"] == prev_attempts
        assert bundle_open.degraded_fallback_used is True
        assert err_open is not None and err_open.details["circuit_state"] == "OPEN"

        # After 30s recovery timeout, circuit enters HALF_OPEN
        clock[0] += 30.5
        assert cb.state == "HALF_OPEN"


# ---------------------------------------------------------------------------
# 7. OTel 1000-Event Ring Buffer & Redaction ([SES-3])
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_capacity_and_secret_redaction() -> None:
    buf = OTelSpanRingBuffer(capacity=OTEL_RING_BUFFER_CAPACITY)
    for i in range(1250):
        buf.emit(
            f"span.{i}",
            attributes={
                "index": i,
                "api_key": "svd_v1_abcd1234_supersecret",
                "raw_value": "svd_v1_ffff0000_hidden",
                "tenant_id": "t-1",
            },
        )
    assert len(buf) == 1000
    snap = buf.snapshot()
    assert snap[0].name == "span.250"
    assert snap[-1].name == "span.1249"
    assert snap[-1].attributes["api_key"] == "[REDACTED]"
    assert snap[-1].attributes["raw_value"] == "[REDACTED]"
    assert snap[-1].attributes["tenant_id"] == "t-1"


# ---------------------------------------------------------------------------
# 8. End-to-End aiohttp REST + SSE Tests (Idempotency, IDOR 404, SSRF, SSE)
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_and_sse_end_to_end() -> None:
    store = ApiKeyGrantStore(":memory:")
    service = FrozenSdkGatewayService(
        store=store,
        flags=FeatureFlags(),
        dns_resolver=lambda _h: ["93.184.216.34"],
    )
    app = create_app(service)

    async with TestClient(TestServer(app)) as client:
        # 1. Health endpoint
        resp = await client.get(f"{API_BASE_PATH}/health")
        assert resp.status == 200
        health = await resp.json()
        assert health["feature_id"] == FEATURE_ID
        assert health["spec_version"] == FROZEN_SPEC_VERSION
        assert health["feature_flags"]["enable_openapi_codegen"] is True

        # 2. Issue API key -> 201
        headers_a = {
            "X-Tenant-ID": "tenant-a",
            "X-Subject": "alice",
            "X-Roles": "admin",
            "Idempotency-Key": "idem-http-1",
            "X-Correlation-ID": "corr-http-1",
        }
        body_a = {"subject": "svc-a", "scopes": ["downloads:write", "downloads:read"], "expires_in_seconds": 3600}
        r_create = await client.post(f"{API_BASE_PATH}/api-keys", headers=headers_a, json=body_a)
        assert r_create.status == 201
        created = await r_create.json()
        assert created["replayed"] is False
        raw_api_key = created["api_key"]
        grant_id = created["grant"]["grant_id"]
        assert raw_api_key.startswith("svd_v1_")

        # 3. Idempotent replay (same payload) -> 200, api_key=None
        r_replay = await client.post(f"{API_BASE_PATH}/api-keys", headers=headers_a, json=body_a)
        assert r_replay.status == 200
        replayed = await r_replay.json()
        assert replayed["replayed"] is True
        assert replayed["api_key"] is None
        assert replayed["grant"]["grant_id"] == grant_id

        # 4. Idempotency conflict (different payload) -> 409
        r_conflict = await client.post(
            f"{API_BASE_PATH}/api-keys",
            headers=headers_a,
            json={"subject": "svc-different", "scopes": ["downloads:read"], "expires_in_seconds": 60},
        )
        assert r_conflict.status == 409

        # 5. Cross-tenant IDOR on GET and REVOKE -> 404
        headers_b = {"X-Tenant-ID": "tenant-b", "X-Subject": "mallory", "X-Roles": "admin"}
        r_idor_get = await client.get(f"{API_BASE_PATH}/api-keys/{grant_id}", headers=headers_b)
        assert r_idor_get.status == 404
        r_idor_revoke = await client.post(f"{API_BASE_PATH}/api-keys/{grant_id}/revoke", headers=headers_b)
        assert r_idor_revoke.status == 404

        # 6. Tenant A GET succeeds with ZedToken read cache
        r_get_a = await client.get(
            f"{API_BASE_PATH}/api-keys/{grant_id}",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "alice", "X-Roles": "viewer", "X-Zed-Token": "z1"},
        )
        assert r_get_a.status == 200
        assert (await r_get_a.json())["grant"]["grant_id"] == grant_id

        # 7. Gateway verify -> 200 for Tenant A, 401 for Tenant B, 422 for bad schema
        r_verify_ok = await client.post(
            f"{API_BASE_PATH}/gateway/verify",
            headers={"X-Tenant-ID": "tenant-a", "X-API-Key": raw_api_key},
            json={
                "required_scope": "downloads:write",
                "schema_name": "DownloadJobRequest",
                "request_payload": {"source_url": "https://video.example.com/1", "format_id": "720p"},
            },
        )
        assert r_verify_ok.status == 200
        assert (await r_verify_ok.json())["result"]["latency_ms"] < GATEWAY_AUTH_SLA_MS

        r_verify_cross = await client.post(
            f"{API_BASE_PATH}/gateway/verify",
            headers={"X-Tenant-ID": "tenant-b", "X-API-Key": raw_api_key},
            json={"required_scope": "downloads:write"},
        )
        assert r_verify_cross.status == 401

        r_verify_422 = await client.post(
            f"{API_BASE_PATH}/gateway/verify",
            headers={"X-Tenant-ID": "tenant-a", "X-API-Key": raw_api_key},
            json={
                "required_scope": "downloads:write",
                "schema_name": "DownloadJobRequest",
                "request_payload": {"source_url": "https://video.example.com/1"},
            },
        )
        assert r_verify_422.status == 422

        # 8. Codegen endpoint: success, SSRF block (400), frozen drift (409), RBAC denied (403)
        r_codegen = await client.post(
            f"{API_BASE_PATH}/codegen",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "dev", "X-Roles": "developer"},
            json={"languages": ["python", "typescript"]},
        )
        assert r_codegen.status == 200
        cg_data = await r_codegen.json()
        assert "python" in cg_data["artifacts"]
        assert "typescript" in cg_data["artifacts"]

        r_ssrf = await client.post(
            f"{API_BASE_PATH}/codegen",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "dev", "X-Roles": "developer"},
            json={"languages": ["python"], "upstream_registry_url": "http://169.254.169.254/latest"},
        )
        assert r_ssrf.status == 400
        assert (await r_ssrf.json())["code"] == "SSRF_BLOCKED"

        drifted_spec = build_default_frozen_v1_contract()
        drifted_spec["info"]["title"] = "Tampered"
        r_drift = await client.post(
            f"{API_BASE_PATH}/codegen",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "dev", "X-Roles": "developer"},
            json={"languages": ["python"], "spec": drifted_spec},
        )
        assert r_drift.status == 409
        assert (await r_drift.json())["code"] == "FROZEN_SPEC_VIOLATION"

        r_rbac_deny = await client.post(
            f"{API_BASE_PATH}/codegen",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "viewer", "X-Roles": "viewer"},
            json={"languages": ["python"]},
        )
        assert r_rbac_deny.status == 403

        # 9. SSE progress stream
        r_sse = await client.get(
            f"{API_BASE_PATH}/stream?languages=python,typescript",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "viewer", "X-Roles": "viewer"},
        )
        assert r_sse.status == 200
        assert "text/event-stream" in r_sse.headers["Content-Type"]
        sse_body = await r_sse.text()
        assert "event: progress" in sse_body
        assert "event: complete" in sse_body
        assert '"progress_pct": 100' in sse_body

        # 10. Revoke API key -> 200, then verify -> 401
        r_revoke = await client.post(
            f"{API_BASE_PATH}/api-keys/{grant_id}/revoke",
            headers={"X-Tenant-ID": "tenant-a", "X-Subject": "alice", "X-Roles": "admin"},
        )
        assert r_revoke.status == 200
        assert (await r_revoke.json())["grant"]["status"] == "REVOKED"

        r_verify_after_revoke = await client.post(
            f"{API_BASE_PATH}/gateway/verify",
            headers={"X-Tenant-ID": "tenant-a", "X-API-Key": raw_api_key},
            json={"required_scope": "downloads:write"},
        )
        assert r_verify_after_revoke.status == 401
