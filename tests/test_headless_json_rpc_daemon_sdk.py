from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from core.headless import (
    CLOUDEVENT_TYPE,
    CONTRACT_FROZEN_QUARTER,
    CONTRACT_OWNER,
    CONTRACT_REFS,
    ENDPOINT_PREFIX,
    LEGAL_ENTITY_ISOLATION,
    PROVIDER_UNAVAILABLE_CODE,
    SCHEMA_VERSION,
    SQLITE_TABLE_NAME,
    AuthorizationDeniedError,
    CircuitBreaker,
    CryptoVerifier,
    CryptographicVerificationError,
    FeatureFlagStore,
    HeadlessDaemonRepository,
    HeadlessJsonRpcDaemonService,
    LocalAuthzEvaluator,
    LocalGhostDaemonPool,
    OTelRingBufferEmitter,
    PolicyCycleError,
    PolicyDAG,
    PolicyRuleNode,
    ProviderUnavailableError,
    SchemaValidationError,
    SSRFBlockedError,
    VerificationCheckRequest,
    create_headless_app,
    default_policy_dag,
    parse_json_rpc_request,
    validate_url_ssrf,
)


class _FailingDaemonPool:
    """Deterministic failing daemon pool for [SES-2] circuit breaker & offline fallback tests."""

    def __init__(self, fail_times: int = 100) -> None:
        self.fail_times = fail_times
        self.calls = 0

    async def dispatch(
        self,
        *,
        method: str,
        params: dict[str, Any],
        tenant_id: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError(f"gd3 pool degraded on attempt {self.calls}")
        return {
            "job_id": f"gd3-recovered-{self.calls}",
            "status": "QUEUED",
            "correlation_id": correlation_id,
        }


class _ManualClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _build_service(
    *,
    daemon_pool: Any = None,
    feature_flags: FeatureFlagStore | None = None,
    policy_dag: PolicyDAG | None = None,
    clock: _ManualClock | None = None,
    retry_base_delay_seconds: float = 0.002,
) -> tuple[HeadlessJsonRpcDaemonService, CryptoVerifier]:
    clk = clock or _ManualClock()
    verifier = CryptoVerifier(
        {
            "key-main": b"super-secret-r13-f05-signing-key-2026",
            "key-alt": b"secondary-tenant-key-r13-f05",
        }
    )
    authz = LocalAuthzEvaluator(
        principal_roles={
            "alice-admin": {"tenant-a": {"admin"}},
            "bob-admin": {"tenant-b": {"admin"}},
            "viewer-a": {"tenant-a": {"viewer"}},
            "auditor-a": {"tenant-a": {"auditor"}},
        },
        rebac_tuples={("rebac-owner", "owner", "tenant:tenant-a")},
        zed_token_ttl_seconds=60.0,
        clock=clk,
    )
    service = HeadlessJsonRpcDaemonService(
        repository=HeadlessDaemonRepository(":memory:"),
        policy_dag=policy_dag or default_policy_dag(),
        crypto_verifier=verifier,
        authz=authz,
        daemon_pool=daemon_pool or LocalGhostDaemonPool(),
        circuit_breaker=CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clk),
        otel_emitter=OTelRingBufferEmitter(capacity=1000),
        feature_flags=feature_flags or FeatureFlagStore(),
        max_retries=3,
        retry_base_delay_seconds=retry_base_delay_seconds,
    )
    return service, verifier


def _signed_rpc_body(
    verifier: CryptoVerifier,
    *,
    method: str,
    params: dict[str, Any],
    req_id: str | int = "req-1",
    key_id: str = "key-main",
    algorithm: str = "ed25519-hmac-sha256",
    schema_version: str = SCHEMA_VERSION,
) -> dict[str, Any]:
    canonical = {
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "schema_version": schema_version,
    }
    env = verifier.sign_envelope(canonical, key_id=key_id, algorithm=algorithm)
    return {
        **canonical,
        "id": req_id,
        "signature_envelope": env.to_dict(),
    }


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


# ---------------------------------------------------------------------------
# FR01: Tenant isolation, Idempotency-Key (201/200/409), Cross-tenant IDOR 404
# ---------------------------------------------------------------------------


async def test_fr01_idempotency_create_replay_conflict_and_cross_tenant_idor() -> None:
    service, verifier = _build_service()
    app = create_headless_app(service)
    async with TestClient(TestServer(app)) as client:
        body = _signed_rpc_body(
            verifier,
            method="aria2.addUri",
            params={"uris": ["https://cdn.example.com/media/clip.mp4"]},
            req_id=101,
        )
        headers_a = {
            "X-Tenant-Id": "tenant-a",
            "X-Principal": "alice-admin",
            "Idempotency-Key": "idem-clip-001",
            "X-Correlation-Id": "corr-001",
        }

        # 201 Create
        resp1 = await client.post(f"{ENDPOINT_PREFIX}/rpc", json=body, headers=headers_a)
        assert resp1.status == 201
        assert resp1.headers["X-CloudEvent-Type"] == CLOUDEVENT_TYPE
        data1 = await resp1.json()
        assert data1["jsonrpc"] == "2.0"
        assert data1["id"] == 101
        assert data1["result"]["idempotent_replay"] is False
        record_id = data1["result"]["record_id"]
        job_id = data1["result"]["job_id"]
        checksum1 = data1["result"]["audit_checksum"]
        assert len(checksum1) == 64

        # 200 Idempotent replay
        resp2 = await client.post(f"{ENDPOINT_PREFIX}/rpc", json=body, headers=headers_a)
        assert resp2.status == 200
        data2 = await resp2.json()
        assert data2["result"]["idempotent_replay"] is True
        assert data2["result"]["record_id"] == record_id
        assert data2["result"]["audit_checksum"] == checksum1

        # 409 Conflict when same Idempotency-Key is reused with different payload
        diff_body = _signed_rpc_body(
            verifier,
            method="aria2.addUri",
            params={"uris": ["https://cdn.example.com/media/other.mp4"]},
            req_id=102,
        )
        resp3 = await client.post(f"{ENDPOINT_PREFIX}/rpc", json=diff_body, headers=headers_a)
        assert resp3.status == 409
        err3 = await resp3.json()
        assert err3["error"]["data"]["error_code"] == "IDEMPOTENCY_CONFLICT"

        # Separate tenant can reuse the same Idempotency-Key independently
        headers_b = {
            "X-Tenant-Id": "tenant-b",
            "X-Principal": "bob-admin",
            "Idempotency-Key": "idem-clip-001",
        }
        resp_b = await client.post(f"{ENDPOINT_PREFIX}/rpc", json=diff_body, headers=headers_b)
        assert resp_b.status == 201

        # 200 Own-tenant record lookup
        get_own = await client.get(
            f"{ENDPOINT_PREFIX}/records/{record_id}",
            headers={"X-Tenant-Id": "tenant-a", "X-Principal": "alice-admin"},
        )
        assert get_own.status == 200
        rec_json = await get_own.json()
        assert rec_json["id"] == record_id

        # 404 Cross-tenant IDOR on GET /records/{record_id}
        get_idor = await client.get(
            f"{ENDPOINT_PREFIX}/records/{record_id}",
            headers={"X-Tenant-Id": "tenant-b", "X-Principal": "bob-admin"},
        )
        assert get_idor.status == 404

        # 404 Cross-tenant IDOR on SSE stream
        sse_idor = await client.get(
            f"{ENDPOINT_PREFIX}/records/{record_id}/events",
            headers={"X-Tenant-Id": "tenant-b", "X-Principal": "bob-admin"},
        )
        assert sse_idor.status == 404

        # 404 Cross-tenant IDOR on gd3.getStatus
        status_idor_body = _signed_rpc_body(
            verifier,
            method="gd3.getStatus",
            params={"job_id": job_id},
            req_id=103,
        )
        rpc_idor = await client.post(
            f"{ENDPOINT_PREFIX}/rpc",
            json=status_idor_body,
            headers={"X-Tenant-Id": "tenant-b", "X-Principal": "bob-admin", "Idempotency-Key": "idem-idor-1"},
        )
        assert rpc_idor.status == 404


# ---------------------------------------------------------------------------
# FR02: Schema validation, SSRF protection, and async SSE progress streaming
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/secret",
        "http://localhost/admin",
        "http://sub.localhost/admin",
        "http://service.internal/api",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.10/router",
        "http://[::1]/loopback",
        "http://[::ffff:127.0.0.1]/mapped",
        "http://2130706433/decimal-loopback",
        "http://0x7f000001/hex-loopback",
        "http://0177.0.0.1/octal-loopback",
        "file:///etc/passwd",
        "ftp://example.com/file.mp4",
        "gopher://example.com/1",
        "https://user:pass@cdn.example.com/video.mp4",
    ],
)
def test_fr02_ssrf_blocks_dangerous_urls(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_url_ssrf(bad_url)


def test_fr02_schema_validation_rejects_malformed_requests() -> None:
    assert validate_url_ssrf("https://cdn.example.com/video.mp4") == "https://cdn.example.com/video.mp4"

    with pytest.raises(SchemaValidationError):
        parse_json_rpc_request({"jsonrpc": "1.0", "schema_version": "1.0", "id": 1, "method": "aria2.addUri", "params": {"uris": ["https://example.com/a"]}})

    with pytest.raises(SchemaValidationError):
        parse_json_rpc_request({"jsonrpc": "2.0", "schema_version": "2.0", "id": 1, "method": "aria2.addUri", "params": {"uris": ["https://example.com/a"]}})

    with pytest.raises(SchemaValidationError):
        parse_json_rpc_request({"jsonrpc": "2.0", "schema_version": "1.0", "id": True, "method": "aria2.addUri", "params": {"uris": ["https://example.com/a"]}})

    with pytest.raises(SchemaValidationError):
        parse_json_rpc_request({"jsonrpc": "2.0", "schema_version": "1.0", "id": "1", "method": "unknown.op", "params": {}})

    with pytest.raises(SchemaValidationError):
        parse_json_rpc_request({"jsonrpc": "2.0", "schema_version": "1.0", "id": "1", "method": "gd3.submitJob", "params": {"url": "https://example.com/v.mp4", "checksum_algorithm": "blake99"}})


async def test_fr02_sse_progress_streaming_and_http_validation() -> None:
    service, verifier = _build_service()
    app = create_headless_app(service)
    async with TestClient(TestServer(app)) as client:
        # Bad JSON returns 400
        bad_json = await client.post(
            f"{ENDPOINT_PREFIX}/rpc",
            data="not-json",
            headers={"Content-Type": "application/json", "X-Tenant-Id": "tenant-a", "X-Principal": "alice-admin", "Idempotency-Key": "k1"},
        )
        assert bad_json.status == 400

        # SSRF over HTTP returns 400
        ssrf_body = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "http://169.254.169.254/latest/meta-data/"},
        )
        ssrf_resp = await client.post(
            f"{ENDPOINT_PREFIX}/rpc",
            json=ssrf_body,
            headers={"X-Tenant-Id": "tenant-a", "X-Principal": "alice-admin", "Idempotency-Key": "k-ssrf"},
        )
        assert ssrf_resp.status == 400
        assert (await ssrf_resp.json())["error"]["data"]["error_code"] == "SSRF_BLOCKED"

        # Valid job creation + SSE streaming
        ok_body = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "https://cdn.example.com/video.mp4", "checksum_algorithm": "sha256", "expected_checksum": "a" * 64},
        )
        create_resp = await client.post(
            f"{ENDPOINT_PREFIX}/rpc",
            json=ok_body,
            headers={"X-Tenant-Id": "tenant-a", "X-Principal": "alice-admin", "Idempotency-Key": "k-sse-1"},
        )
        assert create_resp.status == 201
        record_id = (await create_resp.json())["result"]["record_id"]

        sse_resp = await client.get(
            f"{ENDPOINT_PREFIX}/records/{record_id}/events",
            headers={"X-Tenant-Id": "tenant-a", "X-Principal": "viewer-a"},
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        raw_sse = await sse_resp.text()
        assert "event: queued" in raw_sse
        assert "event: verifying" in raw_sse
        assert "event: terminal" in raw_sse
        assert record_id in raw_sse


# ---------------------------------------------------------------------------
# FR03: SQLite schema, checksummed state transitions, 100% tamper detection
# ---------------------------------------------------------------------------


async def test_fr03_sqlite_schema_lifecycle_and_tamper_evident_audit_chain() -> None:
    service, verifier = _build_service()
    try:
        # Verify exact SQLite table name & columns
        cols = [
            row["name"]
            for row in service.repository.connection.execute(f"PRAGMA table_info({SQLITE_TABLE_NAME})").fetchall()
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

        # 1. Submit job
        body1 = _signed_rpc_body(verifier, method="gd3.submitJob", params={"url": "https://cdn.example.com/movie.mkv"}, req_id=1)
        st1, r1, _ = await service.execute_rpc(
            raw_body=body1,
            tenant_id="tenant-a",
            idempotency_key="lifecycle-1",
            principal="alice-admin",
        )
        assert st1 == 201
        job_id = r1["result"]["job_id"]

        # 2. Get status
        body2 = _signed_rpc_body(verifier, method="gd3.getStatus", params={"job_id": job_id}, req_id=2)
        st2, r2, _ = await service.execute_rpc(
            raw_body=body2,
            tenant_id="tenant-a",
            idempotency_key="lifecycle-2",
            principal="alice-admin",
        )
        assert st2 == 201
        assert r2["result"]["previous_checksum"] == r1["result"]["audit_checksum"]

        # 3. Pause job
        body3 = _signed_rpc_body(verifier, method="gd3.pauseJob", params={"job_id": job_id}, req_id=3)
        st3, r3, _ = await service.execute_rpc(
            raw_body=body3,
            tenant_id="tenant-a",
            idempotency_key="lifecycle-3",
            principal="alice-admin",
        )
        assert st3 == 201
        assert r3["result"]["status"] == "PAUSED"
        assert r3["result"]["previous_checksum"] == r2["result"]["audit_checksum"]

        # 4. Verify audit chain via RPC
        body4 = _signed_rpc_body(verifier, method="gd3.verifyAuditChain", params={}, req_id=4)
        st4, r4, _ = await service.execute_rpc(
            raw_body=body4,
            tenant_id="tenant-a",
            idempotency_key="lifecycle-4",
            principal="alice-admin",
        )
        assert st4 == 201
        assert r4["result"]["daemon_result"]["valid"] is True
        assert r4["result"]["daemon_result"]["checked_records"] == 3

        # Verify UNIQUE(tenant_id, idempotency_key) constraint directly
        with pytest.raises(sqlite3.IntegrityError):
            service.repository.connection.execute(
                f"INSERT INTO {SQLITE_TABLE_NAME} VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("dup-id", "tenant-a", "lifecycle-1", "QUEUED", "{}", "0" * 64, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            )

        # Direct SQL tamper on row 2 -> 100% detected!
        tampered_id = r2["result"]["record_id"]
        service.repository.connection.execute(
            f"UPDATE {SQLITE_TABLE_NAME} SET status = 'TAMPERED' WHERE id = ?",
            (tampered_id,),
        )
        service.repository.connection.commit()

        report = service.verify_audit_chain(tenant_id="tenant-a", principal="auditor-a")
        assert report["valid"] is False
        assert report["tampered_record_id"] == tampered_id
        assert report["reason"] == "audit_checksum_mismatch"
    finally:
        service.close()


# ---------------------------------------------------------------------------
# [SES-2]: Circuit breaker (5 failures / 30s), 3 jittered retries, <500ms fallback
# ---------------------------------------------------------------------------


async def test_ses2_circuit_breaker_jittered_retries_and_offline_fallback_under_500ms() -> None:
    clock = _ManualClock(5000.0)
    failing_pool = _FailingDaemonPool(fail_times=100)
    service, verifier = _build_service(
        daemon_pool=failing_pool,
        clock=clock,
        retry_base_delay_seconds=0.002,
    )
    try:
        body = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "https://cdn.example.com/fallback.mp4"},
        )
        t0 = time.perf_counter()
        status_code, resp, ce = await service.execute_rpc(
            raw_body=body,
            tenant_id="tenant-a",
            idempotency_key="fallback-1",
            principal="alice-admin",
            correlation_id="corr-fb-1",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert status_code == 201
        assert elapsed_ms < 500.0
        # 1 initial attempt + 3 retries = 4 attempts
        assert failing_pool.calls == 4
        assert resp["result"]["status"] == "DEGRADED_FALLBACK"
        assert resp["result"]["degraded_fallback_used"] is True
        pe = resp["result"]["provider_error"]
        assert pe["code"] == PROVIDER_UNAVAILABLE_CODE
        assert pe["retryable"] is True
        assert pe["degraded_fallback_used"] is True
        assert pe["correlation_id"] == "corr-fb-1"
        assert ce.data["degraded_fallback_used"] is True
        assert ce.data["provider_error"]["code"] == PROVIDER_UNAVAILABLE_CODE

        # Next call triggers 5th failure -> CircuitBreaker opens immediately!
        body2 = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "https://cdn.example.com/fallback2.mp4"},
        )
        await service.execute_rpc(
            raw_body=body2,
            tenant_id="tenant-a",
            idempotency_key="fallback-2",
            principal="alice-admin",
        )
        assert service.circuit_breaker.state == "OPEN"
        calls_when_opened = failing_pool.calls

        # While OPEN, calls short-circuit with 0 pool attempts
        body3 = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "https://cdn.example.com/fallback3.mp4"},
        )
        _, resp3, _ = await service.execute_rpc(
            raw_body=body3,
            tenant_id="tenant-a",
            idempotency_key="fallback-3",
            principal="alice-admin",
        )
        assert failing_pool.calls == calls_when_opened
        assert resp3["result"]["provider_error"]["details"]["reason"] == "circuit_breaker_open"

        # Advance 30s -> HALF_OPEN
        clock.advance(30.0)
        assert service.circuit_breaker.state == "HALF_OPEN"
    finally:
        service.close()


async def test_ses2_raises_503_when_offline_fallback_disabled() -> None:
    service, verifier = _build_service(
        daemon_pool=_FailingDaemonPool(fail_times=10),
        feature_flags=FeatureFlagStore({"offline_fallback_enabled": False}),
        retry_base_delay_seconds=0.001,
    )
    try:
        body = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "https://cdn.example.com/no-fallback.mp4"},
        )
        with pytest.raises(ProviderUnavailableError) as exc_info:
            await service.execute_rpc(
                raw_body=body,
                tenant_id="tenant-a",
                idempotency_key="no-fb-1",
                principal="alice-admin",
            )
        assert exc_info.value.http_status == 503
        assert exc_info.value.envelope.code == PROVIDER_UNAVAILABLE_CODE
        assert exc_info.value.envelope.degraded_fallback_used is False
    finally:
        service.close()


# ---------------------------------------------------------------------------
# PolicyDAG, CryptoVerifier, Cycle Detection, Fail-Closed & Latency SLA
# ---------------------------------------------------------------------------


def test_policy_dag_cycle_detection_unknown_rule_and_crypto_verification() -> None:
    # Cycle detection
    with pytest.raises(PolicyCycleError):
        PolicyDAG(
            [
                PolicyRuleNode(node_id="a", rule_type="require_tenant", depends_on=("b",)),
                PolicyRuleNode(node_id="b", rule_type="require_tenant", depends_on=("a",)),
            ]
        )

    # Missing dependency detection
    with pytest.raises(PolicyCycleError):
        PolicyDAG([PolicyRuleNode(node_id="a", rule_type="require_tenant", depends_on=("missing",))])

    # Fail-closed on unknown rule_type
    dag_unknown = PolicyDAG([PolicyRuleNode(node_id="u", rule_type="nonexistent_rule")])
    res_u = dag_unknown.evaluate(
        tenant_id="tenant-a",
        method="aria2.addUri",
        params={"uris": ["https://cdn.example.com/1.mp4"]},
        payload_digest="a" * 64,
        signature_verified=True,
        feature_flags=FeatureFlagStore(),
    )
    assert res_u.allowed is False
    assert any("unknown_rule_type" in r for r in res_u.denied_reasons)

    # CryptoVerifier HMAC-SHA256 & ed25519-hmac-sha256 + app.checksum integration
    verifier = CryptoVerifier({"k1": b"secret-k1"})
    payload = {"jsonrpc": "2.0", "method": "aria2.addUri", "params": {"uris": ["https://example.com/a"]}, "schema_version": "1.0"}
    env_hmac = verifier.sign_envelope(payload, key_id="k1", algorithm="hmac-sha256")
    env_ed = verifier.sign_envelope(payload, key_id="k1", algorithm="ed25519-hmac-sha256")
    assert len(env_hmac.signature) == 64
    assert len(env_ed.signature) == 128
    assert verifier.verify_envelope(payload, env_hmac) is True
    assert verifier.verify_envelope(payload, env_ed) is True

    # Tampered payload fails closed
    tampered = {**payload, "method": "gd3.pauseJob"}
    assert verifier.verify_envelope(tampered, env_ed) is False

    # app.checksum matchChecksum integration
    digest = verifier.compute_digest(b"hello-world")
    assert verifier.verify_file_checksum({"sha256": digest}, f"{digest}  file.bin") == "sha256"


async def test_crypto_tampered_signature_rejected_with_401() -> None:
    service, verifier = _build_service()
    try:
        body = _signed_rpc_body(
            verifier,
            method="aria2.addUri",
            params={"uris": ["https://cdn.example.com/a.mp4"]},
        )
        # Tamper with params after signing
        body["params"] = {"uris": ["https://cdn.example.com/b.mp4"]}
        with pytest.raises(CryptographicVerificationError) as exc_info:
            await service.execute_rpc(
                raw_body=body,
                tenant_id="tenant-a",
                idempotency_key="bad-sig-1",
                principal="alice-admin",
            )
        assert exc_info.value.http_status == 401
    finally:
        service.close()


def test_verification_latency_sla_p99_cold_and_cached() -> None:
    service, verifier = _build_service()
    try:
        cold_latencies: list[float] = []
        for i in range(30):
            params = {"uris": [f"https://cdn.example.com/cold-{i}.mp4"]}
            canonical = {"jsonrpc": "2.0", "method": "aria2.addUri", "params": params, "schema_version": "1.0"}
            env = verifier.sign_envelope(canonical, key_id="key-main")
            req = VerificationCheckRequest(
                tenant_id="tenant-a",
                method="aria2.addUri",
                params=params,
                signature_envelope=env,
            )
            res = service.verify_request(req, principal="auditor-a", zed_token="zed-sla")
            assert res.verified is True
            assert res.cache_hit is False
            cold_latencies.append(res.latency_ms)

        # Cached iterations against first payload
        warm_params = {"uris": ["https://cdn.example.com/cold-0.mp4"]}
        warm_canonical = {"jsonrpc": "2.0", "method": "aria2.addUri", "params": warm_params, "schema_version": "1.0"}
        warm_env = verifier.sign_envelope(warm_canonical, key_id="key-main")
        warm_req = VerificationCheckRequest(
            tenant_id="tenant-a",
            method="aria2.addUri",
            params=warm_params,
            signature_envelope=warm_env,
        )
        cached_latencies: list[float] = []
        for _ in range(100):
            res = service.verify_request(warm_req, principal="auditor-a", zed_token="zed-sla")
            assert res.verified is True
            assert res.cache_hit is True
            cached_latencies.append(res.latency_ms)

        assert _percentile(cold_latencies, 99) < 45.0
        assert _percentile(cached_latencies, 99) < 12.0
    finally:
        service.close()


# ---------------------------------------------------------------------------
# [SES-1] RBAC / ReBAC & 60s ZedToken read cache (fail-closed writes)
# ---------------------------------------------------------------------------


def test_ses1_rbac_rebac_zed_token_60s_cache_and_fail_closed_writes() -> None:
    clock = _ManualClock(100.0)
    authz = LocalAuthzEvaluator(
        principal_roles={
            "viewer-a": {"tenant-a": {"viewer"}},
            "op-a": {"tenant-a": {"operator"}},
        },
        rebac_tuples={("rebac-user", "can_verify", "tenant:tenant-a")},
        zed_token_ttl_seconds=60.0,
        clock=clock,
    )

    # First read populates ZedToken cache
    allowed1, hit1 = authz.check(principal="viewer-a", tenant_id="tenant-a", action="read", is_write=False, zed_token="zt-1")
    assert allowed1 is True and hit1 is False

    # Within 60s -> cache hit
    clock.advance(59.0)
    allowed2, hit2 = authz.check(principal="viewer-a", tenant_id="tenant-a", action="read", is_write=False, zed_token="zt-1")
    assert allowed2 is True and hit2 is True

    # After 60s -> cache expires
    clock.advance(2.0)
    allowed3, hit3 = authz.check(principal="viewer-a", tenant_id="tenant-a", action="read", is_write=False, zed_token="zt-1")
    assert allowed3 is True and hit3 is False

    # Writes ALWAYS bypass ZedToken cache and fail closed
    w_ok, w_hit = authz.check(principal="op-a", tenant_id="tenant-a", action="write", is_write=True, zed_token="zt-1")
    assert w_ok is True and w_hit is False

    with pytest.raises(AuthorizationDeniedError):
        authz.authorize_or_raise(principal="viewer-a", tenant_id="tenant-a", action="write", is_write=True, zed_token="zt-1")

    # ReBAC tuple grants verify on tenant-a but denies tenant-b
    assert authz.check(principal="rebac-user", tenant_id="tenant-a", action="verify", is_write=False)[0] is True
    assert authz.check(principal="rebac-user", tenant_id="tenant-b", action="verify", is_write=False)[0] is False


# ---------------------------------------------------------------------------
# [SES-3] OTel 1000-event ring buffer & Feature flags + Adapter endpoints
# ---------------------------------------------------------------------------


def test_ses3_otel_ring_buffer_caps_at_1000_and_feature_flags_gate_policy() -> None:
    emitter = OTelRingBufferEmitter(capacity=1000)
    for i in range(1200):
        emitter.emit(
            name=f"span-{i}",
            tenant_id="tenant-a",
            correlation_id=f"c-{i}",
            status="OK",
            duration_ms=0.5,
        )
    assert emitter.count() == 1000
    snap = emitter.snapshot()
    assert snap[0].name == "span-200"
    assert snap[-1].name == "span-1199"

    # Disabling headless_rpc_enabled fails closed in PolicyDAG
    disabled_flags = FeatureFlagStore({"headless_rpc_enabled": False})
    dag = default_policy_dag()
    res = dag.evaluate(
        tenant_id="tenant-a",
        method="aria2.addUri",
        params={"uris": ["https://cdn.example.com/a.mp4"]},
        payload_digest="b" * 64,
        signature_verified=True,
        feature_flags=disabled_flags,
    )
    assert res.allowed is False
    assert any("feature_flag_disabled" in r for r in res.denied_reasons)


async def test_http_verify_audit_and_health_endpoints() -> None:
    service, verifier = _build_service()
    app = create_headless_app(service)
    async with TestClient(TestServer(app)) as client:
        # GET & HEAD /health (zero aiohttp allow_head warnings)
        h_get = await client.get(f"{ENDPOINT_PREFIX}/health")
        assert h_get.status == 200
        h_data = await h_get.json()
        assert h_data["contract_owner"] == CONTRACT_OWNER
        assert h_data["entity_isolation"] == LEGAL_ENTITY_ISOLATION

        h_head = await client.head(f"{ENDPOINT_PREFIX}/health")
        assert h_head.status == 200
        assert h_head.headers["X-Schema-Version"] == SCHEMA_VERSION

        # POST /verify
        verify_body = _signed_rpc_body(
            verifier,
            method="aria2.addUri",
            params={"uris": ["https://cdn.example.com/check.mp4"]},
        )
        v_resp = await client.post(
            f"{ENDPOINT_PREFIX}/verify",
            json=verify_body,
            headers={"X-Tenant-Id": "tenant-a", "X-Principal": "auditor-a"},
        )
        assert v_resp.status == 200
        v_data = await v_resp.json()
        assert v_data["verified"] is True
        assert v_data["signature_verified"] is True

        # GET /audit/verify
        a_resp = await client.get(
            f"{ENDPOINT_PREFIX}/audit/verify",
            headers={"X-Tenant-Id": "tenant-a", "X-Principal": "auditor-a"},
        )
        assert a_resp.status == 200
        assert (await a_resp.json())["valid"] is True


# ---------------------------------------------------------------------------
# OWN-18 CloudEvent Contract Schema Compliance
# ---------------------------------------------------------------------------


async def test_own18_contract_schema_file_and_cloudevent_alignment() -> None:
    schema_path = (
        Path(__file__).resolve().parent.parent
        / "contracts"
        / "own-18"
        / "com.aether.r13.headless_json_rpc_daemon_sdk.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["x-canonical-owner"] == "R13"
    assert schema["x-contract-owner"] == CONTRACT_OWNER
    assert tuple(schema["x-contract-refs"]) == CONTRACT_REFS
    assert schema["x-frozen-quarter"] == CONTRACT_FROZEN_QUARTER
    assert schema["x-entity-isolation"] == LEGAL_ENTITY_ISOLATION
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["x-sqlite-entity"] == SQLITE_TABLE_NAME

    service, verifier = _build_service()
    try:
        body = _signed_rpc_body(
            verifier,
            method="gd3.submitJob",
            params={"url": "https://cdn.example.com/contract.mp4"},
        )
        _, _, ce = await service.execute_rpc(
            raw_body=body,
            tenant_id="tenant-a",
            idempotency_key="contract-check-1",
            principal="alice-admin",
            correlation_id="corr-own18",
        )
        ce_dict = ce.to_dict()
        for req_field in schema["required"]:
            assert req_field in ce_dict
        for data_field in schema["properties"]["data"]["required"]:
            assert data_field in ce_dict["data"]
        assert ce_dict["type"] == CLOUDEVENT_TYPE
        assert ce_dict["source"] == ENDPOINT_PREFIX
        assert tuple(ce_dict["data"]["contract_refs"]) == CONTRACT_REFS
        assert ce_dict["data"]["frozen_quarter"] == CONTRACT_FROZEN_QUARTER
        assert ce_dict["data"]["entity_isolation"] == LEGAL_ENTITY_ISOLATION
    finally:
        service.close()
