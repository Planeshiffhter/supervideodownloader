"""Comprehensive pytest suite for R13-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode."""

from __future__ import annotations

import base64
import json
import sqlite3
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web

from security.e2ee import (
    ADAPTER_APP_KEY,
    AUDIT_LEDGER_TABLE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_BASE_PATH,
    FEATURE_ID,
    GRPC_CONTRACT,
    OTEL_RING_BUFFER_CAPACITY,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    CircuitBreaker,
    EncryptedVaultEnvelope,
    HttpUpstreamR08Client,
    OtelRingBufferEmitter,
    R08VaultConfig,
    R08VaultFeatureFlags,
    R08ZeroKnowledgeVaultAdapter,
    RelationTuple,
    SqliteSecurityAuditLedger,
    SSRFValidationError,
    UpstreamProviderError,
    ZanzibarRebacEvaluator,
    ZeroKnowledgeEnvelopeValidator,
    ZeroKnowledgeViolationError,
    compute_aad_binding_sha256,
    create_r08_vault_app,
    parse_relation_tuple,
    validate_upstream_url,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-19"
    / "com.aether.r13.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Test Helpers & Fixtures
# ---------------------------------------------------------------------------


def make_valid_envelope(
    *,
    tenant_id: str = "tenant-alpha",
    object_id: str = "vault:doc-001",
    key_id: str = "kms-client-key-v1",
    wrap_algorithm: str = "X25519-XChaCha20-Poly1305",
    ciphertext_raw: bytes = b"opaque-encrypted-vault-ciphertext-payload-bytes",
    nonce_len: int | None = None,
    tag_len: int = 16,
    aad_override: str | None = None,
) -> dict[str, str]:
    resolved_nonce_len = (
        nonce_len
        if nonce_len is not None
        else (24 if wrap_algorithm == "X25519-XChaCha20-Poly1305" else 12)
    )
    aad = (
        aad_override
        if aad_override is not None
        else compute_aad_binding_sha256(tenant_id, object_id, key_id, wrap_algorithm)
    )
    return {
        "ciphertext_b64": base64.b64encode(ciphertext_raw).decode("ascii"),
        "nonce_b64": base64.b64encode(b"\x11" * resolved_nonce_len).decode("ascii"),
        "aad_sha256": aad,
        "key_id": key_id,
        "wrap_algorithm": wrap_algorithm,
        "tag_b64": base64.b64encode(b"\x22" * tag_len).decode("ascii"),
    }


def assert_conforms_to_own19_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate CloudEvent against the OWN-19 Draft 2020-12 JSON schema constraints."""
    for field_name in schema["required"]:
        assert field_name in event, f"Missing required CloudEvent field: {field_name}"

    if schema.get("additionalProperties") is False:
        assert set(event.keys()) <= set(schema["properties"].keys())

    assert event["specversion"] == "1.0"
    assert event["source"] == ENDPOINT_BASE_PATH
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["datacontenttype"] == "application/json"

    data = event["data"]
    data_schema = schema["properties"]["data"]
    for field_name in data_schema["required"]:
        assert field_name in data, f"Missing required CloudEvent.data field: {field_name}"
    if data_schema.get("additionalProperties") is False:
        assert set(data.keys()) <= set(data_schema["properties"].keys())

    assert data["feature_id"] == FEATURE_ID
    assert data["owner"] == OWNER_ID
    assert data["contract_id"] == CONTRACT_ID
    assert data["grpc_contract"] == GRPC_CONTRACT
    assert data["operation"] in data_schema["properties"]["operation"]["enum"]
    assert data["status"] in data_schema["properties"]["status"]["enum"]
    assert len(data["audit_checksum"]) == 64


class FakeUpstreamR08Client:
    """Deterministic in-memory upstream R08 provider for resilience & fallback testing."""

    def __init__(self, *, outcomes: list[Exception | dict[str, Any]] | None = None) -> None:
        self._outcomes = list(outcomes or [])
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.closed = False

    def _next(self, op: str, details: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((op, details))
        if not self._outcomes:
            return {"ok": True, "allowed": True}
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    async def commit_vault_envelope(
        self,
        *,
        tenant_id: str,
        record_id: str,
        object_id: str,
        envelope: EncryptedVaultEnvelope,
        correlation_id: str,
    ) -> dict[str, Any]:
        return self._next(
            "commit_vault_envelope",
            {"tenant_id": tenant_id, "record_id": record_id, "object_id": object_id},
        )

    async def check_rebac(
        self,
        *,
        tenant_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
        zed_token: str | None,
        correlation_id: str,
    ) -> dict[str, Any]:
        return self._next(
            "check_rebac",
            {
                "tenant_id": tenant_id,
                "object_ref": object_ref,
                "relation": relation,
                "subject_ref": subject_ref,
            },
        )

    async def write_tuple(
        self,
        *,
        tenant_id: str,
        relation_tuple: RelationTuple,
        action: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        return self._next(
            "write_tuple",
            {"tenant_id": tenant_id, "tuple": relation_tuple.to_canonical_string(), "action": action},
        )

    async def close(self) -> None:
        self.closed = True


async def _noop_sleep(_seconds: float) -> None:
    return None


@pytest.fixture
async def vault_server(
    tmp_path: Path,
) -> AsyncIterator[Callable[..., Any]]:
    """Start an ephemeral aiohttp server hosting the R08 vault app and clean up cleanly."""
    runners: list[web.AppRunner] = []
    sessions: list[aiohttp.ClientSession] = []

    async def _start(
        adapter: R08ZeroKnowledgeVaultAdapter | None = None,
    ) -> tuple[str, aiohttp.ClientSession, R08ZeroKnowledgeVaultAdapter]:
        resolved = adapter or R08ZeroKnowledgeVaultAdapter(
            config=R08VaultConfig(db_path=tmp_path / f"vault_{len(runners)}.sqlite3"),
            sleep_fn=_noop_sleep,
        )
        app = create_r08_vault_app(adapter=resolved)
        assert app[ADAPTER_APP_KEY] is resolved
        runner = web.AppRunner(app)
        await runner.setup()
        runners.append(runner)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = runner.addresses[0][1]
        session = aiohttp.ClientSession()
        sessions.append(session)
        return f"http://127.0.0.1:{port}", session, resolved

    yield _start

    for session in sessions:
        if not session.closed:
            await session.close()
    for runner in runners:
        await runner.cleanup()


# ---------------------------------------------------------------------------
# 1. OWN-19 CloudEvent Schema Validation
# ---------------------------------------------------------------------------


def test_own19_schema_file_structure() -> None:
    assert SCHEMA_PATH.is_file()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["source"]["const"] == ENDPOINT_BASE_PATH
    data_props = schema["properties"]["data"]["properties"]
    assert data_props["feature_id"]["const"] == FEATURE_ID
    assert data_props["owner"]["const"] == OWNER_ID
    assert data_props["contract_id"]["const"] == CONTRACT_ID
    assert data_props["grpc_contract"]["const"] == GRPC_CONTRACT
    assert schema["additionalProperties"] is False
    assert schema["properties"]["data"]["additionalProperties"] is False


# ---------------------------------------------------------------------------
# 2. Zero-Knowledge E2EE Envelope Validator Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "wrap_algorithm",
    ["X25519-XChaCha20-Poly1305", "AES-256-GCM-HKDF"],
)
def test_zero_knowledge_validator_accepts_valid_envelopes(wrap_algorithm: str) -> None:
    validator = ZeroKnowledgeEnvelopeValidator()
    raw = make_valid_envelope(wrap_algorithm=wrap_algorithm)
    envelope = validator.validate_envelope(
        raw,
        tenant_id="tenant-alpha",
        object_id="vault:doc-001",
    )
    assert envelope.wrap_algorithm == wrap_algorithm
    assert len(envelope.envelope_integrity_sha256) == 64
    assert envelope.aad_sha256 == raw["aad_sha256"]


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "plaintext",
        "secret",
        "private_key",
        "decryption_key",
        "master_key",
        "password",
        "dek",
        "mnemonic",
    ],
)
def test_zero_knowledge_validator_rejects_plaintext_or_key_fields(forbidden_key: str) -> None:
    validator = ZeroKnowledgeEnvelopeValidator()
    payload = {
        "object_id": "vault:doc-001",
        "nested": {forbidden_key: "top-secret-raw-material"},
    }
    with pytest.raises(ZeroKnowledgeViolationError):
        validator.scan_for_plaintext_or_key_material(payload)


@pytest.mark.parametrize(
    "secret_text",
    [
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nabcdef\n-----END RSA PRIVATE KEY-----",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialValueForTest",
        "AKIAIOSFODNN7EXAMPLE",
    ],
)
def test_zero_knowledge_validator_rejects_raw_key_patterns_in_values(secret_text: str) -> None:
    validator = ZeroKnowledgeEnvelopeValidator()
    with pytest.raises(ZeroKnowledgeViolationError):
        validator.scan_for_plaintext_or_key_material({"metadata": [secret_text]})


def test_zero_knowledge_validator_rejects_bad_aad_nonce_tag_algorithm_and_extra_fields() -> None:
    validator = ZeroKnowledgeEnvelopeValidator()

    # Mismatched AAD binding
    bad_aad = make_valid_envelope(aad_override="0" * 64)
    with pytest.raises(ZeroKnowledgeViolationError, match="AAD binding"):
        validator.validate_envelope(bad_aad, tenant_id="tenant-alpha", object_id="vault:doc-001")

    # Wrong nonce length for XChaCha20 (12 instead of 24)
    bad_nonce = make_valid_envelope(wrap_algorithm="X25519-XChaCha20-Poly1305", nonce_len=12)
    with pytest.raises(ZeroKnowledgeViolationError, match="nonce length"):
        validator.validate_envelope(bad_nonce, tenant_id="tenant-alpha", object_id="vault:doc-001")

    # Wrong tag length (8 instead of 16)
    bad_tag = make_valid_envelope(tag_len=8)
    with pytest.raises(ZeroKnowledgeViolationError, match="authentication tag length"):
        validator.validate_envelope(bad_tag, tenant_id="tenant-alpha", object_id="vault:doc-001")

    # Unsupported algorithm
    bad_alg = make_valid_envelope()
    bad_alg["wrap_algorithm"] = "AES-128-ECB"
    with pytest.raises(ZeroKnowledgeViolationError, match="Unsupported wrap_algorithm"):
        validator.validate_envelope(bad_alg, tenant_id="tenant-alpha", object_id="vault:doc-001")

    # Unexpected extra field
    extra = make_valid_envelope()
    extra["unrecognized_field"] = "smuggled"
    with pytest.raises(ZeroKnowledgeViolationError, match="unexpected fields"):
        validator.validate_envelope(extra, tenant_id="tenant-alpha", object_id="vault:doc-001")

    # Short ciphertext (< 16 bytes)
    short_ct = make_valid_envelope(ciphertext_raw=b"short")
    with pytest.raises(ZeroKnowledgeViolationError, match="Decoded ciphertext length"):
        validator.validate_envelope(short_ct, tenant_id="tenant-alpha", object_id="vault:doc-001")

    # Invalid base64
    bad_b64 = make_valid_envelope()
    bad_b64["ciphertext_b64"] = "!!!not-base64!!!"
    with pytest.raises(ZeroKnowledgeViolationError, match="strict base64"):
        validator.validate_envelope(bad_b64, tenant_id="tenant-alpha", object_id="vault:doc-001")


# ---------------------------------------------------------------------------
# 3. Zanzibar Relationship Graph Evaluator, Cycle Safety & <6ms P99 SLA
# ---------------------------------------------------------------------------


def test_zanzibar_transitive_graph_rewrites_and_parent_inheritance() -> None:
    evaluator = ZanzibarRebacEvaluator()
    tenant = "tenant-z"

    # Hierarchy: vault:secret1 -> parent folder:team -> parent folder:org
    # Userset: folder:org#owner@group:secops#member, group:secops#member@group:eng#member, group:eng#member@user:alice
    tuples = [
        "vault:secret1#parent@folder:team",
        "folder:team#parent@folder:org",
        "folder:org#owner@group:secops#member",
        "group:secops#member@group:eng#member",
        "group:eng#member@user:alice",
        "vault:secret1#viewer@user:bob",
    ]
    for t in tuples:
        evaluator.add_tuple(parse_relation_tuple(tenant, t))

    # Alice inherits owner -> write & read through folder hierarchy + nested groups
    d_alice_write = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:secret1",
        relation="write",
        subject_ref="user:alice",
    )
    assert d_alice_write.allowed is True
    assert d_alice_write.cache_hit is False
    assert len(d_alice_write.resolution_path) >= 4

    # Bob has viewer -> read allowed, write denied
    d_bob_read = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:secret1",
        relation="read",
        subject_ref="user:bob",
    )
    d_bob_write = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:secret1",
        relation="write",
        subject_ref="user:bob",
    )
    assert d_bob_read.allowed is True
    assert d_bob_write.allowed is False

    # Cross-tenant isolation: tenant-other has no access
    d_other_tenant = evaluator.check(
        tenant_id="tenant-other",
        object_ref="vault:secret1",
        relation="read",
        subject_ref="user:alice",
    )
    assert d_other_tenant.allowed is False

    # Remove tuple revokes access on new ZedToken
    evaluator.remove_tuple(parse_relation_tuple(tenant, "vault:secret1#viewer@user:bob"))
    d_bob_after = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:secret1",
        relation="read",
        subject_ref="user:bob",
    )
    assert d_bob_after.allowed is False


def test_zanzibar_cycle_safety_for_parent_and_group_cycles() -> None:
    evaluator = ZanzibarRebacEvaluator()
    tenant = "tenant-cycle"

    for t in [
        "folder:a#parent@folder:b",
        "folder:b#parent@folder:a",
        "vault:v1#parent@folder:a",
        "group:g1#member@group:g2#member",
        "group:g2#member@group:g1#member",
        "folder:b#viewer@group:g1#member",
        "group:g2#member@user:authorized",
    ]:
        evaluator.add_tuple(parse_relation_tuple(tenant, t))

    denied = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:v1",
        relation="read",
        subject_ref="user:intruder",
    )
    assert denied.allowed is False

    allowed = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:v1",
        relation="read",
        subject_ref="user:authorized",
    )
    assert allowed.allowed is True


def test_zanzibar_cached_rebac_p99_under_6ms_and_60s_ttl_expiry() -> None:
    now = [1000.0]
    evaluator = ZanzibarRebacEvaluator(
        cache_ttl_seconds=60.0,
        cache_max_entries=16,
        clock=lambda: now[0],
    )
    tenant = "tenant-sla"
    zed_token = evaluator.add_tuple(
        parse_relation_tuple(tenant, "vault:fast#viewer@user:perf")
    )

    # Prime cache
    first = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:fast",
        relation="read",
        subject_ref="user:perf",
        zed_token=zed_token,
    )
    assert first.allowed is True
    assert first.cache_hit is False

    # Measure 200 cached evaluations
    latencies_ms: list[float] = []
    for _ in range(200):
        res = evaluator.check(
            tenant_id=tenant,
            object_ref="vault:fast",
            relation="read",
            subject_ref="user:perf",
            zed_token=zed_token,
        )
        assert res.allowed is True
        assert res.cache_hit is True
        latencies_ms.append(res.decision_latency_ms)

    latencies_ms.sort()
    p99_ms = latencies_ms[int(len(latencies_ms) * 0.99) - 1]
    assert p99_ms < 6.0, f"Expected cached ReBAC P99 < 6.0ms, got {p99_ms:.4f}ms"

    # Advance clock past 60s TTL -> entry expires
    now[0] += 61.0
    after_ttl = evaluator.check(
        tenant_id=tenant,
        object_ref="vault:fast",
        relation="read",
        subject_ref="user:perf",
        zed_token=zed_token,
    )
    assert after_ttl.cache_hit is False


# ---------------------------------------------------------------------------
# 4. SSRF Protection Tests ([SES-1])
# ---------------------------------------------------------------------------


def test_ssrf_allows_public_https_upstream() -> None:
    assert (
        validate_upstream_url("https://r08-vault.aether-security.example.com/v1")
        == "https://r08-vault.aether-security.example.com/v1"
    )


@pytest.mark.parametrize(
    "blocked_url",
    [
        "",
        "http://r08-vault.example.com/v1",
        "file:///etc/passwd",
        "ftp://r08-vault.example.com/v1",
        "https://user:pass@r08-vault.example.com/v1",
        "https://localhost/v1",
        "https://kms.local/v1",
        "https://kms.internal/v1",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/v1",
        "https://10.0.0.5/v1",
        "https://172.16.0.1/v1",
        "https://192.168.1.10/v1",
        "https://0.0.0.0/v1",
        "https://[::1]/v1",
        "https://[::ffff:127.0.0.1]/v1",
    ],
)
def test_ssrf_blocks_disallowed_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(blocked_url)


def test_http_upstream_client_enforces_ssrf_on_init() -> None:
    with pytest.raises(SSRFValidationError):
        HttpUpstreamR08Client("https://169.254.169.254/latest")


# ---------------------------------------------------------------------------
# 5. Circuit Breaker (5 fails / 30s), 3 Jittered Retries, Fail-Closed & <500ms Fallback
# ---------------------------------------------------------------------------


def test_circuit_breaker_5_failures_and_30s_recovery() -> None:
    now = [100.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=lambda: now[0],
    )
    assert cb.state == "CLOSED"
    for _ in range(4):
        cb.record_failure()
        assert cb.state == "CLOSED"
    cb.record_failure()
    assert cb.state == "OPEN"
    assert cb.allow_request() is False

    # Advance 29s -> still OPEN
    now[0] += 29.0
    assert cb.state == "OPEN"

    # Advance past 30s -> HALF_OPEN
    now[0] += 2.0
    assert cb.state == "HALF_OPEN"
    assert cb.allow_request() is True

    # Success closes circuit
    cb.record_success()
    assert cb.state == "CLOSED"
    assert cb.failure_count == 0


async def test_retries_on_429_and_5xx_then_succeeds() -> None:
    fake_upstream = FakeUpstreamR08Client(
        outcomes=[
            UpstreamProviderError("rate limited", status_code=429, retryable=True),
            UpstreamProviderError("gateway timeout", status_code=504, retryable=True),
            {"committed": True},
        ]
    )
    adapter = R08ZeroKnowledgeVaultAdapter(
        upstream_client=fake_upstream,
        sleep_fn=_noop_sleep,
    )
    try:
        status, payload = await adapter.store_vault_envelope(
            tenant_id="tenant-retry",
            idempotency_key="idem-retry-1",
            body={
                "object_id": "vault:retry-obj",
                "envelope": make_valid_envelope(
                    tenant_id="tenant-retry",
                    object_id="vault:retry-obj",
                ),
            },
            correlation_id="corr-retry-1234",
        )
        assert status == 201
        assert payload["status"] == "STORED"
        assert len(fake_upstream.calls) == 3
        assert adapter.circuit_breaker.state == "CLOSED"
    finally:
        await adapter.close()


async def test_fail_closed_write_and_sub_500ms_local_rebac_read_fallback() -> None:
    # 6 consecutive 503 failures will exhaust 3 retries (4 attempts) on write, then trip circuit on next call
    fake_upstream = FakeUpstreamR08Client(
        outcomes=[
            UpstreamProviderError("down", status_code=503, retryable=True)
            for _ in range(10)
        ]
    )
    adapter = R08ZeroKnowledgeVaultAdapter(
        upstream_client=fake_upstream,
        sleep_fn=_noop_sleep,
    )
    try:
        # Seed local ReBAC graph so deterministic fallback has a known ALLOW decision
        adapter.rebac.add_tuple(
            parse_relation_tuple("tenant-fb", "vault:secret-fb#viewer@user:sam")
        )

        # Fail-closed write on upstream outage
        t0 = time.perf_counter()
        w_status, w_body = await adapter.store_vault_envelope(
            tenant_id="tenant-fb",
            idempotency_key="idem-fail-closed-1",
            body={
                "object_id": "vault:secret-fb",
                "envelope": make_valid_envelope(
                    tenant_id="tenant-fb",
                    object_id="vault:secret-fb",
                ),
            },
            correlation_id="corr-fail-closed-1",
        )
        write_elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert w_status == 503
        assert w_body["code"] == PROVIDER_UNAVAILABLE_CODE
        assert w_body["retryable"] is True
        assert w_body["degraded_fallback_used"] is False
        assert w_body["correlation_id"] == "corr-fail-closed-1"
        assert write_elapsed_ms < 500.0
        # Ensure nothing was written to SQLite ledger (fail-closed)
        assert adapter.ledger.get_by_idempotency_key("tenant-fb", "idem-fail-closed-1") is None

        # Read ReBAC check falls back deterministically to local cached graph in <500ms
        t1 = time.perf_counter()
        r_status, r_body = await adapter.evaluate_rebac(
            tenant_id="tenant-fb",
            object_ref="vault:secret-fb",
            relation="read",
            subject_ref="user:sam",
            zed_token=None,
            correlation_id="corr-fallback-read-1",
        )
        fallback_elapsed_ms = (time.perf_counter() - t1) * 1000.0
        assert r_status == 200
        assert r_body["allowed"] is True
        assert r_body["degraded_fallback_used"] is True
        assert r_body["fallback_envelope"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert r_body["fallback_envelope"]["degraded_fallback_used"] is True
        assert adapter.circuit_breaker.state == "OPEN"
        assert fallback_elapsed_ms < 500.0
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 6. End-to-End aiohttp REST + Idempotency + IDOR + SSE + SQLite Tests
# ---------------------------------------------------------------------------


async def test_e2e_store_idempotency_201_200_409_idor_404_and_sqlite_schema(
    vault_server: Callable[..., Any],
    tmp_path: Path,
) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    db_file = tmp_path / "audit_ledger_e2e.sqlite3"
    adapter = R08ZeroKnowledgeVaultAdapter(
        config=R08VaultConfig(db_path=db_file),
        sleep_fn=_noop_sleep,
    )
    base_url, session, _ = await vault_server(adapter=adapter)
    endpoint = f"{base_url}{ENDPOINT_BASE_PATH}"

    envelope = make_valid_envelope(tenant_id="tenant-a", object_id="vault:rec-1")
    body = {"object_id": "vault:rec-1", "envelope": envelope}
    headers = {
        "X-Tenant-Id": "tenant-a",
        "Idempotency-Key": "idem-key-001",
        "X-Correlation-Id": "corr-e2e-0001",
    }

    # 201 Created on first store
    async with session.post(endpoint, json=body, headers=headers) as resp1:
        assert resp1.status == 201
        data1 = await resp1.json()
        record_id = data1["record_id"]
        assert data1["idempotent_replay"] is False
        assert_conforms_to_own19_schema(data1["cloudevent"], schema)

    # 200 OK on identical idempotent replay
    async with session.post(endpoint, json=body, headers=headers) as resp2:
        assert resp2.status == 200
        data2 = await resp2.json()
        assert data2["record_id"] == record_id
        assert data2["idempotent_replay"] is True

    # 409 Conflict on same Idempotency-Key with different payload
    diff_envelope = make_valid_envelope(
        tenant_id="tenant-a",
        object_id="vault:rec-1",
        ciphertext_raw=b"different-encrypted-ciphertext-payload-bytes",
    )
    async with session.post(
        endpoint,
        json={"object_id": "vault:rec-1", "envelope": diff_envelope},
        headers=headers,
    ) as resp3:
        assert resp3.status == 409
        err3 = await resp3.json()
        assert err3["code"] == "IDEMPOTENCY_CONFLICT"

    # 200 OK retrieve by owning tenant
    async with session.get(
        f"{endpoint}/{record_id}",
        headers={"X-Tenant-Id": "tenant-a"},
    ) as resp4:
        assert resp4.status == 200
        rec_data = await resp4.json()
        assert rec_data["record_id"] == record_id
        assert rec_data["envelope"]["ciphertext_b64"] == envelope["ciphertext_b64"]
        assert_conforms_to_own19_schema(rec_data["cloudevent"], schema)

    # 404 Not Found on cross-tenant IDOR attempt
    async with session.get(
        f"{endpoint}/{record_id}",
        headers={"X-Tenant-Id": "tenant-b"},
    ) as resp5:
        assert resp5.status == 404

    # 422 on plaintext smuggling via HTTP
    async with session.post(
        endpoint,
        json={"object_id": "vault:rec-2", "plaintext": "leak", "envelope": envelope},
        headers={"X-Tenant-Id": "tenant-a", "Idempotency-Key": "idem-key-002"},
    ) as resp6:
        assert resp6.status == 422
        err6 = await resp6.json()
        assert err6["code"] == "ZERO_KNOWLEDGE_VIOLATION"

    # Verify SQLite table schema & exact required columns
    conn = sqlite3.connect(str(db_file))
    try:
        cols = [
            row[1]
            for row in conn.execute(f"PRAGMA table_info({AUDIT_LEDGER_TABLE})").fetchall()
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
    finally:
        conn.close()


async def test_e2e_rebac_endpoints_sse_stream_and_health(
    vault_server: Callable[..., Any],
) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    base_url, session, _ = await vault_server()
    endpoint = f"{base_url}{ENDPOINT_BASE_PATH}"
    headers = {"X-Tenant-Id": "tenant-sse", "X-Correlation-Id": "corr-sse-1234"}

    # Write tuple via REST
    async with session.post(
        f"{endpoint}/rebac/tuples",
        json={"action": "write", "tuple": "vault:v9#editor@user:nina"},
        headers=headers,
    ) as t_resp:
        assert t_resp.status == 200
        t_data = await t_resp.json()
        zed_token = t_data["zed_token"]
        assert_conforms_to_own19_schema(t_data["cloudevent"], schema)

    # Check ReBAC via REST
    async with session.post(
        f"{endpoint}/rebac/check",
        json={
            "object_ref": "vault:v9",
            "relation": "write",
            "subject_ref": "user:nina",
            "zed_token": zed_token,
        },
        headers=headers,
    ) as c_resp:
        assert c_resp.status == 200
        c_data = await c_resp.json()
        assert c_data["allowed"] is True
        assert_conforms_to_own19_schema(c_data["cloudevent"], schema)

    # Store an envelope so SSE stream includes vault event without ciphertext leakage
    envelope = make_valid_envelope(tenant_id="tenant-sse", object_id="vault:v9")
    async with session.post(
        endpoint,
        json={"object_id": "vault:v9", "subject_ref": "user:nina", "envelope": envelope},
        headers={**headers, "Idempotency-Key": "idem-sse-1"},
    ) as s_resp:
        assert s_resp.status == 201

    # Consume SSE stream and verify zero ciphertext/key leakage
    async with session.get(f"{endpoint}/stream?max_events=5", headers=headers) as sse_resp:
        assert sse_resp.status == 200
        assert "text/event-stream" in sse_resp.headers["Content-Type"]
        raw_stream = await sse_resp.text()
        assert f"event: {CLOUDEVENT_TYPE}" in raw_stream
        assert envelope["ciphertext_b64"] not in raw_stream
        assert envelope["nonce_b64"] not in raw_stream
        assert envelope["tag_b64"] not in raw_stream

        data_lines = [
            line[len("data: ") :]
            for line in raw_stream.splitlines()
            if line.startswith("data: ")
        ]
        assert len(data_lines) >= 1
        for raw_json in data_lines:
            parsed_event = json.loads(raw_json)
            assert_conforms_to_own19_schema(parsed_event, schema)

    # Health endpoint check
    async with session.get(f"{endpoint}/health") as h_resp:
        assert h_resp.status == 200
        health = await h_resp.json()
        assert health["feature_id"] == FEATURE_ID
        assert health["owner"] == OWNER_ID
        assert health["contract_id"] == CONTRACT_ID
        assert health["feature_flags"]["strict_zero_knowledge_mode"] is True


# ---------------------------------------------------------------------------
# 7. OTel 1000-Event Ring Buffer & Zero Leakage Tests ([SES-3])
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_capacity_and_zero_ciphertext_key_leakage() -> None:
    emitter = OtelRingBufferEmitter(capacity=OTEL_RING_BUFFER_CAPACITY, enabled=True)
    assert emitter.capacity == 1000

    for i in range(1250):
        emitter.emit(
            name="r08.vault.store",
            status="OK",
            start_time_ns=i * 1000,
            end_time_ns=(i + 1) * 1000,
            attributes={
                "tenant_id": "tenant-otel",
                "seq": i,
                "ciphertext_b64": "SUPER_SENSITIVE_CIPHERTEXT_BLOB",
                "nonce_b64": "SENSITIVE_NONCE",
                "tag_b64": "SENSITIVE_TAG",
                "private_key": "RAW_PRIVATE_KEY",
                "raw_note": "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----",
            },
        )

    assert len(emitter) == 1000
    spans = emitter.snapshot()
    assert spans[0].attributes["seq"] == 250
    assert spans[-1].attributes["seq"] == 1249

    for span in spans:
        assert "ciphertext_b64" not in span.attributes
        assert "nonce_b64" not in span.attributes
        assert "tag_b64" not in span.attributes
        assert "private_key" not in span.attributes
        assert span.attributes["raw_note"] == "[REDACTED]"


def test_sqlite_ledger_list_recent_and_feature_flags_immutability() -> None:
    flags = R08VaultFeatureFlags()
    assert flags.strict_zero_knowledge_mode is True
    assert flags.fail_closed_writes is True
    with pytest.raises(AttributeError):
        flags.strict_zero_knowledge_mode = False  # type: ignore[misc]

    ledger = SqliteSecurityAuditLedger(":memory:")
    try:
        assert ledger.list_recent("tenant-empty") == []
    finally:
        ledger.close()
