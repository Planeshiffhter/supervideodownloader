"""Comprehensive test suite for Feature R13-F26 (R25 Branded Email Edge & Inbound Reply Pipe)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from comms.email import (
    CLOUDEVENT_TYPE,
    CONTRACT_NAME,
    ENDPOINT_PATH,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    FEATURE_ID,
    OWNER_ID,
    OWNERSHIP_GROUP,
    SERVICE_APP_KEY,
    SQLITE_TABLE_NAME,
    CircuitBreaker,
    CRLFHeaderInjectionError,
    DeliveryLogStore,
    DKIMVerificationError,
    FeatureFlags,
    IdempotencyConflictError,
    InboundReplyRequest,
    MTASTSPolicy,
    MTASTSPolicyError,
    OTelRingBufferEmitter,
    OutboundEmailRequest,
    R25AdapterConfig,
    R25BrandedEmailEdgeService,
    RBACAuthorizationError,
    RBACAuthorizer,
    ReplyTokenVerificationError,
    SSRFValidationError,
    TenantNotFoundError,
    UpstreamProviderUnavailableError,
    UpstreamResponse,
    canonicalize_body,
    canonicalize_rfc5322_headers,
    compute_dkim_signature,
    create_r25_email_edge_app,
    enforce_mta_sts_policy,
    generate_reply_to_token,
    load_cloudevent_schema,
    redact_email_pii,
    validate_cloudevent_schema,
    validate_relay_url_ssrf,
    verify_dkim_signature,
    verify_reply_to_token,
)


class ScriptedRelayTransport:
    """Deterministic in-memory upstream relay transport for testing retries & circuit breaker."""

    def __init__(self, responses: list[UpstreamResponse | Exception] | None = None) -> None:
        self._responses: list[UpstreamResponse | Exception] = list(
            responses if responses is not None else [UpstreamResponse(status=202, body='{"ok":true}')]
        )
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def send(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> UpstreamResponse:
        self.calls.append({"url": url, "payload": payload, "headers": headers})
        if len(self._responses) > 1:
            item = self._responses.pop(0)
        else:
            item = self._responses[0]
        if isinstance(item, Exception):
            raise item
        return item

    async def aclose(self) -> None:
        self.closed = True


class ManualClock:
    """Deterministic monotonic clock for ZedToken TTL and CircuitBreaker recovery tests."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _noop_sleep(_: float) -> None:
    return None


# ---------------------------------------------------------------------------
# 1. OWN-18 CloudEvent Schema Validation
# ---------------------------------------------------------------------------


def test_own18_cloudevent_schema_valid_and_invalid_cases() -> None:
    schema = load_cloudevent_schema()
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_NAME
    assert schema["properties"]["owner"]["const"] == OWNER_ID
    assert schema["properties"]["ownership_group"]["const"] == OWNERSHIP_GROUP
    assert schema["properties"]["feature_id"]["const"] == FEATURE_ID

    valid_event = {
        "specversion": "1.0",
        "type": CLOUDEVENT_TYPE,
        "source": ENDPOINT_PATH,
        "id": "dlv_123",
        "time": "2026-12-18T00:00:00+00:00",
        "datacontenttype": "application/json",
        "subject": "outbound:dlv_123",
        "tenant_id": "tenant-alpha",
        "correlation_id": "corr-1",
        "contract": CONTRACT_NAME,
        "owner": OWNER_ID,
        "ownership_group": OWNERSHIP_GROUP,
        "feature_id": FEATURE_ID,
        "data": {
            "delivery_id": "dlv_123",
            "direction": "outbound",
            "status": "dispatched",
            "domain": "mail.supervideodownloader.example",
            "selector": "r25s1",
            "mta_sts_mode": "enforce",
            "dkim_signature": "v=1; a=hmac-sha256; d=x; s=y; bh=z; b=w",
            "message_id": "<msg1@mail.supervideodownloader.example>",
            "thread_id": "thr-1",
            "audit_checksum": "a" * 64,
            "degraded_fallback_used": False,
            "enqueue_latency_ms": 4.2,
        },
    }
    assert validate_cloudevent_schema(valid_event, schema) == []

    # Invalid: wrong type, bad checksum, extra root field, extra data field
    bad_event = json.loads(json.dumps(valid_event))
    bad_event["type"] = "com.aether.wrong"
    bad_event["unexpected_root"] = True
    bad_event["data"]["audit_checksum"] = "not-a-sha256"
    bad_event["data"]["extra_field"] = 123
    errors = validate_cloudevent_schema(bad_event, schema)
    assert len(errors) >= 4
    assert any("type" in err for err in errors)
    assert any("unexpected_root" in err for err in errors)
    assert any("audit_checksum" in err for err in errors)
    assert any("extra_field" in err for err in errors)


# ---------------------------------------------------------------------------
# 2. RFC-5322 Canonicalization, CRLF Injection Blocking & DKIM-Signature
# ---------------------------------------------------------------------------


def test_dkim_signature_deterministic_generation_and_verification() -> None:
    headers = canonicalize_rfc5322_headers(
        from_addr="Alerts <noreply@mail.supervideodownloader.example>",
        to_addr="user@example.org",
        subject="  Download   Completed  ",
        date="Fri, 18 Dec 2026 00:00:00 +0000",
        message_id="<abc123@mail.supervideodownloader.example>",
    )
    assert dict(headers)["Subject"] == "Download Completed"

    signed_1 = compute_dkim_signature(
        headers,
        "Hello world!\nLine two  \n\n",
        domain="mail.supervideodownloader.example",
        selector="r25s1",
        secret="unit-test-secret",
    )
    signed_2 = compute_dkim_signature(
        headers,
        "Hello world!\r\nLine two\r\n",
        domain="mail.supervideodownloader.example",
        selector="r25s1",
        secret="unit-test-secret",
    )
    assert signed_1.dkim_signature == signed_2.dkim_signature
    assert signed_1.dkim_signature.startswith(
        "v=1; a=hmac-sha256; d=mail.supervideodownloader.example; s=r25s1; bh="
    )
    assert canonicalize_body("") == "\r\n"

    assert verify_dkim_signature(
        headers, "Hello world!\nLine two", signed_1.dkim_signature, secret="unit-test-secret"
    )
    # Tampered body fails
    assert not verify_dkim_signature(
        headers, "Hello world! TAMPERED", signed_1.dkim_signature, secret="unit-test-secret"
    )
    # Tampered header fails
    tampered_headers = tuple(
        (k, "Tampered Subject" if k == "Subject" else v) for k, v in headers
    )
    assert not verify_dkim_signature(
        tampered_headers, "Hello world!\nLine two", signed_1.dkim_signature, secret="unit-test-secret"
    )
    # Wrong secret fails
    assert not verify_dkim_signature(
        headers, "Hello world!\nLine two", signed_1.dkim_signature, secret="wrong-secret"
    )
    # Malformed signature fails
    assert not verify_dkim_signature(headers, "Hello world!", "v=1; invalid", secret="unit-test-secret")


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("from_addr", "a@example.com\r\nBcc: evil@attacker.example"),
        ("to_addr", "b@example.com\nCc: evil@attacker.example"),
        ("subject", "Normal\r\nX-Injected: yes"),
        ("subject", "Null\x00Byte"),
        ("subject", "Unicode\u2028Separator"),
        ("date", "Fri, 18 Dec 2026\r\nX-Evil: 1"),
        ("message_id", "<id@example.com>\nX-Evil: 1"),
    ],
)
def test_crlf_header_injection_blocked(field_name: str, bad_value: str) -> None:
    kwargs: dict[str, Any] = {
        "from_addr": "noreply@mail.supervideodownloader.example",
        "to_addr": "victim@example.org",
        "subject": "Status Update",
        "date": "Fri, 18 Dec 2026 00:00:00 +0000",
        "message_id": "<ok@mail.supervideodownloader.example>",
    }
    kwargs[field_name] = bad_value
    with pytest.raises(CRLFHeaderInjectionError):
        canonicalize_rfc5322_headers(**kwargs)


# ---------------------------------------------------------------------------
# 3. MTA-STS TLS-Strict Policy Enforcement
# ---------------------------------------------------------------------------


def test_mta_sts_policy_enforcement_and_downgrade_blocking() -> None:
    enforce_policy = MTASTSPolicy(mode="enforce", require_tls=True)
    assert enforce_mta_sts_policy(enforce_policy, "enforce") == "enforce"

    testing_policy = MTASTSPolicy(mode="testing", require_tls=True)
    assert enforce_mta_sts_policy(testing_policy, "testing") == "testing"
    assert enforce_mta_sts_policy(testing_policy, "enforce") == "enforce"

    # Downgrade from enforce -> testing is rejected
    with pytest.raises(MTASTSPolicyError):
        enforce_mta_sts_policy(enforce_policy, "testing")

    # Invalid mode "none" is rejected
    with pytest.raises(MTASTSPolicyError):
        enforce_mta_sts_policy(enforce_policy, "none")

    # Non-TLS policy is rejected
    with pytest.raises(MTASTSPolicyError):
        enforce_mta_sts_policy(MTASTSPolicy(mode="enforce", require_tls=False))

    # Empty MX hosts rejected
    with pytest.raises(MTASTSPolicyError):
        enforce_mta_sts_policy(MTASTSPolicy(mode="enforce", mx_hosts=()))


# ---------------------------------------------------------------------------
# 4. Signed Inbound Reply-To Token Routing & Tamper Rejection
# ---------------------------------------------------------------------------


def test_signed_reply_to_token_generation_and_tamper_rejection() -> None:
    secret = "reply-hmac-secret"
    domain = "reply.supervideodownloader.example"
    addr = generate_reply_to_token(
        tenant_id="tenant-42",
        thread_id="thread-9001",
        domain=domain,
        secret=secret,
    )
    assert addr.startswith("reply+tenant-42+thread-9001+")
    assert addr.endswith(f"@{domain}")

    parsed = verify_reply_to_token(
        addr,
        secret=secret,
        expected_tenant_id="tenant-42",
        expected_domain=domain,
    )
    assert parsed.tenant_id == "tenant-42"
    assert parsed.thread_id == "thread-9001"
    assert parsed.domain == domain

    # Tampered HMAC rejected
    tampered = addr.replace(parsed.signature, "0" * len(parsed.signature))
    with pytest.raises(ReplyTokenVerificationError):
        verify_reply_to_token(tampered, secret=secret, expected_tenant_id="tenant-42")

    # Cross-tenant mismatch rejected
    with pytest.raises(ReplyTokenVerificationError):
        verify_reply_to_token(addr, secret=secret, expected_tenant_id="tenant-other")

    # Wrong domain rejected
    with pytest.raises(ReplyTokenVerificationError):
        verify_reply_to_token(addr, secret=secret, expected_domain="evil.example")

    # Malformed format rejected
    with pytest.raises(ReplyTokenVerificationError):
        verify_reply_to_token("support@reply.supervideodownloader.example", secret=secret)


# ---------------------------------------------------------------------------
# 5. [SES-1] SSRF Protection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://relay.r25.aether.example/v1/dispatch",
        "file:///etc/passwd",
        "https://localhost/v1/dispatch",
        "https://127.0.0.1/v1/dispatch",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/v1/dispatch",
        "https://192.168.1.10/v1/dispatch",
        "https://[::1]/v1/dispatch",
        "https://[::ffff:127.0.0.1]/v1/dispatch",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://relay.cluster.local/v1/dispatch",
        "https://user:pass@relay.r25.aether.example/v1/dispatch",
        "https://relay.r25.aether.example/v1\r\nX-Injected: 1",
    ],
)
def test_ssrf_blocks_disallowed_relay_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_relay_url_ssrf(bad_url)


def test_ssrf_allows_public_https_and_blocks_dns_rebinding() -> None:
    url = "https://relay.r25.aether.example/v1/dispatch"
    assert (
        validate_relay_url_ssrf(
            url,
            allowed_hosts=("relay.r25.aether.example",),
            resolver=lambda _host: ["93.184.216.34"],
        )
        == url
    )

    # Host not in allowlist
    with pytest.raises(SSRFValidationError):
        validate_relay_url_ssrf(
            "https://other.example/v1/dispatch",
            allowed_hosts=("relay.r25.aether.example",),
        )

    # DNS rebinding to private IP
    with pytest.raises(SSRFValidationError):
        validate_relay_url_ssrf(
            url,
            resolver=lambda _host: ["10.20.30.40"],
        )


# ---------------------------------------------------------------------------
# 6. [SES-1] RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    clock = ManualClock(100.0)
    eval_calls = 0
    fail_backend = False

    def evaluator(tenant_id: str, roles: frozenset[str], permission: str) -> bool:
        nonlocal eval_calls
        eval_calls += 1
        if fail_backend:
            raise RuntimeError("policy engine timeout")
        if permission == "comms:read" and "comms:reader" in roles:
            return True
        if permission == "comms:write" and "comms:writer" in roles:
            return True
        return False

    rbac = RBACAuthorizer(zedtoken_ttl_seconds=60.0, clock=clock, policy_evaluator=evaluator)

    # Read miss -> populates 60s ZedToken cache
    assert rbac.authorize(
        tenant_id="t1", roles=["comms:reader"], permission="comms:read", zedtoken="zt-1"
    )
    assert eval_calls == 1
    assert rbac.cache_misses == 1

    # Within 60s -> served from cache without calling evaluator
    clock.advance(59.0)
    assert rbac.authorize(
        tenant_id="t1", roles=["comms:reader"], permission="comms:read", zedtoken="zt-1"
    )
    assert eval_calls == 1
    assert rbac.cache_hits == 1

    # After 60s -> cache expires, re-evaluates
    clock.advance(2.0)
    assert rbac.authorize(
        tenant_id="t1", roles=["comms:reader"], permission="comms:read", zedtoken="zt-1"
    )
    assert eval_calls == 2

    # Write NEVER uses cache and fails closed when policy backend errors
    assert rbac.authorize(
        tenant_id="t1", roles=["comms:writer"], permission="comms:write", zedtoken="zt-1"
    )
    assert eval_calls == 3

    fail_backend = True
    with pytest.raises(RBACAuthorizationError):
        rbac.authorize(
            tenant_id="t1", roles=["comms:writer"], permission="comms:write", zedtoken="zt-1"
        )


# ---------------------------------------------------------------------------
# 7. [SES-3] OTel Ring Buffer (1000 cap) & Recipient PII Redaction
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_capacity_and_pii_redaction() -> None:
    emitter = OTelRingBufferEmitter(max_events=1000, enabled=True)
    for idx in range(1050):
        emitter.emit(
            f"span.{idx}",
            duration_ms=1.5,
            status="OK",
            attributes={
                "recipient": "alice.secret@example.com",
                "note": "delivered to bob.private@corp.example",
                "idx": str(idx),
            },
        )
    events = emitter.snapshot()
    assert len(events) == 1000
    assert events[0].name == "span.50"
    assert events[-1].name == "span.1049"

    attrs = dict(events[-1].attributes)
    assert "alice.secret@example.com" not in attrs["recipient"]
    assert attrs["recipient"].startswith("[REDACTED_PII:")
    assert "bob.private@corp.example" not in attrs["note"]
    assert "[REDACTED_EMAIL:" in attrs["note"]
    assert redact_email_pii("Contact ops@example.org now").startswith("Contact [REDACTED_EMAIL:")


# ---------------------------------------------------------------------------
# 8. [SES-2] Circuit Breaker (5 fails / 30s) & Retries & <500ms Local Spool Fallback
# ---------------------------------------------------------------------------


def test_circuit_breaker_5_fails_30s_recovery() -> None:
    clock = ManualClock(500.0)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)

    for _ in range(4):
        assert cb.allow_request()
        cb.record_failure()
        assert cb.state == "closed"

    cb.record_failure()
    assert cb.state == "open"
    assert not cb.allow_request()

    clock.advance(29.0)
    assert not cb.allow_request()

    clock.advance(1.5)
    assert cb.state == "half_open"
    assert cb.allow_request()

    # Probe succeeds -> closes circuit
    cb.record_success()
    assert cb.state == "closed"
    assert cb.failure_count == 0


async def test_retries_on_429_5xx_and_local_spool_fallback_sla(tmp_path: Path) -> None:
    db_file = tmp_path / "f26_fallback.db"
    # First 4 attempts fail with 429/503 -> triggers local mail-spool fallback in <500ms
    transport = ScriptedRelayTransport(
        responses=[
            UpstreamResponse(status=429, body="rate limited"),
            UpstreamResponse(status=503, body="unavailable"),
            UpstreamResponse(status=502, body="bad gateway"),
            UpstreamResponse(status=500, body="internal error"),
        ]
    )
    clock = ManualClock(10.0)
    breaker = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)

    with DeliveryLogStore(db_file) as store:
        service = R25BrandedEmailEdgeService(
            store=store,
            transport=transport,
            circuit_breaker=breaker,
            sleep_fn=_noop_sleep,
        )
        try:
            started = time.perf_counter()
            result = await service.dispatch_outbound(
                tenant_id="tenant-spool",
                idempotency_key="idem-fallback-1",
                roles=["comms:writer"],
                request=OutboundEmailRequest(
                    from_addr="noreply@mail.supervideodownloader.example",
                    to_addr="customer@example.org",
                    subject="Fallback Test",
                    body="Queued durably when R25 relay is down.",
                    thread_id="thr-fallback",
                ),
                correlation_id="corr-fallback-1",
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0

            assert elapsed_ms < 500.0
            assert len(transport.calls) == 4  # 1 initial + 3 retries
            assert result.http_status == 201
            assert result.record.status == "spooled_fallback"
            assert result.degraded_fallback_used is True
            assert result.error_envelope is not None
            env = result.error_envelope.to_dict()
            assert env["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
            assert env["retryable"] is True
            assert env["degraded_fallback_used"] is True
            assert env["correlation_id"] == "corr-fallback-1"
            assert env["details"]["attempts"] == 4

            # Persisted in durable SQLite local spool
            spooled = store.list_spooled_for_tenant("tenant-spool")
            assert len(spooled) == 1
            assert spooled[0].id == result.record.id

            # CloudEvent conforms to OWN-18 schema
            assert validate_cloudevent_schema(result.cloudevent) == []
        finally:
            await service.aclose()


async def test_provider_unavailable_raises_when_fallback_disabled() -> None:
    transport = ScriptedRelayTransport(responses=[aiohttp.ClientError("connection refused")])
    config = R25AdapterConfig(
        feature_flags=FeatureFlags(local_spool_fallback_enabled=False),
    )
    service = R25BrandedEmailEdgeService(
        config=config,
        transport=transport,
        sleep_fn=_noop_sleep,
    )
    try:
        with pytest.raises(UpstreamProviderUnavailableError) as exc_info:
            await service.dispatch_outbound(
                tenant_id="tenant-nofb",
                idempotency_key="idem-nofb-1",
                roles=["comms:writer"],
                request=OutboundEmailRequest(
                    from_addr="noreply@mail.supervideodownloader.example",
                    to_addr="user@example.org",
                    subject="No Fallback",
                    body="Should raise 503 envelope.",
                ),
                correlation_id="corr-nofb",
            )
        assert exc_info.value.envelope.code == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert exc_info.value.envelope.degraded_fallback_used is False
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# 9. SQLite Table Schema & Enqueue <120ms SLA
# ---------------------------------------------------------------------------


async def test_sqlite_schema_and_enqueue_sla_under_120ms(tmp_path: Path) -> None:
    db_file = tmp_path / "f26_sla.db"
    transport = ScriptedRelayTransport([UpstreamResponse(status=202, body="accepted")])

    with DeliveryLogStore(db_file) as store:
        service = R25BrandedEmailEdgeService(store=store, transport=transport, sleep_fn=_noop_sleep)
        try:
            started = time.perf_counter()
            res = await service.dispatch_outbound(
                tenant_id="tenant-sla",
                idempotency_key="idem-sla-1",
                roles=["comms:admin"],
                request=OutboundEmailRequest(
                    from_addr="noreply@mail.supervideodownloader.example",
                    to_addr="fast@example.org",
                    subject="Fast Enqueue",
                    body="Testing <120ms enqueue SLA.",
                ),
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            assert elapsed_ms < 120.0
            assert res.enqueue_latency_ms < 120.0
            assert res.http_status == 201
            assert res.record.status == "dispatched"
            assert validate_cloudevent_schema(res.cloudevent) == []
        finally:
            await service.aclose()

    # Verify exact SQLite table name, columns, and UNIQUE(tenant_id, idempotency_key)
    conn = sqlite3.connect(db_file)
    try:
        cols = [row[1] for row in conn.execute(f"PRAGMA table_info({SQLITE_TABLE_NAME})")]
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
        # Duplicate (tenant_id, idempotency_key) violates UNIQUE constraint
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
                VALUES ('dup', 'tenant-sla', 'idem-sla-1', 'dispatched', '{{}}', 'abc', 'now', 'now')
                """
            )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 10. End-to-End aiohttp REST + SSE + Tenant Isolation / IDOR (404) + Idempotency (201/200/409)
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_idempotency_idor_sse_and_inbound_reply_pipe() -> None:
    transport = ScriptedRelayTransport([UpstreamResponse(status=202, body='{"queued":true}')])
    service = R25BrandedEmailEdgeService(transport=transport, sleep_fn=_noop_sleep)
    app = create_r25_email_edge_app(service)
    assert app[SERVICE_APP_KEY] is service

    async with TestClient(TestServer(app)) as client:
        # Health check
        health_resp = await client.get(f"{ENDPOINT_PATH}/health")
        assert health_resp.status == 200
        health_data = await health_resp.json()
        assert health_data["feature_id"] == FEATURE_ID
        assert health_data["owner"] == OWNER_ID
        assert health_data["ownership_group"] == OWNERSHIP_GROUP

        # Outbound dispatch -> 201 Created
        outbound_payload = {
            "from_addr": "noreply@mail.supervideodownloader.example",
            "to_addr": "alice@example.org",
            "subject": "Your Download Is Ready",
            "body": "Click the link to view your export.",
            "thread_id": "thr-88",
            "mta_sts_mode": "enforce",
        }
        headers_t1 = {
            "X-Tenant-ID": "tenant-a",
            "X-RBAC-Roles": "comms:admin",
            "Idempotency-Key": "idem-http-1",
            "X-Zed-Token": "zt-http-1",
        }
        resp_201 = await client.post(ENDPOINT_PATH, json=outbound_payload, headers=headers_t1)
        assert resp_201.status == 201
        data_201 = await resp_201.json()
        delivery_id = data_201["delivery_id"]
        assert data_201["status"] == "dispatched"
        assert validate_cloudevent_schema(data_201["cloudevent"]) == []
        assert len(transport.calls) == 1

        # Idempotent replay -> 200 OK (no duplicate upstream call)
        resp_200 = await client.post(ENDPOINT_PATH, json=outbound_payload, headers=headers_t1)
        assert resp_200.status == 200
        data_200 = await resp_200.json()
        assert data_200["delivery_id"] == delivery_id
        assert len(transport.calls) == 1

        # Same Idempotency-Key + different payload -> 409 Conflict
        mutated_payload = dict(outbound_payload, subject="Mutated Subject")
        resp_409 = await client.post(ENDPOINT_PATH, json=mutated_payload, headers=headers_t1)
        assert resp_409.status == 409

        # Same tenant GET -> 200 OK
        resp_get = await client.get(f"{ENDPOINT_PATH}/{delivery_id}", headers=headers_t1)
        assert resp_get.status == 200
        fetched = await resp_get.json()
        assert fetched["id"] == delivery_id
        assert fetched["tenant_id"] == "tenant-a"

        # Cross-tenant IDOR on GET -> 404 Not Found
        headers_t2 = {
            "X-Tenant-ID": "tenant-b",
            "X-RBAC-Roles": "comms:admin",
            "X-Zed-Token": "zt-http-2",
        }
        resp_idor = await client.get(f"{ENDPOINT_PATH}/{delivery_id}", headers=headers_t2)
        assert resp_idor.status == 404

        # Cross-tenant IDOR on SSE -> 404 Not Found
        resp_sse_idor = await client.get(
            f"{ENDPOINT_PATH}/{delivery_id}/events", headers=headers_t2
        )
        assert resp_sse_idor.status == 404

        # Same tenant SSE progress stream -> 200 text/event-stream
        resp_sse = await client.get(f"{ENDPOINT_PATH}/{delivery_id}/events", headers=headers_t1)
        assert resp_sse.status == 200
        assert resp_sse.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await resp_sse.text()
        assert "event: progress" in sse_text
        assert "event: cloudevent" in sse_text
        assert delivery_id in sse_text

        # RBAC 403 when reader tries to write
        resp_403 = await client.post(
            ENDPOINT_PATH,
            json=outbound_payload,
            headers={
                "X-Tenant-ID": "tenant-a",
                "X-RBAC-Roles": "comms:reader",
                "Idempotency-Key": "idem-forbidden",
            },
        )
        assert resp_403.status == 403

        # SSRF attempt via HTTP -> 400 Bad Request
        ssrf_payload = dict(
            outbound_payload,
            upstream_relay_url="https://169.254.169.254/latest/meta-data/",
        )
        resp_ssrf = await client.post(
            ENDPOINT_PATH,
            json=ssrf_payload,
            headers=dict(headers_t1, **{"Idempotency-Key": "idem-ssrf-1"}),
        )
        assert resp_ssrf.status == 400

        # CRLF injection via HTTP -> 400 Bad Request
        crlf_payload = dict(outbound_payload, subject="Hi\r\nBcc: spy@evil.example")
        resp_crlf = await client.post(
            ENDPOINT_PATH,
            json=crlf_payload,
            headers=dict(headers_t1, **{"Idempotency-Key": "idem-crlf-1"}),
        )
        assert resp_crlf.status == 400

        # Inbound reply-pipe webhook verification -> 201 Created + 200 Replay + 400 Tampered
        reply_addr = generate_reply_to_token(
            tenant_id="tenant-a",
            thread_id="thr-88",
            domain=service.config.reply_domain,
            secret=service.config.reply_token_secret,
        )
        inbound_headers = canonicalize_rfc5322_headers(
            from_addr="alice@example.org",
            to_addr=reply_addr,
            subject="Re: Your Download Is Ready",
            date="Fri, 18 Dec 2026 00:05:00 +0000",
            message_id="<reply1@example.org>",
            domain=service.config.reply_domain,
        )
        inbound_dkim = compute_dkim_signature(
            inbound_headers,
            "Thanks, got the video!",
            domain=service.config.dkim_domain,
            selector=service.config.dkim_selector,
            secret=service.config.dkim_secret,
        )
        inbound_body = {
            "recipient": reply_addr,
            "sender": "alice@example.org",
            "subject": "Re: Your Download Is Ready",
            "body": "Thanks, got the video!",
            "message_id": "<reply1@example.org>",
            "date": "Fri, 18 Dec 2026 00:05:00 +0000",
            "dkim_signature": inbound_dkim.dkim_signature,
            "in_reply_to": data_201["cloudevent"]["data"]["message_id"],
        }
        inbound_req_headers = {
            "X-Tenant-ID": "tenant-a",
            "X-RBAC-Roles": "comms:inbound_webhook",
            "Idempotency-Key": "idem-inb-1",
        }
        resp_inb_201 = await client.post(
            f"{ENDPOINT_PATH}/inbound",
            json=inbound_body,
            headers=inbound_req_headers,
        )
        assert resp_inb_201.status == 201
        inb_data = await resp_inb_201.json()
        assert inb_data["status"] == "inbound_verified"
        assert inb_data["cloudevent"]["data"]["direction"] == "inbound"
        assert inb_data["cloudevent"]["data"]["thread_id"] == "thr-88"
        assert validate_cloudevent_schema(inb_data["cloudevent"]) == []

        # Inbound idempotent replay -> 200 OK
        resp_inb_200 = await client.post(
            f"{ENDPOINT_PATH}/inbound",
            json=inbound_body,
            headers=inbound_req_headers,
        )
        assert resp_inb_200.status == 200

        # Inbound tampered Reply-To token -> 400 Bad Request
        tampered_inb = dict(
            inbound_body,
            recipient=f"reply+tenant-a+thr-88+{'f' * 32}@{service.config.reply_domain}",
        )
        resp_inb_tampered = await client.post(
            f"{ENDPOINT_PATH}/inbound",
            json=tampered_inb,
            headers=dict(inbound_req_headers, **{"Idempotency-Key": "idem-inb-tampered"}),
        )
        assert resp_inb_tampered.status == 400

        # Inbound tampered DKIM signature -> 400 Bad Request
        tampered_dkim = dict(inbound_body, body="Altered body after signing")
        resp_inb_dkim_fail = await client.post(
            f"{ENDPOINT_PATH}/inbound",
            json=tampered_dkim,
            headers=dict(inbound_req_headers, **{"Idempotency-Key": "idem-inb-bad-dkim"}),
        )
        assert resp_inb_dkim_fail.status == 400

    assert transport.closed is True


async def test_service_direct_idor_and_idempotency_exceptions() -> None:
    transport = ScriptedRelayTransport([UpstreamResponse(status=200)])
    service = R25BrandedEmailEdgeService(transport=transport, sleep_fn=_noop_sleep)
    try:
        res = await service.dispatch_outbound(
            tenant_id="tenant-1",
            idempotency_key="k1",
            roles=["comms:writer"],
            request=OutboundEmailRequest(
                from_addr="noreply@mail.supervideodownloader.example",
                to_addr="user@example.org",
                subject="Subject A",
                body="Body A",
            ),
        )
        with pytest.raises(TenantNotFoundError):
            service.get_delivery(
                tenant_id="tenant-2",
                delivery_id=res.record.id,
                roles=["comms:reader"],
            )
        with pytest.raises(IdempotencyConflictError):
            await service.dispatch_outbound(
                tenant_id="tenant-1",
                idempotency_key="k1",
                roles=["comms:writer"],
                request=OutboundEmailRequest(
                    from_addr="noreply@mail.supervideodownloader.example",
                    to_addr="user@example.org",
                    subject="Subject B",
                    body="Body B",
                ),
            )
    finally:
        await service.aclose()
