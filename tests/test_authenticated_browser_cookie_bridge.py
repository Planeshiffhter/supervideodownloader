from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from core.authenticated import (
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    ENDPOINT_PATH,
    OWNER_ID,
    SCHEMA_VERSION,
    SQLITE_TABLE,
    AccessPrincipal,
    AuditTamperError,
    AuthenticatedBrowserCookieBridgeService,
    BridgeStatus,
    CircuitBreaker,
    CircuitState,
    ConfidenceCalibrator,
    HybridCookieExtractor,
    LocalR38StructuredProvider,
    LocalRBACEvaluator,
    OTelRingBufferEmitter,
    SameSitePolicy,
    SQLiteBridgeRepository,
    SSRFBlockedError,
    StaticFeatureFlagStore,
    WebhookDispatcher,
    create_cookie_bridge_app,
    validate_safe_url,
    verify_webhook_signature,
)

HMAC_SECRET = b"r13-f04-test-hmac-secret-key-32b!"
WEBHOOK_SECRET = b"r13-f04-test-webhook-secret-key!"
FIXED_NOW = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)
FUTURE_EXP = int(FIXED_NOW.timestamp()) + 86400 * 30
PAST_EXP = int(FIXED_NOW.timestamp()) - 3600

CANARY_SECRET_1 = "CANARY_RAW_COOKIE_SESSION_9f8e7d6c5b4a"
CANARY_SECRET_2 = "CANARY_RAW_COOKIE_AUTH_1a2b3c4d5e6f"

SAMPLE_NETSCAPE = (
    "# Netscape HTTP Cookie File\n"
    f"#HttpOnly_.video.example.com\tTRUE\t/\tTRUE\t{FUTURE_EXP}\tsession_id\t{CANARY_SECRET_1}\n"
    f"video.example.com\tFALSE\t/watch\tFALSE\t{FUTURE_EXP}\tpref_theme\tdark_mode_pref\n"
    f".otherdomain.org\tTRUE\t/\tTRUE\t{FUTURE_EXP}\tforeign_tok\t{CANARY_SECRET_2}\n"
    f".video.example.com\tTRUE\t/\tTRUE\t{PAST_EXP}\told_sess\texpired_value_999\n"
)

SAMPLE_JSON_JAR = json.dumps(
    {
        "cookies": [
            {
                "name": "sid",
                "value": CANARY_SECRET_1,
                "domain": ".video.example.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
                "expirationDate": FUTURE_EXP,
            },
            {
                "name": "bad_samesite",
                "value": CANARY_SECRET_2,
                "domain": ".video.example.com",
                "path": "/",
                "secure": False,
                "httpOnly": False,
                "sameSite": "None",
                "expirationDate": FUTURE_EXP,
            },
        ]
    },
    indent=2,
)


class RecordingWebhookTransport:
    def __init__(self, status_codes: list[int] | None = None, fail_exc: Exception | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._status_codes = list(status_codes or [202])
        self._fail_exc = fail_exc

    async def post(
        self,
        url: str,
        *,
        body: bytes,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int:
        self.calls.append(
            {
                "url": url,
                "body": body,
                "headers": dict(headers),
                "timeout_seconds": timeout_seconds,
            }
        )
        if self._fail_exc is not None:
            raise self._fail_exc
        idx = min(len(self.calls) - 1, len(self._status_codes) - 1)
        return self._status_codes[idx]


class FlakyR38Provider:
    def __init__(self, *, fail_times: int | None = None, error_msg: str = "r38 pool timeout") -> None:
        self.calls = 0
        self._fail_times = fail_times
        self._error_msg = error_msg
        self.received_candidates: list[list[dict[str, Any]]] = []

    async def extract_structured(
        self,
        *,
        target_url: str,
        redacted_candidates: list[dict[str, Any]],
        correlation_id: str,
    ) -> dict[str, Any]:
        del target_url, correlation_id
        self.calls += 1
        self.received_candidates.append(redacted_candidates)
        if self._fail_times is None or self.calls <= self._fail_times:
            raise RuntimeError(self._error_msg)
        return {
            "provider": "r38-recovered",
            "schema_version": SCHEMA_VERSION,
            "confidence_adjustments": {i: 0.2 for i in range(len(redacted_candidates))},
        }


class MutableClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _noop_sleep(_delay: float) -> None:
    return None


def _build_service(
    db_path: Path | str,
    *,
    clock: MutableClock | None = None,
    r38_provider: Any = None,
    webhook_transport: RecordingWebhookTransport | None = None,
    feature_overrides: Mapping[str, bool] | None = None,
    dns_resolver: Any = None,
) -> tuple[AuthenticatedBrowserCookieBridgeService, RecordingWebhookTransport, MutableClock]:
    clk = clock or MutableClock()
    transport = webhook_transport or RecordingWebhookTransport()
    repo = SQLiteBridgeRepository(db_path)
    rbac = LocalRBACEvaluator(clock=clk)
    telemetry = OTelRingBufferEmitter(max_events=1000)
    flags = StaticFeatureFlagStore(feature_overrides)
    breaker = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clk)
    extractor = HybridCookieExtractor(
        hmac_key=HMAC_SECRET,
        calibrator=ConfidenceCalibrator(),
        r38_provider=r38_provider or LocalR38StructuredProvider(),
        circuit_breaker=breaker,
        max_retries=3,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
        sleep_fn=_noop_sleep,
    )
    dispatcher = WebhookDispatcher(
        signing_secret=WEBHOOK_SECRET,
        transport=transport,
        dns_resolver=dns_resolver,
        now_fn=lambda: FIXED_NOW,
    )
    service = AuthenticatedBrowserCookieBridgeService(
        repository=repo,
        rbac=rbac,
        telemetry=telemetry,
        feature_flags=flags,
        extractor=extractor,
        webhook_dispatcher=dispatcher,
        dns_resolver=dns_resolver,
        now_fn=lambda: FIXED_NOW,
    )
    return service, transport, clk


def _headers(
    tenant: str = "tenant-a",
    subject: str = "user-1",
    roles: str = "operator",
    idem_key: str | None = "idem-001",
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": tenant,
        "X-Subject-Id": subject,
        "X-Roles": roles,
    }
    if idem_key is not None:
        hdrs["Idempotency-Key"] = idem_key
    if extra:
        hdrs.update(extra)
    return hdrs


# ---------------------------------------------------------------------------
# FR01: Tenant Isolation, Idempotency (201/200/409), Cross-Tenant IDOR (404)
# ---------------------------------------------------------------------------


async def test_fr01_idempotency_create_replay_conflict_and_tenant_isolation(tmp_path: Path) -> None:
    service, _, _ = _build_service(tmp_path / "fr01.db")
    app = create_cookie_bridge_app(service)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "target_url": "https://video.example.com/watch?v=42",
        "cookie_payload": SAMPLE_NETSCAPE,
        "source_format": "netscape",
    }

    async with TestClient(TestServer(app)) as client:
        # First create -> 201
        r1 = await client.post(ENDPOINT_PATH, json=payload, headers=_headers("tenant-a", idem_key="k1"))
        assert r1.status == 201
        assert r1.headers["X-Idempotency-Replay"] == "false"
        body1 = await r1.json()
        bridge_id_a = body1["bridge_id"]
        assert body1["status"] == BridgeStatus.COMPLETED.value
        assert body1["tenant_id"] == "tenant-a"

        # Exact replay -> 200 with same bridge_id & checksum
        r2 = await client.post(ENDPOINT_PATH, json=payload, headers=_headers("tenant-a", idem_key="k1"))
        assert r2.status == 200
        assert r2.headers["X-Idempotency-Replay"] == "true"
        body2 = await r2.json()
        assert body2["bridge_id"] == bridge_id_a
        assert body2["audit_checksum"] == body1["audit_checksum"]

        # Mismatched payload with same Idempotency-Key -> 409 Conflict
        mutated = {**payload, "target_url": "https://video.example.com/watch?v=99"}
        r3 = await client.post(ENDPOINT_PATH, json=mutated, headers=_headers("tenant-a", idem_key="k1"))
        assert r3.status == 409
        err3 = await r3.json()
        assert err3["code"] == "IDEMPOTENCY_CONFLICT"

        # Same Idempotency-Key in tenant-b -> independent 201 create
        r4 = await client.post(ENDPOINT_PATH, json=payload, headers=_headers("tenant-b", idem_key="k1"))
        assert r4.status == 201
        body4 = await r4.json()
        assert body4["bridge_id"] != bridge_id_a
        assert body4["tenant_id"] == "tenant-b"

        # Cross-tenant IDOR GET -> 404 (never reveals existence)
        r_idor = await client.get(
            f"{ENDPOINT_PATH}/{bridge_id_a}",
            headers=_headers("tenant-b", roles="viewer", idem_key=None),
        )
        assert r_idor.status == 404
        assert (await r_idor.json())["code"] == "NOT_FOUND"

        # Cross-tenant IDOR SSE events -> 404
        r_idor_sse = await client.get(
            f"{ENDPOINT_PATH}/{bridge_id_a}/events",
            headers=_headers("tenant-b", roles="viewer", idem_key=None),
        )
        assert r_idor_sse.status == 404

        # Same-tenant GET & list succeed
        r_ok = await client.get(
            f"{ENDPOINT_PATH}/{bridge_id_a}",
            headers=_headers("tenant-a", roles="viewer", idem_key=None),
        )
        assert r_ok.status == 200
        r_list = await client.get(
            ENDPOINT_PATH,
            headers=_headers("tenant-a", roles="viewer", idem_key=None),
        )
        assert r_list.status == 200
        listed = await r_list.json()
        assert listed["count"] == 1
        assert listed["items"][0]["bridge_id"] == bridge_id_a


# ---------------------------------------------------------------------------
# FR02: Schema Validation, Strict SSRF Protection, SSE Streaming & Webhooks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/video",
        "https://localhost/watch",
        "http://[::1]/watch",
        "http://[::ffff:127.0.0.1]/watch",
        "http://2130706433/watch",
        "http://0177.0.0.1/watch",
        "http://10.0.0.5/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.10/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.64.0.1/cgnat",
        "file:///etc/passwd",
        "ftp://video.example.com/file",
        "gopher://video.example.com/1",
        "https://user:pass@video.example.com/watch",
        "https://intranet/path",
    ],
)
def test_fr02_ssrf_blocks_dangerous_urls(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError) as exc_info:
        validate_safe_url(bad_url, field_name="target_url")
    assert exc_info.value.code == "SSRF_BLOCKED"


async def test_fr02_ssrf_blocks_target_webhook_and_dns_rebinding(tmp_path: Path) -> None:
    def _evil_dns(host: str) -> list[str]:
        if host == "rebind.example.com":
            return ["169.254.169.254"]
        return ["93.184.216.34"]

    service, _, _ = _build_service(tmp_path / "ssrf.db", dns_resolver=_evil_dns)
    app = create_cookie_bridge_app(service)

    async with TestClient(TestServer(app)) as client:
        # Blocked target_url
        r1 = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "http://169.254.169.254/latest/meta-data",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
            headers=_headers(idem_key="ssrf-1"),
        )
        assert r1.status == 400
        assert (await r1.json())["code"] == "SSRF_BLOCKED"

        # Blocked webhook_url
        r2 = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "webhook_url": "http://127.0.0.1:8080/hook",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
            headers=_headers(idem_key="ssrf-2"),
        )
        assert r2.status == 400
        assert (await r2.json())["code"] == "SSRF_BLOCKED"

        # DNS rebinding to metadata IP
        r3 = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://rebind.example.com/watch",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
            headers=_headers(idem_key="ssrf-3"),
        )
        assert r3.status == 400
        assert (await r3.json())["code"] == "SSRF_BLOCKED"


async def test_fr02_schema_validation_errors(tmp_path: Path) -> None:
    service, _, _ = _build_service(tmp_path / "val.db")
    app = create_cookie_bridge_app(service)

    async with TestClient(TestServer(app)) as client:
        # Wrong schema_version
        r1 = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": "2.0",
                "target_url": "https://video.example.com/watch",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
            headers=_headers(idem_key="val-1"),
        )
        assert r1.status == 400
        assert (await r1.json())["code"] == "VALIDATION_ERROR"

        # Empty cookie_payload
        r2 = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "cookie_payload": "   ",
            },
            headers=_headers(idem_key="val-2"),
        )
        assert r2.status == 400

        # Invalid source_format
        r3 = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "cookie_payload": SAMPLE_NETSCAPE,
                "source_format": "xml",
            },
            headers=_headers(idem_key="val-3"),
        )
        assert r3.status == 400

        # Invalid JSON body
        r4 = await client.post(
            ENDPOINT_PATH,
            data="not-json",
            headers=_headers(idem_key="val-4", extra={"Content-Type": "application/json"}),
        )
        assert r4.status == 400


async def test_fr02_sse_streaming_and_hmac_signed_webhook_callback(tmp_path: Path) -> None:
    service, transport, _ = _build_service(tmp_path / "sse_hook.db")
    app = create_cookie_bridge_app(service)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "target_url": "https://video.example.com/watch?v=123",
        "webhook_url": "https://hooks.partner.example.com/r13-f04",
        "cookie_payload": SAMPLE_JSON_JAR,
        "source_format": "json",
    }

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_headers(idem_key="sse-1", extra={"Accept": "text/event-stream"}),
        )
        assert resp.status == 200
        assert resp.headers["Content-Type"].startswith("text/event-stream")
        raw_stream = await resp.text()

        events = [block for block in raw_stream.strip().split("\n\n") if block.strip()]
        stage_names = []
        final_event_data: dict[str, Any] = {}
        for block in events:
            lines = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
            stage_names.append(lines["event"])
            final_event_data = json.loads(lines["data"])

        assert stage_names == [
            "accepted",
            "validating",
            "extracting",
            "webhook_dispatched",
            "completed",
        ]
        assert final_event_data["cloudevent"]["type"] == CLOUDEVENT_TYPE
        bridge_id = final_event_data["bridge_id"]

        # Verify webhook callback HMAC-SHA256 signature
        assert len(transport.calls) == 1
        call = transport.calls[0]
        assert call["url"] == "https://hooks.partner.example.com/r13-f04"
        assert call["headers"]["X-Aether-Event"] == CLOUDEVENT_TYPE
        sig_header = call["headers"]["X-Aether-Signature-256"]
        assert verify_webhook_signature(
            call["body"],
            sig_header,
            WEBHOOK_SECRET,
            now_ts=int(FIXED_NOW.timestamp()),
        )
        # Tampered body or wrong secret must fail verification
        assert not verify_webhook_signature(
            call["body"] + b"tampered",
            sig_header,
            WEBHOOK_SECRET,
            now_ts=int(FIXED_NOW.timestamp()),
        )
        assert not verify_webhook_signature(
            call["body"],
            sig_header,
            b"wrong-secret",
            now_ts=int(FIXED_NOW.timestamp()),
        )
        # Replay SSE endpoint on existing record
        replay_resp = await client.get(
            f"{ENDPOINT_PATH}/{bridge_id}/events",
            headers=_headers(roles="viewer", idem_key=None),
        )
        assert replay_resp.status == 200
        replay_text = await replay_resp.text()
        assert "event: completed" in replay_text


# ---------------------------------------------------------------------------
# FR03: Audit Checksum Chain, Tamper Detection, Circuit Breaker & <35ms Fallback
# ---------------------------------------------------------------------------


async def test_fr03_audit_checksum_chain_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    service, _, _ = _build_service(db_path)
    app = create_cookie_bridge_app(service)

    async with TestClient(TestServer(app)) as client:
        r = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
            headers=_headers(idem_key="audit-1"),
        )
        assert r.status == 201
        body = await r.json()
        bridge_id = body["bridge_id"]
        assert re.fullmatch(r"[0-9a-f]{64}", body["audit_checksum"])
        assert re.fullmatch(r"[0-9a-f]{64}", body["previous_audit_checksum"])
        assert body["audit_checksum"] != body["previous_audit_checksum"]
        assert service.repository.verify_tenant_audit_chain("tenant-a") == 1

        # Tamper directly with SQLite payload_json
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            row = conn.execute(
                f"SELECT payload_json FROM {SQLITE_TABLE} WHERE id = ?",
                (bridge_id,),
            ).fetchone()
            tampered_payload = json.loads(row[0])
            tampered_payload["valid_cookie_count"] = 999
            conn.execute(
                f"UPDATE {SQLITE_TABLE} SET payload_json = ? WHERE id = ?",
                (json.dumps(tampered_payload, sort_keys=True), bridge_id),
            )
            conn.commit()

        # Direct repository read raises AuditTamperError
        with pytest.raises(AuditTamperError):
            service.repository.get_by_id("tenant-a", bridge_id)

        # HTTP GET detects tamper and returns 500 AUDIT_TAMPER_DETECTED
        r_tamper = await client.get(
            f"{ENDPOINT_PATH}/{bridge_id}",
            headers=_headers(roles="viewer", idem_key=None),
        )
        assert r_tamper.status == 500
        assert (await r_tamper.json())["code"] == "AUDIT_TAMPER_DETECTED"


async def test_fr03_ses2_circuit_breaker_retries_and_deterministic_fallback_under_35ms(
    tmp_path: Path,
) -> None:
    clock = MutableClock(start=5000.0)
    # Fail first 15 attempts (5 calls * 3 retries) to open circuit, then recover
    flaky = FlakyR38Provider(fail_times=15, error_msg="ghost_pool_503")
    service, _, _ = _build_service(tmp_path / "cb.db", clock=clock, r38_provider=flaky)
    principal = AccessPrincipal(tenant_id="tenant-a", subject_id="op-1", roles=frozenset({"operator"}))

    # 5 consecutive failing requests -> each performs 3 retries and falls back deterministically <35ms
    for idx in range(5):
        t0 = time.perf_counter()
        status_code, record = await service.create_bridge(
            principal=principal,
            tenant_id="tenant-a",
            idempotency_key=f"cb-fail-{idx}",
            raw_payload={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert status_code == 201
        assert elapsed_ms < 35.0
        assert record.status is BridgeStatus.DEGRADED_COMPLETED
        assert record.degraded_fallback_used is True
        assert record.extraction_mode == "deterministic_fallback"
        assert record.error_envelope is not None
        env = record.error_envelope.to_dict()
        assert env["code"] == "OWN18_PROVIDER_UNAVAILABLE"
        assert env["retryable"] is True
        assert env["degraded_fallback_used"] is True
        assert env["correlation_id"] == record.correlation_id
        assert env["details"]["attempts"] == 3

    assert flaky.calls == 15
    assert service.extractor.circuit_breaker.state is CircuitState.OPEN

    # 6th call while circuit is OPEN -> 0 provider calls, immediate deterministic fallback <35ms
    t0 = time.perf_counter()
    _, open_record = await service.create_bridge(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="cb-open-6",
        raw_payload={
            "schema_version": SCHEMA_VERSION,
            "target_url": "https://video.example.com/watch",
            "cookie_payload": SAMPLE_NETSCAPE,
        },
    )
    open_ms = (time.perf_counter() - t0) * 1000.0
    assert open_ms < 35.0
    assert flaky.calls == 15
    assert open_record.error_envelope is not None
    assert open_record.error_envelope.to_dict()["details"]["circuit_state"] == "OPEN"
    assert open_record.error_envelope.to_dict()["details"]["attempts"] == 0

    # Advance clock past 30s -> HALF_OPEN probe succeeds and closes circuit
    clock.advance(31.0)
    assert service.extractor.circuit_breaker.state is CircuitState.HALF_OPEN
    _, recovered = await service.create_bridge(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="cb-recover-7",
        raw_payload={
            "schema_version": SCHEMA_VERSION,
            "target_url": "https://video.example.com/watch",
            "cookie_payload": SAMPLE_NETSCAPE,
        },
    )
    assert recovered.status is BridgeStatus.COMPLETED
    assert recovered.degraded_fallback_used is False
    assert recovered.extraction_mode == "hybrid_r38"
    assert service.extractor.circuit_breaker.state is CircuitState.CLOSED


# ---------------------------------------------------------------------------
# Extraction, Calibration, Source-Span Grounding & Strict Secret Redaction
# ---------------------------------------------------------------------------


async def test_cookie_extraction_source_spans_calibration_and_zero_secret_leak(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "extract.db"
    provider = FlakyR38Provider(fail_times=0)
    service, transport, _ = _build_service(db_path, r38_provider=provider)
    principal = AccessPrincipal(tenant_id="tenant-a", subject_id="op-1", roles=frozenset({"operator"}))

    # 1. Netscape cookies.txt extraction + byte/line span verification
    _, net_rec = await service.create_bridge(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="ext-netscape",
        raw_payload={
            "schema_version": SCHEMA_VERSION,
            "target_url": "https://video.example.com/watch",
            "webhook_url": "https://hooks.partner.example.com/cb",
            "cookie_payload": SAMPLE_NETSCAPE,
        },
    )
    assert net_rec.source_format == "netscape"
    assert len(net_rec.cookies) == 4
    assert net_rec.valid_cookie_count == 2  # session_id & pref_theme
    assert net_rec.rejected_cookie_count == 2  # foreign domain + expired

    net_bytes = SAMPLE_NETSCAPE.encode("utf-8")
    by_name = {c.name: c for c in net_rec.cookies}
    assert by_name["session_id"].http_only is True
    assert by_name["session_id"].secure is True
    assert by_name["session_id"].is_valid is True
    assert by_name["session_id"].calibrated_confidence > 0.75
    assert by_name["foreign_tok"].is_domain_match is False
    assert by_name["foreign_tok"].calibrated_confidence < 0.45
    assert by_name["old_sess"].is_expired is True
    assert by_name["pref_theme"].validation_issues == ("insecure_cookie_for_https_target",)

    for cookie in net_rec.cookies:
        span = cookie.source_span
        sliced = net_bytes[span.byte_start : span.byte_end].decode("utf-8")
        assert cookie.name in sliced
        assert span.line_start >= 2
        assert 0.0 <= cookie.calibrated_confidence <= 1.0
        assert re.fullmatch(r"\[REDACTED:[0-9]+B:[0-9a-f]{8}\]", cookie.redacted_preview)

    # 2. JSON cookie jar extraction + SameSite=None without Secure validation + byte/line spans
    _, json_rec = await service.create_bridge(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="ext-json",
        raw_payload={
            "schema_version": SCHEMA_VERSION,
            "target_url": "https://video.example.com/watch",
            "cookie_payload": SAMPLE_JSON_JAR,
        },
    )
    assert json_rec.source_format == "json"
    assert json_rec.valid_cookie_count == 1
    assert json_rec.rejected_cookie_count == 1
    json_by_name = {c.name: c for c in json_rec.cookies}
    assert json_by_name["sid"].same_site is SameSitePolicy.LAX
    assert json_by_name["sid"].is_valid is True
    assert "samesite_none_requires_secure" in json_by_name["bad_samesite"].validation_issues
    assert json_by_name["bad_samesite"].is_valid is False

    json_bytes = SAMPLE_JSON_JAR.encode("utf-8")
    for cookie in json_rec.cookies:
        span = cookie.source_span
        obj = json.loads(json_bytes[span.byte_start : span.byte_end].decode("utf-8"))
        assert obj["name"] == cookie.name

    # 3. STRICT SECRET REDACTION: raw cookie canary secrets must NEVER leak anywhere
    serialized_responses = json.dumps([net_rec.to_response_dict(), json_rec.to_response_dict()])
    serialized_spans = json.dumps([s.to_dict() for s in service.telemetry.snapshot()])
    serialized_r38 = json.dumps(provider.received_candidates)
    webhook_body = transport.calls[0]["body"].decode("utf-8")
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        db_dump = json.dumps(conn.execute(f"SELECT * FROM {SQLITE_TABLE}").fetchall())

    for canary in (CANARY_SECRET_1, CANARY_SECRET_2):
        assert canary not in serialized_responses
        assert canary not in serialized_spans
        assert canary not in serialized_r38
        assert canary not in webhook_body
        assert canary not in db_dump


# ---------------------------------------------------------------------------
# [SES-1] RBAC / ReBAC & 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_ses1_rbac_rebac_zed_token_cache_and_fail_closed_writes() -> None:
    clock = MutableClock(start=100.0)
    rbac = LocalRBACEvaluator(cache_ttl_seconds=60.0, clock=clock)

    viewer = AccessPrincipal(tenant_id="t1", subject_id="u-view", roles=frozenset({"viewer"}))
    rebac_owner = AccessPrincipal(
        tenant_id="t1",
        subject_id="u-owner",
        relations=(("owner", "brg_123"),),
    )

    # Viewer read: miss then cache hit within 60s, then expires after 60s
    d1 = rbac.evaluate(principal=viewer, action="bridge:read", tenant_id="t1", resource_id="brg_123")
    assert d1.allowed is True
    assert d1.cached is False

    clock.advance(30.0)
    d2 = rbac.evaluate(principal=viewer, action="bridge:read", tenant_id="t1", resource_id="brg_123")
    assert d2.allowed is True
    assert d2.cached is True

    clock.advance(31.0)
    d3 = rbac.evaluate(principal=viewer, action="bridge:read", tenant_id="t1", resource_id="brg_123")
    assert d3.allowed is True
    assert d3.cached is False

    # Viewer write -> fail-closed denied (never cached)
    w1 = rbac.evaluate(principal=viewer, action="bridge:write", tenant_id="t1")
    assert w1.allowed is False
    assert w1.cached is False

    # Missing principal -> fail-closed denied
    w_missing = rbac.evaluate(principal=None, action="bridge:write", tenant_id="t1")
    assert w_missing.allowed is False

    # ReBAC owner allowed on matching resource, denied on other resource
    w_owner_ok = rbac.evaluate(
        principal=rebac_owner, action="bridge:write", tenant_id="t1", resource_id="brg_123"
    )
    assert w_owner_ok.allowed is True
    assert w_owner_ok.cached is False
    w_owner_other = rbac.evaluate(
        principal=rebac_owner, action="bridge:write", tenant_id="t1", resource_id="brg_999"
    )
    assert w_owner_other.allowed is False


async def test_ses1_http_viewer_cannot_write_fail_closed(tmp_path: Path) -> None:
    service, _, _ = _build_service(tmp_path / "rbac_http.db")
    app = create_cookie_bridge_app(service)

    async with TestClient(TestServer(app)) as client:
        r_denied = await client.post(
            ENDPOINT_PATH,
            json={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "cookie_payload": SAMPLE_NETSCAPE,
            },
            headers=_headers(roles="viewer", idem_key="rbac-1"),
        )
        assert r_denied.status == 403
        assert (await r_denied.json())["code"] == "FORBIDDEN"


# ---------------------------------------------------------------------------
# [SES-3] OTel 1000-Event Ring Buffer & Static Feature Flags
# ---------------------------------------------------------------------------


async def test_ses3_otel_ring_buffer_and_feature_flags(tmp_path: Path) -> None:
    emitter = OTelRingBufferEmitter(max_events=1000)
    for i in range(1050):
        emitter.emit(
            name=f"span.{i}",
            start_ns=i * 1000,
            end_ns=i * 1000 + 500,
            attributes={"idx": i, "raw_cookie_value": CANARY_SECRET_1},
        )
    assert emitter.count() == 1000
    snap = emitter.snapshot()
    assert snap[0].name == "span.50"
    assert snap[-1].name == "span.1049"
    assert dict(snap[-1].attributes)["raw_cookie_value"] == "[REDACTED]"

    # Feature flags disabling R38 and webhook dispatch
    service, transport, _ = _build_service(
        tmp_path / "flags.db",
        feature_overrides={
            "r38_structured_extraction_enabled": False,
            "webhook_dispatch_enabled": False,
        },
    )
    principal = AccessPrincipal(tenant_id="t1", subject_id="op", roles=frozenset({"operator"}))
    _, rec = await service.create_bridge(
        principal=principal,
        tenant_id="t1",
        idempotency_key="flag-1",
        raw_payload={
            "schema_version": SCHEMA_VERSION,
            "target_url": "https://video.example.com/watch",
            "webhook_url": "https://hooks.partner.example.com/disabled",
            "cookie_payload": SAMPLE_NETSCAPE,
        },
    )
    assert rec.extraction_mode == "deterministic_fallback"
    assert rec.webhook_delivery is None
    assert len(transport.calls) == 0


# ---------------------------------------------------------------------------
# OWN-18 CloudEvent Schema Compliance (>95%) & SLA Latency (P95 < 950ms)
# ---------------------------------------------------------------------------


async def test_own18_cloudevent_schema_compliance_and_sla_p95(tmp_path: Path) -> None:
    schema_path = (
        Path(__file__).resolve().parent.parent
        / "contracts"
        / "own-18"
        / "com.aether.r13.authenticated_browser_cookie_bridge.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    required_top = set(schema["required"])
    required_data = set(schema["properties"]["data"]["required"])
    required_cookie = set(schema["$defs"]["redactedCookie"]["required"])

    service, _, _ = _build_service(tmp_path / "sla.db")
    principal = AccessPrincipal(tenant_id="tenant-sla", subject_id="op-sla", roles=frozenset({"operator"}))

    latencies_ms: list[float] = []
    compliant_count = 0
    total_runs = 25

    for idx in range(total_runs):
        use_json = idx % 2 == 0
        t0 = time.perf_counter()
        _, rec = await service.create_bridge(
            principal=principal,
            tenant_id="tenant-sla",
            idempotency_key=f"sla-{idx}",
            raw_payload={
                "schema_version": SCHEMA_VERSION,
                "target_url": "https://video.example.com/watch",
                "cookie_payload": SAMPLE_JSON_JAR if use_json else SAMPLE_NETSCAPE,
            },
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        ce = rec.to_cloudevent()

        top_ok = (
            required_top.issubset(ce.keys())
            and ce["specversion"] == "1.0"
            and ce["type"] == CLOUDEVENT_TYPE
            and ce["owner"] == OWNER_ID
            and ce["canonicalowner"] == CANONICAL_OWNER
            and re.fullmatch(r"[0-9a-f]{64}", ce["auditchecksum"]) is not None
        )
        data = ce["data"]
        data_ok = (
            required_data.issubset(data.keys())
            and data["schema_version"] == SCHEMA_VERSION
            and 0.0 <= data["calibrated_confidence"] <= 1.0
            and all(
                required_cookie.issubset(c.keys())
                and "value" not in c
                and re.fullmatch(r"[0-9a-f]{64}", c["value_hmac_sha256"]) is not None
                for c in data["cookies"]
            )
        )
        if top_ok and data_ok:
            compliant_count += 1

    compliance_rate = compliant_count / total_runs
    assert compliance_rate > 0.95

    latencies_ms.sort()
    p95_idx = int(0.95 * (len(latencies_ms) - 1))
    p95_ms = latencies_ms[p95_idx]
    assert p95_ms < 950.0
