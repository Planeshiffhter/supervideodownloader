"""Comprehensive test suite for R13-F07 Automated Post-Download Media Hooks."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import sqlite3
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from core.automated import (
    CLOUDEVENT_DATASCHEMA,
    CLOUDEVENT_SPECVERSION,
    CLOUDEVENT_TYPE,
    ENDPOINT_PATH,
    PROVIDER_UNAVAILABLE_CODE,
    SCHEMA_VERSION,
    AiohttpWebhookTransport,
    AuditTamperError,
    AuthorizationError,
    AutomatedPostDownloadMediaHooksHTTPAdapter,
    AutomatedPostDownloadMediaHooksService,
    CircuitState,
    DeliveryStatus,
    HookAction,
    HookExecutionRequest,
    HookStatus,
    IdempotencyConflictError,
    LocalAuthzEvaluator,
    LocalFeatureFlagStore,
    LocalMediaPoolExecutor,
    MediaHookSQLiteStore,
    OTelRingBufferSpanEmitter,
    PerTargetCircuitBreakerRegistry,
    PoolDegradedError,
    SchemaValidationError,
    SSRFBlockedError,
    TenantNotFoundError,
    WebhookDeliveryResponse,
    validate_webhook_target_url,
    verify_cloudevent_hmac_sha256,
)


class FakeClock:
    """Deterministic monotonic clock for circuit breaker and ZedToken TTL tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RecordingWebhookTransport:
    """In-memory deterministic webhook transport supporting scripted responses per URL."""

    def __init__(
        self,
        *,
        scripted: dict[str, list[int | Exception]] | None = None,
        default_status: int = 202,
    ) -> None:
        self.scripted: dict[str, list[int | Exception]] = {
            k: list(v) for k, v in (scripted or {}).items()
        }
        self.default_status = default_status
        self.calls: list[dict[str, Any]] = []

    async def deliver(
        self,
        *,
        url: str,
        envelope: Mapping[str, Any],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> WebhookDeliveryResponse:
        self.calls.append(
            {
                "url": url,
                "envelope": dict(envelope),
                "headers": dict(headers),
                "timeout_seconds": timeout_seconds,
            }
        )
        queue = self.scripted.get(url)
        if queue:
            outcome = queue.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return WebhookDeliveryResponse(status_code=outcome, body=f"status={outcome}")
        return WebhookDeliveryResponse(status_code=self.default_status, body="ok")


class FailingPoolExecutor:
    """Pool executor that simulates Ghost Downloader 3 internal pool degradation."""

    def __init__(self, *, fail_times: int = 100) -> None:
        self.fail_times = fail_times
        self.calls = 0

    async def execute_action(self, request: HookExecutionRequest) -> dict[str, Any]:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise PoolDegradedError(
                "Ghost Downloader 3 worker pool saturated",
                details={"action": request.action.value, "call": self.calls},
            )
        return {"action": request.action.value, "recovered": True, "calls": self.calls}


async def _noop_sleep(_delay: float) -> None:
    return None


def _make_webhook_payload(
    *,
    download_id: str = "dl-001",
    target_url: str = "https://hooks.example.com/v1/media",
    media_path: str = "/downloads/video.mp4",
    parameters: dict[str, Any] | None = None,
    schema_version: str = SCHEMA_VERSION,
    action: str = HookAction.WEBHOOK_NOTIFY.value,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "download_id": download_id,
        "action": action,
        "media_path": media_path,
        "target_url": target_url,
        "parameters": parameters if parameters is not None else {"event": "download_complete"},
    }


@pytest.fixture
def service_bundle(tmp_path: Path):
    """Create a fully wired R13-F07 service with explicit DI and clean teardown."""
    clock = FakeClock()
    store = MediaHookSQLiteStore(tmp_path / "f07_hooks.sqlite3")
    authz = LocalAuthzEvaluator(cache_ttl_seconds=60.0, clock=clock)
    authz.grant_role("tenant-a", "user-a", "admin")
    authz.grant_role("tenant-a", "viewer-a", "viewer")
    authz.grant_role("tenant-b", "user-b", "admin")

    spans = OTelRingBufferSpanEmitter(capacity=1000)
    flags = LocalFeatureFlagStore()
    breakers = PerTargetCircuitBreakerRegistry(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=clock,
    )
    transport = RecordingWebhookTransport()
    sleep_delays: list[float] = []

    async def _record_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    service = AutomatedPostDownloadMediaHooksService(
        store=store,
        authz=authz,
        span_emitter=spans,
        feature_flags=flags,
        circuit_breakers=breakers,
        webhook_transport=transport,
        signing_secret="own18-p8-test-hmac-secret",
        max_retries=3,
        base_backoff_seconds=0.05,
        sleep_fn=_record_sleep,
        rng=random.Random(42),
    )
    try:
        yield {
            "service": service,
            "store": store,
            "authz": authz,
            "spans": spans,
            "flags": flags,
            "breakers": breakers,
            "transport": transport,
            "clock": clock,
            "sleep_delays": sleep_delays,
            "db_path": tmp_path / "f07_hooks.sqlite3",
        }
    finally:
        store.close()


# ---------------------------------------------------------------------------
# FR01: Tenant Isolation, Idempotency-Key Deduplication, Conflict, IDOR
# ---------------------------------------------------------------------------


async def test_fr01_idempotency_201_200_zero_duplicate_side_effects(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    transport: RecordingWebhookTransport = service_bundle["transport"]
    payload = _make_webhook_payload()

    first = await service.execute_hook(
        payload,
        tenant_id="tenant-a",
        idempotency_key="idem-001",
        principal_id="user-a",
        correlation_id="corr-001",
    )
    assert first.http_status == 201
    assert first.idempotent_replay is False
    assert first.status is HookStatus.DELIVERED
    assert len(transport.calls) == 1

    # Replay with identical payload -> HTTP 200 and strictly 0 duplicate side effects
    replay = await service.execute_hook(
        payload,
        tenant_id="tenant-a",
        idempotency_key="idem-001",
        principal_id="user-a",
        correlation_id="corr-002",
    )
    assert replay.http_status == 200
    assert replay.idempotent_replay is True
    assert replay.hook_id == first.hook_id
    assert replay.audit_checksum == first.audit_checksum
    assert len(transport.calls) == 1


async def test_fr01_concurrent_identical_retries_produce_zero_duplicate_side_effects(
    service_bundle,
) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    transport: RecordingWebhookTransport = service_bundle["transport"]
    payload = _make_webhook_payload(download_id="dl-concurrent")

    results = await asyncio.gather(
        *(
            service.execute_hook(
                payload,
                tenant_id="tenant-a",
                idempotency_key="idem-concurrent",
                principal_id="user-a",
            )
            for _ in range(8)
        )
    )
    assert len(transport.calls) == 1
    statuses = sorted(r.http_status for r in results)
    assert statuses.count(201) == 1
    assert statuses.count(200) == 7
    assert len({r.hook_id for r in results}) == 1


async def test_fr01_idempotency_conflict_409_and_cross_tenant_isolation_404(
    service_bundle,
) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    first = await service.execute_hook(
        _make_webhook_payload(download_id="dl-orig"),
        tenant_id="tenant-a",
        idempotency_key="idem-shared",
        principal_id="user-a",
    )
    assert first.http_status == 201

    # Same tenant + same key + different payload -> 409 Conflict
    with pytest.raises(IdempotencyConflictError) as exc_info:
        await service.execute_hook(
            _make_webhook_payload(download_id="dl-modified"),
            tenant_id="tenant-a",
            idempotency_key="idem-shared",
            principal_id="user-a",
        )
    assert exc_info.value.http_status == 409

    # Different tenant with the SAME idempotency key succeeds independently
    other_tenant = await service.execute_hook(
        _make_webhook_payload(download_id="dl-tenant-b"),
        tenant_id="tenant-b",
        idempotency_key="idem-shared",
        principal_id="user-b",
    )
    assert other_tenant.http_status == 201
    assert other_tenant.hook_id != first.hook_id

    # Cross-tenant IDOR on GET state, audit, and SSE stream -> 404 Not Found
    with pytest.raises(TenantNotFoundError) as idor_get:
        service.get_hook_state(hook_id=first.hook_id, tenant_id="tenant-b", principal_id="user-b")
    assert idor_get.value.http_status == 404

    with pytest.raises(TenantNotFoundError):
        service.verify_hook_audit(hook_id=first.hook_id, tenant_id="tenant-b", principal_id="user-b")

    with pytest.raises(TenantNotFoundError):
        stream = service.stream_hook_progress(
            hook_id=first.hook_id,
            tenant_id="tenant-b",
            principal_id="user-b",
        )
        await anext(stream)


# ---------------------------------------------------------------------------
# FR02: Schema Validation, Allowlist, SSRF Guard, CloudEvents 1.0, HMAC, SSE
# ---------------------------------------------------------------------------


async def test_fr02_schema_version_and_action_allowlist(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]

    with pytest.raises(SchemaValidationError) as bad_ver:
        await service.execute_hook(
            _make_webhook_payload(schema_version="2.0"),
            tenant_id="tenant-a",
            idempotency_key="idem-bad-ver",
            principal_id="user-a",
        )
    assert bad_ver.value.http_status == 400

    with pytest.raises(SchemaValidationError) as bad_action:
        await service.execute_hook(
            _make_webhook_payload(action="shell_exec"),
            tenant_id="tenant-a",
            idempotency_key="idem-bad-action",
            principal_id="user-a",
        )
    assert bad_action.value.http_status == 400


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/hook",
        "http://localhost:8080/hook",
        "http://[::1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://10.0.0.5/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.10/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.64.0.1/cgnat",
        "http://2130706433/int-loopback",
        "http://0x7f000001/hex-loopback",
        "http://0177.0.0.1/octal-loopback",
        "file:///etc/passwd",
        "ftp://hooks.example.com/file",
        "gopher://hooks.example.com:70/1",
        "https://user:secret@hooks.example.com/hook",
    ],
)
def test_fr02_ssrf_protection_blocks_unsafe_targets(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError) as exc_info:
        validate_webhook_target_url(blocked_url)
    assert exc_info.value.http_status == 400


async def test_fr02_own18_cloudevents_schema_and_hmac_sha256_signing(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    schema_path = (
        Path(__file__).resolve().parents[1]
        / "contracts"
        / "own-18"
        / "com.aether.r13.automated_post_download_media_hooks.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["x-canonical-owner"] == "R13"
    assert schema["x-contract-owner"] == "OWN-18"
    assert schema["x-frozen-quarter"] == "Q2-27"
    assert schema["x-entity-isolation"] == "P8"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE

    res = await service.execute_hook(
        _make_webhook_payload(),
        tenant_id="tenant-a",
        idempotency_key="idem-ce-1",
        principal_id="user-a",
    )
    ce = res.cloudevent
    for req_field in schema["required"]:
        assert req_field in ce
    for req_data_field in schema["properties"]["data"]["required"]:
        assert req_data_field in ce["data"]

    assert ce["specversion"] == CLOUDEVENT_SPECVERSION
    assert ce["type"] == CLOUDEVENT_TYPE
    assert ce["source"] == ENDPOINT_PATH
    assert ce["dataschema"] == CLOUDEVENT_DATASCHEMA
    assert verify_cloudevent_hmac_sha256(ce, "own18-p8-test-hmac-secret") is True

    # Tampering with envelope invalidates HMAC signature
    tampered = dict(ce)
    tampered["subject"] = "hook_forged"
    assert verify_cloudevent_hmac_sha256(tampered, "own18-p8-test-hmac-secret") is False
    assert verify_cloudevent_hmac_sha256(ce, "wrong-secret") is False


async def test_fr02_async_sse_progress_streaming_live(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    queued = await service.execute_hook(
        _make_webhook_payload(),
        tenant_id="tenant-a",
        idempotency_key="idem-sse-live",
        principal_id="user-a",
        defer_delivery=True,
    )
    assert queued.status is HookStatus.QUEUED

    frames: list[str] = []

    async def _consume() -> None:
        async for frame in service.stream_hook_progress(
            hook_id=queued.hook_id,
            tenant_id="tenant-a",
            principal_id="viewer-a",
            timeout_seconds=2.0,
        ):
            frames.append(frame)

    consumer_task = asyncio.create_task(_consume())
    await asyncio.sleep(0.01)
    report = await service.drain_queue(max_items=10, concurrency=4)
    assert report.delivered == 1
    await consumer_task

    joined = "".join(frames)
    assert "event: hook.queued" in joined
    assert "event: hook.dispatching" in joined
    assert "event: hook.delivered" in joined


# ---------------------------------------------------------------------------
# FR03: Audit Checksum Chain, Tamper Detection, Retries, Circuit Breaker, DLQ
# ---------------------------------------------------------------------------


async def test_fr03_audit_checksum_chain_and_tamper_detection(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    db_path: Path = service_bundle["db_path"]

    res = await service.execute_hook(
        _make_webhook_payload(),
        tenant_id="tenant-a",
        idempotency_key="idem-audit",
        principal_id="user-a",
    )
    chain = service.verify_hook_audit(
        hook_id=res.hook_id,
        tenant_id="tenant-a",
        principal_id="user-a",
    )
    assert [link["status"] for link in chain] == ["scheduled", "dispatching", "delivered"]
    assert chain[-1]["audit_checksum"] == res.audit_checksum

    # Tamper directly with the SQLite state row -> AuditTamperError raised
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE supervideodownloader_core_f07_state_f07 SET status = 'failed' WHERE id = ?",
            (res.hook_id,),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditTamperError) as exc_info:
        service.verify_hook_audit(
            hook_id=res.hook_id,
            tenant_id="tenant-a",
            principal_id="user-a",
        )
    assert exc_info.value.code == "OWN18_AUDIT_CHECKSUM_MISMATCH"


async def test_fr03_exponential_jitter_backoff_3_retries_on_429_and_5xx(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    transport: RecordingWebhookTransport = service_bundle["transport"]
    sleep_delays: list[float] = service_bundle["sleep_delays"]

    url = "https://retry.example.com/hook"
    transport.scripted[url] = [429, 502, 503, 200]

    res = await service.execute_hook(
        _make_webhook_payload(target_url=url),
        tenant_id="tenant-a",
        idempotency_key="idem-retry-success",
        principal_id="user-a",
    )
    assert res.status is HookStatus.DELIVERED
    assert res.delivery_attempts == 4  # 1 initial + 3 retries
    assert len(sleep_delays) == 3
    # Verify exponential backoff bounds (base=0.05 * 2^i * [0.5, 1.5])
    assert 0.025 <= sleep_delays[0] <= 0.075
    assert 0.050 <= sleep_delays[1] <= 0.150
    assert 0.100 <= sleep_delays[2] <= 0.300


async def test_fr03_per_target_circuit_breaker_isolation_and_fast_dlq_fallback(
    service_bundle,
) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    transport: RecordingWebhookTransport = service_bundle["transport"]
    breakers: PerTargetCircuitBreakerRegistry = service_bundle["breakers"]
    clock: FakeClock = service_bundle["clock"]

    url_a = "https://target-a.example.com/hook"
    url_b = "https://target-b.example.com/hook"
    # Fail Target A across 2 hooks (4 + 4 = 8 failures >= threshold 5 -> OPEN)
    transport.scripted[url_a] = [503] * 12

    res_a1 = await service.execute_hook(
        _make_webhook_payload(target_url=url_a, download_id="dl-a1"),
        tenant_id="tenant-a",
        idempotency_key="idem-a1",
        principal_id="user-a",
    )
    assert res_a1.status is HookStatus.DEGRADED_DLQ
    assert res_a1.degraded_fallback_used is True
    assert res_a1.error is not None
    assert res_a1.error.code == PROVIDER_UNAVAILABLE_CODE
    assert res_a1.error.retryable is True
    assert res_a1.error.degraded_fallback_used is True

    # Second hook pushes Target A past 5 consecutive failures -> OPEN
    res_a2 = await service.execute_hook(
        _make_webhook_payload(target_url=url_a, download_id="dl-a2"),
        tenant_id="tenant-a",
        idempotency_key="idem-a2",
        principal_id="user-a",
    )
    assert res_a2.status is HookStatus.DEGRADED_DLQ
    assert breakers.snapshot("webhook:https://target-a.example.com:443").state is CircuitState.OPEN

    # Third hook to Target A short-circuits immediately (<500ms) with 0 outbound calls
    calls_before = len(transport.calls)
    t0 = time.perf_counter()
    res_a3 = await service.execute_hook(
        _make_webhook_payload(target_url=url_a, download_id="dl-a3"),
        tenant_id="tenant-a",
        idempotency_key="idem-a3",
        principal_id="user-a",
    )
    fallback_ms = (time.perf_counter() - t0) * 1000.0
    assert fallback_ms < 500.0
    assert len(transport.calls) == calls_before
    assert res_a3.status is HookStatus.DEGRADED_DLQ
    assert res_a3.error is not None
    assert res_a3.error.code == PROVIDER_UNAVAILABLE_CODE
    assert res_a3.error.details["reason"] == "circuit_breaker_open"

    # Target B is completely isolated and continues delivering normally!
    res_b = await service.execute_hook(
        _make_webhook_payload(target_url=url_b, download_id="dl-b1"),
        tenant_id="tenant-a",
        idempotency_key="idem-b1",
        principal_id="user-a",
    )
    assert res_b.status is HookStatus.DELIVERED
    assert breakers.snapshot("webhook:https://target-b.example.com:443").state is CircuitState.CLOSED

    # Verify DLQ persistence and replay after 30s recovery timeout
    dlq_items = service.list_dead_letters(tenant_id="tenant-a", principal_id="user-a")
    assert len(dlq_items) == 3
    assert all(item.status is DeliveryStatus.DEAD_LETTER for item in dlq_items)

    clock.advance(31.0)
    transport.scripted[url_a] = [200]
    replayed = await service.replay_dead_letter(
        delivery_id=dlq_items[0].delivery_id,
        tenant_id="tenant-a",
        principal_id="user-a",
    )
    assert replayed.status is HookStatus.DELIVERED
    assert breakers.snapshot("webhook:https://target-a.example.com:443").state is CircuitState.CLOSED


async def test_fr03_pool_degradation_deterministic_offline_dlq_fallback(tmp_path: Path) -> None:
    store = MediaHookSQLiteStore(tmp_path / "pool_degraded.sqlite3")
    authz = LocalAuthzEvaluator()
    authz.grant_role("tenant-a", "user-a", "admin")
    failing_pool = FailingPoolExecutor(fail_times=10)
    service = AutomatedPostDownloadMediaHooksService(
        store=store,
        authz=authz,
        span_emitter=OTelRingBufferSpanEmitter(),
        feature_flags=LocalFeatureFlagStore(),
        circuit_breakers=PerTargetCircuitBreakerRegistry(),
        webhook_transport=RecordingWebhookTransport(),
        pool_executor=failing_pool,
        signing_secret="secret",
        sleep_fn=_noop_sleep,
    )
    try:
        t0 = time.perf_counter()
        res = await service.execute_hook(
            {
                "schema_version": SCHEMA_VERSION,
                "download_id": "dl-pool-1",
                "action": HookAction.TRANSCODE_TRIGGER.value,
                "media_path": "/downloads/movie.mkv",
                "parameters": {"profile": "h264_1080p"},
            },
            tenant_id="tenant-a",
            idempotency_key="idem-pool-1",
            principal_id="user-a",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0
        assert res.status is HookStatus.DEGRADED_DLQ
        assert res.degraded_fallback_used is True
        assert res.error is not None
        assert res.error.code == PROVIDER_UNAVAILABLE_CODE
        assert failing_pool.calls == 4  # 1 initial + 3 retries
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Local Media Hook Actions (checksum_verify via app/checksum.py, transcode, tag)
# ---------------------------------------------------------------------------


async def test_local_actions_checksum_transcode_metadata(service_bundle, tmp_path: Path) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    sample_file = tmp_path / "clip.mp4"
    sample_bytes = b"supervideodownloader-media-hook-payload"
    sample_file.write_bytes(sample_bytes)
    expected_sha256 = hashlib.sha256(sample_bytes).hexdigest()

    empty_file = tmp_path / "empty.mp4"
    empty_file.write_bytes(b"")

    chk = await service.execute_hook(
        {
            "schema_version": SCHEMA_VERSION,
            "download_id": "dl-chk-1",
            "action": HookAction.CHECKSUM_VERIFY.value,
            "media_path": str(sample_file),
            "parameters": {"algorithm": "sha256", "expected_checksum": expected_sha256},
        },
        tenant_id="tenant-a",
        idempotency_key="idem-chk-1",
        principal_id="user-a",
    )
    assert chk.status is HookStatus.DELIVERED
    assert chk.side_effect_result is not None
    assert chk.side_effect_result["digest"] == expected_sha256
    assert chk.side_effect_result["matched"] is True

    chk_empty = await service.execute_hook(
        {
            "schema_version": SCHEMA_VERSION,
            "download_id": "dl-chk-empty",
            "action": HookAction.CHECKSUM_VERIFY.value,
            "media_path": str(empty_file),
            "parameters": {"algorithm": "sha256"},
        },
        tenant_id="tenant-a",
        idempotency_key="idem-chk-empty",
        principal_id="user-a",
    )
    assert chk_empty.status is HookStatus.DELIVERED
    assert chk_empty.side_effect_result is not None
    assert chk_empty.side_effect_result["digest"] == hashlib.sha256(b"").hexdigest()

    xc = await service.execute_hook(
        {
            "schema_version": SCHEMA_VERSION,
            "download_id": "dl-xc-1",
            "action": HookAction.TRANSCODE_TRIGGER.value,
            "media_path": str(sample_file),
            "parameters": {"profile": "hevc_4k", "container": "mkv"},
        },
        tenant_id="tenant-a",
        idempotency_key="idem-xc-1",
        principal_id="user-a",
    )
    assert xc.status is HookStatus.DELIVERED
    assert xc.side_effect_result is not None
    assert xc.side_effect_result["output_path"].endswith(".hevc_4k.mkv")

    tag = await service.execute_hook(
        {
            "schema_version": SCHEMA_VERSION,
            "download_id": "dl-tag-1",
            "action": HookAction.METADATA_TAGGER.value,
            "media_path": str(sample_file),
            "parameters": {"tags": {"title": "Episode 01", "series": "Kalighat"}},
        },
        tenant_id="tenant-a",
        idempotency_key="idem-tag-1",
        principal_id="user-a",
    )
    assert tag.status is HookStatus.DELIVERED
    assert tag.side_effect_result is not None
    assert tag.side_effect_result["tag_count"] == 2


# ---------------------------------------------------------------------------
# [SES-1] RBAC/ReBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


async def test_ses1_rbac_rebac_zedtoken_cache_and_fail_closed_writes(service_bundle) -> None:
    authz: LocalAuthzEvaluator = service_bundle["authz"]
    clock: FakeClock = service_bundle["clock"]

    token = authz.current_zed_token
    d1 = authz.evaluate(
        tenant_id="tenant-a",
        principal_id="viewer-a",
        permission="hook:read",
        resource_id="hook_1",
        zed_token=token,
    )
    assert d1.allowed is True
    assert d1.cached is False

    # Within 60s TTL -> served from ZedToken read cache
    clock.advance(30.0)
    d2 = authz.evaluate(
        tenant_id="tenant-a",
        principal_id="viewer-a",
        permission="hook:read",
        resource_id="hook_1",
        zed_token=token,
    )
    assert d2.allowed is True
    assert d2.cached is True

    # Past 60s TTL -> cache expires and re-evaluates
    clock.advance(31.0)
    d3 = authz.evaluate(
        tenant_id="tenant-a",
        principal_id="viewer-a",
        permission="hook:read",
        resource_id="hook_1",
        zed_token=token,
    )
    assert d3.allowed is True
    assert d3.cached is False

    # Viewer denied write (fail-closed)
    with pytest.raises(AuthorizationError):
        authz.require(
            tenant_id="tenant-a",
            principal_id="viewer-a",
            permission="hook:execute",
        )

    # ReBAC resource grant works for specific resource
    authz.grant_relation("tenant-a", "rebac-user", "executor", "hook_special")
    assert (
        authz.evaluate(
            tenant_id="tenant-a",
            principal_id="rebac-user",
            permission="hook:execute",
            resource_id="hook_special",
        ).allowed
        is True
    )

    # Unhealthy evaluator fails closed on writes even for admin
    authz.set_healthy(False)
    with pytest.raises(AuthorizationError):
        authz.require(
            tenant_id="tenant-a",
            principal_id="user-a",
            permission="hook:execute",
        )
    authz.set_healthy(True)


# ---------------------------------------------------------------------------
# [SES-3] OTel 1000-Event Ring Buffer + Static Local Feature Flag Store
# ---------------------------------------------------------------------------


def test_ses3_otel_ring_buffer_eviction_and_feature_flags() -> None:
    emitter = OTelRingBufferSpanEmitter(capacity=1000)
    for idx in range(1250):
        with emitter.start_span(f"span.{idx}", attributes={"idx": idx}):
            pass
    snap = emitter.snapshot()
    assert emitter.total_emitted == 1250
    assert len(snap) == 1000
    assert snap[0].name == "span.250"
    assert snap[-1].name == "span.1249"

    flags = LocalFeatureFlagStore({"enable_hmac_signing": False})
    assert flags.is_enabled("enable_hmac_signing") is False
    assert flags.is_enabled("enable_circuit_breaker") is True
    assert flags.is_enabled("nonexistent_flag", default=False) is False


# ---------------------------------------------------------------------------
# SLA Benchmark: >= 10,000 triggers/min (>= 167/sec) & < 1.5s dispatch lag
# ---------------------------------------------------------------------------


async def test_sla_throughput_10000_per_min_and_dispatch_lag_under_1_5s(
    service_bundle,
) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    batch_size = 300
    batch_payloads = [
        (
            _make_webhook_payload(
                download_id=f"dl-bench-{i}",
                target_url="https://fast-sink.example.com/ingest",
            ),
            f"idem-bench-{i}",
        )
        for i in range(batch_size)
    ]

    t0 = time.perf_counter()
    states = await service.schedule_batch(
        batch_payloads,
        tenant_id="tenant-a",
        principal_id="user-a",
    )
    assert len(states) == batch_size
    report = await service.drain_queue(max_items=batch_size, concurrency=32)
    total_elapsed = max(time.perf_counter() - t0, 1e-6)
    sustained_per_sec = report.processed / total_elapsed

    assert report.processed == batch_size
    assert report.delivered == batch_size
    assert report.degraded_dlq == 0
    assert sustained_per_sec >= 167.0, f"Sustained {sustained_per_sec:.1f}/sec < 167/sec (10k/min)"
    assert report.max_dispatch_lag_ms < 1500.0, f"Lag {report.max_dispatch_lag_ms:.1f}ms >= 1500ms"


# ---------------------------------------------------------------------------
# HTTP / SSE Adapter + Real AiohttpWebhookTransport Integration
# ---------------------------------------------------------------------------


async def test_http_adapter_endpoints_sse_and_dlq_replay(service_bundle) -> None:
    service: AutomatedPostDownloadMediaHooksService = service_bundle["service"]
    transport: RecordingWebhookTransport = service_bundle["transport"]
    adapter = AutomatedPostDownloadMediaHooksHTTPAdapter(service)
    app = adapter.create_app()

    headers_a = {
        "X-Tenant-Id": "tenant-a",
        "X-Principal-Id": "user-a",
        "Idempotency-Key": "http-idem-1",
    }

    async with TestClient(TestServer(app)) as client:
        # POST create -> 201
        resp = await client.post(ENDPOINT_PATH, headers=headers_a, json=_make_webhook_payload())
        assert resp.status == 201
        created = await resp.json()
        hook_id = created["hook_id"]
        assert created["status"] == "delivered"

        # POST idempotent replay -> 200
        replay = await client.post(ENDPOINT_PATH, headers=headers_a, json=_make_webhook_payload())
        assert replay.status == 200
        assert (await replay.json())["idempotent_replay"] is True

        # POST conflict -> 409
        conflict = await client.post(
            ENDPOINT_PATH,
            headers=headers_a,
            json=_make_webhook_payload(download_id="dl-other"),
        )
        assert conflict.status == 409

        # GET state -> 200 for owner, 404 for cross-tenant IDOR
        ok_get = await client.get(f"{ENDPOINT_PATH}/{hook_id}", headers=headers_a)
        assert ok_get.status == 200
        idor_get = await client.get(
            f"{ENDPOINT_PATH}/{hook_id}",
            headers={"X-Tenant-Id": "tenant-b", "X-Principal-Id": "user-b"},
        )
        assert idor_get.status == 404

        # GET audit -> verified chain
        audit_resp = await client.get(f"{ENDPOINT_PATH}/{hook_id}/audit", headers=headers_a)
        assert audit_resp.status == 200
        audit_body = await audit_resp.json()
        assert audit_body["verified"] is True

        # GET SSE stream -> text/event-stream with snapshot frame
        sse_resp = await client.get(f"{ENDPOINT_PATH}/{hook_id}/events", headers=headers_a)
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await sse_resp.text()
        assert "event: hook.delivered" in sse_text

        # Trigger DLQ via failing target, list DLQ, and replay via HTTP
        fail_url = "https://http-dlq.example.com/hook"
        transport.scripted[fail_url] = [500, 500, 500, 500]
        dlq_post = await client.post(
            ENDPOINT_PATH,
            headers={**headers_a, "Idempotency-Key": "http-idem-dlq"},
            json=_make_webhook_payload(target_url=fail_url),
        )
        assert dlq_post.status == 201
        dlq_body = await dlq_post.json()
        assert dlq_body["status"] == "degraded_dlq"
        assert dlq_body["error"]["code"] == PROVIDER_UNAVAILABLE_CODE

        list_resp = await client.get(f"{ENDPOINT_PATH}/dlq", headers=headers_a)
        assert list_resp.status == 200
        dlq_items = (await list_resp.json())["items"]
        assert len(dlq_items) == 1
        delivery_id = dlq_items[0]["delivery_id"]

        transport.scripted[fail_url] = [200]
        replay_dlq = await client.post(
            f"{ENDPOINT_PATH}/dlq/{delivery_id}/replay",
            headers=headers_a,
        )
        assert replay_dlq.status == 200
        assert (await replay_dlq.json())["status"] == "delivered"


async def test_aiohttp_webhook_transport_real_http_delivery() -> None:
    received: list[dict[str, Any]] = []

    async def _sink(request: web.Request) -> web.Response:
        body = await request.json()
        received.append({"headers": dict(request.headers), "body": body})
        return web.json_response({"accepted": True}, status=202)

    sink_app = web.Application()
    sink_app.router.add_post("/webhook", _sink)

    async with TestServer(sink_app) as server:
        url = str(server.make_url("/webhook"))
        async with AiohttpWebhookTransport() as transport:
            resp = await transport.deliver(
                url=url,
                envelope={"specversion": "1.0", "type": CLOUDEVENT_TYPE, "id": "evt-1"},
                headers={"Content-Type": "application/cloudevents+json", "X-Tenant-Id": "tenant-a"},
                timeout_seconds=2.0,
            )
            assert resp.status_code == 202
            assert len(received) == 1
            assert received[0]["body"]["type"] == CLOUDEVENT_TYPE
