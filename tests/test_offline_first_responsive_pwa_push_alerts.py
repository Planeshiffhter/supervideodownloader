"""Comprehensive tests for Feature R13-F34: Offline-First Responsive PWA & Push Alerts."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from mobile.pwa.offline_first_responsive_pwa_push_alerts_adapter import (
    ADAPTER_APP_KEY,
    API_BASE_PATH,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    LIGHTHOUSE_PWA_SLA_MIN,
    AccessControlGuard,
    AuthorizationError,
    CircuitBreaker,
    EntityCursorState,
    FeatureFlags,
    IdempotencyConflictError,
    LighthousePwaAuditor,
    LocalSyncSpool,
    MobileSyncCursorStore,
    NotFoundError,
    OfflineFirstResponsivePwaPushAlertsAdapter,
    OfflineMutation,
    OfflineMutationReconciler,
    OtelSpanRingBuffer,
    Principal,
    PushAlertPayload,
    PushSubscription,
    PwaManifestConfig,
    PwaManifestGenerator,
    ResilientPushExecutor,
    SSRFValidationError,
    ValidationError,
    VapidConfig,
    VapidPushDispatcher,
    ZedTokenCache,
    compare_vector_clocks,
    create_pwa_push_app,
    redact_push_payload,
    validate_push_endpoint_url,
    verify_audit_checksum,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "core-unique"
    / "com.aether.r13.offline_first_responsive_pwa_push_alerts.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------


def _operator_headers(
    tenant_id: str = "tenant-alpha",
    subject: str = "user-op-1",
    roles: str = "operator",
    zed_token: str = "zed-tok-1",
    idempotency_key: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Subject": subject,
        "X-Roles": roles,
        "X-Zed-Token": zed_token,
        "X-Correlation-Id": "corr-test-r13-f34",
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    return headers


def _valid_subscription(
    endpoint: str = "https://fcm.googleapis.com/fcm/send/device-token-123",
) -> dict[str, Any]:
    return {
        "endpoint": endpoint,
        "keys": {
            "p256dh": "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM",
            "auth": "tBHItJI5svbpez7KI4CCXg",
        },
    }


def _validate_cloudevent_against_schema(
    event: dict[str, Any], schema: dict[str, Any]
) -> None:
    """Validate a CloudEvent dict against the R13-F34 Core-Unique JSON schema."""
    for req_field in schema["required"]:
        assert req_field in event, f"Missing required CloudEvent field: {req_field}"
    assert set(event.keys()).issubset(set(schema["properties"].keys()))
    assert event["specversion"] == "1.0"
    assert event["source"] == CLOUDEVENT_SOURCE
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["datacontenttype"] == "application/json"

    data_schema = schema["properties"]["data"]
    data = event["data"]
    for req_field in data_schema["required"]:
        assert req_field in data, f"Missing required data field: {req_field}"
    assert set(data.keys()).issubset(set(data_schema["properties"].keys()))
    assert data["operation"] in data_schema["properties"]["operation"]["enum"]
    assert data["status"] in data_schema["properties"]["status"]["enum"]
    assert 0 <= data["lighthouse_pwa_score"] <= 100
    assert re.fullmatch(r"[0-9a-f]{64}", data["audit_checksum"]) is not None


async def _noop_sleep(_seconds: float) -> None:
    return None


@pytest.fixture
def cursor_store() -> MobileSyncCursorStore:
    store = MobileSyncCursorStore(":memory:")
    try:
        yield store
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 1. Core-Unique Schema Contract Validation
# ---------------------------------------------------------------------------


def test_core_unique_schema_contract_metadata_and_structure() -> None:
    assert SCHEMA_PATH.exists(), f"Schema missing at {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    contract = schema["x-aether-contract"]
    assert contract["feature_id"] == FEATURE_ID
    assert contract["owner"] == "R13"
    assert contract["classification"] == "CANONICAL-OWNER"
    assert contract["tier"] == "Core-Unique"
    assert contract["contract_family"] == "internal.core.v1"
    assert "R08" in contract["dependencies"]
    assert contract["endpoint"] == API_BASE_PATH
    assert contract["sqlite_entity"] == "supervideodownloader_mobile_sync_cursors_f34"
    assert contract["sla"]["lighthouse_pwa_score_min"] == LIGHTHOUSE_PWA_SLA_MIN
    assert contract["sla"]["fallback_latency_ms_max"] == FALLBACK_SLA_MS


# ---------------------------------------------------------------------------
# 2. W3C PWA Manifest, Cache-First Service Worker & Lighthouse >= 95 Rubric
# ---------------------------------------------------------------------------


def test_pwa_manifest_and_service_worker_meet_lighthouse_sla() -> None:
    generator = PwaManifestGenerator(PwaManifestConfig())
    auditor = LighthousePwaAuditor()

    manifest = generator.generate_manifest()
    sw = generator.generate_service_worker()
    report = auditor.audit(manifest, sw, https_enabled=True, viewport_meta=True)

    assert manifest["display"] == "standalone"
    assert manifest["theme_color"] == "#0f172a"
    assert len(manifest["icons"]) >= 3
    assert sw["strategy"] == "cache-first"
    assert "caches.match" in sw["script"]
    assert "addEventListener('push'" in sw["script"]
    assert report.score == 100
    assert report.score >= LIGHTHOUSE_PWA_SLA_MIN
    assert report.passed_sla is True
    assert report.deductions == ()


def test_lighthouse_audit_deducts_on_missing_pwa_criteria() -> None:
    auditor = LighthousePwaAuditor()
    weak_manifest = {"name": "App", "display": "browser", "icons": []}
    weak_sw = {"strategy": "network-only", "script": ""}

    report = auditor.audit(
        weak_manifest, weak_sw, https_enabled=False, viewport_meta=False
    )
    assert report.score < LIGHTHOUSE_PWA_SLA_MIN
    assert report.passed_sla is False
    assert len(report.deductions) >= 8


# ---------------------------------------------------------------------------
# 3. Offline Mutation Queue Reconciliation & Deterministic Conflict Resolution
# ---------------------------------------------------------------------------


def test_vector_clock_comparison_cases() -> None:
    assert compare_vector_clocks({"a": 1}, {"a": 1}) == "equal"
    assert compare_vector_clocks({"a": 2, "b": 1}, {"a": 1, "b": 1}) == "after"
    assert compare_vector_clocks({"a": 1}, {"a": 2}) == "before"
    assert compare_vector_clocks({"a": 2, "b": 0}, {"a": 1, "b": 1}) == "concurrent"


def test_offline_reconciler_applies_ordered_mutations_and_resolves_conflicts() -> None:
    reconciler = OfflineMutationReconciler()
    initial_state = {
        "dl-1": EntityCursorState(
            entity_id="dl-1",
            vector_clock={"srv": 2, "cli-a": 1},
            last_timestamp_ms=1_700_000_000_000,
            last_client_id="cli-a",
            deleted=False,
            data={"url": "https://cdn.example.com/v1.mp4", "download_state": "queued"},
            revision=2,
        ),
        "dl-2": EntityCursorState(
            entity_id="dl-2",
            vector_clock={"srv": 1, "cli-b": 2},
            last_timestamp_ms=1_700_000_005_000,
            last_client_id="cli-b",
            deleted=False,
            data={"title": "Server Version"},
            revision=3,
        ),
        "dl-3": EntityCursorState(
            entity_id="dl-3",
            vector_clock={"srv": 2, "cli-a": 1},
            last_timestamp_ms=1_700_000_010_000,
            last_client_id="cli-a",
            deleted=True,
            data={},
            revision=4,
        ),
    }

    mutations = [
        # 1. Strictly newer vector clock -> clean apply (pause_download)
        OfflineMutation(
            client_seq=1,
            op_type="pause_download",
            entity_id="dl-1",
            vector_clock={"srv": 2, "cli-a": 2},
            client_timestamp_ms=1_700_000_001_000,
            client_id="cli-a",
            payload={"reason": "metered_network"},
        ),
        # 2. Stale vector clock -> conflict, server wins
        OfflineMutation(
            client_seq=2,
            op_type="patch",
            entity_id="dl-1",
            vector_clock={"srv": 1, "cli-a": 1},
            client_timestamp_ms=1_700_000_002_000,
            client_id="cli-a",
            payload={"reason": "stale"},
        ),
        # 3. Concurrent clock with newer timestamp -> LWW client wins
        OfflineMutation(
            client_seq=3,
            op_type="upsert",
            entity_id="dl-2",
            vector_clock={"srv": 2, "cli-b": 1},
            client_timestamp_ms=1_700_000_009_000,
            client_id="cli-c",
            payload={"title": "Client Newer Version"},
        ),
        # 4. Concurrent clock against tombstoned entity with older timestamp -> tombstone preserved
        OfflineMutation(
            client_seq=4,
            op_type="resume_download",
            entity_id="dl-3",
            vector_clock={"srv": 1, "cli-a": 2},
            client_timestamp_ms=1_700_000_008_000,
            client_id="cli-b",
            payload={},
        ),
        # 5. Brand-new entity (enqueue_download)
        OfflineMutation(
            client_seq=5,
            op_type="enqueue_download",
            entity_id="dl-new",
            vector_clock={"cli-a": 1},
            client_timestamp_ms=1_700_000_011_000,
            client_id="cli-a",
            payload={"url": "https://cdn.example.com/new.mp4"},
        ),
    ]

    result = reconciler.reconcile(
        base_server_cursor=4,
        server_entities=initial_state,
        mutations=mutations,
        storage_engine="opfs",
    )

    assert result.storage_engine == "opfs"
    assert result.applied_mutations == (1, 3, 5)
    assert result.new_server_cursor == 7
    assert result.merged_entities["dl-1"].data["download_state"] == "paused"
    assert result.merged_entities["dl-2"].data["title"] == "Client Newer Version"
    assert result.merged_entities["dl-3"].deleted is True
    assert result.merged_entities["dl-new"].data["download_state"] == "queued"

    resolutions = {c.client_seq: (c.resolution, c.winner) for c in result.conflicts}
    assert resolutions[2] == ("lww_server_wins", "server")
    assert resolutions[3] == ("lww_client_wins", "client")
    assert resolutions[4] == ("tombstone_preserved", "server")


def test_offline_mutation_validation_rejects_invalid_inputs() -> None:
    with pytest.raises(ValidationError):
        OfflineMutation.from_dict({"client_seq": 0, "op_type": "upsert", "entity_id": "e1", "vector_clock": {"a": 1}})
    with pytest.raises(ValidationError):
        OfflineMutation.from_dict({"client_seq": 1, "op_type": "drop_table", "entity_id": "e1", "vector_clock": {"a": 1}})
    with pytest.raises(ValidationError):
        OfflineMutation.from_dict({"client_seq": 1, "op_type": "upsert", "entity_id": "", "vector_clock": {"a": 1}})
    with pytest.raises(ValidationError):
        OfflineMutation.from_dict({"client_seq": 1, "op_type": "upsert", "entity_id": "e1", "vector_clock": {}})


# ---------------------------------------------------------------------------
# 4. VAPID Web Push Signing, Payload Redaction & SSRF Blocking
# ---------------------------------------------------------------------------


def test_vapid_envelope_signing_and_sensitive_field_redaction() -> None:
    dispatcher = VapidPushDispatcher(
        VapidConfig(
            subject="mailto:ops@supervideodownloader.example",
            public_key="BPublicKeyTest123",
            private_key="super-secret-vapid-key",
        ),
        dns_resolver=lambda _host: ["142.250.190.78"],
        now_epoch=lambda: 1_750_000_000,
    )
    sub = PushSubscription.from_dict(_valid_subscription())
    alert = PushAlertPayload.from_dict(
        {
            "title": "Download Complete",
            "body": "video.mp4 is ready offline",
            "data": {
                "download_id": "dl-42",
                "auth_token": "secret-jwt-value",
                "nested": {"user_email": "alice@example.com", "safe_flag": True},
            },
        }
    )

    envelope = dispatcher.build_signed_envelope(sub, alert)
    assert envelope.endpoint_host == "fcm.googleapis.com"
    assert envelope.sanitized_payload["data"]["auth_token"] == "[REDACTED]"
    assert envelope.sanitized_payload["data"]["nested"]["user_email"] == "[REDACTED]"
    assert envelope.sanitized_payload["data"]["nested"]["safe_flag"] is True
    assert "data.auth_token" in envelope.redacted_fields
    assert "data.nested.user_email" in envelope.redacted_fields

    auth_header = envelope.headers["Authorization"]
    assert auth_header.startswith("vapid t=")
    jwt_token = auth_header.split("t=", 1)[1].split(",", 1)[0]
    claims = dispatcher.verify_vapid_jwt(
        jwt_token, expected_audience="https://fcm.googleapis.com"
    )
    assert claims["sub"] == "mailto:ops@supervideodownloader.example"
    assert claims["exp"] == 1_750_043_200


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://fcm.googleapis.com/fcm/send/abc",
        "file:///etc/passwd",
        "https://localhost/push",
        "https://127.0.0.1/push",
        "https://10.0.0.5/push",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::1]/push",
        "https://[::ffff:127.0.0.1]/push",
        "https://user:pass@fcm.googleapis.com/push",
        "https://fcm.googleapis.com:8443/push",
        "https://fcm.googleapis.com:notaport/push",
        "https://internal.service.local/push",
    ],
)
def test_ssrf_blocks_disallowed_push_endpoints(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_push_endpoint_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    with pytest.raises(SSRFValidationError):
        validate_push_endpoint_url(
            "https://push.rebind-attacker.example/v1/send",
            dns_resolver=lambda _host: ["192.168.1.50"],
        )


def test_redact_push_payload_handles_lists_of_dicts() -> None:
    sanitized, redacted = redact_push_payload(
        {"items": [{"api_key": "k-123", "label": "ok"}, "plain"]}
    )
    assert sanitized["items"][0]["api_key"] == "[REDACTED]"
    assert sanitized["items"][0]["label"] == "ok"
    assert sanitized["items"][1] == "plain"
    assert "items[0].api_key" in redacted


# ---------------------------------------------------------------------------
# 5. [SES-1] RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_read_cache_and_fail_closed_writes() -> None:
    now = [100.0]
    eval_calls: list[tuple[str, str]] = []
    backend_up = [True]

    def evaluator(principal: Principal, permission: str) -> bool | None:
        eval_calls.append((principal.subject, permission))
        if not backend_up[0]:
            raise RuntimeError("authz service timeout")
        if permission == "sync:read":
            return "viewer" in principal.roles or "operator" in principal.roles
        if permission == "sync:write":
            return "operator" in principal.roles
        return False

    cache = ZedTokenCache(ttl_seconds=60.0, clock=lambda: now[0])
    guard = AccessControlGuard(policy_evaluator=evaluator, zed_cache=cache)
    operator = Principal(
        subject="op-1", tenant_id="t1", roles=("operator",), zed_token="zed-1"
    )
    viewer = Principal(
        subject="vw-1", tenant_id="t1", roles=("viewer",), zed_token="zed-2"
    )

    # First read populates 60s ZedToken cache
    assert guard.authorize(operator, "sync:read") is True
    assert len(eval_calls) == 1

    # Second read within 60s hits cache even if backend goes down
    backend_up[0] = False
    now[0] = 159.0
    assert guard.authorize(operator, "sync:read") is True
    assert len(eval_calls) == 1

    # Writes NEVER use cache and fail closed when backend is unavailable
    with pytest.raises(AuthorizationError):
        guard.authorize(operator, "sync:write")

    # After 60s TTL expires, read also misses cache and fails closed
    now[0] = 161.0
    with pytest.raises(AuthorizationError):
        guard.authorize(operator, "sync:read")

    # Backend recovers: viewer still denied write
    backend_up[0] = True
    with pytest.raises(AuthorizationError):
        guard.authorize(viewer, "sync:write")
    assert guard.authorize(operator, "sync:write") is True


# ---------------------------------------------------------------------------
# 6. [SES-2] Circuit Breaker (5 fails / 30s), 3 Jittered Retries & <500ms Fallback
# ---------------------------------------------------------------------------


async def test_circuit_breaker_and_resilient_push_retries_and_fallback() -> None:
    fake_time = [0.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=lambda: fake_time[0],
    )
    spool = LocalSyncSpool()
    sleep_delays: list[float] = []

    async def record_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    attempts_seen = [0]

    async def flaky_503_transport(
        _url: str, _headers: dict[str, str], _body: bytes
    ) -> tuple[int, str]:
        attempts_seen[0] += 1
        return 503, "service unavailable"

    executor = ResilientPushExecutor(
        transport=flaky_503_transport,
        circuit_breaker=cb,
        spool=spool,
        max_retries=3,
        base_delay_seconds=0.01,
        sleep_fn=record_sleep,
        jitter_fn=lambda lo, hi: (lo + hi) / 2.0,
    )
    dispatcher = VapidPushDispatcher(dns_resolver=lambda _h: ["142.250.190.78"])
    envelope = dispatcher.build_signed_envelope(
        PushSubscription.from_dict(_valid_subscription()),
        PushAlertPayload.from_dict({"title": "Alert", "body": "Ready"}),
    )

    # First call: 1 initial + 3 jittered retries = 4 failures -> triggers <500ms fallback
    outcome1 = await executor.dispatch(
        tenant_id="tenant-a", correlation_id="corr-1", envelope=envelope
    )
    assert outcome1.delivered is False
    assert outcome1.attempts == 4
    assert len(sleep_delays) == 3
    assert outcome1.degraded_fallback_used is True
    assert outcome1.fallback_latency_ms < FALLBACK_SLA_MS
    assert outcome1.spool_item is not None
    assert outcome1.error_envelope is not None
    assert outcome1.error_envelope.code == "CORE_PROVIDER_UNAVAILABLE"
    assert outcome1.error_envelope.retryable is True
    assert outcome1.error_envelope.degraded_fallback_used is True
    assert cb.consecutive_failures == 4
    assert cb.state == "closed"

    # Second call: 1 more failure hits threshold=5 and opens circuit immediately
    outcome2 = await executor.dispatch(
        tenant_id="tenant-a", correlation_id="corr-2", envelope=envelope
    )
    assert cb.state == "open"
    assert outcome2.degraded_fallback_used is True

    # Third call while circuit is open: 0 transport attempts, instant spool fallback
    before_calls = attempts_seen[0]
    outcome3 = await executor.dispatch(
        tenant_id="tenant-a", correlation_id="corr-3", envelope=envelope
    )
    assert attempts_seen[0] == before_calls
    assert outcome3.attempts == 0
    assert outcome3.error_envelope is not None
    assert outcome3.error_envelope.details["reason"] == "circuit_open"
    assert outcome3.fallback_latency_ms < FALLBACK_SLA_MS
    assert len(spool.list_for_tenant("tenant-a")) == 3

    # Advance 30s -> half-open -> recovers on success
    fake_time[0] = 31.0
    assert cb.state == "half_open"
    cb.record_success()
    assert cb.state == "closed"


async def test_resilient_push_recovers_on_429_retry() -> None:
    responses = iter([(429, "rate limited"), (201, "created")])

    async def transport(
        _url: str, _headers: dict[str, str], _body: bytes
    ) -> tuple[int, str]:
        return next(responses)

    executor = ResilientPushExecutor(
        transport=transport,
        sleep_fn=_noop_sleep,
    )
    dispatcher = VapidPushDispatcher(dns_resolver=lambda _h: ["142.250.190.78"])
    envelope = dispatcher.build_signed_envelope(
        PushSubscription.from_dict(_valid_subscription()),
        PushAlertPayload.from_dict({"title": "Alert", "body": "Done"}),
    )

    outcome = await executor.dispatch(
        tenant_id="tenant-a", correlation_id="corr-429", envelope=envelope
    )
    assert outcome.delivered is True
    assert outcome.http_status == 201
    assert outcome.attempts == 2
    assert outcome.degraded_fallback_used is False


# ---------------------------------------------------------------------------
# 7. [SES-3] Non-Blocking OTel Span Ring Buffer (1000-event cap)
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_and_never_blocks_on_exporter_error() -> None:
    def failing_exporter(_event: Any) -> None:
        raise RuntimeError("collector offline")

    buf = OtelSpanRingBuffer(capacity=1000, exporter=failing_exporter)
    for i in range(1050):
        buf.emit(f"span-{i}", attributes={"seq": i, "secret_token": "hidden"})

    assert len(buf) == 1000
    assert buf.dropped_export_errors == 1050
    snapshot = buf.snapshot()
    assert snapshot[0].name == "span-50"
    assert snapshot[-1].name == "span-1049"
    assert snapshot[-1].attributes["secret_token"] == "[REDACTED]"


# ---------------------------------------------------------------------------
# 8. End-to-End aiohttp REST + SSE + Tenant Isolation + IDOR (404) + Idempotency (201/200/409)
# ---------------------------------------------------------------------------


async def test_aiohttp_end_to_end_manifest_sync_idor_idempotency_push_and_sse() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = MobileSyncCursorStore(":memory:")

    async def ok_push_transport(
        _url: str, _headers: dict[str, str], _body: bytes
    ) -> tuple[int, str]:
        return 201, "accepted"

    adapter = OfflineFirstResponsivePwaPushAlertsAdapter(
        store=store,
        push_dispatcher=VapidPushDispatcher(
            dns_resolver=lambda _h: ["142.250.190.78"]
        ),
        push_executor=ResilientPushExecutor(
            transport=ok_push_transport, sleep_fn=_noop_sleep
        ),
        feature_flags=FeatureFlags(),
    )
    app = create_pwa_push_app(adapter)
    assert ADAPTER_APP_KEY in app

    async with TestClient(TestServer(app)) as client:
        # 1. Manifest, Service Worker & Lighthouse Audit
        resp_manifest = await client.get(
            f"{API_BASE_PATH}/manifest.webmanifest",
            headers=_operator_headers(roles="viewer"),
        )
        assert resp_manifest.status == 200
        assert int(resp_manifest.headers["X-Lighthouse-PWA-Score"]) >= LIGHTHOUSE_PWA_SLA_MIN
        manifest_json = await resp_manifest.json()
        assert manifest_json["display"] == "standalone"

        resp_sw = await client.get(
            f"{API_BASE_PATH}/sw.js",
            headers=_operator_headers(roles="viewer"),
        )
        assert resp_sw.status == 200
        sw_text = await resp_sw.text()
        assert "caches.match" in sw_text

        resp_audit = await client.get(
            f"{API_BASE_PATH}/audit",
            headers=_operator_headers(roles="viewer"),
        )
        assert resp_audit.status == 200
        audit_body = await resp_audit.json()
        assert audit_body["audit"]["passed_sla"] is True
        assert audit_body["audit"]["score"] >= LIGHTHOUSE_PWA_SLA_MIN

        # 2. Offline Sync Reconciliation + Idempotency (201 -> 200 -> 409)
        sync_payload = {
            "storage_engine": "opfs",
            "mutations": [
                {
                    "client_seq": 1,
                    "op_type": "enqueue_download",
                    "entity_id": "vid-100",
                    "vector_clock": {"mobile-1": 1},
                    "client_timestamp_ms": 1_750_000_000_000,
                    "client_id": "mobile-1",
                    "payload": {"title": "Lecture 1"},
                }
            ],
        }
        resp_create = await client.post(
            f"{API_BASE_PATH}/sync",
            headers=_operator_headers(idempotency_key="idem-sync-1"),
            json=sync_payload,
        )
        assert resp_create.status == 201
        body_create = await resp_create.json()
        cursor_id = body_create["cursor"]["id"]
        _validate_cloudevent_against_schema(body_create["cloudevent"], schema)
        assert verify_audit_checksum(
            body_create["cursor"]["payload"], body_create["cursor"]["audit_checksum"]
        )

        # Exact replay -> 200 with same cursor id
        resp_replay = await client.post(
            f"{API_BASE_PATH}/sync",
            headers=_operator_headers(idempotency_key="idem-sync-1"),
            json=sync_payload,
        )
        assert resp_replay.status == 200
        body_replay = await resp_replay.json()
        assert body_replay["cursor"]["id"] == cursor_id

        # Same Idempotency-Key with different payload -> 409 Conflict
        mutated_payload = {
            "storage_engine": "indexeddb",
            "mutations": [
                {
                    "client_seq": 1,
                    "op_type": "delete",
                    "entity_id": "vid-999",
                    "vector_clock": {"mobile-1": 2},
                    "client_timestamp_ms": 1_750_000_000_500,
                    "client_id": "mobile-1",
                    "payload": {},
                }
            ],
        }
        resp_conflict = await client.post(
            f"{API_BASE_PATH}/sync",
            headers=_operator_headers(idempotency_key="idem-sync-1"),
            json=mutated_payload,
        )
        assert resp_conflict.status == 409

        # 3. Tenant Isolation & Cross-Tenant IDOR -> 404
        resp_own = await client.get(
            f"{API_BASE_PATH}/cursors/{cursor_id}",
            headers=_operator_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert resp_own.status == 200

        resp_idor = await client.get(
            f"{API_BASE_PATH}/cursors/{cursor_id}",
            headers=_operator_headers(tenant_id="tenant-beta", roles="admin"),
        )
        assert resp_idor.status == 404

        # 4. Web Push Dispatch (201) + SSRF Rejection (400)
        resp_push = await client.post(
            f"{API_BASE_PATH}/push",
            headers=_operator_headers(idempotency_key="idem-push-1"),
            json={
                "subscription": _valid_subscription(),
                "alert": {
                    "title": "Download Finished",
                    "body": "Lecture 1 saved",
                    "data": {"secret_token": "top-secret", "item_id": "vid-100"},
                },
            },
        )
        assert resp_push.status == 201
        push_body = await resp_push.json()
        _validate_cloudevent_against_schema(push_body["cloudevent"], schema)
        assert push_body["cloudevent"]["data"]["push_receipt"]["status"] == "delivered"
        assert "data.secret_token" in push_body["cloudevent"]["data"]["push_receipt"]["redacted_fields"]

        resp_ssrf = await client.post(
            f"{API_BASE_PATH}/push",
            headers=_operator_headers(idempotency_key="idem-push-ssrf"),
            json={
                "subscription": _valid_subscription("https://169.254.169.254/latest/meta-data/"),
                "alert": {"title": "SSRF", "body": "Blocked"},
            },
        )
        assert resp_ssrf.status == 400
        ssrf_body = await resp_ssrf.json()
        assert ssrf_body["code"] == "SSRF_BLOCKED"

        # 5. SSE Progress Streaming
        resp_sse = await client.get(
            f"{API_BASE_PATH}/events/stream",
            headers=_operator_headers(roles="viewer"),
        )
        assert resp_sse.status == 200
        assert "text/event-stream" in resp_sse.headers["Content-Type"]
        sse_text = await resp_sse.text()
        assert "event: stream_ready" in sse_text
        assert "event: sync_progress" in sse_text
        assert "event: push_status" in sse_text

        # 6. Health & OTel telemetry verification
        resp_health = await client.get(f"{API_BASE_PATH}/health")
        assert resp_health.status == 200
        health_body = await resp_health.json()
        assert health_body["feature_id"] == FEATURE_ID
        assert health_body["otel_buffered_spans"] >= 5


async def test_aiohttp_push_degraded_fallback_returns_503_structured_envelope() -> None:
    store = MobileSyncCursorStore(":memory:")

    async def down_transport(
        _url: str, _headers: dict[str, str], _body: bytes
    ) -> tuple[int, str]:
        return 503, "upstream down"

    adapter = OfflineFirstResponsivePwaPushAlertsAdapter(
        store=store,
        push_dispatcher=VapidPushDispatcher(
            dns_resolver=lambda _h: ["142.250.190.78"]
        ),
        push_executor=ResilientPushExecutor(
            transport=down_transport, sleep_fn=_noop_sleep
        ),
    )
    app = create_pwa_push_app(adapter)

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/push",
            headers=_operator_headers(idempotency_key="idem-push-down"),
            json={
                "subscription": _valid_subscription(),
                "alert": {"title": "Queued", "body": "Deferred offline"},
            },
        )
        assert resp.status == 503
        body = await resp.json()
        assert body["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert body["retryable"] is True
        assert body["degraded_fallback_used"] is True
        assert body["details"]["fallback_latency_ms"] < FALLBACK_SLA_MS
        assert body["details"]["spool_id"].startswith("spool-")
        assert body["cloudevent"]["data"]["status"] == "queued_fallback"


def test_store_idempotency_conflict_and_missing_auth_errors(
    cursor_store: MobileSyncCursorStore,
) -> None:
    adapter = OfflineFirstResponsivePwaPushAlertsAdapter(store=cursor_store)
    p = Principal(subject="op-1", tenant_id="t1", roles=("operator",))

    _, _, status1 = adapter.reconcile_offline_queue(
        principal=p,
        idempotency_key="k1",
        correlation_id="c1",
        raw_mutations=[
            {
                "client_seq": 1,
                "op_type": "upsert",
                "entity_id": "e1",
                "vector_clock": {"n1": 1},
                "client_timestamp_ms": 100,
                "client_id": "n1",
                "payload": {"v": 1},
            }
        ],
    )
    assert status1 == 201

    with pytest.raises(IdempotencyConflictError):
        adapter.reconcile_offline_queue(
            principal=p,
            idempotency_key="k1",
            correlation_id="c2",
            raw_mutations=[
                {
                    "client_seq": 1,
                    "op_type": "upsert",
                    "entity_id": "e1",
                    "vector_clock": {"n1": 2},
                    "client_timestamp_ms": 200,
                    "client_id": "n1",
                    "payload": {"v": 2},
                }
            ],
        )

    with pytest.raises(NotFoundError):
        adapter.get_cursor_record(principal=p, cursor_id="non-existent")

    with pytest.raises(AuthorizationError):
        adapter.get_manifest_and_audit(
            principal=Principal(subject="", tenant_id="", roles=())
        )
