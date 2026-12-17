from __future__ import annotations

import asyncio
import itertools
import json
import random
import re
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import WSMsgType
from aiohttp.test_utils import TestClient, TestServer

from collab.crdt import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_TYPE,
    CONTRACT_NAME,
    ENDPOINT_BASE,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    MSG_AWARENESS,
    MSG_SYNC_STEP_1,
    MSG_SYNC_STEP_2,
    OWNER_ID,
    PERM_CRDT_READ,
    PERM_CRDT_WRITE,
    SQLITE_TABLE,
    AdapterConfig,
    AuthContext,
    CircuitBreaker,
    CRDTBroadcastHub,
    CRDTOperation,
    FeatureFlags,
    OTelRingBufferEmitter,
    PresenceRegistry,
    ProviderUnavailableError,
    R11CRDTAdapterService,
    RBACAuthorizer,
    SQLiteCRDTSnapshotRepository,
    SSRFValidationError,
    YjsCompatibleCRDTDocument,
    create_r11_crdt_app,
    decode_binary_crdt_frame,
    encode_binary_crdt_frame,
    validate_upstream_url,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "contracts"
    / "own-06"
    / "com.aether.r13.r11_crdt_multiplayer_co_editing_presence.v1.schema.json"
)


class FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class StubUpstreamTransport:
    """Deterministic in-memory upstream R11 transport for testing retries, failures, and merges."""

    def __init__(
        self,
        *,
        failures_before_success: int = 0,
        always_fail_status: int | None = None,
        retryable: bool = True,
        remote_operations: list[dict[str, Any]] | None = None,
    ) -> None:
        self.failures_before_success = failures_before_success
        self.always_fail_status = always_fail_status
        self.retryable = retryable
        self.remote_operations = remote_operations or []
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def push_delta(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "url": url,
                "payload": payload,
                "headers": headers,
                "timeout_seconds": timeout_seconds,
            }
        )
        if self.always_fail_status is not None:
            raise ProviderUnavailableError(
                f"Simulated upstream HTTP {self.always_fail_status}",
                retryable=self.retryable,
                status_code=self.always_fail_status,
            )
        if len(self.calls) <= self.failures_before_success:
            raise ProviderUnavailableError(
                "Simulated transient HTTP 429",
                retryable=True,
                status_code=429,
            )
        return {"ok": True, "operations": list(self.remote_operations)}

    async def close(self) -> None:
        self.closed = True


async def _no_sleep(_delay: float) -> None:
    return None


def _auth_headers(
    *,
    tenant_id: str = "tenant-alpha",
    actor_id: str = "user-1",
    roles: str = "editor",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Actor-Id": actor_id,
        "X-Roles": roles,
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    return headers


def _validate_cloudevent_against_own06_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    for req in schema["required"]:
        assert req in event, f"Missing required CloudEvent field: {req}"
    assert set(event.keys()).issubset(set(schema["properties"].keys()))
    assert event["specversion"] == schema["properties"]["specversion"]["const"]
    assert event["type"] == schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert event["datacontenttype"] == schema["properties"]["datacontenttype"]["const"]

    data = event["data"]
    data_schema = schema["properties"]["data"]
    for req in data_schema["required"]:
        assert req in data, f"Missing required CloudEvent data field: {req}"
    assert set(data.keys()).issubset(set(data_schema["properties"].keys()))
    assert data["contract"] == CONTRACT_NAME
    assert data["owner"] == OWNER_ID
    assert data["status"] in data_schema["properties"]["status"]["enum"]
    assert re.fullmatch(r"[a-f0-9]{64}", data["audit_checksum"])
    assert isinstance(data["degraded_fallback_used"], bool)

    if data.get("error") is not None:
        err = data["error"]
        err_schema = schema["$defs"]["structuredErrorEnvelope"]
        for req in err_schema["required"]:
            assert req in err
        assert err["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE


def test_own06_schema_file_and_cloudevent_conformance() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["data"]["properties"]["contract"]["const"] == CONTRACT_NAME
    assert (
        schema["$defs"]["structuredErrorEnvelope"]["properties"]["code"]["const"]
        == ERROR_CODE_PROVIDER_UNAVAILABLE
    )


async def test_cloudevent_conforms_for_synced_and_degraded_responses() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    transport = StubUpstreamTransport()
    service = R11CRDTAdapterService(
        upstream_transport=transport,
        sleep_fn=_no_sleep,
    )
    try:
        auth = AuthContext(tenant_id="tenant-1", actor_id="editor-1", roles=("editor",))
        res_ok = await service.sync_delta(
            auth=auth,
            doc_id="doc-schema",
            idempotency_key="idem-schema-1",
            operations=[CRDTOperation(client_id="c1", clock=1, key="title", value="Cut 1")],
        )
        _validate_cloudevent_against_own06_schema(res_ok.cloud_event, schema)
        assert res_ok.cloud_event["data"]["error"] is None

        transport.always_fail_status = 503
        res_deg = await service.sync_delta(
            auth=auth,
            doc_id="doc-schema",
            idempotency_key="idem-schema-2",
            operations=[CRDTOperation(client_id="c1", clock=2, key="title", value="Cut 2")],
        )
        _validate_cloudevent_against_own06_schema(res_deg.cloud_event, schema)
        assert res_deg.cloud_event["data"]["degraded_fallback_used"] is True
        assert res_deg.cloud_event["data"]["error"]["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
    finally:
        await service.close()


def test_crdt_state_vector_delta_sync_and_commutative_associative_idempotent_convergence() -> None:
    doc_a = YjsCompatibleCRDTDocument("doc-1")
    doc_b = YjsCompatibleCRDTDocument("doc-1")
    doc_c = YjsCompatibleCRDTDocument("doc-1")

    op_a1 = doc_a.apply_local("client-a", "title", "Draft A")
    op_a2 = doc_a.apply_local("client-a", "fps", 24)
    op_b1 = doc_b.apply_local("client-b", "title", "Draft B")
    op_b2 = doc_b.apply_local("client-b", "codec", "h265")
    op_c1 = doc_c.apply_local("client-c", "fps", None, deleted=True)

    # Minimal delta sync using state vector
    delta_for_b = doc_a.diff_since({"client-a": 1})
    assert [op.clock for op in delta_for_b] == [2]
    assert delta_for_b[0] == op_a2

    # Commutativity across all 6 permutations of concurrent operation batches
    batches = [[op_a1, op_a2], [op_b1, op_b2], [op_c1]]
    states: list[dict[str, Any]] = []
    vectors: list[dict[str, int]] = []
    for perm in itertools.permutations(batches):
        replica = YjsCompatibleCRDTDocument("doc-1")
        for batch in perm:
            replica.merge(batch)
        states.append(replica.materialized_state())
        vectors.append(replica.state_vector())

    for state in states[1:]:
        assert state == states[0]
    for vec in vectors[1:]:
        assert vec == vectors[0]

    # Tie-breaker: client-b > client-a at clock 1, and op_a2 (clock 2) beats op_c1 (clock 1)
    assert states[0]["title"] == "Draft B"
    assert states[0]["fps"] == 24
    assert states[0]["codec"] == "h265"

    # Associativity: merge(merge(A, B), C) == merge(A, merge(B, C))
    left = doc_a.clone()
    left.merge(doc_b.all_operations())
    left.merge(doc_c.all_operations())

    bc = doc_b.clone()
    bc.merge(doc_c.all_operations())
    right = doc_a.clone()
    right.merge(bc.all_operations())
    assert left.materialized_state() == right.materialized_state()
    assert left.state_vector() == right.state_vector()

    # Idempotency: re-applying existing operations returns empty list
    assert left.merge(doc_a.all_operations()) == []
    assert left.merge(doc_b.all_operations()) == []

    # Binary frame round-trip and error validation
    encoded = encode_binary_crdt_frame(MSG_SYNC_STEP_1, {"state_vector": left.state_vector()})
    mtype, decoded = decode_binary_crdt_frame(encoded)
    assert mtype == MSG_SYNC_STEP_1
    assert decoded["state_vector"] == left.state_vector()

    with pytest.raises(ValueError):
        decode_binary_crdt_frame(b"BAD!")
    with pytest.raises(ValueError):
        encode_binary_crdt_frame(0x99, {})
    with pytest.raises(ValueError):
        CRDTOperation(client_id="", clock=1, key="k", value="v")
    with pytest.raises(ValueError):
        CRDTOperation(client_id="c1", clock=0, key="k", value="v")


def test_ephemeral_presence_awareness_and_ttl_expiry() -> None:
    clock = FakeClock(500.0)
    registry = PresenceRegistry(default_ttl_seconds=10.0, clock=clock)

    e1 = registry.heartbeat(
        tenant_id="tenant-1",
        doc_id="doc-1",
        client_id="client-1",
        user_id="alice",
        cursor={"timecode_ms": 1200},
        selection={"start_ms": 1000, "end_ms": 1500},
        status="online",
    )
    registry.heartbeat(
        tenant_id="tenant-1",
        doc_id="doc-1",
        client_id="client-2",
        user_id="bob",
        cursor={"timecode_ms": 2400},
        status="idle",
        ttl_seconds=5.0,
    )
    registry.heartbeat(
        tenant_id="tenant-2",
        doc_id="doc-1",
        client_id="client-other",
        user_id="eve",
        cursor={"timecode_ms": 0},
    )

    assert e1.to_dict()["cursor"] == {"timecode_ms": 1200}
    peers_t0 = registry.active_peers("tenant-1", "doc-1")
    assert [p.client_id for p in peers_t0] == ["client-1", "client-2"]

    clock.advance(5.5)
    peers_t5 = registry.active_peers("tenant-1", "doc-1")
    assert [p.client_id for p in peers_t5] == ["client-1"]

    clock.advance(5.0)
    assert registry.active_peers("tenant-1", "doc-1") == []

    with pytest.raises(ValueError):
        registry.heartbeat(
            tenant_id="tenant-1",
            doc_id="doc-1",
            client_id="client-1",
            user_id="alice",
            cursor={},
            status="invalid",
        )
    with pytest.raises(ValueError):
        registry.heartbeat(
            tenant_id="tenant-1",
            doc_id="doc-1",
            client_id="client-1",
            user_id="alice",
            cursor={},
            ttl_seconds=0.0,
        )


async def test_25_concurrent_editors_propagation_p95_under_40ms() -> None:
    hub = CRDTBroadcastHub()
    tenant_id = "tenant-perf"
    doc_id = "doc-25-editors"
    num_editors = 25
    queues = {
        f"editor-{idx:02d}": hub.subscribe(tenant_id, doc_id, f"editor-{idx:02d}")
        for idx in range(num_editors)
    }
    assert hub.subscriber_count(tenant_id, doc_id) == num_editors

    latencies_ms: list[float] = []
    rounds = 20

    for round_idx in range(rounds):
        origin = f"editor-{round_idx % num_editors:02d}"
        started = time.perf_counter()
        delivered = hub.publish(
            tenant_id,
            doc_id,
            {
                "type": "sync_step_2",
                "round": round_idx,
                "origin_client_id": origin,
                "operations": [
                    {
                        "client_id": origin,
                        "clock": round_idx + 1,
                        "key": f"track.{round_idx}",
                        "value": round_idx,
                        "deleted": False,
                        "timestamp_ms": round_idx * 10,
                    }
                ],
            },
            exclude_client_id=origin,
        )
        assert delivered == num_editors - 1

        async def _consume(q: asyncio.Queue[dict[str, Any]]) -> float:
            msg = await q.get()
            assert msg["round"] == round_idx
            return (time.perf_counter() - started) * 1000.0

        round_latencies = await asyncio.gather(
            *[_consume(q) for cid, q in queues.items() if cid != origin]
        )
        latencies_ms.extend(round_latencies)

    latencies_ms.sort()
    p95_index = int(0.95 * (len(latencies_ms) - 1))
    p95_ms = latencies_ms[p95_index]
    assert p95_ms < 40.0, f"Expected P95 propagation < 40ms across 25 editors, got {p95_ms:.2f}ms"

    # Verify slow consumer queue eviction never blocks fan-out
    tiny_q = hub.subscribe(tenant_id, "doc-tiny", "slow-editor", max_queue_size=1)
    hub.publish(tenant_id, "doc-tiny", {"seq": 1})
    hub.publish(tenant_id, "doc-tiny", {"seq": 2})
    assert tiny_q.get_nowait()["seq"] == 2


async def test_rest_tenant_isolation_idor_404_and_idempotency_201_200_409() -> None:
    transport = StubUpstreamTransport(
        remote_operations=[
            {"client_id": "r11-remote", "clock": 1, "key": "remote_flag", "value": True}
        ]
    )
    service = R11CRDTAdapterService(upstream_transport=transport, sleep_fn=_no_sleep)
    app = create_r11_crdt_app(service)
    assert app[ADAPTER_APP_KEY] is service

    async with TestClient(TestServer(app)) as client:
        payload = {
            "doc_id": "doc-video-1",
            "operations": [
                {"client_id": "ed-1", "clock": 1, "key": "title", "value": "Trailer Final"}
            ],
            "remote_state_vector": {},
        }

        # 201 Created on first write
        resp1 = await client.post(
            ENDPOINT_BASE,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="idem-001"),
        )
        assert resp1.status == 201
        body1 = await resp1.json()
        snapshot_id = body1["snapshot_id"]
        assert body1["status"] == "synced"
        assert body1["merged_state"]["title"] == "Trailer Final"
        assert body1["merged_state"]["remote_flag"] is True
        assert body1["degraded_fallback_used"] is False

        # 200 OK on idempotent replay with identical payload
        resp2 = await client.post(
            ENDPOINT_BASE,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="idem-001"),
        )
        assert resp2.status == 200
        body2 = await resp2.json()
        assert body2["snapshot_id"] == snapshot_id
        assert len(transport.calls) == 1

        # 409 Conflict on same Idempotency-Key with modified payload
        modified = dict(payload)
        modified["operations"] = [
            {"client_id": "ed-1", "clock": 1, "key": "title", "value": "Conflicting Edit"}
        ]
        resp3 = await client.post(
            ENDPOINT_BASE,
            json=modified,
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="idem-001"),
        )
        assert resp3.status == 409

        # Owning tenant reads snapshot -> 200 OK
        resp_get_ok = await client.get(
            f"{ENDPOINT_BASE}/{snapshot_id}",
            headers=_auth_headers(tenant_id="tenant-a", roles="viewer"),
        )
        assert resp_get_ok.status == 200
        snap_data = await resp_get_ok.json()
        assert snap_data["snapshot_id"] == snapshot_id

        # Cross-tenant IDOR attempt -> 404 Not Found
        resp_idor = await client.get(
            f"{ENDPOINT_BASE}/{snapshot_id}",
            headers=_auth_headers(tenant_id="tenant-b", roles="admin"),
        )
        assert resp_idor.status == 404

        # List snapshots is tenant-scoped
        resp_list_a = await client.get(
            ENDPOINT_BASE,
            headers=_auth_headers(tenant_id="tenant-a", roles="viewer"),
        )
        assert resp_list_a.status == 200
        assert (await resp_list_a.json())["count"] == 1

        resp_list_b = await client.get(
            ENDPOINT_BASE,
            headers=_auth_headers(tenant_id="tenant-b", roles="viewer"),
        )
        assert resp_list_b.status == 200
        assert (await resp_list_b.json())["count"] == 0

        # Missing required headers -> 400
        resp_no_tenant = await client.post(ENDPOINT_BASE, json=payload)
        assert resp_no_tenant.status == 400
        resp_no_idem = await client.post(
            ENDPOINT_BASE,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-a"),
        )
        assert resp_no_idem.status == 400

    assert transport.closed is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://r11.example.com/sync",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "https://user:secret@r11.example.com/sync",
        "https://localhost/sync",
        "https://service.internal/sync",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/sync",
        "https://10.0.0.42/sync",
        "https://192.168.1.10/sync",
        "https://[::1]/sync",
        "https://[::ffff:127.0.0.1]/sync",
        "https://r11.example.com/sync\nX-Injected: 1",
    ],
)
def test_ssrf_validation_blocks_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url)


def test_ssrf_validation_blocks_dns_rebinding_to_private_ip() -> None:
    assert validate_upstream_url(
        "https://r11-sync.aether.example.com/v1/sync",
        dns_resolver=lambda _host: ["93.184.216.34"],
    ).startswith("https://")

    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://rebind.aether.example.com/v1/sync",
            dns_resolver=lambda _host: ["10.20.30.40"],
        )

    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://empty.aether.example.com/v1/sync",
            dns_resolver=lambda _host: [],
        )


async def test_rest_ssrf_override_blocked_before_upstream_call() -> None:
    transport = StubUpstreamTransport()
    service = R11CRDTAdapterService(upstream_transport=transport, sleep_fn=_no_sleep)
    app = create_r11_crdt_app(service)

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            ENDPOINT_BASE,
            json={
                "doc_id": "doc-ssrf",
                "operations": [{"client_id": "c1", "clock": 1, "key": "k", "value": "v"}],
                "upstream_sync_url": "https://169.254.169.254/latest/meta-data/",
            },
            headers=_auth_headers(idempotency_key="idem-ssrf"),
        )
        assert resp.status == 400
        assert len(transport.calls) == 0


async def test_circuit_breaker_retries_and_under_500ms_local_sqlite_fallback() -> None:
    clock = FakeClock(2000.0)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)
    for _ in range(4):
        cb.record_failure()
        assert cb.state == "closed"
    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False

    clock.advance(30.0)
    assert cb.state == "half_open"
    assert cb.allow_request() is True
    cb.record_failure()
    assert cb.state == "open"

    clock.advance(30.0)
    assert cb.state == "half_open"
    cb.record_success()
    assert cb.state == "closed"

    # 3 jittered retries succeeding on 3rd retry (4th total attempt)
    flaky_transport = StubUpstreamTransport(failures_before_success=3)
    sleeps: list[float] = []

    async def _record_sleep(delay: float) -> None:
        sleeps.append(delay)

    service_retry = R11CRDTAdapterService(
        upstream_transport=flaky_transport,
        sleep_fn=_record_sleep,
        rng=random.Random(42),
    )
    try:
        auth = AuthContext(tenant_id="tenant-r", actor_id="ed-1", roles=("editor",))
        res = await service_retry.sync_delta(
            auth=auth,
            doc_id="doc-retry",
            idempotency_key="idem-retry-ok",
            operations=[CRDTOperation(client_id="c1", clock=1, key="k", value="ok")],
        )
        assert res.status == "synced"
        assert res.degraded_fallback_used is False
        assert len(flaky_transport.calls) == 4
        assert len(sleeps) == 3
    finally:
        await service_retry.close()

    # Always-failing upstream triggers <500ms local SQLite fallback + OWN06_PROVIDER_UNAVAILABLE
    down_transport = StubUpstreamTransport(always_fail_status=503, retryable=True)
    service_fb = R11CRDTAdapterService(
        upstream_transport=down_transport,
        sleep_fn=_no_sleep,
        rng=random.Random(7),
    )
    app = create_r11_crdt_app(service_fb)

    async with TestClient(TestServer(app)) as client:
        t0 = time.perf_counter()
        resp = await client.post(
            ENDPOINT_BASE,
            json={
                "doc_id": "doc-offline",
                "operations": [{"client_id": "c1", "clock": 1, "key": "mode", "value": "offline"}],
            },
            headers=_auth_headers(tenant_id="tenant-fb", idempotency_key="idem-fb-1"),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0
        assert resp.status == 201
        assert resp.headers.get("X-Degraded-Fallback") == "true"
        body = await resp.json()
        assert body["status"] == "degraded_local_fallback"
        assert body["degraded_fallback_used"] is True
        assert body["merged_state"]["mode"] == "offline"
        assert body["error"]["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert body["error"]["retryable"] is True
        assert body["error"]["degraded_fallback_used"] is True
        assert body["error"]["correlation_id"] == body["correlation_id"]
        assert isinstance(body["error"]["details"], dict)

        # Second failure pushes circuit breaker to OPEN (>= 5 total failures)
        resp2 = await client.post(
            ENDPOINT_BASE,
            json={
                "doc_id": "doc-offline",
                "operations": [{"client_id": "c1", "clock": 2, "key": "mode", "value": "local-2"}],
            },
            headers=_auth_headers(tenant_id="tenant-fb", idempotency_key="idem-fb-2"),
        )
        assert resp2.status == 201
        assert service_fb.circuit_breaker.state == "open"

    # Fallback disabled returns 503 with OWN06_PROVIDER_UNAVAILABLE
    cfg_no_fb = AdapterConfig(flags=FeatureFlags(enable_offline_sqlite_fallback=False))
    service_503 = R11CRDTAdapterService(
        config=cfg_no_fb,
        upstream_transport=StubUpstreamTransport(always_fail_status=503),
        sleep_fn=_no_sleep,
    )
    app_503 = create_r11_crdt_app(service_503)
    async with TestClient(TestServer(app_503)) as client:
        resp_503 = await client.post(
            ENDPOINT_BASE,
            json={
                "doc_id": "doc-503",
                "operations": [{"client_id": "c1", "clock": 1, "key": "x", "value": 1}],
            },
            headers=_auth_headers(tenant_id="tenant-503", idempotency_key="idem-503"),
        )
        assert resp_503.status == 503
        err_body = await resp_503.json()
        assert err_body["error"]["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert err_body["error"]["degraded_fallback_used"] is False


async def test_websocket_json_and_binary_delta_sync_and_presence() -> None:
    service = R11CRDTAdapterService(
        upstream_transport=StubUpstreamTransport(),
        sleep_fn=_no_sleep,
    )
    app = create_r11_crdt_app(service)

    async with TestClient(TestServer(app)) as client:
        # JSON WebSocket co-editing between client-a and client-b
        ws_a = await client.ws_connect(
            f"{ENDPOINT_BASE}/ws?doc_id=doc-ws&client_id=client-a",
            headers=_auth_headers(tenant_id="tenant-ws", actor_id="alice", roles="editor"),
        )
        ws_b = await client.ws_connect(
            f"{ENDPOINT_BASE}/ws?doc_id=doc-ws&client_id=client-b",
            headers=_auth_headers(tenant_id="tenant-ws", actor_id="bob", roles="editor"),
        )
        try:
            await ws_a.send_json(
                {
                    "type": "update",
                    "operations": [
                        {"client_id": "client-a", "clock": 1, "key": "clip.1", "value": "intro.mp4"}
                    ],
                }
            )
            ack = await ws_a.receive_json(timeout=2.0)
            assert ack["type"] == "ack"
            assert ack["applied_count"] == 1

            propagated = await ws_b.receive_json(timeout=2.0)
            assert propagated["type"] == "sync_step_2"
            assert propagated["merged_state"]["clip.1"] == "intro.mp4"

            # sync_step_1 delta query
            await ws_b.send_json({"type": "sync_step_1", "state_vector": {}})
            sync2 = await ws_b.receive_json(timeout=2.0)
            assert sync2["type"] == "sync_step_2"
            assert len(sync2["operations"]) == 1

            # Presence over WebSocket
            await ws_a.send_json({"type": "presence", "cursor": {"frame": 42}, "status": "online"})
            p_ack = await ws_a.receive_json(timeout=2.0)
            assert p_ack["type"] == "presence_ack"
            p_peer = await ws_b.receive_json(timeout=2.0)
            assert p_peer["type"] == "presence"
            assert p_peer["presence"]["cursor"] == {"frame": 42}
        finally:
            await ws_a.close()
            await ws_b.close()

        # Binary YJS1 WebSocket delta sync + awareness
        ws_bin = await client.ws_connect(
            f"{ENDPOINT_BASE}/ws?doc_id=doc-ws&client_id=client-bin&format=binary",
            headers=_auth_headers(tenant_id="tenant-ws", actor_id="carol", roles="editor"),
        )
        try:
            await ws_bin.send_bytes(
                encode_binary_crdt_frame(MSG_SYNC_STEP_1, {"state_vector": {}})
            )
            bin_msg = await ws_bin.receive(timeout=2.0)
            assert bin_msg.type == WSMsgType.BINARY
            mtype, data = decode_binary_crdt_frame(bin_msg.data)
            assert mtype == MSG_SYNC_STEP_2
            assert data["merged_state"]["clip.1"] == "intro.mp4"

            await ws_bin.send_bytes(
                encode_binary_crdt_frame(
                    MSG_SYNC_STEP_2,
                    {
                        "operations": [
                            {
                                "client_id": "client-bin",
                                "clock": 2,
                                "key": "clip.2",
                                "value": "outro.mp4",
                            }
                        ]
                    },
                )
            )
            bin_ack = await ws_bin.receive(timeout=2.0)
            assert bin_ack.type == WSMsgType.BINARY
            _, ack_data = decode_binary_crdt_frame(bin_ack.data)
            assert ack_data["type"] == "ack"
            assert ack_data["applied_count"] == 1

            await ws_bin.send_bytes(
                encode_binary_crdt_frame(MSG_AWARENESS, {"cursor": {"frame": 99}, "status": "idle"})
            )
            bin_p = await ws_bin.receive(timeout=2.0)
            assert bin_p.type == WSMsgType.BINARY
            p_type, p_data = decode_binary_crdt_frame(bin_p.data)
            assert p_type == MSG_AWARENESS
            assert p_data["type"] == "presence_ack"
        finally:
            await ws_bin.close()

        # Viewer role denied on WebSocket write (fail-closed)
        ws_viewer = await client.ws_connect(
            f"{ENDPOINT_BASE}/ws?doc_id=doc-ws&client_id=viewer-1",
            headers=_auth_headers(tenant_id="tenant-ws", actor_id="dave", roles="viewer"),
        )
        try:
            await ws_viewer.send_json(
                {
                    "type": "update",
                    "operations": [{"client_id": "viewer-1", "clock": 1, "key": "x", "value": 1}],
                }
            )
            err = await ws_viewer.receive_json(timeout=2.0)
            assert err["type"] == "error"
            assert err["code"] == "FORBIDDEN"
        finally:
            await ws_viewer.close()


async def test_sse_streaming_and_presence_rest_endpoints() -> None:
    service = R11CRDTAdapterService(
        upstream_transport=StubUpstreamTransport(),
        sleep_fn=_no_sleep,
    )
    app = create_r11_crdt_app(service)

    async with TestClient(TestServer(app)) as client:
        # Update presence via REST
        p_resp = await client.post(
            f"{ENDPOINT_BASE}/presence",
            json={
                "doc_id": "doc-sse",
                "client_id": "c-sse",
                "cursor": {"line": 3, "col": 7},
                "status": "online",
            },
            headers=_auth_headers(tenant_id="tenant-sse", actor_id="alice", roles="editor"),
        )
        assert p_resp.status == 200

        g_resp = await client.get(
            f"{ENDPOINT_BASE}/presence/doc-sse",
            headers=_auth_headers(tenant_id="tenant-sse", actor_id="bob", roles="viewer"),
        )
        assert g_resp.status == 200
        assert (await g_resp.json())["count"] == 1

        # Trigger live SSE event after snapshot
        async def _publish_soon() -> None:
            await asyncio.sleep(0.05)
            service.broadcast_hub.publish(
                "tenant-sse",
                "doc-sse",
                {"type": "sync_step_2", "doc_id": "doc-sse", "operations": []},
            )

        pub_task = asyncio.create_task(_publish_soon())
        sse_resp = await client.get(
            f"{ENDPOINT_BASE}/stream?doc_id=doc-sse&max_events=2&timeout=1.0",
            headers=_auth_headers(tenant_id="tenant-sse", actor_id="bob", roles="viewer"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        body = await sse_resp.text()
        await pub_task
        assert "event: snapshot" in body
        assert "event: sync_step_2" in body


async def test_rbac_60s_zed_token_read_cache_and_fail_closed_writes() -> None:
    clock = FakeClock(100.0)
    should_raise = False

    def _custom_policy(auth: AuthContext, permission: str) -> bool:
        if should_raise:
            raise RuntimeError("Policy backend unreachable")
        return "editor" in auth.roles or permission == PERM_CRDT_READ

    authorizer = RBACAuthorizer(
        cache_ttl_seconds=60.0,
        enable_read_cache=True,
        policy_evaluator=_custom_policy,
        clock=clock,
    )
    viewer = AuthContext(
        tenant_id="tenant-rbac",
        actor_id="viewer-1",
        roles=("viewer",),
        zed_token="zed-tok-1",
    )
    editor = AuthContext(
        tenant_id="tenant-rbac",
        actor_id="editor-1",
        roles=("editor",),
        zed_token="zed-tok-2",
    )

    # First read populates 60s ZedToken cache
    assert authorizer.authorize(viewer, PERM_CRDT_READ, is_write=False) is True
    assert authorizer.evaluations == 1
    assert authorizer.cache_misses == 1
    assert authorizer.cache_hits == 0

    # Second read within 60s hits cache
    clock.advance(30.0)
    assert authorizer.authorize(viewer, PERM_CRDT_READ, is_write=False) is True
    assert authorizer.evaluations == 1
    assert authorizer.cache_hits == 1

    # After 60s TTL expires -> re-evaluates
    clock.advance(31.0)
    assert authorizer.authorize(viewer, PERM_CRDT_READ, is_write=False) is True
    assert authorizer.evaluations == 2

    # Writes NEVER use read cache and fail closed when evaluator raises
    assert authorizer.authorize(editor, PERM_CRDT_WRITE, is_write=True) is True
    should_raise = True
    assert authorizer.authorize(editor, PERM_CRDT_WRITE, is_write=True) is False

    # REST endpoint enforces 403 for viewer attempting write
    service = R11CRDTAdapterService(upstream_transport=StubUpstreamTransport(), sleep_fn=_no_sleep)
    app = create_r11_crdt_app(service)
    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            ENDPOINT_BASE,
            json={
                "doc_id": "doc-rbac",
                "operations": [{"client_id": "v1", "clock": 1, "key": "k", "value": "v"}],
            },
            headers=_auth_headers(roles="viewer", idempotency_key="idem-rbac-1"),
        )
        assert resp.status == 403


def test_otel_1000_event_ring_buffer_and_sqlite_table_schema() -> None:
    emitter = OTelRingBufferEmitter(max_events=1000)
    for idx in range(1250):
        emitter.emit(
            f"span-{idx}",
            start_time_ns=idx * 1000,
            end_time_ns=idx * 1000 + 500,
            attributes={"seq": idx},
        )
    assert emitter.count() == 1000
    snap = emitter.snapshot()
    assert snap[0].name == "span-250"
    assert snap[-1].name == "span-1249"

    with pytest.raises(RuntimeError):
        with emitter.span("failing-op"):
            raise RuntimeError("boom")
    last = emitter.snapshot()[-1]
    assert last.status == "ERROR"
    assert last.attributes["error.type"] == "RuntimeError"

    # Verify SQLite table schema matches specification exactly
    repo = SQLiteCRDTSnapshotRepository(":memory:")
    try:
        conn = repo._require_conn()
        cols = [
            row["name"]
            for row in conn.execute(f"PRAGMA table_info({SQLITE_TABLE})").fetchall()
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
        repo.close()

    flags = FeatureFlags()
    assert flags.max_concurrent_editors == 25
    assert flags.enable_offline_sqlite_fallback is True
    assert flags.enable_zed_token_read_cache is True
