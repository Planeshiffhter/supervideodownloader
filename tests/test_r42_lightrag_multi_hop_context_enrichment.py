"""Comprehensive tests for Feature R13-F28: R42 LightRAG Multi-Hop Context Enrichment."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from ai.graph_rag import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    OWNER_DOMAIN,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    QUERY_P95_SLA_MS,
    SQLITE_TABLE_NAME,
    AiohttpR42Transport,
    AuthContext,
    AuthorizationError,
    CircuitBreaker,
    CircuitBreakerState,
    GraphEdge,
    GraphEntity,
    ExtractionResult,
    IdempotencyConflictError,
    LightRAGEntityEdgeExtractor,
    OtelRingBufferEmitter,
    ProviderUnavailableError,
    R42LightRAGMultiHopContextEnrichmentAdapter,
    RetryConfig,
    SQLiteGraphSyncStore,
    SSRFValidationError,
    StandaloneRbacAuthorizer,
    StaticFeatureFlags,
    TenantKnowledgeGraph,
    create_app,
    validate_upstream_url,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-08"
    / "com.aether.r13.r42_lightrag_multi_hop_context_enrichment.v1.schema.json"
)


def _assert_matches_own08_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate an emitted CloudEvent against the OWN-08 JSON schema."""
    required_top = set(schema["required"])
    assert required_top.issubset(event.keys())
    assert set(event.keys()).issubset(schema["properties"].keys())

    assert event["specversion"] == "1.0"
    assert event["source"] == CLOUDEVENT_SOURCE
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["datacontenttype"] == "application/json"
    assert isinstance(event["id"], str) and len(event["id"]) >= 1
    assert isinstance(event["time"], str) and "T" in event["time"]
    assert isinstance(event["subject"], str) and len(event["subject"]) >= 1
    assert isinstance(event["tenantid"], str) and len(event["tenantid"]) >= 1
    assert isinstance(event["correlationid"], str) and len(event["correlationid"]) >= 1
    assert isinstance(event["idempotencykey"], str) and len(event["idempotencykey"]) >= 1

    data = event["data"]
    data_schema = schema["properties"]["data"]
    assert set(data_schema["required"]).issubset(data.keys())
    assert set(data.keys()).issubset(data_schema["properties"].keys())

    assert data["contract"] == CONTRACT_ID
    assert data["owner"] == OWNER_ID
    assert data["owner_domain"] == OWNER_DOMAIN
    assert data["feature_id"] == FEATURE_ID
    assert data["operation"] in {"ingest", "query", "sync"}
    assert data["status"] in {"completed", "degraded_fallback", "failed"}
    assert isinstance(data["degraded_fallback_used"], bool)
    assert isinstance(data["latency_ms"], (int, float)) and data["latency_ms"] >= 0
    assert re.fullmatch(r"[0-9a-f]{64}", data["audit_checksum"]) is not None
    assert isinstance(data["entities_extracted"], int) and data["entities_extracted"] >= 0
    assert isinstance(data["edges_extracted"], int) and data["edges_extracted"] >= 0
    assert isinstance(data["hops_traversed"], int) and 0 <= data["hops_traversed"] <= 2
    assert isinstance(data["results"], list)

    for hit in data["results"]:
        assert set(hit.keys()) == {
            "entity_id",
            "label",
            "entity_type",
            "local_score",
            "global_score",
            "rrf_score",
            "hop_distance",
            "path",
        }
        assert 0 <= hit["hop_distance"] <= 2
        assert len(hit["path"]) >= 1

    err = data.get("error")
    if err is not None:
        assert set(err.keys()) == {
            "code",
            "retryable",
            "degraded_fallback_used",
            "correlation_id",
            "details",
        }
        assert isinstance(err["code"], str) and len(err["code"]) >= 1
        assert isinstance(err["retryable"], bool)
        assert isinstance(err["degraded_fallback_used"], bool)
        assert isinstance(err["details"], dict)


class _StubFailingTransport:
    """Deterministic transport stub simulating upstream outages."""

    def __init__(self, *, status_code: int = 503, fail: bool = True) -> None:
        self.status_code = status_code
        self.fail = fail
        self.calls = 0

    async def post_json(
        self,
        url: str,
        *,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float = 0.35,
    ) -> dict[str, Any]:
        self.calls += 1
        if self.fail:
            raise ProviderUnavailableError(
                f"Simulated upstream HTTP {self.status_code}",
                retryable=True,
                status_code=self.status_code,
                attempts=4,
            )
        return {
            "hops_traversed": 2,
            "results": [
                {
                    "entity_id": "topic:remote_hit",
                    "label": "Remote Hit",
                    "entity_type": "topic",
                    "local_score": 0.9,
                    "global_score": 0.85,
                    "rrf_score": 0.032,
                    "hop_distance": 1,
                    "path": ["media:demo", "topic:remote_hit"],
                }
            ],
        }

    async def close(self) -> None:
        return None


def test_own08_schema_file_and_cloudevent_validation() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["data"]["properties"]["contract"]["const"] == CONTRACT_ID

    store = SQLiteGraphSyncStore(":memory:")
    try:
        adapter = R42LightRAGMultiHopContextEnrichmentAdapter(store=store)
        event = adapter.build_cloudevent(
            operation="query",
            tenant_id="tenant-alpha",
            entity_id="qry_001",
            correlation_id="corr_001",
            idempotency_key="idem_001",
            status="completed",
            degraded_fallback_used=False,
            latency_ms=4.25,
            audit_checksum="a" * 64,
            hops_traversed=2,
            results=[
                {
                    "entity_id": "topic:av1",
                    "label": "AV1",
                    "entity_type": "topic",
                    "local_score": 1.2,
                    "global_score": 0.95,
                    "rrf_score": 0.032787,
                    "hop_distance": 2,
                    "path": ["media:demo", "codec:av1", "topic:av1"],
                }
            ],
        )
        _assert_matches_own08_schema(event, schema)
    finally:
        store.close()


def test_lightrag_incremental_extraction_two_hop_traversal_and_cycle_safety() -> None:
    extractor = LightRAGEntityEdgeExtractor()
    graph = TenantKnowledgeGraph()

    first = extractor.extract(
        "tenant-a",
        {
            "media_id": "vid-100",
            "title": "HDR AV1 Encoding Deep Dive",
            "creator": "MediaLab",
            "source_url": "https://cdn.example.org/watch/vid-100",
            "codec": "AV1",
            "tags": ["HDR", "Encoding", "Streaming"],
            "description": "Exploring HDR Mastering and Bitrate Optimization for AV1 pipelines.",
            "relations": [
                {"source": "tag:hdr", "relation": "REQUIRES", "target": "topic:tone_mapping", "weight": 1.4},
                {"source": "topic:tone_mapping", "relation": "USES", "target": "topic:pq_curve", "weight": 1.2},
            ],
        },
    )
    e1, ed1 = graph.upsert_extraction("tenant-a", first)
    assert e1 >= 6
    assert ed1 >= 6

    # Incremental second ingest strengthens shared entities/edges.
    second = extractor.extract(
        "tenant-a",
        {
            "media_id": "vid-101",
            "title": "AV1 Bitrate Optimization Benchmark",
            "creator": "MediaLab",
            "codec": "AV1",
            "tags": ["HDR", "Benchmark"],
        },
    )
    graph.upsert_extraction("tenant-a", second)

    hits, hops = graph.query_two_hop_hybrid("tenant-a", "HDR", top_k=20, max_hops=2)
    assert hops == 2
    assert len(hits) >= 3
    hit_ids = {h.entity_id for h in hits}
    assert "tag:hdr" in hit_ids
    assert "topic:tone_mapping" in hit_ids
    assert "topic:pq_curve" in hit_ids
    # RRF scores should be strictly positive and sorted descending.
    rrf_scores = [h.rrf_score for h in hits]
    assert rrf_scores == sorted(rrf_scores, reverse=True)
    assert all(score > 0 for score in rrf_scores)

    # Explicit cycle protection test: self-loop + 2-cycle + 3-cycle.
    cyclic_entities = (
        GraphEntity("node:a", "tenant-cycle", "Alpha Node", "topic", 1.2),
        GraphEntity("node:b", "tenant-cycle", "Beta Node", "topic", 1.1),
        GraphEntity("node:c", "tenant-cycle", "Gamma Node", "topic", 1.0),
    )
    cyclic_edges = (
        GraphEdge("e1", "tenant-cycle", "node:a", "node:a", "SELF", 1.0),
        GraphEdge("e2", "tenant-cycle", "node:a", "node:b", "NEXT", 1.0),
        GraphEdge("e3", "tenant-cycle", "node:b", "node:a", "BACK", 1.0),
        GraphEdge("e4", "tenant-cycle", "node:b", "node:c", "NEXT", 1.0),
        GraphEdge("e5", "tenant-cycle", "node:c", "node:a", "LOOP", 1.0),
    )
    graph.upsert_extraction("tenant-cycle", ExtractionResult(cyclic_entities, cyclic_edges))
    cycle_hits, cycle_hops = graph.query_two_hop_hybrid("tenant-cycle", "Alpha", top_k=5, max_hops=2)
    assert cycle_hops == 2
    assert {h.entity_id for h in cycle_hits} == {"node:a", "node:b", "node:c"}
    for h in cycle_hits:
        assert len(h.path) == len(set(h.path))


def test_strict_cross_tenant_graph_isolation() -> None:
    extractor = LightRAGEntityEdgeExtractor()
    graph = TenantKnowledgeGraph()

    graph.upsert_extraction(
        "tenant-alpha",
        extractor.extract(
            "tenant-alpha",
            {
                "media_id": "alpha-1",
                "title": "Secret Alpha Codec Blueprint",
                "tags": ["SharedTopic", "AlphaSecret"],
                "relations": [
                    {"source": "tag:sharedtopic", "relation": "LINKS", "target": "topic:alpha_only"}
                ],
            },
        ),
    )
    graph.upsert_extraction(
        "tenant-beta",
        extractor.extract(
            "tenant-beta",
            {
                "media_id": "beta-1",
                "title": "Secret Beta Codec Blueprint",
                "tags": ["SharedTopic", "BetaSecret"],
                "relations": [
                    {"source": "tag:sharedtopic", "relation": "LINKS", "target": "topic:beta_only"}
                ],
            },
        ),
    )

    alpha_hits, _ = graph.query_two_hop_hybrid("tenant-alpha", "SharedTopic", top_k=20)
    beta_hits, _ = graph.query_two_hop_hybrid("tenant-beta", "SharedTopic", top_k=20)

    alpha_ids = {h.entity_id for h in alpha_hits}
    beta_ids = {h.entity_id for h in beta_hits}

    assert "topic:alpha_only" in alpha_ids
    assert "topic:beta_only" not in alpha_ids
    assert "tag:betasecret" not in alpha_ids

    assert "topic:beta_only" in beta_ids
    assert "topic:alpha_only" not in beta_ids
    assert "tag:alphasecret" not in beta_ids


def test_two_hop_hybrid_query_p95_under_200ms_sla() -> None:
    extractor = LightRAGEntityEdgeExtractor()
    graph = TenantKnowledgeGraph()

    for idx in range(40):
        graph.upsert_extraction(
            "tenant-perf",
            extractor.extract(
                "tenant-perf",
                {
                    "media_id": f"perf-{idx}",
                    "title": f"4K Stream Pipeline Episode {idx}",
                    "creator": f"Studio{idx % 5}",
                    "codec": "AV1" if idx % 2 == 0 else "HEVC",
                    "tags": ["Streaming", f"Cluster{idx % 8}", "UltraHD"],
                    "description": f"Adaptive Bitrate Segment {idx} with Low Latency HLS",
                },
            ),
        )

    latencies_ms: list[float] = []
    for idx in range(40):
        start = time.perf_counter()
        hits, _ = graph.query_two_hop_hybrid(
            "tenant-perf",
            f"Streaming Cluster{idx % 8} AV1",
            top_k=10,
            max_hops=2,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert len(hits) > 0
        latencies_ms.append(elapsed_ms)

    latencies_ms.sort()
    p95_index = int(len(latencies_ms) * 0.95) - 1
    p95_ms = latencies_ms[max(0, p95_index)]
    assert p95_ms < QUERY_P95_SLA_MS


def test_sqlite_schema_columns_and_unique_constraint(tmp_path: Path) -> None:
    db_file = tmp_path / "graph_sync.sqlite3"
    with SQLiteGraphSyncStore(db_file) as store:
        record, status = store.create_record(
            record_id="gsync_001",
            tenant_id="tenant-a",
            idempotency_key="idem-1",
            status="completed",
            canonical_payload_json='{"title":"Demo"}',
        )
        assert status == 201
        assert record.id == "gsync_001"

        replay, replay_status = store.create_record(
            record_id="gsync_002",
            tenant_id="tenant-a",
            idempotency_key="idem-1",
            status="completed",
            canonical_payload_json='{"title":"Demo"}',
        )
        assert replay_status == 200
        assert replay.id == "gsync_001"

        with pytest.raises(IdempotencyConflictError):
            store.create_record(
                record_id="gsync_003",
                tenant_id="tenant-a",
                idempotency_key="idem-1",
                status="completed",
                canonical_payload_json='{"title":"Mutated"}',
            )

        assert store.get_by_id("tenant-a", "gsync_001") is not None
        assert store.get_by_id("tenant-b", "gsync_001") is None
        assert len(store.list_by_tenant("tenant-a")) == 1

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
    finally:
        conn.close()


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://r42.example.com/api",
        "ftp://r42.example.com/api",
        "file:///etc/passwd",
        "https://localhost/api",
        "https://127.0.0.1/api",
        "https://10.0.0.5/api",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/api",
        "https://[::ffff:127.0.0.1]/api",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://service.internal/api",
        "https://user:pass@r42.example.com/api",
        "https://r42.example.com:99999/api",
        "https://r42.example.com/api\r\nX-Injected: 1",
    ],
)
def test_ssrf_validation_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url)


def test_ssrf_validation_blocks_private_dns_and_allows_public_https() -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(
            "https://rebind.example.com/v1",
            dns_resolver=lambda _host: ["10.20.30.40"],
        )

    valid = validate_upstream_url(
        "https://r42.aether.example/v1/graph",
        dns_resolver=lambda _host: ["93.184.216.34"],
    )
    assert valid == "https://r42.aether.example/v1/graph"


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    authorizer = StandaloneRbacAuthorizer(read_cache_ttl_seconds=60.0, clock=lambda: now[0])

    viewer = AuthContext(
        principal_id="user-1",
        tenant_id="tenant-a",
        roles=("viewer",),
        zed_token="zt_read_123",
    )
    first = authorizer.authorize(viewer, "graph:read")
    assert first.allowed is True
    assert first.cached is False

    now[0] += 30.0
    second = authorizer.authorize(viewer, "graph:read")
    assert second.allowed is True
    assert second.cached is True

    # After 60s TTL expires, cache misses.
    now[0] += 31.0
    third = authorizer.authorize(viewer, "graph:read")
    assert third.allowed is True
    assert third.cached is False

    # Viewer cannot write.
    with pytest.raises(AuthorizationError):
        authorizer.authorize(viewer, "graph:write")

    # Fail-closed write when ZedToken is missing.
    editor_no_token = AuthContext(
        principal_id="user-2",
        tenant_id="tenant-a",
        roles=("editor",),
        zed_token=None,
    )
    with pytest.raises(AuthorizationError):
        authorizer.authorize(editor_no_token, "graph:write")

    # Fail-closed write when policy checker fails.
    def broken_policy(_auth: AuthContext, _action: str) -> bool:
        raise RuntimeError("policy backend down")

    strict_authorizer = StandaloneRbacAuthorizer(policy_checker=broken_policy)
    editor_with_token = AuthContext(
        principal_id="user-2",
        tenant_id="tenant-a",
        roles=("editor",),
        zed_token="zt_write_456",
    )
    with pytest.raises(AuthorizationError):
        strict_authorizer.authorize(editor_with_token, "graph:write")


def test_circuit_breaker_5_failures_and_30s_recovery() -> None:
    now = [500.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=lambda: now[0],
    )
    assert cb.state == CircuitBreakerState.CLOSED
    for _ in range(4):
        cb.record_failure()
        assert cb.state == CircuitBreakerState.CLOSED
        assert cb.allow_request() is True

    cb.record_failure()
    assert cb.state == CircuitBreakerState.OPEN
    assert cb.allow_request() is False

    now[0] += 29.9
    assert cb.state == CircuitBreakerState.OPEN
    assert cb.allow_request() is False

    now[0] += 0.2
    assert cb.state == CircuitBreakerState.HALF_OPEN
    assert cb.allow_request() is True

    cb.record_success()
    assert cb.state == CircuitBreakerState.CLOSED
    assert cb.consecutive_failures == 0


def test_otel_1000_event_ring_buffer() -> None:
    emitter = OtelRingBufferEmitter(capacity=1000)
    for idx in range(1050):
        t0 = time.time_ns()
        emitter.emit(
            f"span.{idx}",
            start_time_ns=t0,
            end_time_ns=t0 + 500_000,
            attributes={"idx": idx},
        )
    spans = emitter.snapshot()
    assert len(spans) == 1000
    assert emitter.dropped_count == 50
    assert spans[0].name == "span.50"
    assert spans[-1].name == "span.1049"


@pytest.mark.asyncio
async def test_transport_jittered_retries_on_429_and_5xx() -> None:
    attempts = {"count": 0}

    async def flaky_handler(_request: web.Request) -> web.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return web.json_response({"error": "rate_limited"}, status=429)
        if attempts["count"] == 2:
            return web.json_response({"error": "upstream_503"}, status=503)
        return web.json_response({"results": [], "hops_traversed": 1}, status=200)

    async def always_fail_handler(_request: web.Request) -> web.Response:
        return web.json_response({"error": "down"}, status=503)

    upstream_app = web.Application()
    upstream_app.router.add_post("/flaky", flaky_handler)
    upstream_app.router.add_post("/down", always_fail_handler)

    delays: list[float] = []

    async def record_sleep(delay: float) -> None:
        delays.append(delay)

    server = TestServer(upstream_app)
    await server.start_server()
    transport = AiohttpR42Transport(
        retry_config=RetryConfig(max_retries=3, base_delay_seconds=0.01, max_delay_seconds=0.05),
        allow_http_for_trusted_hosts=frozenset({"127.0.0.1"}),
        sleep_fn=record_sleep,
    )
    try:
        base_url = f"http://127.0.0.1:{server.port}"
        resp = await transport.post_json(f"{base_url}/flaky", payload={"q": "av1"}, headers={})
        assert resp["hops_traversed"] == 1
        assert attempts["count"] == 3
        assert len(delays) == 2

        delays.clear()
        with pytest.raises(ProviderUnavailableError) as exc_info:
            await transport.post_json(f"{base_url}/down", payload={"q": "av1"}, headers={})
        assert exc_info.value.attempts == 4
        assert exc_info.value.status_code == 503
        assert len(delays) == 3
    finally:
        await transport.close()
        await server.close()


@pytest.mark.asyncio
async def test_circuit_breaker_and_fallback_under_500ms() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = SQLiteGraphSyncStore(":memory:")
    stub_transport = _StubFailingTransport(status_code=503, fail=True)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0)
    adapter = R42LightRAGMultiHopContextEnrichmentAdapter(
        store=store,
        transport=stub_transport,
        circuit_breaker=cb,
        upstream_url="https://r42.aether.example/v1/graph",
    )
    try:
        editor = AuthContext("u-ed", "tenant-fb", ("editor",), zed_token="zt_ed_1")
        viewer = AuthContext("u-vw", "tenant-fb", ("viewer",), zed_token="zt_vw_1")

        # Ingest degrades gracefully when upstream fails while still indexing locally.
        ingest_evt, status_code = await adapter.ingest(
            editor,
            idempotency_key="fb-ingest-1",
            payload={
                "media_id": "fb-vid-1",
                "title": "Fallback Graph Media",
                "tags": ["Resilience", "LightRAG"],
            },
        )
        assert status_code == 201
        assert ingest_evt["data"]["degraded_fallback_used"] is True
        assert ingest_evt["data"]["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        _assert_matches_own08_schema(ingest_evt, schema)

        # Trigger remaining failures to open the circuit breaker (total 5).
        for _ in range(4):
            q_evt = await adapter.query(viewer, query_text="Resilience", top_k=5)
            assert q_evt["data"]["status"] == "degraded_fallback"
            assert q_evt["data"]["degraded_fallback_used"] is True
            assert q_evt["data"]["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
            assert q_evt["data"]["latency_ms"] < FALLBACK_SLA_MS
            assert len(q_evt["data"]["results"]) >= 1
            _assert_matches_own08_schema(q_evt, schema)

        assert cb.state == CircuitBreakerState.OPEN
        calls_before_open = stub_transport.calls

        # Subsequent query short-circuits without calling transport and returns local fallback <500ms.
        open_evt = await adapter.query(viewer, query_text="Resilience", top_k=5)
        assert stub_transport.calls == calls_before_open
        assert open_evt["data"]["status"] == "degraded_fallback"
        assert open_evt["data"]["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert open_evt["data"]["error"]["details"]["reason"] == "circuit_breaker_open"
        assert open_evt["data"]["latency_ms"] < FALLBACK_SLA_MS
        assert len(open_evt["data"]["results"]) >= 1
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_aiohttp_rest_idempotency_idor_sse_and_health() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = SQLiteGraphSyncStore(":memory:")
    adapter = R42LightRAGMultiHopContextEnrichmentAdapter(store=store)
    app = create_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    headers_a_write = {
        "X-Tenant-Id": "tenant-a",
        "X-Principal-Id": "alice",
        "X-Roles": "editor",
        "X-Zed-Token": "zt_alice_write",
        "Idempotency-Key": "idem-http-1",
    }
    headers_a_read = {
        "X-Tenant-Id": "tenant-a",
        "X-Principal-Id": "alice",
        "X-Roles": "viewer",
        "X-Zed-Token": "zt_alice_read",
    }
    headers_b_read = {
        "X-Tenant-Id": "tenant-b",
        "X-Principal-Id": "bob",
        "X-Roles": "viewer",
        "X-Zed-Token": "zt_bob_read",
    }
    body = {
        "media_id": "dl-42",
        "title": "HLS Multi-Audio Download Guide",
        "creator": "StreamCraft",
        "codec": "AAC",
        "tags": ["HLS", "MultiAudio"],
    }

    async with TestClient(TestServer(app)) as client:
        # 201 Created
        resp1 = await client.post(ENDPOINT_PATH, headers=headers_a_write, json=body)
        assert resp1.status == 201
        evt1 = await resp1.json()
        _assert_matches_own08_schema(evt1, schema)
        entity_id = evt1["data"]["entity_id"]

        # 200 Idempotent replay
        resp2 = await client.post(ENDPOINT_PATH, headers=headers_a_write, json=body)
        assert resp2.status == 200
        evt2 = await resp2.json()
        assert evt2["data"]["entity_id"] == entity_id

        # 409 Idempotency conflict with different payload
        resp3 = await client.post(
            ENDPOINT_PATH,
            headers=headers_a_write,
            json={**body, "title": "Mutated Title"},
        )
        assert resp3.status == 409

        # 200 Owner GET
        resp_own = await client.get(f"{ENDPOINT_PATH}/{entity_id}", headers=headers_a_read)
        assert resp_own.status == 200
        rec = await resp_own.json()
        assert rec["id"] == entity_id
        assert rec["tenant_id"] == "tenant-a"

        # 404 Cross-tenant IDOR protection
        resp_idor = await client.get(f"{ENDPOINT_PATH}/{entity_id}", headers=headers_b_read)
        assert resp_idor.status == 404

        # 200 Hybrid 2-hop query
        resp_q = await client.post(
            f"{ENDPOINT_PATH}/query",
            headers=headers_a_read,
            json={"query": "HLS StreamCraft", "top_k": 5},
        )
        assert resp_q.status == 200
        q_evt = await resp_q.json()
        _assert_matches_own08_schema(q_evt, schema)
        assert len(q_evt["data"]["results"]) >= 1

        # 200 SSE progress streaming
        resp_sse = await client.get(
            f"{ENDPOINT_PATH}/stream?query=HLS&top_k=5",
            headers=headers_a_read,
        )
        assert resp_sse.status == 200
        assert resp_sse.headers["Content-Type"].startswith("text/event-stream")
        sse_body = await resp_sse.text()
        assert "event: progress" in sse_body
        assert "auth_verified" in sse_body
        assert "hop_2_rrf_fusion" in sse_body
        assert "event: completed" in sse_body
        assert CLOUDEVENT_TYPE in sse_body

        # 200 Health & OTel span tracking
        resp_health = await client.get(f"{ENDPOINT_PATH}/health")
        assert resp_health.status == 200
        health = await resp_health.json()
        assert health["feature_id"] == FEATURE_ID
        assert health["otel_buffered_spans"] >= 4

        # 403 RBAC failure on write without ZedToken
        resp_forbidden = await client.post(
            ENDPOINT_PATH,
            headers={
                "X-Tenant-Id": "tenant-a",
                "X-Principal-Id": "alice",
                "X-Roles": "editor",
                "Idempotency-Key": "idem-no-token",
            },
            json=body,
        )
        assert resp_forbidden.status == 403


@pytest.mark.asyncio
async def test_sse_disabled_by_feature_flag() -> None:
    store = SQLiteGraphSyncStore(":memory:")
    adapter = R42LightRAGMultiHopContextEnrichmentAdapter(
        store=store,
        feature_flags=StaticFeatureFlags(enable_sse_streaming=False),
    )
    app = create_app(adapter)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get(
            f"{ENDPOINT_PATH}/stream?query=test",
            headers={
                "X-Tenant-Id": "tenant-a",
                "X-Principal-Id": "alice",
                "X-Roles": "viewer",
                "X-Zed-Token": "zt_1",
            },
        )
        assert resp.status == 503
