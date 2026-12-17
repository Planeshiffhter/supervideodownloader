"""Comprehensive tests for R13-F14: R24 Hybrid Lexical-Vector Search Adapter (OWN-07)."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from search.meili.r24_hybrid_lexical_vector_search_adapter_adapter import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_NAME,
    ENDPOINT_BASE,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    FEATURE_ID,
    OWNERSHIP_DOMAIN,
    OWNER_CODE,
    SLA_FALLBACK_MAX_MS,
    SLA_HYBRID_SEARCH_P95_MS,
    SQLITE_TABLE_NAME,
    AuthContext,
    BM25Index,
    CircuitBreaker,
    CircuitState,
    FeatureFlags,
    IdempotencyConflictError,
    OTelRingBuffer,
    Permission,
    PermissionDeniedError,
    QuantizedANNIndex,
    QuantizedVector,
    R24HybridSearchAdapter,
    RBACAuthorizer,
    SearchDocument,
    SQLiteCheckpointStore,
    SSRFGuard,
    SSRFValidationError,
    TenantHybridSearchEngine,
    UnauthenticatedError,
    UpstreamProviderError,
    UpstreamR24Client,
    _UpstreamResponse,
    compute_deterministic_embedding,
    create_r24_hybrid_search_app,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "own-07"
    / "com.aether.r13.r24_hybrid_lexical_vector_search_adapter.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Pure-Python JSON Schema Validator Helper (no third-party jsonschema needed)
# ---------------------------------------------------------------------------


def _assert_matches_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> None:
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = [expected_type] if isinstance(expected_type, str) else list(expected_type)
        type_ok = False
        for t in allowed_types:
            if t == "null" and instance is None:
                type_ok = True
            elif t == "boolean" and isinstance(instance, bool):
                type_ok = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                type_ok = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                type_ok = True
            elif t == "string" and isinstance(instance, str):
                type_ok = True
            elif t == "object" and isinstance(instance, dict):
                type_ok = True
            elif t == "array" and isinstance(instance, list):
                type_ok = True
        assert type_ok, f"{path}: expected type {allowed_types}, got {type(instance).__name__}"

    if instance is None:
        return

    if "const" in schema:
        assert instance == schema["const"], f"{path}: expected const {schema['const']!r}, got {instance!r}"
    if "enum" in schema:
        assert instance in schema["enum"], f"{path}: {instance!r} not in enum {schema['enum']!r}"

    if isinstance(instance, str):
        if "minLength" in schema:
            assert len(instance) >= schema["minLength"], f"{path}: string too short"
        if "maxLength" in schema:
            assert len(instance) <= schema["maxLength"], f"{path}: string too long"
        if "pattern" in schema:
            assert re.fullmatch(schema["pattern"], instance), f"{path}: {instance!r} failed pattern"

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema:
            assert instance >= schema["minimum"], f"{path}: {instance} < {schema['minimum']}"

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            assert req in instance, f"{path}: missing required key {req!r}"
        if schema.get("additionalProperties") is False:
            extra = set(instance.keys()) - set(props.keys())
            assert not extra, f"{path}: unexpected additional properties {extra!r}"
        for key, val in instance.items():
            if key in props:
                _assert_matches_schema(val, props[key], f"{path}.{key}")


def _headers(
    *,
    tenant_id: str = "tenant-a",
    subject_id: str = "user-1",
    roles: str = "editor",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str = "corr-test-001",
) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": tenant_id,
        "X-Subject-Id": subject_id,
        "X-Roles": roles,
        "X-Correlation-Id": correlation_id,
    }
    if idempotency_key is not None:
        hdrs["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        hdrs["X-Zed-Token"] = zed_token
    return hdrs


# ---------------------------------------------------------------------------
# 1. OWN-07 Schema Validation Tests
# ---------------------------------------------------------------------------


def test_own07_cloudevent_schema_file_and_envelopes() -> None:
    assert SCHEMA_PATH.is_file(), f"Missing schema file: {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["source"]["const"] == CLOUDEVENT_SOURCE

    adapter = R24HybridSearchAdapter()
    try:
        checksum = "a" * 64
        normal_event = adapter.build_cloudevent(
            tenant_id="tenant-alpha",
            subject="search/tenant-alpha",
            correlation_id="corr-schema-1",
            operation="search",
            status="completed",
            audit_checksum=checksum,
            latency_ms=4.25,
            lexical_hits=3,
            vector_hits=5,
            fused_hits=4,
            degraded_fallback_used=False,
        )
        _assert_matches_schema(normal_event.to_dict(), schema)
        assert normal_event.data["feature_id"] == FEATURE_ID
        assert normal_event.data["contract"] == CONTRACT_NAME
        assert normal_event.data["owner"] == OWNER_CODE
        assert normal_event.data["domain"] == OWNERSHIP_DOMAIN
    finally:
        adapter.checkpoint_store.close()


# ---------------------------------------------------------------------------
# 2. BM25 Lexical Ranking Tests
# ---------------------------------------------------------------------------


def test_bm25_lexical_ranking_and_updates() -> None:
    bm25 = BM25Index(k1=1.5, b=0.75)
    bm25.upsert("doc-1", "ffmpeg hls segment downloader video muxing")
    bm25.upsert("doc-2", "ffmpeg ffmpeg ffmpeg stream muxing fast video")
    bm25.upsert("doc-3", "torrent magnet peer tracker dht swarm")

    hits = bm25.search("ffmpeg muxing", top_k=5)
    assert [doc_id for doc_id, _ in hits] == ["doc-2", "doc-1"]
    assert hits[0][1] > hits[1][1] > 0.0

    # Upsert replaces prior postings cleanly
    bm25.upsert("doc-2", "completely unrelated audio podcast")
    hits_after_update = bm25.search("ffmpeg muxing", top_k=5)
    assert [doc_id for doc_id, _ in hits_after_update] == ["doc-1"]

    # Removal cleans up index
    assert bm25.remove("doc-1") is True
    assert bm25.remove("doc-1") is False
    assert bm25.search("ffmpeg", top_k=5) == []


# ---------------------------------------------------------------------------
# 3. Int8-Quantized Vector ANN & Deterministic Embedding Fallback Tests
# ---------------------------------------------------------------------------


def test_quantized_vector_bounds_and_cosine_similarity() -> None:
    v_a = QuantizedVector.quantize([1.0, 0.5, -0.25, 0.0, 0.75, -1.0, 0.2, 0.1])
    v_b = QuantizedVector.quantize([0.95, 0.48, -0.2, 0.0, 0.72, -0.98, 0.18, 0.12])
    v_opp = QuantizedVector.quantize([-1.0, -0.5, 0.25, 0.0, -0.75, 1.0, -0.2, -0.1])

    assert all(-127 <= c <= 127 and isinstance(c, int) for c in v_a.codes)
    assert v_a.cosine_similarity(v_b) > 0.99
    assert v_a.cosine_similarity(v_opp) < -0.99

    deq = v_a.dequantize()
    assert len(deq) == len(v_a.codes)
    assert math.isclose(deq[0], 1.0, abs_tol=0.02)

    zero_v = QuantizedVector.quantize([0.0, 0.0, 0.0, 0.0])
    assert zero_v.cosine_similarity(zero_v) == 0.0


def test_quantized_ann_index_and_deterministic_embedding_fallback() -> None:
    emb1 = compute_deterministic_embedding("4k youtube hls video downloader", dims=64)
    emb2 = compute_deterministic_embedding("4k youtube hls video downloader", dims=64)
    emb_related = compute_deterministic_embedding("youtube hls video download", dims=64)
    emb_unrelated = compute_deterministic_embedding("quantum astrophysics supernova nebula", dims=64)

    assert emb1 == emb2
    q1 = QuantizedVector.quantize(emb1)
    q_rel = QuantizedVector.quantize(emb_related)
    q_unrel = QuantizedVector.quantize(emb_unrelated)
    assert q1.cosine_similarity(q_rel) > q1.cosine_similarity(q_unrel)

    ann = QuantizedANNIndex()
    for i in range(120):
        vec = [math.sin(i * 0.13 + d * 0.37) for d in range(16)]
        ann.upsert(f"vec-{i}", vec)
    target = [1.0 if d % 2 == 0 else -1.0 for d in range(16)]
    ann.upsert("vec-target", target)

    results = ann.search(target, top_k=5)
    assert results[0][0] == "vec-target"
    assert results[0][1] > 0.99


# ---------------------------------------------------------------------------
# 4. Weighted RRF Fusion Accuracy & Strict Cross-Tenant Isolation Tests
# ---------------------------------------------------------------------------


def test_weighted_rrf_fusion_formula_and_filters() -> None:
    engine = TenantHybridSearchEngine(embedding_dims=8, default_rrf_k=60)
    engine.index_batch(
        [
            SearchDocument(
                doc_id="doc-both",
                tenant_id="t1",
                title="hls segment merger",
                content="fast hls segment downloader and merger",
                metadata={"format": "mp4"},
                vector=(1.0, 0.9, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0),
            ),
            SearchDocument(
                doc_id="doc-lex-only",
                tenant_id="t1",
                title="hls segment merger merger merger",
                content="hls segment merger repeated keywords",
                metadata={"format": "mp4"},
                vector=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0),
            ),
            SearchDocument(
                doc_id="doc-vec-only",
                tenant_id="t1",
                title="unrelated caption",
                content="streaming media archive",
                metadata={"format": "mkv"},
                vector=(1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            ),
        ]
    )

    hits, lex_cnt, vec_cnt = engine.search(
        tenant_id="t1",
        query="hls segment merger",
        query_vector=(1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        top_k=5,
        w_lex=0.5,
        w_vec=0.5,
        rrf_k=60,
    )
    assert lex_cnt >= 2
    assert vec_cnt >= 2
    # doc-both appears high in both lists -> highest combined RRF score
    assert hits[0].doc_id == "doc-both"
    expected_rrf = 0.5 / (60 + hits[0].lexical_rank) + 0.5 / (60 + hits[0].vector_rank)
    assert math.isclose(hits[0].rrf_score, expected_rrf, rel_tol=1e-9)

    # Metadata filter restricts hits cleanly
    mkv_hits, _, _ = engine.search(
        tenant_id="t1",
        query="hls segment merger",
        query_vector=(1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        filters={"format": "mkv"},
    )
    assert [h.doc_id for h in mkv_hits] == ["doc-vec-only"]


def test_strict_cross_tenant_search_isolation() -> None:
    engine = TenantHybridSearchEngine(embedding_dims=32)
    engine.index_document(
        SearchDocument(
            doc_id="secret-alpha",
            tenant_id="tenant-alpha",
            title="confidential roadmap alpha",
            content="classified video codec pipeline alpha",
            vector=(1.0,) * 32,
        )
    )
    engine.index_document(
        SearchDocument(
            doc_id="secret-beta",
            tenant_id="tenant-beta",
            title="confidential roadmap beta",
            content="classified video codec pipeline beta",
            vector=(1.0,) * 32,
        )
    )

    alpha_hits, _, _ = engine.search(
        tenant_id="tenant-alpha",
        query="confidential roadmap classified video codec",
        query_vector=(1.0,) * 32,
        top_k=10,
    )
    beta_hits, _, _ = engine.search(
        tenant_id="tenant-beta",
        query="confidential roadmap classified video codec",
        query_vector=(1.0,) * 32,
        top_k=10,
    )
    gamma_hits, _, _ = engine.search(
        tenant_id="tenant-gamma",
        query="confidential roadmap classified video codec",
        query_vector=(1.0,) * 32,
        top_k=10,
    )

    assert [h.doc_id for h in alpha_hits] == ["secret-alpha"]
    assert all(h.tenant_id == "tenant-alpha" for h in alpha_hits)
    assert [h.doc_id for h in beta_hits] == ["secret-beta"]
    assert all(h.tenant_id == "tenant-beta" for h in beta_hits)
    assert gamma_hits == []


# ---------------------------------------------------------------------------
# 5. <45ms P95 Hybrid Search SLA Benchmark Test
# ---------------------------------------------------------------------------


def test_hybrid_search_p95_under_45ms_sla() -> None:
    engine = TenantHybridSearchEngine(embedding_dims=64)
    docs = [
        SearchDocument(
            doc_id=f"vid-{i}",
            tenant_id="tenant-sla",
            title=f"Episode {i} 4K HDR Stream Download",
            content=f"HLS MPEG-DASH manifest segment {i} codec av1 opus bitrate {1000 + i}",
            metadata={"codec": "av1" if i % 2 == 0 else "h265"},
        )
        for i in range(200)
    ]
    engine.index_batch(docs)

    latencies_ms: list[float] = []
    for i in range(40):
        t0 = time.perf_counter()
        hits, _, _ = engine.search(
            tenant_id="tenant-sla",
            query=f"4k hdr hls manifest segment {i % 20} av1",
            top_k=10,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert len(hits) == 10

    latencies_ms.sort()
    p95_idx = min(len(latencies_ms) - 1, math.ceil(0.95 * len(latencies_ms)) - 1)
    p95_ms = latencies_ms[p95_idx]
    assert p95_ms < SLA_HYBRID_SEARCH_P95_MS, f"P95 {p95_ms:.2f}ms exceeded {SLA_HYBRID_SEARCH_P95_MS}ms"


# ---------------------------------------------------------------------------
# 6. SQLite Schema, Idempotency (201/200/409) & Cross-Tenant IDOR (404) Tests
# ---------------------------------------------------------------------------


def test_sqlite_checkpoint_schema_and_isolation(tmp_path: Path) -> None:
    db_file = tmp_path / "checkpoints.sqlite3"
    store = SQLiteCheckpointStore(db_file)
    try:
        rec1, created1 = store.create_or_get_checkpoint(
            tenant_id="tenant-1",
            idempotency_key="idem-001",
            status="synced",
            payload={"batch": 1},
        )
        assert created1 is True
        assert len(rec1.audit_checksum) == 64

        # Replay with identical payload -> created=False
        rec_replay, created_replay = store.create_or_get_checkpoint(
            tenant_id="tenant-1",
            idempotency_key="idem-001",
            status="synced",
            payload={"batch": 1},
        )
        assert created_replay is False
        assert rec_replay.id == rec1.id

        # Same key with different payload -> conflict
        with pytest.raises(IdempotencyConflictError):
            store.create_or_get_checkpoint(
                tenant_id="tenant-1",
                idempotency_key="idem-001",
                status="synced",
                payload={"batch": 2},
            )

        # Cross-tenant IDOR returns None
        assert store.get_checkpoint(tenant_id="tenant-2", checkpoint_id=rec1.id) is None
        assert store.get_checkpoint(tenant_id="tenant-1", checkpoint_id=rec1.id) == rec1

        # Verify actual SQLite table columns
        conn = sqlite3.connect(str(db_file))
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
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 7. SSRF Protection Tests ([SES-1])
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://meili.example.com/search",
        "http://meili.example.com/search",
        "https://user:pass@meili.example.com/search",
        "https://localhost/indexes",
        "https://service.internal/indexes",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:7700/indexes",
        "https://10.0.0.5/indexes",
        "https://172.16.10.2/indexes",
        "https://192.168.1.50/indexes",
        "https://100.64.0.10/indexes",
        "https://[::1]:7700/indexes",
        "https://[::ffff:127.0.0.1]/indexes",
    ],
)
def test_ssrf_guard_blocks_unsafe_targets(bad_url: str) -> None:
    guard = SSRFGuard(dns_resolver=lambda host: ("93.184.216.34",))
    assert not issubclass(SSRFValidationError, ValueError)
    with pytest.raises(SSRFValidationError):
        guard.validate_url(bad_url)


def test_ssrf_guard_blocks_private_dns_resolution_and_allows_public() -> None:
    private_dns_guard = SSRFGuard(dns_resolver=lambda host: ("10.24.0.9",))
    with pytest.raises(SSRFValidationError):
        private_dns_guard.validate_url("https://rebind.example.com/indexes")

    public_dns_guard = SSRFGuard(dns_resolver=lambda host: ("93.184.216.34",))
    assert public_dns_guard.validate_url("https://r24-search.example.com") == (
        "https://r24-search.example.com"
    )


# ---------------------------------------------------------------------------
# 8. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes Tests ([SES-1])
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    evaluator_calls = [0]
    backend_up = [True]

    def evaluator(ctx: AuthContext, perm: Permission) -> bool:
        evaluator_calls[0] += 1
        if not backend_up[0]:
            raise RuntimeError("policy backend unreachable")
        if perm == Permission.SEARCH_READ:
            return "viewer" in ctx.roles or "editor" in ctx.roles
        return "editor" in ctx.roles

    rbac = RBACAuthorizer(ttl_seconds=60.0, clock=lambda: now[0], policy_evaluator=evaluator)
    viewer_ctx = AuthContext(
        tenant_id="tenant-a",
        subject_id="u-viewer",
        roles=("viewer",),
        zed_token="zed-v1",
    )
    editor_ctx = AuthContext(
        tenant_id="tenant-a",
        subject_id="u-editor",
        roles=("editor",),
        zed_token="zed-v2",
    )

    # First read populates 60s ZedToken cache
    assert rbac.authorize(viewer_ctx, Permission.SEARCH_READ) is True
    assert evaluator_calls[0] == 1

    # Backend outage during 60s window still serves cached read
    backend_up[0] = False
    now[0] += 30.0
    assert rbac.authorize(viewer_ctx, Permission.SEARCH_READ) is True
    assert rbac.cache_hits == 1
    assert evaluator_calls[0] == 1

    # Writes ALWAYS fail closed (never use cache)
    with pytest.raises(PermissionDeniedError):
        rbac.authorize(editor_ctx, Permission.INDEX_WRITE)

    # After 60s TTL expires, read misses cache and fails closed when backend is down
    now[0] += 31.0
    with pytest.raises(PermissionDeniedError):
        rbac.authorize(viewer_ctx, Permission.SEARCH_READ)

    # Missing tenant/subject raises UnauthenticatedError
    with pytest.raises(UnauthenticatedError):
        rbac.authorize(AuthContext(tenant_id="", subject_id="u1", roles=("viewer",)), Permission.SEARCH_READ)


# ---------------------------------------------------------------------------
# 9. Circuit Breaker (5 fails / 30s) & 3 Jittered Retries Tests ([SES-2])
# ---------------------------------------------------------------------------


async def test_circuit_breaker_and_three_jittered_retries() -> None:
    now = [500.0]
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0])
    sleeps: list[float] = []
    attempts = [0]

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    async def flaky_transport(url: str, payload: dict[str, Any], headers: dict[str, str]) -> _UpstreamResponse:
        attempts[0] += 1
        return _UpstreamResponse(status=503, body={"error": "overloaded"})

    client = UpstreamR24Client(
        base_url="https://r24.example.com",
        ssrf_guard=SSRFGuard(dns_resolver=lambda _: ("93.184.216.34",)),
        circuit_breaker=cb,
        max_retries=3,
        base_backoff_seconds=0.02,
        sleep_fn=fake_sleep,
        jitter_fn=lambda lo, hi: hi * 0.5,
        http_request_fn=flaky_transport,
    )
    try:
        # 5 consecutive failed calls (each trying 1 + 3 retries = 4 attempts) trip the circuit
        for _ in range(5):
            with pytest.raises(UpstreamProviderError):
                await client.hybrid_search(
                    tenant_id="tenant-a",
                    payload={"q": "video"},
                    correlation_id="corr-cb",
                )
        assert attempts[0] == 20
        assert len(sleeps) == 15
        assert cb.state == CircuitState.OPEN

        # While OPEN, upstream is NOT called
        with pytest.raises(UpstreamProviderError):
            await client.hybrid_search(
                tenant_id="tenant-a",
                payload={"q": "video"},
                correlation_id="corr-cb-open",
            )
        assert attempts[0] == 20

        # After 30s, circuit transitions to HALF_OPEN
        now[0] += 30.0
        assert cb.state == CircuitState.HALF_OPEN
        cb.record_success()
        assert cb.state == CircuitState.CLOSED
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 10. OTel 1000-Event Ring Buffer Tests ([SES-3])
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_capacity_1000() -> None:
    ring = OTelRingBuffer(capacity=1000)
    for idx in range(1050):
        ring.emit(f"span-{idx}", duration_ms=0.5, attributes={"idx": idx})
    assert len(ring) == 1000
    assert ring.total_emitted == 1050
    snap = ring.snapshot()
    assert snap[0].name == "span-50"
    assert snap[-1].name == "span-1049"


# ---------------------------------------------------------------------------
# 11. End-to-End aiohttp REST + SSE + Fallback + IDOR + Idempotency Tests
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_indexing_idempotency_idor_and_hybrid_search(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    store = SQLiteCheckpointStore(tmp_path / "r24.sqlite3")
    adapter = R24HybridSearchAdapter(checkpoint_store=store)
    app = create_r24_hybrid_search_app(adapter)

    async with TestClient(TestServer(app)) as client:
        # Health endpoint
        health_resp = await client.get(f"{ENDPOINT_BASE}/health")
        assert health_resp.status == 200
        health_body = await health_resp.json()
        assert health_body["feature_id"] == FEATURE_ID
        assert health_body["owner"] == OWNER_CODE

        # Unauthenticated -> 401
        unauth_resp = await client.post(f"{ENDPOINT_BASE}/search", json={"query": "hls"})
        assert unauth_resp.status == 401

        # Viewer denied on write -> 403
        viewer_write = await client.post(
            f"{ENDPOINT_BASE}/documents",
            headers=_headers(roles="viewer", idempotency_key="idx-viewer"),
            json={"documents": [{"doc_id": "d1", "title": "t", "content": "c"}]},
        )
        assert viewer_write.status == 403

        # Index documents for tenant-a -> 201 Created
        docs_payload = {
            "documents": [
                {
                    "doc_id": "a-1",
                    "title": "HLS 4K Stream Downloader",
                    "content": "Fast segmented HLS and MPEG-DASH downloader",
                    "metadata": {"lang": "en"},
                },
                {
                    "doc_id": "a-2",
                    "title": "Audio Converter",
                    "content": "Extract opus audio tracks from video streams",
                    "metadata": {"lang": "en"},
                },
            ]
        }
        r_create = await client.post(
            f"{ENDPOINT_BASE}/documents",
            headers=_headers(tenant_id="tenant-a", roles="editor", idempotency_key="idx-1"),
            json=docs_payload,
        )
        assert r_create.status == 201
        create_json = await r_create.json()
        assert create_json["idempotent_replay"] is False
        checkpoint_id = create_json["checkpoint"]["id"]
        _assert_matches_schema(create_json["cloudevent"], schema)

        # Idempotent replay -> 200 OK
        r_replay = await client.post(
            f"{ENDPOINT_BASE}/documents",
            headers=_headers(tenant_id="tenant-a", roles="editor", idempotency_key="idx-1"),
            json=docs_payload,
        )
        assert r_replay.status == 200
        replay_json = await r_replay.json()
        assert replay_json["idempotent_replay"] is True
        assert replay_json["checkpoint"]["id"] == checkpoint_id

        # Same Idempotency-Key with modified payload -> 409 Conflict
        r_conflict = await client.post(
            f"{ENDPOINT_BASE}/documents",
            headers=_headers(tenant_id="tenant-a", roles="editor", idempotency_key="idx-1"),
            json={"documents": [{"doc_id": "a-99", "title": "Different", "content": "Payload"}]},
        )
        assert r_conflict.status == 409

        # Index separate document for tenant-b
        r_b = await client.post(
            f"{ENDPOINT_BASE}/documents",
            headers=_headers(tenant_id="tenant-b", roles="editor", idempotency_key="idx-b1"),
            json={
                "documents": [
                    {
                        "doc_id": "b-secret",
                        "title": "HLS 4K Stream Downloader Secret",
                        "content": "Tenant B private HLS stream",
                    }
                ]
            },
        )
        assert r_b.status == 201

        # Cross-tenant checkpoint IDOR -> 404
        idor_resp = await client.get(
            f"{ENDPOINT_BASE}/checkpoints/{checkpoint_id}",
            headers=_headers(tenant_id="tenant-b", roles="viewer"),
        )
        assert idor_resp.status == 404

        # Owner checkpoint read -> 200
        own_resp = await client.get(
            f"{ENDPOINT_BASE}/checkpoints/{checkpoint_id}",
            headers=_headers(tenant_id="tenant-a", roles="viewer", zed_token="zed-read-1"),
        )
        assert own_resp.status == 200

        # Hybrid search for tenant-a NEVER leaks tenant-b's b-secret
        search_resp = await client.post(
            f"{ENDPOINT_BASE}/search",
            headers=_headers(tenant_id="tenant-a", roles="viewer", zed_token="zed-read-1"),
            json={"query": "HLS 4K Stream Downloader", "top_k": 5},
        )
        assert search_resp.status == 200
        search_json = await search_resp.json()
        hit_ids = [h["doc_id"] for h in search_json["hits"]]
        assert "a-1" in hit_ids
        assert "b-secret" not in hit_ids
        assert search_json["degraded_fallback_used"] is False
        _assert_matches_schema(search_json["cloudevent"], schema)

        # SSE progress stream emits progress, valid cloudevent, and complete frames
        sse_resp = await client.get(
            f"{ENDPOINT_BASE}/checkpoints/{checkpoint_id}/stream",
            headers=_headers(tenant_id="tenant-a", roles="viewer"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await sse_resp.text()
        assert "event: progress" in sse_text
        assert "event: cloudevent" in sse_text
        assert "event: complete" in sse_text

        # Cross-tenant SSE stream on another tenant's checkpoint -> 404
        sse_idor = await client.get(
            f"{ENDPOINT_BASE}/checkpoints/{checkpoint_id}/stream",
            headers=_headers(tenant_id="tenant-b", roles="viewer"),
        )
        assert sse_idor.status == 404


async def test_upstream_failure_triggers_fast_local_fallback_and_503_when_disabled() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    async def always_503(url: str, payload: dict[str, Any], headers: dict[str, str]) -> _UpstreamResponse:
        return _UpstreamResponse(status=503, body={"message": "upstream down"})

    async def noop_sleep(_: float) -> None:
        return None

    upstream = UpstreamR24Client(
        base_url="https://r24-upstream.example.com",
        ssrf_guard=SSRFGuard(dns_resolver=lambda _: ("93.184.216.34",)),
        max_retries=3,
        sleep_fn=noop_sleep,
        jitter_fn=lambda lo, hi: 0.0,
        http_request_fn=always_503,
    )
    adapter = R24HybridSearchAdapter(
        feature_flags=FeatureFlags(upstream_r24_enabled=True, local_fallback_enabled=True),
        upstream_client=upstream,
    )
    app = create_r24_hybrid_search_app(adapter)

    async with TestClient(TestServer(app)) as client:
        # Seed local fallback index
        seed = await client.post(
            f"{ENDPOINT_BASE}/documents",
            headers=_headers(tenant_id="tenant-fb", roles="editor", idempotency_key="fb-seed-1"),
            json={
                "documents": [
                    {
                        "doc_id": "fb-doc-1",
                        "title": "Fallback Video Subtitle Extractor",
                        "content": "Extracts srt and vtt subtitles locally when upstream degrades",
                    }
                ]
            },
        )
        assert seed.status == 201

        t0 = time.perf_counter()
        resp = await client.post(
            f"{ENDPOINT_BASE}/search",
            headers=_headers(tenant_id="tenant-fb", roles="viewer", correlation_id="corr-fb-1"),
            json={"query": "subtitle extractor srt", "top_k": 5},
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert resp.status == 200
        assert elapsed_ms < SLA_FALLBACK_MAX_MS

        body = await resp.json()
        assert body["degraded_fallback_used"] is True
        assert body["hits"][0]["doc_id"] == "fb-doc-1"
        env = body["error_envelope"]
        assert env["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert env["retryable"] is True
        assert env["degraded_fallback_used"] is True
        assert env["correlation_id"] == "corr-fb-1"
        _assert_matches_schema(body["cloudevent"], schema)

    # When local_fallback_enabled=False, upstream failure returns 503 with structured envelope
    upstream_no_fb = UpstreamR24Client(
        base_url="https://r24-upstream.example.com",
        ssrf_guard=SSRFGuard(dns_resolver=lambda _: ("93.184.216.34",)),
        max_retries=1,
        sleep_fn=noop_sleep,
        jitter_fn=lambda lo, hi: 0.0,
        http_request_fn=always_503,
    )
    adapter_no_fb = R24HybridSearchAdapter(
        feature_flags=FeatureFlags(upstream_r24_enabled=True, local_fallback_enabled=False),
        upstream_client=upstream_no_fb,
    )
    app_no_fb = create_r24_hybrid_search_app(adapter_no_fb)

    async with TestClient(TestServer(app_no_fb)) as client:
        resp_503 = await client.post(
            f"{ENDPOINT_BASE}/search",
            headers=_headers(tenant_id="tenant-fb", roles="viewer", correlation_id="corr-503"),
            json={"query": "subtitle extractor", "top_k": 5},
        )
        assert resp_503.status == 503
        err_json = await resp_503.json()
        assert err_json["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert err_json["degraded_fallback_used"] is False
        assert err_json["correlation_id"] == "corr-503"
