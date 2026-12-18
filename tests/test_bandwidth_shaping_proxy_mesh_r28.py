from __future__ import annotations

import json
import math
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from core.bandwidth import (
    CLOUDEVENT_DATASCHEMA,
    CLOUDEVENT_TYPE,
    DEFAULT_MEMORY_CEILING_BYTES,
    ENDPOINT_PATH,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    SCHEMA_VERSION,
    SQLITE_TABLE,
    AuditTamperError,
    AuthorizationError,
    BandwidthShapePolicy,
    BandwidthShapingProxyMeshService,
    CircuitBreaker,
    CircuitState,
    CostBasedPlanner,
    IdempotencyConflictError,
    InMemoryProxyPool,
    JobStatus,
    LocalFeatureFlagStore,
    LocalRBACEvaluator,
    OTelSpan,
    OTelSpanEmitter,
    ProxyMeshQueryRequest,
    ProxyNode,
    QueryPlanStrategy,
    R22BitmapIndex,
    ReciprocalRankFusion,
    SchemaValidationError,
    SpillToDiskPager,
    SQLiteStateRepository,
    SSRFViolationError,
    TenantNotFoundError,
    TokenBucketShaper,
    create_bandwidth_mesh_app,
    validate_public_http_url,
)

TENANT_BITS = {
    "tenant-alpha": 1 << 0,
    "tenant-beta": 1 << 1,
    "tenant-gamma": 1 << 2,
}
REGION_BITS = {
    "us-east": 1 << 0,
    "eu-west": 1 << 1,
    "ap-south": 1 << 2,
}
PERMISSION_BITS = {
    "proxy:read": 1 << 0,
    "proxy:hd": 1 << 1,
    "proxy:residential": 1 << 2,
}


def _make_sample_nodes(count: int = 12) -> list[ProxyNode]:
    regions = ("us-east", "eu-west", "ap-south")
    nodes: list[ProxyNode] = []
    for idx in range(count):
        region = regions[idx % len(regions)]
        t_mask = TENANT_BITS["tenant-alpha"]
        if idx % 2 == 0:
            t_mask |= TENANT_BITS["tenant-beta"]
        if idx % 3 == 0:
            t_mask |= TENANT_BITS["tenant-gamma"]
        p_mask = PERMISSION_BITS["proxy:read"]
        if idx % 2 == 0:
            p_mask |= PERMISSION_BITS["proxy:hd"]
        if idx % 4 == 0:
            p_mask |= PERMISSION_BITS["proxy:residential"]
        nodes.append(
            ProxyNode(
                node_id=f"r28-node-{idx:03d}",
                proxy_url=f"https://proxy-{idx:03d}.r28.aether.example:8443",
                region=region,
                tenant_mask=t_mask,
                region_mask=REGION_BITS[region],
                permission_mask=p_mask,
                latency_ms=12.0 + (idx * 5.5),
                bandwidth_bps=10_000_000 + ((count - idx) * 2_000_000),
                reliability_score=max(0.5, 0.99 - (idx % 5) * 0.05),
                healthy=(idx != count - 1),
                pool_name="r28-primary" if idx % 2 == 0 else "ghost-downloader-3-pool",
            )
        )
    return nodes


def _build_service(
    *,
    db_path: str | Path = ":memory:",
    nodes: list[ProxyNode] | None = None,
    failure_injector: Any = None,
    memory_ceiling_bytes: int = DEFAULT_MEMORY_CEILING_BYTES,
    spill_dir: Path | None = None,
    clock: Any = None,
) -> tuple[BandwidthShapingProxyMeshService, SQLiteStateRepository, LocalRBACEvaluator]:
    repo = SQLiteStateRepository(db_path)
    rbac = LocalRBACEvaluator(
        grants=(
            ("user-alpha", "tenant-alpha", "proxy:shape"),
            ("user-alpha", "tenant-alpha", "proxy:read"),
            ("user-beta", "tenant-beta", "proxy:shape"),
            ("user-beta", "tenant-beta", "proxy:read"),
        ),
        clock=clock or time.monotonic,
    )
    pool = InMemoryProxyPool(
        nodes if nodes is not None else _make_sample_nodes(12),
        failure_injector=failure_injector,
    )
    service = BandwidthShapingProxyMeshService(
        repository=repo,
        pool_provider=pool,
        rbac=rbac,
        tenant_bits=TENANT_BITS,
        region_bits=REGION_BITS,
        permission_bits=PERMISSION_BITS,
        planner=CostBasedPlanner(memory_ceiling_bytes=memory_ceiling_bytes),
        pager=SpillToDiskPager(spill_dir=spill_dir),
        shaper=TokenBucketShaper(clock=clock or time.monotonic),
        circuit_breaker=CircuitBreaker(
            failure_threshold=5,
            recovery_timeout_seconds=30.0,
            clock=clock or time.monotonic,
        ),
        otel=OTelSpanEmitter(max_events=1000),
        feature_flags=LocalFeatureFlagStore(),
        retry_base_delay_seconds=0.002,
    )
    return service, repo, rbac


def _sample_request_dict(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "target_url": "https://cdn.example.com/videos/sample-4k.mp4",
        "policy": {
            "bytes_per_sec": 2_097_152,
            "burst_bytes": 4_194_304,
            "max_latency_ms": 80.0,
            "min_bandwidth_bps": 10_000_000,
            "min_reliability": 0.80,
            "required_region": "us-east",
        },
        "required_permissions": ["proxy:read"],
        "limit": 5,
        "rrf_k": 60,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# FR01: Tenant Isolation, Idempotency-Key (201 / 200 / 409), Cross-Tenant 404
# ---------------------------------------------------------------------------


async def test_fr01_idempotency_create_replay_conflict_and_idor() -> None:
    service, _, _ = _build_service()
    try:
        req = ProxyMeshQueryRequest.from_dict(
            _sample_request_dict(),
            tenant_id="tenant-alpha",
            correlation_id="corr-fr01-1",
        )
        res1 = await service.execute_shaping_query(
            req, idempotency_key="idem-001", subject="user-alpha"
        )
        assert res1.http_status == 201
        assert res1.idempotent_replay is False
        assert res1.record.status == JobStatus.COMPLETED

        # Identical payload -> 200 idempotent replay
        res2 = await service.execute_shaping_query(
            req, idempotency_key="idem-001", subject="user-alpha"
        )
        assert res2.http_status == 200
        assert res2.idempotent_replay is True
        assert res2.record.id == res1.record.id
        assert res2.record.audit_checksum == res1.record.audit_checksum

        # Mismatched payload -> 409 conflict
        req_diff = ProxyMeshQueryRequest.from_dict(
            _sample_request_dict(target_url="https://cdn.example.com/videos/other.mp4"),
            tenant_id="tenant-alpha",
        )
        with pytest.raises(IdempotencyConflictError) as exc_info:
            await service.execute_shaping_query(
                req_diff, idempotency_key="idem-001", subject="user-alpha"
            )
        assert exc_info.value.status_code == 409

        # Cross-tenant IDOR -> 404
        with pytest.raises(TenantNotFoundError) as not_found_exc:
            service.get_record(
                record_id=res1.record.id,
                tenant_id="tenant-beta",
                subject="user-beta",
            )
        assert not_found_exc.value.status_code == 404

        # Same tenant fetch succeeds
        fetched = service.get_record(
            record_id=res1.record.id,
            tenant_id="tenant-alpha",
            subject="user-alpha",
        )
        assert fetched.id == res1.record.id
    finally:
        service.close()


# ---------------------------------------------------------------------------
# FR02: Schema Version Validation & Comprehensive SSRF Protection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/admin",
        "http://localhost:8080/internal",
        "http://[::1]/loopback",
        "http://[::ffff:127.0.0.1]/mapped",
        "http://10.0.0.1/private",
        "http://172.16.5.10/private",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://service.corp.internal/api",
        "http://printer.local/status",
        "http://2130706433/decimal-loopback",
        "http://0x7f000001/hex-loopback",
        "http://0177.0.0.1/octal-loopback",
        "file:///etc/passwd",
        "ftp://files.example.com/archive.zip",
        "gopher://example.com:70/1",
        "https://user:pass@example.com/secret",
        "http://intranet/path",
    ],
)
def test_fr02_ssrf_blocks_private_metadata_and_non_http(bad_url: str) -> None:
    with pytest.raises(SSRFViolationError) as exc_info:
        validate_public_http_url(bad_url, field_name="target_url")
    assert exc_info.value.status_code == 400
    assert exc_info.value.code == "SSRF_BLOCKED"


def test_fr02_schema_version_validation() -> None:
    with pytest.raises(SchemaValidationError) as exc_info:
        ProxyMeshQueryRequest.from_dict(
            _sample_request_dict(schema_version="2.0"),
            tenant_id="tenant-alpha",
        )
    assert exc_info.value.code == "UNSUPPORTED_SCHEMA_VERSION"

    with pytest.raises(SchemaValidationError):
        ProxyMeshQueryRequest.from_dict(
            _sample_request_dict(limit=0),
            tenant_id="tenant-alpha",
        )

    with pytest.raises(SchemaValidationError):
        BandwidthShapePolicy(bytes_per_sec=1000, burst_bytes=500)


# ---------------------------------------------------------------------------
# Core Algorithms: R22 Bitmap, CostBasedPlanner, Predicate Pushdown, RRF
# ---------------------------------------------------------------------------


def test_r22_bitmap_intersection_and_predicate_pushdown() -> None:
    nodes = _make_sample_nodes(15)
    index = R22BitmapIndex(
        nodes,
        tenant_bits=TENANT_BITS,
        region_bits=REGION_BITS,
        permission_bits=PERMISSION_BITS,
    )
    mask = index.intersect(
        tenant_id="tenant-beta",
        region="us-east",
        permissions=("proxy:read", "proxy:hd"),
        require_healthy=True,
    )
    selected = index.select_nodes(mask)
    assert len(selected) > 0
    for node in selected:
        assert node.healthy is True
        assert node.region == "us-east"
        assert node.tenant_mask & TENANT_BITS["tenant-beta"]
        assert node.permission_mask & PERMISSION_BITS["proxy:hd"]

    planner = CostBasedPlanner()
    req = ProxyMeshQueryRequest.from_dict(
        _sample_request_dict(
            policy={
                "bytes_per_sec": 1_000_000,
                "burst_bytes": 2_000_000,
                "max_latency_ms": 50.0,
                "min_bandwidth_bps": 20_000_000,
                "min_reliability": 0.90,
                "required_region": "us-east",
            }
        ),
        tenant_id="tenant-beta",
    )
    plan = planner.plan(
        request=req,
        total_nodes=len(nodes),
        bitmap_candidates=len(selected),
    )
    assert plan.strategy == QueryPlanStrategy.BITMAP_PREFILTER_INDEX_SCAN
    assert plan.spill_to_disk is False
    assert any("latency_ms<=50.0" == p for p in plan.pushed_predicates)

    filtered = planner.apply_pushed_predicates(selected, req.policy)
    for node in filtered:
        assert node.latency_ms <= 50.0
        assert node.bandwidth_bps >= 20_000_000
        assert node.reliability_score >= 0.90


def test_reciprocal_rank_fusion_math_exactness() -> None:
    n1 = ProxyNode(
        node_id="n1",
        proxy_url="https://n1.r28.example:8443",
        region="us-east",
        tenant_mask=1,
        region_mask=1,
        permission_mask=1,
        latency_ms=10.0,  # rank 1
        bandwidth_bps=100,  # rank 3
        reliability_score=0.90,  # rank 2
    )
    n2 = ProxyNode(
        node_id="n2",
        proxy_url="https://n2.r28.example:8443",
        region="us-east",
        tenant_mask=1,
        region_mask=1,
        permission_mask=1,
        latency_ms=20.0,  # rank 2
        bandwidth_bps=500,  # rank 1
        reliability_score=0.99,  # rank 1
    )
    n3 = ProxyNode(
        node_id="n3",
        proxy_url="https://n3.r28.example:8443",
        region="us-east",
        tenant_mask=1,
        region_mask=1,
        permission_mask=1,
        latency_ms=30.0,  # rank 3
        bandwidth_bps=300,  # rank 2
        reliability_score=0.80,  # rank 3
    )
    k = 60
    ranked = ReciprocalRankFusion.fuse([n1, n2, n3], k=k)
    assert [r.node_id for r in ranked] == ["n2", "n1", "n3"]
    expected_n2 = (1.0 / (k + 2)) + (1.0 / (k + 1)) + (1.0 / (k + 1))
    assert math.isclose(ranked[0].rrf_score, expected_n2, rel_tol=1e-9)
    assert (ranked[0].latency_rank, ranked[0].bandwidth_rank, ranked[0].reliability_rank) == (2, 1, 1)


# ---------------------------------------------------------------------------
# Token-Bucket Bandwidth Shaper
# ---------------------------------------------------------------------------


def test_token_bucket_shaper_burst_and_refill() -> None:
    now = [100.0]
    shaper = TokenBucketShaper(clock=lambda: now[0])
    policy = BandwidthShapePolicy(bytes_per_sec=1_000, burst_bytes=2_000)

    granted1, wait1 = shaper.consume(tenant_id="tenant-alpha", requested_bytes=1_500, policy=policy)
    assert granted1 == 1_500
    assert wait1 == 0.0

    # Remaining tokens = 500; requesting 1000 grants 500 and reports 500ms wait
    granted2, wait2 = shaper.consume(tenant_id="tenant-alpha", requested_bytes=1_000, policy=policy)
    assert granted2 == 500
    assert math.isclose(wait2, 500.0, rel_tol=1e-6)

    # Advance clock 1.5s -> refills 1500 tokens
    now[0] += 1.5
    granted3, wait3 = shaper.consume(tenant_id="tenant-alpha", requested_bytes=1_500, policy=policy)
    assert granted3 == 1_500
    assert wait3 == 0.0


# ---------------------------------------------------------------------------
# Hard 512MB Memory Ceiling & Spill-to-Disk Trigger + Cleanup + Cursor Paging
# ---------------------------------------------------------------------------


async def test_spill_to_disk_memory_ceiling_and_cursor_pagination(tmp_path: Path) -> None:
    nodes = _make_sample_nodes(24)
    service, _, _ = _build_service(
        nodes=nodes,
        memory_ceiling_bytes=DEFAULT_MEMORY_CEILING_BYTES,
        spill_dir=tmp_path,
    )
    try:
        # Exceed 512 MB ceiling via simulate_memory_bytes to trigger SpillToDiskPager
        base_payload = _sample_request_dict(
            policy={
                "bytes_per_sec": 2_000_000,
                "burst_bytes": 4_000_000,
                "required_region": None,
            },
            limit=5,
            simulate_memory_bytes=DEFAULT_MEMORY_CEILING_BYTES + 1024,
        )
        seen_ids: list[str] = []
        cursor: str | None = None
        page_num = 0

        while True:
            page_num += 1
            req = ProxyMeshQueryRequest.from_dict(
                {**base_payload, "cursor": cursor},
                tenant_id="tenant-alpha",
            )
            res = await service.execute_shaping_query(
                req,
                idempotency_key=f"spill-page-{page_num}",
                subject="user-alpha",
            )
            assert res.plan.strategy == QueryPlanStrategy.SPILL_PAGED_SCAN
            assert res.plan.spill_to_disk is True
            seen_ids.extend(item.node_id for item in res.items)
            if not res.has_more:
                assert res.next_cursor is None
                break
            assert res.next_cursor is not None
            cursor = res.next_cursor

        # All 23 healthy nodes visited with zero duplicates
        assert len(seen_ids) == 23
        assert len(set(seen_ids)) == 23
        assert service.pager.spill_count == page_num
        assert len(service.pager.active_spill_files) == 0
        # Verify zero leftover spill files on disk
        assert list(tmp_path.glob("r13_f06_spill_*")) == []

        # Cross-tenant cursor replay must fail with 404
        first_page_req = ProxyMeshQueryRequest.from_dict(
            {**base_payload, "cursor": None},
            tenant_id="tenant-alpha",
        )
        first_res = await service.execute_shaping_query(
            first_page_req, idempotency_key="spill-cross-1", subject="user-alpha"
        )
        assert first_res.next_cursor is not None
        cross_req = ProxyMeshQueryRequest.from_dict(
            {**base_payload, "cursor": first_res.next_cursor},
            tenant_id="tenant-beta",
        )
        with pytest.raises(TenantNotFoundError):
            await service.execute_shaping_query(
                cross_req, idempotency_key="spill-cross-2", subject="user-beta"
            )
    finally:
        service.close()


# ---------------------------------------------------------------------------
# FR03: Audit Checksum Chain Tamper Detection & [SES-2] Offline Fallback <500ms
# ---------------------------------------------------------------------------


async def test_fr03_audit_checksum_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "f06_state.sqlite3"
    service, _, _ = _build_service(db_path=db_file)
    try:
        req = ProxyMeshQueryRequest.from_dict(_sample_request_dict(), tenant_id="tenant-alpha")
        res = await service.execute_shaping_query(
            req, idempotency_key="tamper-001", subject="user-alpha"
        )
        assert len(res.record.audit_checksum) == 64

        # Directly tamper with SQLite row status
        conn = sqlite3.connect(str(db_file))
        try:
            with conn:
                conn.execute(
                    f"UPDATE {SQLITE_TABLE} SET status = ? WHERE id = ?",
                    (JobStatus.FAILED.value, res.record.id),
                )
        finally:
            conn.close()

        with pytest.raises(AuditTamperError) as exc_info:
            service.get_record(
                record_id=res.record.id,
                tenant_id="tenant-alpha",
                subject="user-alpha",
            )
        assert exc_info.value.code == "AUDIT_CHECKSUM_MISMATCH"
    finally:
        service.close()


async def test_ses2_circuit_breaker_and_offline_fallback_under_500ms() -> None:
    now = [1000.0]

    def always_fail() -> Exception:
        return RuntimeError("Ghost Downloader 3 R28 pool unreachable")

    service, _, _ = _build_service(
        failure_injector=always_fail,
        clock=lambda: now[0],
    )
    try:
        req1 = ProxyMeshQueryRequest.from_dict(
            _sample_request_dict(),
            tenant_id="tenant-alpha",
            correlation_id="corr-fallback-1",
        )
        t0 = time.perf_counter()
        res1 = await service.execute_shaping_query(
            req1, idempotency_key="fb-1", subject="user-alpha"
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert elapsed_ms < 500.0
        assert res1.degraded_fallback_used is True
        assert res1.record.status == JobStatus.DEGRADED_FALLBACK
        assert res1.error_envelope is not None
        env = res1.error_envelope.to_dict()
        assert env["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
        assert env["retryable"] is True
        assert env["degraded_fallback_used"] is True
        assert env["correlation_id"] == "corr-fallback-1"
        assert res1.items[0].node_id == "r28-offline-fallback-01"

        # 3 retries failed -> 3 failures; trigger second call to push failures to 5 & OPEN circuit
        res2 = await service.execute_shaping_query(
            req1, idempotency_key="fb-2", subject="user-alpha"
        )
        assert res2.degraded_fallback_used is True
        assert service.circuit_breaker.state == CircuitState.OPEN

        # Third call short-circuits immediately while circuit is OPEN
        t1 = time.perf_counter()
        res3 = await service.execute_shaping_query(
            req1, idempotency_key="fb-3", subject="user-alpha"
        )
        short_circuit_ms = (time.perf_counter() - t1) * 1000.0
        assert short_circuit_ms < 100.0
        assert res3.error_envelope is not None
        assert dict(res3.error_envelope.details)["circuit_open"] is True

        # Advance clock past 30s -> circuit transitions to HALF_OPEN
        now[0] += 31.0
        assert service.circuit_breaker.state == CircuitState.HALF_OPEN
    finally:
        service.close()


# ---------------------------------------------------------------------------
# [SES-1] RBAC/ReBAC 60s ZedToken Read Cache & Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_ses1_rbac_zedtoken_cache_and_fail_closed_writes() -> None:
    now = [500.0]
    rbac = LocalRBACEvaluator(
        grants=(
            ("alice", "tenant-alpha", "proxy:read"),
            ("alice", "tenant-alpha", "proxy:shape"),
        ),
        cache_ttl_seconds=60.0,
        clock=lambda: now[0],
    )
    token = rbac.issue_zed_token("tenant-alpha")
    assert rbac.check_read("alice", "tenant-alpha", "proxy:read", zed_token=token) is True

    # Revoke permissions: cached read with same ZedToken remains valid within 60s
    rbac.revoke("alice", "tenant-alpha", "proxy:read")
    rbac.revoke("alice", "tenant-alpha", "proxy:shape")

    now[0] += 30.0
    assert rbac.check_read("alice", "tenant-alpha", "proxy:read", zed_token=token) is True

    # Write check is strictly fail-closed immediately!
    assert rbac.check_write("alice", "tenant-alpha", "proxy:shape") is False
    with pytest.raises(AuthorizationError):
        rbac.require_write("alice", "tenant-alpha", "proxy:shape")

    # After 60s TTL expires, read cache invalidates and reflects revocation
    now[0] += 31.0
    assert rbac.check_read("alice", "tenant-alpha", "proxy:read", zed_token=token) is False


# ---------------------------------------------------------------------------
# [SES-3] OTel 1000-Event Ring Buffer & Static Local Feature Flags
# ---------------------------------------------------------------------------


def test_ses3_otel_ring_buffer_and_feature_flags() -> None:
    emitter = OTelSpanEmitter(max_events=1000)
    for idx in range(1050):
        emitter.emit(
            OTelSpan(
                trace_id=f"tr-{idx}",
                span_id=f"sp-{idx}",
                name="test.span",
                tenant_id="tenant-alpha",
                correlation_id=f"c-{idx}",
                start_ns=idx,
                end_ns=idx + 10,
                duration_ms=0.01,
                status="OK",
                attributes=(("seq", idx),),
            )
        )
    assert len(emitter) == 1000
    snap = emitter.snapshot()
    assert snap[0].trace_id == "tr-50"
    assert snap[-1].trace_id == "tr-1049"

    flags = LocalFeatureFlagStore({"r28_rrf_fusion_enabled": False})
    assert flags.is_enabled("r28_rrf_fusion_enabled") is False
    assert flags.is_enabled("r28_spill_to_disk_enabled") is True
    assert flags.is_enabled("unknown_flag", default=False) is False


# ---------------------------------------------------------------------------
# SLA: P95 Complex Query Latency < 120ms
# ---------------------------------------------------------------------------


async def test_sla_p95_complex_query_under_120ms() -> None:
    nodes = _make_sample_nodes(250)
    service, _, _ = _build_service(nodes=nodes)
    try:
        latencies_ms: list[float] = []
        for idx in range(25):
            req = ProxyMeshQueryRequest.from_dict(
                _sample_request_dict(
                    policy={
                        "bytes_per_sec": 5_000_000,
                        "burst_bytes": 10_000_000,
                        "max_latency_ms": 500.0,
                        "min_bandwidth_bps": 10_000_000,
                        "min_reliability": 0.70,
                        "required_region": "us-east",
                    },
                    limit=20,
                ),
                tenant_id="tenant-alpha",
            )
            t0 = time.perf_counter()
            res = await service.execute_shaping_query(
                req, idempotency_key=f"sla-{idx}", subject="user-alpha"
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            assert res.http_status == 201

        latencies_ms.sort()
        p95_index = min(len(latencies_ms) - 1, math.ceil(0.95 * len(latencies_ms)) - 1)
        assert latencies_ms[p95_index] < 120.0
    finally:
        service.close()


# ---------------------------------------------------------------------------
# OWN-18 CloudEvent Contract Schema Verification
# ---------------------------------------------------------------------------


async def test_own18_cloudevent_contract_conformance() -> None:
    schema_path = (
        Path(__file__).resolve().parent.parent
        / "contracts"
        / "own-18"
        / "com.aether.r13.bandwidth_shaping_proxy_mesh_r28.v1.schema.json"
    )
    contract = json.loads(schema_path.read_text(encoding="utf-8"))
    assert contract["x-canonical-owner"] == "R13"
    assert contract["x-contract-owner"] == "OWN-18"
    assert contract["x-frozen-cycle"] == "Q2-27"
    assert contract["x-entity-isolation"] == "P8"
    assert "contracts.download.rpc.v1" in contract["x-contract-refs"]
    assert "contracts.email.extract.v1" in contract["x-contract-refs"]

    service, _, _ = _build_service()
    try:
        req = ProxyMeshQueryRequest.from_dict(_sample_request_dict(), tenant_id="tenant-alpha")
        res = await service.execute_shaping_query(
            req, idempotency_key="ce-001", subject="user-alpha"
        )
        ce = res.cloudevent
        for key in contract["required"]:
            assert key in ce
        assert ce["specversion"] == "1.0"
        assert ce["source"] == ENDPOINT_PATH
        assert ce["type"] == CLOUDEVENT_TYPE
        assert ce["dataschema"] == CLOUDEVENT_DATASCHEMA
        assert ce["datacontenttype"] == "application/json"

        data_required = contract["properties"]["data"]["required"]
        for key in data_required:
            assert key in ce["data"]
        assert ce["data"]["schema_version"] == SCHEMA_VERSION
        assert len(ce["data"]["audit_checksum"]) == 64
    finally:
        service.close()


# ---------------------------------------------------------------------------
# End-to-End HTTP REST Cursor API + Async SSE Streaming via aiohttp
# ---------------------------------------------------------------------------


async def test_http_rest_cursor_api_and_sse_streaming() -> None:
    service, _, rbac = _build_service()
    app = create_bandwidth_mesh_app(service)
    try:
        async with TestClient(TestServer(app)) as client:
            headers = {
                "X-Tenant-Id": "tenant-alpha",
                "X-Subject-Id": "user-alpha",
                "Idempotency-Key": "http-idem-1",
                "X-Correlation-Id": "http-corr-1",
            }
            # 1) POST create -> 201
            resp1 = await client.post(
                ENDPOINT_PATH,
                headers=headers,
                json=_sample_request_dict(),
            )
            assert resp1.status == 201
            body1 = await resp1.json()
            record_id = body1["record"]["id"]
            assert body1["idempotent_replay"] is False
            assert body1["cloudevent"]["type"] == CLOUDEVENT_TYPE

            # 2) POST replay -> 200
            resp2 = await client.post(
                ENDPOINT_PATH,
                headers=headers,
                json=_sample_request_dict(),
            )
            assert resp2.status == 200
            body2 = await resp2.json()
            assert body2["idempotent_replay"] is True
            assert body2["record"]["id"] == record_id

            # 3) POST SSRF blocked -> 400
            resp_ssrf = await client.post(
                ENDPOINT_PATH,
                headers={**headers, "Idempotency-Key": "http-ssrf-1"},
                json=_sample_request_dict(target_url="http://169.254.169.254/latest/meta-data/"),
            )
            assert resp_ssrf.status == 400
            ssrf_err = await resp_ssrf.json()
            assert ssrf_err["error"]["code"] == "SSRF_BLOCKED"

            # 4) GET record with ZedToken -> 200; cross-tenant GET -> 404
            zed_token = rbac.issue_zed_token("tenant-alpha")
            resp_get = await client.get(
                f"{ENDPOINT_PATH}/{record_id}",
                headers={
                    "X-Tenant-Id": "tenant-alpha",
                    "X-Subject-Id": "user-alpha",
                    "X-Zed-Token": zed_token,
                },
            )
            assert resp_get.status == 200

            resp_idor = await client.get(
                f"{ENDPOINT_PATH}/{record_id}",
                headers={
                    "X-Tenant-Id": "tenant-beta",
                    "X-Subject-Id": "user-beta",
                },
            )
            assert resp_idor.status == 404

            # 5) Create second record and test GET cursor-paginated list
            resp3 = await client.post(
                ENDPOINT_PATH,
                headers={**headers, "Idempotency-Key": "http-idem-2"},
                json=_sample_request_dict(target_url="https://cdn.example.com/videos/second.mp4"),
            )
            assert resp3.status == 201

            list_p1 = await client.get(
                f"{ENDPOINT_PATH}?limit=1",
                headers={"X-Tenant-Id": "tenant-alpha", "X-Subject-Id": "user-alpha"},
            )
            assert list_p1.status == 200
            p1_data = await list_p1.json()
            assert len(p1_data["items"]) == 1
            assert p1_data["has_more"] is True
            assert p1_data["next_cursor"] is not None

            list_p2 = await client.get(
                f"{ENDPOINT_PATH}?limit=1&cursor={p1_data['next_cursor']}",
                headers={"X-Tenant-Id": "tenant-alpha", "X-Subject-Id": "user-alpha"},
            )
            assert list_p2.status == 200
            p2_data = await list_p2.json()
            assert len(p2_data["items"]) == 1
            assert p2_data["items"][0]["id"] != p1_data["items"][0]["id"]

            # 6) Async SSE streaming via /stream
            sse_resp = await client.post(
                f"{ENDPOINT_PATH}/stream",
                headers={**headers, "Idempotency-Key": "http-sse-1"},
                json=_sample_request_dict(target_url="https://cdn.example.com/videos/stream.mp4"),
            )
            assert sse_resp.status == 200
            assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
            raw_sse = await sse_resp.text()
            events = [block for block in raw_sse.strip().split("\n\n") if block.strip()]
            assert len(events) == 4
            assert "event: accepted" in events[0]
            assert "event: plan_ready" in events[1]
            assert "event: shaper_allocated" in events[2]
            assert "event: completed" in events[3]

            # Verify OTel ring buffer recorded spans
            assert len(service.otel) >= 4
    finally:
        service.close()
