"""Comprehensive tests for R13-F17 Postgres/Object-Store Partitioning & Backup."""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from db.storage import (
    API_BASE_PATH,
    APP_SERVICE_KEY,
    CATALOG_TABLE,
    CLOUD_EVENT_TYPE,
    CONTRACT_TIER,
    FEATURE_ID,
    OWNER_REPO,
    OWNERSHIP_MODE,
    AuthContext,
    AuthorizationEngine,
    AuthorizationError,
    CircuitBreaker,
    FeatureFlags,
    HttpObjectStoreClient,
    IdempotencyConflictError,
    LocalBackupStore,
    OtelSpanRingBuffer,
    PartitionCatalogStore,
    PostgresObjectStorePartitioningBackupService,
    ProviderUnavailableError,
    RecordNotFoundError,
    SnapshotIntegrityError,
    SSRFValidationError,
    TenantHashTimeRangePartitionRouter,
    create_app,
    validate_remote_endpoint,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "core-unique"
    / "com.aether.r13.postgres_object_store_partitioning_backup.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Deterministic Test Doubles (injected via explicit DI)
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeRemoteObjectStoreClient:
    """In-memory RemoteObjectStoreClient for deterministic retry/circuit tests."""

    def __init__(
        self,
        *,
        fail_with_status: int | None = None,
        fail_times: int | None = None,
        retryable: bool = True,
    ) -> None:
        self.fail_with_status = fail_with_status
        self.fail_times = fail_times
        self.retryable = retryable
        self.put_chunk_calls = 0
        self.put_manifest_calls = 0
        self.stored: dict[str, bytes] = {}
        self.closed = False

    def _maybe_fail(self) -> None:
        if self.fail_with_status is None:
            return
        if self.fail_times is None or self.put_chunk_calls <= self.fail_times:
            raise ProviderUnavailableError(
                f"Simulated remote HTTP {self.fail_with_status}",
                status_code=self.fail_with_status,
                retryable=self.retryable,
            )

    async def put_chunk(
        self, endpoint: str, object_key: str, data: bytes, sha256_hex: str
    ) -> None:
        self.put_chunk_calls += 1
        self._maybe_fail()
        self.stored[object_key] = data

    async def put_manifest(
        self, endpoint: str, object_key: str, manifest_bytes: bytes, sha256_hex: str
    ) -> None:
        self.put_manifest_calls += 1
        self._maybe_fail()
        self.stored[object_key] = manifest_bytes

    async def get_chunk(self, endpoint: str, object_key: str) -> bytes:
        return self.stored[object_key]

    async def close(self) -> None:
        self.closed = True


def _headers(
    *,
    tenant_id: str = "tenant-alpha",
    principal_id: str = "user-1",
    roles: str = "admin",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": tenant_id,
        "X-Principal-Id": principal_id,
        "X-Roles": roles,
    }
    if idempotency_key is not None:
        hdrs["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        hdrs["X-Zed-Token"] = zed_token
    if correlation_id is not None:
        hdrs["X-Correlation-Id"] = correlation_id
    return hdrs


def _make_service(
    tmp_path: Path,
    *,
    remote_client: Any = None,
    circuit_breaker: CircuitBreaker | None = None,
    auth_engine: AuthorizationEngine | None = None,
    otel_buffer: OtelSpanRingBuffer | None = None,
    feature_flags: FeatureFlags | None = None,
    chunk_size_bytes: int = 16,
    sleep_delays: list[float] | None = None,
) -> PostgresObjectStorePartitioningBackupService:
    async def _no_sleep(delay: float) -> None:
        if sleep_delays is not None:
            sleep_delays.append(delay)

    catalog = PartitionCatalogStore(tmp_path / "catalog.sqlite3")
    local_store = LocalBackupStore(tmp_path / "backups")
    return PostgresObjectStorePartitioningBackupService(
        catalog_store=catalog,
        local_store=local_store,
        remote_client=remote_client,
        circuit_breaker=circuit_breaker,
        auth_engine=auth_engine,
        otel_buffer=otel_buffer,
        feature_flags=feature_flags,
        chunk_size_bytes=chunk_size_bytes,
        sleep_fn=_no_sleep,
        jitter_fn=lambda lo, hi: (lo + hi) / 2.0,
    )


def _validate_event_against_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a CloudEvent dict against the Core-Unique JSON Schema rules."""
    assert set(schema["required"]).issubset(event.keys())
    if schema.get("additionalProperties") is False:
        assert set(event.keys()).issubset(schema["properties"].keys())

    for key, spec in schema["properties"].items():
        if key not in event:
            continue
        val = event[key]
        if "const" in spec:
            assert val == spec["const"], f"Field {key} expected {spec['const']}, got {val}"
        if key == "data":
            assert isinstance(val, dict)
            assert set(spec["required"]).issubset(val.keys())
            if spec.get("additionalProperties") is False:
                assert set(val.keys()).issubset(spec["properties"].keys())
            for dkey, dspec in spec["properties"].items():
                if dkey not in val:
                    continue
                dval = val[dkey]
                if "enum" in dspec:
                    assert dval in dspec["enum"]
                if "pattern" in dspec and dval is not None:
                    assert re.match(dspec["pattern"], str(dval)), (
                        f"data.{dkey}={dval!r} failed pattern {dspec['pattern']!r}"
                    )


# ---------------------------------------------------------------------------
# 1. Core-Unique Schema & SQLite Entity Verification
# ---------------------------------------------------------------------------


def test_core_unique_schema_contract_and_metadata() -> None:
    assert SCHEMA_PATH.exists(), f"Missing schema file: {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    assert schema["properties"]["type"]["const"] == CLOUD_EVENT_TYPE
    assert schema["properties"]["source"]["const"] == API_BASE_PATH
    assert schema["properties"]["contract_tier"]["const"] == CONTRACT_TIER
    assert schema["properties"]["ownership"]["const"] == OWNERSHIP_MODE
    assert schema["properties"]["owner_repo"]["const"] == OWNER_REPO
    assert schema["properties"]["feature_id"]["const"] == FEATURE_ID


def test_sqlite_catalog_schema_columns_and_unique_constraint(tmp_path: Path) -> None:
    db_file = tmp_path / "schema_check.sqlite3"
    with PartitionCatalogStore(db_file) as store:
        store.insert_record(
            record_id="rec-1",
            tenant_id="tenant-a",
            idempotency_key="idem-1",
            status="COMPLETED",
            payload={"k": "v"},
        )
        with pytest.raises(sqlite3.IntegrityError):
            store.insert_record(
                record_id="rec-2",
                tenant_id="tenant-a",
                idempotency_key="idem-1",
                status="COMPLETED",
                payload={"k": "v2"},
            )

    conn = sqlite3.connect(db_file)
    try:
        cols = [row[1] for row in conn.execute(f"PRAGMA table_info({CATALOG_TABLE});").fetchall()]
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


# ---------------------------------------------------------------------------
# 2. Tenant-Hash + Time-Range Partition Routing, Pruning & Postgres DDL
# ---------------------------------------------------------------------------


def test_partition_router_deterministic_routing_and_prefix() -> None:
    router = TenantHashTimeRangePartitionRouter(
        num_hash_buckets=16,
        base_table="media_downloads",
        object_store_bucket="svd-prod-backups",
    )
    dt = datetime(2026, 12, 18, 1, 13, 25, tzinfo=UTC)
    route_a = router.route("tenant-alpha", dt)
    route_b = router.route("tenant-alpha", "2026-12-05T10:00:00Z")
    route_c = router.route("tenant-alpha", "2026-12")

    assert route_a == route_b == route_c
    assert 0 <= route_a.hash_bucket < 16
    assert route_a.time_slice == "2026-12"
    assert route_a.range_start_iso == "2026-12-01T00:00:00Z"
    assert route_a.range_end_iso == "2027-01-01T00:00:00Z"
    assert route_a.object_store_prefix == (
        f"s3://svd-prod-backups/p{route_a.hash_bucket:02d}/2026-12/{route_a.tenant_hash}/"
    )
    assert route_a.partition_name == f"media_downloads_p{route_a.hash_bucket:02d}_2026_12"


def test_partition_pruning_and_postgres_ddl_generation() -> None:
    router = TenantHashTimeRangePartitionRouter(num_hash_buckets=16)
    pruned = router.prune_range("tenant-gamma", "2025-11", "2026-02")

    assert pruned.total_slices_scanned == 4
    assert pruned.skipped_buckets == 15
    assert [p.time_slice for p in pruned.pruned_partitions] == [
        "2025-11",
        "2025-12",
        "2026-01",
        "2026-02",
    ]
    assert all(p.hash_bucket == pruned.hash_bucket for p in pruned.pruned_partitions)

    ddl = router.generate_postgres_ddl(pruned.pruned_partitions)
    assert "PARTITION BY HASH (tenant_hash_bucket)" in ddl
    assert f"FOR VALUES WITH (MODULUS 16, REMAINDER {pruned.hash_bucket})" in ddl
    assert "PARTITION BY RANGE (created_at)" in ddl
    assert "FOR VALUES FROM ('2025-12-01T00:00:00Z') TO ('2026-01-01T00:00:00Z')" in ddl
    assert "CREATE INDEX IF NOT EXISTS" in ddl

    with pytest.raises(ValueError, match="end_time"):
        router.prune_range("tenant-gamma", "2026-03", "2026-01")


# ---------------------------------------------------------------------------
# 3. Checksummed Backup, Incremental Delta & Verified Restore / Tamper Rejection
# ---------------------------------------------------------------------------


async def test_incremental_delta_backup_and_verified_restore(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    service = _make_service(tmp_path, chunk_size_bytes=16)
    auth = AuthContext(principal_id="ops-1", tenant_id="tenant-alpha", roles=frozenset({"admin"}))
    try:
        payload_v1 = b"0123456789abcdef" + b"AAAAAAAAAAAAAAAA" + b"BBBBBBBBBBBBBBBB"
        rec1, man1, evt1, code1 = await service.create_backup(
            auth,
            idempotency_key="bk-v1",
            payload_bytes=payload_v1,
            timestamp="2026-12-10T00:00:00Z",
        )
        assert code1 == 201
        assert len(man1.chunks) == 3
        assert all(c.is_delta for c in man1.chunks)
        assert man1.delta_bytes == len(payload_v1)
        _validate_event_against_schema(evt1.to_dict(), schema)

        # Modify only middle chunk -> 2 chunks reused, 1 delta chunk uploaded
        payload_v2 = b"0123456789abcdef" + b"CCCCCCCCCCCCCCCC" + b"BBBBBBBBBBBBBBBB"
        rec2, man2, evt2, code2 = await service.create_backup(
            auth,
            idempotency_key="bk-v2",
            payload_bytes=payload_v2,
            timestamp="2026-12-11T00:00:00Z",
            parent_snapshot_id=man1.snapshot_id,
        )
        assert code2 == 201
        assert man2.parent_snapshot_id == man1.snapshot_id
        assert [c.is_delta for c in man2.chunks] == [False, True, False]
        assert man2.delta_bytes == 16
        assert man2.total_bytes == len(payload_v2)
        _validate_event_against_schema(evt2.to_dict(), schema)

        restored, restore_evt = service.restore_backup(auth, snapshot_id=man2.snapshot_id)
        assert restored.verified is True
        assert restored.restored_payload == payload_v2
        assert restored.verified_chunks == 3
        _validate_event_against_schema(restore_evt.to_dict(), schema)

        # Point-in-time restore at or before rec1.created_at
        pit_result, _ = service.restore_backup(auth, point_in_time=rec1.created_at)
        assert pit_result.snapshot_id == man1.snapshot_id
        assert pit_result.restored_payload == payload_v1
        assert rec2.id == man2.snapshot_id
    finally:
        await service.close()


async def test_restore_rejects_tampered_chunk_and_tampered_manifest(tmp_path: Path) -> None:
    service = _make_service(tmp_path, chunk_size_bytes=16)
    auth = AuthContext(principal_id="ops-1", tenant_id="tenant-alpha", roles=frozenset({"admin"}))
    try:
        payload = b"chunk-one-123456" + b"chunk-two-abcdef"
        rec, man, _, _ = await service.create_backup(
            auth,
            idempotency_key="tamper-test",
            payload_bytes=payload,
            timestamp="2026-12-12T00:00:00Z",
        )

        # Tamper with chunk 0 bytes on disk
        service.local_store.write_bytes(man.chunks[0].object_key, b"CORRUPTED-BYTES!")
        with pytest.raises(SnapshotIntegrityError, match="SHA-256 mismatch"):
            service.restore_backup(auth, snapshot_id=man.snapshot_id)

        # Restore chunk 0, then tamper with manifest JSON on disk
        service.local_store.write_bytes(man.chunks[0].object_key, b"chunk-one-123456")
        manifest_key = rec.payload["manifest_key"]
        tampered = man.to_dict()
        tampered["total_bytes"] = 999999
        service.local_store.write_bytes(manifest_key, json.dumps(tampered).encode("utf-8"))
        with pytest.raises(SnapshotIntegrityError, match="Manifest checksum mismatch"):
            service.restore_backup(auth, snapshot_id=man.snapshot_id)
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 4. Indexed Catalog Read SLA (<90ms P95)
# ---------------------------------------------------------------------------


def test_indexed_catalog_read_p95_under_90ms(tmp_path: Path) -> None:
    store = PartitionCatalogStore(tmp_path / "sla.sqlite3")
    try:
        for idx in range(250):
            tenant = f"tenant-{idx % 5}"
            store.insert_record(
                record_id=f"rec-{idx:04d}",
                tenant_id=tenant,
                idempotency_key=f"idem-{idx:04d}",
                status="COMPLETED" if idx % 2 == 0 else "DEGRADED_FALLBACK",
                payload={"idx": idx},
            )

        latencies_ms: list[float] = []
        for _ in range(40):
            start_ns = time.perf_counter_ns()
            rows = store.list_records("tenant-2", status="COMPLETED", limit=25, offset=0)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            latencies_ms.append(elapsed_ms)
            assert len(rows) == 25
            assert all(r.tenant_id == "tenant-2" for r in rows)

        latencies_ms.sort()
        p95_ms = latencies_ms[int(len(latencies_ms) * 0.95) - 1]
        assert p95_ms < 90.0, f"Indexed catalog read P95 {p95_ms:.2f}ms exceeded 90ms SLA"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 5. SSRF Validation [SES-1]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://s3.us-east-1.amazonaws.com/bucket",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://127.0.0.1/backups",
        "https://localhost/backups",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.42/internal",
        "https://192.168.1.10/private",
        "https://[::1]/loopback",
        "https://[::ffff:127.0.0.1]/mapped",
        "https://user:secret@s3.example.com/bucket",
        "https://service.corp.internal/backups",
    ],
)
def test_ssrf_blocks_disallowed_endpoints(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_remote_endpoint(bad_url)


def test_ssrf_allows_public_https_and_blocks_private_dns_resolution() -> None:
    ok_url = validate_remote_endpoint(
        "https://storage.googleapis.com/svd-backups",
        allowed_hosts=frozenset({"storage.googleapis.com"}),
        resolver=lambda _host: ["142.250.190.48"],
    )
    assert ok_url == "https://storage.googleapis.com/svd-backups"

    with pytest.raises(SSRFValidationError, match="resolved to blocked IP"):
        validate_remote_endpoint(
            "https://rebind.example.com/backups",
            resolver=lambda _host: ["169.254.169.254"],
        )

    with pytest.raises(SSRFValidationError, match="not in the allowlist"):
        validate_remote_endpoint(
            "https://untrusted.example.com/backups",
            allowed_hosts=frozenset({"storage.googleapis.com"}),
        )


# ---------------------------------------------------------------------------
# 6. Circuit Breaker, 3 Jittered Retries & <500ms Local Fallback [SES-2]
# ---------------------------------------------------------------------------


async def test_retries_circuit_breaker_and_sub_500ms_local_fallback(tmp_path: Path) -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clock)
    remote = FakeRemoteObjectStoreClient(fail_with_status=503, retryable=True)
    sleep_delays: list[float] = []
    service = _make_service(
        tmp_path,
        remote_client=remote,
        circuit_breaker=breaker,
        sleep_delays=sleep_delays,
    )
    auth = AuthContext(principal_id="ops-1", tenant_id="tenant-alpha", roles=frozenset({"operator"}))
    try:
        # Call 1: 1 initial attempt + 3 jittered retries = 4 failures -> local fallback (<500ms)
        t0 = time.perf_counter()
        rec1, man1, evt1, status1 = await service.create_backup(
            auth,
            idempotency_key="cb-1",
            payload_bytes=b"fallback-data-01",
            remote_endpoint="https://s3.us-east-1.amazonaws.com/svd-backups",
            correlation_id="corr-cb-1",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert status1 == 201
        assert elapsed_ms < 500.0
        assert remote.put_chunk_calls == 4
        assert len(sleep_delays) == 3
        assert man1.degraded_fallback_used is True
        assert rec1.status == "DEGRADED_FALLBACK"
        assert evt1.data["operation"] == "backup.fallback_created"
        env1 = rec1.payload["error_envelope"]
        assert env1["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert env1["retryable"] is True
        assert env1["degraded_fallback_used"] is True
        assert env1["correlation_id"] == "corr-cb-1"
        assert breaker.state == "closed"

        # Call 2: 5th failure trips circuit breaker to OPEN immediately
        rec2, man2, _, _ = await service.create_backup(
            auth,
            idempotency_key="cb-2",
            payload_bytes=b"fallback-data-02",
            remote_endpoint="https://s3.us-east-1.amazonaws.com/svd-backups",
            correlation_id="corr-cb-2",
        )
        assert breaker.state == "open"
        assert man2.degraded_fallback_used is True
        assert rec2.status == "DEGRADED_FALLBACK"

        # Call 3 while OPEN: zero remote calls, instant local fallback
        calls_before = remote.put_chunk_calls
        t_open = time.perf_counter()
        rec3, man3, _, _ = await service.create_backup(
            auth,
            idempotency_key="cb-3",
            payload_bytes=b"fallback-data-03",
            remote_endpoint="https://s3.us-east-1.amazonaws.com/svd-backups",
            correlation_id="corr-cb-3",
        )
        assert (time.perf_counter() - t_open) * 1000.0 < 500.0
        assert remote.put_chunk_calls == calls_before
        assert rec3.payload["error_envelope"]["details"]["reason"] == "circuit_breaker_open"
        assert man3.degraded_fallback_used is True

        # Advance 30s -> half_open -> remote recovers -> circuit closes
        clock.advance(30.0)
        assert breaker.state == "half_open"
        remote.fail_with_status = None
        rec4, man4, _, _ = await service.create_backup(
            auth,
            idempotency_key="cb-4",
            payload_bytes=b"recovered-data-4",
            remote_endpoint="https://s3.us-east-1.amazonaws.com/svd-backups",
        )
        assert breaker.state == "closed"
        assert man4.degraded_fallback_used is False
        assert man4.storage_backend == "remote_object_store"
        assert rec4.status == "COMPLETED"
    finally:
        await service.close()


async def test_provider_unavailable_raises_when_fallback_disabled(tmp_path: Path) -> None:
    remote = FakeRemoteObjectStoreClient(fail_with_status=429, retryable=True)
    flags = FeatureFlags(enable_local_fallback=False)
    service = _make_service(tmp_path, remote_client=remote, feature_flags=flags)
    auth = AuthContext(principal_id="ops-1", tenant_id="tenant-alpha", roles=frozenset({"operator"}))
    try:
        with pytest.raises(ProviderUnavailableError) as exc_info:
            await service.create_backup(
                auth,
                idempotency_key="no-fb-1",
                payload_bytes=b"payload",
                remote_endpoint="https://s3.us-east-1.amazonaws.com/svd-backups",
                correlation_id="corr-nofb",
            )
        assert exc_info.value.envelope is not None
        assert exc_info.value.envelope.code == "CORE_PROVIDER_UNAVAILABLE"
        assert exc_info.value.envelope.degraded_fallback_used is False
        assert exc_info.value.envelope.correlation_id == "corr-nofb"
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 7. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    clock = FakeClock()
    engine = AuthorizationEngine(zedtoken_ttl_seconds=60.0, clock=clock)

    viewer = AuthContext(
        principal_id="viewer-1",
        tenant_id="tenant-a",
        roles=frozenset({"viewer"}),
        zed_token="zt-123",
    )
    # First read evaluates policy; second within 60s hits cache
    engine.authorize(viewer, "partition:read", target_tenant_id="tenant-a")
    engine.authorize(viewer, "partition:read", target_tenant_id="tenant-a")
    assert engine.policy_evaluations == 1
    assert engine.cache_hits == 1

    # After 60s TTL, cache expires and re-evaluates
    clock.advance(60.1)
    engine.authorize(viewer, "partition:read", target_tenant_id="tenant-a")
    assert engine.policy_evaluations == 2

    # Viewer cannot perform writes
    with pytest.raises(AuthorizationError):
        engine.authorize(viewer, "backup:create", target_tenant_id="tenant-a")

    # Writes NEVER use ZedToken cache
    operator = AuthContext(
        principal_id="op-1",
        tenant_id="tenant-a",
        roles=frozenset({"operator"}),
        zed_token="zt-op",
    )
    engine.authorize(operator, "backup:create", target_tenant_id="tenant-a")
    engine.authorize(operator, "backup:create", target_tenant_id="tenant-a")
    assert engine.policy_evaluations == 5  # 2 viewer reads + 1 viewer write denial + 2 op writes

    # Operator cannot restore (requires admin/backup_admin)
    with pytest.raises(AuthorizationError):
        engine.authorize(operator, "backup:restore", target_tenant_id="tenant-a")

    # Cross-tenant target denied
    with pytest.raises(AuthorizationError):
        engine.authorize(operator, "partition:read", target_tenant_id="tenant-b")

    # Backend failure fails closed
    def _broken_backend(_auth: AuthContext, _perm: str) -> bool:
        raise RuntimeError("policy engine down")

    fail_closed_engine = AuthorizationEngine(policy_backend=_broken_backend)
    with pytest.raises(AuthorizationError, match="failed closed"):
        fail_closed_engine.authorize(operator, "backup:create", target_tenant_id="tenant-a")


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_and_records_errors() -> None:
    buf = OtelSpanRingBuffer(max_size=1000)
    for i in range(1050):
        with buf.trace_span(f"span-{i}", attributes={"index": i}):
            pass

    assert len(buf) == 1000
    snap = buf.snapshot()
    assert snap[0].name == "span-50"
    assert snap[-1].name == "span-1049"
    assert snap[-1].status == "OK"

    with pytest.raises(RuntimeError):
        with buf.trace_span("failing-span"):
            raise RuntimeError("boom")

    last = buf.snapshot()[-1]
    assert last.name == "failing-span"
    assert last.status == "ERROR"
    assert last.attributes["error.type"] == "RuntimeError"


# ---------------------------------------------------------------------------
# 9. End-to-End aiohttp REST + SSE API, Idempotency (201/200/409) & IDOR (404)
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_sse_idempotency_and_idor_flow(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    service = _make_service(tmp_path, chunk_size_bytes=16)
    app = create_app(service)
    assert app[APP_SERVICE_KEY] is service

    async with TestClient(TestServer(app)) as client:
        # 1. Health endpoint
        resp_health = await client.get(f"{API_BASE_PATH}/health")
        assert resp_health.status == 200
        health = await resp_health.json()
        assert health["feature_id"] == FEATURE_ID
        assert health["ownership"] == OWNERSHIP_MODE
        assert health["contract_tier"] == CONTRACT_TIER

        # 2. Partition route + DDL endpoint
        resp_route = await client.post(
            f"{API_BASE_PATH}/partitions/route",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer", zed_token="zt-1"),
            json={"start_time": "2026-10", "end_time": "2026-12", "include_ddl": True},
        )
        assert resp_route.status == 200
        route_data = await resp_route.json()
        assert route_data["mode"] == "range_prune"
        assert route_data["prune_result"]["total_slices_scanned"] == 3
        assert "PARTITION BY HASH" in route_data["postgres_ddl"]

        # 3. Create backup -> 201
        payload_b64 = base64.b64encode(b"supervideodownloader-backup-v1!!").decode("ascii")
        resp_create = await client.post(
            f"{API_BASE_PATH}/backups",
            headers=_headers(
                tenant_id="tenant-alpha",
                roles="operator",
                idempotency_key="req-001",
                correlation_id="corr-rest-1",
            ),
            json={"payload_base64": payload_b64, "timestamp": "2026-12-18T00:00:00Z"},
        )
        assert resp_create.status == 201
        created = await resp_create.json()
        snapshot_id = created["manifest"]["snapshot_id"]
        _validate_event_against_schema(created["cloudevent"], schema)

        # 4. Exact idempotency replay -> 200 with same snapshot_id
        resp_replay = await client.post(
            f"{API_BASE_PATH}/backups",
            headers=_headers(
                tenant_id="tenant-alpha",
                roles="operator",
                idempotency_key="req-001",
            ),
            json={"payload_base64": payload_b64, "timestamp": "2026-12-18T00:00:00Z"},
        )
        assert resp_replay.status == 200
        replayed = await resp_replay.json()
        assert replayed["manifest"]["snapshot_id"] == snapshot_id

        # 5. Idempotency key reused with different payload -> 409 Conflict
        resp_conflict = await client.post(
            f"{API_BASE_PATH}/backups",
            headers=_headers(
                tenant_id="tenant-alpha",
                roles="operator",
                idempotency_key="req-001",
            ),
            json={"payload_text": "different-payload", "timestamp": "2026-12-18T00:00:00Z"},
        )
        assert resp_conflict.status == 409

        # 6. SSRF endpoint blocked via REST -> 400
        resp_ssrf = await client.post(
            f"{API_BASE_PATH}/backups",
            headers=_headers(
                tenant_id="tenant-alpha",
                roles="operator",
                idempotency_key="req-ssrf",
            ),
            json={
                "payload_text": "test",
                "remote_endpoint": "http://169.254.169.254/latest/meta-data/",
            },
        )
        assert resp_ssrf.status == 400
        ssrf_err = await resp_ssrf.json()
        assert ssrf_err["code"] == "SSRF_BLOCKED"

        # 7. Catalog list & get for owner tenant -> 200
        resp_list = await client.get(
            f"{API_BASE_PATH}/catalog",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer", zed_token="zt-1"),
        )
        assert resp_list.status == 200
        listed = await resp_list.json()
        assert listed["count"] == 1

        resp_get = await client.get(
            f"{API_BASE_PATH}/catalog/{snapshot_id}",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert resp_get.status == 200

        # 8. Cross-tenant IDOR on catalog GET, restore POST, and SSE -> 404
        resp_idor_cat = await client.get(
            f"{API_BASE_PATH}/catalog/{snapshot_id}",
            headers=_headers(tenant_id="tenant-beta", roles="admin"),
        )
        assert resp_idor_cat.status == 404

        resp_idor_restore = await client.post(
            f"{API_BASE_PATH}/backups/{snapshot_id}/restore",
            headers=_headers(tenant_id="tenant-beta", roles="admin"),
        )
        assert resp_idor_restore.status == 404

        resp_idor_sse = await client.get(
            f"{API_BASE_PATH}/events/stream?snapshot_id={snapshot_id}",
            headers=_headers(tenant_id="tenant-beta", roles="admin"),
        )
        assert resp_idor_sse.status == 404

        # 9. RBAC fail-closed on restore for operator -> 403, admin -> 200
        resp_restore_403 = await client.post(
            f"{API_BASE_PATH}/backups/{snapshot_id}/restore",
            headers=_headers(tenant_id="tenant-alpha", roles="operator"),
        )
        assert resp_restore_403.status == 403

        resp_restore_200 = await client.post(
            f"{API_BASE_PATH}/backups/{snapshot_id}/restore",
            headers=_headers(tenant_id="tenant-alpha", roles="admin"),
        )
        assert resp_restore_200.status == 200
        restored_json = await resp_restore_200.json()
        assert restored_json["restore"]["verified"] is True
        assert restored_json["payload_base64"] == payload_b64
        _validate_event_against_schema(restored_json["cloudevent"], schema)

        # 10. SSE streaming for snapshot and for tenant catalog
        resp_sse = await client.get(
            f"{API_BASE_PATH}/events/stream?snapshot_id={snapshot_id}",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert resp_sse.status == 200
        assert resp_sse.headers["Content-Type"].startswith("text/event-stream")
        sse_body = await resp_sse.text()
        assert "event: progress" in sse_body
        assert "event: cloudevent" in sse_body
        assert "event: complete" in sse_body
        assert CLOUD_EVENT_TYPE in sse_body

        resp_sse_all = await client.get(
            f"{API_BASE_PATH}/events/stream",
            headers=_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert resp_sse_all.status == 200
        assert "event: complete" in await resp_sse_all.text()


async def test_http_object_store_client_ssrf_and_clean_close() -> None:
    client = HttpObjectStoreClient()
    try:
        with pytest.raises(SSRFValidationError):
            await client.put_chunk(
                "https://127.0.0.1/bucket",
                "s3://svd-backups/p00/2026-12/0123456789abcdef/snap/c0.bin",
                b"abc",
                "0" * 64,
            )
    finally:
        await client.close()


async def test_cross_tenant_parent_snapshot_blocked_with_404(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    auth_a = AuthContext(principal_id="u1", tenant_id="tenant-a", roles=frozenset({"admin"}))
    auth_b = AuthContext(principal_id="u2", tenant_id="tenant-b", roles=frozenset({"admin"}))
    try:
        _, man_a, _, _ = await service.create_backup(
            auth_a,
            idempotency_key="a-1",
            payload_bytes=b"tenant-a-secret-payload",
        )
        with pytest.raises(RecordNotFoundError):
            await service.create_backup(
                auth_b,
                idempotency_key="b-1",
                payload_bytes=b"tenant-b-payload",
                parent_snapshot_id=man_a.snapshot_id,
            )
    finally:
        await service.close()
