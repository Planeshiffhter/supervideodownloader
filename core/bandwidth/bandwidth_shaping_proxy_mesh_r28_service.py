from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import sqlite3
import tempfile
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from core.bandwidth.bandwidth_shaping_proxy_mesh_r28_schema import (
    DEFAULT_MEMORY_CEILING_BYTES,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    SQLITE_TABLE,
    AuditTamperError,
    AuthorizationError,
    BandwidthShapePolicy,
    BandwidthShapingRecord,
    IdempotencyConflictError,
    JobStatus,
    ProxyMeshQueryRequest,
    ProxyMeshQueryResult,
    ProxyNode,
    QueryPlan,
    QueryPlanStrategy,
    RankedProxyNode,
    SchemaValidationError,
    SSEProgressEvent,
    StructuredErrorEnvelope,
    TenantNotFoundError,
    build_cloudevent,
    compute_audit_checksum,
    decode_cursor,
    encode_cursor,
    utc_now_iso,
    verify_audit_checksum,
)

_ESTIMATED_BYTES_PER_CANDIDATE = 4096
_DEFAULT_SPILL_BATCH_SIZE = 128
_OFFLINE_FALLBACK_NODE = ProxyNode(
    node_id="r28-offline-fallback-01",
    proxy_url="https://fallback-edge.r28.aether.example:8443",
    region="global-offline",
    tenant_mask=0,
    region_mask=0,
    permission_mask=0,
    latency_ms=45.0,
    bandwidth_bps=1_048_576,
    reliability_score=0.95,
    healthy=True,
    pool_name="ghost-downloader-3-offline-fallback",
    metadata=(("mode", "deterministic-offline-fallback"),),
)


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class PoolUnavailableError(Exception):
    """Internal exception raised when R28 proxy mesh or Ghost Downloader 3 pools degrade."""

    def __init__(self, message: str, *, attempts: int = 0, circuit_open: bool = False) -> None:
        super().__init__(message)
        self.attempts = attempts
        self.circuit_open = circuit_open


class ProxyPoolProvider(Protocol):
    async def fetch_nodes(self, *, tenant_id: str, correlation_id: str) -> Sequence[ProxyNode]:
        """Fetch active proxy mesh nodes for the R28 / Ghost Downloader 3 pools."""


# ---------------------------------------------------------------------------
# [SES-3] Non-blocking OTel span emitter (1000-event ring buffer) & feature flags
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OTelSpan:
    trace_id: str
    span_id: str
    name: str
    tenant_id: str
    correlation_id: str
    start_ns: int
    end_ns: int
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, Any], ...]


class OTelSpanEmitter:
    """Non-blocking local OTel span emitter backed by a fixed 1000-event ring buffer."""

    def __init__(self, *, max_events: int = 1000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._max_events = max_events
        self._buffer: deque[OTelSpan] = deque(maxlen=max_events)

    @property
    def max_events(self) -> int:
        return self._max_events

    def emit(self, span: OTelSpan) -> None:
        try:
            self._buffer.append(span)
        except Exception:
            # Strictly non-blocking: telemetry must never disrupt production execution.
            return

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        tenant_id: str,
        correlation_id: str,
        attributes: Mapping[str, Any] | None = None,
    ):
        start_ns = time.monotonic_ns()
        status = "OK"
        attrs: dict[str, Any] = dict(attributes) if attributes else {}
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.monotonic_ns()
            span = OTelSpan(
                trace_id=uuid.uuid4().hex,
                span_id=uuid.uuid4().hex[:16],
                name=name,
                tenant_id=tenant_id,
                correlation_id=correlation_id,
                start_ns=start_ns,
                end_ns=end_ns,
                duration_ms=(end_ns - start_ns) / 1_000_000.0,
                status=status,
                attributes=tuple(sorted(attrs.items())),
            )
            self.emit(span)

    def snapshot(self) -> tuple[OTelSpan, ...]:
        return tuple(self._buffer)

    def __len__(self) -> int:
        return len(self._buffer)


class LocalFeatureFlagStore:
    """Static local immutable feature flag store ([SES-3])."""

    def __init__(self, flags: Mapping[str, bool] | None = None) -> None:
        defaults: dict[str, bool] = {
            "r28_rrf_fusion_enabled": True,
            "r28_bitmap_prefilter_enabled": True,
            "r28_spill_to_disk_enabled": True,
            "r28_offline_fallback_enabled": True,
            "r28_sse_streaming_enabled": True,
        }
        if flags:
            defaults.update({str(k): bool(v) for k, v in flags.items()})
        self._flags: dict[str, bool] = defaults

    def is_enabled(self, flag_name: str, *, default: bool = False) -> bool:
        return self._flags.get(flag_name, default)

    def all_flags(self) -> dict[str, bool]:
        return dict(self._flags)


# ---------------------------------------------------------------------------
# [SES-1] Standalone local RBAC/ReBAC evaluator with 60s ZedToken read cache
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    allowed: bool
    expires_at: float


class LocalRBACEvaluator:
    """Standalone RBAC/ReBAC evaluator with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        grants: Iterable[tuple[str, str, str]] = (),
        cache_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._grants: set[tuple[str, str, str]] = set(grants)
        self._cache_ttl = cache_ttl_seconds
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], _CacheEntry] = {}
        self._revisions: dict[str, int] = {}

    def grant(self, subject: str, tenant_id: str, permission: str) -> None:
        self._grants.add((subject, tenant_id, permission))
        self._revisions[tenant_id] = self._revisions.get(tenant_id, 0) + 1

    def revoke(self, subject: str, tenant_id: str, permission: str) -> None:
        self._grants.discard((subject, tenant_id, permission))
        self._revisions[tenant_id] = self._revisions.get(tenant_id, 0) + 1

    def issue_zed_token(self, tenant_id: str) -> str:
        rev = self._revisions.get(tenant_id, 0)
        return f"zt:v1:{tenant_id}:r{rev}"

    def _evaluate_live(self, subject: str, tenant_id: str, permission: str) -> bool:
        if not subject or not tenant_id or not permission:
            return False
        if (subject, tenant_id, permission) in self._grants:
            return True
        if (subject, tenant_id, "*") in self._grants:
            return True
        return False

    def check_read(
        self,
        subject: str,
        tenant_id: str,
        permission: str,
        *,
        zed_token: str | None = None,
    ) -> bool:
        now = self._clock()
        if zed_token:
            cache_key = (subject, tenant_id, permission, zed_token)
            cached = self._read_cache.get(cache_key)
            if cached is not None and now < cached.expires_at:
                return cached.allowed
            allowed = self._evaluate_live(subject, tenant_id, permission)
            self._read_cache[cache_key] = _CacheEntry(
                allowed=allowed,
                expires_at=now + self._cache_ttl,
            )
            return allowed
        return self._evaluate_live(subject, tenant_id, permission)

    def check_write(self, subject: str, tenant_id: str, permission: str) -> bool:
        """Fail-closed write authorization: never uses cached ZedToken decisions."""
        try:
            return self._evaluate_live(subject, tenant_id, permission)
        except Exception:
            return False

    def require_read(
        self,
        subject: str,
        tenant_id: str,
        permission: str,
        *,
        zed_token: str | None = None,
    ) -> None:
        if not self.check_read(subject, tenant_id, permission, zed_token=zed_token):
            raise AuthorizationError(
                f"Subject '{subject}' lacks read permission '{permission}' for tenant '{tenant_id}'"
            )

    def require_write(self, subject: str, tenant_id: str, permission: str) -> None:
        if not self.check_write(subject, tenant_id, permission):
            raise AuthorizationError(
                f"Subject '{subject}' lacks write permission '{permission}' for tenant '{tenant_id}'"
            )


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker & Resilient Proxy Mesh Pool
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """5-failure / 30s reset circuit breaker with injectable monotonic clock."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    @property
    def state(self) -> CircuitState:
        if self._opened_at is None:
            return CircuitState.CLOSED
        if (self._clock() - self._opened_at) >= self._recovery_timeout:
            return CircuitState.HALF_OPEN
        return CircuitState.OPEN

    def allow_request(self) -> bool:
        return self.state != CircuitState.OPEN

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._failure_threshold:
            self._opened_at = self._clock()


class InMemoryProxyPool:
    """Default local proxy pool provider backed by R28 and Ghost Downloader 3 node pools."""

    def __init__(
        self,
        nodes: Sequence[ProxyNode],
        *,
        failure_injector: Callable[[], Exception | None] | None = None,
    ) -> None:
        self._nodes: tuple[ProxyNode, ...] = tuple(nodes)
        self._failure_injector = failure_injector

    async def fetch_nodes(self, *, tenant_id: str, correlation_id: str) -> Sequence[ProxyNode]:
        if self._failure_injector is not None:
            err = self._failure_injector()
            if err is not None:
                raise err
        return self._nodes


# ---------------------------------------------------------------------------
# R22 Pre-Filter Bitmap Intersection, Cost-Based Planner, RRF & Spill-to-Disk
# ---------------------------------------------------------------------------


class R22BitmapIndex:
    """R22 pre-filter bitmap index using Python arbitrary-precision int bitmasks."""

    def __init__(
        self,
        nodes: Sequence[ProxyNode],
        *,
        tenant_bits: Mapping[str, int],
        region_bits: Mapping[str, int],
        permission_bits: Mapping[str, int],
    ) -> None:
        self._nodes: tuple[ProxyNode, ...] = tuple(nodes)
        self._tenant_node_masks: dict[str, int] = {t: 0 for t in tenant_bits}
        self._region_node_masks: dict[str, int] = {r: 0 for r in region_bits}
        self._permission_node_masks: dict[str, int] = {p: 0 for p in permission_bits}
        self._healthy_mask: int = 0
        self._all_mask: int = 0

        for idx, node in enumerate(self._nodes):
            bit = 1 << idx
            self._all_mask |= bit
            if node.healthy:
                self._healthy_mask |= bit
            for tenant_id, t_bit in tenant_bits.items():
                if node.tenant_mask & t_bit:
                    self._tenant_node_masks[tenant_id] |= bit
            for region, r_bit in region_bits.items():
                if node.region_mask & r_bit:
                    self._region_node_masks[region] |= bit
            for perm, p_bit in permission_bits.items():
                if node.permission_mask & p_bit:
                    self._permission_node_masks[perm] |= bit

    @property
    def total_nodes(self) -> int:
        return len(self._nodes)

    def intersect(
        self,
        *,
        tenant_id: str,
        region: str | None = None,
        permissions: Sequence[str] = (),
        require_healthy: bool = True,
    ) -> int:
        mask = self._tenant_node_masks.get(tenant_id, 0)
        if require_healthy:
            mask &= self._healthy_mask
        if region is not None:
            mask &= self._region_node_masks.get(region, 0)
        for perm in permissions:
            mask &= self._permission_node_masks.get(perm, 0)
        return mask

    def select_nodes(self, bitmask: int) -> list[ProxyNode]:
        selected: list[ProxyNode] = []
        remaining = bitmask
        while remaining:
            lsb = remaining & -remaining
            idx = lsb.bit_length() - 1
            selected.append(self._nodes[idx])
            remaining ^= lsb
        return selected


class CostBasedPlanner:
    """Cost-based query planner with predicate pushdown and 512MB spill-to-disk planning."""

    def __init__(self, *, memory_ceiling_bytes: int = DEFAULT_MEMORY_CEILING_BYTES) -> None:
        if memory_ceiling_bytes <= 0:
            raise ValueError("memory_ceiling_bytes must be > 0")
        self._memory_ceiling_bytes = memory_ceiling_bytes

    @property
    def memory_ceiling_bytes(self) -> int:
        return self._memory_ceiling_bytes

    def plan(
        self,
        *,
        request: ProxyMeshQueryRequest,
        total_nodes: int,
        bitmap_candidates: int,
        spill_enabled: bool = True,
    ) -> QueryPlan:
        pushed: list[str] = [f"tenant_id={request.tenant_id}", "healthy=true"]
        if request.policy.required_region:
            pushed.append(f"region={request.policy.required_region}")
        if request.required_permissions:
            pushed.append(f"permissions={','.join(request.required_permissions)}")
        if request.policy.max_latency_ms is not None:
            pushed.append(f"latency_ms<={request.policy.max_latency_ms}")
        if request.policy.min_bandwidth_bps is not None:
            pushed.append(f"bandwidth_bps>={request.policy.min_bandwidth_bps}")
        if request.policy.min_reliability is not None:
            pushed.append(f"reliability_score>={request.policy.min_reliability}")

        estimated_mem = (
            bitmap_candidates * _ESTIMATED_BYTES_PER_CANDIDATE + request.simulate_memory_bytes
        )
        spill_to_disk = spill_enabled and (estimated_mem > self._memory_ceiling_bytes)

        if spill_to_disk:
            strategy = QueryPlanStrategy.SPILL_PAGED_SCAN
            # Disk spill incurs modest I/O overhead but enforces hard RAM ceiling
            estimated_cost = 15.0 + bitmap_candidates * 0.25
        elif total_nodes > 0 and bitmap_candidates <= int(total_nodes * 0.6):
            strategy = QueryPlanStrategy.BITMAP_PREFILTER_INDEX_SCAN
            estimated_cost = 1.0 + bitmap_candidates * 0.05
        else:
            strategy = QueryPlanStrategy.PREDICATE_PUSHDOWN_SCAN
            estimated_cost = 2.5 + bitmap_candidates * 0.08

        return QueryPlan(
            strategy=strategy,
            estimated_cost=estimated_cost,
            pushed_predicates=tuple(pushed),
            bitmap_candidates=bitmap_candidates,
            total_nodes=total_nodes,
            estimated_memory_bytes=estimated_mem,
            memory_ceiling_bytes=self._memory_ceiling_bytes,
            spill_to_disk=spill_to_disk,
        )

    @staticmethod
    def apply_pushed_predicates(
        candidates: Sequence[ProxyNode],
        policy: BandwidthShapePolicy,
    ) -> list[ProxyNode]:
        result: list[ProxyNode] = []
        for node in candidates:
            if policy.max_latency_ms is not None and node.latency_ms > policy.max_latency_ms:
                continue
            if policy.min_bandwidth_bps is not None and node.bandwidth_bps < policy.min_bandwidth_bps:
                continue
            if policy.min_reliability is not None and node.reliability_score < policy.min_reliability:
                continue
            if policy.required_region is not None and node.region != policy.required_region:
                continue
            result.append(node)
        return result


class ReciprocalRankFusion:
    """Reciprocal Rank Fusion (1 / (k + rank)) across latency, bandwidth, and reliability."""

    @staticmethod
    def fuse(nodes: Sequence[ProxyNode], *, k: int = 60) -> list[RankedProxyNode]:
        if not nodes:
            return []

        by_latency = sorted(nodes, key=lambda n: (n.latency_ms, n.node_id))
        by_bandwidth = sorted(nodes, key=lambda n: (-n.bandwidth_bps, n.node_id))
        by_reliability = sorted(nodes, key=lambda n: (-n.reliability_score, n.node_id))

        lat_ranks = {n.node_id: idx + 1 for idx, n in enumerate(by_latency)}
        bw_ranks = {n.node_id: idx + 1 for idx, n in enumerate(by_bandwidth)}
        rel_ranks = {n.node_id: idx + 1 for idx, n in enumerate(by_reliability)}

        ranked: list[RankedProxyNode] = []
        for node in nodes:
            lr = lat_ranks[node.node_id]
            br = bw_ranks[node.node_id]
            rr = rel_ranks[node.node_id]
            score = (1.0 / (k + lr)) + (1.0 / (k + br)) + (1.0 / (k + rr))
            ranked.append(
                RankedProxyNode(
                    node_id=node.node_id,
                    proxy_url=node.proxy_url,
                    region=node.region,
                    pool_name=node.pool_name,
                    latency_ms=node.latency_ms,
                    bandwidth_bps=node.bandwidth_bps,
                    reliability_score=node.reliability_score,
                    rrf_score=score,
                    latency_rank=lr,
                    bandwidth_rank=br,
                    reliability_rank=rr,
                )
            )

        ranked.sort(key=lambda r: (-r.rrf_score, r.latency_ms, r.node_id))
        return ranked


class SpillToDiskPager:
    """Deterministic temporary SQLite spill-to-disk pager enforcing memory ceilings."""

    def __init__(self, *, spill_dir: Path | None = None) -> None:
        self._spill_dir = str(spill_dir) if spill_dir is not None else tempfile.gettempdir()
        self._spill_count = 0
        self._active_files: set[str] = set()

    @property
    def spill_count(self) -> int:
        return self._spill_count

    @property
    def active_spill_files(self) -> frozenset[str]:
        return frozenset(self._active_files)

    def paginate(
        self,
        ranked_nodes: Sequence[RankedProxyNode],
        *,
        offset: int,
        limit: int,
    ) -> tuple[list[RankedProxyNode], int]:
        fd, spill_path = tempfile.mkstemp(
            prefix="r13_f06_spill_",
            suffix=".sqlite3",
            dir=self._spill_dir,
        )
        os.close(fd)
        self._active_files.add(spill_path)
        self._spill_count += 1
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(spill_path)
            conn.execute(
                """
                CREATE TABLE spill_ranked (
                    rank_pos INTEGER PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    proxy_url TEXT NOT NULL,
                    region TEXT NOT NULL,
                    pool_name TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    bandwidth_bps INTEGER NOT NULL,
                    reliability_score REAL NOT NULL,
                    rrf_score REAL NOT NULL,
                    latency_rank INTEGER NOT NULL,
                    bandwidth_rank INTEGER NOT NULL,
                    reliability_rank INTEGER NOT NULL
                )
                """
            )
            batch: list[tuple[Any, ...]] = []
            for pos, item in enumerate(ranked_nodes):
                batch.append(
                    (
                        pos,
                        item.node_id,
                        item.proxy_url,
                        item.region,
                        item.pool_name,
                        item.latency_ms,
                        item.bandwidth_bps,
                        item.reliability_score,
                        item.rrf_score,
                        item.latency_rank,
                        item.bandwidth_rank,
                        item.reliability_rank,
                    )
                )
                if len(batch) >= _DEFAULT_SPILL_BATCH_SIZE:
                    conn.executemany(
                        "INSERT INTO spill_ranked VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        batch,
                    )
                    batch.clear()
            if batch:
                conn.executemany(
                    "INSERT INTO spill_ranked VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    batch,
                )
            conn.commit()

            total = conn.execute("SELECT COUNT(*) FROM spill_ranked").fetchone()[0]
            rows = conn.execute(
                """
                SELECT node_id, proxy_url, region, pool_name, latency_ms, bandwidth_bps,
                       reliability_score, rrf_score, latency_rank, bandwidth_rank, reliability_rank
                FROM spill_ranked
                ORDER BY rank_pos ASC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

            page = [
                RankedProxyNode(
                    node_id=row[0],
                    proxy_url=row[1],
                    region=row[2],
                    pool_name=row[3],
                    latency_ms=row[4],
                    bandwidth_bps=row[5],
                    reliability_score=row[6],
                    rrf_score=row[7],
                    latency_rank=row[8],
                    bandwidth_rank=row[9],
                    reliability_rank=row[10],
                )
                for row in rows
            ]
            return page, int(total)
        finally:
            if conn is not None:
                conn.close()
            for suffix in ("", "-wal", "-shm", "-journal"):
                Path(f"{spill_path}{suffix}").unlink(missing_ok=True)
            self._active_files.discard(spill_path)


# ---------------------------------------------------------------------------
# Token-Bucket Bandwidth Shaper
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _BucketState:
    tokens: float
    last_refill: float
    bytes_per_sec: int
    burst_bytes: int


class TokenBucketShaper:
    """Tenant-isolated token-bucket bandwidth shaper (bytes_per_sec + burst cap)."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._buckets: dict[str, _BucketState] = {}

    def consume(
        self,
        *,
        tenant_id: str,
        requested_bytes: int,
        policy: BandwidthShapePolicy,
    ) -> tuple[int, float]:
        if requested_bytes <= 0:
            return 0, 0.0
        now = self._clock()
        bucket = self._buckets.get(tenant_id)
        if bucket is None:
            bucket = _BucketState(
                tokens=float(policy.burst_bytes),
                last_refill=now,
                bytes_per_sec=policy.bytes_per_sec,
                burst_bytes=policy.burst_bytes,
            )
            self._buckets[tenant_id] = bucket
        else:
            elapsed = max(0.0, now - bucket.last_refill)
            bucket.bytes_per_sec = policy.bytes_per_sec
            bucket.burst_bytes = policy.burst_bytes
            bucket.tokens = min(
                float(policy.burst_bytes),
                bucket.tokens + elapsed * policy.bytes_per_sec,
            )
            bucket.last_refill = now

        capped_request = min(requested_bytes, policy.burst_bytes)
        if bucket.tokens >= capped_request:
            bucket.tokens -= capped_request
            return capped_request, 0.0

        granted = int(bucket.tokens)
        shortfall = capped_request - granted
        bucket.tokens -= granted
        wait_ms = (shortfall / policy.bytes_per_sec) * 1000.0
        return granted, wait_ms

    def available_tokens(self, tenant_id: str) -> float:
        bucket = self._buckets.get(tenant_id)
        if bucket is None:
            return 0.0
        elapsed = max(0.0, self._clock() - bucket.last_refill)
        return min(float(bucket.burst_bytes), bucket.tokens + elapsed * bucket.bytes_per_sec)


# ---------------------------------------------------------------------------
# SQLite State Repository (supervideodownloader_core_f06_state_f06)
# ---------------------------------------------------------------------------


class SQLiteStateRepository:
    """Tenant-isolated SQLite persistence with UNIQUE(tenant_id, idempotency_key) and SHA-256 chain."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_created
                ON {SQLITE_TABLE} (tenant_id, created_at DESC, id DESC)
                """
            )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> BandwidthShapingRecord:
        return BandwidthShapingRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=JobStatus(str(row["status"])),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def verify_record_integrity(record: BandwidthShapingRecord) -> None:
        try:
            payload = json.loads(record.payload_json)
            prev_checksum = str(payload.get("prev_checksum", "GENESIS"))
        except Exception as exc:
            raise AuditTamperError(f"Record '{record.id}' payload JSON is corrupted") from exc
        if not verify_audit_checksum(record, previous_checksum=prev_checksum):
            raise AuditTamperError(
                f"Audit checksum mismatch detected for record '{record.id}'"
            )

    def find_by_idempotency_key(
        self, *, tenant_id: str, idempotency_key: str
    ) -> BandwidthShapingRecord | None:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        record = self._row_to_record(row)
        self.verify_record_integrity(record)
        return record

    def create_record(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        request_canonical: Mapping[str, Any],
        status: JobStatus = JobStatus.PENDING,
    ) -> BandwidthShapingRecord:
        record_id = f"r13f06-{uuid.uuid4().hex[:16]}"
        now = utc_now_iso()
        payload_obj = {
            "prev_checksum": "GENESIS",
            "request": dict(request_canonical),
            "result_snapshot": None,
        }
        payload_json = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"))
        checksum = compute_audit_checksum(
            record_id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status.value,
            payload_json=payload_json,
            previous_checksum="GENESIS",
        )
        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE}
                    (id, tenant_id, idempotency_key, status, payload_json,
                     audit_checksum, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    status.value,
                    payload_json,
                    checksum,
                    now,
                    now,
                ),
            )
        return BandwidthShapingRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=checksum,
            created_at=now,
            updated_at=now,
        )

    def transition_status(
        self,
        *,
        record: BandwidthShapingRecord,
        new_status: JobStatus,
        result_snapshot: Mapping[str, Any] | None = None,
    ) -> BandwidthShapingRecord:
        self.verify_record_integrity(record)
        existing_payload = json.loads(record.payload_json)
        next_payload = {
            "prev_checksum": record.audit_checksum,
            "request": existing_payload["request"],
            "result_snapshot": (
                dict(result_snapshot)
                if result_snapshot is not None
                else existing_payload.get("result_snapshot")
            ),
        }
        payload_json = json.dumps(next_payload, sort_keys=True, separators=(",", ":"))
        new_checksum = compute_audit_checksum(
            record_id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=new_status.value,
            payload_json=payload_json,
            previous_checksum=record.audit_checksum,
        )
        updated_at = utc_now_iso()
        with self._conn:
            self._conn.execute(
                f"""
                UPDATE {SQLITE_TABLE}
                SET status = ?, payload_json = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (
                    new_status.value,
                    payload_json,
                    new_checksum,
                    updated_at,
                    record.id,
                    record.tenant_id,
                ),
            )
        return BandwidthShapingRecord(
            id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=new_status,
            payload_json=payload_json,
            audit_checksum=new_checksum,
            created_at=record.created_at,
            updated_at=updated_at,
        )

    def get_for_tenant(self, *, record_id: str, tenant_id: str) -> BandwidthShapingRecord:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (record_id, tenant_id),
        ).fetchone()
        if row is None:
            raise TenantNotFoundError(f"Record '{record_id}' not found")
        record = self._row_to_record(row)
        self.verify_record_integrity(record)
        return record

    def list_for_tenant(
        self,
        *,
        tenant_id: str,
        limit: int,
        offset: int,
    ) -> tuple[list[BandwidthShapingRecord], int]:
        total = int(
            self._conn.execute(
                f"SELECT COUNT(*) FROM {SQLITE_TABLE} WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()[0]
        )
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (tenant_id, limit, offset),
        ).fetchall()
        records = [self._row_to_record(r) for r in rows]
        for rec in records:
            self.verify_record_integrity(rec)
        return records, total

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> SQLiteStateRepository:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Main Orchestrator Service
# ---------------------------------------------------------------------------


class BandwidthShapingProxyMeshService:
    """R13-F06 Bandwidth Shaping & Proxy Mesh (R28) service with explicit DI."""

    def __init__(
        self,
        *,
        repository: SQLiteStateRepository,
        pool_provider: ProxyPoolProvider,
        rbac: LocalRBACEvaluator,
        tenant_bits: Mapping[str, int],
        region_bits: Mapping[str, int],
        permission_bits: Mapping[str, int],
        planner: CostBasedPlanner | None = None,
        pager: SpillToDiskPager | None = None,
        shaper: TokenBucketShaper | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel: OTelSpanEmitter | None = None,
        feature_flags: LocalFeatureFlagStore | None = None,
        max_retries: int = 3,
        retry_base_delay_seconds: float = 0.005,
        rng: random.Random | None = None,
    ) -> None:
        self._repo = repository
        self._pool = pool_provider
        self._rbac = rbac
        self._tenant_bits = dict(tenant_bits)
        self._region_bits = dict(region_bits)
        self._permission_bits = dict(permission_bits)
        self._planner = planner or CostBasedPlanner()
        self._pager = pager or SpillToDiskPager()
        self._shaper = shaper or TokenBucketShaper()
        self._circuit = circuit_breaker or CircuitBreaker(
            failure_threshold=5, recovery_timeout_seconds=30.0
        )
        self._otel = otel or OTelSpanEmitter(max_events=1000)
        self._flags = feature_flags or LocalFeatureFlagStore()
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay_seconds
        self._rng = rng or random.Random(42)

    @property
    def otel(self) -> OTelSpanEmitter:
        return self._otel

    @property
    def feature_flags(self) -> LocalFeatureFlagStore:
        return self._flags

    @property
    def pager(self) -> SpillToDiskPager:
        return self._pager

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit

    async def _fetch_pool_with_resilience(
        self, *, tenant_id: str, correlation_id: str
    ) -> Sequence[ProxyNode]:
        if not self._circuit.allow_request():
            raise PoolUnavailableError(
                "R28 proxy mesh circuit breaker is OPEN",
                attempts=0,
                circuit_open=True,
            )

        last_exc: Exception | None = None
        for attempt in range(1, self._max_retries + 1):
            try:
                nodes = await self._pool.fetch_nodes(
                    tenant_id=tenant_id,
                    correlation_id=correlation_id,
                )
                self._circuit.record_success()
                return nodes
            except Exception as exc:
                last_exc = exc
                self._circuit.record_failure()
                if not self._circuit.allow_request():
                    raise PoolUnavailableError(
                        f"Circuit breaker opened after failure: {exc}",
                        attempts=attempt,
                        circuit_open=True,
                    ) from exc
                if attempt < self._max_retries:
                    jitter = self._rng.uniform(0.5, 1.5)
                    await asyncio.sleep(self._retry_base_delay * attempt * jitter)

        raise PoolUnavailableError(
            f"R28 proxy mesh unavailable after {self._max_retries} retries: {last_exc}",
            attempts=self._max_retries,
            circuit_open=not self._circuit.allow_request(),
        )

    @staticmethod
    def _reconstruct_replay_result(
        record: BandwidthShapingRecord,
        request: ProxyMeshQueryRequest,
    ) -> ProxyMeshQueryResult:
        payload = json.loads(record.payload_json)
        snap = payload.get("result_snapshot") or {}
        items = tuple(
            RankedProxyNode(
                node_id=i["node_id"],
                proxy_url=i["proxy_url"],
                region=i["region"],
                pool_name=i["pool_name"],
                latency_ms=float(i["latency_ms"]),
                bandwidth_bps=int(i["bandwidth_bps"]),
                reliability_score=float(i["reliability_score"]),
                rrf_score=float(i["rrf_score"]),
                latency_rank=int(i["latency_rank"]),
                bandwidth_rank=int(i["bandwidth_rank"]),
                reliability_rank=int(i["reliability_rank"]),
            )
            for i in snap.get("items", [])
        )
        raw_plan = snap.get("plan") or {}
        plan = QueryPlan(
            strategy=QueryPlanStrategy(
                raw_plan.get("strategy", QueryPlanStrategy.BITMAP_PREFILTER_INDEX_SCAN.value)
            ),
            estimated_cost=float(raw_plan.get("estimated_cost", 1.0)),
            pushed_predicates=tuple(raw_plan.get("pushed_predicates", ())),
            bitmap_candidates=int(raw_plan.get("bitmap_candidates", len(items))),
            total_nodes=int(raw_plan.get("total_nodes", len(items))),
            estimated_memory_bytes=int(raw_plan.get("estimated_memory_bytes", 0)),
            memory_ceiling_bytes=int(
                raw_plan.get("memory_ceiling_bytes", DEFAULT_MEMORY_CEILING_BYTES)
            ),
            spill_to_disk=bool(raw_plan.get("spill_to_disk", False)),
        )
        raw_env = snap.get("error_envelope")
        error_envelope = (
            StructuredErrorEnvelope(
                code=raw_env["code"],
                retryable=bool(raw_env["retryable"]),
                degraded_fallback_used=bool(raw_env["degraded_fallback_used"]),
                correlation_id=str(raw_env["correlation_id"]),
                details=tuple(sorted((raw_env.get("details") or {}).items())),
            )
            if raw_env
            else None
        )
        cloudevent = snap.get("cloudevent") or build_cloudevent(
            record=record,
            target_url=request.target_url,
            selected_proxy=items[0] if items else None,
            allocated_bytes_per_sec=request.policy.bytes_per_sec,
            burst_bytes=request.policy.burst_bytes,
            spilled_to_disk=plan.spill_to_disk,
            degraded_fallback_used=bool(snap.get("degraded_fallback_used", False)),
            correlation_id=request.correlation_id or record.id,
        )
        return ProxyMeshQueryResult(
            record=record,
            items=items,
            next_cursor=snap.get("next_cursor"),
            has_more=bool(snap.get("has_more", False)),
            total_matched=int(snap.get("total_matched", len(items))),
            plan=plan,
            token_bucket_granted_bytes=int(snap.get("granted_bytes", 0)),
            token_bucket_wait_ms=float(snap.get("wait_ms", 0.0)),
            degraded_fallback_used=bool(snap.get("degraded_fallback_used", False)),
            error_envelope=error_envelope,
            cloudevent=cloudevent,
            http_status=200,
            idempotent_replay=True,
        )

    async def execute_shaping_query(
        self,
        request: ProxyMeshQueryRequest,
        *,
        idempotency_key: str,
        subject: str,
        requested_bytes: int = 65_536,
    ) -> ProxyMeshQueryResult:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise SchemaValidationError("Idempotency-Key header is required")
        idem_key = idempotency_key.strip()
        correlation_id = request.correlation_id or uuid.uuid4().hex

        # [SES-1] Fail-closed write check
        self._rbac.require_write(subject, request.tenant_id, "proxy:shape")

        with self._otel.start_span(
            "r13.f06.execute_shaping_query",
            tenant_id=request.tenant_id,
            correlation_id=correlation_id,
            attributes={"idempotency_key": idem_key},
        ) as span_attrs:
            # FR01 Idempotency check
            existing = self._repo.find_by_idempotency_key(
                tenant_id=request.tenant_id,
                idempotency_key=idem_key,
            )
            canonical_req = request.canonical_payload_dict()
            if existing is not None:
                stored_req = json.loads(existing.payload_json).get("request")
                if stored_req != canonical_req:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key '{idem_key}' already used with a different payload"
                    )
                span_attrs["idempotent_replay"] = True
                return self._reconstruct_replay_result(existing, request)

            # Decode cursor if provided (also enforces tenant binding!)
            offset = 0
            if request.cursor is not None:
                offset, _ = decode_cursor(request.cursor, expected_tenant_id=request.tenant_id)

            # Create initial PENDING record and transition to SHAPING
            record = self._repo.create_record(
                tenant_id=request.tenant_id,
                idempotency_key=idem_key,
                request_canonical=canonical_req,
                status=JobStatus.PENDING,
            )
            record = self._repo.transition_status(
                record=record,
                new_status=JobStatus.SHAPING,
            )

            degraded_fallback_used = False
            error_envelope: StructuredErrorEnvelope | None = None

            try:
                nodes = await self._fetch_pool_with_resilience(
                    tenant_id=request.tenant_id,
                    correlation_id=correlation_id,
                )
            except PoolUnavailableError as exc:
                if not self._flags.is_enabled("r28_offline_fallback_enabled", default=True):
                    self._repo.transition_status(record=record, new_status=JobStatus.FAILED)
                    raise
                degraded_fallback_used = True
                error_envelope = StructuredErrorEnvelope(
                    code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                    retryable=True,
                    degraded_fallback_used=True,
                    correlation_id=correlation_id,
                    details=(
                        ("attempts", exc.attempts),
                        ("circuit_open", exc.circuit_open),
                        ("fallback_pool", _OFFLINE_FALLBACK_NODE.pool_name),
                        ("reason", str(exc)),
                    ),
                )
                nodes = (_OFFLINE_FALLBACK_NODE,)

            if degraded_fallback_used:
                candidates = list(nodes)
                plan = self._planner.plan(
                    request=request,
                    total_nodes=len(nodes),
                    bitmap_candidates=len(candidates),
                    spill_enabled=self._flags.is_enabled("r28_spill_to_disk_enabled", default=True),
                )
            else:
                index = R22BitmapIndex(
                    nodes,
                    tenant_bits=self._tenant_bits,
                    region_bits=self._region_bits,
                    permission_bits=self._permission_bits,
                )
                if self._flags.is_enabled("r28_bitmap_prefilter_enabled", default=True):
                    bitmask = index.intersect(
                        tenant_id=request.tenant_id,
                        region=request.policy.required_region,
                        permissions=request.required_permissions,
                        require_healthy=True,
                    )
                    bitmap_nodes = index.select_nodes(bitmask)
                else:
                    bitmap_nodes = [n for n in nodes if n.healthy]

                plan = self._planner.plan(
                    request=request,
                    total_nodes=index.total_nodes,
                    bitmap_candidates=len(bitmap_nodes),
                    spill_enabled=self._flags.is_enabled("r28_spill_to_disk_enabled", default=True),
                )
                candidates = self._planner.apply_pushed_predicates(bitmap_nodes, request.policy)

            if self._flags.is_enabled("r28_rrf_fusion_enabled", default=True):
                ranked = ReciprocalRankFusion.fuse(candidates, k=request.rrf_k)
            else:
                ranked = [
                    RankedProxyNode(
                        node_id=n.node_id,
                        proxy_url=n.proxy_url,
                        region=n.region,
                        pool_name=n.pool_name,
                        latency_ms=n.latency_ms,
                        bandwidth_bps=n.bandwidth_bps,
                        reliability_score=n.reliability_score,
                        rrf_score=0.0,
                        latency_rank=idx + 1,
                        bandwidth_rank=idx + 1,
                        reliability_rank=idx + 1,
                    )
                    for idx, n in enumerate(candidates)
                ]

            if plan.spill_to_disk:
                page_items, total_matched = self._pager.paginate(
                    ranked,
                    offset=offset,
                    limit=request.limit,
                )
            else:
                total_matched = len(ranked)
                page_items = ranked[offset : offset + request.limit]

            has_more = (offset + len(page_items)) < total_matched
            snapshot_hash = hashlib.sha256(
                "|".join(item.node_id for item in ranked).encode("utf-8")
            ).hexdigest()[:16]
            next_cursor = (
                encode_cursor(
                    offset + len(page_items),
                    tenant_id=request.tenant_id,
                    snapshot_hash=snapshot_hash,
                )
                if has_more
                else None
            )

            granted_bytes, wait_ms = self._shaper.consume(
                tenant_id=request.tenant_id,
                requested_bytes=requested_bytes,
                policy=request.policy,
            )

            final_status = (
                JobStatus.DEGRADED_FALLBACK if degraded_fallback_used else JobStatus.COMPLETED
            )
            # Transition first with snapshot so audit_checksum is final before CloudEvent
            provisional_snapshot = {
                "items": [i.to_dict() for i in page_items],
                "next_cursor": next_cursor,
                "has_more": has_more,
                "total_matched": total_matched,
                "plan": plan.to_dict(),
                "granted_bytes": granted_bytes,
                "wait_ms": wait_ms,
                "degraded_fallback_used": degraded_fallback_used,
                "error_envelope": error_envelope.to_dict() if error_envelope else None,
            }
            record = self._repo.transition_status(
                record=record,
                new_status=final_status,
                result_snapshot=provisional_snapshot,
            )
            cloudevent = build_cloudevent(
                record=record,
                target_url=request.target_url,
                selected_proxy=page_items[0] if page_items else None,
                allocated_bytes_per_sec=request.policy.bytes_per_sec,
                burst_bytes=request.policy.burst_bytes,
                spilled_to_disk=plan.spill_to_disk,
                degraded_fallback_used=degraded_fallback_used,
                correlation_id=correlation_id,
            )

            span_attrs["strategy"] = plan.strategy.value
            span_attrs["spilled_to_disk"] = plan.spill_to_disk
            span_attrs["degraded_fallback_used"] = degraded_fallback_used
            span_attrs["total_matched"] = total_matched

            return ProxyMeshQueryResult(
                record=record,
                items=tuple(page_items),
                next_cursor=next_cursor,
                has_more=has_more,
                total_matched=total_matched,
                plan=plan,
                token_bucket_granted_bytes=granted_bytes,
                token_bucket_wait_ms=wait_ms,
                degraded_fallback_used=degraded_fallback_used,
                error_envelope=error_envelope,
                cloudevent=cloudevent,
                http_status=201,
                idempotent_replay=False,
            )

    def get_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        subject: str,
        zed_token: str | None = None,
    ) -> BandwidthShapingRecord:
        self._rbac.require_read(subject, tenant_id, "proxy:read", zed_token=zed_token)
        return self._repo.get_for_tenant(record_id=record_id, tenant_id=tenant_id)

    def list_records(
        self,
        *,
        tenant_id: str,
        subject: str,
        limit: int = 20,
        cursor: str | None = None,
        zed_token: str | None = None,
    ) -> dict[str, Any]:
        if limit < 1 or limit > 200:
            raise SchemaValidationError("limit must be between 1 and 200")
        self._rbac.require_read(subject, tenant_id, "proxy:read", zed_token=zed_token)
        offset = 0
        if cursor is not None:
            offset, _ = decode_cursor(cursor, expected_tenant_id=tenant_id)
        records, total = self._repo.list_for_tenant(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
        )
        has_more = (offset + len(records)) < total
        next_cursor = (
            encode_cursor(offset + len(records), tenant_id=tenant_id, snapshot_hash="state-list")
            if has_more
            else None
        )
        return {
            "items": [r.to_dict() for r in records],
            "next_cursor": next_cursor,
            "has_more": has_more,
            "total": total,
        }

    async def stream_shaping_progress(
        self,
        request: ProxyMeshQueryRequest,
        *,
        idempotency_key: str,
        subject: str,
        requested_bytes: int = 65_536,
    ) -> AsyncIterator[SSEProgressEvent]:
        correlation_id = request.correlation_id or uuid.uuid4().hex
        yield SSEProgressEvent(
            event="accepted",
            id=f"{correlation_id}-1",
            data={
                "stage": "accepted",
                "tenant_id": request.tenant_id,
                "correlation_id": correlation_id,
                "progress_pct": 10,
            },
        )
        result = await self.execute_shaping_query(
            request,
            idempotency_key=idempotency_key,
            subject=subject,
            requested_bytes=requested_bytes,
        )
        yield SSEProgressEvent(
            event="plan_ready",
            id=f"{correlation_id}-2",
            data={
                "stage": "plan_ready",
                "plan": result.plan.to_dict(),
                "progress_pct": 45,
            },
        )
        yield SSEProgressEvent(
            event="shaper_allocated",
            id=f"{correlation_id}-3",
            data={
                "stage": "shaper_allocated",
                "granted_bytes": result.token_bucket_granted_bytes,
                "wait_ms": round(result.token_bucket_wait_ms, 3),
                "matched_nodes": result.total_matched,
                "progress_pct": 80,
            },
        )
        final_event = "degraded_fallback" if result.degraded_fallback_used else "completed"
        yield SSEProgressEvent(
            event=final_event,
            id=f"{correlation_id}-4",
            data={
                "stage": final_event,
                "progress_pct": 100,
                "result": result.to_dict(),
            },
        )

    def close(self) -> None:
        self._repo.close()
