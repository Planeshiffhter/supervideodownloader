"""R13-F21: Edge Caching, Streaming & Latency Optimization (Singleflight + Adaptive LRU + P95 SLA)."""

from __future__ import annotations

import math
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F21"
CLOUDEVENT_TYPE = "com.aether.r13.edge_caching_streaming_latency_optimization.v1"


class EdgeCacheStreamingService:
    """Advisory cache metadata simulator; never stores or serves artifact payloads."""

    def __init__(self, db: Batch13SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_benchmark(row: Any) -> dict[str, Any]:
        return {
            "benchmark_id": row["benchmark_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "cache_namespace": row["cache_namespace"],
            "baseline_p95_ms": float(row["baseline_p95_ms"]),
            "optimized_p95_ms": float(row["optimized_p95_ms"]),
            "reduction_pct": float(row["reduction_pct"]),
            "sla_met": bool(row["sla_met"]),
            "measurement_source": "caller_reported",
            "release_authoritative": False,
            "transport_verified": False,
            "cache_storage": "metadata_only",
            "singleflight_coalesced": int(row["singleflight_coalesced"]),
            "lru_max_bytes": int(row["lru_max_bytes"]),
            "ttl_seconds": int(row["ttl_seconds"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_entry(row: Any) -> dict[str, Any]:
        return {
            "entry_id": row["entry_id"],
            "benchmark_id": row["benchmark_id"],
            "tenant_id": row["tenant_id"],
            "cache_key": row["cache_key"],
            "etag_sha256": row["etag_sha256"],
            "content_bytes": int(row["content_bytes"]),
            "hit_count": int(row["hit_count"]),
            "coalesced_waiters": int(row["coalesced_waiters"]),
            "expires_at": row["expires_at"],
            "last_accessed_at": row["last_accessed_at"],
            "created_at": row["created_at"],
        }

    def list_benchmarks(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_perf_benchmark_runs_f21
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_benchmark(r) for r in rows]

    def get_benchmark(self, tenant_id: str, benchmark_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            return self._get_benchmark(conn, tenant_id, benchmark_id)

    def _get_benchmark(
        self, conn: sqlite3.Connection, tenant_id: str, benchmark_id: str
    ) -> dict[str, Any]:
        row = conn.execute(
            """
            SELECT * FROM supervideodownloader_perf_benchmark_runs_f21
            WHERE tenant_id = ? AND benchmark_id = ?
            """,
            (tenant_id, benchmark_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Benchmark '{benchmark_id}' not found for tenant '{tenant_id}'."
            )
        entries = conn.execute(
            """
            SELECT * FROM supervideodownloader_edge_cache_entries_f21
            WHERE tenant_id = ? AND benchmark_id = ?
              AND julianday(expires_at) > julianday(?)
            ORDER BY last_accessed_at DESC, entry_id
            """,
            (tenant_id, benchmark_id, utc_now_iso()),
        ).fetchall()
        result = self._row_to_benchmark(row)
        result["entries"] = [self._row_to_entry(e) for e in entries]
        result["total_cached_bytes"] = sum(int(e["content_bytes"]) for e in entries)
        return result

    def create_benchmark(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cache_namespace: str,
        baseline_p95_ms: float,
        optimized_p95_ms: float,
        lru_max_bytes: int = 67_108_864,
        ttl_seconds: int = 300,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        ns = cache_namespace.strip() if isinstance(cache_namespace, str) else ""
        if not ns:
            raise DomainValidationError("cache_namespace must be a non-empty string.")
        if (
            any(
                type(v) not in (float, int)
                or not 0 <= v <= 1e12
                or not math.isfinite(v)
                for v in (baseline_p95_ms, optimized_p95_ms)
            )
            or baseline_p95_ms <= 0
        ):
            raise DomainValidationError(
                "baseline_p95_ms must be > 0 and optimized_p95_ms must be >= 0."
            )
        if type(lru_max_bytes) is not int or not 1024 <= lru_max_bytes <= 2**40:
            raise DomainValidationError("lru_max_bytes must be >= 1024.")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86_400:
            raise DomainValidationError("ttl_seconds must be between 1 and 86400.")

        payload_fp = {
            "actor_id": actor_id,
            "cache_namespace": ns,
            "baseline_p95_ms": baseline_p95_ms,
            "optimized_p95_ms": optimized_p95_ms,
            "lru_max_bytes": lru_max_bytes,
            "ttl_seconds": ttl_seconds,
        }
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload_fp,
            )
            if cached is not None:
                code, doc = cached
                doc.update(
                    measurement_source="caller_reported",
                    release_authoritative=False,
                    transport_verified=False,
                    cache_storage="metadata_only",
                )
                return code, doc

            reduction = (
                0.0
                if optimized_p95_ms >= baseline_p95_ms
                else 1.0 - optimized_p95_ms / baseline_p95_ms
            )
            reduction_pct = round(reduction * 100.0, 2)
            sla_met = int(optimized_p95_ms <= baseline_p95_ms * 0.6)
            benchmark_id = f"bmk_{secrets.token_hex(10)}"
            now = utc_now_iso()

            try:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_perf_benchmark_runs_f21 (
                        benchmark_id, tenant_id, actor_id, cache_namespace,
                        baseline_p95_ms, optimized_p95_ms, reduction_pct,
                        sla_met, singleflight_coalesced, lru_max_bytes,
                        ttl_seconds, status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', 1, ?, ?)
                    """,
                    (
                        benchmark_id,
                        tenant_id,
                        actor_id,
                        ns,
                        float(baseline_p95_ms),
                        float(optimized_p95_ms),
                        reduction_pct,
                        sla_met,
                        int(lru_max_bytes),
                        int(ttl_seconds),
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                if "UNIQUE constraint failed" in str(exc):
                    raise DomainValidationError(
                        f"cache_namespace '{ns}' already exists for tenant '{tenant_id}'.",
                        code="DUPLICATE_NAMESPACE",
                    ) from exc
                raise

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="create_benchmark",
                resource_id=benchmark_id,
                units=1.0,
                metadata={"reduction_pct": reduction_pct, "sla_met": bool(sla_met)},
            )
            event = self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=benchmark_id,
                data={
                    "action": "benchmark.created",
                    "benchmark_id": benchmark_id,
                    "cache_namespace": ns,
                    "reduction_pct": reduction_pct,
                    "sla_met": bool(sla_met),
                    "measurement_source": "caller_reported",
                    "release_authoritative": False,
                    "transport_verified": False,
                },
            )
            doc = self._get_benchmark(conn, tenant_id, benchmark_id)
            doc["cloudevent"] = event
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload_fp,
                status_code=201,
                response_payload=doc,
            )
            return 201, doc

    def put_or_coalesce_entry(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        benchmark_id: str,
        cache_key: str,
        payload_bytes: bytes,
        concurrent_waiters: int = 1,
        expected_version: int,
    ) -> dict[str, Any]:
        """Simulate cache accounting for caller-provided fixture bytes; never serve content."""
        self.db.enforce_guards(tenant_id)
        key = cache_key.strip() if isinstance(cache_key, str) else ""
        if not key:
            raise DomainValidationError("cache_key must be a non-empty string.")
        if type(concurrent_waiters) is not int or not 1 <= concurrent_waiters <= 10_000:
            raise DomainValidationError(
                "concurrent_waiters must be between 1 and 10000."
            )

        if (
            type(expected_version) is not int
            or expected_version < 1
            or not isinstance(payload_bytes, bytes)
        ):
            raise DomainValidationError("Invalid version or payload bytes.")
        etag = sha256_hex(payload_bytes)
        size = len(payload_bytes)
        coalesced_delta = max(0, concurrent_waiters - 1)

        with self.db.transaction() as conn:
            now_dt = datetime.now(UTC)
            now = now_dt.isoformat().replace("+00:00", "Z")
            bm = conn.execute(
                """
                SELECT * FROM supervideodownloader_perf_benchmark_runs_f21
                WHERE tenant_id = ? AND benchmark_id = ?
                """,
                (tenant_id, benchmark_id),
            ).fetchone()
            if bm is None:
                raise ResourceNotFoundError(
                    f"Benchmark '{benchmark_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(bm["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Benchmark version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            if bm["status"] != "active":
                raise DomainValidationError("Benchmark is not active.")
            lru_max = int(bm["lru_max_bytes"])
            if size > lru_max:
                raise DomainValidationError(
                    f"Payload size {size} exceeds lru_max_bytes {lru_max}."
                )
            expires_at = (
                (now_dt + timedelta(seconds=int(bm["ttl_seconds"])))
                .isoformat()
                .replace("+00:00", "Z")
            )

            conn.execute(
                """DELETE FROM supervideodownloader_edge_cache_entries_f21
                WHERE tenant_id = ? AND benchmark_id = ? AND julianday(expires_at) <= julianday(?)""",
                (tenant_id, benchmark_id, now),
            )
            existing = conn.execute(
                """
                SELECT * FROM supervideodownloader_edge_cache_entries_f21
                WHERE tenant_id = ? AND benchmark_id = ? AND cache_key = ?
                """,
                (tenant_id, benchmark_id, key),
            ).fetchone()
            evicted_keys: list[str] = []

            # Adaptive LRU eviction to keep total cached bytes <= lru_max_bytes
            entries = conn.execute(
                """
                SELECT entry_id, cache_key, content_bytes
                FROM supervideodownloader_edge_cache_entries_f21
                WHERE tenant_id = ? AND benchmark_id = ? AND cache_key != ?
                ORDER BY last_accessed_at ASC, entry_id
                """,
                (tenant_id, benchmark_id, key),
            ).fetchall()
            current_total = sum(int(e["content_bytes"]) for e in entries)
            for old in entries:
                if current_total + size <= lru_max:
                    break
                conn.execute(
                    "DELETE FROM supervideodownloader_edge_cache_entries_f21 WHERE entry_id = ?",
                    (old["entry_id"],),
                )
                current_total -= int(old["content_bytes"])
                evicted_keys.append(old["cache_key"])

            if existing is not None and existing["etag_sha256"] != etag:
                conn.execute(
                    "DELETE FROM supervideodownloader_edge_cache_entries_f21 WHERE entry_id = ?",
                    (existing["entry_id"],),
                )
                existing = None
            if existing is not None:
                conn.execute(
                    """
                    UPDATE supervideodownloader_edge_cache_entries_f21
                    SET etag_sha256 = ?, content_bytes = ?, hit_count = hit_count + 1,
                        coalesced_waiters = coalesced_waiters + ?,
                        expires_at = ?, last_accessed_at = ?
                    WHERE entry_id = ?
                    """,
                    (
                        etag,
                        size,
                        coalesced_delta,
                        expires_at,
                        now,
                        existing["entry_id"],
                    ),
                )
                entry_id = existing["entry_id"]
            else:
                entry_id = f"ece_{secrets.token_hex(10)}"
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_edge_cache_entries_f21 (
                        entry_id, benchmark_id, tenant_id, cache_key, etag_sha256,
                        content_bytes, hit_count, coalesced_waiters,
                        expires_at, last_accessed_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        benchmark_id,
                        tenant_id,
                        key,
                        etag,
                        size,
                        coalesced_delta,
                        expires_at,
                        now,
                        now,
                    ),
                )

            conn.execute(
                """
                UPDATE supervideodownloader_perf_benchmark_runs_f21
                SET singleflight_coalesced = singleflight_coalesced + ?,
                    version = version + 1,
                    updated_at = ?
                WHERE tenant_id = ? AND benchmark_id = ?
                """,
                (coalesced_delta, now, tenant_id, benchmark_id),
            )

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="coalesce_cache_entry",
                resource_id=entry_id,
                units=float(size),
                unit_type="bytes",
                metadata={
                    "evicted_count": len(evicted_keys),
                    "coalesced": coalesced_delta,
                    "measurement_source": "caller_reported",
                    "cache_storage": "metadata_only",
                },
            )
            result = self._get_benchmark(conn, tenant_id, benchmark_id)
            result["evicted_keys"] = evicted_keys
            result["last_entry_id"] = entry_id
            return result

    def delete_benchmark(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        benchmark_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Invalid expected version.")
        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_perf_benchmark_runs_f21
                WHERE tenant_id = ? AND benchmark_id = ?
                """,
                (tenant_id, benchmark_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Benchmark '{benchmark_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Benchmark version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_perf_benchmark_runs_f21
                WHERE tenant_id = ? AND benchmark_id = ?
                """,
                (tenant_id, benchmark_id),
            )

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_benchmark",
                resource_id=benchmark_id,
                units=1.0,
            )
            event = self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=benchmark_id,
                data={"action": "benchmark.deleted", "benchmark_id": benchmark_id},
            )
            return {"deleted": True, "benchmark_id": benchmark_id, "cloudevent": event}
