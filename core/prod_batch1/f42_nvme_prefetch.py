"""R13-F42: NVMe Byte-Range Prefetch Proxy — Tenant-isolated adaptive ARC cache backed by SQLite."""

from __future__ import annotations

import secrets
import time
from typing import Any

from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F42"
EVENT_TYPE = "com.aether.r13.nvme_byte_range_prefetch_proxy.v1"
P95_RANGE_HIT_SLA_MS = 15.0


def predict_next_playhead_ranges(
    *,
    byte_start: int,
    byte_end: int,
    lookahead_windows: int = 2,
) -> list[tuple[int, int]]:
    """R38 playhead prefetch predictor for sequential 4K timeline scrubbing."""
    if byte_start < 0 or byte_end < byte_start:
        raise DomainValidationError(
            "byte_start must be >= 0 and byte_end >= byte_start."
        )
    if lookahead_windows < 1 or lookahead_windows > 8:
        raise DomainValidationError("lookahead_windows must be between 1 and 8.")
    span = (byte_end - byte_start) + 1
    return [
        (byte_end + 1 + i * span, byte_end + (i + 1) * span)
        for i in range(lookahead_windows)
    ]


class NvmeByteRangePrefetchService:
    """Live SQLite-backed R13-F42 NVMe byte-range adaptive ARC prefetch proxy."""

    def __init__(
        self,
        db: Batch1SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        return {
            "range_id": str(row["range_id"]),
            "tenant_id": str(row["tenant_id"]),
            "asset_key": str(row["asset_key"]),
            "byte_start": int(row["byte_start"]),
            "byte_end": int(row["byte_end"]),
            "arc_list": str(row["arc_list"]),
            "hit_count": int(row["hit_count"]),
            "p95_hit_ms": float(row["p95_hit_ms"]),
            "content_sha256": str(row["content_sha256"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def prefetch_range(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        asset_key: str,
        byte_start: int,
        byte_end: int,
        payload_bytes: bytes,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        self._limiter.consume(tenant_id)
        clean_key = asset_key.strip()
        if not clean_key or ".." in clean_key or clean_key.startswith("/"):
            raise DomainValidationError(
                "asset_key must be a safe relative object identifier."
            )
        if byte_start < 0 or byte_end < byte_start:
            raise DomainValidationError(
                "Invalid byte range: byte_start must be >= 0 and <= byte_end."
            )
        if not payload_bytes:
            raise DomainValidationError("payload_bytes must be non-empty.")

        digest = sha256_hex(payload_bytes)
        req_payload = {
            "asset_key": clean_key,
            "byte_start": byte_start,
            "byte_end": byte_end,
            "content_sha256": digest,
        }
        hit = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        existing = self._db.conn.execute(
            """
            SELECT * FROM svd_b1_nvme_ranges
            WHERE tenant_id = ? AND asset_key = ? AND byte_start = ? AND byte_end = ?
            """,
            (tenant_id, clean_key, byte_start, byte_end),
        ).fetchone()
        now = utc_now_iso()
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

        if existing is not None and int(existing["deleted"]) == 0:
            # ARC promotion: T1 (recency) -> T2 (frequency) on cache hit
            next_list = "T2"
            self._db.conn.execute(
                """
                UPDATE svd_b1_nvme_ranges
                SET arc_list = ?, hit_count = hit_count + 1, p95_hit_ms = ?,
                    content_sha256 = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND range_id = ?
                """,
                (
                    next_list,
                    elapsed_ms,
                    digest,
                    now,
                    tenant_id,
                    str(existing["range_id"]),
                ),
            )
            self._db.conn.commit()
            record = self.get_range(tenant_id, str(existing["range_id"]))
            record["predicted_next_ranges"] = predict_next_playhead_ranges(
                byte_start=byte_start, byte_end=byte_end
            )
            record["sla_met"] = elapsed_ms < P95_RANGE_HIT_SLA_MS
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                response_status=200,
                response_body=record,
            )
            return 200, record

        if existing is not None and int(existing["deleted"]) == 1:
            # Prune soft-deleted unique slot before inserting a fresh range_id (prevents resurrection)
            self._db.conn.execute(
                "DELETE FROM svd_b1_nvme_ranges WHERE tenant_id = ? AND range_id = ?",
                (tenant_id, str(existing["range_id"])),
            )

        range_id = f"nvme_{secrets.token_hex(8)}"
        self._db.conn.execute(
            """
            INSERT INTO svd_b1_nvme_ranges (
                range_id, tenant_id, asset_key, byte_start, byte_end,
                arc_list, hit_count, p95_hit_ms, content_sha256,
                version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'T1', 1, ?, ?, 1, 0, ?, ?)
            """,
            (
                range_id,
                tenant_id,
                clean_key,
                byte_start,
                byte_end,
                elapsed_ms,
                digest,
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=range_id,
            actor_id=actor_id,
            bytes_transferred=len(payload_bytes),
            units_consumed=1,
        )
        record = self.get_range(tenant_id, range_id)
        record["predicted_next_ranges"] = predict_next_playhead_ranges(
            byte_start=byte_start, byte_end=byte_end
        )
        record["sla_met"] = elapsed_ms < P95_RANGE_HIT_SLA_MS
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=range_id,
            data={"action": "prefetched", "asset_key": clean_key, "arc_list": "T1"},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            response_status=201,
            response_body=record,
        )
        return 201, record

    def list_ranges(
        self, tenant_id: str, *, asset_key: str | None = None
    ) -> list[dict[str, Any]]:
        if asset_key is not None:
            rows = self._db.conn.execute(
                """
                SELECT * FROM svd_b1_nvme_ranges
                WHERE tenant_id = ? AND asset_key = ? AND deleted = 0
                ORDER BY byte_start ASC
                """,
                (tenant_id, asset_key.strip()),
            ).fetchall()
        else:
            rows = self._db.conn.execute(
                """
                SELECT * FROM svd_b1_nvme_ranges
                WHERE tenant_id = ? AND deleted = 0
                ORDER BY updated_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_range(self, tenant_id: str, range_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b1_nvme_ranges
            WHERE tenant_id = ? AND range_id = ? AND deleted = 0
            """,
            (tenant_id, range_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"NVMe range '{range_id}' not found.")
        return self._row_to_dict(row)

    def delete_range(
        self,
        tenant_id: str,
        actor_id: str,
        range_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_range(tenant_id, range_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b1_nvme_ranges
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND range_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, range_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=range_id,
            data={"action": "evicted", "actor_id": actor_id},
        )
        return {"deleted": True, "range_id": range_id}
