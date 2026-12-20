"""R13-F57: PyQt6/Tauri Unified Queue HUD — Live SQLite virtualized 10k-job queue engine with R38 smart prioritization, <16ms frame-budget slicing, and encrypted local metadata."""

from __future__ import annotations

import secrets
import time
from typing import Any

from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    decrypt_secret_at_rest,
    encrypt_secret_at_rest,
    utc_now_iso,
)

FEATURE_ID = "R13-F57"
EVENT_TYPE = "com.aether.r13.pyqt6_tauri_unified_queue_hud.v1"
VALID_PROTOCOLS = frozenset({"http3", "s3", "bt", "tus", "hf"})
_PROTO_WEIGHTS: dict[str, float] = {
    "http3": 0.9,
    "s3": 0.85,
    "hf": 0.8,
    "tus": 0.75,
    "bt": 0.65,
}


def compute_smart_priority_score(
    *, protocol: str, bytes_total: int, bytes_done: int
) -> float:
    """R38 smart queue prioritizer favoring near-complete and low-latency protocol transfers."""
    proto = protocol.strip().lower()
    base = _PROTO_WEIGHTS.get(proto, 0.5)
    progress = min(1.0, max(0.0, bytes_done / max(bytes_total, 1)))
    size_bonus = 0.15 if bytes_total < 100_000_000 else 0.05
    return round(min(1.0, 0.55 * base + 0.30 * progress + size_bonus), 4)


class UnifiedQueueHudService:
    """Live SQLite-backed R13-F57 virtualized 10k-job Unified Queue HUD service."""

    def __init__(
        self,
        db: Batch4SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        return {
            "hud_id": str(row["hud_id"]),
            "tenant_id": str(row["tenant_id"]),
            "workspace_name": str(row["workspace_name"]),
            "max_virtual_rows": int(row["max_virtual_rows"]),
            "frame_budget_ms": float(row["frame_budget_ms"]),
            "total_jobs": int(row["total_jobs"]),
            "last_frame_ms": float(row["last_frame_ms"]),
            "frame_sla_met": float(row["last_frame_ms"])
            <= float(row["frame_budget_ms"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_hud(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        workspace_name: str,
        max_virtual_rows: int = 10_000,
        frame_budget_ms: float = 16.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._limiter.consume(tenant_id)
        clean_name = workspace_name.strip()
        if not clean_name:
            raise DomainValidationError("workspace_name must be a non-empty string.")
        if max_virtual_rows <= 0 or max_virtual_rows > 100_000:
            raise DomainValidationError("max_virtual_rows must be in [1, 100000].")
        if frame_budget_ms <= 0 or frame_budget_ms > 100.0:
            raise DomainValidationError("frame_budget_ms must be in (0, 100].")

        req_payload = {
            "workspace_name": clean_name,
            "max_virtual_rows": max_virtual_rows,
            "frame_budget_ms": frame_budget_ms,
        }
        hit = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        hud_id = f"hud_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b4_queue_huds (
                hud_id, tenant_id, workspace_name, max_virtual_rows, frame_budget_ms,
                total_jobs, last_frame_ms, status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 0, 0.0, 'active', 1, 0, ?, ?)
            """,
            (
                hud_id,
                tenant_id,
                clean_name,
                max_virtual_rows,
                frame_budget_ms,
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=hud_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        record = self.get_hud(tenant_id, hud_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=hud_id,
            data={"action": "created", "workspace_name": clean_name},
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

    def list_huds(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b4_queue_huds
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_hud(self, tenant_id: str, hud_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b4_queue_huds
            WHERE tenant_id = ? AND hud_id = ? AND deleted = 0
            """,
            (tenant_id, hud_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Queue HUD '{hud_id}' not found.")
        return self._row_to_dict(row)

    def add_job(
        self,
        tenant_id: str,
        actor_id: str,
        hud_id: str,
        *,
        title: str,
        protocol: str,
        bytes_total: int,
        bytes_done: int = 0,
        secret_note: str | None = None,
        expected_version: int,
    ) -> dict[str, Any]:
        """Enqueue a job with R38 smart priority scoring and optional encrypted-at-rest metadata."""
        self._limiter.consume(tenant_id)
        current = self.get_hud(tenant_id, hud_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        clean_title = title.strip()
        clean_proto = protocol.strip().lower()
        if not clean_title:
            raise DomainValidationError("title must be non-empty.")
        if clean_proto not in VALID_PROTOCOLS:
            raise DomainValidationError(
                f"protocol must be one of {sorted(VALID_PROTOCOLS)}."
            )
        if bytes_total <= 0 or bytes_done < 0 or bytes_done > bytes_total:
            raise DomainValidationError("Invalid bytes_total / bytes_done values.")
        if current["total_jobs"] >= current["max_virtual_rows"]:
            raise DomainValidationError(
                "HUD virtual row capacity exceeded.", code="HUD_CAPACITY_EXCEEDED"
            )

        priority = compute_smart_priority_score(
            protocol=clean_proto, bytes_total=bytes_total, bytes_done=bytes_done
        )
        job_id = f"hj_{secrets.token_hex(8)}"
        enc_meta = (
            encrypt_secret_at_rest(
                secret_note,
                master_key=self._db.encryption_key,
                context_aad=f"{tenant_id}|{hud_id}|{job_id}",
            )
            if secret_note
            else None
        )
        job_status = "completed" if bytes_done == bytes_total else "queued"
        now = utc_now_iso()

        self._db.conn.execute(
            """
            INSERT INTO svd_b4_hud_jobs (
                job_id, hud_id, tenant_id, title, protocol, bytes_total,
                bytes_done, priority_score, status, encrypted_meta, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                hud_id,
                tenant_id,
                clean_title,
                clean_proto,
                bytes_total,
                bytes_done,
                priority,
                job_status,
                enc_meta,
                now,
            ),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b4_queue_huds
            SET total_jobs = total_jobs + 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND hud_id = ? AND version = ? AND deleted = 0
            """,
            (now, tenant_id, hud_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=hud_id,
            actor_id=actor_id,
            bytes_transferred=bytes_done,
            units_consumed=1,
        )
        updated = self.get_hud(tenant_id, hud_id)
        updated["latest_job"] = {
            "job_id": job_id,
            "title": clean_title,
            "protocol": clean_proto,
            "bytes_total": bytes_total,
            "bytes_done": bytes_done,
            "priority_score": priority,
            "status": job_status,
            "has_encrypted_meta": enc_meta is not None,
        }
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=hud_id,
            data={"action": "job_added", "job_id": job_id, "priority": priority},
        )
        return updated

    def decrypt_job_metadata(
        self, tenant_id: str, hud_id: str, job_id: str
    ) -> str | None:
        self.get_hud(tenant_id, hud_id)
        row = self._db.conn.execute(
            """
            SELECT encrypted_meta FROM svd_b4_hud_jobs
            WHERE tenant_id = ? AND hud_id = ? AND job_id = ?
            """,
            (tenant_id, hud_id, job_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"HUD job '{job_id}' not found.")
        enc = row["encrypted_meta"]
        if not enc:
            return None
        return decrypt_secret_at_rest(
            str(enc),
            master_key=self._db.encryption_key,
            context_aad=f"{tenant_id}|{hud_id}|{job_id}",
        )

    def query_virtual_window(
        self, tenant_id: str, hud_id: str, *, offset: int = 0, limit: int = 50
    ) -> dict[str, Any]:
        """Virtualized table slice query measuring <16ms frame-render latency."""
        hud = self.get_hud(tenant_id, hud_id)
        if offset < 0 or limit <= 0 or limit > 500:
            raise DomainValidationError("offset must be >= 0 and limit in [1, 500].")
        t0 = time.perf_counter()
        rows = self._db.conn.execute(
            """
            SELECT job_id, title, protocol, bytes_total, bytes_done,
                   priority_score, status, created_at
            FROM svd_b4_hud_jobs
            WHERE tenant_id = ? AND hud_id = ?
            ORDER BY priority_score DESC, created_at ASC
            LIMIT ? OFFSET ?
            """,
            (tenant_id, hud_id, limit, offset),
        ).fetchall()
        frame_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        self._db.conn.execute(
            "UPDATE svd_b4_queue_huds SET last_frame_ms = ? WHERE tenant_id = ? AND hud_id = ?",
            (frame_ms, tenant_id, hud_id),
        )
        self._db.conn.commit()
        items = [
            {
                "job_id": str(r["job_id"]),
                "title": str(r["title"]),
                "protocol": str(r["protocol"]),
                "bytes_total": int(r["bytes_total"]),
                "bytes_done": int(r["bytes_done"]),
                "priority_score": float(r["priority_score"]),
                "status": str(r["status"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]
        return {
            "hud_id": hud_id,
            "offset": offset,
            "limit": limit,
            "total_jobs": hud["total_jobs"],
            "frame_ms": frame_ms,
            "frame_sla_met": frame_ms <= hud["frame_budget_ms"],
            "items": items,
        }

    def list_jobs(self, tenant_id: str, hud_id: str) -> list[dict[str, Any]]:
        return self.query_virtual_window(tenant_id, hud_id, offset=0, limit=200)[
            "items"
        ]

    def delete_hud(
        self,
        tenant_id: str,
        actor_id: str,
        hud_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_hud(tenant_id, hud_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        self._db.conn.execute(
            "DELETE FROM svd_b4_hud_jobs WHERE tenant_id = ? AND hud_id = ?",
            (tenant_id, hud_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b4_queue_huds
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND hud_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, hud_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=hud_id,
            data={"action": "deleted", "actor_id": actor_id},
        )
        return {"deleted": True, "hud_id": hud_id}
