"""R13-F01: Multi-Stream HTTP/3 & QUIC Accelerator (deterministic state-machine compiler, DAG validation, multi-stream byte-range planner, [SES-2] HTTP/2 fallback)."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from contextlib import closing, nullcontext
from typing import Any

from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    topological_sort_dag,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F01"
EVENT_TYPE = "com.aether.r13.multi_stream_http_3_quic_accelerator.v1"
EVENT_SOURCE = "/supervideodownloader/r13-f01/multi-stream-http-3-quic-accelerator"

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "queued": {"negotiating_h3", "fallback_h2", "degraded", "cancelled"},
    "negotiating_h3": {"streaming", "fallback_h2", "degraded"},
    "streaming": {"verified", "fallback_h2", "degraded"},
    "fallback_h2": {"verified", "degraded"},
    "verified": {"completed"},
    "degraded": {"fallback_h2", "queued", "negotiating_h3"},
    "completed": set(),
}


class MultiStreamQuicAcceleratorService:
    """Live SQLite service for R13-F01 Multi-Stream HTTP/3 & QUIC Accelerator."""

    def __init__(self, db: Batch9SqliteDatabase) -> None:
        self.db = db

    def create_transfer(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        target_url: str,
        total_bytes: int,
        stream_count: int = 8,
        dag_nodes: list[str] | None = None,
        dag_edges: list[list[str] | tuple[str, str]] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        safe_url = validate_public_https_url(target_url)
        if total_bytes <= 0:
            raise DomainValidationError("total_bytes must be positive.")
        if stream_count < 1 or stream_count > 64:
            raise DomainValidationError("stream_count must be between 1 and 64.")

        nodes = dag_nodes or [
            "resolve",
            "negotiate_quic",
            "split_ranges",
            "verify_sha256",
        ]
        edges = (
            [list(e) for e in dag_edges]
            if dag_edges is not None
            else [
                ["resolve", "negotiate_quic"],
                ["negotiate_quic", "split_ranges"],
                ["split_ranges", "verify_sha256"],
            ]
        )
        topo_order = topological_sort_dag(nodes, edges)

        req_payload = {
            "target_url": safe_url,
            "total_bytes": int(total_bytes),
            "stream_count": int(stream_count),
            "dag_nodes": nodes,
            "dag_edges": edges,
        }
        now = utc_now_iso()
        transfer_id = f"f01_tx_{secrets.token_hex(8)}"
        payload_obj = {
            "total_bytes": int(total_bytes),
            "sla_p95_control_ms": 180,
            "own_contract": "OWN-18",
        }
        audit_checksum = sha256_hex(
            f"{transfer_id}|{tenant_id}|{safe_url}|{canonical_json(topo_order)}|queued".encode()
        )

        # Deterministic byte-range segmentation
        segment_count = min(total_bytes, stream_count)
        segment_size, extra = divmod(total_bytes, segment_count)
        segments: list[dict[str, Any]] = []
        offset = 0
        for idx in range(segment_count):
            end = offset + segment_size + int(idx < extra) - 1
            seg_id = f"f01_seg_{secrets.token_hex(6)}"
            seg_hash = sha256_hex(f"{transfer_id}:{idx}:{offset}:{end}".encode())
            segments.append(
                {
                    "segment_id": seg_id,
                    "segment_index": idx,
                    "byte_start": offset,
                    "byte_end": end,
                    "sha256_hex": seg_hash,
                    "status": "planned",
                }
            )
            offset = end + 1

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                scope="f01:create_transfer",
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                connection=conn,
            )
            if cached is not None:
                return cached

            conn.execute(
                """
                INSERT INTO supervideodownloader_core_f01_state_f01
                (id, tenant_id, idempotency_key, target_url, protocol, stream_count,
                 dag_nodes_json, dag_edges_json, topo_order_json, status,
                 degraded_fallback_used, payload_json, audit_checksum, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'http3_quic', ?, ?, ?, ?, 'queued', 0, ?, ?, 1, ?, ?)
                """,
                (
                    transfer_id,
                    tenant_id,
                    idempotency_key,
                    safe_url,
                    stream_count,
                    canonical_json(nodes),
                    canonical_json(edges),
                    canonical_json(topo_order),
                    canonical_json(payload_obj),
                    audit_checksum,
                    now,
                    now,
                ),
            )
            for seg in segments:
                conn.execute(
                    """
                    INSERT INTO svd_b9_f01_stream_segments
                    (segment_id, transfer_id, tenant_id, segment_index,
                     byte_start, byte_end, sha256_hex, status, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'planned', ?)
                    """,
                    (
                        seg["segment_id"],
                        transfer_id,
                        tenant_id,
                        seg["segment_index"],
                        seg["byte_start"],
                        seg["byte_end"],
                        seg["sha256_hex"],
                        now,
                    ),
                )

            self.db.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=FEATURE_ID,
                resource_id=transfer_id,
                operation="create_transfer",
                units=float(len(segments)),
                unit_kind="segments",
                metadata={"protocol": "http3_quic", "total_bytes": total_bytes},
            )
            event = self.db.emit_cloudevent(
                connection=conn,
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=transfer_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={
                    "id": transfer_id,
                    "action": "create_transfer",
                    "protocol": "http3_quic",
                    "status": "queued",
                    "segment_count": len(segments),
                    "audit_checksum": audit_checksum,
                },
            )
            result = self._read_transfer(
                tenant_id=tenant_id, transfer_id=transfer_id, connection=conn
            )
            result["cloudevent_id"] = event["id"]
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f01:create_transfer",
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                status_code=201,
                response_payload=result,
            )
        self.db.circuit_breaker.record_success(tenant_id)
        return 201, result

    def list_transfers(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f01_state_f01
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_row(r) for r in rows]

    def list_transfer_statuses(self, *, tenant_id: str) -> list[dict[str, Any]]:
        """Summarize up to 100 recent tenant jobs without selecting transfer URLs."""
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with closing(self.db.connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, status, version, protocol, degraded_fallback_used
                FROM supervideodownloader_core_f01_state_f01
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT 100
                """,
                (tenant_id,),
            ).fetchall()
        return [
            {**dict(row), "degraded_fallback_used": bool(row["degraded_fallback_used"])}
            for row in rows
        ]

    def get_transfer(self, *, tenant_id: str, transfer_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        return self._read_transfer(tenant_id=tenant_id, transfer_id=transfer_id)

    def _read_transfer(
        self,
        *,
        tenant_id: str,
        transfer_id: str,
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        with (
            closing(self.db.connect())
            if connection is None
            else nullcontext(connection)
        ) as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f01_state_f01
                WHERE id = ? AND tenant_id = ?
                """,
                (transfer_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"Transfer '{transfer_id}' not found.")
            segs = conn.execute(
                """
                SELECT * FROM svd_b9_f01_stream_segments
                WHERE transfer_id = ? AND tenant_id = ?
                ORDER BY segment_index ASC
                """,
                (transfer_id, tenant_id),
            ).fetchall()
        item = self._serialize_row(row)
        item["segments"] = [dict(s) for s in segs]
        return item

    def transition_transfer(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        transfer_id: str,
        expected_version: int,
        target_status: str,
        simulate_udp_block: bool = False,
        artifact_sha256: str | None = None,
        verified_held_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Checksummed state transition with [SES-2] deterministic HTTP/2 fallback when UDP/QUIC degrades."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        if artifact_sha256 is not None and (
            target_status not in {"verified", "completed"}
            or simulate_udp_block
            or not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256)
        ):
            raise DomainValidationError(
                "The artifact digest is only valid for verification and completion."
            )
        now = utc_now_iso()
        with closing(self.db.connect()) as conn, conn:
            # Hold the write lock while reading and applying the expected version.
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f01_state_f01
                WHERE id = ? AND tenant_id = ?
                """,
                (transfer_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"Transfer '{transfer_id}' not found.")
            current_ver = int(row["version"])
            if current_ver != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for transfer '{transfer_id}': expected {expected_version}, got {current_ver}.",
                    current_version=current_ver,
                )
            current_status = str(row["status"])
            effective_status = "fallback_h2" if simulate_udp_block else target_status
            if effective_status not in ALLOWED_TRANSITIONS.get(current_status, set()):
                raise DomainValidationError(
                    f"Invalid state transition '{current_status}' -> '{effective_status}'.",
                    code="INVALID_STATE_TRANSITION",
                )
            if effective_status == "fallback_h2":
                protocol, degraded_flag = "http2_tls_fallback", 1
            elif effective_status in {"queued", "negotiating_h3"}:
                protocol, degraded_flag = "http3_quic", 0
            else:
                protocol = str(row["protocol"])
                degraded_flag = int(row["degraded_fallback_used"])
            new_checksum = sha256_hex(
                f"{transfer_id}|{tenant_id}|{row['audit_checksum']}|{effective_status}|{protocol}|{current_ver + 1}".encode()
            )
            payload = json.loads(row["payload_json"])
            # This evidence is supplied only by the private operator worker
            # after checking the held file. Simulated state transitions and
            # recovered legacy completed records must not invent byte usage.
            if verified_held_bytes is not None and (
                actor_id != "f01-local-worker"
                or current_status != "verified"
                or effective_status != "completed"
                or artifact_sha256 is None
                or payload.get("artifact_sha256") != artifact_sha256
                or type(verified_held_bytes) is not int
                or verified_held_bytes < 1
                or payload.get("total_bytes") != verified_held_bytes
            ):
                raise DomainValidationError(
                    "A matching verified held artifact is required."
                )
            if artifact_sha256 is not None:
                prior_digest = payload.get("artifact_sha256")
                if prior_digest is not None and prior_digest != artifact_sha256:
                    raise DomainValidationError(
                        "The artifact digest changed after verification."
                    )
                payload["artifact_sha256"] = artifact_sha256
            conn.execute(
                """
                UPDATE supervideodownloader_core_f01_state_f01
                SET status = ?, protocol = ?, degraded_fallback_used = ?,
                    audit_checksum = ?, payload_json = ?, version = version + 1, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    effective_status,
                    protocol,
                    degraded_flag,
                    new_checksum,
                    canonical_json(payload),
                    now,
                    transfer_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if effective_status == "completed":
                conn.execute(
                    """
                    UPDATE svd_b9_f01_stream_segments
                    SET status = 'completed', updated_at = ?
                    WHERE transfer_id = ? AND tenant_id = ?
                    """,
                    (now, transfer_id, tenant_id),
                )

            self.db.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=FEATURE_ID,
                resource_id=transfer_id,
                operation="transition_transfer",
                metadata={"status": effective_status, "protocol": protocol},
            )
            if verified_held_bytes is not None:
                self.db.record_usage(
                    connection=conn,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_id=FEATURE_ID,
                    resource_id=transfer_id,
                    operation="verified_held_artifact",
                    units=float(verified_held_bytes),
                    unit_kind="bytes",
                    cost_usd=0.0,
                    metadata={"release_status": "held", "billing_authoritative": False},
                )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=transfer_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={
                    "id": transfer_id,
                    "action": (
                        "artifact_verified_held"
                        if verified_held_bytes is not None
                        else "transition_transfer"
                    ),
                    **(
                        {"release_status": "held"}
                        if verified_held_bytes is not None
                        else {}
                    ),
                    "status": effective_status,
                    "protocol": protocol,
                    "degraded_fallback_used": bool(degraded_flag),
                    "audit_checksum": new_checksum,
                },
            )
            return self._read_transfer(
                tenant_id=tenant_id, transfer_id=transfer_id, connection=conn
            )

    def verified_artifact_identity(
        self, *, tenant_id: str, transfer_id: str, expected_version: int
    ) -> dict[str, Any]:
        """Internal identity for the completed private file, never release authority."""
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Positive transfer version required.")
        transfer = self.get_transfer(tenant_id=tenant_id, transfer_id=transfer_id)
        if transfer["version"] != expected_version:
            raise OptimisticLockError(
                "Transfer version changed.", current_version=transfer["version"]
            )
        payload = transfer["payload"]
        digest = payload.get("artifact_sha256")
        size = payload.get("total_bytes")
        if (
            transfer["status"] != "completed"
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or type(size) is not int
            or size <= 0
        ):
            raise DomainValidationError(
                "A current completed artifact receipt is required.",
                code="ARTIFACT_NOT_READY",
            )
        return {
            "tenant_id": transfer["tenant_id"],
            "transfer_id": transfer["id"],
            "transfer_version": transfer["version"],
            "size_bytes": size,
            "sha256": digest,
            "release_status": "held",
        }

    def delete_transfer(
        self, *, tenant_id: str, actor_id: str, transfer_id: str
    ) -> dict[str, Any]:
        """Hard cascading delete preventing resurrection."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            transfer = self._read_transfer(
                tenant_id=tenant_id, transfer_id=transfer_id, connection=conn
            )
            if transfer["status"] not in {
                "queued",
                "cancelled",
                "degraded",
            } or transfer["payload"].get("artifact_sha256"):
                raise DomainValidationError(
                    "An active or held artifact requires a separate retention workflow.",
                    code="ARTIFACT_HELD",
                )
            conn.execute(
                "DELETE FROM supervideodownloader_core_f01_state_f01 WHERE id=? AND tenant_id=?",
                (transfer_id, tenant_id),
            )
            self.db.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=FEATURE_ID,
                resource_id=transfer_id,
                operation="delete_transfer",
            )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=transfer_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={"id": transfer_id, "action": "delete_transfer", "deleted": True},
            )
        return {"deleted": True, "id": transfer_id}

    @staticmethod
    def _serialize_row(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "target_url": row["target_url"],
            "protocol": row["protocol"],
            "stream_count": int(row["stream_count"]),
            "dag_nodes": json.loads(row["dag_nodes_json"]),
            "dag_edges": json.loads(row["dag_edges_json"]),
            "topo_order": json.loads(row["topo_order_json"]),
            "status": row["status"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "payload": json.loads(row["payload_json"]),
            "audit_checksum": row["audit_checksum"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
