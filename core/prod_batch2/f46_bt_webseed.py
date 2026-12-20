"""R13-F46: BitTorrent/WebSeed Hybrid Swarm — Live SQLite service with piece SHA-256 verification, R38 peer scoring, async HTTP WebSeed range fetcher & R28 VPN fallback."""

from __future__ import annotations

import hmac
import json
import re
import secrets
from typing import Any

import aiohttp

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F46"
EVENT_TYPE = "com.aether.r13.bittorrent_webseed_hybrid_swarm.v1"
ORIGIN_OFFLOAD_SLA_PCT = 60.0
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
VALID_STATUSES = frozenset({"active", "completed", "paused", "failed"})


def score_peer_quality(
    *,
    peer_throughput_mbps: float,
    packet_loss_pct: float,
    rtt_ms: float,
) -> float:
    """R38 peer-quality scorer returning a normalized [0.0, 1.0] quality index."""
    if (
        peer_throughput_mbps < 0
        or packet_loss_pct < 0
        or packet_loss_pct > 100
        or rtt_ms < 0
    ):
        raise DomainValidationError(
            "Peer telemetry values must be valid non-negative metrics."
        )
    tp_score = min(1.0, peer_throughput_mbps / 250.0)
    loss_penalty = max(0.0, 1.0 - (packet_loss_pct / 20.0))
    rtt_penalty = max(0.0, 1.0 - (rtt_ms / 500.0))
    return round(0.5 * tp_score + 0.3 * loss_penalty + 0.2 * rtt_penalty, 4)


class BitTorrentWebSeedService:
    """Live SQLite-backed R13-F46 hybrid BitTorrent/HTTP3 WebSeed swarm orchestrator."""

    def __init__(
        self,
        db: Batch2SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
        breaker: TenantSlidingCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        return {
            "swarm_id": str(row["swarm_id"]),
            "tenant_id": str(row["tenant_id"]),
            "info_hash_sha256": str(row["info_hash_sha256"]),
            "tracker_url": str(row["tracker_url"]),
            "webseed_url": str(row["webseed_url"]),
            "private_tracker_tls": bool(row["private_tracker_tls"]),
            "route_mode": str(row["route_mode"]),
            "peer_quality_score": float(row["peer_quality_score"]),
            "piece_size_bytes": int(row["piece_size_bytes"]),
            "piece_hashes_sha256": json.loads(row["piece_hashes_json"]),
            "bytes_total": int(row["bytes_total"]),
            "bytes_from_peers": int(row["bytes_from_peers"]),
            "bytes_from_webseed": int(row["bytes_from_webseed"]),
            "origin_offload_pct": float(row["origin_offload_pct"]),
            "offload_sla_met": float(row["origin_offload_pct"])
            >= ORIGIN_OFFLOAD_SLA_PCT,
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_swarm(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        info_hash_sha256: str,
        tracker_url: str,
        webseed_url: str,
        bytes_total: int,
        piece_size_bytes: int = 262144,
        piece_hashes_sha256: list[str] | None = None,
        private_tracker_tls: bool = True,
        isp_throttled: bool = False,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._limiter.consume(tenant_id)
        clean_hash = info_hash_sha256.strip().lower()
        if not _HEX64_RE.fullmatch(clean_hash):
            raise DomainValidationError(
                "info_hash_sha256 must be a 64-character SHA-256 hex digest."
            )
        safe_tracker = validate_public_https_url(tracker_url)
        safe_webseed = validate_public_https_url(webseed_url)
        if not private_tracker_tls:
            raise DomainValidationError(
                "Private tracker TLS is mandatory for BitTorrent/WebSeed swarms.",
                code="TLS_REQUIRED",
            )
        if bytes_total <= 0:
            raise DomainValidationError("bytes_total must be a positive integer.")
        if piece_size_bytes <= 0:
            raise DomainValidationError("piece_size_bytes must be a positive integer.")

        normalized_pieces: list[str] = []
        if piece_hashes_sha256 is not None:
            for digest in piece_hashes_sha256:
                cleaned = digest.strip().lower()
                if not _HEX64_RE.fullmatch(cleaned):
                    raise DomainValidationError(
                        "Every piece hash in piece_hashes_sha256 must be a 64-character SHA-256 hex digest."
                    )
                normalized_pieces.append(cleaned)

        req_payload = {
            "info_hash_sha256": clean_hash,
            "tracker_url": safe_tracker,
            "webseed_url": safe_webseed,
            "bytes_total": bytes_total,
            "piece_size_bytes": piece_size_bytes,
            "piece_hashes_sha256": normalized_pieces,
            "private_tracker_tls": private_tracker_tls,
            "isp_throttled": isp_throttled,
        }
        hit = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        degraded = self._breaker.is_degraded(tenant_id)
        route_mode = (
            "r28_vpn_tunnel" if (isp_throttled or degraded) else "direct_hybrid"
        )
        if isp_throttled:
            self._breaker.record_failure(tenant_id)

        swarm_id = f"bt_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b2_bt_swarms (
                swarm_id, tenant_id, info_hash_sha256, tracker_url, webseed_url,
                private_tracker_tls, route_mode, peer_quality_score, piece_size_bytes,
                piece_hashes_json, bytes_total, bytes_from_peers, bytes_from_webseed,
                origin_offload_pct, status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, 0.0, ?, ?, ?, 0, 0, 0.0, 'active', 1, 0, ?, ?)
            """,
            (
                swarm_id,
                tenant_id,
                clean_hash,
                safe_tracker,
                safe_webseed,
                route_mode,
                piece_size_bytes,
                json.dumps(normalized_pieces),
                bytes_total,
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=swarm_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        record = self.get_swarm(tenant_id, swarm_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=swarm_id,
            data={"action": "created", "route_mode": route_mode},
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

    def list_swarms(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b2_bt_swarms
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_swarm(self, tenant_id: str, swarm_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b2_bt_swarms
            WHERE tenant_id = ? AND swarm_id = ? AND deleted = 0
            """,
            (tenant_id, swarm_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Swarm '{swarm_id}' not found.")
        return self._row_to_dict(row)

    def schedule_next_piece(
        self,
        tenant_id: str,
        swarm_id: str,
        *,
        peer_throughput_mbps: float,
        packet_loss_pct: float,
        rtt_ms: float,
    ) -> dict[str, Any]:
        """Choose peer vs HTTP/3 WebSeed for the next unverified piece based on R38 peer score."""
        swarm = self.get_swarm(tenant_id, swarm_id)
        quality = score_peer_quality(
            peer_throughput_mbps=peer_throughput_mbps,
            packet_loss_pct=packet_loss_pct,
            rtt_ms=rtt_ms,
        )
        done_rows = self._db.conn.execute(
            "SELECT piece_index FROM svd_b2_bt_pieces WHERE tenant_id = ? AND swarm_id = ?",
            (tenant_id, swarm_id),
        ).fetchall()
        done_indices = {int(r["piece_index"]) for r in done_rows}
        total_pieces = max(
            len(swarm["piece_hashes_sha256"]),
            (swarm["bytes_total"] + swarm["piece_size_bytes"] - 1)
            // swarm["piece_size_bytes"],
        )
        next_index = next(
            (i for i in range(total_pieces) if i not in done_indices), None
        )
        if next_index is None:
            return {"swarm_id": swarm_id, "completed": True, "next_piece_index": None}
        byte_start = next_index * swarm["piece_size_bytes"]
        byte_end = min(
            swarm["bytes_total"] - 1, byte_start + swarm["piece_size_bytes"] - 1
        )
        source = (
            "peer"
            if (quality >= 0.55 and not self._breaker.is_degraded(tenant_id))
            else "webseed"
        )
        return {
            "swarm_id": swarm_id,
            "completed": False,
            "next_piece_index": next_index,
            "selected_source": source,
            "peer_quality_score": quality,
            "byte_start": byte_start,
            "byte_end": byte_end,
            "route_mode": "r28_vpn_tunnel"
            if self._breaker.is_degraded(tenant_id)
            else swarm["route_mode"],
        }

    def ingest_verified_piece(
        self,
        tenant_id: str,
        actor_id: str,
        swarm_id: str,
        *,
        piece_index: int,
        source: str,
        piece_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        """Cryptographically verify a downloaded piece against its SHA-256 manifest and persist it."""
        self._limiter.consume(tenant_id)
        current = self.get_swarm(tenant_id, swarm_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        clean_source = source.strip().lower()
        if clean_source not in {"peer", "webseed"}:
            raise DomainValidationError("source must be 'peer' or 'webseed'.")
        if piece_index < 0 or not piece_bytes:
            raise DomainValidationError(
                "piece_index must be >= 0 and piece_bytes non-empty."
            )

        actual_sha = sha256_hex(piece_bytes)
        hashes = current["piece_hashes_sha256"]
        if hashes:
            if piece_index >= len(hashes):
                raise DomainValidationError(
                    f"piece_index {piece_index} exceeds manifest piece count {len(hashes)}."
                )
            if not hmac.compare_digest(actual_sha, hashes[piece_index]):
                self._breaker.record_failure(tenant_id)
                raise DomainValidationError(
                    f"Piece {piece_index} failed SHA-256 integrity verification.",
                    code="PIECE_HASH_MISMATCH",
                )

        existing_piece = self._db.conn.execute(
            """
            SELECT piece_record_id FROM svd_b2_bt_pieces
            WHERE tenant_id = ? AND swarm_id = ? AND piece_index = ?
            """,
            (tenant_id, swarm_id, piece_index),
        ).fetchone()
        if existing_piece is not None:
            raise DomainValidationError(
                f"Piece {piece_index} was already verified for swarm '{swarm_id}'.",
                code="DUPLICATE_PIECE",
            )

        piece_len = len(piece_bytes)
        new_peer_bytes = current["bytes_from_peers"] + (
            piece_len if clean_source == "peer" else 0
        )
        new_ws_bytes = current["bytes_from_webseed"] + (
            piece_len if clean_source == "webseed" else 0
        )
        combined = new_peer_bytes + new_ws_bytes
        if combined > current["bytes_total"]:
            raise DomainValidationError("Piece byte length exceeds swarm bytes_total.")

        now = utc_now_iso()
        piece_record_id = f"pc_{secrets.token_hex(8)}"
        self._db.conn.execute(
            """
            INSERT INTO svd_b2_bt_pieces (
                piece_record_id, swarm_id, tenant_id, piece_index, source,
                byte_length, verified_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                piece_record_id,
                swarm_id,
                tenant_id,
                piece_index,
                clean_source,
                piece_len,
                actual_sha,
                now,
            ),
        )
        offload_pct = (
            round((new_peer_bytes / combined) * 100.0, 2) if combined > 0 else 0.0
        )
        next_status = "completed" if combined == current["bytes_total"] else "active"
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_bt_swarms
            SET bytes_from_peers = ?, bytes_from_webseed = ?, origin_offload_pct = ?,
                status = ?, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND swarm_id = ? AND version = ? AND deleted = 0
            """,
            (
                new_peer_bytes,
                new_ws_bytes,
                offload_pct,
                next_status,
                now,
                tenant_id,
                swarm_id,
                expected_version,
            ),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=swarm_id,
            actor_id=actor_id,
            bytes_transferred=piece_len,
            bytes_saved=piece_len if clean_source == "peer" else 0,
            units_consumed=1,
        )
        updated = self.get_swarm(tenant_id, swarm_id)
        updated["verified_piece"] = {
            "piece_record_id": piece_record_id,
            "piece_index": piece_index,
            "source": clean_source,
            "verified_sha256": actual_sha,
            "byte_length": piece_len,
        }
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=swarm_id,
            data={
                "action": "piece_verified",
                "piece_index": piece_index,
                "source": clean_source,
            },
        )
        return updated

    def list_pieces(self, tenant_id: str, swarm_id: str) -> list[dict[str, Any]]:
        self.get_swarm(tenant_id, swarm_id)
        rows = self._db.conn.execute(
            """
            SELECT piece_record_id, piece_index, source, byte_length, verified_sha256, created_at
            FROM svd_b2_bt_pieces
            WHERE tenant_id = ? AND swarm_id = ?
            ORDER BY piece_index ASC
            """,
            (tenant_id, swarm_id),
        ).fetchall()
        return [dict(r) for r in rows]

    async def fetch_webseed_range_http(
        self,
        tenant_id: str,
        actor_id: str,
        swarm_id: str,
        *,
        piece_index: int,
        expected_version: int,
        webseed_url_override: str | None = None,
        allow_loopback_for_test: bool = False,
        timeout_seconds: float = 10.0,
    ) -> dict[str, Any]:
        """Fetch an actual HTTP byte-range piece from the WebSeed origin and SHA-256 verify it."""
        swarm = self.get_swarm(tenant_id, swarm_id)
        target_url = (
            webseed_url_override.strip()
            if webseed_url_override is not None
            else swarm["webseed_url"]
        )
        if not allow_loopback_for_test:
            target_url = validate_public_https_url(target_url)

        byte_start = piece_index * swarm["piece_size_bytes"]
        byte_end = min(
            swarm["bytes_total"] - 1, byte_start + swarm["piece_size_bytes"] - 1
        )
        headers = {"Range": f"bytes={byte_start}-{byte_end}"}
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with (
            aiohttp.ClientSession(timeout=timeout) as session,
            session.get(target_url, headers=headers) as resp,
        ):
            if resp.status not in {200, 206}:
                self._breaker.record_failure(tenant_id)
                raise DomainValidationError(
                    f"WebSeed origin returned HTTP {resp.status}.",
                    code="WEBSEED_UPSTREAM_ERROR",
                )
            raw = await resp.read()
        return self.ingest_verified_piece(
            tenant_id,
            actor_id,
            swarm_id,
            piece_index=piece_index,
            source="webseed",
            piece_bytes=raw,
            expected_version=expected_version,
        )

    def record_swarm_transfer(
        self,
        tenant_id: str,
        actor_id: str,
        swarm_id: str,
        *,
        bytes_from_peers: int,
        bytes_from_webseed: int,
        expected_version: int,
        peer_throughput_mbps: float = 180.0,
        packet_loss_pct: float = 0.5,
        rtt_ms: float = 35.0,
        isp_throttled: bool = False,
    ) -> dict[str, Any]:
        self._limiter.consume(tenant_id)
        current = self.get_swarm(tenant_id, swarm_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        if bytes_from_peers < 0 or bytes_from_webseed < 0:
            raise DomainValidationError("Transfer byte counts must be non-negative.")
        combined = bytes_from_peers + bytes_from_webseed
        if combined > current["bytes_total"]:
            raise DomainValidationError(
                "Combined peer + webseed bytes cannot exceed bytes_total."
            )

        quality = score_peer_quality(
            peer_throughput_mbps=peer_throughput_mbps,
            packet_loss_pct=packet_loss_pct,
            rtt_ms=rtt_ms,
        )
        offload_pct = (
            round((bytes_from_peers / combined) * 100.0, 2) if combined > 0 else 0.0
        )
        if isp_throttled:
            self._breaker.record_failure(tenant_id)
        else:
            self._breaker.record_success(tenant_id)
        route_mode = (
            "r28_vpn_tunnel"
            if (isp_throttled or self._breaker.is_degraded(tenant_id))
            else "direct_hybrid"
        )
        next_status = "completed" if combined == current["bytes_total"] else "active"

        delta_total = max(
            0, combined - (current["bytes_from_peers"] + current["bytes_from_webseed"])
        )
        delta_saved = max(0, bytes_from_peers - current["bytes_from_peers"])
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_bt_swarms
            SET bytes_from_peers = ?, bytes_from_webseed = ?, origin_offload_pct = ?,
                peer_quality_score = ?, route_mode = ?, status = ?,
                version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND swarm_id = ? AND version = ? AND deleted = 0
            """,
            (
                bytes_from_peers,
                bytes_from_webseed,
                offload_pct,
                quality,
                route_mode,
                next_status,
                utc_now_iso(),
                tenant_id,
                swarm_id,
                expected_version,
            ),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        if delta_total > 0 or delta_saved > 0:
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=swarm_id,
                actor_id=actor_id,
                bytes_transferred=delta_total,
                bytes_saved=delta_saved,
                units_consumed=1,
            )
        updated = self.get_swarm(tenant_id, swarm_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=swarm_id,
            data={
                "action": "progress",
                "origin_offload_pct": offload_pct,
                "route_mode": route_mode,
                "status": next_status,
            },
        )
        return updated

    def delete_swarm(
        self,
        tenant_id: str,
        actor_id: str,
        swarm_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_swarm(tenant_id, swarm_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        self._db.conn.execute(
            "DELETE FROM svd_b2_bt_pieces WHERE tenant_id = ? AND swarm_id = ?",
            (tenant_id, swarm_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_bt_swarms
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND swarm_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, swarm_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=swarm_id,
            data={"action": "deleted", "actor_id": actor_id},
        )
        return {"deleted": True, "swarm_id": swarm_id}
