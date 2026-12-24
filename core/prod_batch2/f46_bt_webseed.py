"""F46: owner-scoped local swarm manifest and piece review; no network or release."""

from __future__ import annotations

import hmac
import json
import math
import re
import secrets
from urllib.parse import urlsplit

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F46"
EVENT_TYPE = "com.aether.r13.bittorrent_webseed_hybrid_swarm.v1"
MAX_PIECE = 1024 * 1024
MAX_PIECES = 4096
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise DomainValidationError("Invalid identifier.")
    return value


def digest(value):
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise DomainValidationError("Expected SHA-256 hexadecimal digest.")
    return value.lower()


def number(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise DomainValidationError("Invalid bounded integer.")
    return value


def locator_digest(value):
    # Inert metadata, never resolved or fetched. Do not retain potentially private paths.
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or not value.isascii()
        or any(c.isspace() for c in value)
    ):
        raise DomainValidationError("Invalid locator.")
    try:
        parsed = urlsplit(value)
        if (
            parsed.query
            or parsed.fragment
            or not re.fullmatch(r"[A-Za-z0-9.-]+", parsed.netloc)
        ):
            raise ValueError
        validate_public_https_url(value)
    except ValueError:
        raise DomainValidationError(
            "Expected inert HTTPS locator without credentials."
        ) from None
    return sha256_hex(value)


def score_peer_quality(
    *, peer_throughput_mbps: float, packet_loss_pct: float, rtt_ms: float
) -> float:
    metrics = ((peer_throughput_mbps, 1e6), (packet_loss_pct, 100), (rtt_ms, 1e6))
    if any(
        type(v) not in (int, float) or not 0 <= v <= cap or not math.isfinite(v)
        for v, cap in metrics
    ):
        raise DomainValidationError("Invalid reported peer telemetry.")
    return round(
        0.5 * min(1.0, peer_throughput_mbps / 250.0)
        + 0.3 * max(0.0, 1.0 - packet_loss_pct / 20.0)
        + 0.2 * max(0.0, 1.0 - rtt_ms / 500.0),
        4,
    )


class BitTorrentWebSeedService:
    def __init__(self, db: Batch2SqliteDatabase, *, limiter=None, breaker=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    def guard(self, tenant):
        identifier(tenant)
        if self._breaker.is_degraded(tenant):
            raise RateLimitExceededError(
                "Review is temporarily limited.", retry_after_seconds=30
            )
        self._limiter.consume(tenant)

    def row(self, tenant, actor, swarm):
        row = self._db.conn.execute(
            """SELECT s.*, o.actor_id FROM svd_b2_bt_swarms s JOIN svd_b2_f46_review_owners o
               ON s.swarm_id=o.swarm_id AND s.tenant_id=o.tenant_id
               WHERE s.tenant_id=? AND o.actor_id=? AND s.swarm_id=? AND s.deleted=0""",
            (identifier(tenant), identifier(actor), identifier(swarm)),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Local swarm review not found.")
        return row

    def record(self, row):
        # These counters describe only locally verified byte lengths with declared source labels.
        return {
            "swarm_id": row["swarm_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "info_hash_sha256": row["info_hash_sha256"],
            "piece_size_bytes": row["piece_size_bytes"],
            "piece_hashes_sha256": json.loads(row["piece_hashes_json"]),
            "bytes_total": row["bytes_total"],
            "local_bytes_verified": row["bytes_from_peers"] + row["bytes_from_webseed"],
            "reported_peer_label_bytes": row["bytes_from_peers"],
            "reported_webseed_label_bytes": row["bytes_from_webseed"],
            "bytes_from_peers": 0,
            "bytes_from_webseed": 0,
            "origin_offload_pct": None,
            "offload_sla_met": None,
            "route_mode": "local_review",
            "status": row["status"],
            "version": row["version"],
            "manifest_trusted": False,
            "network_verified": False,
            "artifact_retained": False,
            "release_authorized": False,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_swarm(self, tenant_id, swarm_id, *, actor_id):
        return self.record(self.row(tenant_id, actor_id, swarm_id))

    def list_swarms(self, tenant_id, *, actor_id):
        rows = self._db.conn.execute(
            """SELECT s.*, o.actor_id FROM svd_b2_bt_swarms s JOIN svd_b2_f46_review_owners o
               ON s.swarm_id=o.swarm_id AND s.tenant_id=o.tenant_id
               WHERE s.tenant_id=? AND o.actor_id=? AND s.deleted=0 ORDER BY s.created_at DESC LIMIT 100""",
            (identifier(tenant_id), identifier(actor_id)),
        ).fetchall()
        return [self.record(r) for r in rows]

    def create_swarm(
        self,
        tenant_id,
        actor_id,
        *,
        info_hash_sha256,
        tracker_url,
        webseed_url,
        bytes_total,
        piece_size_bytes=262144,
        piece_hashes_sha256=None,
        private_tracker_tls=True,
        isp_throttled=False,
        idempotency_key=None,
    ):
        self.guard(tenant_id)
        identifier(actor_id)
        root = digest(info_hash_sha256)
        tracker = locator_digest(tracker_url)
        seed = locator_digest(webseed_url)
        if private_tracker_tls is not True or type(isp_throttled) is not bool:
            raise DomainValidationError(
                "TLS requirement and reported throttle flag must be explicit booleans."
            )
        number(piece_size_bytes, 1, MAX_PIECE)
        number(bytes_total, 1, piece_size_bytes * MAX_PIECES)
        count = (bytes_total + piece_size_bytes - 1) // piece_size_bytes
        if (
            not isinstance(piece_hashes_sha256, list)
            or len(piece_hashes_sha256) != count
        ):
            raise DomainValidationError(
                "Exactly one digest per declared piece is required."
            )
        hashes = [digest(h) for h in piece_hashes_sha256]
        payload = {
            "actor": actor_id,
            "root": root,
            "tracker": tracker,
            "seed": seed,
            "total": bytes_total,
            "piece_size": piece_size_bytes,
            "hashes": hashes,
            "reported_throttle": isp_throttled,
            "review_version": 2,
        }
        if idempotency_key is not None:
            idempotency_key = sha256_hex(
                f"f46-v2\0{actor_id}\0{identifier(idempotency_key)}"
            )
        with self._db.transaction() as conn:
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=payload,
            )
            if hit is not None:
                try:
                    self.row(tenant_id, actor_id, hit.body["swarm_id"])
                except ResourceNotFoundError:
                    raise DomainValidationError(
                        "Review retired.", code="STALE_RECEIPT"
                    ) from None
                return hit.status, hit.body
            swarm = "bt_" + secrets.token_hex(16)
            now = utc_now_iso()
            conn.execute(
                """INSERT INTO svd_b2_bt_swarms
                (swarm_id,tenant_id,info_hash_sha256,tracker_url,webseed_url,private_tracker_tls,route_mode,piece_size_bytes,piece_hashes_json,bytes_total,status,created_at,updated_at)
                VALUES (?,?,?,'','',1,'local_review',?,?,?,'review_pending',?,?)""",
                (
                    swarm,
                    tenant_id,
                    root,
                    piece_size_bytes,
                    json.dumps(hashes),
                    bytes_total,
                    now,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO svd_b2_f46_review_owners VALUES (?,?,?,?,?)",
                (swarm, tenant_id, actor_id, tracker, seed),
            )
            doc = self.get_swarm(tenant_id, swarm, actor_id=actor_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=swarm,
                data={"action": "review_created", "actor_id": actor_id},
            )
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=payload,
                response_status=201,
                response_body=doc,
            )
            return 201, doc

    def schedule_next_piece(
        self,
        tenant_id,
        swarm_id,
        *,
        actor_id,
        peer_throughput_mbps,
        packet_loss_pct,
        rtt_ms,
    ):
        quality = score_peer_quality(
            peer_throughput_mbps=peer_throughput_mbps,
            packet_loss_pct=packet_loss_pct,
            rtt_ms=rtt_ms,
        )
        with self._db.transaction():
            doc = self.get_swarm(tenant_id, swarm_id, actor_id=actor_id)
            done = {
                r["piece_index"]
                for r in self.list_pieces(tenant_id, swarm_id, actor_id=actor_id)
            }
            next_index = next(
                (i for i in range(len(doc["piece_hashes_sha256"])) if i not in done),
                None,
            )
            result = {
                "swarm_id": swarm_id,
                "next_piece_index": next_index,
                "review_complete": next_index is None,
                "reported_peer_quality_score": quality,
                "route_mode": "local_review",
                "network_verified": False,
            }
            if next_index is not None:
                start = next_index * doc["piece_size_bytes"]
                result |= {
                    "byte_start": start,
                    "byte_end": min(doc["bytes_total"], start + doc["piece_size_bytes"])
                    - 1,
                }
            return result

    def ingest_verified_piece(
        self,
        tenant_id,
        actor_id,
        swarm_id,
        *,
        piece_index,
        source,
        piece_bytes,
        expected_version,
    ):
        self.guard(tenant_id)
        identifier(actor_id)
        number(expected_version, 1, 2**63 - 1)
        if source not in ("peer", "webseed") or not isinstance(piece_bytes, bytes):
            raise DomainValidationError("Expected bytes and declared source label.")
        if not 1 <= len(piece_bytes) <= MAX_PIECE:
            raise DomainValidationError("Piece exceeds local review bounds.")
        actual = sha256_hex(piece_bytes)
        with self._db.transaction() as conn:
            current = self.get_swarm(tenant_id, swarm_id, actor_id=actor_id)
            hashes = current["piece_hashes_sha256"]
            number(piece_index, 0, len(hashes) - 1)
            expected_length = min(
                current["piece_size_bytes"],
                current["bytes_total"] - piece_index * current["piece_size_bytes"],
            )
            if len(piece_bytes) != expected_length or not hmac.compare_digest(
                actual, hashes[piece_index]
            ):
                self._breaker.record_failure(tenant_id)
                raise DomainValidationError(
                    "Piece does not match declared size/hash.",
                    code="PIECE_HASH_MISMATCH",
                )
            existing = conn.execute(
                "SELECT * FROM svd_b2_bt_pieces WHERE tenant_id=? AND swarm_id=? AND piece_index=?",
                (tenant_id, swarm_id, piece_index),
            ).fetchone()
            if existing is not None:
                if (
                    existing["source"] != source
                    or existing["byte_length"] != len(piece_bytes)
                    or existing["verified_sha256"] != actual
                ):
                    raise DomainValidationError("Conflicting piece replay.")
                return current | {
                    "verified_piece": self.piece_record(existing),
                    "replayed": True,
                }
            if current["version"] != expected_version:
                raise OptimisticLockError(
                    "Review changed.", current_version=current["version"]
                )
            if current["status"] != "review_pending":
                raise DomainValidationError("Review is no longer pending.")
            now = utc_now_iso()
            piece_id = "pc_" + secrets.token_hex(16)
            conn.execute(
                "INSERT INTO svd_b2_bt_pieces VALUES (?,?,?,?,?,?,?,?)",
                (
                    piece_id,
                    swarm_id,
                    tenant_id,
                    piece_index,
                    source,
                    len(piece_bytes),
                    actual,
                    now,
                ),
            )
            count = conn.execute(
                "SELECT COUNT(*) FROM svd_b2_bt_pieces WHERE tenant_id=? AND swarm_id=?",
                (tenant_id, swarm_id),
            ).fetchone()[0]
            conn.execute(
                """UPDATE svd_b2_bt_swarms SET bytes_from_peers=bytes_from_peers+?,
                bytes_from_webseed=bytes_from_webseed+?, status=?, version=version+1, updated_at=? WHERE swarm_id=? AND tenant_id=?""",
                (
                    len(piece_bytes) if source == "peer" else 0,
                    len(piece_bytes) if source == "webseed" else 0,
                    "reviewed_held" if count == len(hashes) else "review_pending",
                    now,
                    swarm_id,
                    tenant_id,
                ),
            )
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=swarm_id,
                actor_id=actor_id,
                units_consumed=0,
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=swarm_id,
                data={
                    "action": "local_piece_reviewed",
                    "actor_id": actor_id,
                    "piece_index": piece_index,
                },
            )
            doc = self.get_swarm(tenant_id, swarm_id, actor_id=actor_id)
            row = conn.execute(
                "SELECT * FROM svd_b2_bt_pieces WHERE piece_record_id=?", (piece_id,)
            ).fetchone()
            return doc | {"verified_piece": self.piece_record(row), "replayed": False}

    def piece_record(self, row):
        return {
            "piece_record_id": row["piece_record_id"],
            "piece_index": row["piece_index"],
            "declared_source": row["source"],
            "byte_length": row["byte_length"],
            "verified_sha256": row["verified_sha256"],
            "created_at": row["created_at"],
        }

    def list_pieces(self, tenant_id, swarm_id, *, actor_id):
        self.row(tenant_id, actor_id, swarm_id)
        return [
            self.piece_record(row)
            for row in self._db.conn.execute(
                "SELECT * FROM svd_b2_bt_pieces WHERE tenant_id=? AND swarm_id=? ORDER BY piece_index",
                (tenant_id, swarm_id),
            ).fetchall()
        ]

    async def fetch_webseed_range_http(self, tenant_id, actor_id, swarm_id, **kwargs):
        self.row(tenant_id, actor_id, swarm_id)
        raise DomainValidationError(
            "External transport is unavailable in local review.",
            code="TRANSPORT_UNAVAILABLE",
        )

    def record_swarm_transfer(self, tenant_id, actor_id, swarm_id, **kwargs):
        self.row(tenant_id, actor_id, swarm_id)
        raise DomainValidationError(
            "Reported counters cannot establish verified transfer.",
            code="UNVERIFIED_TRANSFER",
        )

    def delete_swarm(self, tenant_id, actor_id, swarm_id, *, expected_version):
        self.guard(tenant_id)
        number(expected_version, 1, 2**63 - 1)
        with self._db.transaction() as conn:
            row = self.row(tenant_id, actor_id, swarm_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Review changed.", current_version=row["version"]
                )
            conn.execute(
                "UPDATE svd_b2_bt_swarms SET deleted=1,version=version+1,updated_at=? WHERE swarm_id=? AND tenant_id=?",
                (utc_now_iso(), swarm_id, tenant_id),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=swarm_id,
                data={"action": "review_retired", "actor_id": actor_id},
            )
            return {
                "swarm_id": swarm_id,
                "deleted": True,
                "version": expected_version + 1,
            }
