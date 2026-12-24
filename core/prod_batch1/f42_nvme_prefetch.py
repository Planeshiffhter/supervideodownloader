"""R13-F42: bounded local range evidence; actual payload release is not implemented."""

from __future__ import annotations

import re
import secrets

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
MAX_RANGE = 8 * 1024 * 1024
MAX_OFFSET = 2**63 - 2
KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def validate_range(start, end, asset_size=None):
    if (
        type(start) is not int
        or type(end) is not int
        or not 0 <= start <= end <= MAX_OFFSET
        or end - start + 1 > MAX_RANGE
    ):
        raise DomainValidationError("Invalid or oversized range.")
    if asset_size is not None and (
        type(asset_size) is not int or not end < asset_size <= MAX_OFFSET + 1
    ):
        raise DomainValidationError("Range exceeds declared asset size.")


def predict_next_playhead_ranges(
    *, byte_start, byte_end, lookahead_windows=2, asset_size=None
):
    validate_range(byte_start, byte_end, asset_size)
    if type(lookahead_windows) is not int or not 1 <= lookahead_windows <= 8:
        raise DomainValidationError("Invalid lookahead.")
    if asset_size is None:
        return []  # No speculative requests without a known boundary.
    span = byte_end - byte_start + 1
    return [
        (start, min(start + span - 1, asset_size - 1))
        for start in range(
            byte_end + 1, min(asset_size, byte_end + 1 + span * lookahead_windows), span
        )
    ]


SELECT = """SELECT r.*,p.actor_id,p.asset_size FROM svd_b1_nvme_ranges r
LEFT JOIN svd_b1_f42_range_receipts p ON p.tenant_id=r.tenant_id AND p.range_id=r.range_id"""


class NvmeByteRangePrefetchService:
    """Record exact local byte evidence, not a hit or transport/SLA claim."""

    def __init__(self, db: Batch1SqliteDatabase, *, limiter=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    @staticmethod
    def _doc(row):
        verified = row["actor_id"] is not None
        doc = {
            k: row[k]
            for k in (
                "range_id",
                "tenant_id",
                "asset_key",
                "byte_start",
                "byte_end",
                "version",
                "created_at",
                "updated_at",
            )
        }
        doc.update(
            status="local_receipt" if verified else "legacy_unverified",
            content_sha256=row["content_sha256"] if verified else None,
            asset_size=row["asset_size"] if verified else None,
            arc_list=None,
            hit_count=0,
            p95_hit_ms=None,
            cache_payload_available=False,
            sla_met=None,
            release_authorized=False,
        )
        doc["predicted_next_ranges"] = (
            [
                list(pair)
                for pair in predict_next_playhead_ranges(
                    byte_start=row["byte_start"],
                    byte_end=row["byte_end"],
                    asset_size=row["asset_size"],
                )
            ]
            if verified
            else []
        )
        return doc

    def _find(self, conn, tenant, ident, actor=None):
        row = conn.execute(
            SELECT + " WHERE r.tenant_id=? AND r.range_id=? AND r.deleted=0",
            (tenant, ident),
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError("Range not found.")
        return row

    def prefetch_range(
        self,
        tenant_id,
        actor_id,
        *,
        asset_key,
        byte_start,
        byte_end,
        payload_bytes,
        idempotency_key=None,
        asset_size=None,
    ):
        self._limiter.consume(tenant_id)
        if (
            not isinstance(asset_key, str)
            or not KEY.fullmatch(asset_key)
            or ".." in asset_key
        ):
            raise DomainValidationError("Invalid opaque asset key.")
        validate_range(byte_start, byte_end, asset_size)
        if (
            not isinstance(payload_bytes, bytes)
            or len(payload_bytes) != byte_end - byte_start + 1
        ):
            raise DomainValidationError("Payload length does not match range.")
        digest = sha256_hex(payload_bytes)
        fp = dict(
            actor_id=actor_id,
            asset_key=asset_key,
            byte_start=byte_start,
            byte_end=byte_end,
            content_sha256=digest,
            asset_size=asset_size,
        )
        with self._db.transaction() as conn:
            replay = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=fp,
            )
            if replay:
                row = self._find(conn, tenant_id, replay.body["range_id"], actor_id)
                if row["content_sha256"] != digest or row["asset_size"] != asset_size:
                    raise DomainValidationError("Range receipt changed.")
                return replay.status, replay.body
            existing = conn.execute(
                SELECT
                + " WHERE r.tenant_id=? AND r.asset_key=? AND r.byte_start=? AND r.byte_end=?",
                (tenant_id, asset_key, byte_start, byte_end),
            ).fetchone()
            if existing and not existing["deleted"]:
                if (
                    existing["actor_id"] != actor_id
                    or existing["content_sha256"] != digest
                    or existing["asset_size"] != asset_size
                ):
                    raise DomainValidationError(
                        "Range conflicts with existing or unverified receipt."
                    )
                doc = self._doc(existing)
                self._db.save_idempotency(
                    tenant_id=tenant_id,
                    feature_id=FEATURE_ID,
                    idempotency_key=idempotency_key,
                    request_payload=fp,
                    response_status=200,
                    response_body=doc,
                )
                return 200, doc
            if existing:
                if existing["actor_id"] != actor_id:
                    raise DomainValidationError("Range slot is not owned.")
                conn.execute(
                    "DELETE FROM svd_b1_nvme_ranges WHERE tenant_id=? AND range_id=?",
                    (tenant_id, existing["range_id"]),
                )
            ident = "nvme_" + secrets.token_hex(8)
            now = utc_now_iso()
            conn.execute(
                "INSERT INTO svd_b1_nvme_ranges (range_id,tenant_id,asset_key,byte_start,byte_end,arc_list,hit_count,p95_hit_ms,content_sha256,version,deleted,created_at,updated_at) VALUES (?,?,?,?,?,'metadata_only',0,0,?,1,0,?,?)",
                (ident, tenant_id, asset_key, byte_start, byte_end, digest, now, now),
            )
            conn.execute(
                "INSERT INTO svd_b1_f42_range_receipts (tenant_id,range_id,actor_id,asset_size) VALUES (?,?,?,?)",
                (tenant_id, ident, actor_id, asset_size),
            )
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=ident,
                actor_id=actor_id,
                bytes_transferred=0,
                bytes_saved=0,
                units_consumed=0,
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=ident,
                data={"action": "local_range.recorded", "release_authorized": False},
            )
            doc = self._doc(self._find(conn, tenant_id, ident, actor_id))
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=fp,
                response_status=201,
                response_body=doc,
            )
            return 201, doc

    def list_ranges(self, tenant_id, *, asset_key=None, actor_id=None):
        with self._db.transaction() as conn:
            query = SELECT + " WHERE r.tenant_id=? AND r.deleted=0"
            params = [tenant_id]
            if asset_key is not None:
                query += " AND r.asset_key=?"
                params.append(asset_key)
            if actor_id is not None:
                query += " AND p.actor_id=?"
                params.append(actor_id)
            rows = conn.execute(
                query + " ORDER BY r.byte_start,r.range_id LIMIT 256", params
            ).fetchall()
            return [self._doc(row) for row in rows]

    def get_range(self, tenant_id, range_id, actor_id=None):
        with self._db.transaction() as conn:
            return self._doc(self._find(conn, tenant_id, range_id, actor_id))

    def delete_range(self, tenant_id, actor_id, range_id, *, expected_version):
        self._limiter.consume(tenant_id)
        with self._db.transaction() as conn:
            row = self._find(conn, tenant_id, range_id, actor_id)
            if type(expected_version) is not int or row["version"] != expected_version:
                raise OptimisticLockError(
                    "Version conflict.", current_version=row["version"]
                )
            conn.execute(
                "UPDATE svd_b1_nvme_ranges SET deleted=1,version=version+1,updated_at=? WHERE tenant_id=? AND range_id=?",
                (utc_now_iso(), tenant_id, range_id),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=range_id,
                data={"action": "local_range.evicted"},
            )
            return {"deleted": True, "range_id": range_id}
