"""R13-F48 — Growing-File Live Stream Ingest service."""

from __future__ import annotations

import hmac
import re
import secrets
import struct
from urllib.parse import urlsplit

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F48"
EVENT_TYPE = "com.aether.r13.growing_file_live_stream_ingest.v1"
INGEST_TO_EDIT_SLA_MS = 2000.0
MIN_STREAM_TOKEN_LEN = 16
MAX_SEGMENT = 1024 * 1024
MAX_TOTAL = 64 * MAX_SEGMENT
MAX_SEGMENTS = 4096
_MAX_UINT32 = 0xFFFFFFFF
_MIN_BOX_HEADER_BYTES = 8
_MFHD_BOX_BYTES = 16
_MIN_MOOF_BOX_BYTES = _MIN_BOX_HEADER_BYTES + _MFHD_BOX_BYTES


def build_mp4_moof_segment(moof_sequence: int, media_payload: bytes) -> bytes:
    """Build a synthetic structural fixture; not playable media."""
    if type(moof_sequence) is not int or not 1 <= moof_sequence <= _MAX_UINT32:
        raise DomainValidationError(
            "moof_sequence must be an unsigned 32-bit integer.",
            code="INVALID_MOOF_SEQUENCE",
        )
    if (
        not isinstance(media_payload, bytes)
        or not 1 <= len(media_payload) <= MAX_SEGMENT - 32
    ):
        raise DomainValidationError("Invalid synthetic fragment bounds.")
    mfhd_body = struct.pack(">II", 0, moof_sequence)
    mfhd_box = (
        struct.pack(">I4s", _MIN_BOX_HEADER_BYTES + len(mfhd_body), b"mfhd") + mfhd_body
    )
    moof_box = (
        struct.pack(">I4s", _MIN_BOX_HEADER_BYTES + len(mfhd_box), b"moof") + mfhd_box
    )
    mdat_box = (
        struct.pack(">I4s", _MIN_BOX_HEADER_BYTES + len(media_payload), b"mdat")
        + media_payload
    )
    return moof_box + mdat_box


def parse_mp4_moof_segment(payload_bytes: bytes) -> tuple[bool, int | None, str]:
    """Review bounded moof/mfhd/mdat structure only, not codec or timeline validity."""
    if not isinstance(payload_bytes, bytes) or len(payload_bytes) > MAX_SEGMENT:
        return False, None, "invalid_segment_bounds"
    total_len = len(payload_bytes)
    if total_len < _MIN_BOX_HEADER_BYTES:
        return False, None, "truncated_segment"

    if payload_bytes[4:8] != b"moof":
        return False, None, "raw_segment"

    moof_size, _ = struct.unpack(">I4s", payload_bytes[0:8])
    if moof_size < _MIN_MOOF_BOX_BYTES or moof_size > total_len:
        return False, None, "corrupted_mp4_moof_box"

    mfhd_sequence: int | None = None
    offset = _MIN_BOX_HEADER_BYTES
    while offset < moof_size:
        if moof_size - offset < _MIN_BOX_HEADER_BYTES:
            return False, None, "corrupted_mp4_moof_box"
        child_size, child_type = struct.unpack(
            ">I4s", payload_bytes[offset : offset + 8]
        )
        if child_size < _MIN_BOX_HEADER_BYTES or offset + child_size > moof_size:
            return False, None, "corrupted_mp4_moof_box"
        if child_type == b"mfhd":
            if child_size != _MFHD_BOX_BYTES or mfhd_sequence is not None:
                return False, None, "corrupted_mp4_moof_box"
            flags, mfhd_sequence = struct.unpack(
                ">II", payload_bytes[offset + 8 : offset + 16]
            )
            if flags != 0 or mfhd_sequence == 0:
                return False, None, "corrupted_mp4_moof_box"
        offset += child_size

    if mfhd_sequence is None or offset != moof_size:
        return False, None, "corrupted_mp4_moof_box"

    mdat_offset = moof_size
    if total_len - mdat_offset < _MIN_BOX_HEADER_BYTES:
        return False, None, "corrupted_mp4_moof_box"

    mdat_size, mdat_type = struct.unpack(
        ">I4s", payload_bytes[mdat_offset : mdat_offset + 8]
    )
    if mdat_type != b"mdat" or mdat_size <= _MIN_BOX_HEADER_BYTES:
        return False, None, "corrupted_mp4_moof_box"
    if mdat_offset + mdat_size != total_len:
        return False, None, "corrupted_mp4_moof_box"

    return True, mfhd_sequence, "iso_bmff_moof"


def detect_moof_qc_glitch(
    payload_bytes: bytes,
    *,
    expected_min_bytes: int = 8,
) -> tuple[bool, str]:
    """Detect truncated or corrupted fMP4 moof fragment payloads."""
    if len(payload_bytes) < expected_min_bytes:
        return (
            True,
            f"Truncated moof fragment: {len(payload_bytes)} bytes < {expected_min_bytes} minimum.",
        )
    if all(byte == 0 for byte in payload_bytes):
        return True, "All-zero null moof fragment detected."
    if all(byte == 0xFF for byte in payload_bytes):
        return True, "All-0xFF corrupted moof fragment detected."
    return False, ""


def ident(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value)
        or ".." in value
    ):
        raise DomainValidationError("Invalid identifier.")
    return value


def integer(value, min_value, max_value):
    if type(value) is not int or not min_value <= value <= max_value:
        raise DomainValidationError("Invalid integer.")
    return value


def locator(value):
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 2048
        or not value.isascii()
        or any(c.isspace() for c in value)
    ):
        raise DomainValidationError("Invalid inert source locator.")
    validate_public_https_url(value)
    parsed = urlsplit(value)
    if (
        parsed.query
        or parsed.fragment
        or not re.fullmatch(r"[A-Za-z0-9.-]+", parsed.netloc)
    ):
        raise DomainValidationError("Locator cannot contain credentials or query.")
    return sha256_hex(value)


class LiveStreamIngestService:
    """Private bounded local fragment retention, no media release or external stream."""

    def __init__(self, db: Batch2SqliteDatabase, *, limiter=None, breaker=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    def guard(self, tenant, actor):
        ident(tenant)
        ident(actor)
        self._limiter.consume(tenant)

    def row(self, tenant, actor, ingest):
        row = self._db.conn.execute(
            """SELECT i.*,o.actor_id FROM svd_b2_live_ingests i JOIN svd_b2_f48_local_owners o
            ON i.ingest_id=o.ingest_id AND i.tenant_id=o.tenant_id
            WHERE i.tenant_id=? AND o.actor_id=? AND i.ingest_id=? AND i.deleted=0""",
            (ident(tenant), ident(actor), ident(ingest)),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Local ingest not found.")
        return row

    def doc(self, row):
        return {
            "ingest_id": row["ingest_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "stream_name": row["stream_name"],
            "moof_sequence": row["moof_sequence"],
            "committed_bytes": row["committed_bytes"],
            "checkpoint_sha256": row["checkpoint_sha256"],
            "ingest_to_edit_ms": None,
            "sla_met": None,
            "qc_glitch_flagged": bool(row["qc_glitch_flagged"]),
            "qc_notes": row["qc_notes"],
            "status": row["status"],
            "version": row["version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "retention": "private_sqlite",
            "release_authorized": False,
            "media_decoded": False,
            "network_verified": False,
        }

    def get_ingest(self, tenant_id, ingest_id, *, actor_id):
        return self.doc(self.row(tenant_id, actor_id, ingest_id))

    def list_ingests(self, tenant_id, *, actor_id):
        rows = self._db.conn.execute(
            """SELECT i.*,o.actor_id FROM svd_b2_live_ingests i JOIN svd_b2_f48_local_owners o
            ON i.ingest_id=o.ingest_id AND i.tenant_id=o.tenant_id WHERE i.tenant_id=? AND o.actor_id=? AND i.deleted=0
            ORDER BY i.created_at DESC LIMIT 100""",
            (ident(tenant_id), ident(actor_id)),
        ).fetchall()
        return [self.doc(r) for r in rows]

    def create_ingest(
        self,
        tenant_id,
        actor_id,
        *,
        stream_name,
        source_url,
        stream_token=None,
        idempotency_key=None,
    ):
        self.guard(tenant_id, actor_id)
        try:
            ident(stream_name)
        except DomainValidationError:
            raise DomainValidationError(
                "Invalid stream name.", code="INVALID_STREAM_NAME"
            ) from None
        locator_hash = locator(source_url)
        if stream_token is not None and (
            not isinstance(stream_token, str)
            or not re.fullmatch(r"[A-Za-z0-9._~-]{16,256}", stream_token)
        ):
            raise DomainValidationError(
                "Invalid optional stream token.", code="WEAK_STREAM_TOKEN"
            )
        token_hash = (
            ""
            if stream_token is None
            else hmac_sha256_hex(self._db.signing_secret, stream_token)
        )
        key = (
            None
            if idempotency_key is None
            else sha256_hex(f"f48-v2\0{actor_id}\0{ident(idempotency_key)}")
        )
        payload = {
            "actor_id": actor_id,
            "stream_name": stream_name,
            "locator_digest": locator_hash,
            "token_hash": token_hash,
        }
        with self._db.transaction() as conn:
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=key,
                request_payload=payload,
            )
            if hit is not None:
                try:
                    self.row(tenant_id, actor_id, hit.body["ingest_id"])
                except ResourceNotFoundError:
                    raise DomainValidationError(
                        "Local ingest retired.", code="STALE_RECEIPT"
                    ) from None
                return hit.status, hit.body
            ingest = "ing_" + secrets.token_hex(16)
            now = utc_now_iso()
            conn.execute(
                """INSERT INTO svd_b2_live_ingests
                (ingest_id,tenant_id,stream_name,source_url,token_hash,checkpoint_sha256,status,created_at,updated_at)
                VALUES (?,?,?,'',?,?,'local_held',?,?)""",
                (ingest, tenant_id, stream_name, token_hash, sha256_hex(b""), now, now),
            )
            conn.execute(
                "INSERT INTO svd_b2_f48_local_owners VALUES (?,?,?,?)",
                (ingest, tenant_id, actor_id, locator_hash),
            )
            record = self.get_ingest(tenant_id, ingest, actor_id=actor_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=ingest,
                data={"action": "local_ingest_created", "actor_id": actor_id},
            )
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=key,
                request_payload=payload,
                response_status=201,
                response_body=record,
            )
            return 201, record

    def append_moof_checkpoint(
        self,
        tenant_id,
        actor_id,
        ingest_id,
        *,
        payload_bytes,
        moof_sequence,
        expected_version,
        corrupt_tail=False,
        stream_token=None,
    ):
        self.guard(tenant_id, actor_id)
        integer(moof_sequence, 1, MAX_SEGMENTS)
        integer(expected_version, 1, 2**63 - 1)
        if (
            not isinstance(payload_bytes, bytes)
            or not 1 <= len(payload_bytes) <= MAX_SEGMENT
            or type(corrupt_tail) is not bool
        ):
            raise DomainValidationError("Invalid local fragment bounds.")
        with self._db.transaction() as conn:
            row = self.row(tenant_id, actor_id, ingest_id)
            if row["token_hash"] and (
                not isinstance(stream_token, str)
                or len(stream_token) > 256
                or not hmac.compare_digest(
                    row["token_hash"],
                    hmac_sha256_hex(self._db.signing_secret, stream_token),
                )
            ):
                raise DomainValidationError(
                    "Stream token required.", code="INVALID_STREAM_TOKEN"
                )
            parsed, seq, fmt = parse_mp4_moof_segment(payload_bytes)
            glitch, _ = detect_moof_qc_glitch(payload_bytes)
            actual = sha256_hex(payload_bytes)
            if moof_sequence <= row["moof_sequence"]:
                existing = conn.execute(
                    "SELECT s.segment_sha256,p.payload FROM svd_b2_live_segments s JOIN svd_b2_f48_retained_segments p ON p.segment_id=s.segment_id WHERE s.ingest_id=? AND s.moof_sequence=?",
                    (ingest_id, moof_sequence),
                ).fetchone()
                if (
                    existing is None
                    or existing["segment_sha256"] != actual
                    or existing["payload"] != payload_bytes
                    or corrupt_tail
                ):
                    raise DomainValidationError(
                        "Conflicting fragment replay.",
                        code="NON_MONOTONIC_MOOF_SEQUENCE",
                    )
                return self.doc(row) | {"replayed": True}
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Ingest changed.", current_version=row["version"]
                )
            if moof_sequence != row["moof_sequence"] + 1:
                raise DomainValidationError(
                    "Fragment sequence must be contiguous.",
                    code="NON_MONOTONIC_MOOF_SEQUENCE",
                )
            now = utc_now_iso()
            if corrupt_tail or glitch or not parsed or seq != moof_sequence:
                opened = self._breaker.record_failure(tenant_id)
                degraded = opened or self._breaker.is_degraded(tenant_id)
                conn.execute(
                    """UPDATE svd_b2_live_ingests SET qc_glitch_flagged=1,qc_notes='Invalid fragment structure or sequence',
                                status=?, version=version+1,updated_at=? WHERE ingest_id=?""",
                    ("degraded" if degraded else "local_held", now, ingest_id),
                )
                self._db.emit_cloudevent(
                    tenant_id=tenant_id,
                    event_type=EVENT_TYPE,
                    subject=ingest_id,
                    data={
                        "action": "moof_rollback",
                        "actor_id": actor_id,
                        "circuit_degraded": degraded,
                    },
                )
                return self.get_ingest(tenant_id, ingest_id, actor_id=actor_id)
            if row["committed_bytes"] + len(payload_bytes) > MAX_TOTAL:
                raise DomainValidationError("Private retention bound exceeded.")
            segment = "seg_" + secrets.token_hex(16)
            chain = sha256_hex(
                f"{row['checkpoint_sha256']}:{moof_sequence}:".encode() + payload_bytes
            )
            conn.execute(
                "INSERT INTO svd_b2_live_segments VALUES (?,?,?,?,?,?,?,?,1,?)",
                (
                    segment,
                    ingest_id,
                    tenant_id,
                    moof_sequence,
                    row["committed_bytes"],
                    len(payload_bytes),
                    fmt,
                    actual,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO svd_b2_f48_retained_segments VALUES (?,?)",
                (segment, payload_bytes),
            )
            conn.execute(
                """UPDATE svd_b2_live_ingests SET moof_sequence=?,committed_bytes=committed_bytes+?,checkpoint_sha256=?,
                qc_glitch_flagged=0,qc_notes='',status='local_held',version=version+1,updated_at=? WHERE ingest_id=?""",
                (moof_sequence, len(payload_bytes), chain, now, ingest_id),
            )
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=ingest_id,
                actor_id=actor_id,
                units_consumed=0,
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=ingest_id,
                data={
                    "action": "moof_checkpoint",
                    "actor_id": actor_id,
                    "segment_id": segment,
                    "sequence": moof_sequence,
                },
            )
            result = self.get_ingest(tenant_id, ingest_id, actor_id=actor_id) | {
                "replayed": False
            }
        self._breaker.record_success(tenant_id)
        return result

    def list_segments(self, tenant_id, ingest_id, *, actor_id):
        with self._db.transaction():
            self.row(tenant_id, actor_id, ingest_id)
            return [
                dict(r) | {"qc_passed": bool(r["qc_passed"])}
                for r in self._db.conn.execute(
                    "SELECT * FROM svd_b2_live_segments WHERE tenant_id=? AND ingest_id=? ORDER BY moof_sequence",
                    (tenant_id, ingest_id),
                )
            ]

    def inspect_retention(self, tenant_id, actor_id, ingest_id):
        """Recompute exact stored fragment identities and chain, without releasing bytes."""
        with self._db.transaction():
            current = self.row(tenant_id, actor_id, ingest_id)
            chain = sha256_hex(b"")
            import hashlib

            whole = hashlib.sha256()
            offset = 0
            count = 0
            rows = self._db.conn.execute(
                """SELECT s.*,p.payload FROM svd_b2_live_segments s
                LEFT JOIN svd_b2_f48_retained_segments p ON p.segment_id=s.segment_id
                WHERE s.tenant_id=? AND s.ingest_id=? ORDER BY s.moof_sequence""",
                (tenant_id, ingest_id),
            )
            for r in rows:
                raw = r["payload"]
                count += 1
                if (
                    not isinstance(raw, bytes)
                    or len(raw) != r["byte_length"]
                    or r["byte_offset"] != offset
                    or r["moof_sequence"] != count
                    or sha256_hex(raw) != r["segment_sha256"]
                    or parse_mp4_moof_segment(raw) != (True, count, "iso_bmff_moof")
                ):
                    raise DomainValidationError("Retained fragment integrity mismatch.")
                whole.update(raw)
                chain = sha256_hex(f"{chain}:{count}:".encode() + raw)
                offset += len(raw)
            if (
                count != current["moof_sequence"]
                or offset != current["committed_bytes"]
                or chain != current["checkpoint_sha256"]
            ):
                raise DomainValidationError("Checkpoint integrity mismatch.")
            return {
                "ingest_id": ingest_id,
                "retained_bytes": offset,
                "fragment_count": count,
                "retained_sha256": whole.hexdigest(),
                "checkpoint_sha256": chain,
                "release_authorized": False,
            }

    def delete_ingest(self, tenant_id, actor_id, ingest_id, *, expected_version):
        self.guard(tenant_id, actor_id)
        integer(expected_version, 1, 2**63 - 1)
        with self._db.transaction() as conn:
            row = self.row(tenant_id, actor_id, ingest_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Ingest changed.", current_version=row["version"]
                )
            conn.execute(
                "DELETE FROM svd_b2_f48_retained_segments WHERE segment_id IN (SELECT segment_id FROM svd_b2_live_segments WHERE ingest_id=? AND tenant_id=?)",
                (ingest_id, tenant_id),
            )
            conn.execute(
                "UPDATE svd_b2_live_ingests SET deleted=1,status='deleted',token_hash='',version=version+1,updated_at=? WHERE ingest_id=?",
                (utc_now_iso(), ingest_id),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=ingest_id,
                data={"action": "local_ingest_retired", "actor_id": actor_id},
            )
            return {"deleted": True, "ingest_id": ingest_id}
