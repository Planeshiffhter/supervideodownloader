"""R13-F54 owner-bound local resumable held upload; no unconfigured S3 signing."""

from __future__ import annotations
import hashlib
import re
import secrets
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F54"
EVENT_TYPE = "com.aether.r13.resumable_tus_v2_s3_presign_api.v1"
TUS_RESUMABLE_VERSION = "1.0.0"
MAX_CHUNK = 1024 * 1024
MAX_UPLOAD = 64 * MAX_CHUNK
MAX_OWNER_RESERVED = 128 * MAX_CHUNK
MAX_CHUNKS = 4096
_KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_. /-]{0,239}")
_DIGEST = re.compile(r"[a-f0-9]{64}")


def _error(message, code):
    return DomainValidationError(message, code=code)


class TusPresignUploadService:
    """Transactional private bytes, exact resumable offsets and no release."""

    def __init__(self, db: Batch3SqliteDatabase, *, limiter=None):
        self.db = db
        self.limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _row(self, tenant, actor, uid):
        row = self.db.conn.execute(
            """SELECT u.*,o.expected_sha256 FROM svd_b3_tus_uploads u JOIN svd_b3_f54_owners o USING(upload_id)
            WHERE u.upload_id=? AND u.tenant_id=? AND o.tenant_id=? AND o.actor_id=? AND u.deleted=0""",
            (uid, tenant, tenant, actor),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Private upload not found.")
        return row

    @staticmethod
    def _report(row):
        return {
            "upload_id": row["upload_id"],
            "tenant_id": row["tenant_id"],
            "object_key": row["object_key"],
            "upload_length": row["upload_length"],
            "upload_offset": row["upload_offset"],
            "tus_version": row["tus_version"],
            "presign_ttl_seconds": row["presign_ttl_seconds"],
            "final_sha256_hex": row["final_sha256_hex"],
            "expected_sha256": row["expected_sha256"],
            "status": row["status"],
            "version": row["version"],
            "release_authorized": False,
            "s3_presign_available": False,
        }

    @staticmethod
    def _chunk(row):
        return {
            k: row[k]
            for k in (
                "chunk_id",
                "upload_id",
                "tenant_id",
                "byte_offset",
                "byte_length",
                "chunk_sha256_hex",
                "created_at",
            )
        }

    def create_upload(
        self,
        tenant_id,
        actor_id,
        *,
        object_key,
        upload_length,
        presign_ttl_seconds=900,
        idempotency_key=None,
        expected_sha256=None,
    ):
        if (
            not isinstance(tenant_id, str)
            or not tenant_id
            or len(tenant_id) > 160
            or not isinstance(actor_id, str)
            or not actor_id
            or len(actor_id) > 160
        ):
            raise _error("Invalid owner scope.", "INVALID_OWNER")
        if (
            not isinstance(object_key, str)
            or not _KEY.fullmatch(object_key)
            or any(
                part in {"", ".", ".."} or part.endswith((" ", "."))
                for part in object_key.split("/")
            )
        ):
            raise _error("Invalid logical object label.", "INVALID_OBJECT_KEY")
        if type(upload_length) is not int or not 1 <= upload_length <= MAX_UPLOAD:
            raise _error("Upload length must be bounded.", "INVALID_UPLOAD_LENGTH")
        if (
            type(presign_ttl_seconds) is not int
            or not 30 <= presign_ttl_seconds <= 86400
        ):
            raise _error("Invalid legacy TTL metadata.", "INVALID_PRESIGN_TTL")
        if expected_sha256 is not None and (
            not isinstance(expected_sha256, str)
            or not _DIGEST.fullmatch(expected_sha256)
        ):
            raise _error("Expected SHA-256 must be lowercase hex.", "INVALID_DIGEST")
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", idempotency_key)
        ):
            raise _error("Invalid idempotency key.", "INVALID_KEY")
        req = dict(
            actor_id=actor_id,
            object_key=object_key,
            upload_length=upload_length,
            presign_ttl_seconds=presign_ttl_seconds,
            expected_sha256=expected_sha256,
        )
        with self.db.transaction():
            hit = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=req,
            )
            if hit:
                self._row(tenant_id, actor_id, hit.body["upload_id"])
                return hit.status, hit.body
            self.limiter.consume(tenant_id)
            reserved = self.db.conn.execute(
                """SELECT COUNT(*) AS total,COALESCE(SUM(u.upload_length),0) AS reserved FROM svd_b3_tus_uploads u
                JOIN svd_b3_f54_owners o USING(upload_id) WHERE o.tenant_id=? AND o.actor_id=? AND u.deleted=0""",
                (tenant_id, actor_id),
            ).fetchone()
            if (
                reserved["total"] >= 32
                or reserved["reserved"] + upload_length > MAX_OWNER_RESERVED
            ):
                raise _error("Owner intake capacity exceeded.", "UPLOAD_CAPACITY")
            uid = "tus_" + secrets.token_hex(16)
            now = utc_now_iso()
            self.db.conn.execute(
                """INSERT INTO svd_b3_tus_uploads
                (upload_id,tenant_id,object_key,upload_length,tus_version,presign_ttl_seconds,status,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'in_progress',?,?)""",
                (
                    uid,
                    tenant_id,
                    object_key,
                    upload_length,
                    TUS_RESUMABLE_VERSION,
                    presign_ttl_seconds,
                    now,
                    now,
                ),
            )
            self.db.conn.execute(
                "INSERT INTO svd_b3_f54_owners VALUES(?,?,?,?)",
                (uid, tenant_id, actor_id, expected_sha256),
            )
            self.db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=uid,
                data={"action": "upload_created", "upload_id": uid},
            )
            result = self._report(self._row(tenant_id, actor_id, uid))
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=req,
                response_status=201,
                response_body=result,
            )
            return 201, result

    def list_uploads(self, tenant_id, actor_id=None):
        if not actor_id:
            return []
        return [
            self._report(row)
            for row in self.db.conn.execute(
                """SELECT u.*,o.expected_sha256 FROM svd_b3_tus_uploads u
            JOIN svd_b3_f54_owners o USING(upload_id) WHERE u.tenant_id=? AND o.tenant_id=? AND o.actor_id=? AND u.deleted=0 ORDER BY u.created_at DESC LIMIT 32""",
                (tenant_id, tenant_id, actor_id),
            )
        ]

    def get_upload(self, tenant_id, upload_id, *, actor_id=None):
        return self._report(self._row(tenant_id, actor_id, upload_id))

    def get_assembled_file_path(self, tenant_id, upload_id, *, actor_id=None):
        self._row(tenant_id, actor_id, upload_id)
        raise _error(
            "No filesystem projection or release is configured.", "PROJECTION_DISABLED"
        )

    def _digest(self, uid, expected_size):
        digest = hashlib.sha256()
        offset = 0
        rows = self.db.conn.execute(
            """SELECT c.*,p.payload FROM svd_b3_tus_chunks c JOIN svd_b3_f54_payloads p USING(chunk_id)
            WHERE c.upload_id=? AND p.upload_id=c.upload_id AND p.byte_offset=c.byte_offset
            AND length(p.payload) BETWEEN 1 AND 1048576 ORDER BY c.byte_offset""",
            (uid,),
        )
        count = 0
        for row in rows:
            count += 1
            data = row["payload"]
            if (
                count > MAX_CHUNKS
                or row["byte_offset"] != offset
                or len(data) != row["byte_length"]
                or sha256_hex(data) != row["chunk_sha256_hex"]
            ):
                raise _error("Stored chunk integrity mismatch.", "UPLOAD_INTEGRITY")
            offset += len(data)
            if offset > expected_size:
                raise _error("Stored length mismatch.", "UPLOAD_INTEGRITY")
            digest.update(data)
        if offset != expected_size:
            raise _error("Stored length mismatch.", "UPLOAD_INTEGRITY")
        actual_count = self.db.conn.execute(
            "SELECT COUNT(*) FROM svd_b3_tus_chunks WHERE upload_id=?", (uid,)
        ).fetchone()[0]
        if actual_count != count:
            raise _error("Stored chunk count mismatch.", "UPLOAD_INTEGRITY")
        return digest.hexdigest()

    def append_chunk(
        self,
        tenant_id,
        actor_id,
        upload_id,
        *,
        upload_offset,
        chunk_bytes,
        expected_version,
    ):
        if not isinstance(chunk_bytes, bytes) or not 1 <= len(chunk_bytes) <= MAX_CHUNK:
            raise _error(
                "Empty or oversized chunk.",
                "TUS_EMPTY_CHUNK" if not chunk_bytes else "TUS_CHUNK_EXCEEDED",
            )
        if type(upload_offset) is not int or upload_offset < 0:
            raise _error("Invalid upload offset.", "TUS_OFFSET_MISMATCH")
        if type(expected_version) is not int or expected_version < 1:
            raise _error("Invalid expected version.", "INVALID_VERSION")
        size = len(chunk_bytes)
        digest = sha256_hex(chunk_bytes)
        with self.db.transaction():
            current = self._row(tenant_id, actor_id, upload_id)
            old = self.db.conn.execute(
                """SELECT c.*,p.payload FROM svd_b3_tus_chunks c JOIN svd_b3_f54_payloads p USING(chunk_id)
                WHERE c.upload_id=? AND p.upload_id=c.upload_id AND c.byte_offset=? AND p.byte_offset=c.byte_offset
                AND length(p.payload) BETWEEN 1 AND 1048576""",
                (upload_id, upload_offset),
            ).fetchone()
            if old:
                if (
                    old["byte_length"] != size
                    or old["chunk_sha256_hex"] != digest
                    or old["payload"] != chunk_bytes
                ):
                    raise _error("Chunk replay conflicts.", "TUS_REPLAY_CONFLICT")
                if current["upload_offset"] == current["upload_length"]:
                    if (
                        self._digest(upload_id, current["upload_length"])
                        != current["final_sha256_hex"]
                    ):
                        raise _error("Final digest changed.", "UPLOAD_INTEGRITY")
                return dict(
                    self._report(current), chunk=self._chunk(old), replayed=True
                )
            if current["version"] != expected_version:
                raise OptimisticLockError(
                    "Version conflict.", current_version=current["version"]
                )
            if current["status"] != "in_progress":
                raise _error("Upload no longer accepts chunks.", "TUS_UPLOAD_COMPLETED")
            if upload_offset != current["upload_offset"]:
                raise _error("Offset mismatch.", "TUS_OFFSET_MISMATCH")
            if upload_offset + size > current["upload_length"]:
                raise _error("Chunk exceeds declared length.", "TUS_LENGTH_EXCEEDED")
            if (
                self.db.conn.execute(
                    "SELECT COUNT(*) FROM svd_b3_tus_chunks WHERE upload_id=?",
                    (upload_id,),
                ).fetchone()[0]
                >= MAX_CHUNKS
            ):
                raise _error("Chunk capacity reached.", "UPLOAD_CAPACITY")
            self.limiter.consume(tenant_id)
            cid = "chk_" + secrets.token_hex(16)
            now = utc_now_iso()
            self.db.conn.execute(
                "INSERT INTO svd_b3_tus_chunks VALUES(?,?,?,?,?,?,?)",
                (cid, upload_id, tenant_id, upload_offset, size, digest, now),
            )
            self.db.conn.execute(
                "INSERT INTO svd_b3_f54_payloads VALUES(?,?,?,?)",
                (cid, upload_id, upload_offset, chunk_bytes),
            )
            offset = upload_offset + size
            final = None
            status = "in_progress"
            if offset == current["upload_length"]:
                final = self._digest(upload_id, offset)
                expected = current["expected_sha256"]
                status = (
                    "received_held"
                    if expected is None
                    else (
                        "verified_held"
                        if expected == final
                        else "integrity_failed_held"
                    )
                )
            self.db.conn.execute(
                "UPDATE svd_b3_tus_uploads SET upload_offset=?,final_sha256_hex=?,status=?,version=version+1,updated_at=? WHERE upload_id=?",
                (offset, final, status, now, upload_id),
            )
            self.db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=cid,
                actor_id=actor_id,
                bytes_transferred=0,
                bytes_saved=0,
                units_consumed=0,
            )
            self.db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=upload_id,
                data={
                    "action": "upload_held" if final else "chunk_appended",
                    "upload_id": upload_id,
                    "byte_offset": upload_offset,
                    "byte_length": size,
                    "status": status,
                },
            )
            chunk = self.db.conn.execute(
                "SELECT * FROM svd_b3_tus_chunks WHERE chunk_id=?", (cid,)
            ).fetchone()
            return dict(
                self._report(self._row(tenant_id, actor_id, upload_id)),
                chunk=self._chunk(chunk),
                replayed=False,
            )

    def list_chunks(self, tenant_id, upload_id, *, actor_id=None):
        self._row(tenant_id, actor_id, upload_id)
        return [
            self._chunk(row)
            for row in self.db.conn.execute(
                "SELECT * FROM svd_b3_tus_chunks WHERE upload_id=? ORDER BY byte_offset",
                (upload_id,),
            )
        ]

    def verify_upload(self, tenant_id, actor_id, upload_id):
        with self.db.transaction():
            row = self._row(tenant_id, actor_id, upload_id)
            if row["upload_offset"] != row["upload_length"]:
                raise _error("Upload is incomplete.", "UPLOAD_INCOMPLETE")
            actual = self._digest(upload_id, row["upload_length"])
            if actual != row["final_sha256_hex"]:
                raise _error("Final digest changed.", "UPLOAD_INTEGRITY")
            return {
                "upload_id": upload_id,
                "stored_sha256": actual,
                "stored_bytes": row["upload_length"],
                "expected_digest_matches": row["expected_sha256"] == actual,
                "release_authorized": False,
            }

    def generate_presigned_url(self, tenant_id, actor_id, upload_id, **kwargs):
        self._row(tenant_id, actor_id, upload_id)
        raise _error(
            "No trusted provider presign adapter is configured.", "PRESIGN_UNAVAILABLE"
        )

    def verify_presigned_url(self, tenant_id, upload_id, *, actor_id=None, **kwargs):
        self._row(tenant_id, actor_id, upload_id)
        raise _error(
            "No trusted provider presign adapter is configured.", "PRESIGN_UNAVAILABLE"
        )

    def delete_upload(self, tenant_id, actor_id, upload_id, *, expected_version):
        with self.db.transaction():
            row = self._row(tenant_id, actor_id, upload_id)
            if type(expected_version) is not int or row["version"] != expected_version:
                raise OptimisticLockError(
                    "Version conflict.", current_version=row["version"]
                )
            self.db.conn.execute(
                "DELETE FROM svd_b3_tus_chunks WHERE upload_id=?", (upload_id,)
            )
            self.db.conn.execute(
                "UPDATE svd_b3_tus_uploads SET deleted=1,status='deleted',version=version+1,updated_at=? WHERE upload_id=?",
                (utc_now_iso(), upload_id),
            )
            self.db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=upload_id,
                data={"action": "upload_deleted", "upload_id": upload_id},
            )
            return {"deleted": True, "upload_id": upload_id}
