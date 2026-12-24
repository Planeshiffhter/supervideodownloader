"""F49: owner-scoped opaque client-ciphertext storage, no server keys or plaintext."""

from __future__ import annotations

import base64
import re
import secrets

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F49"
EVENT_TYPE = "com.aether.r13.r08_client_side_e2ee_streaming.v1"
CIPHER_SUITE = "aes256_gcm_client"
NONCE_LEN_BYTES = 12
MAX_CIPHERTEXT = 262144 + 16
MAX_BYTES = 16 * 1024 * 1024
MAX_CHUNKS = 4096


def ident(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise DomainValidationError("Invalid identifier.")
    return value


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise DomainValidationError("Invalid integer.")
    return value


class E2eeStreamingService:
    """Server metadata and opaque receipts; client must authenticate with its own key."""

    def __init__(self, db: Batch2SqliteDatabase, *, limiter=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def guard(self, tenant, actor):
        ident(tenant)
        ident(actor)
        self._limiter.consume(tenant)

    def row(self, tenant, actor, stream):
        row = self._db.conn.execute(
            "SELECT * FROM svd_b2_f49_streams WHERE tenant_id=? AND actor_id=? AND stream_id=? AND retired=0",
            (ident(tenant), ident(actor), ident(stream)),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Client ciphertext stream not found.")
        return row

    def doc(self, row):
        return {
            "stream_id": row["stream_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "client_key_id": row["client_key_id"],
            "cipher_suite": CIPHER_SUITE,
            "version": row["version"],
            "chunk_count": row["chunk_count"],
            "ciphertext_bytes": row["ciphertext_bytes"],
            "server_key_retained": False,
            "server_authentication_verified": False,
            "zero_knowledge_certified": False,
            "plaintext_bytes": None,
            "cpu_overhead_pct": None,
            "release_authorized": False,
            "status": "opaque_held",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_stream(self, tenant_id, stream_id, *, actor_id):
        return self.doc(self.row(tenant_id, actor_id, stream_id))

    def list_streams(self, tenant_id, *, actor_id):
        return [
            self.doc(r)
            for r in self._db.conn.execute(
                "SELECT * FROM svd_b2_f49_streams WHERE tenant_id=? AND actor_id=? AND retired=0 ORDER BY created_at DESC LIMIT 100",
                (ident(tenant_id), ident(actor_id)),
            )
        ]

    def create_stream(
        self,
        tenant_id,
        actor_id,
        *,
        client_key_id=None,
        cipher_suite=CIPHER_SUITE,
        idempotency_key=None,
        kms_key_id=None,
    ):
        self.guard(tenant_id, actor_id)
        if (
            cipher_suite != CIPHER_SUITE
            or kms_key_id is not None
            or not isinstance(client_key_id, str)
            or not re.fullmatch(r"[0-9a-f]{32}", client_key_id)
        ):
            raise DomainValidationError(
                "Only new client-key AES-GCM streams are supported."
            )
        key = (
            None
            if idempotency_key is None
            else sha256_hex(f"f49-v2\0{actor_id}\0{ident(idempotency_key)}")
        )
        payload = {
            "actor_id": actor_id,
            "client_key_id": client_key_id,
            "cipher_suite": CIPHER_SUITE,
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
                    self.row(tenant_id, actor_id, hit.body["stream_id"])
                except ResourceNotFoundError:
                    raise DomainValidationError(
                        "Stream retired.", code="STALE_RECEIPT"
                    ) from None
                return hit.status, hit.body
            if conn.execute(
                "SELECT 1 FROM svd_b2_f49_streams WHERE tenant_id=? AND actor_id=? AND client_key_id=?",
                (tenant_id, actor_id, client_key_id),
            ).fetchone():
                raise DomainValidationError(
                    "Client key identifier already used; create a fresh client key."
                )
            stream = "e2ee_" + secrets.token_hex(16)
            now = utc_now_iso()
            conn.execute(
                "INSERT INTO svd_b2_f49_streams (stream_id,tenant_id,actor_id,client_key_id,created_at,updated_at) VALUES (?,?,?,?,?,?)",
                (stream, tenant_id, actor_id, client_key_id, now, now),
            )
            record = self.get_stream(tenant_id, stream, actor_id=actor_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=stream,
                data={"action": "opaque_stream_created", "actor_id": actor_id},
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

    def receipt(self, row):
        return {
            "stream_id": row["stream_id"],
            "chunk_index": row["chunk_index"],
            "nonce_hex": row["nonce"].hex(),
            "ciphertext_sha256": row["ciphertext_sha256"],
            "ciphertext_length": len(row["ciphertext"]),
            "server_authentication_verified": False,
            "created_at": row["created_at"],
        }

    def append_ciphertext(
        self,
        tenant_id,
        actor_id,
        stream_id,
        *,
        chunk_index,
        expected_version,
        nonce,
        ciphertext,
    ):
        self.guard(tenant_id, actor_id)
        integer(chunk_index, 1, MAX_CHUNKS)
        integer(expected_version, 1, 2**63 - 1)
        if (
            not isinstance(nonce, bytes)
            or len(nonce) != NONCE_LEN_BYTES
            or not isinstance(ciphertext, bytes)
            or not 17 <= len(ciphertext) <= MAX_CIPHERTEXT
        ):
            raise DomainValidationError("Invalid bounded opaque AES-GCM envelope.")
        digest = sha256_hex(ciphertext)
        with self._db.transaction() as conn:
            current = self.row(tenant_id, actor_id, stream_id)
            old = conn.execute(
                "SELECT * FROM svd_b2_f49_chunks WHERE stream_id=? AND chunk_index=?",
                (stream_id, chunk_index),
            ).fetchone()
            if old is not None:
                if (
                    old["nonce"] != nonce
                    or old["ciphertext"] != ciphertext
                    or old["ciphertext_sha256"] != digest
                ):
                    raise DomainValidationError("Conflicting chunk replay.")
                return self.doc(current) | {
                    "receipt": self.receipt(old),
                    "replayed": True,
                }
            if expected_version != current["version"]:
                raise OptimisticLockError(
                    "Stream changed.", current_version=current["version"]
                )
            if chunk_index != current["chunk_count"] + 1:
                raise DomainValidationError("Chunk index must be contiguous.")
            if current["ciphertext_bytes"] + len(ciphertext) > MAX_BYTES:
                raise DomainValidationError("Ciphertext storage limit reached.")
            if conn.execute(
                "SELECT 1 FROM svd_b2_f49_chunks WHERE stream_id=? AND nonce=?",
                (stream_id, nonce),
            ).fetchone():
                raise DomainValidationError("Nonce already used in stream.")
            now = utc_now_iso()
            conn.execute(
                "INSERT INTO svd_b2_f49_chunks VALUES (?,?,?,?,?,?)",
                (stream_id, chunk_index, nonce, ciphertext, digest, now),
            )
            conn.execute(
                "UPDATE svd_b2_f49_streams SET ciphertext_bytes=ciphertext_bytes+?,chunk_count=chunk_count+1,version=version+1,updated_at=? WHERE stream_id=?",
                (len(ciphertext), now, stream_id),
            )
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=stream_id,
                actor_id=actor_id,
                units_consumed=0,
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=stream_id,
                data={
                    "action": "opaque_chunk_stored",
                    "actor_id": actor_id,
                    "chunk_index": chunk_index,
                },
            )
            record = conn.execute(
                "SELECT * FROM svd_b2_f49_chunks WHERE stream_id=? AND chunk_index=?",
                (stream_id, chunk_index),
            ).fetchone()
            return self.get_stream(tenant_id, stream_id, actor_id=actor_id) | {
                "receipt": self.receipt(record),
                "replayed": False,
            }

    def get_ciphertext(self, tenant_id, actor_id, stream_id, *, chunk_index):
        integer(chunk_index, 1, MAX_CHUNKS)
        with self._db.transaction() as conn:
            self.row(tenant_id, actor_id, stream_id)
            r = conn.execute(
                "SELECT * FROM svd_b2_f49_chunks WHERE stream_id=? AND chunk_index=?",
                (stream_id, chunk_index),
            ).fetchone()
            if r is None:
                raise ResourceNotFoundError("Opaque chunk not found.")
            if sha256_hex(r["ciphertext"]) != r["ciphertext_sha256"]:
                raise DomainValidationError("Stored ciphertext digest mismatch.")
            return self.receipt(r) | {
                "ciphertext_base64": base64.b64encode(r["ciphertext"]).decode("ascii")
            }

    def delete_stream(self, tenant_id, actor_id, stream_id, *, expected_version):
        self.guard(tenant_id, actor_id)
        integer(expected_version, 1, 2**63 - 1)
        with self._db.transaction() as conn:
            row = self.row(tenant_id, actor_id, stream_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Stream changed.", current_version=row["version"]
                )
            conn.execute(
                "DELETE FROM svd_b2_f49_chunks WHERE stream_id=?", (stream_id,)
            )
            conn.execute(
                "UPDATE svd_b2_f49_streams SET retired=1,version=version+1,updated_at=? WHERE stream_id=?",
                (utc_now_iso(), stream_id),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=stream_id,
                data={"action": "opaque_stream_retired", "actor_id": actor_id},
            )
            return {"stream_id": stream_id, "deleted": True, "crypto_shredded": False}

    def encrypt_chunk(self, tenant_id, actor_id, stream_id, **kwargs):
        self.row(tenant_id, actor_id, stream_id)
        raise DomainValidationError("Server-side plaintext encryption is unavailable.")

    def decrypt_chunk(self, tenant_id, actor_id, stream_id, **kwargs):
        self.row(tenant_id, actor_id, stream_id)
        raise DomainValidationError("Server-side decryption is unavailable.")

    def rotate_kms_key(self, tenant_id, actor_id, stream_id, **kwargs):
        self.row(tenant_id, actor_id, stream_id)
        raise DomainValidationError("Server KMS cannot rotate a client-only key.")
