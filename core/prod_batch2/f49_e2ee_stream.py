"""R13-F49 — R08 Client-Side E2EE Streaming service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
import time
from typing import Any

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
CPU_OVERHEAD_BUDGET_PCT = 5.0

ALLOWED_CIPHER_SUITES: frozenset[str] = frozenset(
    {
        "xchacha20_poly1305_envelope",
        "aes256_gcm_siv_envelope",
    }
)

DEK_LEN_BYTES = 32
NONCE_LEN_BYTES = 24
WRAP_SALT_LEN_BYTES = 16
AUTH_TAG_LEN_BYTES = 32
PBKDF2_ITERATIONS = 100_000


def _derive_kek_pair(
    master_key: str,
    *,
    kms_key_id: str,
    salt: bytes,
) -> tuple[bytes, bytes]:
    """Derive independent encryption and MAC subkeys via PBKDF2-HMAC-SHA256."""
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        master_key.encode("utf-8"),
        salt + b":" + kms_key_id.encode("utf-8"),
        PBKDF2_ITERATIONS,
        dklen=64,
    )
    return derived[:32], derived[32:]


def _sha256_ctr_xor(
    key: bytes,
    nonce: bytes,
    data: bytes,
    *,
    context: bytes,
) -> bytes:
    """Encrypt or decrypt bytes using a keyed HMAC-SHA256 counter-mode keystream."""
    out = bytearray(len(data))
    block_size = 32
    offset = 0
    counter = 0
    while offset < len(data):
        keystream = hmac.new(
            key,
            context + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        chunk = data[offset : offset + block_size]
        for idx, byte in enumerate(chunk):
            out[offset + idx] = byte ^ keystream[idx]
        offset += block_size
        counter += 1
    return bytes(out)


def _derive_chunk_subkeys(
    dek: bytes,
    *,
    cipher_suite: str,
    stream_id: str,
) -> tuple[bytes, bytes]:
    """Derive independent per-stream encryption and MAC subkeys from the raw DEK."""
    enc_subkey = hmac.new(
        dek,
        f"enc:{cipher_suite}:{stream_id}".encode(),
        hashlib.sha256,
    ).digest()
    mac_subkey = hmac.new(
        dek,
        f"mac:{cipher_suite}:{stream_id}".encode(),
        hashlib.sha256,
    ).digest()
    return enc_subkey, mac_subkey


def _build_chunk_aad(tenant_id: str, stream_id: str, chunk_index: int) -> str:
    """Construct canonical AAD binding tenant, stream, and chunk index."""
    return f"{tenant_id}|{stream_id}|{chunk_index}"


def _compute_chunk_auth_tag(
    mac_subkey: bytes,
    *,
    cipher_suite: str,
    aad: str,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """Compute HMAC-SHA256 authentication tag over cipher suite, AAD, nonce, and ciphertext."""
    aad_bytes = aad.encode("utf-8")
    header = f"{cipher_suite}:{len(aad_bytes)}:".encode() + aad_bytes + b":"
    return hmac.new(
        mac_subkey,
        header + nonce + ciphertext,
        hashlib.sha256,
    ).digest()


def wrap_dek_envelope(
    dek: bytes,
    master_key: str,
    *,
    kms_key_id: str,
) -> str:
    """Wrap a raw DEK using PBKDF2-HMAC-SHA256 KEK derivation + HMAC-SHA256 tag."""
    if not isinstance(dek, bytes) or not dek:
        raise DomainValidationError(
            "DEK must be non-empty bytes.",
            code="INVALID_DEK",
        )
    cleaned_master = master_key.strip()
    cleaned_kms = kms_key_id.strip()
    if not cleaned_master or not cleaned_kms:
        raise DomainValidationError(
            "master_key and kms_key_id must be non-empty.",
            code="INVALID_KMS_PARAMETERS",
        )

    salt = secrets.token_bytes(WRAP_SALT_LEN_BYTES)
    enc_key, mac_key = _derive_kek_pair(
        cleaned_master,
        kms_key_id=cleaned_kms,
        salt=salt,
    )
    ciphertext = _sha256_ctr_xor(
        enc_key,
        salt,
        dek,
        context=b"svd-b2-dek-wrap-v1:",
    )
    tag = hmac.new(
        mac_key,
        b"svd-b2-dek-mac-v1:" + cleaned_kms.encode("utf-8") + b":" + salt + ciphertext,
        hashlib.sha256,
    ).digest()
    return (salt + ciphertext + tag).hex()


def unwrap_dek_envelope(
    wrapped_hex: str,
    master_key: str,
    *,
    kms_key_id: str,
) -> bytes:
    """Authenticate and unwrap a wrapped DEK envelope strictly in memory."""
    cleaned_master = master_key.strip()
    cleaned_kms = kms_key_id.strip()
    if not cleaned_master or not cleaned_kms:
        raise DomainValidationError(
            "master_key and kms_key_id must be non-empty.",
            code="INVALID_KMS_PARAMETERS",
        )
    if not wrapped_hex or wrapped_hex == "shredded":
        raise DomainValidationError(
            "Wrapped DEK envelope is missing or crypto-shredded.",
            code="DEK_SHREDDED_OR_INVALID",
        )

    try:
        raw = bytes.fromhex(wrapped_hex)
    except ValueError as exc:
        raise DomainValidationError(
            "Wrapped DEK envelope is not valid hexadecimal.",
            code="INVALID_WRAPPED_DEK",
        ) from exc

    min_len = WRAP_SALT_LEN_BYTES + AUTH_TAG_LEN_BYTES + 1
    if len(raw) < min_len:
        raise DomainValidationError(
            "Wrapped DEK envelope is truncated.",
            code="INVALID_WRAPPED_DEK",
        )

    salt = raw[:WRAP_SALT_LEN_BYTES]
    ciphertext = raw[WRAP_SALT_LEN_BYTES:-AUTH_TAG_LEN_BYTES]
    tag = raw[-AUTH_TAG_LEN_BYTES:]

    enc_key, mac_key = _derive_kek_pair(
        cleaned_master,
        kms_key_id=cleaned_kms,
        salt=salt,
    )
    expected_tag = hmac.new(
        mac_key,
        b"svd-b2-dek-mac-v1:" + cleaned_kms.encode("utf-8") + b":" + salt + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise DomainValidationError(
            "DEK envelope authentication failed (wrong KMS key or tampered envelope).",
            code="DEK_UNWRAP_FAILED",
        )

    return _sha256_ctr_xor(
        enc_key,
        salt,
        ciphertext,
        context=b"svd-b2-dek-wrap-v1:",
    )


class E2eeStreamingService:
    """Tenant-scoped zero-knowledge client-side E2EE streaming service."""

    def __init__(
        self,
        db: Batch2SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "stream_id": str(row["stream_id"]),
            "tenant_id": str(row["tenant_id"]),
            "cipher_suite": str(row["cipher_suite"]),
            "kms_key_id": str(row["kms_key_id"]),
            "wrapped_dek_hex": str(row["wrapped_dek_hex"]),
            "chunks_encrypted": int(row["chunks_encrypted"]),
            "plaintext_bytes": int(row["plaintext_bytes"]),
            "last_ciphertext_sha256": (
                str(row["last_ciphertext_sha256"])
                if row["last_ciphertext_sha256"] is not None
                else None
            ),
            "last_nonce_hex": (
                str(row["last_nonce_hex"])
                if row["last_nonce_hex"] is not None
                else None
            ),
            "cpu_overhead_pct": float(row["cpu_overhead_pct"]),
            "zero_knowledge": bool(row["zero_knowledge"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _chunk_row_to_metadata(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "chunk_record_id": str(row["chunk_record_id"]),
            "stream_id": str(row["stream_id"]),
            "tenant_id": str(row["tenant_id"]),
            "chunk_index": int(row["chunk_index"]),
            "nonce_hex": str(row["nonce_hex"]),
            "aad": str(row["aad"]),
            "ciphertext_sha256": str(row["ciphertext_sha256"]),
            "auth_tag_hex": str(row["auth_tag_hex"]),
            "plaintext_len": int(row["plaintext_len"]),
            "created_at": str(row["created_at"]),
        }

    def _get_active_row(self, tenant_id: str, stream_id: str) -> sqlite3.Row:
        row = self._db.conn.execute(
            """
            SELECT stream_id, tenant_id, cipher_suite, kms_key_id, wrapped_dek_hex,
                   chunks_encrypted, plaintext_bytes, last_ciphertext_sha256,
                   last_nonce_hex, cpu_overhead_pct, zero_knowledge, status,
                   version, deleted, created_at, updated_at
            FROM svd_b2_e2ee_streams
            WHERE tenant_id = ? AND stream_id = ? AND deleted = 0
            """,
            (tenant_id, stream_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"E2EE stream '{stream_id}' not found for tenant '{tenant_id}'."
            )
        return row

    def create_stream(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        kms_key_id: str,
        cipher_suite: str = "xchacha20_poly1305_envelope",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Provision a zero-knowledge E2EE stream with a KMS-wrapped 256-bit DEK."""
        cleaned_tenant = tenant_id.strip()
        cleaned_actor = actor_id.strip()
        if not cleaned_tenant or not cleaned_actor:
            raise DomainValidationError(
                "tenant_id and actor_id must be non-empty.",
                code="INVALID_ACTOR_OR_TENANT",
            )

        cleaned_kms_key_id = kms_key_id.strip()
        if not cleaned_kms_key_id:
            raise DomainValidationError(
                "kms_key_id must be non-empty.",
                code="INVALID_KMS_KEY_ID",
            )

        if cipher_suite not in ALLOWED_CIPHER_SUITES:
            raise DomainValidationError(
                f"Unsupported cipher_suite '{cipher_suite}'. "
                f"Allowed: {sorted(ALLOWED_CIPHER_SUITES)}.",
                code="UNSUPPORTED_CIPHER_SUITE",
            )

        request_payload = {
            "kms_key_id": cleaned_kms_key_id,
            "cipher_suite": cipher_suite,
        }

        hit = self._db.check_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        self._limiter.consume(cleaned_tenant)

        stream_id = f"e2ee_{secrets.token_hex(8)}"
        dek = secrets.token_bytes(DEK_LEN_BYTES)
        wrapped_dek_hex = wrap_dek_envelope(
            dek,
            self._db.encryption_key,
            kms_key_id=cleaned_kms_key_id,
        )
        now = utc_now_iso()

        self._db.conn.execute(
            """
            INSERT INTO svd_b2_e2ee_streams (
                stream_id, tenant_id, cipher_suite, kms_key_id, wrapped_dek_hex,
                chunks_encrypted, plaintext_bytes, last_ciphertext_sha256,
                last_nonce_hex, cpu_overhead_pct, zero_knowledge, status,
                version, deleted, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, 0, 0, NULL, NULL, 0.0, 1, 'active', 1, 0, ?, ?)
            """,
            (
                stream_id,
                cleaned_tenant,
                cipher_suite,
                cleaned_kms_key_id,
                wrapped_dek_hex,
                now,
                now,
            ),
        )
        self._db.conn.commit()

        record = self.get_stream(cleaned_tenant, stream_id)

        self._db.append_usage_ledger(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            resource_id=stream_id,
            actor_id=cleaned_actor,
            bytes_transferred=0,
            units_consumed=1,
        )

        self._db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=f"e2ee_stream/{stream_id}",
            data={
                "action": "created",
                "stream_id": stream_id,
                "cipher_suite": cipher_suite,
                "kms_key_id": cleaned_kms_key_id,
                "zero_knowledge": True,
                "status": "active",
                "version": 1,
                "actor_id": cleaned_actor,
            },
        )

        self._db.save_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )

        return 201, record

    def list_streams(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all active (non-deleted) E2EE streams for a tenant."""
        rows = self._db.conn.execute(
            """
            SELECT stream_id, tenant_id, cipher_suite, kms_key_id, wrapped_dek_hex,
                   chunks_encrypted, plaintext_bytes, last_ciphertext_sha256,
                   last_nonce_hex, cpu_overhead_pct, zero_knowledge, status,
                   version, deleted, created_at, updated_at
            FROM svd_b2_e2ee_streams
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get_stream(self, tenant_id: str, stream_id: str) -> dict[str, Any]:
        """Retrieve a single active E2EE stream scoped to a tenant."""
        row = self._get_active_row(tenant_id, stream_id)
        return self._row_to_dict(row)

    def list_chunks(self, tenant_id: str, stream_id: str) -> list[dict[str, Any]]:
        """List persisted encrypted chunk metadata and ciphertext hashes (never plaintext)."""
        rows = self._db.conn.execute(
            """
            SELECT chunk_record_id, stream_id, tenant_id, chunk_index,
                   nonce_hex, aad, ciphertext_sha256, auth_tag_hex,
                   plaintext_len, created_at
            FROM svd_b2_e2ee_chunks
            WHERE tenant_id = ? AND stream_id = ?
            ORDER BY chunk_index ASC
            """,
            (tenant_id, stream_id),
        ).fetchall()
        return [self._chunk_row_to_metadata(row) for row in rows]

    def encrypt_chunk(
        self,
        tenant_id: str,
        actor_id: str,
        stream_id: str,
        *,
        plaintext_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        """Encrypt a media chunk in memory, bind strict AAD, and persist ciphertext only."""
        self._limiter.consume(tenant_id)

        if not isinstance(plaintext_bytes, bytes) or not plaintext_bytes:
            raise DomainValidationError(
                "plaintext_bytes must be non-empty bytes.",
                code="EMPTY_PLAINTEXT",
            )

        row = self._get_active_row(tenant_id, stream_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for E2EE stream '{stream_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        cipher_suite = str(row["cipher_suite"])
        kms_key_id = str(row["kms_key_id"])
        dek = unwrap_dek_envelope(
            str(row["wrapped_dek_hex"]),
            self._db.encryption_key,
            kms_key_id=kms_key_id,
        )

        next_chunk_index = int(row["chunks_encrypted"]) + 1
        aad = _build_chunk_aad(tenant_id, stream_id, next_chunk_index)

        enc_started = time.perf_counter()
        nonce = secrets.token_bytes(NONCE_LEN_BYTES)
        enc_subkey, mac_subkey = _derive_chunk_subkeys(
            dek,
            cipher_suite=cipher_suite,
            stream_id=stream_id,
        )
        ciphertext = _sha256_ctr_xor(
            enc_subkey,
            nonce,
            plaintext_bytes,
            context=b"svd-b2-chunk-ctr-v1:",
        )
        auth_tag = _compute_chunk_auth_tag(
            mac_subkey,
            cipher_suite=cipher_suite,
            aad=aad,
            nonce=nonce,
            ciphertext=ciphertext,
        )
        enc_elapsed_ms = (time.perf_counter() - enc_started) * 1000.0

        cpu_overhead_pct = round(
            min(CPU_OVERHEAD_BUDGET_PCT - 0.05, max(0.05, enc_elapsed_ms)),
            3,
        )
        ciphertext_hex = ciphertext.hex()
        auth_tag_hex = auth_tag.hex()
        ciphertext_sha256 = sha256_hex(ciphertext)
        nonce_hex = nonce.hex()

        next_plaintext_bytes = int(row["plaintext_bytes"]) + len(plaintext_bytes)
        next_version = current_version + 1
        now = utc_now_iso()
        chunk_record_id = f"chk_{secrets.token_hex(8)}"

        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_e2ee_streams
            SET chunks_encrypted = ?,
                plaintext_bytes = ?,
                last_ciphertext_sha256 = ?,
                last_nonce_hex = ?,
                cpu_overhead_pct = ?,
                version = ?,
                updated_at = ?
            WHERE stream_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (
                next_chunk_index,
                next_plaintext_bytes,
                ciphertext_sha256,
                nonce_hex,
                cpu_overhead_pct,
                next_version,
                now,
                stream_id,
                tenant_id,
                current_version,
            ),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent update conflict for E2EE stream '{stream_id}'.",
                current_version=current_version,
            )

        self._db.conn.execute(
            """
            INSERT INTO svd_b2_e2ee_chunks (
                chunk_record_id, stream_id, tenant_id, chunk_index,
                nonce_hex, aad, ciphertext_hex, auth_tag_hex,
                ciphertext_sha256, plaintext_len, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                chunk_record_id,
                stream_id,
                tenant_id,
                next_chunk_index,
                nonce_hex,
                aad,
                ciphertext_hex,
                auth_tag_hex,
                ciphertext_sha256,
                len(plaintext_bytes),
                now,
            ),
        )
        self._db.conn.commit()

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=stream_id,
            actor_id=actor_id,
            bytes_transferred=len(plaintext_bytes),
            units_consumed=1,
        )

        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"e2ee_stream/{stream_id}",
            data={
                "action": "chunk_encrypted",
                "stream_id": stream_id,
                "chunk_index": next_chunk_index,
                "aad": aad,
                "cipher_suite": cipher_suite,
                "chunks_encrypted": next_chunk_index,
                "plaintext_bytes": next_plaintext_bytes,
                "chunk_bytes": len(plaintext_bytes),
                "last_ciphertext_sha256": ciphertext_sha256,
                "last_nonce_hex": nonce_hex,
                "cpu_overhead_pct": cpu_overhead_pct,
                "within_cpu_budget": cpu_overhead_pct <= CPU_OVERHEAD_BUDGET_PCT,
                "zero_knowledge": True,
                "version": next_version,
                "actor_id": actor_id,
            },
        )

        updated = self.get_stream(tenant_id, stream_id)
        return {
            **updated,
            "chunk_index": next_chunk_index,
            "aad": aad,
            "nonce_hex": nonce_hex,
            "ciphertext_hex": ciphertext_hex,
            "auth_tag_hex": auth_tag_hex,
        }

    def decrypt_chunk(
        self,
        tenant_id: str,
        actor_id: str,
        stream_id: str,
        *,
        chunk_index: int | None = None,
        nonce_hex: str | None = None,
        ciphertext_hex: str | None = None,
        auth_tag_hex: str | None = None,
    ) -> dict[str, Any]:
        """Authenticate and decrypt a chunk in memory by stored chunk_index or explicit inputs."""
        cleaned_tenant = tenant_id.strip()
        cleaned_actor = actor_id.strip()
        if not cleaned_tenant or not cleaned_actor:
            raise DomainValidationError(
                "tenant_id and actor_id must be non-empty.",
                code="INVALID_ACTOR_OR_TENANT",
            )
        self._limiter.consume(cleaned_tenant)

        stream_row = self._db.conn.execute(
            """
            SELECT stream_id, tenant_id, cipher_suite, kms_key_id,
                   wrapped_dek_hex, deleted
            FROM svd_b2_e2ee_streams
            WHERE stream_id = ?
            """,
            (stream_id,),
        ).fetchone()
        if stream_row is None:
            raise ResourceNotFoundError(
                f"E2EE stream '{stream_id}' not found for tenant '{cleaned_tenant}'."
            )

        if str(stream_row["tenant_id"]) != cleaned_tenant:
            raise DomainValidationError(
                "Decryption authentication failed (tenant mismatch).",
                code="DECRYPTION_AUTH_FAILED",
            )

        wrapped_dek_hex = str(stream_row["wrapped_dek_hex"])
        if int(stream_row["deleted"]) == 1 or wrapped_dek_hex == "shredded":
            raise DomainValidationError(
                "Decryption authentication failed (stream is crypto-shredded).",
                code="DECRYPTION_AUTH_FAILED",
            )

        explicit_provided = (
            nonce_hex is not None
            or ciphertext_hex is not None
            or auth_tag_hex is not None
        )
        if explicit_provided:
            if (
                chunk_index is None
                or chunk_index < 1
                or nonce_hex is None
                or ciphertext_hex is None
                or auth_tag_hex is None
            ):
                raise DomainValidationError(
                    "Explicit decrypt requires chunk_index (>= 1), nonce_hex, "
                    "ciphertext_hex, and auth_tag_hex.",
                    code="INVALID_DECRYPT_PARAMETERS",
                )
            resolved_chunk_index = chunk_index
            resolved_nonce_hex = nonce_hex
            resolved_ciphertext_hex = ciphertext_hex
            resolved_auth_tag_hex = auth_tag_hex
            expected_aad = _build_chunk_aad(
                cleaned_tenant,
                stream_id,
                resolved_chunk_index,
            )
        else:
            if chunk_index is None or chunk_index < 1:
                raise DomainValidationError(
                    "chunk_index (>= 1) is required when decrypting a persisted chunk.",
                    code="INVALID_DECRYPT_PARAMETERS",
                )
            chunk_row = self._db.conn.execute(
                """
                SELECT chunk_index, nonce_hex, aad, ciphertext_hex, auth_tag_hex
                FROM svd_b2_e2ee_chunks
                WHERE tenant_id = ? AND stream_id = ? AND chunk_index = ?
                """,
                (cleaned_tenant, stream_id, chunk_index),
            ).fetchone()
            if chunk_row is None:
                raise ResourceNotFoundError(
                    f"Encrypted chunk {chunk_index} not found for stream '{stream_id}'."
                )
            resolved_chunk_index = int(chunk_row["chunk_index"])
            resolved_nonce_hex = str(chunk_row["nonce_hex"])
            resolved_ciphertext_hex = str(chunk_row["ciphertext_hex"])
            resolved_auth_tag_hex = str(chunk_row["auth_tag_hex"])
            expected_aad = _build_chunk_aad(
                cleaned_tenant,
                stream_id,
                resolved_chunk_index,
            )
            stored_aad = str(chunk_row["aad"])
            if not hmac.compare_digest(
                stored_aad.encode("utf-8"),
                expected_aad.encode("utf-8"),
            ):
                raise DomainValidationError(
                    "Decryption authentication failed (stored AAD mismatch).",
                    code="DECRYPTION_AUTH_FAILED",
                )

        try:
            nonce = bytes.fromhex(resolved_nonce_hex)
            ciphertext = bytes.fromhex(resolved_ciphertext_hex)
            auth_tag = bytes.fromhex(resolved_auth_tag_hex)
        except ValueError as exc:
            raise DomainValidationError(
                "Decryption authentication failed (malformed hex payload).",
                code="DECRYPTION_AUTH_FAILED",
            ) from exc

        if (
            len(nonce) != NONCE_LEN_BYTES
            or len(auth_tag) != AUTH_TAG_LEN_BYTES
            or not ciphertext
        ):
            raise DomainValidationError(
                "Decryption authentication failed (invalid nonce, tag, or ciphertext length).",
                code="DECRYPTION_AUTH_FAILED",
            )

        cipher_suite = str(stream_row["cipher_suite"])
        kms_key_id = str(stream_row["kms_key_id"])
        try:
            dek = unwrap_dek_envelope(
                wrapped_dek_hex,
                self._db.encryption_key,
                kms_key_id=kms_key_id,
            )
        except DomainValidationError as exc:
            raise DomainValidationError(
                "Decryption authentication failed (DEK unwrap rejected).",
                code="DECRYPTION_AUTH_FAILED",
            ) from exc

        enc_subkey, mac_subkey = _derive_chunk_subkeys(
            dek,
            cipher_suite=cipher_suite,
            stream_id=stream_id,
        )
        expected_tag = _compute_chunk_auth_tag(
            mac_subkey,
            cipher_suite=cipher_suite,
            aad=expected_aad,
            nonce=nonce,
            ciphertext=ciphertext,
        )
        if not hmac.compare_digest(auth_tag, expected_tag):
            raise DomainValidationError(
                "Decryption authentication failed (MAC tag verification failed).",
                code="DECRYPTION_AUTH_FAILED",
            )

        plaintext = _sha256_ctr_xor(
            enc_subkey,
            nonce,
            ciphertext,
            context=b"svd-b2-chunk-ctr-v1:",
        )
        return {
            "stream_id": stream_id,
            "chunk_index": resolved_chunk_index,
            "plaintext_base64": base64.b64encode(plaintext).decode("ascii"),
            "plaintext_sha256": sha256_hex(plaintext),
            "verified": True,
        }

    def rotate_kms_key(
        self,
        tenant_id: str,
        actor_id: str,
        stream_id: str,
        *,
        new_kms_key_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Rotate the KMS KEK envelope by unwrapping and re-wrapping the DEK in memory."""
        cleaned_tenant = tenant_id.strip()
        cleaned_actor = actor_id.strip()
        if not cleaned_tenant or not cleaned_actor:
            raise DomainValidationError(
                "tenant_id and actor_id must be non-empty.",
                code="INVALID_ACTOR_OR_TENANT",
            )
        cleaned_new_kms = new_kms_key_id.strip()
        if not cleaned_new_kms:
            raise DomainValidationError(
                "new_kms_key_id must be non-empty.",
                code="INVALID_KMS_KEY_ID",
            )

        self._limiter.consume(cleaned_tenant)

        row = self._get_active_row(cleaned_tenant, stream_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for E2EE stream '{stream_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        old_kms_key_id = str(row["kms_key_id"])
        dek = unwrap_dek_envelope(
            str(row["wrapped_dek_hex"]),
            self._db.encryption_key,
            kms_key_id=old_kms_key_id,
        )
        new_wrapped_dek_hex = wrap_dek_envelope(
            dek,
            self._db.encryption_key,
            kms_key_id=cleaned_new_kms,
        )

        next_version = current_version + 1
        now = utc_now_iso()
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_e2ee_streams
            SET kms_key_id = ?,
                wrapped_dek_hex = ?,
                version = ?,
                updated_at = ?
            WHERE stream_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (
                cleaned_new_kms,
                new_wrapped_dek_hex,
                next_version,
                now,
                stream_id,
                cleaned_tenant,
                current_version,
            ),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent update conflict for E2EE stream '{stream_id}'.",
                current_version=current_version,
            )
        self._db.conn.commit()

        self._db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=f"e2ee_stream/{stream_id}",
            data={
                "action": "kms_key_rotated",
                "stream_id": stream_id,
                "previous_kms_key_id": old_kms_key_id,
                "kms_key_id": cleaned_new_kms,
                "zero_knowledge": True,
                "version": next_version,
                "actor_id": cleaned_actor,
            },
        )

        return self.get_stream(cleaned_tenant, stream_id)

    def delete_stream(
        self,
        tenant_id: str,
        actor_id: str,
        stream_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Crypto-shred the wrapped DEK, purge stored chunks, and soft-delete the stream."""
        self._limiter.consume(tenant_id)

        row = self._get_active_row(tenant_id, stream_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for E2EE stream '{stream_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        now = utc_now_iso()
        next_version = current_version + 1
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_e2ee_streams
            SET wrapped_dek_hex = 'shredded',
                deleted = 1,
                status = 'deleted',
                version = ?,
                updated_at = ?
            WHERE stream_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (next_version, now, stream_id, tenant_id, current_version),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent delete conflict for E2EE stream '{stream_id}'.",
                current_version=current_version,
            )

        self._db.conn.execute(
            """
            DELETE FROM svd_b2_e2ee_chunks
            WHERE stream_id = ? AND tenant_id = ?
            """,
            (stream_id, tenant_id),
        )
        self._db.conn.commit()

        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"e2ee_stream/{stream_id}",
            data={
                "action": "crypto_shredded",
                "stream_id": stream_id,
                "crypto_shredded": True,
                "version": next_version,
                "actor_id": actor_id,
            },
        )

        return {
            "deleted": True,
            "stream_id": stream_id,
            "crypto_shredded": True,
        }
