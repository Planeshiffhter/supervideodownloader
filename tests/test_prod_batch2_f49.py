"""Comprehensive positive and negative tests for R13-F49 Client-Side E2EE Streaming."""

from __future__ import annotations

import base64
import secrets
from pathlib import Path

import pytest

from core.prod_batch2.f49_e2ee_stream import (
    CPU_OVERHEAD_BUDGET_PCT,
    EVENT_TYPE,
    FEATURE_ID,
    NONCE_LEN_BYTES,
    E2eeStreamingService,
    unwrap_dek_envelope,
    wrap_dek_envelope,
)
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
)

KMS_KEY_ID = "kms://aether-vault/keys/tenant-alpha-e2ee-v1"
KMS_KEY_ID_V2 = "kms://aether-vault/keys/tenant-alpha-e2ee-v2"
MASTER_KEY = "test-master-encryption-key-f49-2026"


def _make_db(tmp_path: Path) -> Batch2SqliteDatabase:
    return Batch2SqliteDatabase(
        tmp_path / "f49_test.sqlite3",
        signing_secret="test-signing-secret-f49-key",
        encryption_key=MASTER_KEY,
    )


def _flip_first_hex_byte(hex_value: str) -> str:
    prefix = "ff" if hex_value[:2] != "ff" else "00"
    return prefix + hex_value[2:]


def test_dek_envelope_wrap_unwrap_roundtrip_and_wrong_kms_key_rejected() -> None:
    raw_dek = secrets.token_bytes(32)
    wrapped = wrap_dek_envelope(raw_dek, MASTER_KEY, kms_key_id=KMS_KEY_ID)

    # Wrapped envelope must not contain raw DEK hex
    assert raw_dek.hex() not in wrapped

    unwrapped = unwrap_dek_envelope(wrapped, MASTER_KEY, kms_key_id=KMS_KEY_ID)
    assert unwrapped == raw_dek

    # Wrong KMS key ID must fail authentication
    with pytest.raises(DomainValidationError) as wrong_kms_exc:
        unwrap_dek_envelope(
            wrapped,
            MASTER_KEY,
            kms_key_id="kms://aether-vault/keys/other-key-v2",
        )
    assert wrong_kms_exc.value.code == "DEK_UNWRAP_FAILED"

    # Wrong master key must fail authentication
    with pytest.raises(DomainValidationError) as wrong_master_exc:
        unwrap_dek_envelope(wrapped, "wrong-master-key", kms_key_id=KMS_KEY_ID)
    assert wrong_master_exc.value.code == "DEK_UNWRAP_FAILED"

    # Tampered ciphertext/tag must fail authentication
    tampered = _flip_first_hex_byte(wrapped)
    with pytest.raises(DomainValidationError) as tamper_exc:
        unwrap_dek_envelope(tampered, MASTER_KEY, kms_key_id=KMS_KEY_ID)
    assert tamper_exc.value.code == "DEK_UNWRAP_FAILED"

    # Shredded or invalid hex rejected
    with pytest.raises(DomainValidationError) as shredded_exc:
        unwrap_dek_envelope("shredded", MASTER_KEY, kms_key_id=KMS_KEY_ID)
    assert shredded_exc.value.code == "DEK_SHREDDED_OR_INVALID"

    with pytest.raises(DomainValidationError) as invalid_hex_exc:
        unwrap_dek_envelope("not-valid-hex!", MASTER_KEY, kms_key_id=KMS_KEY_ID)
    assert invalid_hex_exc.value.code == "INVALID_WRAPPED_DEK"


def test_create_stream_and_encrypt_chunks_zero_plaintext_in_db_and_events(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        status, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
            cipher_suite="aes256_gcm_siv_envelope",
        )
        assert status == 201
        assert created["tenant_id"] == "tenant-alpha"
        assert created["cipher_suite"] == "aes256_gcm_siv_envelope"
        assert created["kms_key_id"] == KMS_KEY_ID
        assert created["zero_knowledge"] is True
        assert created["chunks_encrypted"] == 0
        assert created["plaintext_bytes"] == 0
        assert created["last_ciphertext_sha256"] is None
        assert created["last_nonce_hex"] is None
        assert created["status"] == "active"
        assert created["version"] == 1

        # Verify stored wrapped DEK can be unwrapped with DB encryption key
        unwrapped_dek = unwrap_dek_envelope(
            created["wrapped_dek_hex"],
            db.encryption_key,
            kms_key_id=KMS_KEY_ID,
        )
        assert len(unwrapped_dek) == 32
        assert unwrapped_dek.hex() not in created["wrapped_dek_hex"]

        stream_id = created["stream_id"]
        secret_plaintext_1 = b"TOP-SECRET-UNRELEASED-FILM-FRAME-0001-CONFIDENTIAL"
        secret_plaintext_2 = b"TOP-SECRET-UNRELEASED-FILM-FRAME-0002-CONFIDENTIAL"

        res1 = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=secret_plaintext_1,
            expected_version=1,
        )
        assert res1["chunks_encrypted"] == 1
        assert res1["chunk_index"] == 1
        assert res1["aad"] == f"tenant-alpha|{stream_id}|1"
        assert res1["nonce_hex"] == res1["last_nonce_hex"]
        assert res1["plaintext_bytes"] == len(secret_plaintext_1)
        assert res1["version"] == 2
        assert res1["zero_knowledge"] is True
        assert res1["cpu_overhead_pct"] <= CPU_OVERHEAD_BUDGET_PCT
        assert len(bytes.fromhex(res1["last_nonce_hex"])) == NONCE_LEN_BYTES
        assert len(bytes.fromhex(res1["auth_tag_hex"])) == 32
        assert res1["last_ciphertext_sha256"] == sha256_hex(
            bytes.fromhex(res1["ciphertext_hex"])
        )
        assert bytes.fromhex(res1["ciphertext_hex"]) != secret_plaintext_1

        res2 = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=secret_plaintext_2,
            expected_version=2,
        )
        assert res2["chunks_encrypted"] == 2
        assert res2["chunk_index"] == 2
        assert res2["aad"] == f"tenant-alpha|{stream_id}|2"
        assert res2["nonce_hex"] == res2["last_nonce_hex"]
        assert res2["plaintext_bytes"] == len(secret_plaintext_1) + len(
            secret_plaintext_2
        )
        assert res2["version"] == 3
        # Fresh unique nonce per chunk
        assert res2["last_nonce_hex"] != res1["last_nonce_hex"]
        assert res2["ciphertext_hex"] != res1["ciphertext_hex"]

        # Zero plaintext in SQLite stream row and persisted chunk rows
        raw_row = db.conn.execute(
            "SELECT * FROM svd_b2_e2ee_streams WHERE stream_id = ?",
            (stream_id,),
        ).fetchone()
        assert raw_row is not None
        raw_row_str = str(dict(raw_row))
        assert "TOP-SECRET-UNRELEASED-FILM" not in raw_row_str
        assert unwrapped_dek.hex() not in raw_row_str

        chunk_rows = db.conn.execute(
            "SELECT * FROM svd_b2_e2ee_chunks WHERE stream_id = ? ORDER BY chunk_index",
            (stream_id,),
        ).fetchall()
        assert len(chunk_rows) == 2
        chunk_rows_str = str([dict(r) for r in chunk_rows])
        assert "TOP-SECRET-UNRELEASED-FILM" not in chunk_rows_str
        assert unwrapped_dek.hex() not in chunk_rows_str

        # Zero plaintext and zero raw DEK in CloudEvents outbox
        events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=EVENT_TYPE)
        assert len(events) == 3
        events_str = str(events)
        assert "TOP-SECRET-UNRELEASED-FILM" not in events_str
        assert unwrapped_dek.hex() not in events_str

        usage = db.sum_usage_ledger(tenant_id="tenant-alpha", feature_id=FEATURE_ID)
        assert usage["units_consumed"] == 3
        assert usage["bytes_transferred"] == len(secret_plaintext_1) + len(
            secret_plaintext_2
        )
    finally:
        db.close()


def test_encrypt_decrypt_roundtrip_and_list_chunks_metadata(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        _, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
            cipher_suite="xchacha20_poly1305_envelope",
        )
        stream_id = created["stream_id"]
        chunk1_bytes = b"frame-0001-high-dynamic-range-master-payload"
        chunk2_bytes = b"frame-0002-dolby-atmos-audio-track-payload!!"

        enc1 = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=chunk1_bytes,
            expected_version=1,
        )
        enc2 = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=chunk2_bytes,
            expected_version=2,
        )

        # Decrypt by persisted chunk_index
        dec1 = svc.decrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            chunk_index=1,
        )
        assert dec1 == {
            "stream_id": stream_id,
            "chunk_index": 1,
            "plaintext_base64": base64.b64encode(chunk1_bytes).decode("ascii"),
            "plaintext_sha256": sha256_hex(chunk1_bytes),
            "verified": True,
        }

        # Decrypt by explicit (nonce_hex, ciphertext_hex, auth_tag_hex, chunk_index)
        dec2 = svc.decrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            chunk_index=enc2["chunk_index"],
            nonce_hex=enc2["nonce_hex"],
            ciphertext_hex=enc2["ciphertext_hex"],
            auth_tag_hex=enc2["auth_tag_hex"],
        )
        assert dec2["verified"] is True
        assert base64.b64decode(dec2["plaintext_base64"]) == chunk2_bytes
        assert dec2["plaintext_sha256"] == sha256_hex(chunk2_bytes)

        # list_chunks returns metadata + ciphertext hashes, never plaintext
        chunks = svc.list_chunks("tenant-alpha", stream_id)
        assert len(chunks) == 2
        assert chunks[0]["chunk_index"] == 1
        assert chunks[0]["aad"] == f"tenant-alpha|{stream_id}|1"
        assert chunks[0]["ciphertext_sha256"] == enc1["last_ciphertext_sha256"]
        assert chunks[0]["plaintext_len"] == len(chunk1_bytes)
        assert chunks[1]["chunk_index"] == 2
        assert chunks[1]["ciphertext_sha256"] == enc2["last_ciphertext_sha256"]
        assert "plaintext" not in str(chunks[0]).replace("plaintext_len", "")
        assert "frame-0001" not in str(chunks)
        assert svc.list_chunks("tenant-beta", stream_id) == []
    finally:
        db.close()


def test_tampered_ciphertext_tag_aad_and_cross_tenant_decrypt_rejected(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        _, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
        )
        stream_id = created["stream_id"]
        enc = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=b"strictly-authenticated-chunk-payload",
            expected_version=1,
        )

        # Tampered ciphertext rejected
        with pytest.raises(DomainValidationError) as ct_exc:
            svc.decrypt_chunk(
                "tenant-alpha",
                "actor-1",
                stream_id,
                chunk_index=1,
                nonce_hex=enc["nonce_hex"],
                ciphertext_hex=_flip_first_hex_byte(enc["ciphertext_hex"]),
                auth_tag_hex=enc["auth_tag_hex"],
            )
        assert ct_exc.value.code == "DECRYPTION_AUTH_FAILED"

        # Wrong auth tag rejected
        with pytest.raises(DomainValidationError) as tag_exc:
            svc.decrypt_chunk(
                "tenant-alpha",
                "actor-1",
                stream_id,
                chunk_index=1,
                nonce_hex=enc["nonce_hex"],
                ciphertext_hex=enc["ciphertext_hex"],
                auth_tag_hex=_flip_first_hex_byte(enc["auth_tag_hex"]),
            )
        assert tag_exc.value.code == "DECRYPTION_AUTH_FAILED"

        # Wrong chunk_index (AAD mismatch) rejected
        with pytest.raises(DomainValidationError) as aad_exc:
            svc.decrypt_chunk(
                "tenant-alpha",
                "actor-1",
                stream_id,
                chunk_index=2,
                nonce_hex=enc["nonce_hex"],
                ciphertext_hex=enc["ciphertext_hex"],
                auth_tag_hex=enc["auth_tag_hex"],
            )
        assert aad_exc.value.code == "DECRYPTION_AUTH_FAILED"

        # Cross-tenant decrypt rejected (both stored lookup and explicit inputs)
        with pytest.raises(DomainValidationError) as tenant_stored_exc:
            svc.decrypt_chunk(
                "tenant-beta",
                "actor-b",
                stream_id,
                chunk_index=1,
            )
        assert tenant_stored_exc.value.code == "DECRYPTION_AUTH_FAILED"

        with pytest.raises(DomainValidationError) as tenant_explicit_exc:
            svc.decrypt_chunk(
                "tenant-beta",
                "actor-b",
                stream_id,
                chunk_index=1,
                nonce_hex=enc["nonce_hex"],
                ciphertext_hex=enc["ciphertext_hex"],
                auth_tag_hex=enc["auth_tag_hex"],
            )
        assert tenant_explicit_exc.value.code == "DECRYPTION_AUTH_FAILED"
    finally:
        db.close()


def test_kms_key_rotation_preserves_pre_rotation_chunk_decryption(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        _, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
            cipher_suite="aes256_gcm_siv_envelope",
        )
        stream_id = created["stream_id"]
        old_wrapped = created["wrapped_dek_hex"]

        pre_rotation_plaintext = b"chunk-encrypted-before-kms-key-rotation"
        enc_before = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=pre_rotation_plaintext,
            expected_version=1,
        )
        assert enc_before["version"] == 2

        # Stale version on rotate raises OptimisticLockError
        with pytest.raises(OptimisticLockError) as lock_exc:
            svc.rotate_kms_key(
                "tenant-alpha",
                "actor-1",
                stream_id,
                new_kms_key_id=KMS_KEY_ID_V2,
                expected_version=1,
            )
        assert lock_exc.value.current_version == 2

        # Empty new_kms_key_id rejected
        with pytest.raises(DomainValidationError) as empty_kms_exc:
            svc.rotate_kms_key(
                "tenant-alpha",
                "actor-1",
                stream_id,
                new_kms_key_id="   ",
                expected_version=2,
            )
        assert empty_kms_exc.value.code == "INVALID_KMS_KEY_ID"

        rotated = svc.rotate_kms_key(
            "tenant-alpha",
            "actor-1",
            stream_id,
            new_kms_key_id=KMS_KEY_ID_V2,
            expected_version=2,
        )
        assert rotated["kms_key_id"] == KMS_KEY_ID_V2
        assert rotated["version"] == 3
        assert rotated["wrapped_dek_hex"] != old_wrapped

        # Old KMS key can no longer unwrap the rotated envelope; new KMS key succeeds
        with pytest.raises(DomainValidationError) as old_key_exc:
            unwrap_dek_envelope(
                rotated["wrapped_dek_hex"],
                db.encryption_key,
                kms_key_id=KMS_KEY_ID,
            )
        assert old_key_exc.value.code == "DEK_UNWRAP_FAILED"

        dek_before = unwrap_dek_envelope(
            old_wrapped,
            db.encryption_key,
            kms_key_id=KMS_KEY_ID,
        )
        dek_after = unwrap_dek_envelope(
            rotated["wrapped_dek_hex"],
            db.encryption_key,
            kms_key_id=KMS_KEY_ID_V2,
        )
        assert dek_after == dek_before

        # Pre-rotation chunk remains decryptable after KMS rotation
        dec_before = svc.decrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            chunk_index=1,
        )
        assert dec_before["verified"] is True
        assert (
            base64.b64decode(dec_before["plaintext_base64"]) == pre_rotation_plaintext
        )

        # Post-rotation chunks also encrypt and decrypt cleanly
        post_rotation_plaintext = b"chunk-encrypted-after-kms-key-rotation"
        svc.encrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            plaintext_bytes=post_rotation_plaintext,
            expected_version=3,
        )
        dec_after = svc.decrypt_chunk(
            "tenant-alpha",
            "actor-1",
            stream_id,
            chunk_index=2,
        )
        assert dec_after["verified"] is True
        assert (
            base64.b64decode(dec_after["plaintext_base64"]) == post_rotation_plaintext
        )

        # CloudEvent emitted for rotation
        events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=EVENT_TYPE)
        actions = [evt["data"]["action"] for evt in events]
        assert "kms_key_rotated" in actions
    finally:
        db.close()


def test_unique_nonces_even_for_identical_plaintext_chunks(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        _, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
        )
        stream_id = created["stream_id"]
        identical_chunk = b"identical-video-segment-bytes-0123456789"

        seen_nonces: set[str] = set()
        seen_ciphertexts: set[str] = set()
        version = 1
        for _ in range(5):
            res = svc.encrypt_chunk(
                "tenant-alpha",
                "actor-1",
                stream_id,
                plaintext_bytes=identical_chunk,
                expected_version=version,
            )
            seen_nonces.add(res["last_nonce_hex"])
            seen_ciphertexts.add(res["ciphertext_hex"])
            version = res["version"]

        assert len(seen_nonces) == 5
        assert len(seen_ciphertexts) == 5
    finally:
        db.close()


def test_invalid_cipher_suite_empty_kms_and_empty_plaintext_rejected(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)

        with pytest.raises(DomainValidationError) as suite_exc:
            svc.create_stream(
                "tenant-alpha",
                "actor-1",
                kms_key_id=KMS_KEY_ID,
                cipher_suite="rc4_md5_broken",
            )
        assert suite_exc.value.code == "UNSUPPORTED_CIPHER_SUITE"

        with pytest.raises(DomainValidationError) as kms_exc:
            svc.create_stream(
                "tenant-alpha",
                "actor-1",
                kms_key_id="   ",
            )
        assert kms_exc.value.code == "INVALID_KMS_KEY_ID"

        _, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
        )
        with pytest.raises(DomainValidationError) as empty_exc:
            svc.encrypt_chunk(
                "tenant-alpha",
                "actor-1",
                created["stream_id"],
                plaintext_bytes=b"",
                expected_version=1,
            )
        assert empty_exc.value.code == "EMPTY_PLAINTEXT"
    finally:
        db.close()


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        status1, rec1 = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
            cipher_suite="xchacha20_poly1305_envelope",
            idempotency_key="idem-e2ee-001",
        )
        status2, rec2 = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
            cipher_suite="xchacha20_poly1305_envelope",
            idempotency_key="idem-e2ee-001",
        )
        assert status1 == 201
        assert status2 == 201
        assert rec1 == rec2
        assert len(svc.list_streams("tenant-alpha")) == 1

        with pytest.raises(DomainValidationError) as conflict_exc:
            svc.create_stream(
                "tenant-alpha",
                "actor-1",
                kms_key_id=KMS_KEY_ID,
                cipher_suite="aes256_gcm_siv_envelope",
                idempotency_key="idem-e2ee-001",
            )
        assert conflict_exc.value.code == "IDEMPOTENCY_CONFLICT"
    finally:
        db.close()


def test_optimistic_lock_409_and_rate_limit_429(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        clock_now = 500.0
        limiter = TenantTokenBucketLimiter(
            capacity=2.0,
            refill_per_second=0.1,
            clock=lambda: clock_now,
        )
        svc = E2eeStreamingService(db, limiter=limiter)
        _, created = svc.create_stream(
            "tenant-alpha",
            "actor-1",
            kms_key_id=KMS_KEY_ID,
        )
        stream_id = created["stream_id"]

        with pytest.raises(OptimisticLockError) as lock_exc:
            svc.encrypt_chunk(
                "tenant-alpha",
                "actor-1",
                stream_id,
                plaintext_bytes=b"chunk-with-stale-version",
                expected_version=42,
            )
        assert lock_exc.value.code == "VERSION_CONFLICT"
        assert lock_exc.value.current_version == 1

        # Token bucket exhausted (1 for create, 1 for encrypt attempt) -> 429
        with pytest.raises(RateLimitExceededError) as rate_exc:
            svc.encrypt_chunk(
                "tenant-alpha",
                "actor-1",
                stream_id,
                plaintext_bytes=b"chunk-rate-limited",
                expected_version=1,
            )
        assert rate_exc.value.code == "RATE_LIMIT_EXCEEDED"
        assert rate_exc.value.retry_after_seconds > 0
    finally:
        db.close()


def test_cross_tenant_isolation_and_crypto_shred_delete_preserves_ledger(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = E2eeStreamingService(db)
        _, rec_a = svc.create_stream(
            "tenant-alpha",
            "actor-a",
            kms_key_id=KMS_KEY_ID,
        )
        stream_id = rec_a["stream_id"]

        chunk = b"alpha-confidential-stream-chunk-001"
        rec_a2 = svc.encrypt_chunk(
            "tenant-alpha",
            "actor-a",
            stream_id,
            plaintext_bytes=chunk,
            expected_version=1,
        )
        assert len(svc.list_chunks("tenant-alpha", stream_id)) == 1

        # Tenant beta cannot list, get, encrypt, rotate, or delete tenant alpha's stream
        assert svc.list_streams("tenant-beta") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_stream("tenant-beta", stream_id)
        with pytest.raises(ResourceNotFoundError):
            svc.encrypt_chunk(
                "tenant-beta",
                "actor-b",
                stream_id,
                plaintext_bytes=b"cross-tenant-attack",
                expected_version=rec_a2["version"],
            )
        with pytest.raises(ResourceNotFoundError):
            svc.rotate_kms_key(
                "tenant-beta",
                "actor-b",
                stream_id,
                new_kms_key_id=KMS_KEY_ID_V2,
                expected_version=rec_a2["version"],
            )
        with pytest.raises(ResourceNotFoundError):
            svc.delete_stream(
                "tenant-beta",
                "actor-b",
                stream_id,
                expected_version=rec_a2["version"],
            )

        ledger_before = db.sum_usage_ledger(
            tenant_id="tenant-alpha",
            feature_id=FEATURE_ID,
        )
        assert ledger_before["bytes_transferred"] == len(chunk)
        assert ledger_before["units_consumed"] == 2

        # Wrong version on delete raises OptimisticLockError
        with pytest.raises(OptimisticLockError):
            svc.delete_stream(
                "tenant-alpha",
                "actor-a",
                stream_id,
                expected_version=1,
            )

        deleted_res = svc.delete_stream(
            "tenant-alpha",
            "actor-a",
            stream_id,
            expected_version=rec_a2["version"],
        )
        assert deleted_res == {
            "deleted": True,
            "stream_id": stream_id,
            "crypto_shredded": True,
        }
        assert svc.list_streams("tenant-alpha") == []
        assert svc.list_chunks("tenant-alpha", stream_id) == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_stream("tenant-alpha", stream_id)

        # Verify wrapped_dek_hex is crypto-shredded and all chunk rows purged in SQLite
        raw_row = db.conn.execute(
            "SELECT wrapped_dek_hex, deleted, status FROM svd_b2_e2ee_streams WHERE stream_id = ?",
            (stream_id,),
        ).fetchone()
        assert raw_row is not None
        assert raw_row["wrapped_dek_hex"] == "shredded"
        assert raw_row["deleted"] == 1
        assert raw_row["status"] == "deleted"

        remaining_chunks = db.conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b2_e2ee_chunks WHERE stream_id = ?",
            (stream_id,),
        ).fetchone()
        assert remaining_chunks is not None
        assert int(remaining_chunks["cnt"]) == 0

        # Decrypting against a crypto-shredded stream fails closed even with saved ciphertext
        with pytest.raises(DomainValidationError) as shred_dec_exc:
            svc.decrypt_chunk(
                "tenant-alpha",
                "actor-a",
                stream_id,
                chunk_index=1,
                nonce_hex=rec_a2["nonce_hex"],
                ciphertext_hex=rec_a2["ciphertext_hex"],
                auth_tag_hex=rec_a2["auth_tag_hex"],
            )
        assert shred_dec_exc.value.code == "DECRYPTION_AUTH_FAILED"

        # Usage ledger is immutable and never refunded on delete
        ledger_after = db.sum_usage_ledger(
            tenant_id="tenant-alpha",
            feature_id=FEATURE_ID,
        )
        assert ledger_after == ledger_before
    finally:
        db.close()
