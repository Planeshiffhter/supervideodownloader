"""Encrypted offline-first SQLite store for R13-F39 Standalone Desktop Application.

Provides crash-safe WAL SQLite persistence backed by
``supervideodownloader_desktop_sync_state_f39`` and a local task CRUD table with
R08-compatible authenticated stream encryption (PBKDF2-HMAC-SHA256 key derivation,
CTR-XOR keystream, and encrypt-then-MAC HMAC-SHA256 bound to tenant/device AAD).
"""

from __future__ import annotations

import base64
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import struct
from typing import Any

SYNC_STATE_TABLE = "supervideodownloader_desktop_sync_state_f39"
TASKS_TABLE = "supervideodownloader_desktop_tasks_f39"
DEFAULT_PBKDF2_ITERATIONS = 120_000


class VaultIntegrityError(ValueError):
    """Raised when ciphertext authentication or envelope validation fails."""


class TenantIsolationError(PermissionError):
    """Raised on cross-tenant or cross-device access attempts (IDOR protection)."""


def _validate_scope_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        raise ValueError(f"{label} must be a non-empty string up to 128 characters")
    if ":" in value or "\x00" in value:
        raise ValueError(f"{label} must not contain ':' or null bytes")
    return value


def verify_scope_access(
    requester_tenant_id: str,
    requester_device_id: str,
    target_tenant_id: str,
    target_device_id: str,
) -> None:
    """Enforce strict tenant and device isolation."""
    _validate_scope_id(requester_tenant_id, "requester_tenant_id")
    _validate_scope_id(requester_device_id, "requester_device_id")
    _validate_scope_id(target_tenant_id, "target_tenant_id")
    _validate_scope_id(target_device_id, "target_device_id")
    if not hmac.compare_digest(requester_tenant_id, target_tenant_id):
        raise TenantIsolationError("Cross-tenant access denied")
    if not hmac.compare_digest(requester_device_id, target_device_id):
        raise TenantIsolationError("Cross-device access denied")


class LocalVaultCipher:
    """R08-compatible local authenticated stream cipher using Python stdlib.

    Uses PBKDF2-HMAC-SHA256 for master key stretching, domain-separated subkeys,
    HMAC-SHA256 in counter mode (CTR-XOR) for confidentiality, and
    encrypt-then-MAC HMAC-SHA256 over ``aad || 0x00 || nonce || ciphertext``.
    """

    ENVELOPE_VERSION = 1
    ALGORITHM = "ctr-hmac-sha256"

    def __init__(
        self,
        master_secret: bytes | str,
        *,
        salt: bytes | None = None,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> None:
        secret_bytes = (
            master_secret.encode("utf-8")
            if isinstance(master_secret, str)
            else bytes(master_secret)
        )
        if not secret_bytes:
            raise ValueError("master_secret must not be empty")
        if iterations < 10_000:
            raise ValueError("iterations must be at least 10000")
        self._salt = salt if salt is not None else b"svd-r08-local-vault-v1-salt"
        self._iterations = iterations
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            secret_bytes,
            self._salt,
            iterations,
            dklen=64,
        )
        self._enc_key = hmac.new(derived[:32], b"r08-enc-subkey", hashlib.sha256).digest()
        self._mac_key = hmac.new(derived[32:], b"r08-mac-subkey", hashlib.sha256).digest()

    @property
    def salt(self) -> bytes:
        """Return the salt bound to this cipher instance."""
        return self._salt

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        chunks: list[bytes] = []
        generated = 0
        counter = 0
        while generated < length:
            block_input = nonce + struct.pack(">I", counter)
            block = hmac.new(self._enc_key, block_input, hashlib.sha256).digest()
            chunks.append(block)
            generated += len(block)
            counter += 1
        return b"".join(chunks)[:length]

    def _compute_mac(self, aad: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        mac = hmac.new(self._mac_key, digestmod=hashlib.sha256)
        mac.update(aad)
        mac.update(b"\x00")
        mac.update(nonce)
        mac.update(ciphertext)
        return mac.digest()

    def encrypt_bytes(self, plaintext: bytes, *, aad: bytes = b"") -> str:
        """Encrypt bytes and return a JSON envelope string."""
        nonce = secrets.token_bytes(16)
        stream = self._keystream(nonce, len(plaintext))
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, stream, strict=True))
        tag = self._compute_mac(aad, nonce, ciphertext)
        envelope = {
            "v": self.ENVELOPE_VERSION,
            "alg": self.ALGORITHM,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ciphertext).decode("ascii"),
            "mac": base64.b64encode(tag).decode("ascii"),
        }
        return json.dumps(envelope, separators=(",", ":"), sort_keys=True)

    def decrypt_bytes(self, envelope_json: str, *, aad: bytes = b"") -> bytes:
        """Verify MAC and decrypt a JSON envelope string."""
        try:
            envelope = json.loads(envelope_json)
        except json.JSONDecodeError as exc:
            raise VaultIntegrityError("Malformed encrypted envelope JSON") from exc

        if not isinstance(envelope, dict):
            raise VaultIntegrityError("Encrypted envelope must be a JSON object")
        if envelope.get("v") != self.ENVELOPE_VERSION or envelope.get("alg") != self.ALGORITHM:
            raise VaultIntegrityError("Unsupported encrypted envelope version or algorithm")

        try:
            nonce = base64.b64decode(envelope["nonce"], validate=True)
            ciphertext = base64.b64decode(envelope["ct"], validate=True)
            tag = base64.b64decode(envelope["mac"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultIntegrityError("Corrupted encrypted envelope fields") from exc

        if len(nonce) != 16 or len(tag) != 32:
            raise VaultIntegrityError("Invalid nonce or MAC length")

        expected_tag = self._compute_mac(aad, nonce, ciphertext)
        if not hmac.compare_digest(expected_tag, tag):
            raise VaultIntegrityError("MAC verification failed: ciphertext or AAD tampered")

        stream = self._keystream(nonce, len(ciphertext))
        return bytes(c ^ k for c, k in zip(ciphertext, stream, strict=True))

    def encrypt_json(self, payload: Any, *, aad: str = "") -> str:
        """Serialize JSON payload and encrypt it."""
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self.encrypt_bytes(raw, aad=aad.encode("utf-8"))

    def decrypt_json(self, envelope_json: str, *, aad: str = "") -> Any:
        """Decrypt and deserialize a JSON payload."""
        raw = self.decrypt_bytes(envelope_json, aad=aad.encode("utf-8"))
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultIntegrityError("Decrypted payload is not valid JSON") from exc


@dataclass(frozen=True)
class SyncStateRecord:
    """Snapshot of a device's sync state row."""

    device_id: str
    tenant_id: str
    last_seq: int
    pending_ops: list[dict[str, Any]]
    updated_at: str


@dataclass(frozen=True)
class TaskRecord:
    """Local desktop download task persisted in the encrypted offline store."""

    task_id: str
    tenant_id: str
    device_id: str
    seq: int
    deleted: bool
    payload: dict[str, Any]
    updated_at: str


class OfflineStore:
    """Crash-safe, WAL-enabled, encrypted SQLite store for offline-first desktop state."""

    def __init__(
        self,
        db_path: str | Path,
        cipher: LocalVaultCipher,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._cipher = cipher
        self._closed = False
        self._conn = sqlite3.connect(
            str(self._db_path),
            isolation_level=None,
            timeout=5.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self._init_schema()

    def _configure_pragmas(self) -> None:
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA temp_store = MEMORY")
        self._conn.execute("PRAGMA busy_timeout = 5000")

    def _init_schema(self) -> None:
        with self.transaction() as cur:
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SYNC_STATE_TABLE} (
                    device_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    last_seq INTEGER NOT NULL DEFAULT 0,
                    pending_ops_jsonb TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, device_id)
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {TASKS_TABLE} (
                    task_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    seq INTEGER NOT NULL DEFAULT 0,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    encrypted_payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, device_id, task_id)
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_desktop_tasks_scope_seq
                ON {TASKS_TABLE} (tenant_id, device_id, seq)
                """
            )

    @property
    def db_path(self) -> Path:
        """Return the SQLite database path."""
        return self._db_path

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("OfflineStore connection is already closed")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Cursor]:
        """Run an atomic IMMEDIATE transaction with automatic rollback on failure."""
        self._ensure_open()
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            yield cur
        except BaseException:
            cur.execute("ROLLBACK")
            cur.close()
            raise
        else:
            cur.execute("COMMIT")
            cur.close()

    def _scope_aad(self, tenant_id: str, device_id: str, namespace: str) -> str:
        t = _validate_scope_id(tenant_id, "tenant_id")
        d = _validate_scope_id(device_id, "device_id")
        return f"{namespace}:{t}:{d}"

    def get_journal_mode(self) -> str:
        """Return the active SQLite journal mode."""
        self._ensure_open()
        row = self._conn.execute("PRAGMA journal_mode").fetchone()
        return str(row[0]).lower() if row is not None else ""

    def verify_and_recover(self) -> dict[str, Any]:
        """Run SQLite integrity check and WAL checkpoint after abrupt shutdown."""
        self._ensure_open()
        integrity_row = self._conn.execute("PRAGMA integrity_check").fetchone()
        integrity = str(integrity_row[0]) if integrity_row is not None else "unknown"
        ckpt_row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        return {
            "integrity": integrity,
            "ok": integrity.lower() == "ok",
            "wal_busy": int(ckpt_row[0]) if ckpt_row is not None else 0,
            "wal_log_frames": int(ckpt_row[1]) if ckpt_row is not None else 0,
            "wal_checkpointed_frames": int(ckpt_row[2]) if ckpt_row is not None else 0,
        }

    def get_sync_state(self, tenant_id: str, device_id: str) -> SyncStateRecord:
        """Fetch decrypted sync state for a single (tenant_id, device_id) scope."""
        self._ensure_open()
        aad = self._scope_aad(tenant_id, device_id, "sync_state")
        row = self._conn.execute(
            f"""
            SELECT device_id, tenant_id, last_seq, pending_ops_jsonb, updated_at
            FROM {SYNC_STATE_TABLE}
            WHERE tenant_id = ? AND device_id = ?
            """,
            (tenant_id, device_id),
        ).fetchone()
        if row is None:
            return SyncStateRecord(
                device_id=device_id,
                tenant_id=tenant_id,
                last_seq=0,
                pending_ops=[],
                updated_at=datetime.now(UTC).isoformat(),
            )
        pending_ops = self._cipher.decrypt_json(str(row["pending_ops_jsonb"]), aad=aad)
        if not isinstance(pending_ops, list):
            raise VaultIntegrityError("Decrypted pending_ops_jsonb must be a list")
        return SyncStateRecord(
            device_id=str(row["device_id"]),
            tenant_id=str(row["tenant_id"]),
            last_seq=int(row["last_seq"]),
            pending_ops=pending_ops,
            updated_at=str(row["updated_at"]),
        )

    def save_sync_state(
        self,
        tenant_id: str,
        device_id: str,
        last_seq: int,
        pending_ops: list[dict[str, Any]],
    ) -> SyncStateRecord:
        """Atomically persist encrypted sync state for a (tenant_id, device_id) scope."""
        if last_seq < 0:
            raise ValueError("last_seq must be non-negative")
        aad = self._scope_aad(tenant_id, device_id, "sync_state")
        now_iso = datetime.now(UTC).isoformat()
        encrypted_ops = self._cipher.encrypt_json(pending_ops, aad=aad)
        with self.transaction() as cur:
            cur.execute(
                f"""
                INSERT INTO {SYNC_STATE_TABLE} (
                    device_id, tenant_id, last_seq, pending_ops_jsonb, updated_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, device_id) DO UPDATE SET
                    last_seq = excluded.last_seq,
                    pending_ops_jsonb = excluded.pending_ops_jsonb,
                    updated_at = excluded.updated_at
                """,
                (device_id, tenant_id, last_seq, encrypted_ops, now_iso),
            )
        return SyncStateRecord(
            device_id=device_id,
            tenant_id=tenant_id,
            last_seq=last_seq,
            pending_ops=list(pending_ops),
            updated_at=now_iso,
        )

    def upsert_task(
        self,
        tenant_id: str,
        device_id: str,
        task_id: str,
        payload: dict[str, Any],
        *,
        enqueue_sync_op: bool = True,
        seq: int | None = None,
    ) -> TaskRecord:
        """Atomically upsert an encrypted local task and optionally queue a pending delta op."""
        _validate_scope_id(task_id, "task_id")
        task_aad = self._scope_aad(tenant_id, device_id, f"task:{task_id}")
        sync_aad = self._scope_aad(tenant_id, device_id, "sync_state")
        now_iso = datetime.now(UTC).isoformat()
        encrypted_payload = self._cipher.encrypt_json(payload, aad=task_aad)

        with self.transaction() as cur:
            state_row = cur.execute(
                f"""
                SELECT last_seq, pending_ops_jsonb
                FROM {SYNC_STATE_TABLE}
                WHERE tenant_id = ? AND device_id = ?
                """,
                (tenant_id, device_id),
            ).fetchone()
            current_seq = int(state_row["last_seq"]) if state_row is not None else 0
            pending_ops: list[dict[str, Any]] = (
                self._cipher.decrypt_json(str(state_row["pending_ops_jsonb"]), aad=sync_aad)
                if state_row is not None
                else []
            )
            next_seq = seq if seq is not None else max(current_seq, len(pending_ops)) + 1

            cur.execute(
                f"""
                INSERT INTO {TASKS_TABLE} (
                    task_id, tenant_id, device_id, seq, deleted, encrypted_payload, updated_at
                )
                VALUES (?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(tenant_id, device_id, task_id) DO UPDATE SET
                    seq = excluded.seq,
                    deleted = 0,
                    encrypted_payload = excluded.encrypted_payload,
                    updated_at = excluded.updated_at
                """,
                (task_id, tenant_id, device_id, next_seq, encrypted_payload, now_iso),
            )

            if enqueue_sync_op:
                pending_ops.append(
                    {
                        "op_id": f"op-{secrets.token_hex(8)}",
                        "seq": next_seq,
                        "entity_id": task_id,
                        "op_type": "upsert",
                        "fields": dict(payload),
                        "updated_at": now_iso,
                        "device_id": device_id,
                    }
                )
                encrypted_ops = self._cipher.encrypt_json(pending_ops, aad=sync_aad)
                cur.execute(
                    f"""
                    INSERT INTO {SYNC_STATE_TABLE} (
                        device_id, tenant_id, last_seq, pending_ops_jsonb, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, device_id) DO UPDATE SET
                        pending_ops_jsonb = excluded.pending_ops_jsonb,
                        updated_at = excluded.updated_at
                    """,
                    (device_id, tenant_id, current_seq, encrypted_ops, now_iso),
                )

        return TaskRecord(
            task_id=task_id,
            tenant_id=tenant_id,
            device_id=device_id,
            seq=next_seq,
            deleted=False,
            payload=dict(payload),
            updated_at=now_iso,
        )

    def get_task(self, tenant_id: str, device_id: str, task_id: str) -> TaskRecord | None:
        """Retrieve a decrypted task strictly within the (tenant_id, device_id) scope."""
        self._ensure_open()
        _validate_scope_id(task_id, "task_id")
        task_aad = self._scope_aad(tenant_id, device_id, f"task:{task_id}")
        row = self._conn.execute(
            f"""
            SELECT task_id, tenant_id, device_id, seq, deleted, encrypted_payload, updated_at
            FROM {TASKS_TABLE}
            WHERE tenant_id = ? AND device_id = ? AND task_id = ?
            """,
            (tenant_id, device_id, task_id),
        ).fetchone()
        if row is None:
            return None
        payload = self._cipher.decrypt_json(str(row["encrypted_payload"]), aad=task_aad)
        return TaskRecord(
            task_id=str(row["task_id"]),
            tenant_id=str(row["tenant_id"]),
            device_id=str(row["device_id"]),
            seq=int(row["seq"]),
            deleted=bool(row["deleted"]),
            payload=payload,
            updated_at=str(row["updated_at"]),
        )

    def list_tasks(
        self,
        tenant_id: str,
        device_id: str,
        *,
        include_deleted: bool = False,
    ) -> list[TaskRecord]:
        """List all tasks belonging strictly to (tenant_id, device_id)."""
        self._ensure_open()
        _validate_scope_id(tenant_id, "tenant_id")
        _validate_scope_id(device_id, "device_id")
        where_clause = (
            "WHERE tenant_id = ? AND device_id = ?"
            if include_deleted
            else "WHERE tenant_id = ? AND device_id = ? AND deleted = 0"
        )
        rows = self._conn.execute(
            f"""
            SELECT task_id, tenant_id, device_id, seq, deleted, encrypted_payload, updated_at
            FROM {TASKS_TABLE}
            {where_clause}
            ORDER BY seq ASC, task_id ASC
            """,
            (tenant_id, device_id),
        ).fetchall()
        results: list[TaskRecord] = []
        for row in rows:
            tid = str(row["task_id"])
            task_aad = self._scope_aad(tenant_id, device_id, f"task:{tid}")
            payload = self._cipher.decrypt_json(str(row["encrypted_payload"]), aad=task_aad)
            results.append(
                TaskRecord(
                    task_id=tid,
                    tenant_id=str(row["tenant_id"]),
                    device_id=str(row["device_id"]),
                    seq=int(row["seq"]),
                    deleted=bool(row["deleted"]),
                    payload=payload,
                    updated_at=str(row["updated_at"]),
                )
            )
        return results

    def delete_task(
        self,
        tenant_id: str,
        device_id: str,
        task_id: str,
        *,
        enqueue_sync_op: bool = True,
        seq: int | None = None,
    ) -> bool:
        """Soft-delete a task within (tenant_id, device_id) and optionally enqueue a delete op."""
        _validate_scope_id(task_id, "task_id")
        sync_aad = self._scope_aad(tenant_id, device_id, "sync_state")
        now_iso = datetime.now(UTC).isoformat()

        with self.transaction() as cur:
            existing = cur.execute(
                f"""
                SELECT seq FROM {TASKS_TABLE}
                WHERE tenant_id = ? AND device_id = ? AND task_id = ? AND deleted = 0
                """,
                (tenant_id, device_id, task_id),
            ).fetchone()
            if existing is None:
                return False

            state_row = cur.execute(
                f"""
                SELECT last_seq, pending_ops_jsonb
                FROM {SYNC_STATE_TABLE}
                WHERE tenant_id = ? AND device_id = ?
                """,
                (tenant_id, device_id),
            ).fetchone()
            current_seq = int(state_row["last_seq"]) if state_row is not None else 0
            pending_ops: list[dict[str, Any]] = (
                self._cipher.decrypt_json(str(state_row["pending_ops_jsonb"]), aad=sync_aad)
                if state_row is not None
                else []
            )
            next_seq = seq if seq is not None else max(current_seq, int(existing["seq"])) + 1

            cur.execute(
                f"""
                UPDATE {TASKS_TABLE}
                SET deleted = 1, seq = ?, updated_at = ?
                WHERE tenant_id = ? AND device_id = ? AND task_id = ?
                """,
                (next_seq, now_iso, tenant_id, device_id, task_id),
            )
            if enqueue_sync_op:
                pending_ops.append(
                    {
                        "op_id": f"op-{secrets.token_hex(8)}",
                        "seq": next_seq,
                        "entity_id": task_id,
                        "op_type": "delete",
                        "fields": {},
                        "updated_at": now_iso,
                        "device_id": device_id,
                    }
                )
                encrypted_ops = self._cipher.encrypt_json(pending_ops, aad=sync_aad)
                cur.execute(
                    f"""
                    INSERT INTO {SYNC_STATE_TABLE} (
                        device_id, tenant_id, last_seq, pending_ops_jsonb, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, device_id) DO UPDATE SET
                        pending_ops_jsonb = excluded.pending_ops_jsonb,
                        updated_at = excluded.updated_at
                    """,
                    (device_id, tenant_id, current_seq, encrypted_ops, now_iso),
                )
        return True

    def close(self) -> None:
        """Close the SQLite database connection cleanly."""
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> OfflineStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
