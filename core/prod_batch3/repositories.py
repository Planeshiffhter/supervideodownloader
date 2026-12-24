"""Shared live SQLite persistence, cryptography, SSRF guard, rate limiter, circuit breaker, idempotency, usage ledger, and CloudEvents 1.0 outbox for Batch 3."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
import time
import threading
from contextlib import contextmanager
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MIGRATION_PATH = (
    Path(__file__).resolve().parents[2]
    / "db"
    / "migrations"
    / "202612190003_prod_batch_3_r13_f51_f55.sql"
)


class Batch3Error(Exception):
    """Base domain error for Batch 3 services."""

    def __init__(self, message: str, *, code: str = "BATCH3_ERROR") -> None:
        super().__init__(message)
        self.code = code


class DomainValidationError(Batch3Error):
    """Raised on schema, crypto, or domain invariant violations."""

    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, code=code)


class SSRFBlockedError(DomainValidationError):
    """Raised when an outbound URL violates HTTPS/public-host SSRF guards."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_BLOCKED")


class ResourceNotFoundError(Batch3Error):
    """Raised when a tenant-scoped resource does not exist or is soft-deleted."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="NOT_FOUND")


class OptimisticLockError(Batch3Error):
    """Raised on stale expected_version writes (maps to HTTP 409)."""

    def __init__(self, message: str, *, current_version: int) -> None:
        super().__init__(message, code="OPTIMISTIC_LOCK_CONFLICT")
        self.current_version = current_version


class RateLimitExceededError(Batch3Error):
    """Raised when a tenant exhausts its adaptive token bucket (maps to HTTP 429)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 1) -> None:
        super().__init__(message, code="RATE_LIMIT_EXCEEDED")
        self.retry_after_seconds = max(1, retry_after_seconds)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def encrypt_secret_at_rest(plaintext: str, *, master_key: str, context_aad: str) -> str:
    """Encrypt sensitive material at rest using PBKDF2-HMAC-SHA256 + SHA-256 CTR + Encrypt-then-MAC."""
    if not master_key:
        raise DomainValidationError("Encryption key must be configured.")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64
    )
    enc_key, mac_key = dk[:32], dk[32:]
    raw = plaintext.encode("utf-8")
    out = bytearray(len(raw))
    counter = 0
    offset = 0
    while offset < len(raw):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        chunk_len = min(len(block), len(raw) - offset)
        for i in range(chunk_len):
            out[offset + i] = raw[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    ct = bytes(out)
    tag = hmac.new(
        mac_key,
        context_aad.encode("utf-8") + b"|" + salt + nonce + ct,
        hashlib.sha256,
    ).digest()
    blob = salt + nonce + tag + ct
    return "encv1:" + base64.urlsafe_b64encode(blob).decode("ascii")


def decrypt_secret_at_rest(
    ciphertext: str, *, master_key: str, context_aad: str
) -> str:
    """Verify MAC and decrypt an encv1 secret produced by encrypt_secret_at_rest."""
    if not ciphertext.startswith("encv1:"):
        raise DomainValidationError("Invalid encrypted secret format.")
    blob = base64.urlsafe_b64decode(ciphertext[6:].encode("ascii"))
    if len(blob) < 64:
        raise DomainValidationError("Truncated encrypted secret payload.")
    salt, nonce, tag, ct = blob[:16], blob[16:32], blob[32:64], blob[64:]
    dk = hashlib.pbkdf2_hmac(
        "sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64
    )
    enc_key, mac_key = dk[:32], dk[32:]
    expected_tag = hmac.new(
        mac_key,
        context_aad.encode("utf-8") + b"|" + salt + nonce + ct,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise DomainValidationError(
            "Encrypted secret failed integrity verification.",
            code="DECRYPTION_AUTH_FAILED",
        )
    out = bytearray(len(ct))
    counter = 0
    offset = 0
    while offset < len(ct):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        chunk_len = min(len(block), len(ct) - offset)
        for i in range(chunk_len):
            out[offset + i] = ct[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out).decode("utf-8")


def validate_public_https_url(url: str) -> str:
    """Enforce HTTPS-only public hostnames and block SSRF / loopback / metadata targets."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise SSRFBlockedError("Only valid HTTPS URLs with a hostname are allowed.")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        raise SSRFBlockedError(f"Blocked loopback/internal host '{host}'.")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return cleaned
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address '{host}'.")
    return cleaned


class TenantSlidingCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (5 failures within 30s -> degraded)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._threshold = failure_threshold
        self._window = window_seconds
        self._clock = clock if clock is not None else time.monotonic
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, tenant_id: str, now: float) -> deque[float]:
        dq = self._failures.setdefault(tenant_id, deque())
        cutoff = now - self._window
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def record_failure(self, tenant_id: str) -> int:
        now = self._clock()
        dq = self._prune(tenant_id, now)
        dq.append(now)
        return len(dq)

    def record_success(self, tenant_id: str) -> None:
        self._failures.pop(tenant_id, None)

    def is_degraded(self, tenant_id: str) -> bool:
        dq = self._prune(tenant_id, self._clock())
        return len(dq) >= self._threshold


class TenantTokenBucketLimiter:
    """Per-tenant adaptive token-bucket rate limiter."""

    def __init__(
        self,
        *,
        capacity: float = 60.0,
        refill_per_second: float = 10.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._capacity = capacity
        self._refill = refill_per_second
        self._clock = clock if clock is not None else time.monotonic
        self._buckets: dict[str, tuple[float, float]] = {}

    def consume(self, tenant_id: str, tokens: float = 1.0) -> None:
        now = self._clock()
        avail, last = self._buckets.get(tenant_id, (self._capacity, now))
        elapsed = max(0.0, now - last)
        avail = min(self._capacity, avail + elapsed * self._refill)
        if avail < tokens:
            retry_after = max(1, int((tokens - avail) / max(self._refill, 0.001)) + 1)
            raise RateLimitExceededError(
                f"Rate limit exceeded for tenant '{tenant_id}'.",
                retry_after_seconds=retry_after,
            )
        self._buckets[tenant_id] = (avail - tokens, now)


@dataclass(frozen=True)
class IdempotencyHit:
    status: int
    body: dict[str, Any]


class Batch3SqliteDatabase:
    """Live SQLite WAL database + storage_root for Batch 3 (R13-F51–R13-F55)."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        signing_secret: str,
        encryption_key: str = "",
        storage_root: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.signing_secret = signing_secret
        self.encryption_key = encryption_key or signing_secret
        self.storage_root = (
            Path(storage_root)
            if storage_root is not None
            else self.db_path.parent / f"{self.db_path.stem}_storage"
        )
        self.storage_root.mkdir(parents=True, exist_ok=True)
        self._transaction = threading.local()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.conn.executescript(MIGRATION_PATH.read_text(encoding="utf-8"))
        self._commit_if_unscoped()

    @property
    def conn(self) -> sqlite3.Connection:
        return getattr(self._transaction, "connection", self._conn)

    @contextmanager
    def transaction(self):
        """Atomic writes across ledger, outbox and replay."""
        if hasattr(self._transaction, "connection"):
            raise RuntimeError("Nested Batch 3 transactions are not supported.")
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")
            self._transaction.connection = conn
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                del self._transaction.connection
        finally:
            conn.close()

    def _commit_if_unscoped(self):
        if not hasattr(self._transaction, "connection"):
            self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def check_idempotency(
        self,
        *,
        tenant_id: str,
        feature_id: str,
        idempotency_key: str | None,
        request_payload: Any,
    ) -> IdempotencyHit | None:
        if not idempotency_key:
            return None
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        row = self.conn.execute(
            """
            SELECT request_hash, response_status, response_body
            FROM svd_b3_idempotency
            WHERE tenant_id = ? AND feature_id = ? AND idempotency_key = ?
            """,
            (tenant_id, feature_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(str(row["request_hash"]), req_hash):
            raise DomainValidationError(
                "Idempotency-Key reused with a different request payload.",
                code="IDEMPOTENCY_CONFLICT",
            )
        return IdempotencyHit(
            status=int(row["response_status"]),
            body=json.loads(str(row["response_body"])),
        )

    def save_idempotency(
        self,
        *,
        tenant_id: str,
        feature_id: str,
        idempotency_key: str | None,
        request_payload: Any,
        response_status: int,
        response_body: dict[str, Any],
    ) -> None:
        if not idempotency_key:
            return
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        self.conn.execute(
            """
            INSERT OR IGNORE INTO svd_b3_idempotency (
                tenant_id, feature_id, idempotency_key, request_hash,
                response_status, response_body, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                feature_id,
                idempotency_key,
                req_hash,
                response_status,
                canonical_json(response_body),
                utc_now_iso(),
            ),
        )
        self._commit_if_unscoped()

    def append_usage_ledger(
        self,
        *,
        tenant_id: str,
        feature_id: str,
        resource_id: str,
        actor_id: str,
        bytes_transferred: int = 0,
        bytes_saved: int = 0,
        units_consumed: int = 1,
    ) -> str:
        ledger_id = f"ul_{secrets.token_hex(8)}"
        self.conn.execute(
            """
            INSERT INTO svd_b3_usage_ledger (
                ledger_id, tenant_id, feature_id, resource_id, actor_id,
                bytes_transferred, bytes_saved, units_consumed, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ledger_id,
                tenant_id,
                feature_id,
                resource_id,
                actor_id,
                bytes_transferred,
                bytes_saved,
                units_consumed,
                utc_now_iso(),
            ),
        )
        self._commit_if_unscoped()
        return ledger_id

    def sum_usage_ledger(
        self, *, tenant_id: str, feature_id: str | None = None
    ) -> dict[str, int]:
        if feature_id:
            row = self.conn.execute(
                """
                SELECT COALESCE(SUM(bytes_transferred), 0) AS bt,
                       COALESCE(SUM(bytes_saved), 0) AS bs,
                       COALESCE(SUM(units_consumed), 0) AS uc
                FROM svd_b3_usage_ledger
                WHERE tenant_id = ? AND feature_id = ?
                """,
                (tenant_id, feature_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                """
                SELECT COALESCE(SUM(bytes_transferred), 0) AS bt,
                       COALESCE(SUM(bytes_saved), 0) AS bs,
                       COALESCE(SUM(units_consumed), 0) AS uc
                FROM svd_b3_usage_ledger
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()
        return {
            "bytes_transferred": int(row["bt"]),
            "bytes_saved": int(row["bs"]),
            "units_consumed": int(row["uc"]),
        }

    def emit_cloudevent(
        self,
        *,
        tenant_id: str,
        event_type: str,
        subject: str,
        data: dict[str, Any],
        source: str = "urn:supervideodownloader:prod-batch-3",
    ) -> dict[str, Any]:
        event_id = f"ce_{secrets.token_hex(8)}"
        created_at = utc_now_iso()
        data_json = canonical_json(data)
        signing_input = f"{event_id}|{tenant_id}|{event_type}|{subject}|{data_json}"
        sig = hmac_sha256_hex(self.signing_secret, signing_input)
        self.conn.execute(
            """
            INSERT INTO svd_b3_cloudevents_outbox (
                event_id, tenant_id, event_type, source, subject,
                specversion, datacontenttype, data_json, signature_hmac, created_at
            ) VALUES (?, ?, ?, ?, ?, '1.0', 'application/json', ?, ?, ?)
            """,
            (
                event_id,
                tenant_id,
                event_type,
                source,
                subject,
                data_json,
                sig,
                created_at,
            ),
        )
        self._commit_if_unscoped()
        return {
            "id": event_id,
            "specversion": "1.0",
            "type": event_type,
            "source": source,
            "subject": subject,
            "time": created_at,
            "datacontenttype": "application/json",
            "data": data,
            "signature_hmac": sig,
        }

    def list_cloudevents(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT event_id, event_type, source, subject, specversion,
                   datacontenttype, data_json, signature_hmac, created_at
            FROM svd_b3_cloudevents_outbox
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [
            {
                "id": str(r["event_id"]),
                "specversion": str(r["specversion"]),
                "type": str(r["event_type"]),
                "source": str(r["source"]),
                "subject": str(r["subject"]),
                "datacontenttype": str(r["datacontenttype"]),
                "data": json.loads(str(r["data_json"])),
                "signature_hmac": str(r["signature_hmac"]),
                "time": str(r["created_at"]),
            }
            for r in rows
        ]
