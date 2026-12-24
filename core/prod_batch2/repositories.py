"""Live SQLite repository layer, authenticated encryption helpers, and resilience primitives for Batch 2 (R13-F46–R13-F50)."""

from __future__ import annotations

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
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class DomainValidationError(ValueError):
    """400 Bad Request domain/schema validation failure."""

    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message)
        self.code = code


class ResourceNotFoundError(LookupError):
    """404 Not Found for missing or soft-deleted tenant-scoped resource."""

    def __init__(self, message: str, *, code: str = "NOT_FOUND") -> None:
        super().__init__(message)
        self.code = code


class OptimisticLockError(RuntimeError):
    """409 Conflict when expected_version does not match current DB row version."""

    def __init__(self, message: str, *, current_version: int) -> None:
        super().__init__(message)
        self.code = "VERSION_CONFLICT"
        self.current_version = current_version


class RateLimitExceededError(RuntimeError):
    """429 Too Many Requests when per-tenant adaptive token bucket is exhausted."""

    def __init__(self, message: str, *, retry_after_seconds: float) -> None:
        super().__init__(message)
        self.code = "RATE_LIMIT_EXCEEDED"
        self.retry_after_seconds = retry_after_seconds


class SSRFBlockedError(DomainValidationError):
    """400 Bad Request when an external URL resolves to private/loopback/metadata space."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_BLOCKED")


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def hmac_sha256_hex(secret: str | bytes, data: str | bytes) -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def _keystream_bytes(key: bytes, nonce: bytes, length: int) -> bytes:
    """Derive deterministic SHA-256 counter-mode keystream bytes."""
    blocks: list[bytes] = []
    counter = 0
    produced = 0
    while produced < length:
        block = hmac.new(
            key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
        ).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_secret_at_rest(
    plaintext: str,
    *,
    master_key: str,
    context_aad: str,
) -> str:
    """Encrypt a secret string at rest with PBKDF2-HMAC-SHA256 + Encrypt-then-MAC (HMAC-SHA256)."""
    if not plaintext:
        raise DomainValidationError("Plaintext secret must be non-empty.")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64
    )
    enc_key, mac_key = derived[:32], derived[32:]
    raw = plaintext.encode("utf-8")
    ks = _keystream_bytes(enc_key, nonce, len(raw))
    ct = bytes(a ^ b for a, b in zip(raw, ks, strict=True))
    tag = hmac.new(
        mac_key,
        context_aad.encode("utf-8") + b"|" + salt + nonce + ct,
        hashlib.sha256,
    ).digest()
    return f"v1:{salt.hex()}:{nonce.hex()}:{ct.hex()}:{tag.hex()}"


def decrypt_secret_at_rest(
    envelope: str,
    *,
    master_key: str,
    context_aad: str,
) -> str:
    """Verify MAC and decrypt an at-rest secret envelope; fails closed on tampering."""
    parts = envelope.split(":")
    if len(parts) != 5 or parts[0] != "v1":
        raise DomainValidationError(
            "Invalid encrypted secret envelope.", code="DECRYPTION_AUTH_FAILED"
        )
    try:
        salt = bytes.fromhex(parts[1])
        nonce = bytes.fromhex(parts[2])
        ct = bytes.fromhex(parts[3])
        provided_tag = bytes.fromhex(parts[4])
    except ValueError as exc:
        raise DomainValidationError(
            "Malformed hex in secret envelope.", code="DECRYPTION_AUTH_FAILED"
        ) from exc
    derived = hashlib.pbkdf2_hmac(
        "sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64
    )
    enc_key, mac_key = derived[:32], derived[32:]
    expected_tag = hmac.new(
        mac_key,
        context_aad.encode("utf-8") + b"|" + salt + nonce + ct,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected_tag, provided_tag):
        raise DomainValidationError(
            "Encrypted secret authentication tag verification failed.",
            code="DECRYPTION_AUTH_FAILED",
        )
    ks = _keystream_bytes(enc_key, nonce, len(ct))
    raw = bytes(a ^ b for a, b in zip(ct, ks, strict=True))
    return raw.decode("utf-8")


def validate_public_https_url(url: str) -> str:
    """Validate that a target URL uses HTTPS and does not target loopback/private/metadata hosts."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise SSRFBlockedError("URL must use https:// with a valid hostname.")
    host = parsed.hostname.lower()
    if host in {
        "localhost",
        "metadata.google.internal",
        "169.254.169.254",
    } or host.endswith(".local"):
        raise SSRFBlockedError(f"Blocked internal/metadata host: {host}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return cleaned
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address: {host}")
    return cleaned


class TenantSlidingCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (5 failures within 30s -> open for 30s)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._threshold = failure_threshold
        self._window = window_seconds
        self._cooldown = cooldown_seconds
        self._clock = clock if clock is not None else time.monotonic
        self._failures: dict[str, deque[float]] = {}
        self._opened_until: dict[str, float] = {}

    def is_degraded(self, tenant_id: str) -> bool:
        now = self._clock()
        until = self._opened_until.get(tenant_id, 0.0)
        if now < until:
            return True
        if tenant_id in self._opened_until:
            del self._opened_until[tenant_id]
        return False

    def record_failure(self, tenant_id: str) -> bool:
        now = self._clock()
        q = self._failures.setdefault(tenant_id, deque())
        q.append(now)
        cutoff = now - self._window
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self._threshold:
            self._opened_until[tenant_id] = now + self._cooldown
            return True
        return False

    def record_success(self, tenant_id: str) -> None:
        self._failures.pop(tenant_id, None)
        self._opened_until.pop(tenant_id, None)


class TenantTokenBucketLimiter:
    """Per-tenant adaptive token-bucket rate limiter."""

    def __init__(
        self,
        *,
        capacity: float = 20.0,
        refill_per_second: float = 5.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._capacity = capacity
        self._refill = refill_per_second
        self._clock = clock if clock is not None else time.monotonic
        self._buckets: dict[str, tuple[float, float]] = {}

    def consume(self, tenant_id: str, cost: float = 1.0) -> None:
        now = self._clock()
        tokens, last_ts = self._buckets.get(tenant_id, (self._capacity, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(self._capacity, tokens + elapsed * self._refill)
        if tokens < cost:
            retry_after = max(0.1, round((cost - tokens) / max(self._refill, 0.001), 3))
            self._buckets[tenant_id] = (tokens, now)
            raise RateLimitExceededError(
                f"Rate limit exceeded for tenant '{tenant_id}'.",
                retry_after_seconds=retry_after,
            )
        self._buckets[tenant_id] = (tokens - cost, now)


@dataclass(frozen=True, slots=True)
class IdempotencyHit:
    status: int
    body: dict[str, Any]


class Batch2SqliteDatabase:
    """Normalized SQLite WAL database + migration runner + immutable ledger/idempotency/outbox."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        signing_secret: str,
        encryption_key: str | None = None,
        storage_root: str | Path | None = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._storage_root = (
            Path(storage_root)
            if storage_root is not None
            else self._db_path.parent / "batch2_storage"
        )
        self._storage_root.mkdir(parents=True, exist_ok=True)
        self._signing_secret = signing_secret
        self._encryption_key = (
            encryption_key if encryption_key is not None else signing_secret
        )
        self._transaction = threading.local()
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._apply_migrations()

    def _apply_migrations(self) -> None:
        mig_path = (
            Path(__file__).resolve().parents[2]
            / "db"
            / "migrations"
            / "202612190002_prod_batch_2_r13_f46_f50.sql"
        )
        self._conn.executescript(mig_path.read_text(encoding="utf-8"))
        self._conn.commit()

    @property
    def conn(self) -> sqlite3.Connection:
        return getattr(self._transaction, "connection", self._conn)

    @contextmanager
    def transaction(self):
        """One isolated SQLite write transaction including ledger, outbox and replay."""
        if hasattr(self._transaction, "connection"):
            raise RuntimeError("Nested Batch 2 transactions are not supported.")
        conn = sqlite3.connect(str(self._db_path))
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

    @property
    def signing_secret(self) -> str:
        return self._signing_secret

    @property
    def encryption_key(self) -> str:
        return self._encryption_key

    @property
    def storage_root(self) -> Path:
        return self._storage_root

    def close(self) -> None:
        self._conn.close()

    def check_idempotency(
        self,
        *,
        tenant_id: str,
        feature_id: str,
        idempotency_key: str | None,
        request_payload: Mapping[str, Any],
    ) -> IdempotencyHit | None:
        if not idempotency_key or not idempotency_key.strip():
            return None
        key = idempotency_key.strip()
        req_hash = sha256_hex(
            json.dumps(request_payload, sort_keys=True, separators=(",", ":"))
        )
        row = self.conn.execute(
            """
            SELECT request_hash, response_status, response_json
            FROM svd_b2_idempotency_keys
            WHERE tenant_id = ? AND feature_id = ? AND idempotency_key = ?
            """,
            (tenant_id, feature_id, key),
        ).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(str(row["request_hash"]), req_hash):
            raise DomainValidationError(
                "Idempotency-Key was already used with a different request payload.",
                code="IDEMPOTENCY_CONFLICT",
            )
        return IdempotencyHit(
            status=int(row["response_status"]), body=json.loads(row["response_json"])
        )

    def save_idempotency(
        self,
        *,
        tenant_id: str,
        feature_id: str,
        idempotency_key: str | None,
        request_payload: Mapping[str, Any],
        response_status: int,
        response_body: Mapping[str, Any],
    ) -> None:
        if not idempotency_key or not idempotency_key.strip():
            return
        req_hash = sha256_hex(
            json.dumps(request_payload, sort_keys=True, separators=(",", ":"))
        )
        self.conn.execute(
            """
            INSERT OR IGNORE INTO svd_b2_idempotency_keys
                (tenant_id, feature_id, idempotency_key, request_hash, response_status, response_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                feature_id,
                idempotency_key.strip(),
                req_hash,
                response_status,
                json.dumps(response_body, sort_keys=True),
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
        """Append-only immutable usage ledger (DELETE never decrements or refunds)."""
        ledger_id = f"led_{secrets.token_hex(8)}"
        self.conn.execute(
            """
            INSERT INTO svd_b2_usage_ledger
                (ledger_id, tenant_id, feature_id, resource_id, bytes_transferred, bytes_saved, units_consumed, actor_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ledger_id,
                tenant_id,
                feature_id,
                resource_id,
                max(0, int(bytes_transferred)),
                max(0, int(bytes_saved)),
                max(0, int(units_consumed)),
                actor_id,
                utc_now_iso(),
            ),
        )
        self._commit_if_unscoped()
        return ledger_id

    def sum_usage_ledger(
        self, *, tenant_id: str, feature_id: str | None = None
    ) -> dict[str, int]:
        if feature_id is not None:
            row = self.conn.execute(
                """
                SELECT COALESCE(SUM(bytes_transferred), 0) AS bt,
                       COALESCE(SUM(bytes_saved), 0) AS bs,
                       COALESCE(SUM(units_consumed), 0) AS uc,
                       COUNT(*) AS entries
                FROM svd_b2_usage_ledger
                WHERE tenant_id = ? AND feature_id = ?
                """,
                (tenant_id, feature_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                """
                SELECT COALESCE(SUM(bytes_transferred), 0) AS bt,
                       COALESCE(SUM(bytes_saved), 0) AS bs,
                       COALESCE(SUM(units_consumed), 0) AS uc,
                       COUNT(*) AS entries
                FROM svd_b2_usage_ledger
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()
        return {
            "bytes_transferred": int(row["bt"]),
            "bytes_saved": int(row["bs"]),
            "units_consumed": int(row["uc"]),
            "entries": int(row["entries"]),
        }

    def emit_cloudevent(
        self,
        *,
        tenant_id: str,
        event_type: str,
        subject: str,
        data: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Persist a signed CloudEvents 1.0 envelope in the SQLite transactional outbox."""
        event_id = f"evt_{secrets.token_hex(12)}"
        created_at = utc_now_iso()
        envelope = {
            "specversion": "1.0",
            "id": event_id,
            "type": event_type,
            "source": "/supervideodownloader/r13/batch2",
            "subject": subject,
            "tenantid": tenant_id,
            "time": created_at,
            "datacontenttype": "application/json",
            "data": dict(data),
        }
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        sig = hmac_sha256_hex(self._signing_secret, canonical)
        envelope["signature"] = sig
        self.conn.execute(
            """
            INSERT INTO svd_b2_cloudevents_outbox
                (event_id, tenant_id, event_type, source, subject, payload_json, signature_hex, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                tenant_id,
                event_type,
                envelope["source"],
                subject,
                json.dumps(envelope, sort_keys=True),
                sig,
                created_at,
            ),
        )
        self._commit_if_unscoped()
        return envelope

    def list_cloudevents(
        self, *, tenant_id: str, event_type: str | None = None
    ) -> list[dict[str, Any]]:
        if event_type is not None:
            rows = self.conn.execute(
                """
                SELECT payload_json FROM svd_b2_cloudevents_outbox
                WHERE tenant_id = ? AND event_type = ?
                ORDER BY created_at DESC
                """,
                (tenant_id, event_type),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT payload_json FROM svd_b2_cloudevents_outbox
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]
