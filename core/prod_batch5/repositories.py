"""Shared live SQLite persistence, cryptography, SSRF guard, circuit breaker, rate limiter, idempotency, usage ledger, and CloudEvents 1.0 outbox for Batch 5."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
import time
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
    / "202612190005_prod_batch_5_r13_f61_f65.sql"
)


class Batch5Error(Exception):
    """Base domain error for Batch 5 services."""

    def __init__(self, message: str, *, code: str = "BATCH5_ERROR") -> None:
        super().__init__(message)
        self.code = code


class DomainValidationError(Batch5Error):
    """Raised on schema, crypto, or domain invariant violations."""

    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, code=code)


class SSRFBlockedError(DomainValidationError):
    """Raised when an outbound URL violates HTTPS/public-host SSRF guards."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_BLOCKED")


class ResourceNotFoundError(Batch5Error):
    """Raised when a tenant-scoped resource does not exist or is soft-deleted."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="NOT_FOUND")


class OptimisticLockError(Batch5Error):
    """Raised on stale expected_version writes (maps to HTTP 409)."""

    def __init__(self, message: str, *, current_version: int) -> None:
        super().__init__(message, code="OPTIMISTIC_LOCK_CONFLICT")
        self.current_version = current_version


class RateLimitExceededError(Batch5Error):
    """Raised when a tenant exhausts its adaptive token bucket (maps to HTTP 429)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 1) -> None:
        super().__init__(message, code="RATE_LIMIT_EXCEEDED")
        self.retry_after_seconds = max(1, retry_after_seconds)


class CircuitOpenError(Batch5Error):
    """Raised when a per-tenant circuit breaker is open (maps to HTTP 503)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 30) -> None:
        super().__init__(message, code="CIRCUIT_BREAKER_OPEN")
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
    """Validate an outbound HTTPS URL and block private, loopback, link-local, or metadata targets."""
    if not isinstance(url, str) or not url.strip():
        raise DomainValidationError("URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise SSRFBlockedError("Only HTTPS URLs are permitted for external endpoints.")
    if not parsed.hostname:
        raise SSRFBlockedError("URL must include a valid hostname.")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(".local"):
        raise SSRFBlockedError(f"Blocked loopback or local hostname '{host}'.")
    if host.endswith(".internal") or host == "metadata.google.internal":
        raise SSRFBlockedError(f"Blocked internal metadata hostname '{host}'.")
    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise SSRFBlockedError(f"Blocked non-public IP address '{host}'.")
    except ValueError:
        pass
    return cleaned


def detect_dag_cycle(adjacency: dict[str, list[str]]) -> list[str] | None:
    """Detect a directed cycle using 3-color DFS and return the cycle path if present."""
    state: dict[str, int] = {}
    stack: list[str] = []

    def _dfs(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for nxt in adjacency.get(node, ()):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = stack.index(nxt)
                return [*stack[idx:], nxt]
            if nxt_state == 0:
                found = _dfs(nxt)
                if found is not None:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for n in sorted(adjacency.keys()):
        if state.get(n, 0) == 0:
            found = _dfs(n)
            if found is not None:
                return found
    return None


@dataclass
class _TenantBucket:
    tokens: float
    last_refill: float
    capacity: float
    refill_per_sec: float


class AdaptiveTenantRateLimiter:
    """Per-tenant adaptive token-bucket rate limiter (HTTP 429 on exhaustion)."""

    def __init__(
        self,
        *,
        capacity: float = 60.0,
        refill_per_sec: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._capacity = capacity
        self._refill_per_sec = refill_per_sec
        self._clock = clock
        self._buckets: dict[str, _TenantBucket] = {}

    def consume(self, tenant_id: str, cost: float = 1.0) -> None:
        now = self._clock()
        bucket = self._buckets.get(tenant_id)
        if bucket is None:
            bucket = _TenantBucket(
                tokens=self._capacity,
                last_refill=now,
                capacity=self._capacity,
                refill_per_sec=self._refill_per_sec,
            )
            self._buckets[tenant_id] = bucket
        elapsed = max(0.0, now - bucket.last_refill)
        bucket.tokens = min(
            bucket.capacity, bucket.tokens + elapsed * bucket.refill_per_sec
        )
        bucket.last_refill = now
        if bucket.tokens < cost:
            deficit = cost - bucket.tokens
            retry_after = int((deficit / max(0.1, bucket.refill_per_sec)) + 1)
            raise RateLimitExceededError(
                f"Tenant '{tenant_id}' exceeded rate limit.",
                retry_after_seconds=retry_after,
            )
        bucket.tokens -= cost

    def throttle_tenant(self, tenant_id: str, factor: float = 0.5) -> None:
        bucket = self._buckets.get(tenant_id)
        if bucket is not None:
            bucket.refill_per_sec = max(1.0, bucket.refill_per_sec * factor)


class SlidingWindowCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (5 failures within 30s opens circuit)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._cooldown_seconds = cooldown_seconds
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}
        self._opened_until: dict[str, float] = {}

    def check(self, tenant_id: str) -> None:
        now = self._clock()
        opened_until = self._opened_until.get(tenant_id, 0.0)
        if now < opened_until:
            retry_after = int(opened_until - now) + 1
            raise CircuitOpenError(
                f"Circuit breaker open for tenant '{tenant_id}'.",
                retry_after_seconds=retry_after,
            )

    def record_failure(self, tenant_id: str) -> bool:
        now = self._clock()
        dq = self._failures.setdefault(tenant_id, deque())
        dq.append(now)
        cutoff = now - self._window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self._failure_threshold:
            self._opened_until[tenant_id] = now + self._cooldown_seconds
            return True
        return False

    def record_success(self, tenant_id: str) -> None:
        self._failures.pop(tenant_id, None)
        self._opened_until.pop(tenant_id, None)

    def is_open(self, tenant_id: str) -> bool:
        return self._clock() < self._opened_until.get(tenant_id, 0.0)


class Batch5SqliteDatabase:
    """Live SQLite WAL database manager + shared idempotency, usage ledger, and CloudEvents 1.0 outbox."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        signing_secret: str,
        encryption_key: str,
        rate_limiter: AdaptiveTenantRateLimiter | None = None,
        circuit_breaker: SlidingWindowCircuitBreaker | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.signing_secret = signing_secret
        self.encryption_key = encryption_key
        self.rate_limiter = rate_limiter or AdaptiveTenantRateLimiter()
        self.circuit_breaker = circuit_breaker or SlidingWindowCircuitBreaker()
        self._apply_migration()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _apply_migration(self) -> None:
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self.connect() as conn:
            conn.executescript(sql)

    def check_idempotency(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str | None,
        request_payload: Any,
    ) -> tuple[int, dict[str, Any]] | None:
        if not idempotency_key:
            return None
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT request_hash, status_code, response_json
                FROM svd_b5_idempotency_keys
                WHERE tenant_id = ? AND scope = ? AND idempotency_key = ?
                """,
                (tenant_id, scope, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(row["request_hash"], req_hash):
            raise DomainValidationError(
                "Idempotency-Key was already used with a different request payload.",
                code="IDEMPOTENCY_CONFLICT",
            )
        return int(row["status_code"]), json.loads(row["response_json"])

    def save_idempotency(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str | None,
        request_payload: Any,
        status_code: int,
        response_payload: dict[str, Any],
    ) -> None:
        if not idempotency_key:
            return
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO svd_b5_idempotency_keys
                (tenant_id, scope, idempotency_key, request_hash, status_code, response_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    scope,
                    idempotency_key,
                    req_hash,
                    status_code,
                    canonical_json(response_payload),
                    utc_now_iso(),
                ),
            )

    def record_usage(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        feature_id: str,
        resource_id: str,
        operation: str,
        units: float = 1.0,
        unit_kind: str = "ops",
        cost_usd: float = 0.0,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        ledger_id = f"ul_{secrets.token_hex(12)}"
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_usage_ledger
                (ledger_id, tenant_id, actor_id, feature_id, resource_id, operation,
                 units, unit_kind, cost_usd, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    tenant_id,
                    actor_id,
                    feature_id,
                    resource_id,
                    operation,
                    float(units),
                    unit_kind,
                    float(cost_usd),
                    canonical_json(metadata or {}),
                    utc_now_iso(),
                ),
            )
        return ledger_id

    def list_usage(
        self, *, tenant_id: str, feature_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if feature_id:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b5_usage_ledger
                    WHERE tenant_id = ? AND feature_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, feature_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b5_usage_ledger
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "ledger_id": r["ledger_id"],
                "tenant_id": r["tenant_id"],
                "actor_id": r["actor_id"],
                "feature_id": r["feature_id"],
                "resource_id": r["resource_id"],
                "operation": r["operation"],
                "units": r["units"],
                "unit_kind": r["unit_kind"],
                "cost_usd": r["cost_usd"],
                "metadata": json.loads(r["metadata_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def emit_cloudevent(
        self,
        *,
        event_type: str,
        source: str,
        subject: str,
        tenant_id: str,
        actor_id: str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        event_id = f"ce_{secrets.token_hex(12)}"
        created_at = utc_now_iso()
        data_json = canonical_json(data)
        sig_payload = f"1.0|{event_id}|{event_type}|{source}|{subject}|{tenant_id}|{created_at}|{data_json}"
        sig = hmac_sha256_hex(self.signing_secret, sig_payload)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_cloudevents_outbox
                (event_id, specversion, event_type, source, subject, tenant_id,
                 actor_id, datacontenttype, data_json, signature_hmac, created_at)
                VALUES (?, '1.0', ?, ?, ?, ?, ?, 'application/json', ?, ?, ?)
                """,
                (
                    event_id,
                    event_type,
                    source,
                    subject,
                    tenant_id,
                    actor_id,
                    data_json,
                    sig,
                    created_at,
                ),
            )
        return {
            "specversion": "1.0",
            "id": event_id,
            "type": event_type,
            "source": source,
            "subject": subject,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "time": created_at,
            "datacontenttype": "application/json",
            "data": data,
            "signature_hmac": sig,
        }

    def list_cloudevents(
        self, *, tenant_id: str, event_type: str | None = None
    ) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if event_type:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b5_cloudevents_outbox
                    WHERE tenant_id = ? AND event_type = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, event_type),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b5_cloudevents_outbox
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "specversion": r["specversion"],
                "id": r["event_id"],
                "type": r["event_type"],
                "source": r["source"],
                "subject": r["subject"],
                "tenant_id": r["tenant_id"],
                "actor_id": r["actor_id"],
                "time": r["created_at"],
                "datacontenttype": r["datacontenttype"],
                "data": json.loads(r["data_json"]),
                "signature_hmac": r["signature_hmac"],
            }
            for r in rows
        ]
