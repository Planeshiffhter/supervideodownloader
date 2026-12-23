"""Shared live SQLite persistence, standard cryptography, SSRF URL guard, DAG cycle check, circuit breaker (5 fails / 30s), adaptive token-bucket rate limiter (429), idempotency, immutable usage ledger, and CloudEvents 1.0 outbox for Batch 14 (R13-F26–R13-F30)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
import time
from collections import deque
from contextlib import closing, contextmanager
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
    / "202612190014_prod_batch_14_r13_f26_f30.sql"
)


class Batch14Error(Exception):
    """Base domain error for Batch 14 services."""

    def __init__(self, message: str, *, code: str = "BATCH14_ERROR") -> None:
        super().__init__(message)
        self.code = code


class DomainValidationError(Batch14Error):
    """Raised on schema, crypto, DAG, SSRF, or domain invariant violations."""

    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, code=code)


class ResourceNotFoundError(Batch14Error):
    """Raised when a tenant-scoped resource does not exist."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="NOT_FOUND")


class OptimisticLockError(Batch14Error):
    """Raised on stale expected_version writes (maps to HTTP 409)."""

    def __init__(self, message: str, *, current_version: int) -> None:
        super().__init__(message, code="OPTIMISTIC_LOCK_CONFLICT")
        self.current_version = current_version


class RateLimitExceededError(Batch14Error):
    """Raised when a tenant exhausts its adaptive token bucket (maps to HTTP 429)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 1) -> None:
        super().__init__(message, code="RATE_LIMIT_EXCEEDED")
        self.retry_after_seconds = max(1, retry_after_seconds)


class CircuitOpenError(Batch14Error):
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


def verify_hmac_sha256(secret: str, message: str, signature_hex: str) -> bool:
    expected = hmac_sha256_hex(secret, message)
    return hmac.compare_digest(expected, signature_hex)


def pbkdf2_sha256_hex(
    secret_material: str, salt_hex: str, *, iterations: int = 120_000
) -> str:
    if iterations < 100_000:
        raise DomainValidationError("kdf_iterations must be >= 100000")
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        secret_material.encode("utf-8"),
        bytes.fromhex(salt_hex),
        iterations,
        dklen=32,
    )
    return dk.hex()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def validate_public_https_url(raw_url: str, *, field_name: str = "url") -> str:
    """Reject non-HTTPS, loopback, link-local, RFC1918, and metadata SSRF targets."""
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise DomainValidationError(
            f"{field_name} must be a valid https:// URL.",
            code="SSRF_BLOCKED",
        )
    host = parsed.hostname.lower()
    if host in {"localhost", "metadata.google.internal"} or host.endswith(".local"):
        raise DomainValidationError(
            f"{field_name} targets a blocked private/local host.",
            code="SSRF_BLOCKED",
        )
    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        ):
            raise DomainValidationError(
                f"{field_name} targets a blocked IP range.",
                code="SSRF_BLOCKED",
            )
    except ValueError:
        pass
    return cleaned


def check_dag_acyclic(
    graph: dict[str, list[str]],
    *,
    source: str,
    target: str,
) -> None:
    """Reject self-loops and transitive cycles when adding directed edge source -> target."""
    if source == target:
        raise DomainValidationError(
            f"DAG cycle detected: '{source}' cannot link to itself.",
            code="DAG_CYCLE_DETECTED",
        )
    visited: set[str] = set()
    stack: list[str] = [target]
    while stack:
        current = stack.pop()
        if current == source:
            raise DomainValidationError(
                f"DAG cycle detected when linking '{source}' -> '{target}'.",
                code="DAG_CYCLE_DETECTED",
            )
        if current in visited:
            continue
        visited.add(current)
        stack.extend(graph.get(current, []))


@dataclass
class _TokenBucket:
    tokens: float
    last_refill: float


class AdaptiveTokenBucketLimiter:
    """Per-tenant adaptive token bucket rate limiter (HTTP 429)."""

    def __init__(
        self,
        *,
        capacity: float = 120.0,
        refill_per_sec: float = 20.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._capacity = capacity
        self._refill_per_sec = refill_per_sec
        self._clock = clock or time.monotonic
        self._buckets: dict[str, _TokenBucket] = {}

    def consume(self, tenant_id: str, *, cost: float = 1.0) -> None:
        now = self._clock()
        bucket = self._buckets.get(tenant_id)
        if bucket is None:
            bucket = _TokenBucket(tokens=self._capacity, last_refill=now)
            self._buckets[tenant_id] = bucket
        elapsed = max(0.0, now - bucket.last_refill)
        bucket.tokens = min(
            self._capacity, bucket.tokens + elapsed * self._refill_per_sec
        )
        bucket.last_refill = now
        if bucket.tokens < cost:
            deficit = cost - bucket.tokens
            retry_after = max(1, int(deficit / max(self._refill_per_sec, 0.1)) + 1)
            raise RateLimitExceededError(
                f"Rate limit exceeded for tenant '{tenant_id}'.",
                retry_after_seconds=retry_after,
            )
        bucket.tokens -= cost


class SlidingWindowCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (5 failures within 30s -> open 30s)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._cooldown_seconds = cooldown_seconds
        self._clock = clock or time.monotonic
        self._failures: dict[str, deque[float]] = {}
        self._open_until: dict[str, float] = {}

    def check(self, tenant_id: str) -> None:
        now = self._clock()
        open_until = self._open_until.get(tenant_id, 0.0)
        if open_until > now:
            raise CircuitOpenError(
                f"Circuit breaker open for tenant '{tenant_id}'.",
                retry_after_seconds=max(1, int(open_until - now) + 1),
            )

    def record_failure(self, tenant_id: str) -> None:
        now = self._clock()
        dq = self._failures.setdefault(tenant_id, deque())
        dq.append(now)
        cutoff = now - self._window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self._failure_threshold:
            self._open_until[tenant_id] = now + self._cooldown_seconds

    def record_success(self, tenant_id: str) -> None:
        self._failures.pop(tenant_id, None)
        self._open_until.pop(tenant_id, None)


class Batch14SqliteDatabase:
    """Live SQLite persistence + idempotency + immutable ledger + CloudEvents 1.0 for Batch 14."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        signing_secret: str,
        rate_limit_capacity: float = 120.0,
        rate_limit_refill: float = 20.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.signing_secret = signing_secret
        self.rate_limiter = AdaptiveTokenBucketLimiter(
            capacity=rate_limit_capacity,
            refill_per_sec=rate_limit_refill,
        )
        self.circuit_breaker = SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
            cooldown_seconds=30.0,
        )
        self._apply_migration()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def use_connection(self, connection: sqlite3.Connection | None = None):
        if connection is not None:
            yield connection
        else:
            with closing(self.connect()) as conn, conn:
                yield conn

    @contextmanager
    def transaction(self):
        with self.use_connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            yield conn

    def _apply_migration(self) -> None:
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self.use_connection() as conn:
            conn.executescript(sql)

    def enforce_guards(self, tenant_id: str, *, cost: float = 1.0) -> None:
        self.circuit_breaker.check(tenant_id)
        self.rate_limiter.consume(tenant_id, cost=cost)

    def check_idempotency(
        self,
        *,
        tenant_id: str,
        feature_code: str,
        idempotency_key: str | None,
        request_payload: Any,
        connection: sqlite3.Connection | None = None,
    ) -> tuple[int, dict[str, Any]] | None:
        if not idempotency_key:
            return None
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        with self.use_connection(connection) as conn:
            row = conn.execute(
                """
                SELECT request_hash, status_code, response_json
                FROM svd_batch14_idempotency
                WHERE tenant_id = ? AND feature_code = ? AND idempotency_key = ?
                """,
                (tenant_id, feature_code, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(row["request_hash"], req_hash):
            raise DomainValidationError(
                "Idempotency-Key reused with a different request payload.",
                code="IDEMPOTENCY_CONFLICT",
            )
        return int(row["status_code"]), json.loads(row["response_json"])

    def save_idempotency(
        self,
        *,
        tenant_id: str,
        feature_code: str,
        idempotency_key: str | None,
        request_payload: Any,
        status_code: int,
        response_payload: dict[str, Any],
        connection: sqlite3.Connection | None = None,
    ) -> None:
        if not idempotency_key:
            return
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        with self.use_connection(connection) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO svd_batch14_idempotency (
                    tenant_id, feature_code, idempotency_key, request_hash,
                    status_code, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    feature_code,
                    idempotency_key,
                    req_hash,
                    status_code,
                    canonical_json(response_payload),
                    utc_now_iso(),
                ),
            )

    def append_usage_ledger(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        feature_code: str,
        operation: str,
        resource_id: str,
        units: float = 1.0,
        unit_type: str = "request",
        metadata: dict[str, Any] | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        ledger_id = f"ldg_{secrets.token_hex(12)}"
        created_at = utc_now_iso()
        meta_str = canonical_json(metadata or {})
        with self.use_connection(connection) as conn:
            if connection is None:
                conn.execute("BEGIN IMMEDIATE")
            prev = conn.execute(
                """
                SELECT entry_hash FROM svd_batch14_usage_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
            prev_hash = prev["entry_hash"] if prev else "0" * 64
            entry_hash = sha256_hex(
                f"{prev_hash}|{ledger_id}|{tenant_id}|{feature_code}|{operation}|{resource_id}|{units}|{created_at}".encode()
            )
            conn.execute(
                """
                INSERT INTO svd_batch14_usage_ledger (
                    ledger_id, tenant_id, actor_id, feature_code, operation,
                    resource_id, units, unit_type, metadata_json, prev_hash,
                    entry_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    tenant_id,
                    actor_id,
                    feature_code,
                    operation,
                    resource_id,
                    float(units),
                    unit_type,
                    meta_str,
                    prev_hash,
                    entry_hash,
                    created_at,
                ),
            )
        return {
            "ledger_id": ledger_id,
            "tenant_id": tenant_id,
            "feature_code": feature_code,
            "operation": operation,
            "resource_id": resource_id,
            "units": float(units),
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "created_at": created_at,
        }

    def emit_cloudevent(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        feature_code: str,
        event_type: str,
        subject: str,
        data: dict[str, Any],
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        event_id = f"ce_{secrets.token_hex(12)}"
        event_time = utc_now_iso()
        source = f"/supervideodownloader/batch14/{feature_code.lower()}"
        data_str = canonical_json(data)
        sig = hmac_sha256_hex(
            self.signing_secret,
            f"1.0|{event_id}|{event_type}|{source}|{subject}|{tenant_id}|{event_time}|{data_str}",
        )
        with self.use_connection(connection) as conn:
            conn.execute(
                """
                INSERT INTO svd_batch14_cloudevents (
                    event_id, specversion, event_type, source, subject,
                    tenant_id, actor_id, feature_code, event_time,
                    datacontenttype, data_json, signature_hmac
                ) VALUES (?, '1.0', ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?)
                """,
                (
                    event_id,
                    event_type,
                    source,
                    subject,
                    tenant_id,
                    actor_id,
                    feature_code,
                    event_time,
                    data_str,
                    sig,
                ),
            )
        return {
            "id": event_id,
            "specversion": "1.0",
            "type": event_type,
            "source": source,
            "subject": subject,
            "time": event_time,
            "datacontenttype": "application/json",
            "tenantid": tenant_id,
            "data": data,
            "signature_hmac": sig,
        }

    def list_cloudevents(
        self, tenant_id: str, *, feature_code: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self.use_connection() as conn:
            if feature_code:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_batch14_cloudevents
                    WHERE tenant_id = ? AND feature_code = ?
                    ORDER BY rowid DESC LIMIT ?
                    """,
                    (tenant_id, feature_code, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_batch14_cloudevents
                    WHERE tenant_id = ?
                    ORDER BY rowid DESC LIMIT ?
                    """,
                    (tenant_id, limit),
                ).fetchall()
        return [
            {
                "id": r["event_id"],
                "specversion": r["specversion"],
                "type": r["event_type"],
                "source": r["source"],
                "subject": r["subject"],
                "time": r["event_time"],
                "datacontenttype": r["datacontenttype"],
                "tenantid": r["tenant_id"],
                "data": json.loads(r["data_json"]),
                "signature_hmac": r["signature_hmac"],
            }
            for r in rows
        ]

    def list_usage_ledger(
        self, tenant_id: str, *, feature_code: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self.use_connection() as conn:
            if feature_code:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_batch14_usage_ledger
                    WHERE tenant_id = ? AND feature_code = ?
                    ORDER BY rowid DESC LIMIT ?
                    """,
                    (tenant_id, feature_code, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_batch14_usage_ledger
                    WHERE tenant_id = ?
                    ORDER BY rowid DESC LIMIT ?
                    """,
                    (tenant_id, limit),
                ).fetchall()
        return [dict(r) for r in rows]
