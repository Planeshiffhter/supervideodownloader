"""Shared live SQLite persistence, cryptography (SHA-256, HMAC-SHA256, PBKDF2-HMAC), SSRF guard, DAG cycle checker, circuit breaker, rate limiter, idempotency, usage ledger, and CloudEvents 1.0 outbox for Batch 12 (R13-F16–R13-F20)."""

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
    / "202612190012_prod_batch_12_r13_f16_f20.sql"
)


class Batch12Error(Exception):
    """Base domain error for Batch 12 services."""

    def __init__(self, message: str, *, code: str = "BATCH12_ERROR") -> None:
        super().__init__(message)
        self.code = code


class DomainValidationError(Batch12Error):
    """Raised on schema, crypto, DAG, or domain invariant violations."""

    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, code=code)


class SSRFBlockedError(DomainValidationError):
    """Raised when an outbound URL violates HTTPS/public-host SSRF guards."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_BLOCKED")


class ResourceNotFoundError(Batch12Error):
    """Raised when a tenant-scoped resource does not exist."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="NOT_FOUND")


class OptimisticLockError(Batch12Error):
    """Raised on stale expected_version writes (maps to HTTP 409)."""

    def __init__(self, message: str, *, current_version: int) -> None:
        super().__init__(message, code="OPTIMISTIC_LOCK_CONFLICT")
        self.current_version = current_version


class RateLimitExceededError(Batch12Error):
    """Raised when a tenant exhausts its adaptive token bucket (maps to HTTP 429)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 1) -> None:
        super().__init__(message, code="RATE_LIMIT_EXCEEDED")
        self.retry_after_seconds = max(1, retry_after_seconds)


class CircuitOpenError(Batch12Error):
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
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty HTTPS URL")
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise SSRFBlockedError(f"{field_name} must use https:// with a valid hostname")
    host = parsed.hostname.lower().rstrip(".")
    blocked_hosts = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "169.254.169.254",
    }
    if host in blocked_hosts or host.endswith((".local", ".internal")):
        raise SSRFBlockedError(f"{field_name} host '{host}' is blocked by SSRF policy")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise SSRFBlockedError(
            f"{field_name} IP '{host}' is non-public and blocked by SSRF policy"
        )
    return url


def validate_dag_acyclic(
    edges: dict[str, list[str]], *, context: str = "graph"
) -> list[str]:
    """Verify directed graph has no cycles using Kahn's topological sort; return topo order."""
    in_degree: dict[str, int] = {}
    adj: dict[str, list[str]] = {}
    for node, deps in edges.items():
        in_degree.setdefault(node, 0)
        adj.setdefault(node, [])
        for dep in deps:
            if dep == node:
                raise DomainValidationError(
                    f"{context} DAG contains self-cycle on node '{node}'",
                    code="DAG_CYCLE_DETECTED",
                )
            in_degree.setdefault(dep, 0)
            adj.setdefault(dep, [])
            adj[dep].append(node)
            in_degree[node] += 1

    queue: deque[str] = deque(sorted(n for n, deg in in_degree.items() if deg == 0))
    order: list[str] = []
    while queue:
        curr = queue.popleft()
        order.append(curr)
        for nxt in sorted(adj.get(curr, [])):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)
    if len(order) != len(in_degree):
        raise DomainValidationError(
            f"{context} DAG contains a dependency cycle",
            code="DAG_CYCLE_DETECTED",
        )
    return order


class TenantCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (5 failures within 30s opens for 30s)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        open_duration_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._open_duration_seconds = open_duration_seconds
        self._clock = clock or time.monotonic
        self._failures: dict[str, deque[float]] = {}
        self._open_until: dict[str, float] = {}

    def assert_closed(self, tenant_id: str) -> None:
        now = self._clock()
        open_until = self._open_until.get(tenant_id, 0.0)
        if now < open_until:
            retry_after = max(1, int(open_until - now + 0.999))
            raise CircuitOpenError(
                f"Circuit breaker open for tenant '{tenant_id}'",
                retry_after_seconds=retry_after,
            )

    def record_failure(self, tenant_id: str) -> bool:
        now = self._clock()
        bucket = self._failures.setdefault(tenant_id, deque())
        cutoff = now - self._window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        bucket.append(now)
        if len(bucket) >= self._failure_threshold:
            self._open_until[tenant_id] = now + self._open_duration_seconds
            return True
        return False

    def record_success(self, tenant_id: str) -> None:
        self._failures.pop(tenant_id, None)
        self._open_until.pop(tenant_id, None)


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
        self._refill_per_second = refill_per_second
        self._clock = clock or time.monotonic
        self._state: dict[str, tuple[float, float]] = {}

    def consume(self, tenant_id: str, cost: float = 1.0) -> None:
        now = self._clock()
        tokens, last_ts = self._state.get(tenant_id, (self._capacity, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(self._capacity, tokens + elapsed * self._refill_per_second)
        if tokens < cost:
            needed = cost - tokens
            retry_after = max(
                1, int(needed / max(self._refill_per_second, 0.001) + 0.999)
            )
            self._state[tenant_id] = (tokens, now)
            raise RateLimitExceededError(
                f"Rate limit exceeded for tenant '{tenant_id}'",
                retry_after_seconds=retry_after,
            )
        self._state[tenant_id] = (tokens - cost, now)


@dataclass(frozen=True)
class IdempotencyHit:
    response: dict[str, Any]
    status_code: int


class Batch12SqliteDatabase:
    """Live SQLite WAL database manager for Production Batch 12."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.apply_migrations()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def apply_migrations(self) -> None:
        ddl = MIGRATION_PATH.read_text(encoding="utf-8")
        with closing(self.connect()) as conn, conn:
            conn.executescript(ddl)
            conn.commit()


class Batch12SharedRepository:
    """Live SQLite helper for idempotency keys, immutable usage ledger, and CloudEvents 1.0 outbox."""

    def __init__(self, db: Batch12SqliteDatabase, *, signing_secret: str) -> None:
        self._db = db
        self._signing_secret = signing_secret

    @contextmanager
    def _use_connection(self, connection: sqlite3.Connection | None):
        if connection is not None:
            yield connection
        else:
            with closing(self._db.connect()) as conn, conn:
                yield conn

    def check_idempotency(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str | None,
        payload: dict[str, Any],
        connection: sqlite3.Connection | None = None,
    ) -> IdempotencyHit | None:
        if not idempotency_key:
            return None
        req_hash = sha256_hex(canonical_json(payload).encode("utf-8"))
        with self._use_connection(connection) as conn:
            row = conn.execute(
                """
                SELECT request_hash, response_json, status_code
                FROM svd_b12_idempotency_keys
                WHERE tenant_id = ? AND scope = ? AND idempotency_key = ?
                """,
                (tenant_id, scope, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(row["request_hash"], req_hash):
            raise DomainValidationError(
                "Idempotency-Key reused with different request payload",
                code="IDEMPOTENCY_PAYLOAD_MISMATCH",
            )
        return IdempotencyHit(
            response=json.loads(row["response_json"]),
            status_code=int(row["status_code"]),
        )

    def save_idempotency(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str | None,
        payload: dict[str, Any],
        response: dict[str, Any],
        status_code: int,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        if not idempotency_key:
            return
        req_hash = sha256_hex(canonical_json(payload).encode("utf-8"))
        with self._use_connection(connection) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO svd_b12_idempotency_keys
                    (tenant_id, scope, idempotency_key, request_hash, response_json, status_code, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    scope,
                    idempotency_key,
                    req_hash,
                    canonical_json(response),
                    status_code,
                    utc_now_iso(),
                ),
            )

    def record_usage(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        feature_code: str,
        operation: str,
        units: float,
        cost_micro_usd: int = 0,
        metadata: dict[str, Any] | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        entry_id = f"usg_{secrets.token_hex(12)}"
        created_at = utc_now_iso()
        meta = metadata or {}
        payload_for_hash = canonical_json(
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "actor_id": actor_id,
                "feature_code": feature_code,
                "operation": operation,
                "units": units,
                "cost_micro_usd": cost_micro_usd,
                "metadata": meta,
                "created_at": created_at,
            }
        )
        entry_hash = hmac_sha256_hex(self._signing_secret, payload_for_hash)
        with self._use_connection(connection) as conn:
            conn.execute(
                """
                INSERT INTO svd_b12_usage_ledger
                    (id, tenant_id, actor_id, feature_code, operation, units, cost_micro_usd, metadata_json, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    tenant_id,
                    actor_id,
                    feature_code,
                    operation,
                    float(units),
                    int(cost_micro_usd),
                    canonical_json(meta),
                    entry_hash,
                    created_at,
                ),
            )
        return {
            "id": entry_id,
            "tenant_id": tenant_id,
            "feature_code": feature_code,
            "operation": operation,
            "units": float(units),
            "cost_micro_usd": int(cost_micro_usd),
            "entry_hash": entry_hash,
            "created_at": created_at,
        }

    def emit_cloudevent(
        self,
        *,
        tenant_id: str,
        event_type: str,
        source: str,
        subject: str,
        data: dict[str, Any],
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        event_id = f"evt_{secrets.token_hex(12)}"
        event_time = utc_now_iso()
        data_json = canonical_json(data)
        sig_input = f"1.0|{event_id}|{tenant_id}|{event_type}|{source}|{subject}|{event_time}|{data_json}"
        signature = hmac_sha256_hex(self._signing_secret, sig_input)
        with self._use_connection(connection) as conn:
            conn.execute(
                """
                INSERT INTO svd_b12_cloudevents_outbox
                    (id, tenant_id, specversion, event_type, source, subject, event_time, datacontenttype, data_json, signature_hmac, created_at)
                VALUES (?, ?, '1.0', ?, ?, ?, ?, 'application/json', ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    event_type,
                    source,
                    subject,
                    event_time,
                    data_json,
                    signature,
                    event_time,
                ),
            )
        return {
            "specversion": "1.0",
            "id": event_id,
            "type": event_type,
            "source": source,
            "subject": subject,
            "time": event_time,
            "datacontenttype": "application/json",
            "data": data,
            "signature_hmac": signature,
        }

    def list_cloudevents(
        self, *, tenant_id: str, event_type: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with closing(self._db.connect()) as conn, conn:
            if event_type:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b12_cloudevents_outbox
                    WHERE tenant_id = ? AND event_type = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (tenant_id, event_type, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b12_cloudevents_outbox
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (tenant_id, limit),
                ).fetchall()
        return [
            {
                "specversion": r["specversion"],
                "id": r["id"],
                "type": r["event_type"],
                "source": r["source"],
                "subject": r["subject"],
                "time": r["event_time"],
                "datacontenttype": r["datacontenttype"],
                "data": json.loads(r["data_json"]),
                "signature_hmac": r["signature_hmac"],
            }
            for r in rows
        ]

    def list_usage(
        self, *, tenant_id: str, feature_code: str | None = None
    ) -> list[dict[str, Any]]:
        with closing(self._db.connect()) as conn, conn:
            if feature_code:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b12_usage_ledger
                    WHERE tenant_id = ? AND feature_code = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, feature_code),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b12_usage_ledger
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "id": r["id"],
                "tenant_id": r["tenant_id"],
                "actor_id": r["actor_id"],
                "feature_code": r["feature_code"],
                "operation": r["operation"],
                "units": r["units"],
                "cost_micro_usd": r["cost_micro_usd"],
                "metadata": json.loads(r["metadata_json"]),
                "entry_hash": r["entry_hash"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
