"""Shared live SQLite persistence, cryptography, SSRF guard, circuit breaker, rate limiter, idempotency, usage ledger, and CloudEvents 1.0 outbox for Batch 9 (R13-F01–R13-F05)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
from contextlib import nullcontext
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
    / "202612190009_prod_batch_9_r13_f01_f05.sql"
)


class Batch9Error(Exception):
    """Base domain error for Batch 9 services."""

    def __init__(self, message: str, *, code: str = "BATCH9_ERROR") -> None:
        super().__init__(message)
        self.code = code


class DomainValidationError(Batch9Error):
    """Raised on schema, crypto, or domain invariant violations."""

    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, code=code)


class SSRFBlockedError(DomainValidationError):
    """Raised when an outbound URL violates HTTPS/public-host SSRF guards."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_BLOCKED")


class ResourceNotFoundError(Batch9Error):
    """Raised when a tenant-scoped resource does not exist."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="NOT_FOUND")


class OptimisticLockError(Batch9Error):
    """Raised on stale expected_version writes (maps to HTTP 409)."""

    def __init__(self, message: str, *, current_version: int) -> None:
        super().__init__(message, code="OPTIMISTIC_LOCK_CONFLICT")
        self.current_version = current_version


class RateLimitExceededError(Batch9Error):
    """Raised when a tenant exhausts its adaptive token bucket (maps to HTTP 429)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 1) -> None:
        super().__init__(message, code="RATE_LIMIT_EXCEEDED")
        self.retry_after_seconds = max(1, retry_after_seconds)


class CircuitOpenError(Batch9Error):
    """Raised when a per-tenant circuit breaker is open (maps to HTTP 503)."""

    def __init__(self, message: str, *, retry_after_seconds: int = 30) -> None:
        super().__init__(message, code="CIRCUIT_BREAKER_OPEN")
        self.retry_after_seconds = max(1, retry_after_seconds)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def blake2b_256_hex(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def pbkdf2_sha256_hex(secret: str, salt: bytes, iterations: int = 100_000) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, iterations, dklen=32
    ).hex()


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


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
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(
        (".local", ".internal")
    ):
        raise SSRFBlockedError(f"Blocked non-public hostname '{host}'.")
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


def topological_sort_dag(
    nodes: list[str], edges: list[list[str] | tuple[str, str]]
) -> list[str]:
    """Kahn's algorithm topological sort with strict cycle detection."""
    if not nodes:
        raise DomainValidationError(
            "DAG must contain at least one node.", code="EMPTY_DAG"
        )
    cleaned_nodes: list[str] = []
    seen: set[str] = set()
    for node in nodes:
        if not isinstance(node, str) or not node.strip():
            raise DomainValidationError("DAG node names must be non-empty strings.")
        name = node.strip()
        if name not in seen:
            seen.add(name)
            cleaned_nodes.append(name)

    adjacency: dict[str, list[str]] = {n: [] for n in cleaned_nodes}
    in_degree: dict[str, int] = {n: 0 for n in cleaned_nodes}
    for edge in edges:
        if not isinstance(edge, (list, tuple)) or len(edge) != 2:
            raise DomainValidationError(
                "Each DAG edge must be a [source, target] pair."
            )
        src, dst = str(edge[0]).strip(), str(edge[1]).strip()
        if src not in seen or dst not in seen:
            raise DomainValidationError(
                f"DAG edge ({src} -> {dst}) references unknown node."
            )
        if src == dst:
            raise DomainValidationError(
                f"Self-loop cycle detected on DAG node '{src}'.",
                code="DAG_CYCLE_DETECTED",
            )
        adjacency[src].append(dst)
        in_degree[dst] += 1

    queue: deque[str] = deque(n for n in cleaned_nodes if in_degree[n] == 0)
    order: list[str] = []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in adjacency[cur]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(cleaned_nodes):
        raise DomainValidationError(
            "Cycle detected in DAG; operation aborted.",
            code="DAG_CYCLE_DETECTED",
        )
    return order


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


class Batch9SqliteDatabase:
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
        connection: sqlite3.Connection | None = None,
    ) -> tuple[int, dict[str, Any]] | None:
        if not idempotency_key:
            return None
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        with self.connect() if connection is None else nullcontext(connection) as conn:
            row = conn.execute(
                """
                SELECT request_hash, status_code, response_json
                FROM svd_b9_idempotency_keys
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
        connection: sqlite3.Connection | None = None,
    ) -> None:
        if not idempotency_key:
            return
        req_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))
        with self.connect() if connection is None else nullcontext(connection) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO svd_b9_idempotency_keys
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
        connection: sqlite3.Connection | None = None,
    ) -> str:
        ledger_id = f"ul_{secrets.token_hex(12)}"
        with self.connect() if connection is None else nullcontext(connection) as conn:
            conn.execute(
                """
                INSERT INTO svd_b9_usage_ledger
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

    def emit_cloudevent(
        self,
        *,
        event_type: str,
        source: str,
        subject: str,
        tenant_id: str,
        actor_id: str,
        data: dict[str, Any],
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        event_id = f"ce_{secrets.token_hex(12)}"
        created_at = utc_now_iso()
        data_json = canonical_json(data)
        sig_payload = f"1.0|{event_id}|{event_type}|{source}|{subject}|{tenant_id}|{created_at}|{data_json}"
        sig = hmac_sha256_hex(self.signing_secret, sig_payload)
        with self.connect() if connection is None else nullcontext(connection) as conn:
            conn.execute(
                """
                INSERT INTO svd_b9_cloudevents_outbox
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
