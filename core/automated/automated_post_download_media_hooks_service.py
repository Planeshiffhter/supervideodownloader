"""Core automation, scheduling, and resilient delivery engine for R13-F07."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import sqlite3
import threading
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from app.checksum import matchChecksum, parseChecksum, toChecksum
from core.automated.automated_post_download_media_hooks_schema import (
    GENESIS_CHECKSUM,
    PROVIDER_UNAVAILABLE_CODE,
    AuditTamperError,
    AuthorizationError,
    DeliveryQueueRecord,
    DeliveryStatus,
    HookAction,
    HookExecutionRequest,
    HookExecutionResult,
    HookStateRecord,
    HookStatus,
    IdempotencyConflictError,
    PoolDegradedError,
    StructuredErrorEnvelope,
    TenantNotFoundError,
    build_cloudevent_envelope,
    canonical_json,
    compute_audit_checksum,
    extract_target_key,
    format_sse_event,
    parse_and_validate_hook_request,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# [SES-1] Standalone Local RBAC/ReBAC Evaluator with 60s ZedToken Read Cache
# ---------------------------------------------------------------------------

READ_PERMISSIONS: frozenset[str] = frozenset(
    {"hook:read", "hook:stream", "hook:list", "hook:audit"}
)
WRITE_PERMISSIONS: frozenset[str] = frozenset(
    {"hook:create", "hook:execute", "hook:replay_dlq"}
)

ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "admin": READ_PERMISSIONS | WRITE_PERMISSIONS,
    "operator": READ_PERMISSIONS | WRITE_PERMISSIONS,
    "hook_runner": frozenset({"hook:create", "hook:execute", "hook:read", "hook:stream"}),
    "viewer": READ_PERMISSIONS,
}

RELATION_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "owner": READ_PERMISSIONS | WRITE_PERMISSIONS,
    "executor": frozenset({"hook:create", "hook:execute", "hook:read", "hook:stream"}),
    "reader": READ_PERMISSIONS,
}


@dataclass(frozen=True, slots=True)
class AuthzDecision:
    """Result of a local RBAC/ReBAC authorization evaluation."""

    allowed: bool
    reason: str
    cached: bool
    zed_token: str


class LocalAuthzEvaluator:
    """Standalone local RBAC/ReBAC evaluator with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cache_ttl_seconds = cache_ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._revision = 1
        self._roles: dict[tuple[str, str], set[str]] = {}
        self._relations: dict[tuple[str, str, str], set[str]] = {}
        self._read_cache: dict[tuple[str, str, str, str, str], tuple[bool, str, float]] = {}
        self._healthy = True

    @property
    def current_zed_token(self) -> str:
        with self._lock:
            return f"zed-v{self._revision}"

    def set_healthy(self, healthy: bool) -> None:
        """Toggle evaluator health; unhealthy evaluator fails closed on all writes."""
        with self._lock:
            self._healthy = healthy

    def grant_role(self, tenant_id: str, principal_id: str, role: str) -> str:
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Unknown RBAC role '{role}'")
        with self._lock:
            self._roles.setdefault((tenant_id, principal_id), set()).add(role)
            self._revision += 1
            return f"zed-v{self._revision}"

    def revoke_role(self, tenant_id: str, principal_id: str, role: str) -> str:
        with self._lock:
            roles = self._roles.get((tenant_id, principal_id))
            if roles is not None:
                roles.discard(role)
            self._revision += 1
            return f"zed-v{self._revision}"

    def grant_relation(
        self,
        tenant_id: str,
        principal_id: str,
        relation: str,
        resource_id: str,
    ) -> str:
        if relation not in RELATION_PERMISSIONS:
            raise ValueError(f"Unknown ReBAC relation '{relation}'")
        with self._lock:
            self._relations.setdefault((tenant_id, principal_id, resource_id), set()).add(relation)
            self._revision += 1
            return f"zed-v{self._revision}"

    def evaluate(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        permission: str,
        resource_id: str = "*",
        zed_token: str | None = None,
    ) -> AuthzDecision:
        """Evaluate RBAC/ReBAC permission. Reads use 60s ZedToken cache; writes fail closed."""
        is_write = permission in WRITE_PERMISSIONS or permission not in READ_PERMISSIONS
        with self._lock:
            active_token = zed_token or f"zed-v{self._revision}"
            if not tenant_id or not principal_id:
                return AuthzDecision(
                    allowed=False,
                    reason="missing_principal_or_tenant",
                    cached=False,
                    zed_token=active_token,
                )

            if is_write:
                # Fail-closed writes: never serve from read cache and reject if unhealthy.
                if not self._healthy:
                    return AuthzDecision(
                        allowed=False,
                        reason="evaluator_unhealthy_fail_closed",
                        cached=False,
                        zed_token=active_token,
                    )
                allowed, reason = self._check_grants_locked(
                    tenant_id=tenant_id,
                    principal_id=principal_id,
                    permission=permission,
                    resource_id=resource_id,
                )
                return AuthzDecision(
                    allowed=allowed,
                    reason=reason,
                    cached=False,
                    zed_token=f"zed-v{self._revision}",
                )

            now = self._clock()
            cache_key = (active_token, tenant_id, principal_id, permission, resource_id)
            cached_entry = self._read_cache.get(cache_key)
            if cached_entry is not None:
                cached_allowed, cached_reason, expires_at = cached_entry
                if now < expires_at:
                    return AuthzDecision(
                        allowed=cached_allowed,
                        reason=cached_reason,
                        cached=True,
                        zed_token=active_token,
                    )
                del self._read_cache[cache_key]

            if not self._healthy:
                return AuthzDecision(
                    allowed=False,
                    reason="evaluator_unhealthy",
                    cached=False,
                    zed_token=active_token,
                )

            allowed, reason = self._check_grants_locked(
                tenant_id=tenant_id,
                principal_id=principal_id,
                permission=permission,
                resource_id=resource_id,
            )
            self._read_cache[cache_key] = (allowed, reason, now + self._cache_ttl_seconds)
            return AuthzDecision(
                allowed=allowed,
                reason=reason,
                cached=False,
                zed_token=active_token,
            )

    def require(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        permission: str,
        resource_id: str = "*",
        zed_token: str | None = None,
    ) -> AuthzDecision:
        """Evaluate permission and raise `AuthorizationError` if denied."""
        decision = self.evaluate(
            tenant_id=tenant_id,
            principal_id=principal_id,
            permission=permission,
            resource_id=resource_id,
            zed_token=zed_token,
        )
        if not decision.allowed:
            raise AuthorizationError(
                f"Principal '{principal_id}' denied '{permission}' in tenant '{tenant_id}'",
                details={"reason": decision.reason, "permission": permission},
            )
        return decision

    def _check_grants_locked(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        permission: str,
        resource_id: str,
    ) -> tuple[bool, str]:
        roles = self._roles.get((tenant_id, principal_id), set())
        for role in roles:
            if permission in ROLE_PERMISSIONS[role]:
                return True, f"rbac:{role}"

        for target in (resource_id, "*"):
            rels = self._relations.get((tenant_id, principal_id, target), set())
            for rel in rels:
                if permission in RELATION_PERMISSIONS[rel]:
                    return True, f"rebac:{rel}"

        return False, "no_matching_grant"


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-event ring buffer) + Flags
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SpanRecord:
    """Immutable OpenTelemetry-compatible span event stored in the ring buffer."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    attributes: dict[str, Any] = field(default_factory=dict)


class OTelRingBufferSpanEmitter:
    """Non-blocking OTel span emitter backed by a fixed-capacity ring buffer."""

    def __init__(self, *, capacity: int = 1000) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be > 0")
        self._capacity = capacity
        self._buffer: deque[SpanRecord] = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self._total_emitted = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def total_emitted(self) -> int:
        with self._lock:
            return self._total_emitted

    def emit(self, span: SpanRecord) -> None:
        with self._lock:
            self._buffer.append(span)
            self._total_emitted += 1

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ):
        """Record a span non-blockingly on context exit."""
        start_ns = time.monotonic_ns()
        attrs: dict[str, Any] = dict(attributes) if attributes else {}
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.monotonic_ns()
            record = SpanRecord(
                trace_id=trace_id or uuid.uuid4().hex,
                span_id=uuid.uuid4().hex[:16],
                name=name,
                status=status,
                start_time_ns=start_ns,
                end_time_ns=end_ns,
                duration_ms=(end_ns - start_ns) / 1_000_000.0,
                attributes=attrs,
            )
            self.emit(record)

    def snapshot(self) -> list[SpanRecord]:
        with self._lock:
            return list(self._buffer)


class LocalFeatureFlagStore:
    """Static local feature flag store with immutable runtime snapshots."""

    DEFAULT_FLAGS: Mapping[str, bool] = {
        "enable_sse_streaming": True,
        "enable_hmac_signing": True,
        "enable_dlq_fallback": True,
        "enable_circuit_breaker": True,
        "enable_checksum_hook": True,
    }

    def __init__(self, overrides: Mapping[str, bool] | None = None) -> None:
        flags = dict(self.DEFAULT_FLAGS)
        if overrides:
            for key, value in overrides.items():
                flags[str(key)] = bool(value)
        self._flags: dict[str, bool] = flags

    def is_enabled(self, flag_name: str, *, default: bool = False) -> bool:
        return self._flags.get(flag_name, default)

    def snapshot(self) -> dict[str, bool]:
        return dict(self._flags)


# ---------------------------------------------------------------------------
# Per-Target Circuit Breaker Registry (5 failures / 30s per target)
# ---------------------------------------------------------------------------


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True, slots=True)
class CircuitBreakerSnapshot:
    """Read-only snapshot of a target's circuit breaker state."""

    target_key: str
    state: CircuitState
    consecutive_failures: int
    opened_at: float | None


class _TargetCircuitState:
    __slots__ = ("state", "consecutive_failures", "opened_at")

    def __init__(self) -> None:
        self.state: CircuitState = CircuitState.CLOSED
        self.consecutive_failures: int = 0
        self.opened_at: float | None = None


class PerTargetCircuitBreakerRegistry:
    """Per-target circuit breaker registry ensuring target A failures never trip target B."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._targets: dict[str, _TargetCircuitState] = {}

    def allow_request(self, target_key: str) -> bool:
        with self._lock:
            entry = self._targets.get(target_key)
            if entry is None or entry.state is CircuitState.CLOSED:
                return True
            if entry.state is CircuitState.OPEN:
                assert entry.opened_at is not None
                if self._clock() - entry.opened_at >= self._recovery_timeout_seconds:
                    entry.state = CircuitState.HALF_OPEN
                    return True
                return False
            return True

    def record_success(self, target_key: str) -> None:
        with self._lock:
            entry = self._targets.setdefault(target_key, _TargetCircuitState())
            entry.state = CircuitState.CLOSED
            entry.consecutive_failures = 0
            entry.opened_at = None

    def record_failure(self, target_key: str) -> CircuitState:
        with self._lock:
            entry = self._targets.setdefault(target_key, _TargetCircuitState())
            entry.consecutive_failures += 1
            if entry.state is CircuitState.HALF_OPEN or entry.consecutive_failures >= self._failure_threshold:
                entry.state = CircuitState.OPEN
                entry.opened_at = self._clock()
            return entry.state

    def snapshot(self, target_key: str) -> CircuitBreakerSnapshot:
        with self._lock:
            entry = self._targets.get(target_key)
            if entry is None:
                return CircuitBreakerSnapshot(
                    target_key=target_key,
                    state=CircuitState.CLOSED,
                    consecutive_failures=0,
                    opened_at=None,
                )
            return CircuitBreakerSnapshot(
                target_key=target_key,
                state=entry.state,
                consecutive_failures=entry.consecutive_failures,
                opened_at=entry.opened_at,
            )


# ---------------------------------------------------------------------------
# SQLite Persistence: State Table, Audit Chain, Durable Queue & Dead-Letter
# ---------------------------------------------------------------------------


class MediaHookSQLiteStore:
    """SQLite persistence for R13-F07 state, audit chain, durable queue, and DLQ."""

    STATE_TABLE = "supervideodownloader_core_f07_state_f07"
    DELIVERIES_TABLE = "supervideodownloader_core_f07_deliveries"
    AUDIT_TABLE = "supervideodownloader_core_f07_audit_log"

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {self.STATE_TABLE} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS {self.AUDIT_TABLE} (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    hook_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    prev_checksum TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(hook_id) REFERENCES {self.STATE_TABLE}(id)
                );

                CREATE TABLE IF NOT EXISTS {self.DELIVERIES_TABLE} (
                    delivery_id TEXT PRIMARY KEY,
                    hook_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    target_url TEXT,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 3,
                    next_attempt_at TEXT NOT NULL,
                    last_error_json TEXT,
                    envelope_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(hook_id) REFERENCES {self.STATE_TABLE}(id)
                );

                CREATE INDEX IF NOT EXISTS idx_f07_state_tenant
                    ON {self.STATE_TABLE}(tenant_id, status);
                CREATE INDEX IF NOT EXISTS idx_f07_deliveries_status_due
                    ON {self.DELIVERIES_TABLE}(status, next_attempt_at);
                CREATE INDEX IF NOT EXISTS idx_f07_deliveries_tenant_status
                    ON {self.DELIVERIES_TABLE}(tenant_id, status);
                CREATE INDEX IF NOT EXISTS idx_f07_audit_hook
                    ON {self.AUDIT_TABLE}(hook_id, seq);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> MediaHookSQLiteStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def reserve_or_replay(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload_json: str,
        initial_status: HookStatus = HookStatus.SCHEDULED,
    ) -> tuple[HookStateRecord, bool]:
        """Atomically insert a new hook state or detect idempotent replay / 409 conflict."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {self.STATE_TABLE}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()

            if row is not None:
                existing = self._row_to_state(row)
                if existing.payload_json != payload_json:
                    raise IdempotencyConflictError(
                        "Idempotency-Key already used with a different payload",
                        details={
                            "tenant_id": tenant_id,
                            "idempotency_key": idempotency_key,
                            "existing_hook_id": existing.id,
                        },
                    )
                return existing, True

            hook_id = f"hook_{uuid.uuid4().hex}"
            now = utc_now_iso()
            checksum = compute_audit_checksum(
                GENESIS_CHECKSUM,
                hook_id=hook_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=initial_status.value,
                payload_json=payload_json,
                updated_at=now,
            )
            with self._conn:
                self._conn.execute(
                    f"""
                    INSERT INTO {self.STATE_TABLE}
                        (id, tenant_id, idempotency_key, status, payload_json,
                         audit_checksum, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        hook_id,
                        tenant_id,
                        idempotency_key,
                        initial_status.value,
                        payload_json,
                        checksum,
                        now,
                        now,
                    ),
                )
                self._conn.execute(
                    f"""
                    INSERT INTO {self.AUDIT_TABLE}
                        (hook_id, tenant_id, prev_checksum, status, payload_json,
                         audit_checksum, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        hook_id,
                        tenant_id,
                        GENESIS_CHECKSUM,
                        initial_status.value,
                        payload_json,
                        checksum,
                        now,
                    ),
                )
            return (
                HookStateRecord(
                    id=hook_id,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    status=initial_status,
                    payload_json=payload_json,
                    audit_checksum=checksum,
                    created_at=now,
                    updated_at=now,
                ),
                False,
            )

    def transition_state(
        self,
        *,
        hook_id: str,
        tenant_id: str,
        new_status: HookStatus,
    ) -> HookStateRecord:
        """Advance hook state with a chained SHA-256 audit checksum."""
        with self._lock:
            current = self.get_state(hook_id, tenant_id)
            now = utc_now_iso()
            next_checksum = compute_audit_checksum(
                current.audit_checksum,
                hook_id=current.id,
                tenant_id=current.tenant_id,
                idempotency_key=current.idempotency_key,
                status=new_status.value,
                payload_json=current.payload_json,
                updated_at=now,
            )
            with self._conn:
                self._conn.execute(
                    f"""
                    UPDATE {self.STATE_TABLE}
                    SET status = ?, audit_checksum = ?, updated_at = ?
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (new_status.value, next_checksum, now, hook_id, tenant_id),
                )
                self._conn.execute(
                    f"""
                    INSERT INTO {self.AUDIT_TABLE}
                        (hook_id, tenant_id, prev_checksum, status, payload_json,
                         audit_checksum, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        current.id,
                        current.tenant_id,
                        current.audit_checksum,
                        new_status.value,
                        current.payload_json,
                        next_checksum,
                        now,
                    ),
                )
            return HookStateRecord(
                id=current.id,
                tenant_id=current.tenant_id,
                idempotency_key=current.idempotency_key,
                status=new_status,
                payload_json=current.payload_json,
                audit_checksum=next_checksum,
                created_at=current.created_at,
                updated_at=now,
            )

    def get_state(self, hook_id: str, tenant_id: str) -> HookStateRecord:
        """Fetch tenant-isolated state row; raises 404 TenantNotFoundError on cross-tenant IDOR."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {self.STATE_TABLE}
                WHERE id = ? AND tenant_id = ?
                """,
                (hook_id, tenant_id),
            ).fetchone()
            if row is None:
                raise TenantNotFoundError(
                    f"Hook '{hook_id}' not found",
                    details={"hook_id": hook_id},
                )
            return self._row_to_state(row)

    def verify_audit_chain(self, hook_id: str, tenant_id: str) -> list[dict[str, Any]]:
        """Recompute and verify every SHA-256 checksum link for a hook; raises AuditTamperError."""
        with self._lock:
            state = self.get_state(hook_id, tenant_id)
            rows = self._conn.execute(
                f"""
                SELECT seq, prev_checksum, status, payload_json, audit_checksum, updated_at
                FROM {self.AUDIT_TABLE}
                WHERE hook_id = ? AND tenant_id = ?
                ORDER BY seq ASC
                """,
                (hook_id, tenant_id),
            ).fetchall()
            if not rows:
                raise AuditTamperError(
                    f"Missing audit trail for hook '{hook_id}'",
                    details={"hook_id": hook_id},
                )

            expected_prev = GENESIS_CHECKSUM
            verified_links: list[dict[str, Any]] = []
            for row in rows:
                if row["prev_checksum"] != expected_prev:
                    raise AuditTamperError(
                        f"Broken audit chain link at seq {row['seq']}",
                        details={"hook_id": hook_id, "seq": row["seq"]},
                    )
                recomputed = compute_audit_checksum(
                    row["prev_checksum"],
                    hook_id=hook_id,
                    tenant_id=tenant_id,
                    idempotency_key=state.idempotency_key,
                    status=row["status"],
                    payload_json=row["payload_json"],
                    updated_at=row["updated_at"],
                )
                if recomputed != row["audit_checksum"]:
                    raise AuditTamperError(
                        f"Audit log checksum mismatch at seq {row['seq']}",
                        details={"hook_id": hook_id, "seq": row["seq"]},
                    )
                expected_prev = recomputed
                verified_links.append(
                    {
                        "seq": row["seq"],
                        "status": row["status"],
                        "audit_checksum": recomputed,
                        "updated_at": row["updated_at"],
                    }
                )

            # Verify live state row matches the head of the audit chain
            head = rows[-1]
            if (
                state.audit_checksum != expected_prev
                or state.status.value != head["status"]
                or state.payload_json != head["payload_json"]
                or state.updated_at != head["updated_at"]
            ):
                raise AuditTamperError(
                    f"State row for hook '{hook_id}' diverges from verified audit chain head",
                    details={"hook_id": hook_id},
                )
            return verified_links

    def create_delivery(
        self,
        *,
        hook_id: str,
        tenant_id: str,
        target_key: str,
        target_url: str | None,
        status: DeliveryStatus,
        attempts: int,
        max_retries: int,
        next_attempt_at: str,
        last_error_json: str | None,
        envelope_json: str,
    ) -> DeliveryQueueRecord:
        delivery_id = f"dlv_{uuid.uuid4().hex}"
        now = utc_now_iso()
        with self._lock:
            with self._conn:
                self._conn.execute(
                    f"""
                    INSERT INTO {self.DELIVERIES_TABLE}
                        (delivery_id, hook_id, tenant_id, target_key, target_url,
                         status, attempts, max_retries, next_attempt_at,
                         last_error_json, envelope_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        delivery_id,
                        hook_id,
                        tenant_id,
                        target_key,
                        target_url,
                        status.value,
                        attempts,
                        max_retries,
                        next_attempt_at,
                        last_error_json,
                        envelope_json,
                        now,
                        now,
                    ),
                )
        return DeliveryQueueRecord(
            delivery_id=delivery_id,
            hook_id=hook_id,
            tenant_id=tenant_id,
            target_key=target_key,
            target_url=target_url,
            status=status,
            attempts=attempts,
            max_retries=max_retries,
            next_attempt_at=next_attempt_at,
            last_error_json=last_error_json,
            envelope_json=envelope_json,
            created_at=now,
            updated_at=now,
        )

    def update_delivery(
        self,
        *,
        delivery_id: str,
        tenant_id: str,
        status: DeliveryStatus,
        attempts: int,
        next_attempt_at: str,
        last_error_json: str | None,
        envelope_json: str,
    ) -> DeliveryQueueRecord:
        now = utc_now_iso()
        with self._lock:
            with self._conn:
                cursor = self._conn.execute(
                    f"""
                    UPDATE {self.DELIVERIES_TABLE}
                    SET status = ?, attempts = ?, next_attempt_at = ?,
                        last_error_json = ?, envelope_json = ?, updated_at = ?
                    WHERE delivery_id = ? AND tenant_id = ?
                    """,
                    (
                        status.value,
                        attempts,
                        next_attempt_at,
                        last_error_json,
                        envelope_json,
                        now,
                        delivery_id,
                        tenant_id,
                    ),
                )
                if cursor.rowcount == 0:
                    raise TenantNotFoundError(f"Delivery '{delivery_id}' not found")
            return self.get_delivery(delivery_id, tenant_id)

    def get_delivery(self, delivery_id: str, tenant_id: str) -> DeliveryQueueRecord:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT delivery_id, hook_id, tenant_id, target_key, target_url,
                       status, attempts, max_retries, next_attempt_at,
                       last_error_json, envelope_json, created_at, updated_at
                FROM {self.DELIVERIES_TABLE}
                WHERE delivery_id = ? AND tenant_id = ?
                """,
                (delivery_id, tenant_id),
            ).fetchone()
            if row is None:
                raise TenantNotFoundError(f"Delivery '{delivery_id}' not found")
            return self._row_to_delivery(row)

    def get_latest_delivery_for_hook(
        self,
        hook_id: str,
        tenant_id: str,
    ) -> DeliveryQueueRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT delivery_id, hook_id, tenant_id, target_key, target_url,
                       status, attempts, max_retries, next_attempt_at,
                       last_error_json, envelope_json, created_at, updated_at
                FROM {self.DELIVERIES_TABLE}
                WHERE hook_id = ? AND tenant_id = ?
                ORDER BY updated_at DESC, rowid DESC
                LIMIT 1
                """,
                (hook_id, tenant_id),
            ).fetchone()
            return self._row_to_delivery(row) if row is not None else None

    def fetch_due_deliveries(self, *, limit: int = 1000) -> list[DeliveryQueueRecord]:
        now = utc_now_iso()
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT delivery_id, hook_id, tenant_id, target_key, target_url,
                       status, attempts, max_retries, next_attempt_at,
                       last_error_json, envelope_json, created_at, updated_at
                FROM {self.DELIVERIES_TABLE}
                WHERE status IN (?, ?) AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC, rowid ASC
                LIMIT ?
                """,
                (DeliveryStatus.PENDING.value, DeliveryStatus.RETRYING.value, now, limit),
            ).fetchall()
            return [self._row_to_delivery(r) for r in rows]

    def list_dead_letters(self, tenant_id: str, *, limit: int = 100) -> list[DeliveryQueueRecord]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT delivery_id, hook_id, tenant_id, target_key, target_url,
                       status, attempts, max_retries, next_attempt_at,
                       last_error_json, envelope_json, created_at, updated_at
                FROM {self.DELIVERIES_TABLE}
                WHERE tenant_id = ? AND status = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, DeliveryStatus.DEAD_LETTER.value, limit),
            ).fetchall()
            return [self._row_to_delivery(r) for r in rows]

    def batch_enqueue_hooks(
        self,
        items: list[tuple[HookExecutionRequest, dict[str, Any], str, int]],
    ) -> list[tuple[HookStateRecord, DeliveryQueueRecord]]:
        """High-throughput single-transaction batch insert for scheduled triggers."""
        created_pairs: list[tuple[HookStateRecord, DeliveryQueueRecord]] = []
        now = utc_now_iso()
        with self._lock:
            with self._conn:
                for request, envelope, target_key, max_retries in items:
                    payload_json = request.canonical_payload_json()
                    hook_id = envelope["subject"]
                    checksum = compute_audit_checksum(
                        GENESIS_CHECKSUM,
                        hook_id=hook_id,
                        tenant_id=request.tenant_id,
                        idempotency_key=request.idempotency_key,
                        status=HookStatus.QUEUED.value,
                        payload_json=payload_json,
                        updated_at=now,
                    )
                    envelope["data"]["audit_checksum"] = checksum
                    envelope_json = canonical_json(envelope)
                    delivery_id = f"dlv_{uuid.uuid4().hex}"
                    due_at = request.scheduled_for or now

                    self._conn.execute(
                        f"""
                        INSERT INTO {self.STATE_TABLE}
                            (id, tenant_id, idempotency_key, status, payload_json,
                             audit_checksum, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            hook_id,
                            request.tenant_id,
                            request.idempotency_key,
                            HookStatus.QUEUED.value,
                            payload_json,
                            checksum,
                            now,
                            now,
                        ),
                    )
                    self._conn.execute(
                        f"""
                        INSERT INTO {self.AUDIT_TABLE}
                            (hook_id, tenant_id, prev_checksum, status, payload_json,
                             audit_checksum, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            hook_id,
                            request.tenant_id,
                            GENESIS_CHECKSUM,
                            HookStatus.QUEUED.value,
                            payload_json,
                            checksum,
                            now,
                        ),
                    )
                    self._conn.execute(
                        f"""
                        INSERT INTO {self.DELIVERIES_TABLE}
                            (delivery_id, hook_id, tenant_id, target_key, target_url,
                             status, attempts, max_retries, next_attempt_at,
                             last_error_json, envelope_json, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            delivery_id,
                            hook_id,
                            request.tenant_id,
                            target_key,
                            request.target_url,
                            DeliveryStatus.PENDING.value,
                            0,
                            max_retries,
                            due_at,
                            None,
                            envelope_json,
                            now,
                            now,
                        ),
                    )
                    created_pairs.append(
                        (
                            HookStateRecord(
                                id=hook_id,
                                tenant_id=request.tenant_id,
                                idempotency_key=request.idempotency_key,
                                status=HookStatus.QUEUED,
                                payload_json=payload_json,
                                audit_checksum=checksum,
                                created_at=now,
                                updated_at=now,
                            ),
                            DeliveryQueueRecord(
                                delivery_id=delivery_id,
                                hook_id=hook_id,
                                tenant_id=request.tenant_id,
                                target_key=target_key,
                                target_url=request.target_url,
                                status=DeliveryStatus.PENDING,
                                attempts=0,
                                max_retries=max_retries,
                                next_attempt_at=due_at,
                                last_error_json=None,
                                envelope_json=envelope_json,
                                created_at=now,
                                updated_at=now,
                            ),
                        )
                    )
        return created_pairs

    @staticmethod
    def _row_to_state(row: sqlite3.Row) -> HookStateRecord:
        return HookStateRecord(
            id=row["id"],
            tenant_id=row["tenant_id"],
            idempotency_key=row["idempotency_key"],
            status=HookStatus(row["status"]),
            payload_json=row["payload_json"],
            audit_checksum=row["audit_checksum"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_delivery(row: sqlite3.Row) -> DeliveryQueueRecord:
        return DeliveryQueueRecord(
            delivery_id=row["delivery_id"],
            hook_id=row["hook_id"],
            tenant_id=row["tenant_id"],
            target_key=row["target_key"],
            target_url=row["target_url"],
            status=DeliveryStatus(row["status"]),
            attempts=int(row["attempts"]),
            max_retries=int(row["max_retries"]),
            next_attempt_at=row["next_attempt_at"],
            last_error_json=row["last_error_json"],
            envelope_json=row["envelope_json"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


# ---------------------------------------------------------------------------
# Transport & Local Media Pool Protocols
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WebhookDeliveryResponse:
    """Result of a single outbound HTTP webhook delivery attempt."""

    status_code: int
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)


class WebhookTransportProtocol(Protocol):
    """Protocol for outbound CloudEvents 1.0 HTTP delivery."""

    async def deliver(
        self,
        *,
        url: str,
        envelope: Mapping[str, Any],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> WebhookDeliveryResponse: ...


class MediaPoolExecutorProtocol(Protocol):
    """Protocol for internal Ghost Downloader 3 post-download hook pool execution."""

    async def execute_action(self, request: HookExecutionRequest) -> dict[str, Any]: ...


class LocalMediaPoolExecutor:
    """Deterministic local executor for checksum_verify, transcode_trigger, and metadata_tagger."""

    async def execute_action(self, request: HookExecutionRequest) -> dict[str, Any]:
        if request.action is HookAction.CHECKSUM_VERIFY:
            return await self._run_checksum_verify(request)
        if request.action is HookAction.TRANSCODE_TRIGGER:
            return self._run_transcode_trigger(request)
        if request.action is HookAction.METADATA_TAGGER:
            return self._run_metadata_tagger(request)
        raise ValueError(f"Unsupported local pool action: {request.action}")

    async def _run_checksum_verify(self, request: HookExecutionRequest) -> dict[str, Any]:
        media_file = Path(request.media_path)
        if not media_file.is_file():
            raise PoolDegradedError(
                f"Media file '{request.media_path}' is not accessible for checksum verification",
                details={"media_path": request.media_path},
            )
        algorithm = str(request.parameters.get("algorithm", "sha256")).lower()
        file_size = media_file.stat().st_size
        progress_points: list[int] = []

        if file_size == 0:
            digest = hashlib.new(algorithm).hexdigest()
            progress_points.append(100)
        else:
            digest = await toChecksum(media_file, algorithm, progress_points.append)

        expected_raw = request.parameters.get("expected_checksum")
        matched: bool | None = None
        if isinstance(expected_raw, str) and expected_raw.strip():
            matched = matchChecksum({algorithm: digest}, parseChecksum(expected_raw)) is not None

        return {
            "action": HookAction.CHECKSUM_VERIFY.value,
            "algorithm": algorithm,
            "digest": digest,
            "file_size_bytes": file_size,
            "matched": matched,
            "progress_final": progress_points[-1] if progress_points else 100,
        }

    @staticmethod
    def _run_transcode_trigger(request: HookExecutionRequest) -> dict[str, Any]:
        profile = str(request.parameters.get("profile", "h264_1080p"))
        container = str(request.parameters.get("container", "mp4"))
        audio_codec = str(request.parameters.get("audio_codec", "aac"))
        source = Path(request.media_path)
        output_path = str(source.with_suffix(f".{profile}.{container}"))
        return {
            "action": HookAction.TRANSCODE_TRIGGER.value,
            "job_id": f"xc_{uuid.uuid5(uuid.NAMESPACE_URL, f'{request.tenant_id}:{request.idempotency_key}').hex[:16]}",
            "source_path": request.media_path,
            "output_path": output_path,
            "profile": profile,
            "container": container,
            "audio_codec": audio_codec,
            "state": "dispatched",
        }

    @staticmethod
    def _run_metadata_tagger(request: HookExecutionRequest) -> dict[str, Any]:
        raw_tags = request.parameters.get("tags", {})
        tags = dict(raw_tags) if isinstance(raw_tags, Mapping) else {}
        return {
            "action": HookAction.METADATA_TAGGER.value,
            "media_path": request.media_path,
            "download_id": request.download_id,
            "applied_tags": tags,
            "tag_count": len(tags),
            "tagged_at": utc_now_iso(),
        }


# ---------------------------------------------------------------------------
# Main Service: AutomatedPostDownloadMediaHooksService
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DrainReport:
    """Summary of a durable queue drain cycle."""

    processed: int
    delivered: int
    degraded_dlq: int
    failed: int
    max_dispatch_lag_ms: float
    elapsed_seconds: float
    throughput_per_sec: float


class AutomatedPostDownloadMediaHooksService:
    """Automation, Scheduling & Resilient Delivery Engine for R13-F07."""

    def __init__(
        self,
        *,
        store: MediaHookSQLiteStore,
        authz: LocalAuthzEvaluator,
        span_emitter: OTelRingBufferSpanEmitter,
        feature_flags: LocalFeatureFlagStore,
        circuit_breakers: PerTargetCircuitBreakerRegistry,
        webhook_transport: WebhookTransportProtocol,
        signing_secret: str,
        pool_executor: MediaPoolExecutorProtocol | None = None,
        max_retries: int = 3,
        base_backoff_seconds: float = 0.02,
        delivery_timeout_seconds: float = 2.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._authz = authz
        self._spans = span_emitter
        self._flags = feature_flags
        self._breakers = circuit_breakers
        self._transport = webhook_transport
        self._signing_secret = signing_secret
        self._pool = pool_executor or LocalMediaPoolExecutor()
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._delivery_timeout_seconds = delivery_timeout_seconds
        self._sleep = sleep_fn
        self._rng = rng or random.Random()
        self._clock = clock
        self._idem_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._subscribers: dict[tuple[str, str], list[asyncio.Queue[str | None]]] = {}

    @property
    def store(self) -> MediaHookSQLiteStore:
        return self._store

    @property
    def authz(self) -> LocalAuthzEvaluator:
        return self._authz

    @property
    def span_emitter(self) -> OTelRingBufferSpanEmitter:
        return self._spans

    @property
    def feature_flags(self) -> LocalFeatureFlagStore:
        return self._flags

    @property
    def circuit_breakers(self) -> PerTargetCircuitBreakerRegistry:
        return self._breakers

    def _get_idem_lock(self, tenant_id: str, idempotency_key: str) -> asyncio.Lock:
        key = (tenant_id, idempotency_key)
        lock = self._idem_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._idem_locks[key] = lock
        return lock

    async def execute_hook(
        self,
        raw_payload: Mapping[str, Any],
        *,
        tenant_id: str,
        idempotency_key: str,
        principal_id: str,
        correlation_id: str | None = None,
        zed_token: str | None = None,
        defer_delivery: bool = False,
    ) -> HookExecutionResult:
        """Validate, authorize (fail-closed), deduplicate, and execute or schedule a hook."""
        corr_id = correlation_id or f"corr_{uuid.uuid4().hex}"
        with self._spans.start_span(
            "r13.f07.execute_hook",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id, "defer_delivery": defer_delivery},
        ) as span_attrs:
            self._authz.require(
                tenant_id=tenant_id,
                principal_id=principal_id,
                permission="hook:execute",
                zed_token=zed_token,
            )
            request = parse_and_validate_hook_request(
                raw_payload,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                correlation_id=corr_id,
            )
            span_attrs["action"] = request.action.value
            payload_json = request.canonical_payload_json()

            idem_lock = self._get_idem_lock(request.tenant_id, request.idempotency_key)
            async with idem_lock:
                initial_status = HookStatus.QUEUED if defer_delivery else HookStatus.SCHEDULED
                state, is_replay = self._store.reserve_or_replay(
                    tenant_id=request.tenant_id,
                    idempotency_key=request.idempotency_key,
                    payload_json=payload_json,
                    initial_status=initial_status,
                )
                span_attrs["hook_id"] = state.id
                span_attrs["idempotent_replay"] = is_replay

                if is_replay:
                    return self._build_replay_result(state, request)

                target_key = extract_target_key(request.action, request.target_url)
                signing_key = (
                    self._signing_secret if self._flags.is_enabled("enable_hmac_signing", default=True) else None
                )
                initial_envelope = build_cloudevent_envelope(
                    event_id=f"evt_{uuid.uuid4().hex}",
                    hook_id=state.id,
                    tenant_id=request.tenant_id,
                    idempotency_key=request.idempotency_key,
                    correlation_id=request.correlation_id,
                    download_id=request.download_id,
                    action=request.action,
                    status=state.status,
                    media_path=request.media_path,
                    target_url=request.target_url,
                    attempt=0,
                    audit_checksum=state.audit_checksum,
                    degraded_fallback_used=False,
                    parameters=request.parameters,
                    result=None,
                    error=None,
                    created_at=state.created_at,
                    updated_at=state.updated_at,
                    signing_secret=signing_key,
                )
                due_at = request.scheduled_for or state.created_at
                delivery = self._store.create_delivery(
                    hook_id=state.id,
                    tenant_id=request.tenant_id,
                    target_key=target_key,
                    target_url=request.target_url,
                    status=DeliveryStatus.PENDING,
                    attempts=0,
                    max_retries=self._max_retries,
                    next_attempt_at=due_at,
                    last_error_json=None,
                    envelope_json=canonical_json(initial_envelope),
                )
                self._publish_sse(
                    request.tenant_id,
                    state.id,
                    event=f"hook.{state.status.value}",
                    data={
                        "hook_id": state.id,
                        "status": state.status.value,
                        "audit_checksum": state.audit_checksum,
                        "attempt": 0,
                    },
                )

                if defer_delivery:
                    return HookExecutionResult(
                        hook_id=state.id,
                        tenant_id=state.tenant_id,
                        idempotency_key=state.idempotency_key,
                        status=state.status,
                        http_status=201,
                        idempotent_replay=False,
                        audit_checksum=state.audit_checksum,
                        degraded_fallback_used=False,
                        correlation_id=request.correlation_id,
                        cloudevent=initial_envelope,
                        error=None,
                        delivery_attempts=0,
                        side_effect_result=None,
                        dispatch_lag_ms=0.0,
                    )

                return await self._dispatch_delivery(
                    request=request,
                    state=state,
                    delivery=delivery,
                    http_status=201,
                )

    async def schedule_batch(
        self,
        raw_payloads: list[tuple[Mapping[str, Any], str]],
        *,
        tenant_id: str,
        principal_id: str,
        zed_token: str | None = None,
    ) -> list[HookStateRecord]:
        """Authorize once and schedule a batch of triggers in a single durable transaction."""
        with self._spans.start_span(
            "r13.f07.schedule_batch",
            attributes={"tenant_id": tenant_id, "batch_size": len(raw_payloads)},
        ):
            self._authz.require(
                tenant_id=tenant_id,
                principal_id=principal_id,
                permission="hook:create",
                zed_token=zed_token,
            )
            signing_key = (
                self._signing_secret if self._flags.is_enabled("enable_hmac_signing", default=True) else None
            )
            now = utc_now_iso()
            prepared: list[tuple[HookExecutionRequest, dict[str, Any], str, int]] = []
            for raw, idem_key in raw_payloads:
                corr_id = f"corr_{uuid.uuid4().hex}"
                req = parse_and_validate_hook_request(
                    raw,
                    tenant_id=tenant_id,
                    idempotency_key=idem_key,
                    correlation_id=corr_id,
                )
                hook_id = f"hook_{uuid.uuid4().hex}"
                target_key = extract_target_key(req.action, req.target_url)
                envelope = build_cloudevent_envelope(
                    event_id=f"evt_{uuid.uuid4().hex}",
                    hook_id=hook_id,
                    tenant_id=req.tenant_id,
                    idempotency_key=req.idempotency_key,
                    correlation_id=req.correlation_id,
                    download_id=req.download_id,
                    action=req.action,
                    status=HookStatus.QUEUED,
                    media_path=req.media_path,
                    target_url=req.target_url,
                    attempt=0,
                    audit_checksum=GENESIS_CHECKSUM,
                    degraded_fallback_used=False,
                    parameters=req.parameters,
                    result=None,
                    error=None,
                    created_at=now,
                    updated_at=now,
                    signing_secret=signing_key,
                )
                prepared.append((req, envelope, target_key, self._max_retries))

            pairs = self._store.batch_enqueue_hooks(prepared)
            return [state for state, _ in pairs]

    async def drain_queue(
        self,
        *,
        max_items: int = 1000,
        concurrency: int = 32,
    ) -> DrainReport:
        """Dispatch pending durable queue items concurrently and report throughput + lag."""
        started = self._clock()
        due = self._store.fetch_due_deliveries(limit=max_items)
        if not due:
            return DrainReport(
                processed=0,
                delivered=0,
                degraded_dlq=0,
                failed=0,
                max_dispatch_lag_ms=0.0,
                elapsed_seconds=0.0,
                throughput_per_sec=0.0,
            )

        sem = asyncio.Semaphore(max(1, concurrency))

        async def _worker(delivery: DeliveryQueueRecord) -> HookExecutionResult:
            async with sem:
                state = self._store.get_state(delivery.hook_id, delivery.tenant_id)
                envelope = json.loads(delivery.envelope_json)
                payload = json.loads(state.payload_json)
                request = parse_and_validate_hook_request(
                    payload,
                    tenant_id=state.tenant_id,
                    idempotency_key=state.idempotency_key,
                    correlation_id=envelope.get("correlationid", f"corr_{uuid.uuid4().hex}"),
                )
                return await self._dispatch_delivery(
                    request=request,
                    state=state,
                    delivery=delivery,
                    http_status=200,
                )

        results = await asyncio.gather(*(_worker(d) for d in due))
        elapsed = max(self._clock() - started, 1e-6)
        delivered = sum(1 for r in results if r.status is HookStatus.DELIVERED)
        degraded = sum(1 for r in results if r.status is HookStatus.DEGRADED_DLQ)
        failed = sum(1 for r in results if r.status is HookStatus.FAILED)
        max_lag = max((r.dispatch_lag_ms for r in results), default=0.0)
        return DrainReport(
            processed=len(results),
            delivered=delivered,
            degraded_dlq=degraded,
            failed=failed,
            max_dispatch_lag_ms=max_lag,
            elapsed_seconds=elapsed,
            throughput_per_sec=len(results) / elapsed,
        )

    async def replay_dead_letter(
        self,
        *,
        delivery_id: str,
        tenant_id: str,
        principal_id: str,
        zed_token: str | None = None,
    ) -> HookExecutionResult:
        """Replay a tenant-scoped dead-letter delivery once the downstream target recovers."""
        with self._spans.start_span(
            "r13.f07.replay_dead_letter",
            attributes={"tenant_id": tenant_id, "delivery_id": delivery_id},
        ):
            self._authz.require(
                tenant_id=tenant_id,
                principal_id=principal_id,
                permission="hook:replay_dlq",
                resource_id=delivery_id,
                zed_token=zed_token,
            )
            delivery = self._store.get_delivery(delivery_id, tenant_id)
            state = self._store.get_state(delivery.hook_id, tenant_id)
            envelope = json.loads(delivery.envelope_json)
            payload = json.loads(state.payload_json)
            request = parse_and_validate_hook_request(
                payload,
                tenant_id=state.tenant_id,
                idempotency_key=state.idempotency_key,
                correlation_id=envelope.get("correlationid", f"corr_{uuid.uuid4().hex}"),
            )
            return await self._dispatch_delivery(
                request=request,
                state=state,
                delivery=delivery,
                http_status=200,
            )

    def get_hook_state(
        self,
        *,
        hook_id: str,
        tenant_id: str,
        principal_id: str,
        zed_token: str | None = None,
    ) -> HookStateRecord:
        """Fetch tenant-isolated hook state (404 on cross-tenant IDOR) with ZedToken read cache."""
        self._authz.require(
            tenant_id=tenant_id,
            principal_id=principal_id,
            permission="hook:read",
            resource_id=hook_id,
            zed_token=zed_token,
        )
        return self._store.get_state(hook_id, tenant_id)

    def verify_hook_audit(
        self,
        *,
        hook_id: str,
        tenant_id: str,
        principal_id: str,
        zed_token: str | None = None,
    ) -> list[dict[str, Any]]:
        """Verify tamper-evident SHA-256 audit chain for a tenant-scoped hook."""
        self._authz.require(
            tenant_id=tenant_id,
            principal_id=principal_id,
            permission="hook:audit",
            resource_id=hook_id,
            zed_token=zed_token,
        )
        return self._store.verify_audit_chain(hook_id, tenant_id)

    def list_dead_letters(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        zed_token: str | None = None,
        limit: int = 100,
    ) -> list[DeliveryQueueRecord]:
        """List tenant-scoped dead-letter queue entries."""
        self._authz.require(
            tenant_id=tenant_id,
            principal_id=principal_id,
            permission="hook:list",
            zed_token=zed_token,
        )
        return self._store.list_dead_letters(tenant_id, limit=limit)

    async def stream_hook_progress(
        self,
        *,
        hook_id: str,
        tenant_id: str,
        principal_id: str,
        zed_token: str | None = None,
        timeout_seconds: float = 5.0,
    ) -> AsyncIterator[str]:
        """Async SSE progress stream for a tenant-isolated hook."""
        if not self._flags.is_enabled("enable_sse_streaming", default=True):
            raise AuthorizationError("SSE streaming is disabled by feature flag")

        self._authz.require(
            tenant_id=tenant_id,
            principal_id=principal_id,
            permission="hook:stream",
            resource_id=hook_id,
            zed_token=zed_token,
        )
        state = self._store.get_state(hook_id, tenant_id)
        yield format_sse_event(
            f"hook.{state.status.value}",
            {
                "hook_id": state.id,
                "tenant_id": state.tenant_id,
                "status": state.status.value,
                "audit_checksum": state.audit_checksum,
                "updated_at": state.updated_at,
            },
            event_id=f"{state.id}:snapshot",
        )
        if state.status in (HookStatus.DELIVERED, HookStatus.DEGRADED_DLQ, HookStatus.FAILED):
            return

        queue: asyncio.Queue[str | None] = asyncio.Queue(maxsize=64)
        key = (tenant_id, hook_id)
        self._subscribers.setdefault(key, []).append(queue)
        try:
            while True:
                try:
                    frame = await asyncio.wait_for(queue.get(), timeout=timeout_seconds)
                except TimeoutError:
                    yield format_sse_event("hook.heartbeat", {"hook_id": hook_id, "ts": utc_now_iso()})
                    return
                if frame is None:
                    return
                yield frame
        finally:
            subs = self._subscribers.get(key)
            if subs and queue in subs:
                subs.remove(queue)
            if subs is not None and not subs:
                self._subscribers.pop(key, None)

    def _publish_sse(
        self,
        tenant_id: str,
        hook_id: str,
        *,
        event: str,
        data: Mapping[str, Any],
        terminal: bool = False,
    ) -> None:
        subs = self._subscribers.get((tenant_id, hook_id))
        if not subs:
            return
        frame = format_sse_event(event, data, event_id=f"{hook_id}:{uuid.uuid4().hex[:8]}")
        for queue in list(subs):
            try:
                queue.put_nowait(frame)
                if terminal:
                    queue.put_nowait(None)
            except asyncio.QueueFull:
                pass

    def _build_replay_result(
        self,
        state: HookStateRecord,
        request: HookExecutionRequest,
    ) -> HookExecutionResult:
        delivery = self._store.get_latest_delivery_for_hook(state.id, state.tenant_id)
        if delivery is not None:
            envelope = json.loads(delivery.envelope_json)
            err_raw = json.loads(delivery.last_error_json) if delivery.last_error_json else None
            error = (
                StructuredErrorEnvelope(
                    code=err_raw["code"],
                    retryable=bool(err_raw["retryable"]),
                    degraded_fallback_used=bool(err_raw["degraded_fallback_used"]),
                    correlation_id=err_raw["correlation_id"],
                    details=dict(err_raw.get("details", {})),
                )
                if err_raw is not None
                else None
            )
            data_block = envelope.get("data", {})
            return HookExecutionResult(
                hook_id=state.id,
                tenant_id=state.tenant_id,
                idempotency_key=state.idempotency_key,
                status=state.status,
                http_status=200,
                idempotent_replay=True,
                audit_checksum=state.audit_checksum,
                degraded_fallback_used=bool(data_block.get("degraded_fallback_used", False)),
                correlation_id=envelope.get("correlationid", request.correlation_id),
                cloudevent=envelope,
                error=error,
                delivery_attempts=delivery.attempts,
                side_effect_result=data_block.get("result"),
                dispatch_lag_ms=0.0,
            )

        signing_key = (
            self._signing_secret if self._flags.is_enabled("enable_hmac_signing", default=True) else None
        )
        envelope = build_cloudevent_envelope(
            event_id=f"evt_{uuid.uuid4().hex}",
            hook_id=state.id,
            tenant_id=state.tenant_id,
            idempotency_key=state.idempotency_key,
            correlation_id=request.correlation_id,
            download_id=request.download_id,
            action=request.action,
            status=state.status,
            media_path=request.media_path,
            target_url=request.target_url,
            attempt=0,
            audit_checksum=state.audit_checksum,
            degraded_fallback_used=state.status is HookStatus.DEGRADED_DLQ,
            parameters=request.parameters,
            result=None,
            error=None,
            created_at=state.created_at,
            updated_at=state.updated_at,
            signing_secret=signing_key,
        )
        return HookExecutionResult(
            hook_id=state.id,
            tenant_id=state.tenant_id,
            idempotency_key=state.idempotency_key,
            status=state.status,
            http_status=200,
            idempotent_replay=True,
            audit_checksum=state.audit_checksum,
            degraded_fallback_used=state.status is HookStatus.DEGRADED_DLQ,
            correlation_id=request.correlation_id,
            cloudevent=envelope,
            error=None,
            delivery_attempts=0,
            side_effect_result=None,
            dispatch_lag_ms=0.0,
        )

    async def _dispatch_delivery(
        self,
        *,
        request: HookExecutionRequest,
        state: HookStateRecord,
        delivery: DeliveryQueueRecord,
        http_status: int,
    ) -> HookExecutionResult:
        created_dt = datetime.fromisoformat(delivery.created_at.replace("Z", "+00:00"))
        dispatch_lag_ms = max(0.0, (datetime.now(UTC) - created_dt).total_seconds() * 1000.0)
        target_key = delivery.target_key
        signing_key = (
            self._signing_secret if self._flags.is_enabled("enable_hmac_signing", default=True) else None
        )
        breaker_enabled = self._flags.is_enabled("enable_circuit_breaker", default=True)

        # Fast-path circuit-open fallback (<500ms deterministic offline DLQ)
        if breaker_enabled and not self._breakers.allow_request(target_key):
            return self._persist_degraded_dlq(
                request=request,
                state=state,
                delivery=delivery,
                attempts=delivery.attempts,
                http_status=http_status,
                dispatch_lag_ms=dispatch_lag_ms,
                reason="circuit_breaker_open",
                details={"target_key": target_key, "circuit_state": CircuitState.OPEN.value},
                signing_key=signing_key,
            )

        state = self._store.transition_state(
            hook_id=state.id,
            tenant_id=state.tenant_id,
            new_status=HookStatus.DISPATCHING,
        )
        self._publish_sse(
            state.tenant_id,
            state.id,
            event="hook.dispatching",
            data={"hook_id": state.id, "status": state.status.value, "target_key": target_key},
        )

        attempts_used = 0
        last_failure_reason = "unknown_error"
        last_failure_details: dict[str, Any] = {"target_key": target_key}
        non_retryable_failure = False

        max_attempts = 1 + max(0, self._max_retries)
        for attempt_idx in range(1, max_attempts + 1):
            attempts_used = attempt_idx
            try:
                if request.action is HookAction.WEBHOOK_NOTIFY:
                    assert request.target_url is not None
                    attempt_envelope = build_cloudevent_envelope(
                        event_id=json.loads(delivery.envelope_json)["id"],
                        hook_id=state.id,
                        tenant_id=request.tenant_id,
                        idempotency_key=request.idempotency_key,
                        correlation_id=request.correlation_id,
                        download_id=request.download_id,
                        action=request.action,
                        status=HookStatus.DISPATCHING,
                        media_path=request.media_path,
                        target_url=request.target_url,
                        attempt=attempt_idx,
                        audit_checksum=state.audit_checksum,
                        degraded_fallback_used=False,
                        parameters=request.parameters,
                        result=None,
                        error=None,
                        created_at=state.created_at,
                        updated_at=state.updated_at,
                        signing_secret=signing_key,
                    )
                    headers = {
                        "Content-Type": "application/cloudevents+json",
                        "ce-specversion": attempt_envelope["specversion"],
                        "ce-id": attempt_envelope["id"],
                        "ce-source": attempt_envelope["source"],
                        "ce-type": attempt_envelope["type"],
                        "X-Tenant-Id": request.tenant_id,
                        "X-Idempotency-Key": request.idempotency_key,
                        "X-Correlation-Id": request.correlation_id,
                    }
                    if "signature" in attempt_envelope:
                        headers["X-Signature-SHA256"] = attempt_envelope["signature"]

                    resp = await self._transport.deliver(
                        url=request.target_url,
                        envelope=attempt_envelope,
                        headers=headers,
                        timeout_seconds=self._delivery_timeout_seconds,
                    )
                    if 200 <= resp.status_code < 300:
                        side_effect = {
                            "action": HookAction.WEBHOOK_NOTIFY.value,
                            "target_url": request.target_url,
                            "http_status": resp.status_code,
                            "attempt": attempt_idx,
                        }
                        return self._persist_delivered(
                            request=request,
                            state=state,
                            delivery=delivery,
                            attempts=attempts_used,
                            http_status=http_status,
                            dispatch_lag_ms=dispatch_lag_ms,
                            side_effect_result=side_effect,
                            signing_key=signing_key,
                        )
                    if resp.status_code == 429 or resp.status_code >= 500:
                        last_failure_reason = f"http_{resp.status_code}"
                        last_failure_details = {
                            "target_key": target_key,
                            "http_status": resp.status_code,
                            "attempt": attempt_idx,
                        }
                        if breaker_enabled:
                            self._breakers.record_failure(target_key)
                    else:
                        non_retryable_failure = True
                        last_failure_reason = f"http_{resp.status_code}_non_retryable"
                        last_failure_details = {
                            "target_key": target_key,
                            "http_status": resp.status_code,
                            "attempt": attempt_idx,
                        }
                        break
                else:
                    side_effect = await self._pool.execute_action(request)
                    return self._persist_delivered(
                        request=request,
                        state=state,
                        delivery=delivery,
                        attempts=attempts_used,
                        http_status=http_status,
                        dispatch_lag_ms=dispatch_lag_ms,
                        side_effect_result=side_effect,
                        signing_key=signing_key,
                    )
            except Exception as exc:
                last_failure_reason = type(exc).__name__
                last_failure_details = {
                    "target_key": target_key,
                    "error": str(exc),
                    "attempt": attempt_idx,
                }
                if breaker_enabled:
                    self._breakers.record_failure(target_key)

            # Retry with exponential jitter backoff on retryable failures
            if attempt_idx < max_attempts:
                jitter = self._rng.uniform(0.5, 1.5)
                delay = self._base_backoff_seconds * (2 ** (attempt_idx - 1)) * jitter
                self._publish_sse(
                    state.tenant_id,
                    state.id,
                    event="hook.retrying",
                    data={
                        "hook_id": state.id,
                        "attempt": attempt_idx,
                        "next_delay_ms": round(delay * 1000.0, 2),
                        "reason": last_failure_reason,
                    },
                )
                await self._sleep(delay)

        if non_retryable_failure or not self._flags.is_enabled("enable_dlq_fallback", default=True):
            return self._persist_failed(
                request=request,
                state=state,
                delivery=delivery,
                attempts=attempts_used,
                http_status=http_status,
                dispatch_lag_ms=dispatch_lag_ms,
                reason=last_failure_reason,
                details=last_failure_details,
                signing_key=signing_key,
            )

        return self._persist_degraded_dlq(
            request=request,
            state=state,
            delivery=delivery,
            attempts=attempts_used,
            http_status=http_status,
            dispatch_lag_ms=dispatch_lag_ms,
            reason=last_failure_reason,
            details=last_failure_details,
            signing_key=signing_key,
        )

    def _persist_delivered(
        self,
        *,
        request: HookExecutionRequest,
        state: HookStateRecord,
        delivery: DeliveryQueueRecord,
        attempts: int,
        http_status: int,
        dispatch_lag_ms: float,
        side_effect_result: dict[str, Any],
        signing_key: str | None,
    ) -> HookExecutionResult:
        if self._flags.is_enabled("enable_circuit_breaker", default=True):
            self._breakers.record_success(delivery.target_key)
        final_state = self._store.transition_state(
            hook_id=state.id,
            tenant_id=state.tenant_id,
            new_status=HookStatus.DELIVERED,
        )
        envelope = build_cloudevent_envelope(
            event_id=json.loads(delivery.envelope_json)["id"],
            hook_id=final_state.id,
            tenant_id=request.tenant_id,
            idempotency_key=request.idempotency_key,
            correlation_id=request.correlation_id,
            download_id=request.download_id,
            action=request.action,
            status=final_state.status,
            media_path=request.media_path,
            target_url=request.target_url,
            attempt=attempts,
            audit_checksum=final_state.audit_checksum,
            degraded_fallback_used=False,
            parameters=request.parameters,
            result=side_effect_result,
            error=None,
            created_at=final_state.created_at,
            updated_at=final_state.updated_at,
            signing_secret=signing_key,
        )
        self._store.update_delivery(
            delivery_id=delivery.delivery_id,
            tenant_id=state.tenant_id,
            status=DeliveryStatus.DELIVERED,
            attempts=attempts,
            next_attempt_at=final_state.updated_at,
            last_error_json=None,
            envelope_json=canonical_json(envelope),
        )
        self._publish_sse(
            final_state.tenant_id,
            final_state.id,
            event="hook.delivered",
            data={
                "hook_id": final_state.id,
                "status": final_state.status.value,
                "audit_checksum": final_state.audit_checksum,
                "attempts": attempts,
            },
            terminal=True,
        )
        return HookExecutionResult(
            hook_id=final_state.id,
            tenant_id=final_state.tenant_id,
            idempotency_key=final_state.idempotency_key,
            status=final_state.status,
            http_status=http_status,
            idempotent_replay=False,
            audit_checksum=final_state.audit_checksum,
            degraded_fallback_used=False,
            correlation_id=request.correlation_id,
            cloudevent=envelope,
            error=None,
            delivery_attempts=attempts,
            side_effect_result=side_effect_result,
            dispatch_lag_ms=dispatch_lag_ms,
        )

    def _persist_degraded_dlq(
        self,
        *,
        request: HookExecutionRequest,
        state: HookStateRecord,
        delivery: DeliveryQueueRecord,
        attempts: int,
        http_status: int,
        dispatch_lag_ms: float,
        reason: str,
        details: Mapping[str, Any],
        signing_key: str | None,
    ) -> HookExecutionResult:
        error_env = StructuredErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            degraded_fallback_used=True,
            correlation_id=request.correlation_id,
            details={"reason": reason, **dict(details)},
        )
        final_state = self._store.transition_state(
            hook_id=state.id,
            tenant_id=state.tenant_id,
            new_status=HookStatus.DEGRADED_DLQ,
        )
        envelope = build_cloudevent_envelope(
            event_id=json.loads(delivery.envelope_json)["id"],
            hook_id=final_state.id,
            tenant_id=request.tenant_id,
            idempotency_key=request.idempotency_key,
            correlation_id=request.correlation_id,
            download_id=request.download_id,
            action=request.action,
            status=final_state.status,
            media_path=request.media_path,
            target_url=request.target_url,
            attempt=attempts,
            audit_checksum=final_state.audit_checksum,
            degraded_fallback_used=True,
            parameters=request.parameters,
            result=None,
            error=error_env,
            created_at=final_state.created_at,
            updated_at=final_state.updated_at,
            signing_secret=signing_key,
        )
        next_retry_at = (datetime.now(UTC) + timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
        self._store.update_delivery(
            delivery_id=delivery.delivery_id,
            tenant_id=state.tenant_id,
            status=DeliveryStatus.DEAD_LETTER,
            attempts=attempts,
            next_attempt_at=next_retry_at,
            last_error_json=canonical_json(error_env.to_dict()),
            envelope_json=canonical_json(envelope),
        )
        self._publish_sse(
            final_state.tenant_id,
            final_state.id,
            event="hook.degraded_dlq",
            data={
                "hook_id": final_state.id,
                "status": final_state.status.value,
                "audit_checksum": final_state.audit_checksum,
                "error": error_env.to_dict(),
            },
            terminal=True,
        )
        return HookExecutionResult(
            hook_id=final_state.id,
            tenant_id=final_state.tenant_id,
            idempotency_key=final_state.idempotency_key,
            status=final_state.status,
            http_status=http_status,
            idempotent_replay=False,
            audit_checksum=final_state.audit_checksum,
            degraded_fallback_used=True,
            correlation_id=request.correlation_id,
            cloudevent=envelope,
            error=error_env,
            delivery_attempts=attempts,
            side_effect_result=None,
            dispatch_lag_ms=dispatch_lag_ms,
        )

    def _persist_failed(
        self,
        *,
        request: HookExecutionRequest,
        state: HookStateRecord,
        delivery: DeliveryQueueRecord,
        attempts: int,
        http_status: int,
        dispatch_lag_ms: float,
        reason: str,
        details: Mapping[str, Any],
        signing_key: str | None,
    ) -> HookExecutionResult:
        error_env = StructuredErrorEnvelope(
            code="OWN18_DELIVERY_REJECTED",
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=request.correlation_id,
            details={"reason": reason, **dict(details)},
        )
        final_state = self._store.transition_state(
            hook_id=state.id,
            tenant_id=state.tenant_id,
            new_status=HookStatus.FAILED,
        )
        envelope = build_cloudevent_envelope(
            event_id=json.loads(delivery.envelope_json)["id"],
            hook_id=final_state.id,
            tenant_id=request.tenant_id,
            idempotency_key=request.idempotency_key,
            correlation_id=request.correlation_id,
            download_id=request.download_id,
            action=request.action,
            status=final_state.status,
            media_path=request.media_path,
            target_url=request.target_url,
            attempt=attempts,
            audit_checksum=final_state.audit_checksum,
            degraded_fallback_used=False,
            parameters=request.parameters,
            result=None,
            error=error_env,
            created_at=final_state.created_at,
            updated_at=final_state.updated_at,
            signing_secret=signing_key,
        )
        self._store.update_delivery(
            delivery_id=delivery.delivery_id,
            tenant_id=state.tenant_id,
            status=DeliveryStatus.DEAD_LETTER,
            attempts=attempts,
            next_attempt_at=final_state.updated_at,
            last_error_json=canonical_json(error_env.to_dict()),
            envelope_json=canonical_json(envelope),
        )
        self._publish_sse(
            final_state.tenant_id,
            final_state.id,
            event="hook.failed",
            data={
                "hook_id": final_state.id,
                "status": final_state.status.value,
                "error": error_env.to_dict(),
            },
            terminal=True,
        )
        return HookExecutionResult(
            hook_id=final_state.id,
            tenant_id=final_state.tenant_id,
            idempotency_key=final_state.idempotency_key,
            status=final_state.status,
            http_status=http_status,
            idempotent_replay=False,
            audit_checksum=final_state.audit_checksum,
            degraded_fallback_used=False,
            correlation_id=request.correlation_id,
            cloudevent=envelope,
            error=error_env,
            delivery_attempts=attempts,
            side_effect_result=None,
            dispatch_lag_ms=dispatch_lag_ms,
        )
