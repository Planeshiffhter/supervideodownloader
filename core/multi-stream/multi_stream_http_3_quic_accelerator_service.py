from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import json
import random
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import ModuleType
from typing import Any


def _load_schema_module() -> ModuleType:
    try:
        from core.multi_stream import (
            multi_stream_http_3_quic_accelerator_schema as mod,
        )

        return mod
    except ImportError:
        full_name = "core.multi_stream.multi_stream_http_3_quic_accelerator_schema"
        existing = sys.modules.get(full_name)
        if existing is not None:
            return existing
        schema_path = Path(__file__).resolve().with_name(
            "multi_stream_http_3_quic_accelerator_schema.py"
        )
        spec = importlib.util.spec_from_file_location(full_name, schema_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load schema module from {schema_path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full_name] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(full_name, None)
            raise
        return mod


schema_mod = _load_schema_module()

SCHEMA_VERSION: str = schema_mod.SCHEMA_VERSION
EVENT_TYPE: str = schema_mod.EVENT_TYPE
CONTRACT_DOWNLOAD_RPC: str = schema_mod.CONTRACT_DOWNLOAD_RPC
CONTRACT_EMAIL_EXTRACT: str = schema_mod.CONTRACT_EMAIL_EXTRACT
GENESIS_CHECKSUM: str = schema_mod.GENESIS_CHECKSUM
MAX_STREAM_COUNT: int = schema_mod.MAX_STREAM_COUNT

AcceleratorEvent = schema_mod.AcceleratorEvent
AcceleratorRequest = schema_mod.AcceleratorRequest
CheckpointRecord = schema_mod.CheckpointRecord
CompiledPlan = schema_mod.CompiledPlan
DagComplexityError = schema_mod.DagComplexityError
DeterministicDagCompiler = schema_mod.DeterministicDagCompiler
ErrorEnvelope = schema_mod.ErrorEnvelope
JobRecord = schema_mod.JobRecord
JobStatus = schema_mod.JobStatus
SchemaValidationError = schema_mod.SchemaValidationError
StateMachine = schema_mod.StateMachine
StateTransition = schema_mod.StateTransition
StateTransitionError = schema_mod.StateTransitionError
TransportProtocol = schema_mod.TransportProtocol
canonical_json = schema_mod.canonical_json
compute_canonical_checksum = schema_mod.compute_canonical_checksum
validate_request_payload = schema_mod.validate_request_payload
verify_file_checksum = schema_mod.verify_file_checksum

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_EXACT_HOSTS = frozenset({"localhost", "metadata.google.internal"})
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal")


class AuthorizationError(PermissionError):
    def __init__(
        self,
        message: str,
        *,
        status_code: int = 403,
        code: str = "OWN18_FORBIDDEN",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class SsrfBlockedError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        code: str = "OWN18_SSRF_BLOCKED",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class PoolUnavailableError(RuntimeError):
    def __init__(
        self,
        message: str = "Upstream HTTP/3 QUIC pool unavailable",
        *,
        status_code: int = 503,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class ConcurrentStateError(RuntimeError):
    def __init__(self, message: str = "Concurrent state conflict") -> None:
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class Principal:
    principal_id: str
    tenant_id: str
    roles: frozenset[str]
    zed_token: str | None = None


class RebacEvaluator:
    WRITE_ACTIONS: frozenset[str] = frozenset({"write", "submit", "checkpoint"})
    READ_ACTIONS: frozenset[str] = frozenset({"read", "stream"})
    WRITE_ROLES: frozenset[str] = frozenset({"admin", "operator", "accelerator:write"})
    READ_ROLES: frozenset[str] = frozenset(
        {"admin", "operator", "viewer", "accelerator:read", "accelerator:write"}
    )

    def __init__(
        self,
        hook: Callable[[Principal, str, str], bool] | None = None,
        cache_ttl_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._hook = hook
        self._cache_ttl_s = max(0.0, float(cache_ttl_s))
        self._clock = clock
        self._lock = threading.RLock()
        self._cache: dict[tuple[str, str, str, str, str | None], tuple[bool, float]] = {}

    def authorize(
        self,
        principal: Principal | None,
        target_tenant_id: str,
        action: str,
        resource_id: str = "*",
        *,
        use_cache: bool = True,
    ) -> None:
        if (
            principal is None
            or not isinstance(principal.principal_id, str)
            or not principal.principal_id.strip()
            or not isinstance(principal.tenant_id, str)
            or not principal.tenant_id.strip()
        ):
            raise AuthorizationError(
                "Missing principal_id or tenant_id",
                status_code=401,
                code="OWN18_UNAUTHORIZED",
            )

        if not isinstance(target_tenant_id, str) or principal.tenant_id != target_tenant_id:
            raise AuthorizationError(
                "Principal tenant does not match target tenant",
                status_code=403,
                code="OWN18_TENANT_MISMATCH",
            )

        roles = principal.roles if isinstance(principal.roles, frozenset) else frozenset(principal.roles)
        if action in self.WRITE_ACTIONS:
            if not (roles & self.WRITE_ROLES):
                raise AuthorizationError(
                    f"Principal lacks write role for action {action!r}",
                    status_code=403,
                    code="OWN18_FORBIDDEN",
                )
        elif action in self.READ_ACTIONS:
            if not (roles & self.READ_ROLES):
                raise AuthorizationError(
                    f"Principal lacks read role for action {action!r}",
                    status_code=403,
                    code="OWN18_FORBIDDEN",
                )
        else:
            raise AuthorizationError(
                f"Unsupported authorization action: {action!r}",
                status_code=403,
                code="OWN18_FORBIDDEN",
            )

        if self._hook is None:
            return

        cache_key = (
            principal.tenant_id,
            principal.principal_id,
            action,
            resource_id,
            principal.zed_token,
        )
        now = self._clock()
        is_cacheable = use_cache and action in self.READ_ACTIONS and self._cache_ttl_s > 0.0
        if is_cacheable:
            with self._lock:
                cached = self._cache.get(cache_key)
                if cached is not None:
                    allowed, expires_at = cached
                    if now < expires_at:
                        if not allowed:
                            raise AuthorizationError(
                                "Access denied by ReBAC policy",
                                status_code=403,
                                code="OWN18_FORBIDDEN",
                            )
                        return
                    self._cache.pop(cache_key, None)

        try:
            allowed = bool(self._hook(principal, action, resource_id))
        except AuthorizationError:
            raise
        except Exception as exc:
            raise AuthorizationError(
                "ReBAC policy evaluator failed closed",
                status_code=403,
                code="OWN18_FORBIDDEN",
            ) from exc

        if is_cacheable:
            with self._lock:
                self._cache[cache_key] = (allowed, now + self._cache_ttl_s)

        if not allowed:
            raise AuthorizationError(
                "Access denied by ReBAC policy",
                status_code=403,
                code="OWN18_FORBIDDEN",
            )


def _parse_int_component(part: str) -> int | None:
    if not part:
        return None
    lower = part.lower()
    try:
        if lower.startswith("0x"):
            if len(lower) <= 2:
                return None
            return int(lower, 16)
        if lower.startswith("0") and len(lower) > 1:
            return int(lower, 8)
        if lower.isdigit():
            return int(lower, 10)
    except ValueError:
        return None
    return None


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    parts = host.split(".")
    if 1 <= len(parts) <= 4:
        parsed_parts: list[int] = []
        for part in parts:
            value = _parse_int_component(part)
            if value is None or value < 0:
                return None
            parsed_parts.append(value)

        if len(parsed_parts) == 1:
            if parsed_parts[0] <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(parsed_parts[0])
            return None
        if len(parsed_parts) == 2:
            if parsed_parts[0] <= 0xFF and parsed_parts[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((parsed_parts[0] << 24) | parsed_parts[1])
            return None
        if len(parsed_parts) == 3:
            if (
                parsed_parts[0] <= 0xFF
                and parsed_parts[1] <= 0xFF
                and parsed_parts[2] <= 0xFFFF
            ):
                return ipaddress.IPv4Address(
                    (parsed_parts[0] << 24) | (parsed_parts[1] << 16) | parsed_parts[2]
                )
            return None
        if all(p <= 0xFF for p in parsed_parts):
            return ipaddress.IPv4Address(
                (parsed_parts[0] << 24)
                | (parsed_parts[1] << 16)
                | (parsed_parts[2] << 8)
                | parsed_parts[3]
            )
    return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
        return (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )

    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip in _CGNAT_NETWORK
    )


class SsrfGuard:
    def __init__(
        self,
        allowed_schemes: frozenset[str] = frozenset({"https"}),
        allow_private_hosts: frozenset[str] = frozenset(),
    ) -> None:
        self._allowed_schemes = frozenset(s.lower() for s in allowed_schemes)
        self._allow_private_hosts = frozenset(
            h.strip().rstrip(".").lower() for h in allow_private_hosts if h.strip()
        )

    def validate_url(self, url: str) -> None:
        if not isinstance(url, str) or not url:
            raise SsrfBlockedError("URL must be a non-empty string")

        for ch in url:
            code_point = ord(ch)
            if code_point < 0x20 or code_point == 0x7F or ch.isspace():
                raise SsrfBlockedError("URL contains control characters or whitespace")

        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError as exc:
            raise SsrfBlockedError(f"Malformed URL: {exc}") from exc

        scheme = parsed.scheme.lower()
        if scheme not in self._allowed_schemes:
            raise SsrfBlockedError(f"Disallowed URL scheme: {parsed.scheme!r}")

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise SsrfBlockedError("Embedded credentials in URL are forbidden")

        hostname = parsed.hostname
        if not hostname:
            raise SsrfBlockedError("URL is missing a hostname")

        if "%" in hostname:
            raise SsrfBlockedError("Zone-scoped or percent-encoded hostnames are forbidden")

        host_lower = hostname.rstrip(".").lower()
        if host_lower in self._allow_private_hosts:
            return

        if host_lower in _BLOCKED_EXACT_HOSTS or host_lower.endswith(_BLOCKED_HOST_SUFFIXES):
            raise SsrfBlockedError(f"Blocked internal or local hostname: {host_lower}")

        ip_obj = _parse_ip_literal(host_lower)
        if ip_obj is not None and _is_blocked_ip(ip_obj):
            raise SsrfBlockedError(f"Blocked non-public IP literal: {host_lower}")


@dataclass(frozen=True, slots=True)
class ResilienceConfig:
    connect_timeout_ms: int = 1500
    sync_timeout_ms: int = 5000
    media_pdf_timeout_ms: int = 30000
    max_retries: int = 3
    base_backoff_ms: float = 15.0
    max_backoff_ms: float = 60.0
    circuit_failure_threshold: int = 5
    circuit_recovery_timeout_s: float = 30.0
    healthz_probe_interval_s: float = 15.0
    fallback_budget_ms: float = 500.0


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout_s: float = 30.0,
        healthz_probe_interval_s: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = max(1, int(failure_threshold))
        self._recovery_timeout_s = max(0.0, float(recovery_timeout_s))
        self._healthz_probe_interval_s = max(0.0, float(healthz_probe_interval_s))
        self._clock = clock
        self._lock = threading.RLock()
        self._failure_count = 0
        self._state = CircuitState.CLOSED
        self._opened_at: float | None = None
        self._last_probe_at: float | None = None

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    @property
    def state(self) -> CircuitState:
        with self._lock:
            return self._state

    @property
    def opened_at(self) -> float | None:
        with self._lock:
            return self._opened_at

    @property
    def last_probe_at(self) -> float | None:
        with self._lock:
            return self._last_probe_at

    def allow_request(self) -> bool:
        with self._lock:
            if self._state == CircuitState.CLOSED:
                return True
            if self._state == CircuitState.OPEN:
                if (
                    self._opened_at is not None
                    and (self._clock() - self._opened_at) >= self._recovery_timeout_s
                ):
                    self._state = CircuitState.HALF_OPEN
                    return True
                return False
            return True

    def record_success(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            if (
                self._state == CircuitState.HALF_OPEN
                or self._failure_count >= self._failure_threshold
            ):
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()

    def probe_health(self, probe_fn: Callable[[], bool] | None = None) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            probed = False
            due = (
                self._last_probe_at is None
                or (now - self._last_probe_at) >= self._healthz_probe_interval_s
            )
            if probe_fn is not None and due:
                self._last_probe_at = now
                probed = True
                try:
                    healthy = bool(probe_fn())
                except Exception:
                    healthy = False
                if healthy:
                    self.record_success()
                else:
                    self.record_failure()
            return {
                "state": str(self._state),
                "failure_count": self._failure_count,
                "opened_at": self._opened_at,
                "last_probe_at": self._last_probe_at,
                "healthz_probe_interval_s": self._healthz_probe_interval_s,
                "probed": probed,
            }


@dataclass(frozen=True, slots=True)
class OtelSpan:
    trace_id: str
    span_id: str
    name: str
    target_service: str
    tenant_id: str
    correlation_id: str
    duration_ms: float
    status: str
    timestamp_utc: str
    attributes: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "target_service": self.target_service,
            "tenant_id": self.tenant_id,
            "correlation_id": self.correlation_id,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "timestamp_utc": self.timestamp_utc,
            "attributes": dict(self.attributes),
        }


class OtelRingBuffer:
    def __init__(self, maxlen: int = 1000) -> None:
        self._maxlen = max(1, int(maxlen))
        self._buffer: deque[OtelSpan] = deque(maxlen=self._maxlen)
        self._lock = threading.Lock()
        self._emitted_count = 0
        self._dropped_count = 0

    @property
    def maxlen(self) -> int:
        return self._maxlen

    @property
    def emitted_count(self) -> int:
        with self._lock:
            return self._emitted_count

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    def emit(self, span: OtelSpan) -> None:
        with self._lock:
            if len(self._buffer) == self._maxlen:
                self._dropped_count += 1
            self._buffer.append(span)
            self._emitted_count += 1

    def snapshot(self) -> list[OtelSpan]:
        with self._lock:
            return list(self._buffer)


class FeatureFlagClient:
    DEFAULT_FLAGS: dict[str, Any] = {
        "enable_http3_quic": True,
        "enable_deterministic_fallback": True,
        "enable_rebac_cache": True,
        "enable_sse_streaming": True,
        "max_stream_count": 32,
    }

    def __init__(
        self,
        evaluator: Callable[[str, str], Any] | None = None,
        overrides: dict[str, Any] | None = None,
    ) -> None:
        self._evaluator = evaluator
        self._flags: dict[str, Any] = dict(self.DEFAULT_FLAGS)
        if overrides:
            self._flags.update(overrides)

    def get(self, flag_name: str, tenant_id: str = "default", default: Any = None) -> Any:
        if self._evaluator is not None:
            try:
                value = self._evaluator(flag_name, tenant_id)
                if value is not None:
                    return value
            except Exception:
                pass
        return self._flags.get(flag_name, default)

    def get_bool(self, flag_name: str, tenant_id: str = "default", default: bool = False) -> bool:
        return bool(self.get(flag_name, tenant_id=tenant_id, default=default))

    def get_int(self, flag_name: str, tenant_id: str = "default", default: int = 0) -> int:
        val = self.get(flag_name, tenant_id=tenant_id, default=default)
        try:
            return int(val)
        except (TypeError, ValueError):
            return default


class StateStore:
    TABLE_NAME = "supervideodownloader_core_f01_state_f01"

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            str(self._db_path),
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self.TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_f01_tenant_id
                ON {self.TABLE_NAME}(tenant_id, id)
                """
            )
            self._conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> JobRecord:
        return JobRecord(
            id=row["id"],
            tenant_id=row["tenant_id"],
            idempotency_key=row["idempotency_key"],
            status=JobStatus(row["status"]),
            payload_json=row["payload_json"],
            audit_checksum=row["audit_checksum"],
        )

    def insert_if_absent(self, record: JobRecord) -> tuple[JobRecord, bool]:
        with self._lock:
            try:
                self._conn.execute(
                    f"""
                    INSERT INTO {self.TABLE_NAME}
                        (id, tenant_id, idempotency_key, status, payload_json, audit_checksum)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.tenant_id,
                        record.idempotency_key,
                        str(record.status),
                        record.payload_json,
                        record.audit_checksum,
                    ),
                )
                self._conn.commit()
                return (record, True)
            except sqlite3.IntegrityError:
                self._conn.rollback()
                existing = self.get_by_idempotency_key(
                    record.tenant_id, record.idempotency_key
                )
                if existing is not None:
                    return (existing, False)
                existing_by_id = self.get_by_id(record.tenant_id, record.id)
                if existing_by_id is not None:
                    return (existing_by_id, False)
                raise

    def get_by_id(self, tenant_id: str, job_id: str) -> JobRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum
                FROM {self.TABLE_NAME}
                WHERE id = ? AND tenant_id = ?
                """,
                (job_id, tenant_id),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> JobRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum
                FROM {self.TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def update_state(
        self,
        tenant_id: str,
        job_id: str,
        expected_checksum: str,
        new_status: JobStatus,
        new_payload_json: str,
        new_audit_checksum: str,
    ) -> JobRecord:
        with self._lock:
            cursor = self._conn.execute(
                f"""
                UPDATE {self.TABLE_NAME}
                SET status = ?, payload_json = ?, audit_checksum = ?
                WHERE id = ? AND tenant_id = ? AND audit_checksum = ?
                """,
                (
                    str(new_status),
                    new_payload_json,
                    new_audit_checksum,
                    job_id,
                    tenant_id,
                    expected_checksum,
                ),
            )
            if cursor.rowcount != 1:
                self._conn.rollback()
                raise ConcurrentStateError(
                    f"CAS update failed for job {job_id!r} in tenant {tenant_id!r}"
                )
            self._conn.commit()
            updated = self.get_by_id(tenant_id, job_id)
            if updated is None:
                raise ConcurrentStateError(
                    f"Job {job_id!r} disappeared after CAS update"
                )
            return updated

    def list_by_tenant(self, tenant_id: str, limit: int = 100) -> list[JobRecord]:
        safe_limit = max(1, int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum
                FROM {self.TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True


@dataclass(frozen=True, slots=True)
class SubmitResult:
    job_id: str
    tenant_id: str
    idempotency_key: str
    status: JobStatus
    audit_checksum: str
    payload: dict[str, Any]
    idempotent_replay: bool = False
    degraded_fallback_used: bool = False
    correlation_id: str = ""
    error_envelope: ErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "id": self.job_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": str(self.status),
            "audit_checksum": self.audit_checksum,
            "idempotent_replay": self.idempotent_replay,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "error_envelope": (
                self.error_envelope.to_dict() if self.error_envelope is not None else None
            ),
            "payload": dict(self.payload),
        }


async def _default_pool_executor(
    plan: CompiledPlan,
    config: ResilienceConfig,
) -> dict[str, Any]:
    dispatched_segments: list[dict[str, Any]] = []
    total_bytes = 0
    for segment in plan.segments:
        byte_len = max(0, segment.byte_end - segment.byte_start + 1)
        total_bytes += byte_len
        dispatched_segments.append(
            {
                "segment_id": segment.segment_id,
                "node_id": segment.node_id,
                "stream_index": segment.stream_index,
                "protocol": str(segment.protocol),
                "bytes_scheduled": byte_len,
                "status": "DISPATCHED",
            }
        )
    return {
        "mode": "http3_quic_multistream",
        "plan_id": plan.plan_id,
        "protocol": str(plan.protocol),
        "stream_count": plan.stream_count,
        "segments_dispatched": len(dispatched_segments),
        "total_bytes_scheduled": total_bytes,
        "connect_timeout_ms": config.connect_timeout_ms,
        "segments": dispatched_segments,
    }


def _execute_deterministic_offline_fallback(plan: CompiledPlan) -> dict[str, Any]:
    fallback_segments: list[dict[str, Any]] = []
    total_bytes = 0
    for segment in plan.segments:
        byte_len = max(0, segment.byte_end - segment.byte_start + 1)
        total_bytes += byte_len
        fallback_segments.append(
            {
                "segment_id": segment.segment_id,
                "node_id": segment.node_id,
                "stream_index": segment.stream_index,
                "protocol": str(segment.protocol),
                "bytes_scheduled": byte_len,
                "status": "OFFLINE_FALLBACK_QUEUED",
            }
        )
    return {
        "mode": "deterministic_offline_fallback",
        "plan_id": plan.plan_id,
        "protocol": str(plan.protocol),
        "stream_count": plan.stream_count,
        "segments_dispatched": len(fallback_segments),
        "total_bytes_scheduled": total_bytes,
        "segments": fallback_segments,
    }


def _event_from_dict(raw: dict[str, Any]) -> AcceleratorEvent:
    return AcceleratorEvent(
        event_id=str(raw["event_id"]),
        event_type=str(raw.get("event_type", EVENT_TYPE)),
        schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
        job_id=str(raw["job_id"]),
        tenant_id=str(raw["tenant_id"]),
        status=JobStatus(raw["status"]),
        sequence=int(raw["sequence"]),
        audit_checksum=str(raw["audit_checksum"]),
        progress_pct=float(raw["progress_pct"]),
        degraded_fallback_used=bool(raw["degraded_fallback_used"]),
        correlation_id=str(raw["correlation_id"]),
        timestamp_utc=str(raw["timestamp_utc"]),
        data=dict(raw.get("data", {})),
    )


def _error_envelope_from_dict(raw: dict[str, Any] | None) -> ErrorEnvelope | None:
    if raw is None:
        return None
    return ErrorEnvelope(
        code=str(raw.get("code", "OWN18_PROVIDER_UNAVAILABLE")),
        message=str(raw.get("message", "")),
        retryable=bool(raw.get("retryable", True)),
        degraded_fallback_used=bool(raw.get("degraded_fallback_used", False)),
        correlation_id=str(raw.get("correlation_id", "")),
        details=dict(raw["details"]) if isinstance(raw.get("details"), dict) else None,
    )


class MultiStreamHttp3QuicAcceleratorService:
    TARGET_SERVICE = "R07"

    def __init__(
        self,
        db_path: Path,
        pool_executor: Callable[[CompiledPlan, ResilienceConfig], Awaitable[dict[str, Any]]]
        | None = None,
        rebac_evaluator: RebacEvaluator | None = None,
        ssrf_guard: SsrfGuard | None = None,
        resilience_config: ResilienceConfig | None = None,
        otel_buffer: OtelRingBuffer | None = None,
        flag_client: FeatureFlagClient | None = None,
        compiler: DeterministicDagCompiler | None = None,
        healthz_probe: Callable[[], bool] | None = None,
    ) -> None:
        self._store = StateStore(db_path=db_path)
        self._pool_executor = pool_executor or _default_pool_executor
        self._rebac = rebac_evaluator or RebacEvaluator()
        self._ssrf_guard = ssrf_guard or SsrfGuard()
        self._resilience_config = resilience_config or ResilienceConfig()
        self._circuit_breaker = CircuitBreaker(
            failure_threshold=self._resilience_config.circuit_failure_threshold,
            recovery_timeout_s=self._resilience_config.circuit_recovery_timeout_s,
            healthz_probe_interval_s=self._resilience_config.healthz_probe_interval_s,
        )
        self._otel_buffer = otel_buffer or OtelRingBuffer(maxlen=1000)
        self._flags = flag_client or FeatureFlagClient()
        self._compiler = compiler or DeterministicDagCompiler()
        self._state_machine = StateMachine()
        self._healthz_probe = healthz_probe
        self._subscribers_lock = threading.Lock()
        self._subscribers: dict[tuple[str, str], list[asyncio.Queue[AcceleratorEvent]]] = {}

    @property
    def store(self) -> StateStore:
        return self._store

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def otel_buffer(self) -> OtelRingBuffer:
        return self._otel_buffer

    @property
    def flag_client(self) -> FeatureFlagClient:
        return self._flags

    def _emit_span(
        self,
        *,
        name: str,
        tenant_id: str,
        correlation_id: str,
        started_monotonic: float,
        status: str,
        attributes: dict[str, Any],
    ) -> None:
        duration_ms = round((time.monotonic() - started_monotonic) * 1000.0, 3)
        span = OtelSpan(
            trace_id=uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            target_service=self.TARGET_SERVICE,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            duration_ms=duration_ms,
            status=status,
            timestamp_utc=datetime.now(UTC).isoformat(),
            attributes=attributes,
        )
        self._otel_buffer.emit(span)

    def _publish_events(
        self,
        tenant_id: str,
        job_id: str,
        events: list[AcceleratorEvent],
    ) -> None:
        key = (tenant_id, job_id)
        with self._subscribers_lock:
            queues = list(self._subscribers.get(key, ()))
        for q in queues:
            for event in events:
                try:
                    q.put_nowait(event)
                except asyncio.QueueFull:
                    pass

    async def _dispatch_with_resilience(
        self,
        plan: CompiledPlan,
    ) -> dict[str, Any]:
        cfg = self._resilience_config
        if not self._circuit_breaker.allow_request():
            raise PoolUnavailableError(
                "Circuit breaker is OPEN for HTTP/3 QUIC pool",
                status_code=503,
                retryable=True,
            )

        started = time.monotonic()
        last_error: PoolUnavailableError | None = None
        for attempt in range(cfg.max_retries + 1):
            try:
                result = await asyncio.wait_for(
                    self._pool_executor(plan, cfg),
                    timeout=cfg.sync_timeout_ms / 1000.0,
                )
                self._circuit_breaker.record_success()
                return result
            except PoolUnavailableError as exc:
                last_error = exc
                self._circuit_breaker.record_failure()
                retryable = exc.retryable and (exc.status_code == 429 or exc.status_code >= 500)
                if not retryable or attempt >= cfg.max_retries:
                    raise
            except TimeoutError as exc:
                last_error = PoolUnavailableError(
                    "Upstream HTTP/3 QUIC pool timed out",
                    status_code=504,
                    retryable=True,
                )
                self._circuit_breaker.record_failure()
                if attempt >= cfg.max_retries:
                    raise last_error from exc

            if not self._circuit_breaker.allow_request():
                raise PoolUnavailableError(
                    "Circuit breaker opened during retry cycle",
                    status_code=503,
                    retryable=True,
                )

            elapsed_ms = (time.monotonic() - started) * 1000.0
            remaining_budget_ms = max(0.0, (cfg.fallback_budget_ms * 0.7) - elapsed_ms)
            if remaining_budget_ms <= 1.0:
                break

            raw_backoff_ms = min(cfg.max_backoff_ms, cfg.base_backoff_ms * (2**attempt))
            jittered_ms = random.uniform(raw_backoff_ms * 0.5, raw_backoff_ms)
            sleep_ms = min(jittered_ms, remaining_budget_ms)
            await asyncio.sleep(sleep_ms / 1000.0)

        raise last_error or PoolUnavailableError(
            "Upstream HTTP/3 QUIC pool retries exhausted",
            status_code=503,
            retryable=True,
        )

    @staticmethod
    def _build_event(
        *,
        job_id: str,
        tenant_id: str,
        status: JobStatus,
        sequence: int,
        audit_checksum: str,
        progress_pct: float,
        degraded_fallback_used: bool,
        correlation_id: str,
        data: dict[str, Any],
    ) -> AcceleratorEvent:
        return AcceleratorEvent(
            event_id=f"{job_id}-evt-{sequence:03d}",
            event_type=EVENT_TYPE,
            schema_version=SCHEMA_VERSION,
            job_id=job_id,
            tenant_id=tenant_id,
            status=status,
            sequence=sequence,
            audit_checksum=audit_checksum,
            progress_pct=progress_pct,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            timestamp_utc=datetime.now(UTC).isoformat(),
            data=data,
        )

    def _result_from_record(
        self,
        record: JobRecord,
        *,
        idempotent_replay: bool,
        fallback_correlation_id: str,
    ) -> SubmitResult:
        payload = json.loads(record.payload_json)
        return SubmitResult(
            job_id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            audit_checksum=record.audit_checksum,
            payload=payload,
            idempotent_replay=idempotent_replay,
            degraded_fallback_used=bool(payload.get("degraded_fallback_used", False)),
            correlation_id=str(payload.get("correlation_id", fallback_correlation_id)),
            error_envelope=_error_envelope_from_dict(payload.get("error_envelope")),
        )

    async def submit(
        self,
        principal: Principal,
        raw_payload: dict[str, Any],
        idempotency_key: str,
        correlation_id: str | None = None,
    ) -> SubmitResult:
        started = time.monotonic()
        cid = (correlation_id or "").strip() or uuid.uuid4().hex

        target_tenant_id = principal.tenant_id if isinstance(principal, Principal) else ""
        if (
            isinstance(raw_payload, dict)
            and raw_payload.get("tenant_id") is not None
            and isinstance(raw_payload.get("tenant_id"), str)
        ):
            target_tenant_id = raw_payload["tenant_id"]

        use_rebac_cache = self._flags.get_bool(
            "enable_rebac_cache", tenant_id=target_tenant_id or "default", default=True
        )
        self._rebac.authorize(
            principal,
            target_tenant_id,
            "write",
            resource_id=f"idempotency:{idempotency_key}",
            use_cache=use_rebac_cache,
        )
        tenant_id = principal.tenant_id

        validated_request = validate_request_payload(raw_payload, tenant_id, idempotency_key)
        max_streams = self._flags.get_int(
            "max_stream_count", tenant_id=tenant_id, default=MAX_STREAM_COUNT
        )
        if validated_request.stream_count > max_streams:
            raise SchemaValidationError(
                f"stream_count {validated_request.stream_count} exceeds tenant limit {max_streams}",
                field="stream_count",
            )

        self._ssrf_guard.validate_url(validated_request.source_url)
        for node in validated_request.nodes:
            self._ssrf_guard.validate_url(node.url)
        if validated_request.email_extract_ref is not None:
            for att in validated_request.email_extract_ref.get("attachments", []):
                if isinstance(att, dict) and isinstance(att.get("source_url"), str):
                    self._ssrf_guard.validate_url(att["source_url"])

        existing = self._store.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            result = self._result_from_record(
                existing,
                idempotent_replay=True,
                fallback_correlation_id=cid,
            )
            self._emit_span(
                name="accelerator.submit.replay",
                tenant_id=tenant_id,
                correlation_id=cid,
                started_monotonic=started,
                status="OK",
                attributes={
                    "job_id": result.job_id,
                    "idempotent_replay": True,
                    "degraded_fallback_used": result.degraded_fallback_used,
                },
            )
            return result

        compiled_plan = self._compiler.validate_and_compile(
            validated_request,
            degraded_fallback=False,
        )

        job_id = f"f01-{uuid.uuid4().hex[:16]}"
        emitted_events: list[AcceleratorEvent] = []
        transitions: list[dict[str, Any]] = []
        events_dicts: list[dict[str, Any]] = []

        state_payload: dict[str, Any] = {
            "job_id": job_id,
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "schema_version": SCHEMA_VERSION,
            "correlation_id": cid,
            "request": validated_request.to_dict(),
            "plan": None,
            "execution": None,
            "transitions": transitions,
            "events": events_dicts,
            "checkpoints": [],
            "error_envelope": None,
            "degraded_fallback_used": False,
        }

        def _record_transition(
            from_status: JobStatus | None,
            to_status: JobStatus,
            sequence: int,
            prev_checksum: str,
            progress_pct: float,
            note: str,
            event_data: dict[str, Any],
        ) -> tuple[str, str]:
            snapshot_json = canonical_json(state_payload)
            transition = self._state_machine.transition(
                job_id=job_id,
                tenant_id=tenant_id,
                from_status=from_status,
                to_status=to_status,
                sequence=sequence,
                payload_json=snapshot_json,
                prev_checksum=prev_checksum,
                note=note,
            )
            transitions.append(transition.to_dict())
            evt = self._build_event(
                job_id=job_id,
                tenant_id=tenant_id,
                status=to_status,
                sequence=sequence,
                audit_checksum=transition.audit_checksum,
                progress_pct=progress_pct,
                degraded_fallback_used=bool(state_payload["degraded_fallback_used"]),
                correlation_id=cid,
                data=event_data,
            )
            emitted_events.append(evt)
            events_dicts.append(evt.to_dict())
            persisted_json = canonical_json(state_payload)
            return (persisted_json, transition.audit_checksum)

        pending_json, current_checksum = _record_transition(
            from_status=None,
            to_status=JobStatus.PENDING,
            sequence=0,
            prev_checksum=GENESIS_CHECKSUM,
            progress_pct=0.0,
            note="Job accepted",
            event_data={"stage": "accepted"},
        )
        initial_record = JobRecord(
            id=job_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=JobStatus.PENDING,
            payload_json=pending_json,
            audit_checksum=current_checksum,
        )

        winner_record, inserted = self._store.insert_if_absent(initial_record)
        if not inserted:
            result = self._result_from_record(
                winner_record,
                idempotent_replay=True,
                fallback_correlation_id=cid,
            )
            self._emit_span(
                name="accelerator.submit.replay_race",
                tenant_id=tenant_id,
                correlation_id=cid,
                started_monotonic=started,
                status="OK",
                attributes={
                    "job_id": result.job_id,
                    "idempotent_replay": True,
                    "degraded_fallback_used": result.degraded_fallback_used,
                },
            )
            return result

        # PENDING -> VALIDATED
        validated_json, next_checksum = _record_transition(
            from_status=JobStatus.PENDING,
            to_status=JobStatus.VALIDATED,
            sequence=1,
            prev_checksum=current_checksum,
            progress_pct=20.0,
            note="Payload and SSRF validation passed",
            event_data={"stage": "validated", "source_url": validated_request.source_url},
        )
        self._store.update_state(
            tenant_id=tenant_id,
            job_id=job_id,
            expected_checksum=current_checksum,
            new_status=JobStatus.VALIDATED,
            new_payload_json=validated_json,
            new_audit_checksum=next_checksum,
        )
        current_checksum = next_checksum

        # VALIDATED -> COMPILED
        state_payload["plan"] = compiled_plan.to_dict()
        compiled_json, next_checksum = _record_transition(
            from_status=JobStatus.VALIDATED,
            to_status=JobStatus.COMPILED,
            sequence=2,
            prev_checksum=current_checksum,
            progress_pct=40.0,
            note="Deterministic DAG compiled",
            event_data={
                "stage": "compiled",
                "plan_id": compiled_plan.plan_id,
                "plan_checksum": compiled_plan.plan_checksum,
                "node_count": compiled_plan.node_count,
            },
        )
        self._store.update_state(
            tenant_id=tenant_id,
            job_id=job_id,
            expected_checksum=current_checksum,
            new_status=JobStatus.COMPILED,
            new_payload_json=compiled_json,
            new_audit_checksum=next_checksum,
        )
        current_checksum = next_checksum

        degraded_fallback_used = False
        error_envelope: ErrorEnvelope | None = None

        try:
            execution_summary = await self._dispatch_with_resilience(compiled_plan)
            # COMPILED -> RUNNING
            state_payload["execution"] = execution_summary
            running_json, next_checksum = _record_transition(
                from_status=JobStatus.COMPILED,
                to_status=JobStatus.RUNNING,
                sequence=3,
                prev_checksum=current_checksum,
                progress_pct=75.0,
                note="HTTP/3 QUIC multi-stream dispatch active",
                event_data={
                    "stage": "running",
                    "protocol": str(compiled_plan.protocol),
                    "stream_count": compiled_plan.stream_count,
                },
            )
            self._store.update_state(
                tenant_id=tenant_id,
                job_id=job_id,
                expected_checksum=current_checksum,
                new_status=JobStatus.RUNNING,
                new_payload_json=running_json,
                new_audit_checksum=next_checksum,
            )
            current_checksum = next_checksum

            # RUNNING -> COMPLETED
            completed_json, next_checksum = _record_transition(
                from_status=JobStatus.RUNNING,
                to_status=JobStatus.COMPLETED,
                sequence=4,
                prev_checksum=current_checksum,
                progress_pct=100.0,
                note="Multi-stream HTTP/3 QUIC job completed",
                event_data={
                    "stage": "completed",
                    "segments_dispatched": execution_summary.get("segments_dispatched", 0),
                },
            )
            final_record = self._store.update_state(
                tenant_id=tenant_id,
                job_id=job_id,
                expected_checksum=current_checksum,
                new_status=JobStatus.COMPLETED,
                new_payload_json=completed_json,
                new_audit_checksum=next_checksum,
            )
        except PoolUnavailableError as exc:
            if not self._flags.get_bool(
                "enable_deterministic_fallback", tenant_id=tenant_id, default=True
            ):
                self._emit_span(
                    name="accelerator.submit.pool_error",
                    tenant_id=tenant_id,
                    correlation_id=cid,
                    started_monotonic=started,
                    status="ERROR",
                    attributes={"job_id": job_id, "error": str(exc)},
                )
                raise

            degraded_fallback_used = True
            fallback_plan = self._compiler.validate_and_compile(
                validated_request,
                degraded_fallback=True,
            )
            fallback_execution = _execute_deterministic_offline_fallback(fallback_plan)
            error_envelope = ErrorEnvelope(
                code="OWN18_PROVIDER_UNAVAILABLE",
                message=str(exc),
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=cid,
                details={
                    "circuit_state": str(self._circuit_breaker.state),
                    "fallback_plan_id": fallback_plan.plan_id,
                },
            )

            state_payload["plan"] = fallback_plan.to_dict()
            state_payload["execution"] = fallback_execution
            state_payload["degraded_fallback_used"] = True
            state_payload["error_envelope"] = error_envelope.to_dict()

            # COMPILED -> DEGRADED_FALLBACK
            degraded_json, next_checksum = _record_transition(
                from_status=JobStatus.COMPILED,
                to_status=JobStatus.DEGRADED_FALLBACK,
                sequence=3,
                prev_checksum=current_checksum,
                progress_pct=75.0,
                note="Pool unavailable; executing deterministic offline fallback",
                event_data={
                    "stage": "degraded_fallback",
                    "plan_id": fallback_plan.plan_id,
                    "error_code": error_envelope.code,
                },
            )
            self._store.update_state(
                tenant_id=tenant_id,
                job_id=job_id,
                expected_checksum=current_checksum,
                new_status=JobStatus.DEGRADED_FALLBACK,
                new_payload_json=degraded_json,
                new_audit_checksum=next_checksum,
            )
            current_checksum = next_checksum

            # DEGRADED_FALLBACK -> COMPLETED
            completed_json, next_checksum = _record_transition(
                from_status=JobStatus.DEGRADED_FALLBACK,
                to_status=JobStatus.COMPLETED,
                sequence=4,
                prev_checksum=current_checksum,
                progress_pct=100.0,
                note="Deterministic offline fallback completed",
                event_data={
                    "stage": "completed_degraded",
                    "segments_dispatched": fallback_execution.get("segments_dispatched", 0),
                },
            )
            final_record = self._store.update_state(
                tenant_id=tenant_id,
                job_id=job_id,
                expected_checksum=current_checksum,
                new_status=JobStatus.COMPLETED,
                new_payload_json=completed_json,
                new_audit_checksum=next_checksum,
            )

        self._publish_events(tenant_id, job_id, emitted_events)
        self._emit_span(
            name="accelerator.submit",
            tenant_id=tenant_id,
            correlation_id=cid,
            started_monotonic=started,
            status="DEGRADED" if degraded_fallback_used else "OK",
            attributes={
                "job_id": job_id,
                "idempotent_replay": False,
                "degraded_fallback_used": degraded_fallback_used,
                "circuit_state": str(self._circuit_breaker.state),
            },
        )

        return SubmitResult(
            job_id=final_record.id,
            tenant_id=final_record.tenant_id,
            idempotency_key=final_record.idempotency_key,
            status=final_record.status,
            audit_checksum=final_record.audit_checksum,
            payload=json.loads(final_record.payload_json),
            idempotent_replay=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=cid,
            error_envelope=error_envelope,
        )

    def get_job(
        self,
        principal: Principal,
        job_id: str,
        correlation_id: str | None = None,
    ) -> dict[str, Any] | None:
        started = time.monotonic()
        cid = (correlation_id or "").strip() or uuid.uuid4().hex
        tenant_id = principal.tenant_id if isinstance(principal, Principal) else ""
        use_rebac_cache = self._flags.get_bool(
            "enable_rebac_cache", tenant_id=tenant_id or "default", default=True
        )
        self._rebac.authorize(
            principal,
            tenant_id,
            "read",
            resource_id=job_id,
            use_cache=use_rebac_cache,
        )
        record = self._store.get_by_id(principal.tenant_id, job_id)
        self._emit_span(
            name="accelerator.get_job",
            tenant_id=principal.tenant_id,
            correlation_id=cid,
            started_monotonic=started,
            status="OK" if record is not None else "NOT_FOUND",
            attributes={"job_id": job_id, "found": record is not None},
        )
        if record is None:
            return None
        payload = json.loads(record.payload_json)
        return {
            "id": record.id,
            "job_id": record.id,
            "tenant_id": record.tenant_id,
            "idempotency_key": record.idempotency_key,
            "status": str(record.status),
            "audit_checksum": record.audit_checksum,
            "degraded_fallback_used": bool(payload.get("degraded_fallback_used", False)),
            "correlation_id": payload.get("correlation_id", cid),
            "error_envelope": payload.get("error_envelope"),
            "payload": payload,
        }

    async def verify_segment_file(
        self,
        principal: Principal,
        job_id: str,
        segment_id: str,
        file_path: Path,
        expected_checksum: str,
        algorithm: str = "sha256",
    ) -> CheckpointRecord:
        started = time.monotonic()
        tenant_id = principal.tenant_id if isinstance(principal, Principal) else ""
        use_rebac_cache = self._flags.get_bool(
            "enable_rebac_cache", tenant_id=tenant_id or "default", default=True
        )
        self._rebac.authorize(
            principal,
            tenant_id,
            "write",
            resource_id=job_id,
            use_cache=use_rebac_cache,
        )

        record = self._store.get_by_id(principal.tenant_id, job_id)
        if record is None:
            raise KeyError(f"Job not found for tenant: {job_id}")

        target_path = Path(file_path)
        if not target_path.is_file():
            raise SchemaValidationError(
                f"Segment file does not exist: {target_path}",
                code="OWN18_SEGMENT_FILE_MISSING",
                field="file_path",
            )

        matched, actual_checksum = await verify_file_checksum(
            target_path,
            expected_checksum,
            algorithm=algorithm,
        )
        if not matched:
            raise SchemaValidationError(
                f"Checksum mismatch for segment {segment_id}: expected {expected_checksum}, got {actual_checksum}",
                code="OWN18_CHECKSUM_MISMATCH",
                field="expected_checksum",
            )

        bytes_verified = target_path.stat().st_size
        timestamp_utc = datetime.now(UTC).isoformat()

        payload = json.loads(record.payload_json)
        checkpoints = list(payload.get("checkpoints", []))
        events_dicts = list(payload.get("events", []))
        cid = str(payload.get("correlation_id", uuid.uuid4().hex))

        new_audit_checksum = compute_canonical_checksum(
            {
                "algorithm": algorithm.strip().lower(),
                "bytes_verified": bytes_verified,
                "job_id": job_id,
                "prev_checksum": record.audit_checksum,
                "segment_checksum": actual_checksum,
                "segment_id": segment_id,
                "tenant_id": principal.tenant_id,
            },
            "sha256",
        )
        checkpoint = CheckpointRecord(
            job_id=job_id,
            tenant_id=principal.tenant_id,
            segment_id=segment_id,
            bytes_verified=bytes_verified,
            segment_checksum=actual_checksum,
            state_checksum=new_audit_checksum,
            timestamp_utc=timestamp_utc,
            algorithm=algorithm.strip().lower(),
        )
        checkpoints.append(checkpoint.to_dict())
        payload["checkpoints"] = checkpoints

        next_seq = len(events_dicts)
        evt = self._build_event(
            job_id=job_id,
            tenant_id=principal.tenant_id,
            status=record.status,
            sequence=next_seq,
            audit_checksum=new_audit_checksum,
            progress_pct=100.0,
            degraded_fallback_used=bool(payload.get("degraded_fallback_used", False)),
            correlation_id=cid,
            data={
                "stage": "checkpoint_verified",
                "segment_id": segment_id,
                "bytes_verified": bytes_verified,
                "segment_checksum": actual_checksum,
                "algorithm": checkpoint.algorithm,
            },
        )
        events_dicts.append(evt.to_dict())
        payload["events"] = events_dicts

        self._store.update_state(
            tenant_id=principal.tenant_id,
            job_id=job_id,
            expected_checksum=record.audit_checksum,
            new_status=record.status,
            new_payload_json=canonical_json(payload),
            new_audit_checksum=new_audit_checksum,
        )
        self._publish_events(principal.tenant_id, job_id, [evt])
        self._emit_span(
            name="accelerator.verify_segment_file",
            tenant_id=principal.tenant_id,
            correlation_id=cid,
            started_monotonic=started,
            status="OK",
            attributes={
                "job_id": job_id,
                "segment_id": segment_id,
                "bytes_verified": bytes_verified,
                "algorithm": checkpoint.algorithm,
            },
        )
        return checkpoint

    async def stream_events(
        self,
        principal: Principal,
        job_id: str,
    ) -> AsyncIterator[AcceleratorEvent]:
        tenant_id = principal.tenant_id if isinstance(principal, Principal) else ""
        use_rebac_cache = self._flags.get_bool(
            "enable_rebac_cache", tenant_id=tenant_id or "default", default=True
        )
        self._rebac.authorize(
            principal,
            tenant_id,
            "stream",
            resource_id=job_id,
            use_cache=use_rebac_cache,
        )
        record = self._store.get_by_id(principal.tenant_id, job_id)
        if record is None:
            raise KeyError(f"Job not found for tenant: {job_id}")

        payload = json.loads(record.payload_json)
        raw_events = payload.get("events", [])
        parsed_events = [_event_from_dict(item) for item in raw_events]
        parsed_events.sort(key=lambda item: item.sequence)

        for event in parsed_events:
            yield event

    def healthz(self) -> dict[str, Any]:
        probe_info = self._circuit_breaker.probe_health()
        return {
            "status": "ok" if self._circuit_breaker.state != CircuitState.OPEN else "degraded",
            "circuit_state": probe_info["state"],
            "healthz_probe_interval_s": self._resilience_config.healthz_probe_interval_s,
            "otel_buffered": len(self._otel_buffer.snapshot()),
            "otel_dropped": self._otel_buffer.dropped_count,
            "schema_version": SCHEMA_VERSION,
            "contracts": [CONTRACT_DOWNLOAD_RPC, CONTRACT_EMAIL_EXTRACT],
        }

    def close(self) -> None:
        self._store.close()


__all__ = [
    "AuthorizationError",
    "CircuitBreaker",
    "CircuitState",
    "ConcurrentStateError",
    "FeatureFlagClient",
    "MultiStreamHttp3QuicAcceleratorService",
    "OtelRingBuffer",
    "OtelSpan",
    "PoolUnavailableError",
    "Principal",
    "RebacEvaluator",
    "ResilienceConfig",
    "SsrfBlockedError",
    "SsrfGuard",
    "StateStore",
    "SubmitResult",
]
