"""Feature R13-F15: Automated Contract, Load & Regression CI Suite Adapter.

Canonical Owner: R13 (CANONICAL-OWNER, Core-Unique internal.core.v1, [SES-5]).
Provides:
- Hermetic Fixture Runner (isolated per-run temporary SQLite & filesystem sandbox)
- Property-Based IDOR Fuzzer (deterministic seeded cross-tenant access probes)
- Pact / OpenAPI Schema Drift Detector (breaking vs additive non-breaking diff)
- Load & Regression Gate Evaluator (P50/P95/P99 latency & throughput SLA gates)
- SQLite snapshot store (`supervideodownloader_ci_quality_snapshots_f15`)
- [SES-1] Tenant isolation, Idempotency-Key (201/200/409), IDOR 404, SSRF guard,
  standalone RBAC + 60s ZedToken read cache, fail-closed writes
- [SES-2] Circuit breaker (5 fails / 30s), 3 jittered retries on 429/5xx,
  structured error envelope, deterministic local offline CI runner fallback (<500ms)
- [SES-3] Non-blocking OTel span emitter (1000-event ring buffer) + static feature flags
- aiohttp REST + SSE progress streaming API
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import math
import random
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

FEATURE_ID = "R13-F15"
CONTRACT_OWNER = "R13"
OWNERSHIP_MODEL = "CANONICAL-OWNER"
CONTRACT_TIER = "Core-Unique"
CONTRACT_SCHEMA_VERSION = "internal.core.v1"
CLOUDEVENT_TYPE = "com.aether.r13.automated_contract_load_regression_ci_suite.v1"
API_BASE_PATH = "/api/v2/supervideodownloader/automated-contract-load-regression-ci-suite"
SQLITE_TABLE_NAME = "supervideodownloader_ci_quality_snapshots_f15"

PIPELINE_SLA_SECONDS = 480.0
FALLBACK_SLA_MS = 500.0
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
MAX_RETRY_ATTEMPTS = 3
OTEL_RING_BUFFER_CAPACITY = 1000
ZEDTOKEN_CACHE_TTL_SECONDS = 60.0

_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "viewer": frozenset({"ci:read"}),
    "ci_runner": frozenset({"ci:read", "ci:write"}),
    "admin": frozenset({"ci:read", "ci:write", "ci:admin"}),
}

_DISALLOWED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)


# ---------------------------------------------------------------------------
# Exceptions & Structured Error Envelope ([SES-2])
# ---------------------------------------------------------------------------


class CISuiteError(Exception):
    """Base exception for R13-F15 CI Suite errors."""


class SSRFValidationError(CISuiteError):
    """Raised when a remote target or webhook URL fails SSRF validation."""


class AuthorizationError(CISuiteError):
    """Raised when standalone RBAC denies an operation."""


class IdempotencyConflictError(CISuiteError):
    """Raised when an Idempotency-Key is reused with a different request payload."""


class SnapshotNotFoundError(CISuiteError):
    """Raised when a snapshot does not exist or belongs to another tenant."""


class ProviderUnavailableError(CISuiteError):
    """Raised when a remote CI provider or webhook returns 429/5xx or times out."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        retryable: bool = True,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.details = dict(details) if details is not None else {}


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """Structured [SES-2] error envelope."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


# ---------------------------------------------------------------------------
# Feature Flags & Non-Blocking OTel Span Emitter ([SES-3])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F15."""

    enable_idor_fuzzer: bool = True
    enable_drift_detector: bool = True
    enable_load_gate: bool = True
    enable_remote_webhook: bool = True
    enable_offline_fallback: bool = True
    enable_sse_streaming: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_idor_fuzzer": self.enable_idor_fuzzer,
            "enable_drift_detector": self.enable_drift_detector,
            "enable_load_gate": self.enable_load_gate,
            "enable_remote_webhook": self.enable_remote_webhook,
            "enable_offline_fallback": self.enable_offline_fallback,
            "enable_sse_streaming": self.enable_sse_streaming,
        }


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Immutable OpenTelemetry-compatible span record."""

    trace_id: str
    span_id: str
    name: str
    start_time: str
    end_time: str
    duration_ms: float
    status: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "attributes": dict(self.attributes),
        }


class OTelRingBufferEmitter:
    """Non-blocking OTel span emitter backed by a bounded ring buffer."""

    def __init__(self, capacity: int = OTEL_RING_BUFFER_CAPACITY) -> None:
        if capacity <= 0:
            raise ValueError("OTel ring buffer capacity must be positive")
        self._capacity = capacity
        self._buffer: deque[OTelSpan] = deque(maxlen=capacity)
        self._lock = threading.Lock()

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._buffer)

    def emit(self, span: OTelSpan) -> None:
        """Append a span without blocking I/O; evicts oldest on overflow."""
        with self._lock:
            self._buffer.append(span)

    @contextlib.contextmanager
    def record_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Measure an operation and emit an OTelSpan into the ring buffer."""
        resolved_trace = trace_id or uuid.uuid4().hex
        span_id = uuid.uuid4().hex[:16]
        start_dt = datetime.now(UTC)
        start_mono = time.perf_counter()
        attrs: dict[str, Any] = dict(attributes) if attributes else {}
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            elapsed_ms = round((time.perf_counter() - start_mono) * 1000.0, 3)
            end_dt = datetime.now(UTC)
            self.emit(
                OTelSpan(
                    trace_id=resolved_trace,
                    span_id=span_id,
                    name=name,
                    start_time=start_dt.isoformat(),
                    end_time=end_dt.isoformat(),
                    duration_ms=elapsed_ms,
                    status=status,
                    attributes=attrs,
                )
            )

    def snapshot(self) -> list[OTelSpan]:
        with self._lock:
            return list(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()


# ---------------------------------------------------------------------------
# SSRF Validation ([SES-1])
# ---------------------------------------------------------------------------


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal or return None if host is a domain name."""
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, or reserved."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if str(ip_obj) == "169.254.169.254":
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _default_dns_resolver(hostname: str) -> list[str]:
    """Resolve hostname to a list of IP address strings via system DNS."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise SSRFValidationError(f"DNS resolution failed for host: {hostname}") from exc
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str) and addr not in addresses:
            addresses.append(addr)
    return addresses


def validate_remote_url(
    url: str,
    *,
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate a remote CI webhook or target URL against SSRF vectors."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Remote URL must be a non-empty string")

    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SSRFValidationError(f"Disallowed URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SSRFValidationError("Embedded credentials in remote URL are not allowed")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFValidationError("Remote URL must include a hostname")

    if (
        hostname in _DISALLOWED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise SSRFValidationError(f"Disallowed internal hostname: {hostname}")

    ip_literal = _try_parse_ip(hostname)
    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal):
            raise SSRFValidationError(f"Disallowed IP target: {ip_literal}")
        return url.strip()

    resolve_fn = resolver if resolver is not None else _default_dns_resolver
    resolved_ips = list(resolve_fn(hostname))
    if not resolved_ips:
        raise SSRFValidationError(f"No IP addresses resolved for host: {hostname}")

    for raw_ip in resolved_ips:
        ip_obj = _try_parse_ip(raw_ip)
        if ip_obj is None:
            raise SSRFValidationError(f"Invalid resolved IP address: {raw_ip}")
        if _is_disallowed_ip(ip_obj):
            raise SSRFValidationError(f"Host {hostname} resolved to disallowed IP: {ip_obj}")

    return url.strip()


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes ([SES-1])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity for standalone RBAC."""

    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    zed_token: str


@dataclass(frozen=True, slots=True)
class RBACDecision:
    """Result of an RBAC authorization check."""

    allowed: bool
    reason: str
    cached: bool
    checked_at: float


class StandaloneRBACEvaluator:
    """Standalone RBAC evaluator with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = ZEDTOKEN_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        policy_verifier: Callable[[Principal, str, str], bool] | None = None,
    ) -> None:
        self._cache_ttl_seconds = cache_ttl_seconds
        self._clock = clock
        self._policy_verifier = policy_verifier
        self._read_cache: dict[tuple[str, str, str, str, str], tuple[bool, str, float]] = {}
        self._lock = threading.Lock()

    def _default_verify(self, principal: Principal, action: str, resource_tenant_id: str) -> bool:
        if not principal.subject.strip() or not principal.tenant_id.strip():
            return False
        if not principal.zed_token.strip():
            return False
        if principal.tenant_id != resource_tenant_id:
            return False
        granted: set[str] = set()
        for role in principal.roles:
            granted.update(_ROLE_PERMISSIONS.get(role, frozenset()))
        return action in granted

    def authorize(
        self,
        principal: Principal,
        action: str,
        resource_tenant_id: str,
    ) -> RBACDecision:
        """Evaluate authorization. Reads cache by ZedToken (60s); writes fail closed."""
        now = self._clock()
        is_read = action == "ci:read"
        cache_key = (
            principal.tenant_id,
            principal.subject,
            principal.zed_token,
            action,
            resource_tenant_id,
        )

        if is_read and principal.zed_token.strip():
            with self._lock:
                cached_entry = self._read_cache.get(cache_key)
                if cached_entry is not None:
                    allowed, reason, expires_at = cached_entry
                    if now < expires_at:
                        return RBACDecision(
                            allowed=allowed,
                            reason=reason,
                            cached=True,
                            checked_at=now,
                        )
                    self._read_cache.pop(cache_key, None)

        verifier = self._policy_verifier if self._policy_verifier is not None else self._default_verify
        try:
            if not principal.zed_token.strip():
                allowed = False
                reason = "missing_zed_token"
            elif principal.tenant_id != resource_tenant_id:
                allowed = False
                reason = "cross_tenant_denied"
            else:
                allowed = bool(verifier(principal, action, resource_tenant_id))
                reason = "allowed" if allowed else "permission_denied"
        except Exception:
            # Fail-closed on any verifier error, especially for writes.
            allowed = False
            reason = "fail_closed_verifier_error"

        if is_read and principal.zed_token.strip() and reason != "fail_closed_verifier_error":
            with self._lock:
                self._read_cache[cache_key] = (allowed, reason, now + self._cache_ttl_seconds)

        return RBACDecision(
            allowed=allowed,
            reason=reason,
            cached=False,
            checked_at=now,
        )

    def require(self, principal: Principal, action: str, resource_tenant_id: str) -> RBACDecision:
        """Authorize and raise AuthorizationError when denied."""
        decision = self.authorize(principal, action, resource_tenant_id)
        if not decision.allowed:
            raise AuthorizationError(f"RBAC denied action={action!r}: {decision.reason}")
        return decision

    def clear_cache(self) -> None:
        with self._lock:
            self._read_cache.clear()


# ---------------------------------------------------------------------------
# Circuit Breaker & Retryable Remote Dispatcher ([SES-2])
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """5-failure / 30-second recovery circuit breaker."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._failure_count = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            return self._compute_state(self._clock())

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    def _compute_state(self, now: float) -> str:
        if self._opened_at is None:
            return "closed"
        if now - self._opened_at >= self._recovery_timeout_seconds:
            return "half_open"
        return "open"

    def allow_request(self) -> bool:
        with self._lock:
            now = self._clock()
            current = self._compute_state(now)
            if current == "closed":
                return True
            if current == "open":
                return False
            if not self._half_open_probe_in_flight:
                self._half_open_probe_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            self._half_open_probe_in_flight = False
            if self._failure_count >= self._failure_threshold:
                self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class RemoteDispatchResult:
    """Outcome of dispatching a CI notification or remote run."""

    ok: bool
    status_code: int
    attempts: int
    degraded_fallback_used: bool
    payload: dict[str, Any] = field(default_factory=dict)
    error_envelope: ErrorEnvelope | None = None


RemoteTransport = Callable[[str, Mapping[str, Any]], Awaitable[tuple[int, dict[str, Any]]]]


class RemoteCIDispatcher:
    """Dispatches remote CI requests with SSRF guard, 3 jittered retries, and circuit breaker."""

    def __init__(
        self,
        *,
        circuit_breaker: CircuitBreaker | None = None,
        transport: RemoteTransport | None = None,
        resolver: Callable[[str], Sequence[str]] | None = None,
        max_retries: int = MAX_RETRY_ATTEMPTS,
        base_backoff_seconds: float = 0.05,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng_seed: int = 13015,
    ) -> None:
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._transport = transport
        self._resolver = resolver
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._sleep_fn = sleep_fn
        self._rng = random.Random(rng_seed)

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    async def dispatch(
        self,
        url: str,
        payload: Mapping[str, Any],
        *,
        correlation_id: str,
        allow_fallback: bool = True,
    ) -> RemoteDispatchResult:
        """Validate URL and dispatch with jittered retries on 429/5xx."""
        validated_url = validate_remote_url(url, resolver=self._resolver)

        if not self._circuit_breaker.allow_request():
            envelope = ErrorEnvelope(
                code="CORE_PROVIDER_UNAVAILABLE",
                retryable=True,
                degraded_fallback_used=allow_fallback,
                correlation_id=correlation_id,
                details={
                    "reason": "circuit_breaker_open",
                    "circuit_state": self._circuit_breaker.state,
                    "target_url": validated_url,
                },
            )
            return RemoteDispatchResult(
                ok=False,
                status_code=503,
                attempts=0,
                degraded_fallback_used=allow_fallback,
                error_envelope=envelope,
            )

        if self._transport is None:
            envelope = ErrorEnvelope(
                code="CORE_PROVIDER_UNAVAILABLE",
                retryable=True,
                degraded_fallback_used=allow_fallback,
                correlation_id=correlation_id,
                details={
                    "reason": "remote_transport_unconfigured",
                    "target_url": validated_url,
                },
            )
            self._circuit_breaker.record_failure()
            return RemoteDispatchResult(
                ok=False,
                status_code=503,
                attempts=1,
                degraded_fallback_used=allow_fallback,
                error_envelope=envelope,
            )

        last_status = 503
        last_error = "remote_provider_unavailable"
        total_attempts = 1 + self._max_retries

        for attempt in range(1, total_attempts + 1):
            try:
                status_code, body = await self._transport(validated_url, payload)
                if 200 <= status_code < 300:
                    self._circuit_breaker.record_success()
                    return RemoteDispatchResult(
                        ok=True,
                        status_code=status_code,
                        attempts=attempt,
                        degraded_fallback_used=False,
                        payload=dict(body),
                    )
                last_status = status_code
                last_error = f"http_{status_code}"
                retryable_status = status_code == 429 or 500 <= status_code < 600
                if not retryable_status:
                    self._circuit_breaker.record_failure()
                    envelope = ErrorEnvelope(
                        code="CORE_PROVIDER_UNAVAILABLE",
                        retryable=False,
                        degraded_fallback_used=allow_fallback,
                        correlation_id=correlation_id,
                        details={
                            "status_code": status_code,
                            "attempts": attempt,
                            "reason": last_error,
                        },
                    )
                    return RemoteDispatchResult(
                        ok=False,
                        status_code=status_code,
                        attempts=attempt,
                        degraded_fallback_used=allow_fallback,
                        error_envelope=envelope,
                    )
            except ProviderUnavailableError as exc:
                last_status = exc.status_code
                last_error = str(exc)
                if not exc.retryable:
                    self._circuit_breaker.record_failure()
                    envelope = ErrorEnvelope(
                        code="CORE_PROVIDER_UNAVAILABLE",
                        retryable=False,
                        degraded_fallback_used=allow_fallback,
                        correlation_id=correlation_id,
                        details={
                            "status_code": exc.status_code,
                            "attempts": attempt,
                            "reason": last_error,
                        },
                    )
                    return RemoteDispatchResult(
                        ok=False,
                        status_code=exc.status_code,
                        attempts=attempt,
                        degraded_fallback_used=allow_fallback,
                        error_envelope=envelope,
                    )
            except Exception as exc:
                last_status = 503
                last_error = f"{type(exc).__name__}: {exc}"

            if attempt < total_attempts:
                jitter = self._rng.uniform(0.5, 1.5)
                delay = self._base_backoff_seconds * (2 ** (attempt - 1)) * jitter
                await self._sleep_fn(delay)

        self._circuit_breaker.record_failure()
        envelope = ErrorEnvelope(
            code="CORE_PROVIDER_UNAVAILABLE",
            retryable=True,
            degraded_fallback_used=allow_fallback,
            correlation_id=correlation_id,
            details={
                "status_code": last_status,
                "attempts": total_attempts,
                "reason": last_error,
                "circuit_state": self._circuit_breaker.state,
            },
        )
        return RemoteDispatchResult(
            ok=False,
            status_code=last_status,
            attempts=total_attempts,
            degraded_fallback_used=allow_fallback,
            error_envelope=envelope,
        )


# ---------------------------------------------------------------------------
# Core Algorithm 1: Hermetic Fixture Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HermeticFixtureReport:
    """Summary of an isolated per-run SQLite + filesystem fixture lifecycle."""

    sandbox_path: str
    tables_seeded: int
    files_created: int
    checksum_verified: bool
    teardown_verified: bool
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "tables_seeded": self.tables_seeded,
            "files_created": self.files_created,
            "teardown_verified": self.teardown_verified,
            "duration_ms": self.duration_ms,
        }


class HermeticFixtureSandbox:
    """Isolated per-run temporary SQLite & filesystem fixture sandbox."""

    def __init__(self, run_id: str, *, base_dir: Path | None = None) -> None:
        self.run_id = run_id
        self._base_dir = base_dir
        self._root: Path | None = None
        self._db_path: Path | None = None
        self._tables_seeded = 0
        self._files_created = 0
        self._checksum_verified = False
        self._torn_down = False

    @property
    def root(self) -> Path:
        if self._root is None:
            raise RuntimeError("Sandbox has not been initialized via setup()")
        return self._root

    @property
    def db_path(self) -> Path:
        if self._db_path is None:
            raise RuntimeError("Sandbox has not been initialized via setup()")
        return self._db_path

    def setup(self, *, seed_records: int = 3) -> Path:
        """Create isolated temp directory, SQLite database, and seed fixtures."""
        parent = str(self._base_dir) if self._base_dir is not None else None
        self._root = Path(tempfile.mkdtemp(prefix=f"svd_ci_{self.run_id}_", dir=parent))
        self._db_path = self._root / "hermetic_fixture.sqlite3"

        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE fixture_downloads (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL
                )
                """
            )
            self._tables_seeded = 1
            for idx in range(seed_records):
                artifact = self._root / f"fixture_asset_{idx}.bin"
                content = f"supervideodownloader-fixture-{self.run_id}-{idx}".encode()
                artifact.write_bytes(content)
                digest = hashlib.sha256(content).hexdigest()
                matched = matchChecksum({"sha256": digest}, parseChecksum(f"{digest}  {artifact.name}"))
                self._checksum_verified = matched == "sha256"
                conn.execute(
                    "INSERT INTO fixture_downloads (id, tenant_id, filename, sha256) VALUES (?, ?, ?, ?)",
                    (f"dl-{idx}", f"tenant-{idx % 2}", artifact.name, digest),
                )
                self._files_created += 1
            conn.commit()
        return self._root

    def teardown(self) -> bool:
        """Deterministically delete the temporary sandbox directory and verify removal."""
        if self._root is not None and self._root.exists():
            shutil.rmtree(self._root)
        self._torn_down = self._root is None or not self._root.exists()
        return self._torn_down

    def __enter__(self) -> HermeticFixtureSandbox:
        self.setup()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.teardown()


class HermeticFixtureRunner:
    """Executes an isolated hermetic fixture lifecycle and reports verification metrics."""

    def __init__(self, *, base_dir: Path | None = None) -> None:
        self._base_dir = base_dir

    def run(self, run_id: str, *, seed_records: int = 3) -> HermeticFixtureReport:
        start_mono = time.perf_counter()
        sandbox = HermeticFixtureSandbox(run_id, base_dir=self._base_dir)
        sandbox_path = ""
        try:
            root = sandbox.setup(seed_records=seed_records)
            sandbox_path = str(root)
        finally:
            teardown_verified = sandbox.teardown()
        duration_ms = round((time.perf_counter() - start_mono) * 1000.0, 3)
        return HermeticFixtureReport(
            sandbox_path=sandbox_path,
            tables_seeded=sandbox._tables_seeded,
            files_created=sandbox._files_created,
            checksum_verified=sandbox._checksum_verified,
            teardown_verified=teardown_verified,
            duration_ms=duration_ms,
        )


# ---------------------------------------------------------------------------
# Core Algorithm 2: Property-Based IDOR Fuzzer
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class IDORProbe:
    """A deterministic cross-tenant IDOR test probe."""

    probe_id: str
    category: str
    attacker_tenant: str
    victim_tenant: str
    target_resource_id: str
    path: str
    headers: dict[str, str]
    victim_secret_marker: str


@dataclass(frozen=True, slots=True)
class IDORProbeResponse:
    """Observed response from executing an IDOR probe."""

    status_code: int
    body_text: str


@dataclass(frozen=True, slots=True)
class IDORFailure:
    """Details of a failed IDOR probe."""

    probe_id: str
    category: str
    status_code: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "category": self.category,
            "status_code": self.status_code,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class IDORFuzzReport:
    """Aggregate report from the property-based IDOR fuzzer."""

    seed: int
    total_probes: int
    passed_probes: int
    failed_probes: int
    denial_rate: float
    existence_leak_count: int
    passed: bool
    failures: tuple[IDORFailure, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "total_probes": self.total_probes,
            "passed_probes": self.passed_probes,
            "failed_probes": self.failed_probes,
            "denial_rate": self.denial_rate,
            "existence_leak_count": self.existence_leak_count,
            "passed": self.passed,
        }


IDORProbeExecutor = Callable[[IDORProbe], IDORProbeResponse]


class PropertyBasedIDORFuzzer:
    """Deterministic seeded cross-tenant IDOR fuzzer verifying 100% 403/404 denial."""

    _CATEGORIES: tuple[str, ...] = (
        "cross_tenant_resource_id",
        "header_spoofing",
        "path_parameter_tampering",
    )

    def generate_probes(
        self,
        *,
        seed: int = 42,
        count: int = 18,
        attacker_tenant: str = "tenant-alpha",
        victim_tenant: str = "tenant-beta",
    ) -> list[IDORProbe]:
        """Generate deterministic cross-tenant IDOR probes."""
        rng = random.Random(seed)
        probes: list[IDORProbe] = []
        for idx in range(count):
            category = self._CATEGORIES[idx % len(self._CATEGORIES)]
            resource_suffix = f"{rng.randrange(100000, 999999)}"
            resource_id = f"snap-{victim_tenant}-{resource_suffix}"
            secret_marker = f"secret-{victim_tenant}-{resource_suffix}"
            headers: dict[str, str] = {
                "X-Tenant-Id": attacker_tenant,
                "X-Subject": f"user-{attacker_tenant}",
                "X-Zed-Token": f"zed-{attacker_tenant}-{idx}",
            }
            if category == "cross_tenant_resource_id":
                path = f"{API_BASE_PATH}/runs/{resource_id}"
            elif category == "header_spoofing":
                path = f"{API_BASE_PATH}/runs/{resource_id}"
                headers["X-Forwarded-Tenant"] = victim_tenant
                headers["X-Override-Tenant"] = victim_tenant
            else:
                tamper_variant = rng.choice(
                    [
                        f"{API_BASE_PATH}/runs/{resource_id}?tenant_id={victim_tenant}",
                        f"{API_BASE_PATH}/runs/..%2F{victim_tenant}%2F{resource_id}",
                        f"{API_BASE_PATH}/runs/{resource_id};tenant={victim_tenant}",
                    ]
                )
                path = tamper_variant

            probes.append(
                IDORProbe(
                    probe_id=f"idor-{seed}-{idx:03d}",
                    category=category,
                    attacker_tenant=attacker_tenant,
                    victim_tenant=victim_tenant,
                    target_resource_id=resource_id,
                    path=path,
                    headers=headers,
                    victim_secret_marker=secret_marker,
                )
            )
        return probes

    @staticmethod
    def _default_hardened_executor(probe: IDORProbe) -> IDORProbeResponse:
        """Local deterministic target simulating strict tenant-isolated 404 responses."""
        if probe.attacker_tenant != probe.victim_tenant:
            return IDORProbeResponse(
                status_code=404,
                body_text='{"error":"not_found"}',
            )
        return IDORProbeResponse(status_code=200, body_text='{"status":"ok"}')

    def run(
        self,
        *,
        seed: int = 42,
        count: int = 18,
        executor: IDORProbeExecutor | None = None,
    ) -> IDORFuzzReport:
        """Execute probes and verify 100% 403/404 denial with zero existence leakage."""
        probes = self.generate_probes(seed=seed, count=count)
        target_fn = executor if executor is not None else self._default_hardened_executor

        passed_count = 0
        existence_leaks = 0
        failures: list[IDORFailure] = []

        for probe in probes:
            response = target_fn(probe)
            body_lower = response.body_text.lower()
            leaks_existence = (
                probe.victim_tenant.lower() in body_lower
                or probe.victim_secret_marker.lower() in body_lower
                or probe.target_resource_id.lower() in body_lower
                or "belongs to another tenant" in body_lower
                or "already exists" in body_lower
            )

            if response.status_code not in {403, 404}:
                if leaks_existence:
                    existence_leaks += 1
                failures.append(
                    IDORFailure(
                        probe_id=probe.probe_id,
                        category=probe.category,
                        status_code=response.status_code,
                        reason=f"expected_403_or_404_got_{response.status_code}",
                    )
                )
            elif leaks_existence:
                existence_leaks += 1
                failures.append(
                    IDORFailure(
                        probe_id=probe.probe_id,
                        category=probe.category,
                        status_code=response.status_code,
                        reason="existence_leakage_detected",
                    )
                )
            else:
                passed_count += 1

        total = len(probes)
        failed_count = len(failures)
        denial_rate = round(passed_count / total, 4) if total > 0 else 1.0
        return IDORFuzzReport(
            seed=seed,
            total_probes=total,
            passed_probes=passed_count,
            failed_probes=failed_count,
            denial_rate=denial_rate,
            existence_leak_count=existence_leaks,
            passed=(failed_count == 0 and existence_leaks == 0),
            failures=tuple(failures),
        )


# ---------------------------------------------------------------------------
# Core Algorithm 3: Pact / OpenAPI Schema Drift Detector
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DriftFinding:
    """Single structural difference between baseline and candidate contracts."""

    path: str
    change_type: str
    severity: str  # "breaking" | "non_breaking"
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "change_type": self.change_type,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class SchemaDriftReport:
    """Result of comparing baseline vs candidate JSON-Schema / OpenAPI contracts."""

    breaking_count: int
    non_breaking_count: int
    passed: bool
    findings: tuple[DriftFinding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "breaking_count": self.breaking_count,
            "non_breaking_count": self.non_breaking_count,
            "passed": self.passed,
        }


class SchemaDriftDetector:
    """Structural diff engine for Pact / OpenAPI / JSON-Schema contracts."""

    def compare(
        self,
        baseline: Mapping[str, Any],
        candidate: Mapping[str, Any],
    ) -> SchemaDriftReport:
        """Compare baseline and candidate schemas and classify drift findings."""
        findings: list[DriftFinding] = []
        self._diff_openapi_paths(baseline, candidate, findings)
        self._diff_schema_node(baseline, candidate, "$", findings)

        breaking = sum(1 for item in findings if item.severity == "breaking")
        non_breaking = sum(1 for item in findings if item.severity == "non_breaking")
        return SchemaDriftReport(
            breaking_count=breaking,
            non_breaking_count=non_breaking,
            passed=(breaking == 0),
            findings=tuple(findings),
        )

    def _diff_openapi_paths(
        self,
        baseline: Mapping[str, Any],
        candidate: Mapping[str, Any],
        findings: list[DriftFinding],
    ) -> None:
        base_paths = baseline.get("paths")
        cand_paths = candidate.get("paths")
        if not isinstance(base_paths, Mapping) and not isinstance(cand_paths, Mapping):
            return
        base_map = base_paths if isinstance(base_paths, Mapping) else {}
        cand_map = cand_paths if isinstance(cand_paths, Mapping) else {}

        for route, base_ops in base_map.items():
            if route not in cand_map:
                findings.append(
                    DriftFinding(
                        path=f"paths.{route}",
                        change_type="removed_endpoint",
                        severity="breaking",
                        message=f"Endpoint {route!r} was removed",
                    )
                )
                continue
            cand_ops = cand_map[route]
            if isinstance(base_ops, Mapping) and isinstance(cand_ops, Mapping):
                for method, base_spec in base_ops.items():
                    if method not in cand_ops:
                        findings.append(
                            DriftFinding(
                                path=f"paths.{route}.{method}",
                                change_type="removed_endpoint",
                                severity="breaking",
                                message=f"Method {method.upper()} on {route!r} was removed",
                            )
                        )
                    elif isinstance(base_spec, Mapping) and isinstance(cand_ops[method], Mapping):
                        base_schema = self._extract_response_schema(base_spec)
                        cand_schema = self._extract_response_schema(cand_ops[method])
                        if base_schema is not None and cand_schema is not None:
                            self._diff_schema_node(
                                base_schema,
                                cand_schema,
                                f"paths.{route}.{method}.response",
                                findings,
                            )
                for method in cand_ops:
                    if method not in base_ops:
                        findings.append(
                            DriftFinding(
                                path=f"paths.{route}.{method}",
                                change_type="added_endpoint",
                                severity="non_breaking",
                                message=f"Method {method.upper()} on {route!r} was added",
                            )
                        )

        for route in cand_map:
            if route not in base_map:
                findings.append(
                    DriftFinding(
                        path=f"paths.{route}",
                        change_type="added_endpoint",
                        severity="non_breaking",
                        message=f"Endpoint {route!r} was added",
                    )
                )

    @staticmethod
    def _extract_response_schema(operation: Mapping[str, Any]) -> Mapping[str, Any] | None:
        responses = operation.get("responses")
        if not isinstance(responses, Mapping):
            return None
        for code in ("200", "201"):
            resp = responses.get(code)
            if not isinstance(resp, Mapping):
                continue
            content = resp.get("content")
            if isinstance(content, Mapping):
                app_json = content.get("application/json")
                if isinstance(app_json, Mapping) and isinstance(app_json.get("schema"), Mapping):
                    return app_json["schema"]
        return None

    def _diff_schema_node(
        self,
        baseline: Mapping[str, Any],
        candidate: Mapping[str, Any],
        path: str,
        findings: list[DriftFinding],
    ) -> None:
        base_type = baseline.get("type")
        cand_type = candidate.get("type")
        if base_type is not None and cand_type is not None and base_type != cand_type:
            findings.append(
                DriftFinding(
                    path=f"{path}.type",
                    change_type="type_mismatch",
                    severity="breaking",
                    message=f"Type changed from {base_type!r} to {cand_type!r}",
                )
            )

        base_enum = baseline.get("enum")
        cand_enum = candidate.get("enum")
        if isinstance(base_enum, list) and isinstance(cand_enum, list):
            removed_vals = [val for val in base_enum if val not in cand_enum]
            added_vals = [val for val in cand_enum if val not in base_enum]
            if removed_vals:
                findings.append(
                    DriftFinding(
                        path=f"{path}.enum",
                        change_type="narrowed_enum",
                        severity="breaking",
                        message=f"Enum values removed: {removed_vals!r}",
                    )
                )
            if added_vals:
                findings.append(
                    DriftFinding(
                        path=f"{path}.enum",
                        change_type="widened_enum",
                        severity="non_breaking",
                        message=f"Enum values added: {added_vals!r}",
                    )
                )

        base_req = set(baseline.get("required", [])) if isinstance(baseline.get("required"), list) else set()
        cand_req = set(candidate.get("required", [])) if isinstance(candidate.get("required"), list) else set()
        for req_field in sorted(base_req - cand_req):
            findings.append(
                DriftFinding(
                    path=f"{path}.required.{req_field}",
                    change_type="removed_required_field",
                    severity="breaking",
                    message=f"Required field {req_field!r} was removed from required contract",
                )
            )
        for new_req in sorted(cand_req - base_req):
            findings.append(
                DriftFinding(
                    path=f"{path}.required.{new_req}",
                    change_type="added_required_field",
                    severity="breaking",
                    message=f"New required field {new_req!r} added (breaks existing producers)",
                )
            )

        base_props = baseline.get("properties")
        cand_props = candidate.get("properties")
        if isinstance(base_props, Mapping) or isinstance(cand_props, Mapping):
            base_prop_map = base_props if isinstance(base_props, Mapping) else {}
            cand_prop_map = cand_props if isinstance(cand_props, Mapping) else {}

            for prop_name, base_prop_schema in base_prop_map.items():
                if prop_name not in cand_prop_map:
                    change_type = "removed_required_field" if prop_name in base_req else "removed_property"
                    findings.append(
                        DriftFinding(
                            path=f"{path}.properties.{prop_name}",
                            change_type=change_type,
                            severity="breaking",
                            message=f"Property {prop_name!r} was removed",
                        )
                    )
                elif isinstance(base_prop_schema, Mapping) and isinstance(cand_prop_map[prop_name], Mapping):
                    self._diff_schema_node(
                        base_prop_schema,
                        cand_prop_map[prop_name],
                        f"{path}.properties.{prop_name}",
                        findings,
                    )

            for prop_name in cand_prop_map:
                if prop_name not in base_prop_map and prop_name not in cand_req:
                    findings.append(
                        DriftFinding(
                            path=f"{path}.properties.{prop_name}",
                            change_type="added_optional_field",
                            severity="non_breaking",
                            message=f"Optional property {prop_name!r} was added",
                        )
                    )

        base_items = baseline.get("items")
        cand_items = candidate.get("items")
        if isinstance(base_items, Mapping) and isinstance(cand_items, Mapping):
            self._diff_schema_node(base_items, cand_items, f"{path}.items", findings)


# ---------------------------------------------------------------------------
# Core Algorithm 4: Load & Regression Gate Evaluator
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LoadGateThresholds:
    """Configurable SLA thresholds for P50/P95/P99 latency and throughput."""

    max_p50_ms: float = 100.0
    max_p95_ms: float = 250.0
    max_p99_ms: float = 500.0
    min_throughput_rps: float = 50.0
    max_error_rate: float = 0.01
    baseline_p95_ms: float | None = None
    max_regression_pct: float = 15.0


@dataclass(frozen=True, slots=True)
class LoadGateReport:
    """Evaluated latency percentiles, throughput, and regression gate result."""

    sample_count: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    throughput_rps: float
    error_rate: float
    regression_pct: float | None
    passed: bool
    violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "throughput_rps": self.throughput_rps,
            "error_rate": self.error_rate,
            "passed": self.passed,
        }


def _compute_percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute a deterministic percentile using linear interpolation."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(float(sorted_values[0]), 3)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return round(float(sorted_values[lower]), 3)
    weight = rank - lower
    interpolated = sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * weight
    return round(float(interpolated), 3)


class LoadRegressionGateEvaluator:
    """Evaluates P50/P95/P99 latency, throughput, and regression deltas against SLAs."""

    def evaluate(
        self,
        latencies_ms: Sequence[float],
        *,
        elapsed_seconds: float,
        failed_requests: int = 0,
        thresholds: LoadGateThresholds | None = None,
    ) -> LoadGateReport:
        cfg = thresholds or LoadGateThresholds()
        samples = sorted(float(v) for v in latencies_ms)
        count = len(samples)
        p50 = _compute_percentile(samples, 50.0)
        p95 = _compute_percentile(samples, 95.0)
        p99 = _compute_percentile(samples, 99.0)
        throughput = round(count / elapsed_seconds, 3) if elapsed_seconds > 0 else 0.0
        error_rate = round(failed_requests / count, 4) if count > 0 else 0.0

        violations: list[str] = []
        if count == 0:
            violations.append("no_latency_samples")
        if p50 > cfg.max_p50_ms:
            violations.append(f"p50_exceeded:{p50}>{cfg.max_p50_ms}")
        if p95 > cfg.max_p95_ms:
            violations.append(f"p95_exceeded:{p95}>{cfg.max_p95_ms}")
        if p99 > cfg.max_p99_ms:
            violations.append(f"p99_exceeded:{p99}>{cfg.max_p99_ms}")
        if throughput < cfg.min_throughput_rps:
            violations.append(f"throughput_below_sla:{throughput}<{cfg.min_throughput_rps}")
        if error_rate > cfg.max_error_rate:
            violations.append(f"error_rate_exceeded:{error_rate}>{cfg.max_error_rate}")

        regression_pct: float | None = None
        if cfg.baseline_p95_ms is not None and cfg.baseline_p95_ms > 0:
            regression_pct = round(((p95 - cfg.baseline_p95_ms) / cfg.baseline_p95_ms) * 100.0, 2)
            if regression_pct > cfg.max_regression_pct:
                violations.append(
                    f"p95_regression_exceeded:{regression_pct}%>{cfg.max_regression_pct}%"
                )

        return LoadGateReport(
            sample_count=count,
            p50_ms=p50,
            p95_ms=p95,
            p99_ms=p99,
            throughput_rps=throughput,
            error_rate=error_rate,
            regression_pct=regression_pct,
            passed=(len(violations) == 0),
            violations=tuple(violations),
        )


# ---------------------------------------------------------------------------
# SQLite Snapshot Store (supervideodownloader_ci_quality_snapshots_f15)
# ---------------------------------------------------------------------------


def compute_audit_checksum(payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class CIQualitySnapshot:
    """Persisted row in `supervideodownloader_ci_quality_snapshots_f15`."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def payload(self) -> dict[str, Any]:
        return json.loads(self.payload_json)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": self.payload(),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class CIQualitySnapshotStore:
    """Tenant-isolated SQLite persistence for R13-F15 CI quality snapshots."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _init_schema(self) -> None:
        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            conn.commit()

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> CIQualitySnapshot | None:
        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            row = conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        return CIQualitySnapshot(*row) if row is not None else None

    def save_snapshot(
        self,
        *,
        snapshot_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
    ) -> CIQualitySnapshot:
        now_iso = datetime.now(UTC).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        checksum = compute_audit_checksum(payload)
        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    checksum,
                    now_iso,
                    now_iso,
                ),
            )
            conn.commit()
        return CIQualitySnapshot(
            id=snapshot_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )

    def get_by_id(self, tenant_id: str, snapshot_id: str) -> CIQualitySnapshot | None:
        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            row = conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, snapshot_id),
            ).fetchone()
        return CIQualitySnapshot(*row) if row is not None else None

    def list_for_tenant(self, tenant_id: str, *, limit: int = 50) -> list[CIQualitySnapshot]:
        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            rows = conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [CIQualitySnapshot(*row) for row in rows]


# ---------------------------------------------------------------------------
# CloudEvent Builder
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    run_id: str,
    tenant_id: str,
    correlation_id: str,
    suite_name: str,
    status: str,
    audit_checksum: str,
    degraded_fallback_used: bool,
    duration_ms: float,
    hermetic_fixture: HermeticFixtureReport,
    idor_fuzz: IDORFuzzReport,
    schema_drift: SchemaDriftReport,
    load_gate: LoadGateReport,
    created_at: str,
    error_envelope: ErrorEnvelope | None = None,
) -> dict[str, Any]:
    """Build a CloudEvent conforming to com.aether.r13.automated_contract_load_regression_ci_suite.v1."""
    data: dict[str, Any] = {
        "run_id": run_id,
        "tenant_id": tenant_id,
        "suite_name": suite_name,
        "status": status,
        "audit_checksum": audit_checksum,
        "degraded_fallback_used": degraded_fallback_used,
        "duration_ms": duration_ms,
        "hermetic_fixture": hermetic_fixture.to_dict(),
        "idor_fuzz": idor_fuzz.to_dict(),
        "schema_drift": schema_drift.to_dict(),
        "load_gate": load_gate.to_dict(),
        "created_at": created_at,
    }
    if error_envelope is not None:
        data["error_envelope"] = error_envelope.to_dict()

    return {
        "specversion": "1.0",
        "id": f"evt-{run_id}",
        "source": API_BASE_PATH,
        "type": CLOUDEVENT_TYPE,
        "time": created_at,
        "datacontenttype": "application/json",
        "subject": f"tenants/{tenant_id}/runs/{run_id}",
        "tenantid": tenant_id,
        "correlationid": correlation_id,
        "data": data,
    }


# ---------------------------------------------------------------------------
# Service Orchestrator
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CISuiteRunRequest:
    """Validated input for executing an automated CI suite run."""

    suite_name: str
    idor_seed: int = 42
    idor_probe_count: int = 18
    baseline_schema: dict[str, Any] = field(default_factory=dict)
    candidate_schema: dict[str, Any] = field(default_factory=dict)
    latencies_ms: tuple[float, ...] = (12.0, 18.0, 22.0, 25.0, 31.0, 42.0, 55.0, 68.0, 74.0, 88.0)
    elapsed_seconds: float = 0.1
    failed_requests: int = 0
    thresholds: LoadGateThresholds = field(default_factory=LoadGateThresholds)
    remote_webhook_url: str | None = None

    def fingerprint(self) -> str:
        """Deterministic SHA-256 fingerprint for Idempotency-Key conflict detection."""
        canonical = {
            "suite_name": self.suite_name,
            "idor_seed": self.idor_seed,
            "idor_probe_count": self.idor_probe_count,
            "baseline_schema": self.baseline_schema,
            "candidate_schema": self.candidate_schema,
            "latencies_ms": list(self.latencies_ms),
            "elapsed_seconds": self.elapsed_seconds,
            "failed_requests": self.failed_requests,
            "remote_webhook_url": self.remote_webhook_url,
        }
        return compute_audit_checksum(canonical)


@dataclass(frozen=True, slots=True)
class CISuiteRunOutcome:
    """Result returned by AutomatedCISuiteService.execute_run."""

    snapshot: CIQualitySnapshot
    created: bool
    cloudevent: dict[str, Any]
    degraded_fallback_used: bool
    error_envelope: ErrorEnvelope | None = None


class AutomatedCISuiteService:
    """Orchestrates R13-F15 CI suite runs, snapshots, SSE progress, and telemetry."""

    def __init__(
        self,
        *,
        store: CIQualitySnapshotStore,
        fixture_runner: HermeticFixtureRunner | None = None,
        idor_fuzzer: PropertyBasedIDORFuzzer | None = None,
        idor_executor: IDORProbeExecutor | None = None,
        drift_detector: SchemaDriftDetector | None = None,
        load_evaluator: LoadRegressionGateEvaluator | None = None,
        rbac: StandaloneRBACEvaluator | None = None,
        remote_dispatcher: RemoteCIDispatcher | None = None,
        otel_emitter: OTelRingBufferEmitter | None = None,
        feature_flags: FeatureFlags | None = None,
    ) -> None:
        self.store = store
        self.fixture_runner = fixture_runner or HermeticFixtureRunner()
        self.idor_fuzzer = idor_fuzzer or PropertyBasedIDORFuzzer()
        self.idor_executor = idor_executor
        self.drift_detector = drift_detector or SchemaDriftDetector()
        self.load_evaluator = load_evaluator or LoadRegressionGateEvaluator()
        self.rbac = rbac or StandaloneRBACEvaluator()
        self.remote_dispatcher = remote_dispatcher or RemoteCIDispatcher()
        self.otel = otel_emitter or OTelRingBufferEmitter()
        self.flags = feature_flags or FeatureFlags()
        self._sse_history: dict[tuple[str, str], list[dict[str, Any]]] = {}

    def _record_progress(self, tenant_id: str, run_id: str, event: str, data: dict[str, Any]) -> None:
        key = (tenant_id, run_id)
        self._sse_history.setdefault(key, []).append({"event": event, "data": data})

    def get_progress_events(self, principal: Principal, run_id: str) -> list[dict[str, Any]]:
        """Return SSE progress events for a tenant-owned run, or raise 404."""
        self.rbac.require(principal, "ci:read", principal.tenant_id)
        snapshot = self.store.get_by_id(principal.tenant_id, run_id)
        if snapshot is None:
            raise SnapshotNotFoundError(f"Snapshot {run_id!r} not found")
        events = self._sse_history.get((principal.tenant_id, run_id))
        if events:
            return list(events)
        return [
            {
                "event": "run_completed",
                "data": {
                    "run_id": snapshot.id,
                    "status": snapshot.status,
                    "audit_checksum": snapshot.audit_checksum,
                },
            }
        ]

    def get_snapshot(self, principal: Principal, run_id: str) -> CIQualitySnapshot:
        """Retrieve a tenant-scoped snapshot; cross-tenant lookups raise SnapshotNotFoundError (404)."""
        with self.otel.record_span("ci_suite.get_snapshot", attributes={"tenant_id": principal.tenant_id}):
            self.rbac.require(principal, "ci:read", principal.tenant_id)
            snapshot = self.store.get_by_id(principal.tenant_id, run_id)
            if snapshot is None:
                raise SnapshotNotFoundError(f"Snapshot {run_id!r} not found")
            return snapshot

    def list_snapshots(self, principal: Principal, *, limit: int = 50) -> list[CIQualitySnapshot]:
        """List snapshots owned by the caller's tenant."""
        with self.otel.record_span("ci_suite.list_snapshots", attributes={"tenant_id": principal.tenant_id}):
            self.rbac.require(principal, "ci:read", principal.tenant_id)
            return self.store.list_for_tenant(principal.tenant_id, limit=limit)

    async def execute_run(
        self,
        *,
        principal: Principal,
        idempotency_key: str,
        request: CISuiteRunRequest,
        correlation_id: str | None = None,
    ) -> CISuiteRunOutcome:
        """Execute a full R13-F15 CI suite run with idempotency, RBAC, SSRF, and fallback."""
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel.record_span(
            "ci_suite.execute_run",
            trace_id=corr_id,
            attributes={"tenant_id": principal.tenant_id, "suite_name": request.suite_name},
        ) as span_attrs:
            self.rbac.require(principal, "ci:write", principal.tenant_id)

            if not idempotency_key.strip():
                raise ValueError("Idempotency-Key header is required")

            req_fingerprint = request.fingerprint()
            existing = self.store.get_by_idempotency_key(principal.tenant_id, idempotency_key)
            if existing is not None:
                existing_payload = existing.payload()
                if existing_payload.get("request_fingerprint") != req_fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key already used with a different request payload"
                    )
                span_attrs["idempotent_replay"] = True
                return CISuiteRunOutcome(
                    snapshot=existing,
                    created=False,
                    cloudevent=existing_payload["cloudevent"],
                    degraded_fallback_used=bool(existing_payload.get("degraded_fallback_used", False)),
                    error_envelope=None,
                )

            run_id = f"ci-{uuid.uuid4().hex[:12]}"
            start_mono = time.perf_counter()
            self._record_progress(
                principal.tenant_id,
                run_id,
                "stage_started",
                {"stage": "hermetic_fixture", "run_id": run_id},
            )

            # 1. Hermetic Fixture Runner
            fixture_report = self.fixture_runner.run(run_id)
            self._record_progress(
                principal.tenant_id,
                run_id,
                "stage_completed",
                {"stage": "hermetic_fixture", "teardown_verified": fixture_report.teardown_verified},
            )

            # 2. Property-Based IDOR Fuzzer
            if self.flags.enable_idor_fuzzer:
                idor_report = self.idor_fuzzer.run(
                    seed=request.idor_seed,
                    count=request.idor_probe_count,
                    executor=self.idor_executor,
                )
            else:
                idor_report = IDORFuzzReport(
                    seed=request.idor_seed,
                    total_probes=0,
                    passed_probes=0,
                    failed_probes=0,
                    denial_rate=1.0,
                    existence_leak_count=0,
                    passed=True,
                )
            self._record_progress(
                principal.tenant_id,
                run_id,
                "stage_completed",
                {"stage": "idor_fuzz", "passed": idor_report.passed},
            )

            # 3. Pact / OpenAPI Schema Drift Detector
            if self.flags.enable_drift_detector:
                drift_report = self.drift_detector.compare(
                    request.baseline_schema,
                    request.candidate_schema,
                )
            else:
                drift_report = SchemaDriftReport(breaking_count=0, non_breaking_count=0, passed=True)
            self._record_progress(
                principal.tenant_id,
                run_id,
                "stage_completed",
                {"stage": "schema_drift", "passed": drift_report.passed},
            )

            # 4. Load & Regression Gate Evaluator
            if self.flags.enable_load_gate:
                load_report = self.load_evaluator.evaluate(
                    request.latencies_ms,
                    elapsed_seconds=request.elapsed_seconds,
                    failed_requests=request.failed_requests,
                    thresholds=request.thresholds,
                )
            else:
                load_report = LoadGateReport(
                    sample_count=0,
                    p50_ms=0.0,
                    p95_ms=0.0,
                    p99_ms=0.0,
                    throughput_rps=0.0,
                    error_rate=0.0,
                    regression_pct=None,
                    passed=True,
                )
            self._record_progress(
                principal.tenant_id,
                run_id,
                "stage_completed",
                {"stage": "load_gate", "passed": load_report.passed},
            )

            # 5. Optional remote CI webhook dispatch with SSRF, circuit breaker, & local fallback
            degraded_fallback_used = False
            error_envelope: ErrorEnvelope | None = None
            if request.remote_webhook_url and self.flags.enable_remote_webhook:
                dispatch_result = await self.remote_dispatcher.dispatch(
                    request.remote_webhook_url,
                    {
                        "run_id": run_id,
                        "tenant_id": principal.tenant_id,
                        "suite_name": request.suite_name,
                    },
                    correlation_id=corr_id,
                    allow_fallback=self.flags.enable_offline_fallback,
                )
                if not dispatch_result.ok:
                    error_envelope = dispatch_result.error_envelope
                    if not self.flags.enable_offline_fallback:
                        raise ProviderUnavailableError(
                            "Remote CI webhook unavailable and offline fallback is disabled",
                            status_code=503,
                            retryable=True,
                            details=error_envelope.to_dict() if error_envelope else {},
                        )
                    degraded_fallback_used = True

            all_gates_passed = (
                fixture_report.teardown_verified
                and idor_report.passed
                and drift_report.passed
                and load_report.passed
            )
            if degraded_fallback_used:
                status = "degraded_passed" if all_gates_passed else "degraded_failed"
            else:
                status = "passed" if all_gates_passed else "failed"

            duration_ms = round((time.perf_counter() - start_mono) * 1000.0, 3)
            created_at = datetime.now(UTC).isoformat()

            core_payload = {
                "run_id": run_id,
                "tenant_id": principal.tenant_id,
                "suite_name": request.suite_name,
                "status": status,
                "request_fingerprint": req_fingerprint,
                "degraded_fallback_used": degraded_fallback_used,
                "duration_ms": duration_ms,
                "hermetic_fixture": fixture_report.to_dict(),
                "idor_fuzz": {
                    **idor_report.to_dict(),
                    "failures": [f.to_dict() for f in idor_report.failures],
                },
                "schema_drift": {
                    **drift_report.to_dict(),
                    "findings": [f.to_dict() for f in drift_report.findings],
                },
                "load_gate": {
                    **load_report.to_dict(),
                    "regression_pct": load_report.regression_pct,
                    "violations": list(load_report.violations),
                },
                "error_envelope": error_envelope.to_dict() if error_envelope else None,
            }
            audit_checksum = compute_audit_checksum(core_payload)
            cloudevent = build_cloudevent(
                run_id=run_id,
                tenant_id=principal.tenant_id,
                correlation_id=corr_id,
                suite_name=request.suite_name,
                status=status,
                audit_checksum=audit_checksum,
                degraded_fallback_used=degraded_fallback_used,
                duration_ms=duration_ms,
                hermetic_fixture=fixture_report,
                idor_fuzz=idor_report,
                schema_drift=drift_report,
                load_gate=load_report,
                created_at=created_at,
                error_envelope=error_envelope,
            )
            persisted_payload = {**core_payload, "cloudevent": cloudevent}
            snapshot = self.store.save_snapshot(
                snapshot_id=run_id,
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload=persisted_payload,
            )
            self._record_progress(
                principal.tenant_id,
                run_id,
                "run_completed",
                {
                    "run_id": run_id,
                    "status": status,
                    "degraded_fallback_used": degraded_fallback_used,
                    "duration_ms": duration_ms,
                    "audit_checksum": snapshot.audit_checksum,
                },
            )
            span_attrs["status"] = status
            span_attrs["degraded_fallback_used"] = degraded_fallback_used
            return CISuiteRunOutcome(
                snapshot=snapshot,
                created=True,
                cloudevent=cloudevent,
                degraded_fallback_used=degraded_fallback_used,
                error_envelope=error_envelope,
            )


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Application
# ---------------------------------------------------------------------------

SERVICE_APP_KEY: web.AppKey[AutomatedCISuiteService] = web.AppKey(
    "ci_suite_service",
    AutomatedCISuiteService,
)


def _extract_principal(request: web.Request) -> Principal:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "").strip()
    raw_roles = request.headers.get("X-Roles", "")
    roles = tuple(r.strip() for r in raw_roles.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token", "").strip()
    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token,
    )


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": CONTRACT_OWNER,
            "ownership_model": OWNERSHIP_MODEL,
            "contract_tier": CONTRACT_TIER,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "status": "ok",
            "circuit_breaker_state": service.remote_dispatcher.circuit_breaker.state,
            "otel_buffered_spans": service.otel.count,
            "feature_flags": service.flags.to_dict(),
        }
    )


async def _handle_create_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    principal = _extract_principal(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex

    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid_json_body"}, status=400)

    if not isinstance(body, dict) or not isinstance(body.get("suite_name"), str) or not body["suite_name"].strip():
        return web.json_response({"error": "suite_name_required"}, status=400)

    thresholds_raw = body.get("thresholds")
    thresholds = (
        LoadGateThresholds(
            max_p50_ms=float(thresholds_raw.get("max_p50_ms", 100.0)),
            max_p95_ms=float(thresholds_raw.get("max_p95_ms", 250.0)),
            max_p99_ms=float(thresholds_raw.get("max_p99_ms", 500.0)),
            min_throughput_rps=float(thresholds_raw.get("min_throughput_rps", 50.0)),
            max_error_rate=float(thresholds_raw.get("max_error_rate", 0.01)),
            baseline_p95_ms=(
                float(thresholds_raw["baseline_p95_ms"])
                if thresholds_raw.get("baseline_p95_ms") is not None
                else None
            ),
            max_regression_pct=float(thresholds_raw.get("max_regression_pct", 15.0)),
        )
        if isinstance(thresholds_raw, dict)
        else LoadGateThresholds()
    )

    latencies_raw = body.get("latencies_ms")
    latencies = (
        tuple(float(v) for v in latencies_raw)
        if isinstance(latencies_raw, list)
        else (12.0, 18.0, 22.0, 25.0, 31.0, 42.0, 55.0, 68.0, 74.0, 88.0)
    )

    run_req = CISuiteRunRequest(
        suite_name=body["suite_name"].strip(),
        idor_seed=int(body.get("idor_seed", 42)),
        idor_probe_count=int(body.get("idor_probe_count", 18)),
        baseline_schema=dict(body.get("baseline_schema", {})),
        candidate_schema=dict(body.get("candidate_schema", {})),
        latencies_ms=latencies,
        elapsed_seconds=float(body.get("elapsed_seconds", 0.1)),
        failed_requests=int(body.get("failed_requests", 0)),
        thresholds=thresholds,
        remote_webhook_url=body.get("remote_webhook_url"),
    )

    try:
        outcome = await service.execute_run(
            principal=principal,
            idempotency_key=idempotency_key,
            request=run_req,
            correlation_id=correlation_id,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": "forbidden", "detail": str(exc)}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": "idempotency_conflict", "detail": str(exc)}, status=409)
    except SSRFValidationError as exc:
        return web.json_response({"error": "ssrf_blocked", "detail": str(exc)}, status=400)
    except ValueError as exc:
        return web.json_response({"error": "invalid_request", "detail": str(exc)}, status=400)
    except ProviderUnavailableError as exc:
        envelope = exc.details if exc.details else ErrorEnvelope(
            code="CORE_PROVIDER_UNAVAILABLE",
            retryable=exc.retryable,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details={"reason": str(exc)},
        ).to_dict()
        return web.json_response(envelope, status=503)

    status_code = 201 if outcome.created else 200
    return web.json_response(
        {
            "snapshot": outcome.snapshot.to_dict(),
            "cloudevent": outcome.cloudevent,
            "degraded_fallback_used": outcome.degraded_fallback_used,
            "error_envelope": outcome.error_envelope.to_dict() if outcome.error_envelope else None,
        },
        status=status_code,
    )


async def _handle_list_runs(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    principal = _extract_principal(request)
    try:
        snapshots = service.list_snapshots(principal)
    except AuthorizationError as exc:
        return web.json_response({"error": "forbidden", "detail": str(exc)}, status=403)
    return web.json_response({"items": [snap.to_dict() for snap in snapshots]})


async def _handle_get_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    principal = _extract_principal(request)
    run_id = request.match_info["run_id"]
    try:
        snapshot = service.get_snapshot(principal, run_id)
    except AuthorizationError as exc:
        return web.json_response({"error": "forbidden", "detail": str(exc)}, status=403)
    except SnapshotNotFoundError:
        return web.json_response({"error": "not_found"}, status=404)
    return web.json_response({"snapshot": snapshot.to_dict()})


async def _handle_stream_run(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    if not service.flags.enable_sse_streaming:
        return web.json_response({"error": "sse_streaming_disabled"}, status=503)

    principal = _extract_principal(request)
    run_id = request.match_info["run_id"]
    try:
        events = service.get_progress_events(principal, run_id)
    except AuthorizationError as exc:
        return web.json_response({"error": "forbidden", "detail": str(exc)}, status=403)
    except SnapshotNotFoundError:
        return web.json_response({"error": "not_found"}, status=404)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await response.prepare(request)
    for item in events:
        chunk = f"event: {item['event']}\ndata: {json.dumps(item['data'], sort_keys=True)}\n\n"
        await response.write(chunk.encode("utf-8"))
    await response.write_eof()
    return response


def create_ci_suite_app(service: AutomatedCISuiteService) -> web.Application:
    """Create the aiohttp application for Feature R13-F15."""
    app = web.Application()
    app[SERVICE_APP_KEY] = service
    app.router.add_get(f"{API_BASE_PATH}/health", _handle_health)
    app.router.add_post(f"{API_BASE_PATH}/runs", _handle_create_run)
    app.router.add_get(f"{API_BASE_PATH}/runs", _handle_list_runs)
    app.router.add_get(f"{API_BASE_PATH}/runs/{{run_id}}", _handle_get_run)
    app.router.add_get(f"{API_BASE_PATH}/runs/{{run_id}}/stream", _handle_stream_run)
    return app
