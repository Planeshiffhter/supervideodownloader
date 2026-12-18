"""R13-F21: Edge Caching, Streaming & Latency Optimization Adapter.

CANONICAL-OWNER: R13 (supervideodownloader)
Contract: Core-Unique (internal.core.v1, [SES-5])
CloudEvent: com.aether.r13.edge_caching_streaming_latency_optimization.v1
Endpoint: /api/v2/supervideodownloader/edge-caching-streaming-latency-optimization
SQLite Entity: supervideodownloader_perf_benchmark_runs_f21
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import random
import re
import sqlite3
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout, web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Canonical Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F21"
FEATURE_OWNER = "R13"
CONTRACT_TIER = "Core-Unique"
CONTRACT_VERSION = "internal.core.v1"
CLOUDEVENT_SPECVERSION = "1.0"
CLOUDEVENT_TYPE = "com.aether.r13.edge_caching_streaming_latency_optimization.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r13-f21/edge-caching-streaming-latency-optimization"
API_BASE_PATH = "/api/v2/supervideodownloader/edge-caching-streaming-latency-optimization"
SQLITE_TABLE = "supervideodownloader_perf_benchmark_runs_f21"

SLA_P95_REDUCTION_MIN_PCT = 40.0
SLA_FALLBACK_MAX_MS = 500.0
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
MAX_RETRY_ATTEMPTS = 3
OTEL_RING_BUFFER_SIZE = 1000
ZED_TOKEN_CACHE_TTL_SECONDS = 60.0
CORE_PROVIDER_UNAVAILABLE_CODE = "CORE_PROVIDER_UNAVAILABLE"

_TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "169.254.169.254",
        "100.100.100.200",
    }
)
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "viewer": frozenset({"perf:read"}),
    "operator": frozenset({"perf:read", "perf:write", "perf:fetch"}),
    "admin": frozenset({"perf:read", "perf:write", "perf:fetch", "perf:admin"}),
}
_WRITE_PERMISSIONS = frozenset({"perf:write", "perf:admin"})


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PerfAdapterError(Exception):
    """Base exception for R13-F21 adapter errors."""


class SSRFValidationError(PerfAdapterError):
    """Raised when an origin or edge URL violates SSRF safety rules."""


class TenantValidationError(PerfAdapterError):
    """Raised when tenant identification is missing or malformed."""


class PermissionDeniedError(PerfAdapterError):
    """Raised when RBAC authorization denies access or fails closed."""


class IdempotencyConflictError(PerfAdapterError):
    """Raised when an Idempotency-Key is reused with a different payload."""


class NotFoundError(PerfAdapterError):
    """Raised when a resource does not exist in the caller's tenant namespace."""


class OriginTransientError(PerfAdapterError):
    """Raised on retryable upstream 429/5xx or transport failures."""

    def __init__(self, message: str, *, status_code: int = 503, retryable: bool = True) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class ProviderUnavailableError(PerfAdapterError):
    """Raised when origin/edge fails and fallback is disabled."""

    def __init__(self, envelope: StructuredErrorEnvelope) -> None:
        super().__init__(f"{envelope.code}: {envelope.details.get('reason', 'provider unavailable')}")
        self.envelope = envelope


# ---------------------------------------------------------------------------
# Frozen Domain Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PerfFeatureFlags:
    """Static feature flags for [SES-3] runtime control."""

    singleflight_enabled: bool = True
    swr_enabled: bool = True
    adaptive_admission_enabled: bool = True
    stale_if_error_fallback_enabled: bool = True
    sse_streaming_enabled: bool = True
    otel_tracing_enabled: bool = True
    zed_token_read_cache_enabled: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "singleflight_enabled": self.singleflight_enabled,
            "swr_enabled": self.swr_enabled,
            "adaptive_admission_enabled": self.adaptive_admission_enabled,
            "stale_if_error_fallback_enabled": self.stale_if_error_fallback_enabled,
            "sse_streaming_enabled": self.sse_streaming_enabled,
            "otel_tracing_enabled": self.otel_tracing_enabled,
            "zed_token_read_cache_enabled": self.zed_token_read_cache_enabled,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Structured [SES-2] degradation and error envelope."""

    code: str = CORE_PROVIDER_UNAVAILABLE_CODE
    retryable: bool = True
    degraded_fallback_used: bool = False
    correlation_id: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class OTelSpanEvent:
    """Non-blocking [SES-3] OpenTelemetry span event stored in ring buffer."""

    trace_id: str
    span_id: str
    name: str
    tenant_id: str
    correlation_id: str
    start_time_utc: str
    duration_ms: float
    status: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "tenant_id": self.tenant_id,
            "correlation_id": self.correlation_id,
            "start_time_utc": self.start_time_utc,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class CacheEntry:
    """Immutable entry stored inside the tenant-isolated LRU+SWR cache."""

    tenant_id: str
    cache_key: str
    payload: bytes
    content_type: str
    checksum: str
    size_bytes: int
    created_at: float
    ttl_seconds: float
    swr_window_seconds: float
    access_count: int
    origin_url: str


@dataclass(frozen=True, slots=True)
class CacheLookupResult:
    """Result of querying AdaptiveTenantLRUCache."""

    state: Literal["fresh", "stale", "expired", "miss"]
    entry: CacheEntry | None


@dataclass(frozen=True, slots=True)
class CacheStats:
    """Per-tenant cache, coalescing, and latency optimization metrics."""

    tenant_id: str
    entries: int
    bytes_used: int
    hits: int
    misses: int
    stale_hits: int
    evictions: int
    admissions_rejected: int
    coalesced_requests: int
    origin_fetches: int
    hit_ratio: float
    baseline_p95_ms: float
    optimized_p95_ms: float
    p95_latency_reduction_pct: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "entries": self.entries,
            "bytes_used": self.bytes_used,
            "hits": self.hits,
            "misses": self.misses,
            "stale_hits": self.stale_hits,
            "evictions": self.evictions,
            "admissions_rejected": self.admissions_rejected,
            "coalesced_requests": self.coalesced_requests,
            "origin_fetches": self.origin_fetches,
            "hit_ratio": self.hit_ratio,
            "baseline_p95_ms": self.baseline_p95_ms,
            "optimized_p95_ms": self.optimized_p95_ms,
            "p95_latency_reduction_pct": self.p95_latency_reduction_pct,
        }


@dataclass(frozen=True, slots=True)
class OriginFetchResponse:
    """Response returned by an origin fetcher."""

    payload: bytes
    content_type: str = "application/octet-stream"
    status_code: int = 200
    etag: str = ""


@dataclass(frozen=True, slots=True)
class EdgeFetchResult:
    """Result of an edge-cached fetch with singleflight, SWR, and fallback metadata."""

    tenant_id: str
    cache_key: str
    origin_url: str
    payload: bytes
    content_type: str
    cache_source: str
    singleflight_coalesced: bool
    degraded_fallback_used: bool
    latency_ms: float
    audit_checksum: str
    correlation_id: str
    error: StructuredErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "cache_key": self.cache_key,
            "origin_url": self.origin_url,
            "payload_size_bytes": len(self.payload),
            "content_type": self.content_type,
            "cache_source": self.cache_source,
            "singleflight_coalesced": self.singleflight_coalesced,
            "degraded_fallback_used": self.degraded_fallback_used,
            "latency_ms": round(self.latency_ms, 3),
            "audit_checksum": self.audit_checksum,
            "correlation_id": self.correlation_id,
            "error": self.error.to_dict() if self.error is not None else None,
        }


@dataclass(frozen=True, slots=True)
class BenchmarkRunRecord:
    """Persisted SQLite row for supervideodownloader_perf_benchmark_runs_f21."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": json.loads(self.payload_json),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class RBACDecision:
    """Result of standalone RBAC + ZedToken authorization check."""

    allowed: bool
    reason: str
    cached: bool = False
    zed_token: str = ""


# ---------------------------------------------------------------------------
# Protocols for Explicit Dependency Injection
# ---------------------------------------------------------------------------


class OriginFetcher(Protocol):
    """Protocol for upstream origin content fetching."""

    async def fetch(self, url: str, *, correlation_id: str) -> OriginFetchResponse: ...


class EdgeTierCache(Protocol):
    """Optional external Redis-like edge tier cache protocol."""

    async def get(self, namespaced_key: str) -> bytes | None: ...

    async def set(self, namespaced_key: str, value: bytes, ttl_seconds: float) -> None: ...


# ---------------------------------------------------------------------------
# Pure Utility Functions (Checksum, Percentiles, SSRF, Tenant Validation)
# ---------------------------------------------------------------------------


def compute_sha256_bytes(data: bytes) -> str:
    """Compute a deterministic lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def compute_canonical_checksum(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 audit checksum over canonical JSON."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return compute_sha256_bytes(serialized)


def verify_audit_checksum(payload_bytes: bytes, expected_checksum: str) -> bool:
    """Verify payload bytes against an expected SHA-256 checksum via app.checksum."""
    digest = compute_sha256_bytes(payload_bytes)
    normalized = parseChecksum(expected_checksum)
    return matchChecksum({"sha256": digest}, normalized) == "sha256"


def compute_percentile(values: Sequence[float], percentile: float) -> float:
    """Compute percentile (0..100) with linear interpolation over numeric samples."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    clamped = max(0.0, min(100.0, percentile))
    rank = (clamped / 100.0) * (len(ordered) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return float(ordered[lower])
    fraction = rank - lower
    return float(ordered[lower] + (ordered[upper] - ordered[lower]) * fraction)


def validate_tenant_id(tenant_id: str | None) -> str:
    """Validate and normalize a tenant identifier."""
    if tenant_id is None:
        raise TenantValidationError("Missing required tenant_id")
    cleaned = tenant_id.strip()
    if not cleaned or not _TENANT_ID_PATTERN.match(cleaned):
        raise TenantValidationError("Invalid tenant_id format")
    return cleaned


def _parse_ip_or_none(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal without raising, returning None for hostnames."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, or reserved."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return True
    return False


def validate_origin_url(
    url: str,
    *,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate an origin or edge URL against SSRF attacks.

    Never wraps ``raise SSRFValidationError`` inside ``except ValueError:``.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Origin URL must be a non-empty string")
    candidate = url.strip()
    parsed = urlsplit(candidate)

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFValidationError(f"Blocked URL scheme: {scheme or '<empty>'}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Credentials in origin URL are forbidden")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Origin URL must include a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
    ):
        raise SSRFValidationError(f"Blocked internal or metadata hostname: {hostname}")

    literal_ip = _parse_ip_or_none(hostname)
    if literal_ip is not None:
        if _is_blocked_ip(literal_ip):
            raise SSRFValidationError(f"Blocked non-public IP address: {hostname}")
        return candidate

    if dns_resolver is not None:
        resolved_ips = list(dns_resolver(hostname))
        if not resolved_ips:
            raise SSRFValidationError(f"Hostname resolved to no addresses: {hostname}")
        for raw_ip in resolved_ips:
            resolved_addr = _parse_ip_or_none(raw_ip)
            if resolved_addr is None or _is_blocked_ip(resolved_addr):
                raise SSRFValidationError(f"Hostname {hostname} resolved to blocked IP: {raw_ip}")

    return candidate


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-event ring buffer)
# ---------------------------------------------------------------------------


class NonBlockingOTelSpanEmitter:
    """Non-blocking OTel span recorder backed by a bounded ring buffer."""

    def __init__(self, *, max_events: int = OTEL_RING_BUFFER_SIZE, enabled: bool = True) -> None:
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._buffer: deque[OTelSpanEvent] = deque(maxlen=max_events)
        self._max_events = max_events
        self._enabled = enabled
        self._total_emitted = 0

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def total_emitted(self) -> int:
        return self._total_emitted

    @property
    def buffer_len(self) -> int:
        return len(self._buffer)

    def emit(
        self,
        *,
        name: str,
        tenant_id: str,
        correlation_id: str,
        duration_ms: float,
        status: str = "OK",
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpanEvent | None:
        """Append a span event in O(1) without blocking."""
        if not self._enabled:
            return None
        event = OTelSpanEvent(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            start_time_utc=datetime.now(UTC).isoformat(),
            duration_ms=round(max(0.0, duration_ms), 3),
            status=status,
            attributes=dict(attributes) if attributes is not None else {},
        )
        self._buffer.append(event)
        self._total_emitted += 1
        return event

    def snapshot(self, *, tenant_id: str | None = None) -> list[OTelSpanEvent]:
        """Return a point-in-time list of buffered span events."""
        if tenant_id is None:
            return list(self._buffer)
        return [event for event in self._buffer if event.tenant_id == tenant_id]


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache (Fail-Closed Writes)
# ---------------------------------------------------------------------------


class StandaloneRBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        zed_token_ttl_seconds: float = ZED_TOKEN_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        policy_evaluator: Callable[[str, str, str, str], bool] | None = None,
        feature_flags: PerfFeatureFlags | None = None,
    ) -> None:
        self._ttl_seconds = zed_token_ttl_seconds
        self._clock = clock
        self._policy_evaluator = policy_evaluator
        self._flags = feature_flags or PerfFeatureFlags()
        self._read_cache: dict[tuple[str, str, str, str, str], tuple[bool, float]] = {}

    def _evaluate_live(self, tenant_id: str, principal_id: str, role: str, permission: str) -> bool:
        if not principal_id or not role:
            return False
        if self._policy_evaluator is not None:
            return bool(self._policy_evaluator(tenant_id, principal_id, role, permission))
        allowed_perms = _ROLE_PERMISSIONS.get(role.lower(), frozenset())
        return permission in allowed_perms

    def authorize(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        permission: str,
        zed_token: str = "",
    ) -> RBACDecision:
        """Authorize a principal for a tenant-scoped permission.

        Writes always bypass the ZedToken read cache and fail closed on any error.
        """
        is_write = permission in _WRITE_PERMISSIONS
        normalized_role = role.strip().lower()
        normalized_principal = principal_id.strip()
        normalized_token = zed_token.strip()

        if (
            not is_write
            and self._flags.zed_token_read_cache_enabled
            and normalized_token
        ):
            cache_key = (
                tenant_id,
                normalized_principal,
                normalized_role,
                permission,
                normalized_token,
            )
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if self._clock() < expires_at:
                    if not allowed:
                        raise PermissionDeniedError(
                            f"RBAC denied {permission} for principal {normalized_principal}"
                        )
                    return RBACDecision(
                        allowed=True,
                        reason="zed_token_cache_hit",
                        cached=True,
                        zed_token=normalized_token,
                    )
                self._read_cache.pop(cache_key, None)

        try:
            allowed = self._evaluate_live(
                tenant_id, normalized_principal, normalized_role, permission
            )
        except Exception as exc:
            raise PermissionDeniedError(
                f"RBAC evaluator failed closed for {permission}: {exc}"
            ) from exc

        if (
            not is_write
            and self._flags.zed_token_read_cache_enabled
            and normalized_token
        ):
            cache_key = (
                tenant_id,
                normalized_principal,
                normalized_role,
                permission,
                normalized_token,
            )
            self._read_cache[cache_key] = (allowed, self._clock() + self._ttl_seconds)

        if not allowed:
            raise PermissionDeniedError(
                f"RBAC denied {permission} for role '{normalized_role or 'anonymous'}'"
            )
        return RBACDecision(
            allowed=True,
            reason="live_write_verified" if is_write else "live_read_verified",
            cached=False,
            zed_token=normalized_token,
        )


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 failures / 30s recovery)
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Thread-safe / single-loop async-friendly circuit breaker."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout_s: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_s = recovery_timeout_s
        self._clock = clock
        self._state: Literal["CLOSED", "OPEN", "HALF_OPEN"] = "CLOSED"
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> Literal["CLOSED", "OPEN", "HALF_OPEN"]:
        if (
            self._state == "OPEN"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout_s
        ):
            self._state = "HALF_OPEN"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        return current in ("CLOSED", "HALF_OPEN")

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = "CLOSED"

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "HALF_OPEN" or self._failure_count >= self._failure_threshold:
            self._state = "OPEN"
            self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Core Algorithm 1: Async SingleflightGroup (Request Coalescing)
# ---------------------------------------------------------------------------


class SingleflightGroup:
    """Deduplicates concurrent identical in-flight async calls per (tenant_id, cache_key)."""

    def __init__(self) -> None:
        self._in_flight: dict[tuple[str, str], asyncio.Future[Any]] = {}
        self._coalesced_by_tenant: dict[str, int] = {}

    @property
    def in_flight_count(self) -> int:
        return len(self._in_flight)

    def coalesced_count(self, tenant_id: str) -> int:
        return self._coalesced_by_tenant.get(tenant_id, 0)

    async def do(
        self,
        tenant_id: str,
        cache_key: str,
        fn: Callable[[], Awaitable[Any]],
    ) -> tuple[Any, bool]:
        """Run ``fn`` once per concurrent ``(tenant_id, cache_key)``.

        Returns ``(result, shared)`` where ``shared=True`` for coalesced waiters.
        """
        flight_key = (tenant_id, cache_key)
        existing = self._in_flight.get(flight_key)
        if existing is not None:
            self._coalesced_by_tenant[tenant_id] = self._coalesced_by_tenant.get(tenant_id, 0) + 1
            result = await asyncio.shield(existing)
            return result, True

        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        future.add_done_callback(
            lambda f: f.exception() if (not f.cancelled() and f.done()) else None
        )
        self._in_flight[flight_key] = future
        try:
            value = await fn()
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
            raise
        else:
            if not future.done():
                future.set_result(value)
            return value, False
        finally:
            self._in_flight.pop(flight_key, None)


# ---------------------------------------------------------------------------
# Core Algorithm 2: Adaptive Tenant-Isolated LRU + SWR Cache
# ---------------------------------------------------------------------------


class _TenantMetricsBucket:
    """Mutable internal counters for a single tenant."""

    __slots__ = (
        "bytes_used",
        "hits",
        "misses",
        "stale_hits",
        "evictions",
        "admissions_rejected",
        "origin_fetches",
        "baseline_latencies_ms",
        "optimized_latencies_ms",
        "frequency",
    )

    def __init__(self) -> None:
        self.bytes_used: int = 0
        self.hits: int = 0
        self.misses: int = 0
        self.stale_hits: int = 0
        self.evictions: int = 0
        self.admissions_rejected: int = 0
        self.origin_fetches: int = 0
        self.baseline_latencies_ms: deque[float] = deque(maxlen=500)
        self.optimized_latencies_ms: deque[float] = deque(maxlen=500)
        self.frequency: dict[str, int] = {}


class AdaptiveTenantLRUCache:
    """O(1) OrderedDict LRU + Stale-While-Revalidate cache with strict tenant isolation."""

    def __init__(
        self,
        *,
        max_entries_per_tenant: int = 256,
        max_bytes_per_tenant: int = 16 * 1024 * 1024,
        max_total_entries: int = 4096,
        max_total_bytes: int = 128 * 1024 * 1024,
        max_entry_bytes: int = 4 * 1024 * 1024,
        default_ttl_seconds: float = 30.0,
        default_swr_window_seconds: float = 120.0,
        adaptive_admission_enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_entries_per_tenant = max_entries_per_tenant
        self._max_bytes_per_tenant = max_bytes_per_tenant
        self._max_total_entries = max_total_entries
        self._max_total_bytes = max_total_bytes
        self._max_entry_bytes = max_entry_bytes
        self._default_ttl_seconds = default_ttl_seconds
        self._default_swr_window_seconds = default_swr_window_seconds
        self._adaptive_admission_enabled = adaptive_admission_enabled
        self._clock = clock

        self._tenants: dict[str, OrderedDict[str, CacheEntry]] = {}
        self._metrics: dict[str, _TenantMetricsBucket] = {}
        self._total_entries = 0
        self._total_bytes = 0

    def _bucket(self, tenant_id: str) -> _TenantMetricsBucket:
        bucket = self._metrics.get(tenant_id)
        if bucket is None:
            bucket = _TenantMetricsBucket()
            self._metrics[tenant_id] = bucket
        return bucket

    def _tenant_store(self, tenant_id: str) -> OrderedDict[str, CacheEntry]:
        store = self._tenants.get(tenant_id)
        if store is None:
            store = OrderedDict()
            self._tenants[tenant_id] = store
        return store

    def get(
        self,
        tenant_id: str,
        cache_key: str,
        *,
        allow_stale_if_error: bool = False,
        record_stats: bool = True,
    ) -> CacheLookupResult:
        """O(1) tenant-isolated cache lookup with TTL and SWR classification."""
        store = self._tenants.get(tenant_id)
        bucket = self._bucket(tenant_id)
        if store is None or cache_key not in store:
            if record_stats:
                bucket.misses += 1
            return CacheLookupResult(state="miss", entry=None)

        entry = store[cache_key]
        now = self._clock()
        age = max(0.0, now - entry.created_at)

        if age <= entry.ttl_seconds:
            store.move_to_end(cache_key)
            updated = CacheEntry(
                tenant_id=entry.tenant_id,
                cache_key=entry.cache_key,
                payload=entry.payload,
                content_type=entry.content_type,
                checksum=entry.checksum,
                size_bytes=entry.size_bytes,
                created_at=entry.created_at,
                ttl_seconds=entry.ttl_seconds,
                swr_window_seconds=entry.swr_window_seconds,
                access_count=entry.access_count + 1,
                origin_url=entry.origin_url,
            )
            store[cache_key] = updated
            bucket.frequency[cache_key] = bucket.frequency.get(cache_key, 0) + 1
            if record_stats:
                bucket.hits += 1
            return CacheLookupResult(state="fresh", entry=updated)

        if age <= entry.ttl_seconds + entry.swr_window_seconds:
            store.move_to_end(cache_key)
            bucket.frequency[cache_key] = bucket.frequency.get(cache_key, 0) + 1
            if record_stats:
                bucket.stale_hits += 1
            return CacheLookupResult(state="stale", entry=entry)

        if allow_stale_if_error:
            return CacheLookupResult(state="expired", entry=entry)

        if record_stats:
            bucket.misses += 1
        return CacheLookupResult(state="miss", entry=None)

    def put(
        self,
        *,
        tenant_id: str,
        cache_key: str,
        payload: bytes,
        content_type: str,
        origin_url: str,
        ttl_seconds: float | None = None,
        swr_window_seconds: float | None = None,
    ) -> bool:
        """Insert or update an entry with adaptive admission and O(1) LRU eviction."""
        size_bytes = len(payload)
        bucket = self._bucket(tenant_id)
        store = self._tenant_store(tenant_id)

        if size_bytes > self._max_entry_bytes or size_bytes > self._max_bytes_per_tenant:
            bucket.admissions_rejected += 1
            return False

        incoming_freq = bucket.frequency.get(cache_key, 0) + 1
        bucket.frequency[cache_key] = incoming_freq

        if cache_key in store:
            old = store.pop(cache_key)
            bucket.bytes_used -= old.size_bytes
            self._total_bytes -= old.size_bytes
            self._total_entries -= 1
        elif self._adaptive_admission_enabled and store:
            at_capacity = (
                len(store) >= self._max_entries_per_tenant
                or (bucket.bytes_used + size_bytes) > self._max_bytes_per_tenant
            )
            if at_capacity:
                victim_key = next(iter(store))
                victim = store[victim_key]
                victim_freq = max(victim.access_count, bucket.frequency.get(victim_key, 1))
                if (
                    victim_freq >= incoming_freq + 2
                    and size_bytes > (self._max_bytes_per_tenant // 2)
                ):
                    bucket.admissions_rejected += 1
                    return False

        while store and (
            len(store) >= self._max_entries_per_tenant
            or (bucket.bytes_used + size_bytes) > self._max_bytes_per_tenant
        ):
            _, evicted = store.popitem(last=False)
            bucket.bytes_used -= evicted.size_bytes
            self._total_bytes -= evicted.size_bytes
            self._total_entries -= 1
            bucket.evictions += 1

        while self._total_entries >= self._max_total_entries or (
            self._total_bytes + size_bytes
        ) > self._max_total_bytes:
            if not self._evict_global_lru():
                break

        entry = CacheEntry(
            tenant_id=tenant_id,
            cache_key=cache_key,
            payload=payload,
            content_type=content_type,
            checksum=compute_sha256_bytes(payload),
            size_bytes=size_bytes,
            created_at=self._clock(),
            ttl_seconds=self._default_ttl_seconds if ttl_seconds is None else ttl_seconds,
            swr_window_seconds=(
                self._default_swr_window_seconds
                if swr_window_seconds is None
                else swr_window_seconds
            ),
            access_count=incoming_freq,
            origin_url=origin_url,
        )
        store[cache_key] = entry
        store.move_to_end(cache_key)
        bucket.bytes_used += size_bytes
        self._total_bytes += size_bytes
        self._total_entries += 1
        return True

    def _evict_global_lru(self) -> bool:
        oldest_tenant: str | None = None
        oldest_created = float("inf")
        for t_id, store in self._tenants.items():
            if not store:
                continue
            first_entry = next(iter(store.values()))
            if first_entry.created_at < oldest_created:
                oldest_created = first_entry.created_at
                oldest_tenant = t_id
        if oldest_tenant is None:
            return False
        store = self._tenants[oldest_tenant]
        _, evicted = store.popitem(last=False)
        bucket = self._bucket(oldest_tenant)
        bucket.bytes_used -= evicted.size_bytes
        self._total_bytes -= evicted.size_bytes
        self._total_entries -= 1
        bucket.evictions += 1
        return True

    def record_origin_fetch(self, tenant_id: str, latency_ms: float) -> None:
        bucket = self._bucket(tenant_id)
        bucket.origin_fetches += 1
        bucket.baseline_latencies_ms.append(max(0.0, latency_ms))

    def record_baseline_latency(self, tenant_id: str, latency_ms: float) -> None:
        self._bucket(tenant_id).baseline_latencies_ms.append(max(0.0, latency_ms))

    def record_optimized_latency(self, tenant_id: str, latency_ms: float) -> None:
        self._bucket(tenant_id).optimized_latencies_ms.append(max(0.0, latency_ms))

    def stats(self, tenant_id: str, *, coalesced_requests: int = 0) -> CacheStats:
        store = self._tenants.get(tenant_id)
        bucket = self._bucket(tenant_id)
        total_lookups = bucket.hits + bucket.stale_hits + bucket.misses
        hit_ratio = (
            (bucket.hits + bucket.stale_hits) / total_lookups if total_lookups > 0 else 0.0
        )
        baseline_p95 = compute_percentile(list(bucket.baseline_latencies_ms), 95.0)
        optimized_p95 = compute_percentile(list(bucket.optimized_latencies_ms), 95.0)
        reduction_pct = (
            ((baseline_p95 - optimized_p95) / baseline_p95) * 100.0
            if baseline_p95 > 0.0
            else 0.0
        )
        return CacheStats(
            tenant_id=tenant_id,
            entries=len(store) if store is not None else 0,
            bytes_used=bucket.bytes_used,
            hits=bucket.hits,
            misses=bucket.misses,
            stale_hits=bucket.stale_hits,
            evictions=bucket.evictions,
            admissions_rejected=bucket.admissions_rejected,
            coalesced_requests=coalesced_requests,
            origin_fetches=bucket.origin_fetches,
            hit_ratio=round(hit_ratio, 4),
            baseline_p95_ms=round(baseline_p95, 3),
            optimized_p95_ms=round(optimized_p95, 3),
            p95_latency_reduction_pct=round(reduction_pct, 2),
        )


# ---------------------------------------------------------------------------
# Default HTTP Origin Fetcher (aiohttp)
# ---------------------------------------------------------------------------


class AiohttpOriginFetcher:
    """Production aiohttp origin fetcher with clean session lifecycle."""

    def __init__(self, *, timeout_seconds: float = 5.0) -> None:
        self._timeout = ClientTimeout(total=timeout_seconds)
        self._session: ClientSession | None = None

    async def _get_session(self) -> ClientSession:
        if self._session is None or self._session.closed:
            self._session = ClientSession(timeout=self._timeout)
        return self._session

    async def fetch(self, url: str, *, correlation_id: str) -> OriginFetchResponse:
        session = await self._get_session()
        headers = {"X-Correlation-Id": correlation_id}
        try:
            async with session.get(url, headers=headers) as resp:
                body = await resp.read()
                if resp.status == 429 or resp.status >= 500:
                    raise OriginTransientError(
                        f"Origin returned HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=True,
                    )
                return OriginFetchResponse(
                    payload=body,
                    content_type=resp.headers.get("Content-Type", "application/octet-stream"),
                    status_code=resp.status,
                    etag=resp.headers.get("ETag", ""),
                )
        except OriginTransientError:
            raise
        except Exception as exc:
            raise OriginTransientError(
                f"Origin transport error: {exc}",
                status_code=503,
                retryable=True,
            ) from exc

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None


# ---------------------------------------------------------------------------
# SQLite Repository: supervideodownloader_perf_benchmark_runs_f21
# ---------------------------------------------------------------------------


class PerfBenchmarkRepository:
    """SQLite persistence for supervideodownloader_perf_benchmark_runs_f21."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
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
        self._conn.commit()

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> BenchmarkRunRecord | None:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_run(self, record: BenchmarkRunRecord) -> BenchmarkRunRecord:
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE} (
                id, tenant_id, idempotency_key, status, payload_json,
                audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.tenant_id,
                record.idempotency_key,
                record.status,
                record.payload_json,
                record.audit_checksum,
                record.created_at,
                record.updated_at,
            ),
        )
        self._conn.commit()
        return record

    def get_run(self, tenant_id: str, run_id: str) -> BenchmarkRunRecord | None:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND id = ?
            """,
            (tenant_id, run_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_runs(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        status: str | None = None,
    ) -> list[BenchmarkRunRecord]:
        clamped_limit = max(1, min(200, limit))
        if status is not None:
            rows = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE tenant_id = ? AND status = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, status, clamped_limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, clamped_limit),
            ).fetchall()
        return [self._row_to_record(r) for r in rows]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> BenchmarkRunRecord:
        return BenchmarkRunRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def close(self) -> None:
        self._conn.close()


# ---------------------------------------------------------------------------
# CloudEvent Builder
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    run_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: Literal["completed", "degraded", "failed"],
    origin_url: str,
    cache_key: str,
    cache_source: str,
    singleflight_coalesced: bool,
    degraded_fallback_used: bool,
    sla_met: bool,
    stats: CacheStats,
    fallback_latency_ms: float,
    audit_checksum: str,
    correlation_id: str,
    error: StructuredErrorEnvelope | None = None,
) -> dict[str, Any]:
    """Build a Core-Unique CloudEvents 1.0 envelope for R13-F21."""
    return {
        "specversion": CLOUDEVENT_SPECVERSION,
        "id": str(uuid.uuid4()),
        "source": CLOUDEVENT_SOURCE,
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "time": datetime.now(UTC).isoformat(),
        "subject": f"tenants/{tenant_id}/runs/{run_id}",
        "tenantid": tenant_id,
        "correlationid": correlation_id,
        "data": {
            "run_id": run_id,
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "status": status,
            "origin_url": origin_url,
            "cache_key": cache_key,
            "cache_source": cache_source,
            "singleflight_coalesced": singleflight_coalesced,
            "degraded_fallback_used": degraded_fallback_used,
            "sla_met": sla_met,
            "metrics": {
                "baseline_p95_ms": stats.baseline_p95_ms,
                "optimized_p95_ms": stats.optimized_p95_ms,
                "p95_latency_reduction_pct": stats.p95_latency_reduction_pct,
                "hit_ratio": stats.hit_ratio,
                "coalesced_requests": stats.coalesced_requests,
                "origin_fetches": stats.origin_fetches,
                "stale_hits": stats.stale_hits,
                "evictions": stats.evictions,
                "fallback_latency_ms": round(min(fallback_latency_ms, SLA_FALLBACK_MAX_MS), 3),
            },
            "audit_checksum": audit_checksum,
            "error": error.to_dict() if error is not None else None,
        },
    }


# ---------------------------------------------------------------------------
# Main Service: EdgeCachingOptimizationService
# ---------------------------------------------------------------------------


class EdgeCachingOptimizationService:
    """Orchestrates Singleflight, Tenant LRU+SWR, Circuit Breaker, Retries, RBAC, and SQLite."""

    def __init__(
        self,
        *,
        repository: PerfBenchmarkRepository | None = None,
        cache: AdaptiveTenantLRUCache | None = None,
        singleflight: SingleflightGroup | None = None,
        origin_fetcher: OriginFetcher | None = None,
        edge_tier: EdgeTierCache | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        authorizer: StandaloneRBACAuthorizer | None = None,
        otel_emitter: NonBlockingOTelSpanEmitter | None = None,
        feature_flags: PerfFeatureFlags | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
        retry_base_delay_s: float = 0.02,
        max_retries: int = MAX_RETRY_ATTEMPTS,
    ) -> None:
        self.feature_flags = feature_flags or PerfFeatureFlags()
        self.repository = repository or PerfBenchmarkRepository(":memory:")
        self.cache = cache or AdaptiveTenantLRUCache(
            adaptive_admission_enabled=self.feature_flags.adaptive_admission_enabled,
            clock=clock,
        )
        self.singleflight = singleflight or SingleflightGroup()
        self._owns_fetcher = origin_fetcher is None
        self.origin_fetcher: OriginFetcher = origin_fetcher or AiohttpOriginFetcher()
        self.edge_tier = edge_tier
        self.circuit_breaker = circuit_breaker or CircuitBreaker(clock=clock)
        self.authorizer = authorizer or StandaloneRBACAuthorizer(
            clock=clock,
            feature_flags=self.feature_flags,
        )
        self.otel_emitter = otel_emitter or NonBlockingOTelSpanEmitter(
            enabled=self.feature_flags.otel_tracing_enabled
        )
        self._dns_resolver = dns_resolver
        self._clock = clock
        self._sleep_fn = sleep_fn
        self._rng = rng or random.Random()
        self._retry_base_delay_s = retry_base_delay_s
        self._max_retries = max_retries
        self._background_tasks: set[asyncio.Task[Any]] = set()

    def _schedule_swr_revalidation(
        self,
        *,
        tenant_id: str,
        cache_key: str,
        origin_url: str,
        ttl_seconds: float | None,
        swr_window_seconds: float | None,
        correlation_id: str,
    ) -> None:
        async def _revalidate() -> None:
            try:
                await self._fetch_and_populate(
                    tenant_id=tenant_id,
                    cache_key=cache_key,
                    origin_url=origin_url,
                    ttl_seconds=ttl_seconds,
                    swr_window_seconds=swr_window_seconds,
                    correlation_id=correlation_id,
                )
            except Exception:
                return

        task = asyncio.create_task(_revalidate())
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _fetch_origin_with_retries(
        self,
        origin_url: str,
        *,
        correlation_id: str,
    ) -> tuple[OriginFetchResponse, int]:
        """Fetch from origin with circuit breaker and up to 3 jittered retries on 429/5xx."""
        if not self.circuit_breaker.allow_request():
            raise OriginTransientError(
                "Circuit breaker is OPEN for upstream origin",
                status_code=503,
                retryable=True,
            )

        last_exc: Exception | None = None
        attempts = 0
        for attempt in range(self._max_retries + 1):
            attempts = attempt
            try:
                response = await self.origin_fetcher.fetch(
                    origin_url, correlation_id=correlation_id
                )
                if response.status_code == 429 or response.status_code >= 500:
                    raise OriginTransientError(
                        f"Upstream returned status {response.status_code}",
                        status_code=response.status_code,
                        retryable=True,
                    )
                self.circuit_breaker.record_success()
                return response, attempt
            except OriginTransientError as exc:
                last_exc = exc
                self.circuit_breaker.record_failure()
                if not exc.retryable or attempt >= self._max_retries:
                    break
                if not self.circuit_breaker.allow_request():
                    break
                jitter = self._rng.uniform(0.5, 1.5)
                delay = self._retry_base_delay_s * (2**attempt) * jitter
                await self._sleep_fn(delay)
            except Exception as exc:
                last_exc = exc
                self.circuit_breaker.record_failure()
                if attempt >= self._max_retries or not self.circuit_breaker.allow_request():
                    break
                jitter = self._rng.uniform(0.5, 1.5)
                delay = self._retry_base_delay_s * (2**attempt) * jitter
                await self._sleep_fn(delay)

        assert last_exc is not None
        raise OriginTransientError(
            f"Upstream failed after {attempts + 1} attempts: {last_exc}",
            status_code=503,
            retryable=True,
        ) from last_exc

    async def _fetch_and_populate(
        self,
        *,
        tenant_id: str,
        cache_key: str,
        origin_url: str,
        ttl_seconds: float | None,
        swr_window_seconds: float | None,
        correlation_id: str,
    ) -> OriginFetchResponse:
        origin_start = self._clock()
        response, _ = await self._fetch_origin_with_retries(
            origin_url, correlation_id=correlation_id
        )
        origin_ms = (self._clock() - origin_start) * 1000.0
        self.cache.record_origin_fetch(tenant_id, origin_ms)
        self.cache.put(
            tenant_id=tenant_id,
            cache_key=cache_key,
            payload=response.payload,
            content_type=response.content_type,
            origin_url=origin_url,
            ttl_seconds=ttl_seconds,
            swr_window_seconds=swr_window_seconds,
        )
        if self.edge_tier is not None:
            namespaced = f"{tenant_id}:{cache_key}"
            try:
                await self.edge_tier.set(
                    namespaced,
                    response.payload,
                    ttl_seconds if ttl_seconds is not None else 30.0,
                )
            except Exception:
                # Edge tier write failure is non-fatal; local LRU holds the entry.
                pass
        return response

    def _build_local_deterministic_fallback(
        self,
        *,
        tenant_id: str,
        cache_key: str,
        origin_url: str,
        correlation_id: str,
        reason: str,
        start_time: float,
    ) -> EdgeFetchResult:
        envelope = StructuredErrorEnvelope(
            code=CORE_PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            degraded_fallback_used=True,
            correlation_id=correlation_id,
            details={
                "reason": reason,
                "circuit_state": self.circuit_breaker.state,
                "fallback_mode": "local_deterministic_fallback",
                "origin_url": origin_url,
            },
        )
        fallback_payload = json.dumps(
            {
                "fallback": True,
                "tenant_id": tenant_id,
                "cache_key": cache_key,
                "origin_url": origin_url,
                "code": CORE_PROVIDER_UNAVAILABLE_CODE,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        latency_ms = max(0.0, (self._clock() - start_time) * 1000.0)
        return EdgeFetchResult(
            tenant_id=tenant_id,
            cache_key=cache_key,
            origin_url=origin_url,
            payload=fallback_payload,
            content_type="application/json",
            cache_source="local_deterministic_fallback",
            singleflight_coalesced=False,
            degraded_fallback_used=True,
            latency_ms=latency_ms,
            audit_checksum=compute_sha256_bytes(fallback_payload),
            correlation_id=correlation_id,
            error=envelope,
        )

    async def edge_fetch(
        self,
        *,
        tenant_id: str,
        origin_url: str,
        cache_key: str | None = None,
        ttl_seconds: float | None = None,
        swr_window_seconds: float | None = None,
        allow_fallback: bool = True,
        correlation_id: str | None = None,
    ) -> EdgeFetchResult:
        """Fetch content through Tenant LRU+SWR, Edge Tier, Singleflight, and Fallback."""
        tenant = validate_tenant_id(tenant_id)
        safe_url = validate_origin_url(origin_url, dns_resolver=self._dns_resolver)
        key = cache_key or compute_sha256_bytes(safe_url.encode("utf-8"))[:24]
        corr_id = correlation_id or str(uuid.uuid4())
        start = self._clock()

        lookup = self.cache.get(tenant, key)
        if lookup.state == "fresh" and lookup.entry is not None:
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self.cache.record_optimized_latency(tenant, latency_ms)
            self.otel_emitter.emit(
                name="edge_cache.lookup.fresh",
                tenant_id=tenant,
                correlation_id=corr_id,
                duration_ms=latency_ms,
                attributes={"cache_key": key, "cache_source": "lru_fresh"},
            )
            return EdgeFetchResult(
                tenant_id=tenant,
                cache_key=key,
                origin_url=safe_url,
                payload=lookup.entry.payload,
                content_type=lookup.entry.content_type,
                cache_source="lru_fresh",
                singleflight_coalesced=False,
                degraded_fallback_used=False,
                latency_ms=latency_ms,
                audit_checksum=lookup.entry.checksum,
                correlation_id=corr_id,
            )

        if (
            lookup.state == "stale"
            and lookup.entry is not None
            and self.feature_flags.swr_enabled
        ):
            self._schedule_swr_revalidation(
                tenant_id=tenant,
                cache_key=key,
                origin_url=safe_url,
                ttl_seconds=ttl_seconds,
                swr_window_seconds=swr_window_seconds,
                correlation_id=corr_id,
            )
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self.cache.record_optimized_latency(tenant, latency_ms)
            self.otel_emitter.emit(
                name="edge_cache.lookup.swr",
                tenant_id=tenant,
                correlation_id=corr_id,
                duration_ms=latency_ms,
                attributes={"cache_key": key, "cache_source": "lru_swr"},
            )
            return EdgeFetchResult(
                tenant_id=tenant,
                cache_key=key,
                origin_url=safe_url,
                payload=lookup.entry.payload,
                content_type=lookup.entry.content_type,
                cache_source="lru_swr",
                singleflight_coalesced=False,
                degraded_fallback_used=False,
                latency_ms=latency_ms,
                audit_checksum=lookup.entry.checksum,
                correlation_id=corr_id,
            )

        if self.edge_tier is not None:
            namespaced = f"{tenant}:{key}"
            try:
                edge_bytes = await self.edge_tier.get(namespaced)
            except Exception:
                edge_bytes = None
            if edge_bytes is not None:
                self.cache.put(
                    tenant_id=tenant,
                    cache_key=key,
                    payload=edge_bytes,
                    content_type="application/octet-stream",
                    origin_url=safe_url,
                    ttl_seconds=ttl_seconds,
                    swr_window_seconds=swr_window_seconds,
                )
                latency_ms = max(0.0, (self._clock() - start) * 1000.0)
                self.cache.record_optimized_latency(tenant, latency_ms)
                self.otel_emitter.emit(
                    name="edge_cache.lookup.edge_redis",
                    tenant_id=tenant,
                    correlation_id=corr_id,
                    duration_ms=latency_ms,
                    attributes={"cache_key": key, "cache_source": "edge_redis"},
                )
                return EdgeFetchResult(
                    tenant_id=tenant,
                    cache_key=key,
                    origin_url=safe_url,
                    payload=edge_bytes,
                    content_type="application/octet-stream",
                    cache_source="edge_redis",
                    singleflight_coalesced=False,
                    degraded_fallback_used=False,
                    latency_ms=latency_ms,
                    audit_checksum=compute_sha256_bytes(edge_bytes),
                    correlation_id=corr_id,
                )

        async def _leader_call() -> OriginFetchResponse:
            return await self._fetch_and_populate(
                tenant_id=tenant,
                cache_key=key,
                origin_url=safe_url,
                ttl_seconds=ttl_seconds,
                swr_window_seconds=swr_window_seconds,
                correlation_id=corr_id,
            )

        try:
            if self.feature_flags.singleflight_enabled:
                response, shared = await self.singleflight.do(tenant, key, _leader_call)
            else:
                response = await _leader_call()
                shared = False
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self.cache.record_optimized_latency(tenant, latency_ms)
            source = "singleflight_shared" if shared else "origin"
            self.otel_emitter.emit(
                name=f"edge_cache.fetch.{source}",
                tenant_id=tenant,
                correlation_id=corr_id,
                duration_ms=latency_ms,
                attributes={"cache_key": key, "singleflight_coalesced": shared},
            )
            return EdgeFetchResult(
                tenant_id=tenant,
                cache_key=key,
                origin_url=safe_url,
                payload=response.payload,
                content_type=response.content_type,
                cache_source=source,
                singleflight_coalesced=shared,
                degraded_fallback_used=False,
                latency_ms=latency_ms,
                audit_checksum=compute_sha256_bytes(response.payload),
                correlation_id=corr_id,
            )
        except Exception as exc:
            if not allow_fallback or not self.feature_flags.stale_if_error_fallback_enabled:
                envelope = StructuredErrorEnvelope(
                    code=CORE_PROVIDER_UNAVAILABLE_CODE,
                    retryable=True,
                    degraded_fallback_used=False,
                    correlation_id=corr_id,
                    details={
                        "reason": str(exc),
                        "circuit_state": self.circuit_breaker.state,
                        "origin_url": safe_url,
                    },
                )
                self.otel_emitter.emit(
                    name="edge_cache.fetch.unavailable",
                    tenant_id=tenant,
                    correlation_id=corr_id,
                    duration_ms=(self._clock() - start) * 1000.0,
                    status="ERROR",
                    attributes={"code": CORE_PROVIDER_UNAVAILABLE_CODE},
                )
                raise ProviderUnavailableError(envelope) from exc

            stale_lookup = self.cache.get(
                tenant, key, allow_stale_if_error=True, record_stats=False
            )
            if stale_lookup.entry is not None:
                latency_ms = max(0.0, (self._clock() - start) * 1000.0)
                envelope = StructuredErrorEnvelope(
                    code=CORE_PROVIDER_UNAVAILABLE_CODE,
                    retryable=True,
                    degraded_fallback_used=True,
                    correlation_id=corr_id,
                    details={
                        "reason": str(exc),
                        "circuit_state": self.circuit_breaker.state,
                        "fallback_mode": "stale_cache",
                        "origin_url": safe_url,
                    },
                )
                self.otel_emitter.emit(
                    name="edge_cache.fallback.stale_cache",
                    tenant_id=tenant,
                    correlation_id=corr_id,
                    duration_ms=latency_ms,
                    status="DEGRADED",
                    attributes={"cache_key": key, "fallback_mode": "stale_cache"},
                )
                return EdgeFetchResult(
                    tenant_id=tenant,
                    cache_key=key,
                    origin_url=safe_url,
                    payload=stale_lookup.entry.payload,
                    content_type=stale_lookup.entry.content_type,
                    cache_source="stale_cache",
                    singleflight_coalesced=False,
                    degraded_fallback_used=True,
                    latency_ms=latency_ms,
                    audit_checksum=stale_lookup.entry.checksum,
                    correlation_id=corr_id,
                    error=envelope,
                )

            fallback_result = self._build_local_deterministic_fallback(
                tenant_id=tenant,
                cache_key=key,
                origin_url=safe_url,
                correlation_id=corr_id,
                reason=str(exc),
                start_time=start,
            )
            self.otel_emitter.emit(
                name="edge_cache.fallback.local_deterministic",
                tenant_id=tenant,
                correlation_id=corr_id,
                duration_ms=fallback_result.latency_ms,
                status="DEGRADED",
                attributes={"cache_key": key, "fallback_mode": "local_deterministic_fallback"},
            )
            return fallback_result

    async def execute_benchmark_run(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        origin_url: str,
        cache_key: str | None = None,
        iterations: int = 10,
        concurrency: int = 4,
        ttl_seconds: float | None = None,
        swr_window_seconds: float | None = None,
        allow_fallback: bool = True,
        correlation_id: str | None = None,
    ) -> tuple[BenchmarkRunRecord, bool]:
        """Execute an idempotent benchmark run and persist to SQLite.

        Returns ``(record, created)`` where ``created=True`` maps to HTTP 201 and
        ``created=False`` maps to HTTP 200 idempotent replay.
        """
        tenant = validate_tenant_id(tenant_id)
        safe_url = validate_origin_url(origin_url, dns_resolver=self._dns_resolver)
        key = cache_key or compute_sha256_bytes(safe_url.encode("utf-8"))[:24]
        corr_id = correlation_id or str(uuid.uuid4())
        clamped_iterations = max(1, min(200, iterations))
        clamped_concurrency = max(1, min(64, concurrency))

        request_fingerprint = compute_canonical_checksum(
            {
                "tenant_id": tenant,
                "origin_url": safe_url,
                "cache_key": key,
                "iterations": clamped_iterations,
                "concurrency": clamped_concurrency,
                "allow_fallback": allow_fallback,
            }
        )

        existing = self.repository.get_by_idempotency_key(tenant, idempotency_key)
        if existing is not None:
            stored_payload = json.loads(existing.payload_json)
            if stored_payload.get("request_fingerprint") != request_fingerprint:
                raise IdempotencyConflictError(
                    f"Idempotency-Key '{idempotency_key}' was already used with a different payload"
                )
            return existing, False

        # Warm and burst concurrency wave to exercise singleflight + LRU hits.
        burst_tasks = [
            self.edge_fetch(
                tenant_id=tenant,
                origin_url=safe_url,
                cache_key=key,
                ttl_seconds=ttl_seconds,
                swr_window_seconds=swr_window_seconds,
                allow_fallback=allow_fallback,
                correlation_id=corr_id,
            )
            for _ in range(clamped_concurrency)
        ]
        results = list(await asyncio.gather(*burst_tasks))

        remaining = max(0, clamped_iterations - clamped_concurrency)
        for _ in range(remaining):
            res = await self.edge_fetch(
                tenant_id=tenant,
                origin_url=safe_url,
                cache_key=key,
                ttl_seconds=ttl_seconds,
                swr_window_seconds=swr_window_seconds,
                allow_fallback=allow_fallback,
                correlation_id=corr_id,
            )
            results.append(res)

        last_result = results[-1]
        any_coalesced = any(r.singleflight_coalesced for r in results)
        any_fallback = any(r.degraded_fallback_used for r in results)
        fallback_latencies = [r.latency_ms for r in results if r.degraded_fallback_used]
        max_fallback_ms = max(fallback_latencies) if fallback_latencies else 0.0
        first_error = next((r.error for r in results if r.error is not None), None)

        stats = self.cache.stats(
            tenant,
            coalesced_requests=self.singleflight.coalesced_count(tenant),
        )
        sla_met = (
            (stats.p95_latency_reduction_pct >= SLA_P95_REDUCTION_MIN_PCT)
            and (max_fallback_ms < SLA_FALLBACK_MAX_MS)
        )
        run_status: Literal["completed", "degraded", "failed"] = (
            "degraded" if any_fallback else "completed"
        )
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(UTC).isoformat()

        payload_core = {
            "run_id": run_id,
            "tenant_id": tenant,
            "idempotency_key": idempotency_key,
            "request_fingerprint": request_fingerprint,
            "origin_url": safe_url,
            "cache_key": key,
            "iterations": clamped_iterations,
            "concurrency": clamped_concurrency,
            "cache_source": last_result.cache_source,
            "singleflight_coalesced": any_coalesced,
            "degraded_fallback_used": any_fallback,
            "sla_met": sla_met,
            "metrics": {
                "baseline_p95_ms": stats.baseline_p95_ms,
                "optimized_p95_ms": stats.optimized_p95_ms,
                "p95_latency_reduction_pct": stats.p95_latency_reduction_pct,
                "hit_ratio": stats.hit_ratio,
                "coalesced_requests": stats.coalesced_requests,
                "origin_fetches": stats.origin_fetches,
                "stale_hits": stats.stale_hits,
                "evictions": stats.evictions,
                "fallback_latency_ms": round(max_fallback_ms, 3),
            },
            "error": first_error.to_dict() if first_error is not None else None,
        }
        audit_checksum = compute_canonical_checksum(payload_core)
        cloudevent = build_cloudevent(
            run_id=run_id,
            tenant_id=tenant,
            idempotency_key=idempotency_key,
            status=run_status,
            origin_url=safe_url,
            cache_key=key,
            cache_source=last_result.cache_source,
            singleflight_coalesced=any_coalesced,
            degraded_fallback_used=any_fallback,
            sla_met=sla_met,
            stats=stats,
            fallback_latency_ms=max_fallback_ms,
            audit_checksum=audit_checksum,
            correlation_id=corr_id,
            error=first_error,
        )
        full_payload = {
            **payload_core,
            "audit_checksum": audit_checksum,
            "cloudevent": cloudevent,
        }
        record = BenchmarkRunRecord(
            id=run_id,
            tenant_id=tenant,
            idempotency_key=idempotency_key,
            status=run_status,
            payload_json=json.dumps(full_payload, sort_keys=True),
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        self.repository.insert_run(record)
        self.otel_emitter.emit(
            name="benchmark_run.completed",
            tenant_id=tenant,
            correlation_id=corr_id,
            duration_ms=stats.optimized_p95_ms,
            status="DEGRADED" if any_fallback else "OK",
            attributes={
                "run_id": run_id,
                "sla_met": sla_met,
                "p95_latency_reduction_pct": stats.p95_latency_reduction_pct,
            },
        )
        return record, True

    def get_run(self, *, tenant_id: str, run_id: str) -> BenchmarkRunRecord:
        tenant = validate_tenant_id(tenant_id)
        record = self.repository.get_run(tenant, run_id)
        if record is None:
            raise NotFoundError(f"Benchmark run '{run_id}' not found")
        return record

    def list_runs(
        self, *, tenant_id: str, limit: int = 50, status: str | None = None
    ) -> list[BenchmarkRunRecord]:
        tenant = validate_tenant_id(tenant_id)
        return self.repository.list_runs(tenant, limit=limit, status=status)

    def get_metrics(self, *, tenant_id: str) -> dict[str, Any]:
        tenant = validate_tenant_id(tenant_id)
        stats = self.cache.stats(
            tenant,
            coalesced_requests=self.singleflight.coalesced_count(tenant),
        )
        return {
            "feature_id": FEATURE_ID,
            "owner": FEATURE_OWNER,
            "contract_tier": CONTRACT_TIER,
            "contract_version": CONTRACT_VERSION,
            "cache": stats.to_dict(),
            "circuit_breaker": {
                "state": self.circuit_breaker.state,
                "failure_count": self.circuit_breaker.failure_count,
            },
            "otel": {
                "buffer_len": self.otel_emitter.buffer_len,
                "max_events": self.otel_emitter.max_events,
                "total_emitted": self.otel_emitter.total_emitted,
                "tenant_spans": len(self.otel_emitter.snapshot(tenant_id=tenant)),
            },
            "feature_flags": self.feature_flags.to_dict(),
        }

    async def close(self) -> None:
        """Cancel background SWR tasks, close HTTP session, and close SQLite."""
        pending = list(self._background_tasks)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._background_tasks.clear()
        if self._owns_fetcher and isinstance(self.origin_fetcher, AiohttpOriginFetcher):
            await self.origin_fetcher.close()
        self.repository.close()


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Handlers (Typed web.AppKey — NEVER string keys)
# ---------------------------------------------------------------------------

SERVICE_APP_KEY: web.AppKey[EdgeCachingOptimizationService] = web.AppKey(
    "r13_f21_edge_caching_service",
    EdgeCachingOptimizationService,
)


def _extract_auth_context(request: web.Request) -> tuple[str, str, str, str, str]:
    tenant_id = validate_tenant_id(request.headers.get("X-Tenant-Id"))
    principal_id = request.headers.get("X-Principal-Id", "").strip()
    role = request.headers.get("X-Role", "").strip()
    zed_token = request.headers.get("X-Zed-Token", "").strip()
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    return tenant_id, principal_id, role, zed_token, correlation_id


async def _handle_create_benchmark_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)
        service.authorizer.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="perf:write",
            zed_token=zed_token,
        )
        body = await request.json()
        if not isinstance(body, dict):
            return web.json_response({"error": "JSON body must be an object"}, status=400)

        origin_url = str(body.get("origin_url", ""))
        idempotency_key = (
            request.headers.get("Idempotency-Key", "").strip()
            or str(body.get("idempotency_key", "")).strip()
            or str(uuid.uuid4())
        )
        record, created = await service.execute_benchmark_run(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            origin_url=origin_url,
            cache_key=body.get("cache_key"),
            iterations=int(body.get("iterations", 10)),
            concurrency=int(body.get("concurrency", 4)),
            ttl_seconds=body.get("ttl_seconds"),
            swr_window_seconds=body.get("swr_window_seconds"),
            allow_fallback=bool(body.get("allow_fallback", True)),
            correlation_id=correlation_id,
        )
        status_code = 201 if created else 200
        headers = {
            "X-Correlation-Id": correlation_id,
            "X-Idempotent-Replay": "false" if created else "true",
        }
        return web.json_response(record.to_dict(), status=status_code, headers=headers)
    except TenantValidationError as exc:
        return web.json_response({"code": "INVALID_TENANT", "message": str(exc)}, status=400)
    except PermissionDeniedError as exc:
        return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
    except SSRFValidationError as exc:
        return web.json_response({"code": "SSRF_BLOCKED", "message": str(exc)}, status=400)
    except IdempotencyConflictError as exc:
        return web.json_response({"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)}, status=409)
    except ProviderUnavailableError as exc:
        return web.json_response(exc.envelope.to_dict(), status=503)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)


async def _handle_list_benchmark_runs(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)
        decision = service.authorizer.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="perf:read",
            zed_token=zed_token,
        )
        limit = int(request.query.get("limit", "50"))
        status_filter = request.query.get("status")
        runs = service.list_runs(tenant_id=tenant_id, limit=limit, status=status_filter)
        return web.json_response(
            {
                "tenant_id": tenant_id,
                "count": len(runs),
                "runs": [r.to_dict() for r in runs],
                "rbac_cached": decision.cached,
            },
            status=200,
            headers={"X-Correlation-Id": correlation_id},
        )
    except TenantValidationError as exc:
        return web.json_response({"code": "INVALID_TENANT", "message": str(exc)}, status=400)
    except PermissionDeniedError as exc:
        return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)


async def _handle_get_benchmark_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)
        service.authorizer.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="perf:read",
            zed_token=zed_token,
        )
        run_id = request.match_info["run_id"]
        record = service.get_run(tenant_id=tenant_id, run_id=run_id)
        return web.json_response(
            record.to_dict(),
            status=200,
            headers={"X-Correlation-Id": correlation_id},
        )
    except TenantValidationError as exc:
        return web.json_response({"code": "INVALID_TENANT", "message": str(exc)}, status=400)
    except PermissionDeniedError as exc:
        return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
    except NotFoundError as exc:
        return web.json_response({"code": "NOT_FOUND", "message": str(exc)}, status=404)


async def _handle_edge_fetch(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)
        service.authorizer.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="perf:fetch",
            zed_token=zed_token,
        )
        body = await request.json()
        if not isinstance(body, dict):
            return web.json_response({"error": "JSON body must be an object"}, status=400)
        result = await service.edge_fetch(
            tenant_id=tenant_id,
            origin_url=str(body.get("origin_url", "")),
            cache_key=body.get("cache_key"),
            ttl_seconds=body.get("ttl_seconds"),
            swr_window_seconds=body.get("swr_window_seconds"),
            allow_fallback=bool(body.get("allow_fallback", True)),
            correlation_id=correlation_id,
        )
        return web.json_response(
            result.to_dict(),
            status=200,
            headers={"X-Correlation-Id": correlation_id},
        )
    except TenantValidationError as exc:
        return web.json_response({"code": "INVALID_TENANT", "message": str(exc)}, status=400)
    except PermissionDeniedError as exc:
        return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
    except SSRFValidationError as exc:
        return web.json_response({"code": "SSRF_BLOCKED", "message": str(exc)}, status=400)
    except ProviderUnavailableError as exc:
        return web.json_response(exc.envelope.to_dict(), status=503)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)


async def _handle_metrics(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)
        service.authorizer.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="perf:read",
            zed_token=zed_token,
        )
        return web.json_response(
            service.get_metrics(tenant_id=tenant_id),
            status=200,
            headers={"X-Correlation-Id": correlation_id},
        )
    except TenantValidationError as exc:
        return web.json_response({"code": "INVALID_TENANT", "message": str(exc)}, status=400)
    except PermissionDeniedError as exc:
        return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)


async def _handle_stream_run_sse(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)
        service.authorizer.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="perf:read",
            zed_token=zed_token,
        )
        run_id = request.match_info["run_id"]
        record = service.get_run(tenant_id=tenant_id, run_id=run_id)
    except TenantValidationError as exc:
        return web.json_response({"code": "INVALID_TENANT", "message": str(exc)}, status=400)
    except PermissionDeniedError as exc:
        return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
    except NotFoundError as exc:
        return web.json_response({"code": "NOT_FOUND", "message": str(exc)}, status=404)

    if not service.feature_flags.sse_streaming_enabled:
        return web.json_response(
            {"code": "SSE_DISABLED", "message": "SSE progress streaming is disabled"},
            status=503,
        )

    payload = json.loads(record.payload_json)
    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-Correlation-Id": correlation_id,
        },
    )
    await response.prepare(request)

    events = [
        (
            "progress",
            {
                "run_id": record.id,
                "tenant_id": record.tenant_id,
                "stage": "initialized",
                "progress_pct": 25,
            },
        ),
        (
            "metric",
            {
                "run_id": record.id,
                "cache_source": payload.get("cache_source"),
                "metrics": payload.get("metrics", {}),
                "sla_met": payload.get("sla_met", False),
                "progress_pct": 75,
            },
        ),
        ("cloudevent", payload.get("cloudevent", {})),
        (
            "complete",
            {
                "run_id": record.id,
                "status": record.status,
                "audit_checksum": record.audit_checksum,
                "progress_pct": 100,
            },
        ),
    ]
    for event_name, data in events:
        frame = f"event: {event_name}\ndata: {json.dumps(data, sort_keys=True)}\n\n"
        await response.write(frame.encode("utf-8"))

    await response.write_eof()
    return response


def register_edge_caching_routes(
    app: web.Application,
    service: EdgeCachingOptimizationService,
) -> None:
    """Register R13-F21 REST and SSE routes using typed web.AppKey."""
    app[SERVICE_APP_KEY] = service
    app.router.add_post(API_BASE_PATH, _handle_create_benchmark_run)
    app.router.add_get(API_BASE_PATH, _handle_list_benchmark_runs)
    app.router.add_post(f"{API_BASE_PATH}/fetch", _handle_edge_fetch)
    app.router.add_get(f"{API_BASE_PATH}/metrics", _handle_metrics)
    app.router.add_get(f"{API_BASE_PATH}/{{run_id}}/stream", _handle_stream_run_sse)
    app.router.add_get(f"{API_BASE_PATH}/{{run_id}}", _handle_get_benchmark_run)


def create_edge_caching_app(
    service: EdgeCachingOptimizationService | None = None,
) -> web.Application:
    """Create a standalone aiohttp Application wired for R13-F21 with clean shutdown."""
    app = web.Application()
    active_service = service or EdgeCachingOptimizationService()
    register_edge_caching_routes(app, active_service)

    async def _on_cleanup(target_app: web.Application) -> None:
        await target_app[SERVICE_APP_KEY].close()

    app.on_cleanup.append(_on_cleanup)
    return app
