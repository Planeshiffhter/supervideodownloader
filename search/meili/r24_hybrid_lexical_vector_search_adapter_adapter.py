"""R13-F14: R24 Hybrid Lexical-Vector Search Adapter (THIN-ADAPTER, OWN-07).

Implements contracts.search.hybrid.http.v1 for supervideodownloader:
- Pure Python 3.13 stdlib BM25 (k1=1.5, b=0.75) + int8-quantized cosine ANN + weighted RRF.
- Strict tenant_id partitioning so search queries never leak across tenants.
- SQLite sync checkpoint persistence (`supervideodownloader_search_sync_checkpoints_f14`)
  with Idempotency-Key deduplication (201/200/409) and cross-tenant IDOR protection (404).
- SSRF guard on upstream R24/Meilisearch endpoints, standalone RBAC with 60s ZedToken
  read cache and fail-closed writes.
- Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx, structured
  OWN07_PROVIDER_UNAVAILABLE error envelope, and deterministic local fallback (<500ms).
- Non-blocking OTel 1000-event ring buffer, static feature flags, and aiohttp REST + SSE.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import random
import re
import socket
import sqlite3
import time
import uuid
from collections import Counter, deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F14"
FEATURE_NAME = "R24 Hybrid Lexical-Vector Search Adapter"
OWNER_CODE = "R24"
OWNERSHIP_DOMAIN = "OWN-07"
CONTRACT_NAME = "contracts.search.hybrid.http.v1"
CLOUDEVENT_TYPE = "com.aether.r13.r24_hybrid_lexical_vector_search_adapter.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/search/meili/r24-hybrid-lexical-vector-search-adapter"
ENDPOINT_BASE = "/api/v2/supervideodownloader/r24-hybrid-lexical-vector-search-adapter"
SQLITE_TABLE_NAME = "supervideodownloader_search_sync_checkpoints_f14"
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN07_PROVIDER_UNAVAILABLE"

SLA_HYBRID_SEARCH_P95_MS = 45.0
SLA_FALLBACK_MAX_MS = 500.0

DEFAULT_EMBEDDING_DIMS = 64
DEFAULT_BM25_K1 = 1.5
DEFAULT_BM25_B = 0.75
DEFAULT_RRF_K = 60
DEFAULT_OTEL_RING_CAPACITY = 1000
DEFAULT_ZEDTOKEN_TTL_SECONDS = 60.0
DEFAULT_CB_FAILURE_THRESHOLD = 5
DEFAULT_CB_RECOVERY_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_METADATA_IPS = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("100.100.100.200"),
    }
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SSRFValidationError(Exception):
    """Raised when an upstream URL fails SSRF validation."""


class UnauthenticatedError(Exception):
    """Raised when caller authentication headers/context are missing or invalid."""


class PermissionDeniedError(Exception):
    """Raised when RBAC policy denies the requested operation."""


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload checksum."""


class UpstreamProviderError(Exception):
    """Raised when the upstream R24/Meilisearch provider fails or is unavailable."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = True,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.details = dict(details) if details is not None else {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_audit_checksum(payload_json: str) -> str:
    digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
    return parseChecksum(digest)


def _tokenize(text: str) -> list[str]:
    if not text:
        return []
    return _TOKEN_RE.findall(text.lower())


def compute_deterministic_embedding(
    text: str,
    dims: int = DEFAULT_EMBEDDING_DIMS,
) -> tuple[float, ...]:
    """Generate a deterministic L2-normalized dense vector from tokens and char trigrams."""
    if dims <= 0:
        raise ValueError("Embedding dimensions must be positive")
    accum = [0.0] * dims
    tokens = _tokenize(text)
    if not tokens:
        return tuple(accum)

    features: list[str] = []
    for tok in tokens:
        features.append(f"w:{tok}")
        padded = f"<{tok}>"
        if len(padded) >= 3:
            for idx in range(len(padded) - 2):
                features.append(f"g:{padded[idx : idx + 3]}")

    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        raw_int = int.from_bytes(digest, "big")
        bucket = raw_int % dims
        sign = 1.0 if ((raw_int >> 63) & 1) == 0 else -1.0
        weight = 1.5 if feat.startswith("w:") else 0.75
        accum[bucket] += sign * weight

    norm = math.sqrt(sum(val * val for val in accum))
    if norm == 0.0:
        return tuple(accum)
    return tuple(val / norm for val in accum)


# ---------------------------------------------------------------------------
# Frozen Value Objects & Feature Flags
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F14 ([SES-3])."""

    hybrid_search_enabled: bool = True
    quantized_ann_enabled: bool = True
    local_fallback_enabled: bool = True
    sse_streaming_enabled: bool = True
    rbac_enforced: bool = True
    otel_tracing_enabled: bool = True
    upstream_r24_enabled: bool = False


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """Structured OWN-07 error envelope ([SES-2])."""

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


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    """OWN-07 CloudEvent v1.0 envelope for R13-F14."""

    id: str
    time: str
    subject: str
    tenant_id: str
    correlation_id: str
    data: dict[str, Any]
    specversion: str = "1.0"
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    datacontenttype: str = "application/json"

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "subject": self.subject,
            "tenant_id": self.tenant_id,
            "correlation_id": self.correlation_id,
            "data": dict(self.data),
        }


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Single immutable OpenTelemetry span event."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_utc: str
    duration_ms: float
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "status": self.status,
            "start_time_utc": self.start_time_utc,
            "duration_ms": self.duration_ms,
            "attributes": dict(self.attributes),
        }


class OTelRingBuffer:
    """Non-blocking OTel span emitter backed by a bounded ring buffer (default 1000)."""

    def __init__(self, capacity: int = DEFAULT_OTEL_RING_CAPACITY, enabled: bool = True) -> None:
        if capacity <= 0:
            raise ValueError("OTel ring buffer capacity must be positive")
        self._capacity = capacity
        self._enabled = enabled
        self._buffer: deque[OTelSpan] = deque(maxlen=capacity)
        self._total_emitted = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def total_emitted(self) -> int:
        return self._total_emitted

    def emit(
        self,
        name: str,
        *,
        duration_ms: float,
        status: str = "OK",
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> OTelSpan | None:
        if not self._enabled:
            return None
        span = OTelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            start_time_utc=_utc_now_iso(),
            duration_ms=max(0.0, round(duration_ms, 4)),
            attributes=dict(attributes) if attributes is not None else {},
        )
        self._buffer.append(span)
        self._total_emitted += 1
        return span

    def snapshot(self) -> list[OTelSpan]:
        return list(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()

    def __len__(self) -> int:
        return len(self._buffer)


# ---------------------------------------------------------------------------
# Security: SSRF Guard ([SES-1])
# ---------------------------------------------------------------------------


class SSRFGuard:
    """Validates upstream R24/Meilisearch URLs against SSRF targets."""

    def __init__(
        self,
        *,
        allow_http: bool = False,
        allowed_hosts: frozenset[str] | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._allow_http = allow_http
        self._allowed_hosts = (
            frozenset(h.lower().strip(".") for h in allowed_hosts)
            if allowed_hosts is not None
            else None
        )
        self._dns_resolver = dns_resolver or self._default_dns_resolver

    @staticmethod
    def _default_dns_resolver(hostname: str) -> Sequence[str]:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        addresses: list[str] = []
        for info in infos:
            sockaddr = info[4]
            if sockaddr and isinstance(sockaddr[0], str):
                addresses.append(sockaddr[0])
        return tuple(dict.fromkeys(addresses))

    @staticmethod
    def _assert_public_ip(
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
        label: str,
    ) -> None:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            SSRFGuard._assert_public_ip(ip_obj.ipv4_mapped, label)
            return
        if isinstance(ip_obj, ipaddress.IPv4Address):
            if ip_obj in _METADATA_IPS or ip_obj in _CGNAT_NET:
                raise SSRFValidationError(f"Blocked non-public IP target: {label}")
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise SSRFValidationError(f"Blocked non-public IP target: {label}")

    def validate_url(self, url: str) -> str:
        """Validate an upstream URL and return it normalized, or raise SSRFValidationError."""
        if not isinstance(url, str) or not url.strip():
            raise SSRFValidationError("Upstream URL must be a non-empty string")
        cleaned = url.strip()
        parsed = urlparse(cleaned)

        allowed_schemes = ("https", "http") if self._allow_http else ("https",)
        if parsed.scheme.lower() not in allowed_schemes:
            raise SSRFValidationError(f"Disallowed URL scheme: {parsed.scheme!r}")

        if parsed.username is not None or parsed.password is not None:
            raise SSRFValidationError("Credentials in upstream URL are forbidden")

        raw_host = parsed.hostname
        if not raw_host:
            raise SSRFValidationError("Upstream URL missing hostname")

        hostname = raw_host.lower().rstrip(".")
        if hostname in _BLOCKED_HOSTNAMES or any(
            hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
        ):
            raise SSRFValidationError(f"Blocked internal hostname: {hostname}")

        if self._allowed_hosts is not None and hostname not in self._allowed_hosts:
            raise SSRFValidationError(f"Hostname not in allowlist: {hostname}")

        parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            parsed_ip = ipaddress.ip_address(hostname)
        except ValueError:
            parsed_ip = None

        if parsed_ip is not None:
            self._assert_public_ip(parsed_ip, hostname)
            return cleaned

        try:
            resolved_ips = list(self._dns_resolver(hostname))
        except OSError as exc:
            raise SSRFValidationError(f"DNS resolution failed for {hostname}: {exc}") from exc

        if not resolved_ips:
            raise SSRFValidationError(f"DNS resolution returned no addresses for {hostname}")

        for ip_str in resolved_ips:
            resolved_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
            try:
                resolved_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                resolved_obj = None
            if resolved_obj is None:
                raise SSRFValidationError(f"Invalid resolved IP {ip_str!r} for {hostname}")
            self._assert_public_ip(resolved_obj, f"{hostname}->{ip_str}")

        return cleaned


# ---------------------------------------------------------------------------
# Security: Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


class Permission(str, Enum):
    SEARCH_READ = "search:read"
    INDEX_WRITE = "search:write"
    SYNC_ADMIN = "search:admin"


ROLE_PERMISSIONS: Mapping[str, frozenset[Permission]] = {
    "viewer": frozenset({Permission.SEARCH_READ}),
    "reader": frozenset({Permission.SEARCH_READ}),
    "editor": frozenset({Permission.SEARCH_READ, Permission.INDEX_WRITE}),
    "indexer": frozenset({Permission.SEARCH_READ, Permission.INDEX_WRITE}),
    "admin": frozenset({Permission.SEARCH_READ, Permission.INDEX_WRITE, Permission.SYNC_ADMIN}),
}


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Caller identity and authorization context."""

    tenant_id: str
    subject_id: str
    roles: tuple[str, ...]
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class _ZedCacheEntry:
    allowed: bool
    cached_at: float


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_ZEDTOKEN_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        policy_evaluator: Callable[[AuthContext, Permission], bool] | None = None,
        enforced: bool = True,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ZedToken TTL must be positive")
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._policy_evaluator = policy_evaluator or self._default_policy_evaluator
        self._enforced = enforced
        self._read_cache: dict[tuple[str, str, tuple[str, ...], Permission, str], _ZedCacheEntry] = {}
        self._cache_hits = 0
        self._cache_misses = 0

    @property
    def cache_hits(self) -> int:
        return self._cache_hits

    @property
    def cache_misses(self) -> int:
        return self._cache_misses

    @staticmethod
    def _default_policy_evaluator(ctx: AuthContext, permission: Permission) -> bool:
        for role in ctx.roles:
            perms = ROLE_PERMISSIONS.get(role.lower())
            if perms is not None and permission in perms:
                return True
        return False

    def authorize(self, ctx: AuthContext, permission: Permission) -> bool:
        if not ctx.tenant_id.strip() or not ctx.subject_id.strip():
            raise UnauthenticatedError("Missing tenant_id or subject_id")
        if not self._enforced:
            return True

        is_read = permission == Permission.SEARCH_READ
        now = self._clock()

        if is_read and ctx.zed_token:
            cache_key = (ctx.tenant_id, ctx.subject_id, ctx.roles, permission, ctx.zed_token)
            entry = self._read_cache.get(cache_key)
            if entry is not None and (now - entry.cached_at) < self._ttl_seconds:
                self._cache_hits += 1
                if not entry.allowed:
                    raise PermissionDeniedError(
                        f"Cached deny for subject={ctx.subject_id} permission={permission.value}"
                    )
                return True
            self._cache_misses += 1

        # Writes NEVER use cached decisions and ALWAYS fail closed on evaluator errors.
        try:
            allowed = bool(self._policy_evaluator(ctx, permission))
        except Exception as exc:
            raise PermissionDeniedError(
                f"Authorization policy evaluation failed closed for {permission.value}"
            ) from exc

        if is_read and ctx.zed_token:
            cache_key = (ctx.tenant_id, ctx.subject_id, ctx.roles, permission, ctx.zed_token)
            self._read_cache[cache_key] = _ZedCacheEntry(allowed=allowed, cached_at=now)

        if not allowed:
            raise PermissionDeniedError(
                f"Subject {ctx.subject_id!r} lacks permission {permission.value!r}"
            )
        return True

    def invalidate_cache(self) -> None:
        self._read_cache.clear()


# ---------------------------------------------------------------------------
# Reliability: Circuit Breaker & Upstream R24 Client ([SES-2])
# ---------------------------------------------------------------------------


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """5-failure / 30s recovery circuit breaker for upstream R24 provider."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_CB_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = DEFAULT_CB_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold <= 0:
            raise ValueError("failure_threshold must be positive")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be positive")
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout_seconds:
                self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        return self.state != CircuitState.OPEN

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if (
            self._state == CircuitState.HALF_OPEN
            or self._consecutive_failures >= self._failure_threshold
        ):
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class _UpstreamResponse:
    status: int
    body: dict[str, Any]


class UpstreamR24Client:
    """Upstream R24/Meilisearch HTTP client with SSRF guard, 3 jittered retries, and circuit breaker."""

    def __init__(
        self,
        *,
        base_url: str,
        ssrf_guard: SSRFGuard | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff_seconds: float = 0.05,
        timeout_seconds: float = 0.25,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        http_request_fn: Callable[[str, dict[str, Any], dict[str, str]], Awaitable[_UpstreamResponse]]
        | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        self._ssrf_guard = ssrf_guard or SSRFGuard()
        self._base_url = self._ssrf_guard.validate_url(base_url).rstrip("/")
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._timeout_seconds = timeout_seconds
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn
        self._http_request_fn = http_request_fn
        self._session = session
        self._owns_session = session is None

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def base_url(self) -> str:
        return self._base_url

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
            self._session = aiohttp.ClientSession(timeout=timeout)
            self._owns_session = True
        return self._session

    async def _dispatch(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> _UpstreamResponse:
        if self._http_request_fn is not None:
            return await self._http_request_fn(url, payload, headers)
        session = await self._ensure_session()
        async with session.post(url, json=payload, headers=headers) as resp:
            try:
                data = await resp.json()
            except Exception:
                data = {"raw": await resp.text()}
            return _UpstreamResponse(status=resp.status, body=data if isinstance(data, dict) else {})

    async def hybrid_search(
        self,
        *,
        tenant_id: str,
        payload: dict[str, Any],
        correlation_id: str,
    ) -> dict[str, Any]:
        target_url = self._ssrf_guard.validate_url(f"{self._base_url}/indexes/{tenant_id}/search")

        if not self._circuit_breaker.allow_request():
            raise UpstreamProviderError(
                "Upstream R24 circuit breaker is open",
                status_code=503,
                retryable=True,
                details={"circuit_state": self._circuit_breaker.state.value, "attempts": 0},
            )

        headers = {
            "Content-Type": "application/json",
            "X-Tenant-Id": tenant_id,
            "X-Correlation-Id": correlation_id,
        }

        last_error: UpstreamProviderError | None = None
        total_attempts = 1 + self._max_retries

        for attempt in range(total_attempts):
            try:
                response = await self._dispatch(target_url, payload, headers)
                if 200 <= response.status < 300:
                    self._circuit_breaker.record_success()
                    return response.body

                retryable = response.status == 429 or 500 <= response.status < 600
                last_error = UpstreamProviderError(
                    f"Upstream R24 returned HTTP {response.status}",
                    status_code=response.status,
                    retryable=retryable,
                    details={
                        "http_status": response.status,
                        "attempts": attempt + 1,
                    },
                )
                if not retryable:
                    self._circuit_breaker.record_failure()
                    raise last_error
            except UpstreamProviderError:
                raise
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                last_error = UpstreamProviderError(
                    f"Upstream R24 transport failure: {exc}",
                    status_code=503,
                    retryable=True,
                    details={"error_type": type(exc).__name__, "attempts": attempt + 1},
                )

            if attempt < self._max_retries:
                backoff = self._base_backoff_seconds * (2**attempt)
                jitter = self._jitter_fn(0.0, backoff * 0.5)
                await self._sleep_fn(backoff + jitter)

        self._circuit_breaker.record_failure()
        assert last_error is not None
        raise last_error

    async def aclose(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
            self._session = None


# ---------------------------------------------------------------------------
# Search Engine: BM25 + Int8-Quantized Cosine ANN + Weighted RRF
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class QuantizedVector:
    """Scalar int8-quantized vector for fast cosine similarity scoring."""

    codes: tuple[int, ...]
    scale: float
    l2_norm: float

    @classmethod
    def quantize(cls, vector: Sequence[float]) -> QuantizedVector:
        if not vector:
            raise ValueError("Vector cannot be empty")
        floats = [float(x) for x in vector]
        if not all(math.isfinite(x) for x in floats):
            raise ValueError("Vector contains non-finite values")
        max_abs = max(abs(x) for x in floats)
        if max_abs == 0.0:
            return cls(codes=tuple(0 for _ in floats), scale=0.0, l2_norm=0.0)
        scale = max_abs / 127.0
        codes = tuple(max(-127, min(127, round(x / scale))) for x in floats)
        l2_norm = math.sqrt(sum(c * c for c in codes))
        return cls(codes=codes, scale=scale, l2_norm=l2_norm)

    def dequantize(self) -> tuple[float, ...]:
        return tuple(c * self.scale for c in self.codes)

    def cosine_similarity(self, other: QuantizedVector) -> float:
        if len(self.codes) != len(other.codes):
            raise ValueError("Vector dimension mismatch")
        if self.l2_norm == 0.0 or other.l2_norm == 0.0:
            return 0.0
        dot = sum(a * b for a, b in zip(self.codes, other.codes, strict=True))
        sim = dot / (self.l2_norm * other.l2_norm)
        return max(-1.0, min(1.0, sim))


@dataclass(frozen=True, slots=True)
class SearchDocument:
    """Indexed document strictly owned by a single tenant_id."""

    doc_id: str
    tenant_id: str
    title: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
    vector: tuple[float, ...] | None = None


@dataclass(frozen=True, slots=True)
class HybridSearchHit:
    """Single fused hybrid search hit."""

    doc_id: str
    tenant_id: str
    title: str
    content: str
    metadata: dict[str, Any]
    rrf_score: float
    bm25_score: float
    vector_score: float
    lexical_rank: int | None
    vector_rank: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "tenant_id": self.tenant_id,
            "title": self.title,
            "content": self.content,
            "metadata": dict(self.metadata),
            "rrf_score": round(self.rrf_score, 8),
            "bm25_score": round(self.bm25_score, 6),
            "vector_score": round(self.vector_score, 6),
            "lexical_rank": self.lexical_rank,
            "vector_rank": self.vector_rank,
        }


@dataclass(frozen=True, slots=True)
class HybridSearchResponse:
    """Complete response from hybrid lexical-vector search."""

    tenant_id: str
    query: str
    hits: tuple[HybridSearchHit, ...]
    lexical_hits_count: int
    vector_hits_count: int
    latency_ms: float
    degraded_fallback_used: bool
    correlation_id: str
    error_envelope: ErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "tenant_id": self.tenant_id,
            "query": self.query,
            "hits": [hit.to_dict() for hit in self.hits],
            "total_hits": len(self.hits),
            "lexical_hits_count": self.lexical_hits_count,
            "vector_hits_count": self.vector_hits_count,
            "latency_ms": round(self.latency_ms, 4),
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
        }
        if self.error_envelope is not None:
            result["error_envelope"] = self.error_envelope.to_dict()
        return result


class BM25Index:
    """Pure Python 3.13 stdlib Okapi BM25 inverted index (k1=1.5, b=0.75)."""

    def __init__(self, *, k1: float = DEFAULT_BM25_K1, b: float = DEFAULT_BM25_B) -> None:
        self._k1 = k1
        self._b = b
        self._postings: dict[str, dict[str, int]] = {}
        self._doc_terms: dict[str, tuple[str, ...]] = {}
        self._doc_lengths: dict[str, int] = {}
        self._total_doc_length = 0

    @property
    def doc_count(self) -> int:
        return len(self._doc_lengths)

    def upsert(self, doc_id: str, text: str) -> None:
        if doc_id in self._doc_lengths:
            self.remove(doc_id)
        tokens = _tokenize(text)
        term_counts = Counter(tokens)
        self._doc_lengths[doc_id] = len(tokens)
        self._total_doc_length += len(tokens)
        self._doc_terms[doc_id] = tuple(term_counts.keys())
        for term, tf in term_counts.items():
            posting = self._postings.get(term)
            if posting is None:
                self._postings[term] = {doc_id: tf}
            else:
                posting[doc_id] = tf

    def remove(self, doc_id: str) -> bool:
        length = self._doc_lengths.pop(doc_id, None)
        if length is None:
            return False
        self._total_doc_length -= length
        terms = self._doc_terms.pop(doc_id, ())
        for term in terms:
            posting = self._postings.get(term)
            if posting is not None:
                posting.pop(doc_id, None)
                if not posting:
                    del self._postings[term]
        return True

    def search(self, query: str, *, top_k: int = 10) -> list[tuple[str, float]]:
        n_docs = len(self._doc_lengths)
        if n_docs == 0 or top_k <= 0:
            return []
        query_tokens = _tokenize(query)
        if not query_tokens:
            return []

        avgdl = self._total_doc_length / n_docs if self._total_doc_length > 0 else 1.0
        scores: dict[str, float] = {}
        seen_terms = set(query_tokens)

        for term in seen_terms:
            posting = self._postings.get(term)
            if not posting:
                continue
            df = len(posting)
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            for doc_id, tf in posting.items():
                dl = self._doc_lengths[doc_id]
                denom = tf + self._k1 * (1.0 - self._b + self._b * (dl / avgdl))
                scores[doc_id] = scores.get(doc_id, 0.0) + idf * ((tf * (self._k1 + 1.0)) / denom)

        ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
        return ranked[:top_k]


class QuantizedANNIndex:
    """Scalar int8-quantized cosine similarity ANN index with 8-bit sign-LSH bucketing."""

    def __init__(self, *, lsh_bits: int = 8) -> None:
        self._lsh_bits = lsh_bits
        self._vectors: dict[str, QuantizedVector] = {}
        self._signatures: dict[str, int] = {}
        self._buckets: dict[int, set[str]] = {}

    @property
    def doc_count(self) -> int:
        return len(self._vectors)

    def _signature(self, qvec: QuantizedVector) -> int:
        codes = qvec.codes
        n = len(codes)
        sig = 0
        for bit in range(self._lsh_bits):
            start = (bit * n) // self._lsh_bits
            end = max(start + 1, ((bit + 1) * n) // self._lsh_bits)
            block_sum = sum(codes[start:end])
            if block_sum >= 0:
                sig |= 1 << bit
        return sig

    def upsert(self, doc_id: str, vector: Sequence[float]) -> QuantizedVector:
        if doc_id in self._vectors:
            self.remove(doc_id)
        qvec = QuantizedVector.quantize(vector)
        sig = self._signature(qvec)
        self._vectors[doc_id] = qvec
        self._signatures[doc_id] = sig
        bucket = self._buckets.get(sig)
        if bucket is None:
            self._buckets[sig] = {doc_id}
        else:
            bucket.add(doc_id)
        return qvec

    def remove(self, doc_id: str) -> bool:
        if doc_id not in self._vectors:
            return False
        del self._vectors[doc_id]
        sig = self._signatures.pop(doc_id)
        bucket = self._buckets.get(sig)
        if bucket is not None:
            bucket.discard(doc_id)
            if not bucket:
                del self._buckets[sig]
        return True

    def get_quantized(self, doc_id: str) -> QuantizedVector | None:
        return self._vectors.get(doc_id)

    def search(
        self,
        query_vector: Sequence[float],
        *,
        top_k: int = 10,
        min_candidates: int = 64,
    ) -> list[tuple[str, float]]:
        if not self._vectors or top_k <= 0:
            return []
        qvec = QuantizedVector.quantize(query_vector)
        query_dims = len(qvec.codes)
        target_pool = max(min_candidates, top_k * 4)

        if len(self._vectors) <= target_pool:
            candidates = list(self._vectors.keys())
        else:
            sig = self._signature(qvec)
            pool: set[str] = set(self._buckets.get(sig, ()))
            if len(pool) < target_pool:
                for bit in range(self._lsh_bits):
                    neighbor_sig = sig ^ (1 << bit)
                    pool.update(self._buckets.get(neighbor_sig, ()))
            if len(pool) < target_pool:
                for doc_id in self._vectors:
                    pool.add(doc_id)
                    if len(pool) >= target_pool:
                        break
            candidates = list(pool)

        scored: list[tuple[str, float]] = []
        for doc_id in candidates:
            doc_vec = self._vectors[doc_id]
            if len(doc_vec.codes) != query_dims:
                continue
            sim = qvec.cosine_similarity(doc_vec)
            if sim > 0.0:
                scored.append((doc_id, sim))

        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored[:top_k]


class _TenantPartition:
    """Isolated lexical + quantized-ANN partition for a single tenant."""

    __slots__ = ("ann", "bm25", "docs")

    def __init__(self, *, k1: float = DEFAULT_BM25_K1, b: float = DEFAULT_BM25_B) -> None:
        self.docs: dict[str, SearchDocument] = {}
        self.bm25 = BM25Index(k1=k1, b=b)
        self.ann = QuantizedANNIndex()


class TenantHybridSearchEngine:
    """Tenant-partitioned hybrid BM25 + int8-quantized ANN + weighted RRF search engine."""

    def __init__(
        self,
        *,
        embedding_dims: int = DEFAULT_EMBEDDING_DIMS,
        bm25_k1: float = DEFAULT_BM25_K1,
        bm25_b: float = DEFAULT_BM25_B,
        default_rrf_k: int = DEFAULT_RRF_K,
    ) -> None:
        self._embedding_dims = embedding_dims
        self._bm25_k1 = bm25_k1
        self._bm25_b = bm25_b
        self._default_rrf_k = default_rrf_k
        self._partitions: dict[str, _TenantPartition] = {}

    def _get_or_create_partition(self, tenant_id: str) -> _TenantPartition:
        if not tenant_id.strip():
            raise ValueError("tenant_id must be non-empty")
        partition = self._partitions.get(tenant_id)
        if partition is None:
            partition = _TenantPartition(k1=self._bm25_k1, b=self._bm25_b)
            self._partitions[tenant_id] = partition
        return partition

    def index_document(self, doc: SearchDocument) -> QuantizedVector:
        if not doc.doc_id.strip():
            raise ValueError("doc_id must be non-empty")
        partition = self._get_or_create_partition(doc.tenant_id)
        combined_text = f"{doc.title} {doc.content}".strip()
        partition.docs[doc.doc_id] = doc
        partition.bm25.upsert(doc.doc_id, combined_text)
        vector = (
            doc.vector
            if doc.vector is not None
            else compute_deterministic_embedding(combined_text, dims=self._embedding_dims)
        )
        return partition.ann.upsert(doc.doc_id, vector)

    def index_batch(self, docs: Sequence[SearchDocument]) -> int:
        count = 0
        for doc in docs:
            self.index_document(doc)
            count += 1
        return count

    def delete_document(self, tenant_id: str, doc_id: str) -> bool:
        partition = self._partitions.get(tenant_id)
        if partition is None or doc_id not in partition.docs:
            return False
        del partition.docs[doc_id]
        partition.bm25.remove(doc_id)
        partition.ann.remove(doc_id)
        return True

    def tenant_document_count(self, tenant_id: str) -> int:
        partition = self._partitions.get(tenant_id)
        return len(partition.docs) if partition is not None else 0

    @staticmethod
    def _matches_filters(doc: SearchDocument, filters: Mapping[str, Any] | None) -> bool:
        if not filters:
            return True
        for key, expected in filters.items():
            if doc.metadata.get(key) != expected:
                return False
        return True

    def search(
        self,
        *,
        tenant_id: str,
        query: str,
        query_vector: Sequence[float] | None = None,
        top_k: int = 10,
        w_lex: float = 0.5,
        w_vec: float = 0.5,
        rrf_k: int | None = None,
        filters: Mapping[str, Any] | None = None,
        quantized_ann_enabled: bool = True,
    ) -> tuple[list[HybridSearchHit], int, int]:
        """Run strictly tenant-isolated hybrid BM25 + quantized ANN + weighted RRF search."""
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        if w_lex < 0.0 or w_vec < 0.0 or (w_lex == 0.0 and w_vec == 0.0):
            raise ValueError("w_lex and w_vec must be non-negative with at least one positive")
        k_val = self._default_rrf_k if rrf_k is None else rrf_k
        if k_val <= 0:
            raise ValueError("rrf_k must be positive")

        partition = self._partitions.get(tenant_id)
        if partition is None or not partition.docs:
            return [], 0, 0

        candidate_limit = max(top_k * 5, 50)
        lex_raw = partition.bm25.search(query, top_k=candidate_limit) if w_lex > 0.0 else []
        lex_filtered = [
            (doc_id, score)
            for doc_id, score in lex_raw
            if self._matches_filters(partition.docs[doc_id], filters)
        ]

        vec_filtered: list[tuple[str, float]] = []
        if quantized_ann_enabled and w_vec > 0.0:
            qvec = (
                tuple(float(x) for x in query_vector)
                if query_vector is not None
                else compute_deterministic_embedding(query, dims=self._embedding_dims)
            )
            vec_raw = partition.ann.search(qvec, top_k=candidate_limit)
            vec_filtered = [
                (doc_id, score)
                for doc_id, score in vec_raw
                if self._matches_filters(partition.docs[doc_id], filters)
            ]

        lex_ranks: dict[str, tuple[int, float]] = {
            doc_id: (rank, score) for rank, (doc_id, score) in enumerate(lex_filtered, start=1)
        }
        vec_ranks: dict[str, tuple[int, float]] = {
            doc_id: (rank, score) for rank, (doc_id, score) in enumerate(vec_filtered, start=1)
        }

        all_doc_ids = set(lex_ranks.keys()) | set(vec_ranks.keys())
        fused: list[HybridSearchHit] = []

        for doc_id in all_doc_ids:
            lex_info = lex_ranks.get(doc_id)
            vec_info = vec_ranks.get(doc_id)

            lex_rank = lex_info[0] if lex_info is not None else None
            bm25_score = lex_info[1] if lex_info is not None else 0.0
            vec_rank = vec_info[0] if vec_info is not None else None
            vec_score = vec_info[1] if vec_info is not None else 0.0

            rrf_score = 0.0
            if lex_rank is not None:
                rrf_score += w_lex / (k_val + lex_rank)
            if vec_rank is not None:
                rrf_score += w_vec / (k_val + vec_rank)

            doc = partition.docs[doc_id]
            fused.append(
                HybridSearchHit(
                    doc_id=doc.doc_id,
                    tenant_id=doc.tenant_id,
                    title=doc.title,
                    content=doc.content,
                    metadata=dict(doc.metadata),
                    rrf_score=rrf_score,
                    bm25_score=bm25_score,
                    vector_score=vec_score,
                    lexical_rank=lex_rank,
                    vector_rank=vec_rank,
                )
            )

        fused.sort(
            key=lambda h: (-h.rrf_score, -h.bm25_score, -h.vector_score, h.doc_id),
        )
        return fused[:top_k], len(lex_filtered), len(vec_filtered)


# ---------------------------------------------------------------------------
# SQLite Sync Checkpoint Persistence
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SearchCheckpointRecord:
    """Row representation of supervideodownloader_search_sync_checkpoints_f14."""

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


class SQLiteCheckpointStore:
    """SQLite store for supervideodownloader_search_sync_checkpoints_f14."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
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
        self._conn.execute(
            f"""
            CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant_created
            ON {SQLITE_TABLE_NAME} (tenant_id, created_at DESC)
            """
        )
        self._conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> SearchCheckpointRecord:
        return SearchCheckpointRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def create_or_get_checkpoint(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
    ) -> tuple[SearchCheckpointRecord, bool]:
        """Insert a checkpoint or replay an identical idempotent request.

        Returns (record, created) where created=True -> HTTP 201, created=False -> HTTP 200.
        Raises IdempotencyConflictError -> HTTP 409 if the same key has a different payload.
        """
        if not tenant_id.strip():
            raise ValueError("tenant_id must be non-empty")
        if not idempotency_key.strip():
            raise ValueError("idempotency_key must be non-empty")

        payload_json = _canonical_json(payload)
        audit_checksum = _compute_audit_checksum(payload_json)

        existing = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()

        if existing is not None:
            record = self._row_to_record(existing)
            if record.audit_checksum != audit_checksum:
                raise IdempotencyConflictError(
                    f"Idempotency-Key {idempotency_key!r} already used with different payload"
                )
            return record, False

        now_iso = _utc_now_iso()
        record_id = f"chk_{uuid.uuid4().hex}"
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE_NAME} (
                id, tenant_id, idempotency_key, status, payload_json,
                audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record_id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                audit_checksum,
                now_iso,
                now_iso,
            ),
        )
        self._conn.commit()
        return (
            SearchCheckpointRecord(
                id=record_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload_json=payload_json,
                audit_checksum=audit_checksum,
                created_at=now_iso,
                updated_at=now_iso,
            ),
            True,
        )

    def get_checkpoint(self, *, tenant_id: str, checkpoint_id: str) -> SearchCheckpointRecord | None:
        """Fetch checkpoint strictly scoped to tenant_id (cross-tenant returns None -> 404)."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE id = ? AND tenant_id = ?
            """,
            (checkpoint_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_checkpoints(self, *, tenant_id: str, limit: int = 50) -> list[SearchCheckpointRecord]:
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, min(limit, 500))),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def update_status(
        self,
        *,
        tenant_id: str,
        checkpoint_id: str,
        status: str,
    ) -> SearchCheckpointRecord | None:
        now_iso = _utc_now_iso()
        cursor = self._conn.execute(
            f"""
            UPDATE {SQLITE_TABLE_NAME}
            SET status = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (status, now_iso, checkpoint_id, tenant_id),
        )
        self._conn.commit()
        if cursor.rowcount == 0:
            return None
        return self.get_checkpoint(tenant_id=tenant_id, checkpoint_id=checkpoint_id)

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True


# ---------------------------------------------------------------------------
# Thin Adapter Orchestrator
# ---------------------------------------------------------------------------


class R24HybridSearchAdapter:
    """Thin adapter for R13-F14 (OWN-07 contracts.search.hybrid.http.v1)."""

    def __init__(
        self,
        *,
        engine: TenantHybridSearchEngine | None = None,
        checkpoint_store: SQLiteCheckpointStore | None = None,
        rbac: RBACAuthorizer | None = None,
        otel: OTelRingBuffer | None = None,
        feature_flags: FeatureFlags | None = None,
        upstream_client: UpstreamR24Client | None = None,
    ) -> None:
        self.feature_flags = feature_flags or FeatureFlags()
        self.engine = engine or TenantHybridSearchEngine()
        self.checkpoint_store = checkpoint_store or SQLiteCheckpointStore(":memory:")
        self.rbac = rbac or RBACAuthorizer(enforced=self.feature_flags.rbac_enforced)
        self.otel = otel or OTelRingBuffer(enabled=self.feature_flags.otel_tracing_enabled)
        self.upstream_client = upstream_client
        self._recent_events: deque[CloudEventEnvelope] = deque(maxlen=256)

    @property
    def recent_events(self) -> list[CloudEventEnvelope]:
        return list(self._recent_events)

    def build_cloudevent(
        self,
        *,
        tenant_id: str,
        subject: str,
        correlation_id: str,
        operation: str,
        status: str,
        audit_checksum: str,
        latency_ms: float,
        lexical_hits: int = 0,
        vector_hits: int = 0,
        fused_hits: int = 0,
        degraded_fallback_used: bool = False,
        checkpoint_id: str | None = None,
        idempotency_key: str | None = None,
        error_envelope: ErrorEnvelope | None = None,
    ) -> CloudEventEnvelope:
        event = CloudEventEnvelope(
            id=f"evt_{uuid.uuid4().hex}",
            time=_utc_now_iso(),
            subject=subject,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            data={
                "feature_id": FEATURE_ID,
                "contract": CONTRACT_NAME,
                "owner": OWNER_CODE,
                "domain": OWNERSHIP_DOMAIN,
                "operation": operation,
                "status": status,
                "checkpoint_id": checkpoint_id,
                "idempotency_key": idempotency_key,
                "audit_checksum": audit_checksum,
                "metrics": {
                    "latency_ms": max(0.0, round(latency_ms, 4)),
                    "lexical_hits": lexical_hits,
                    "vector_hits": vector_hits,
                    "fused_hits": fused_hits,
                    "degraded_fallback_used": degraded_fallback_used,
                },
                "error_envelope": error_envelope.to_dict() if error_envelope is not None else None,
            },
        )
        self._recent_events.append(event)
        return event

    async def index_documents(
        self,
        *,
        auth: AuthContext,
        documents: Sequence[Mapping[str, Any]],
        idempotency_key: str,
        correlation_id: str,
    ) -> tuple[SearchCheckpointRecord, bool, CloudEventEnvelope]:
        started = time.perf_counter()
        self.rbac.authorize(auth, Permission.INDEX_WRITE)

        if not documents:
            raise ValueError("documents list must not be empty")

        parsed_docs: list[SearchDocument] = []
        serialized_docs: list[dict[str, Any]] = []
        for raw in documents:
            doc_id = str(raw.get("doc_id", "")).strip()
            title = str(raw.get("title", "")).strip()
            content = str(raw.get("content", "")).strip()
            if not doc_id or (not title and not content):
                raise ValueError("Each document requires doc_id and title or content")
            metadata = raw.get("metadata") or {}
            if not isinstance(metadata, Mapping):
                raise ValueError("Document metadata must be an object")
            raw_vec = raw.get("vector")
            vector: tuple[float, ...] | None = None
            if raw_vec is not None:
                if not isinstance(raw_vec, Sequence) or isinstance(raw_vec, (str, bytes)):
                    raise ValueError("Document vector must be a sequence of numbers")
                vector = tuple(float(x) for x in raw_vec)
            parsed_docs.append(
                SearchDocument(
                    doc_id=doc_id,
                    tenant_id=auth.tenant_id,
                    title=title,
                    content=content,
                    metadata=dict(metadata),
                    vector=vector,
                )
            )
            serialized_docs.append(
                {
                    "doc_id": doc_id,
                    "title": title,
                    "content": content,
                    "metadata": dict(metadata),
                    "has_vector": vector is not None,
                }
            )

        checkpoint_payload = {
            "operation": "index",
            "document_count": len(serialized_docs),
            "documents": serialized_docs,
        }

        record, created = self.checkpoint_store.create_or_get_checkpoint(
            tenant_id=auth.tenant_id,
            idempotency_key=idempotency_key,
            status="synced",
            payload=checkpoint_payload,
        )

        if created:
            self.engine.index_batch(parsed_docs)

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        event = self.build_cloudevent(
            tenant_id=auth.tenant_id,
            subject=f"checkpoint/{record.id}",
            correlation_id=correlation_id,
            operation="index",
            status=record.status,
            audit_checksum=record.audit_checksum,
            latency_ms=elapsed_ms,
            fused_hits=len(parsed_docs),
            checkpoint_id=record.id,
            idempotency_key=idempotency_key,
        )
        self.otel.emit(
            "r24.index_documents",
            duration_ms=elapsed_ms,
            trace_id=correlation_id,
            attributes={
                "tenant_id": auth.tenant_id,
                "document_count": len(parsed_docs),
                "created": created,
                "checkpoint_id": record.id,
            },
        )
        return record, created, event

    async def create_sync_checkpoint(
        self,
        *,
        auth: AuthContext,
        idempotency_key: str,
        payload: Mapping[str, Any],
        correlation_id: str,
        status: str = "synced",
    ) -> tuple[SearchCheckpointRecord, bool, CloudEventEnvelope]:
        started = time.perf_counter()
        self.rbac.authorize(auth, Permission.INDEX_WRITE)

        record, created = self.checkpoint_store.create_or_get_checkpoint(
            tenant_id=auth.tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=payload,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        event = self.build_cloudevent(
            tenant_id=auth.tenant_id,
            subject=f"checkpoint/{record.id}",
            correlation_id=correlation_id,
            operation="sync_checkpoint",
            status=record.status,
            audit_checksum=record.audit_checksum,
            latency_ms=elapsed_ms,
            checkpoint_id=record.id,
            idempotency_key=idempotency_key,
        )
        self.otel.emit(
            "r24.create_sync_checkpoint",
            duration_ms=elapsed_ms,
            trace_id=correlation_id,
            attributes={
                "tenant_id": auth.tenant_id,
                "checkpoint_id": record.id,
                "created": created,
            },
        )
        return record, created, event

    async def get_sync_checkpoint(
        self,
        *,
        auth: AuthContext,
        checkpoint_id: str,
        correlation_id: str,
    ) -> SearchCheckpointRecord | None:
        started = time.perf_counter()
        self.rbac.authorize(auth, Permission.SEARCH_READ)
        record = self.checkpoint_store.get_checkpoint(
            tenant_id=auth.tenant_id,
            checkpoint_id=checkpoint_id,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self.otel.emit(
            "r24.get_sync_checkpoint",
            duration_ms=elapsed_ms,
            trace_id=correlation_id,
            attributes={
                "tenant_id": auth.tenant_id,
                "checkpoint_id": checkpoint_id,
                "found": record is not None,
            },
        )
        return record

    async def hybrid_search(
        self,
        *,
        auth: AuthContext,
        query: str,
        correlation_id: str,
        query_vector: Sequence[float] | None = None,
        top_k: int = 10,
        w_lex: float = 0.5,
        w_vec: float = 0.5,
        rrf_k: int = DEFAULT_RRF_K,
        filters: Mapping[str, Any] | None = None,
    ) -> tuple[HybridSearchResponse, CloudEventEnvelope]:
        started = time.perf_counter()
        self.rbac.authorize(auth, Permission.SEARCH_READ)

        if not self.feature_flags.hybrid_search_enabled:
            raise UpstreamProviderError(
                "Hybrid search feature flag is disabled",
                status_code=503,
                retryable=False,
                details={"feature_flag": "hybrid_search_enabled"},
            )

        degraded_fallback_used = False
        error_envelope: ErrorEnvelope | None = None
        upstream_hits: list[HybridSearchHit] | None = None

        if self.feature_flags.upstream_r24_enabled and self.upstream_client is not None:
            upstream_payload: dict[str, Any] = {
                "q": query,
                "limit": top_k,
                "w_lex": w_lex,
                "w_vec": w_vec,
                "rrf_k": rrf_k,
            }
            if query_vector is not None:
                upstream_payload["vector"] = list(query_vector)
            if filters:
                upstream_payload["filter"] = dict(filters)

            try:
                raw_upstream = await self.upstream_client.hybrid_search(
                    tenant_id=auth.tenant_id,
                    payload=upstream_payload,
                    correlation_id=correlation_id,
                )
                raw_hits = raw_upstream.get("hits", [])
                upstream_hits = [
                    HybridSearchHit(
                        doc_id=str(item["doc_id"]),
                        tenant_id=auth.tenant_id,
                        title=str(item.get("title", "")),
                        content=str(item.get("content", "")),
                        metadata=dict(item.get("metadata", {})),
                        rrf_score=float(item.get("rrf_score", 0.0)),
                        bm25_score=float(item.get("bm25_score", 0.0)),
                        vector_score=float(item.get("vector_score", 0.0)),
                        lexical_rank=item.get("lexical_rank"),
                        vector_rank=item.get("vector_rank"),
                    )
                    for item in raw_hits
                    if isinstance(item, Mapping)
                    and item.get("tenant_id", auth.tenant_id) == auth.tenant_id
                ]
            except UpstreamProviderError as exc:
                error_envelope = ErrorEnvelope(
                    code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                    retryable=exc.retryable,
                    degraded_fallback_used=self.feature_flags.local_fallback_enabled,
                    correlation_id=correlation_id,
                    details={
                        "reason": str(exc),
                        "status_code": exc.status_code,
                        "circuit_state": self.upstream_client.circuit_breaker.state.value,
                        **exc.details,
                    },
                )
                if not self.feature_flags.local_fallback_enabled:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    self.otel.emit(
                        "r24.hybrid_search",
                        duration_ms=elapsed_ms,
                        status="ERROR",
                        trace_id=correlation_id,
                        attributes={
                            "tenant_id": auth.tenant_id,
                            "error_code": ERROR_CODE_PROVIDER_UNAVAILABLE,
                            "degraded_fallback_used": False,
                        },
                    )
                    raise
                degraded_fallback_used = True

        if upstream_hits is not None:
            hits = upstream_hits[:top_k]
            lex_count = len(hits)
            vec_count = len(hits)
        else:
            hits, lex_count, vec_count = self.engine.search(
                tenant_id=auth.tenant_id,
                query=query,
                query_vector=query_vector,
                top_k=top_k,
                w_lex=w_lex,
                w_vec=w_vec,
                rrf_k=rrf_k,
                filters=filters,
                quantized_ann_enabled=self.feature_flags.quantized_ann_enabled,
            )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        response = HybridSearchResponse(
            tenant_id=auth.tenant_id,
            query=query,
            hits=tuple(hits),
            lexical_hits_count=lex_count,
            vector_hits_count=vec_count,
            latency_ms=elapsed_ms,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            error_envelope=error_envelope,
        )

        checksum = _compute_audit_checksum(
            _canonical_json(
                {
                    "tenant_id": auth.tenant_id,
                    "query": query,
                    "hit_ids": [h.doc_id for h in hits],
                    "degraded_fallback_used": degraded_fallback_used,
                }
            )
        )
        event = self.build_cloudevent(
            tenant_id=auth.tenant_id,
            subject=f"search/{auth.tenant_id}",
            correlation_id=correlation_id,
            operation="fallback_search" if degraded_fallback_used else "search",
            status="degraded" if degraded_fallback_used else "completed",
            audit_checksum=checksum,
            latency_ms=elapsed_ms,
            lexical_hits=lex_count,
            vector_hits=vec_count,
            fused_hits=len(hits),
            degraded_fallback_used=degraded_fallback_used,
            error_envelope=error_envelope,
        )
        self.otel.emit(
            "r24.hybrid_search",
            duration_ms=elapsed_ms,
            status="OK",
            trace_id=correlation_id,
            attributes={
                "tenant_id": auth.tenant_id,
                "fused_hits": len(hits),
                "degraded_fallback_used": degraded_fallback_used,
            },
        )
        return response, event

    async def aclose(self) -> None:
        self.checkpoint_store.close()
        if self.upstream_client is not None:
            await self.upstream_client.aclose()


# ---------------------------------------------------------------------------
# aiohttp AppKey & REST + SSE Handlers
# ---------------------------------------------------------------------------

ADAPTER_APP_KEY: web.AppKey[R24HybridSearchAdapter] = web.AppKey(
    "r24_hybrid_search_adapter",
    R24HybridSearchAdapter,
)


def _extract_auth_context(request: web.Request) -> AuthContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject_id = request.headers.get("X-Subject-Id", "").strip()
    raw_roles = request.headers.get("X-Roles", "").strip()
    roles = tuple(r.strip().lower() for r in raw_roles.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token", "").strip() or None
    if not tenant_id or not subject_id:
        raise UnauthenticatedError("Headers X-Tenant-Id and X-Subject-Id are required")
    return AuthContext(
        tenant_id=tenant_id,
        subject_id=subject_id,
        roles=roles,
        zed_token=zed_token,
    )


def _extract_correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-Id", "").strip() or f"corr_{uuid.uuid4().hex}"


def _json_error(
    *,
    status: int,
    code: str,
    message: str,
    correlation_id: str,
    retryable: bool = False,
    degraded_fallback_used: bool = False,
    details: dict[str, Any] | None = None,
) -> web.Response:
    envelope = ErrorEnvelope(
        code=code,
        retryable=retryable,
        degraded_fallback_used=degraded_fallback_used,
        correlation_id=correlation_id,
        details={"message": message, **(details or {})},
    )
    return web.json_response(envelope.to_dict(), status=status)


async def _handle_index_documents(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key:
            return _json_error(
                status=400,
                code="OWN07_MISSING_IDEMPOTENCY_KEY",
                message="Idempotency-Key header is required",
                correlation_id=correlation_id,
            )
        body = await request.json()
        if not isinstance(body, Mapping) or not isinstance(body.get("documents"), list):
            return _json_error(
                status=400,
                code="OWN07_INVALID_PAYLOAD",
                message="JSON body must contain a 'documents' array",
                correlation_id=correlation_id,
            )
        record, created, event = await adapter.index_documents(
            auth=auth,
            documents=body["documents"],
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )
        return web.json_response(
            {
                "checkpoint": record.to_dict(),
                "idempotent_replay": not created,
                "cloudevent": event.to_dict(),
            },
            status=201 if created else 200,
        )
    except UnauthenticatedError as exc:
        return _json_error(
            status=401,
            code="OWN07_UNAUTHENTICATED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except PermissionDeniedError as exc:
        return _json_error(
            status=403,
            code="OWN07_FORBIDDEN",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except IdempotencyConflictError as exc:
        return _json_error(
            status=409,
            code="OWN07_IDEMPOTENCY_CONFLICT",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        return _json_error(
            status=400,
            code="OWN07_INVALID_PAYLOAD",
            message=str(exc),
            correlation_id=correlation_id,
        )


async def _handle_hybrid_search(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        body = await request.json()
        if not isinstance(body, Mapping):
            raise ValueError("Request body must be a JSON object")
        query = str(body.get("query", "")).strip()
        if not query:
            raise ValueError("Field 'query' must be a non-empty string")
        raw_vector = body.get("vector")
        query_vector: tuple[float, ...] | None = None
        if raw_vector is not None:
            if not isinstance(raw_vector, list):
                raise ValueError("Field 'vector' must be a list of numbers")
            query_vector = tuple(float(x) for x in raw_vector)
        top_k = int(body.get("top_k", 10))
        w_lex = float(body.get("w_lex", 0.5))
        w_vec = float(body.get("w_vec", 0.5))
        rrf_k = int(body.get("rrf_k", DEFAULT_RRF_K))
        filters = body.get("filters")
        if filters is not None and not isinstance(filters, Mapping):
            raise ValueError("Field 'filters' must be an object")

        search_resp, event = await adapter.hybrid_search(
            auth=auth,
            query=query,
            correlation_id=correlation_id,
            query_vector=query_vector,
            top_k=top_k,
            w_lex=w_lex,
            w_vec=w_vec,
            rrf_k=rrf_k,
            filters=filters,
        )
        payload = search_resp.to_dict()
        payload["cloudevent"] = event.to_dict()
        return web.json_response(payload, status=200)
    except UnauthenticatedError as exc:
        return _json_error(
            status=401,
            code="OWN07_UNAUTHENTICATED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except PermissionDeniedError as exc:
        return _json_error(
            status=403,
            code="OWN07_FORBIDDEN",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except SSRFValidationError as exc:
        return _json_error(
            status=400,
            code="OWN07_SSRF_BLOCKED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except UpstreamProviderError as exc:
        return _json_error(
            status=503,
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            message=str(exc),
            correlation_id=correlation_id,
            retryable=exc.retryable,
            degraded_fallback_used=False,
            details=exc.details,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        return _json_error(
            status=400,
            code="OWN07_INVALID_PAYLOAD",
            message=str(exc),
            correlation_id=correlation_id,
        )


async def _handle_create_checkpoint(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key:
            return _json_error(
                status=400,
                code="OWN07_MISSING_IDEMPOTENCY_KEY",
                message="Idempotency-Key header is required",
                correlation_id=correlation_id,
            )
        body = await request.json()
        if not isinstance(body, Mapping):
            raise ValueError("Request body must be a JSON object")
        status_val = str(body.get("status", "synced"))
        payload = body.get("payload", body)
        if not isinstance(payload, Mapping):
            raise ValueError("Field 'payload' must be an object")

        record, created, event = await adapter.create_sync_checkpoint(
            auth=auth,
            idempotency_key=idempotency_key,
            payload=payload,
            correlation_id=correlation_id,
            status=status_val,
        )
        return web.json_response(
            {
                "checkpoint": record.to_dict(),
                "idempotent_replay": not created,
                "cloudevent": event.to_dict(),
            },
            status=201 if created else 200,
        )
    except UnauthenticatedError as exc:
        return _json_error(
            status=401,
            code="OWN07_UNAUTHENTICATED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except PermissionDeniedError as exc:
        return _json_error(
            status=403,
            code="OWN07_FORBIDDEN",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except IdempotencyConflictError as exc:
        return _json_error(
            status=409,
            code="OWN07_IDEMPOTENCY_CONFLICT",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        return _json_error(
            status=400,
            code="OWN07_INVALID_PAYLOAD",
            message=str(exc),
            correlation_id=correlation_id,
        )


async def _handle_get_checkpoint(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    checkpoint_id = request.match_info["checkpoint_id"]
    try:
        auth = _extract_auth_context(request)
        record = await adapter.get_sync_checkpoint(
            auth=auth,
            checkpoint_id=checkpoint_id,
            correlation_id=correlation_id,
        )
        if record is None:
            return _json_error(
                status=404,
                code="OWN07_NOT_FOUND",
                message=f"Checkpoint {checkpoint_id!r} not found",
                correlation_id=correlation_id,
            )
        return web.json_response({"checkpoint": record.to_dict()}, status=200)
    except UnauthenticatedError as exc:
        return _json_error(
            status=401,
            code="OWN07_UNAUTHENTICATED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except PermissionDeniedError as exc:
        return _json_error(
            status=403,
            code="OWN07_FORBIDDEN",
            message=str(exc),
            correlation_id=correlation_id,
        )


async def _handle_list_checkpoints(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        adapter.rbac.authorize(auth, Permission.SEARCH_READ)
        limit = int(request.query.get("limit", "50"))
        records = adapter.checkpoint_store.list_checkpoints(tenant_id=auth.tenant_id, limit=limit)
        return web.json_response(
            {"checkpoints": [rec.to_dict() for rec in records], "count": len(records)},
            status=200,
        )
    except UnauthenticatedError as exc:
        return _json_error(
            status=401,
            code="OWN07_UNAUTHENTICATED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except PermissionDeniedError as exc:
        return _json_error(
            status=403,
            code="OWN07_FORBIDDEN",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except ValueError as exc:
        return _json_error(
            status=400,
            code="OWN07_INVALID_QUERY",
            message=str(exc),
            correlation_id=correlation_id,
        )


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        adapter.rbac.authorize(auth, Permission.SEARCH_READ)
    except UnauthenticatedError as exc:
        return _json_error(
            status=401,
            code="OWN07_UNAUTHENTICATED",
            message=str(exc),
            correlation_id=correlation_id,
        )
    except PermissionDeniedError as exc:
        return _json_error(
            status=403,
            code="OWN07_FORBIDDEN",
            message=str(exc),
            correlation_id=correlation_id,
        )

    if not adapter.feature_flags.sse_streaming_enabled:
        return _json_error(
            status=503,
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            message="SSE progress streaming is disabled",
            correlation_id=correlation_id,
            retryable=False,
        )

    checkpoint_id = request.match_info.get("checkpoint_id")
    if checkpoint_id is not None:
        record = adapter.checkpoint_store.get_checkpoint(
            tenant_id=auth.tenant_id,
            checkpoint_id=checkpoint_id,
        )
        if record is None:
            return _json_error(
                status=404,
                code="OWN07_NOT_FOUND",
                message=f"Checkpoint {checkpoint_id!r} not found",
                correlation_id=correlation_id,
            )
    else:
        record = None

    started = time.perf_counter()
    resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": correlation_id,
        },
    )
    await resp.prepare(request)

    doc_count = adapter.engine.tenant_document_count(auth.tenant_id)
    stages = (
        ("queued", 25, "Initialized tenant search sync stream"),
        ("indexing", 75, f"Verified {doc_count} indexed documents for tenant"),
        ("synced", 100, "Hybrid lexical-vector index synchronized"),
    )
    for stage_status, percent, message in stages:
        frame = json.dumps(
            {
                "stage": stage_status,
                "progress_pct": percent,
                "message": message,
                "tenant_id": auth.tenant_id,
                "checkpoint_id": record.id if record is not None else None,
            },
            separators=(",", ":"),
        )
        await resp.write(f"event: progress\ndata: {frame}\n\n".encode("utf-8"))

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    checksum = (
        record.audit_checksum
        if record is not None
        else _compute_audit_checksum(
            _canonical_json({"tenant_id": auth.tenant_id, "doc_count": doc_count})
        )
    )
    event = adapter.build_cloudevent(
        tenant_id=auth.tenant_id,
        subject=f"stream/{record.id}" if record is not None else f"stream/{auth.tenant_id}",
        correlation_id=correlation_id,
        operation="sync_checkpoint",
        status=record.status if record is not None else "synced",
        audit_checksum=checksum,
        latency_ms=elapsed_ms,
        fused_hits=doc_count,
        checkpoint_id=record.id if record is not None else None,
        idempotency_key=record.idempotency_key if record is not None else None,
    )
    await resp.write(
        f"event: cloudevent\ndata: {json.dumps(event.to_dict(), separators=(',', ':'))}\n\n".encode(
            "utf-8"
        )
    )
    await resp.write(b'event: complete\ndata: {"done":true}\n\n')
    await resp.write_eof()

    adapter.otel.emit(
        "r24.sse_stream",
        duration_ms=elapsed_ms,
        trace_id=correlation_id,
        attributes={
            "tenant_id": auth.tenant_id,
            "checkpoint_id": record.id if record is not None else None,
        },
    )
    return resp


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    circuit_state = (
        adapter.upstream_client.circuit_breaker.state.value
        if adapter.upstream_client is not None
        else "disabled"
    )
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_CODE,
            "domain": OWNERSHIP_DOMAIN,
            "contract": CONTRACT_NAME,
            "status": "ok",
            "circuit_state": circuit_state,
            "otel_buffered_spans": len(adapter.otel),
            "feature_flags": {
                "hybrid_search_enabled": adapter.feature_flags.hybrid_search_enabled,
                "quantized_ann_enabled": adapter.feature_flags.quantized_ann_enabled,
                "local_fallback_enabled": adapter.feature_flags.local_fallback_enabled,
                "sse_streaming_enabled": adapter.feature_flags.sse_streaming_enabled,
                "rbac_enforced": adapter.feature_flags.rbac_enforced,
                "otel_tracing_enabled": adapter.feature_flags.otel_tracing_enabled,
                "upstream_r24_enabled": adapter.feature_flags.upstream_r24_enabled,
            },
        },
        status=200,
    )


def register_r24_hybrid_search_routes(
    app: web.Application,
    adapter: R24HybridSearchAdapter,
) -> web.Application:
    """Register R13-F14 REST and SSE routes on an aiohttp Application using web.AppKey."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(f"{ENDPOINT_BASE}/documents", _handle_index_documents)
    app.router.add_post(f"{ENDPOINT_BASE}/search", _handle_hybrid_search)
    app.router.add_post(f"{ENDPOINT_BASE}/checkpoints", _handle_create_checkpoint)
    app.router.add_get(f"{ENDPOINT_BASE}/checkpoints", _handle_list_checkpoints)
    app.router.add_get(f"{ENDPOINT_BASE}/checkpoints/{{checkpoint_id}}", _handle_get_checkpoint)
    app.router.add_get(f"{ENDPOINT_BASE}/stream", _handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_BASE}/checkpoints/{{checkpoint_id}}/stream", _handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_BASE}/health", _handle_health)

    async def _cleanup(application: web.Application) -> None:
        await application[ADAPTER_APP_KEY].aclose()

    app.on_cleanup.append(_cleanup)
    return app


def create_r24_hybrid_search_app(
    adapter: R24HybridSearchAdapter | None = None,
) -> web.Application:
    """Factory creating an aiohttp Application configured for R13-F14."""
    app = web.Application()
    return register_r24_hybrid_search_routes(app, adapter or R24HybridSearchAdapter())
