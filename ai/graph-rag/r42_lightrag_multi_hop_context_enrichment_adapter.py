"""R13-F28: R42 LightRAG Multi-Hop Context Enrichment Adapter (OWN-08).

Thin adapter implementing contract ``contracts.rag.graph.http.v1`` for
``supervideodownloader`` with:
- Tenant-isolated LightRAG incremental entity/edge extraction and 2-hop hybrid
  BFS graph traversal with cycle protection and Reciprocal Rank Fusion (RRF).
- SQLite persistence table ``supervideodownloader_graph_sync_entities_f28`` with
  strict ``UNIQUE(tenant_id, idempotency_key)`` deduplication (201/200/409) and
  cross-tenant IDOR protection (404).
- SSRF validation on upstream R42 endpoints, standalone RBAC with 60s ZedToken
  read cache and fail-closed writes.
- Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx, structured
  ``OWN08_PROVIDER_UNAVAILABLE`` error envelope, and deterministic local 2-hop
  graph fallback.
- Non-blocking 1000-event OTel ring buffer emitter and static feature flags.
- aiohttp REST + SSE progress streaming API.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import random
import re
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F28"
OWNER_ID = "R42"
OWNER_DOMAIN = "OWN-08"
CONTRACT_ID = "contracts.rag.graph.http.v1"
CLOUDEVENT_TYPE = "com.aether.r13.r42_lightrag_multi_hop_context_enrichment.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r42-lightrag-multi-hop-context-enrichment"
ENDPOINT_PATH = "/api/v2/supervideodownloader/r42-lightrag-multi-hop-context-enrichment"
SQLITE_TABLE_NAME = "supervideodownloader_graph_sync_entities_f28"
PROVIDER_UNAVAILABLE_CODE = "OWN08_PROVIDER_UNAVAILABLE"
QUERY_P95_SLA_MS = 200.0
FALLBACK_SLA_MS = 500.0

_TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{1,}")
_PHRASE_PATTERN = re.compile(r"\b(?:[A-Z][a-zA-Z0-9]+(?:\s+[A-Z][a-zA-Z0-9]+){0,2})\b")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "into",
        "over",
        "under",
        "about",
        "video",
        "audio",
        "download",
        "file",
        "http",
        "https",
        "www",
        "com",
        "org",
        "net",
        "are",
        "was",
        "were",
        "have",
        "has",
        "had",
        "not",
        "but",
        "you",
        "your",
        "our",
        "their",
        "all",
        "any",
        "can",
        "will",
        "just",
        "more",
        "than",
    }
)
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
        "0.0.0.0",
    }
)
_BLOCKED_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal", ".home.arpa")


class CircuitBreakerState(StrEnum):
    """States of the upstream R42 circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True, slots=True)
class StaticFeatureFlags:
    """Static feature flags for R13-F28 ([SES-3])."""

    enable_remote_r42_enrichment: bool = True
    enable_local_fallback: bool = True
    enable_sse_streaming: bool = True
    enable_otel_tracing: bool = True
    max_hops: int = 2
    rrf_k: int = 60

    def to_dict(self) -> dict[str, bool | int]:
        return {
            "enable_remote_r42_enrichment": self.enable_remote_r42_enrichment,
            "enable_local_fallback": self.enable_local_fallback,
            "enable_sse_streaming": self.enable_sse_streaming,
            "enable_otel_tracing": self.enable_otel_tracing,
            "max_hops": self.max_hops,
            "rrf_k": self.rrf_k,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Structured error payload for OWN-08 failures and fallbacks ([SES-2])."""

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


class AdapterError(Exception):
    """Base error for R42 LightRAG Multi-Hop Context Enrichment adapter."""


class SSRFValidationError(AdapterError):
    """Raised when an upstream URL violates SSRF safety rules."""


class IdempotencyConflictError(AdapterError):
    """Raised when an Idempotency-Key is reused with a different payload."""


class TenantNotFoundError(AdapterError):
    """Raised when a record does not exist within the caller's tenant scope."""


class AuthorizationError(AdapterError):
    """Raised when RBAC / ZedToken authorization denies a request."""


class CircuitBreakerOpenError(AdapterError):
    """Raised when the upstream circuit breaker is open."""


class ProviderUnavailableError(AdapterError):
    """Raised when upstream R42 provider is unavailable after retries."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = True,
        status_code: int | None = None,
        attempts: int = 1,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code
        self.attempts = attempts


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_blocked_ip(ip.ipv4_mapped):
            return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _extract_valid_port(parsed: Any) -> tuple[bool, int | None]:
    try:
        return True, parsed.port
    except ValueError:
        return False, None


def validate_upstream_url(
    url: str,
    *,
    allow_http_for_trusted_hosts: frozenset[str] = frozenset(),
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Validate an upstream R42 URL against SSRF rules ([SES-1]).

    Blocks non-HTTPS schemes (unless host is explicitly trusted for HTTP),
    embedded credentials, control characters, loopback/private/link-local/
    metadata IP literals, internal host suffixes, and DNS answers resolving
    to blocked IP ranges.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise SSRFValidationError("Upstream URL contains forbidden control characters.")

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Upstream URL must include a valid hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Upstream URL must not contain embedded credentials.")

    port_valid, port = _extract_valid_port(parsed)
    if not port_valid:
        raise SSRFValidationError("Upstream URL contains an invalid port.")
    if port is not None and not (1 <= port <= 65535):
        raise SSRFValidationError("Upstream URL port is out of valid range.")

    trusted_hosts = frozenset(h.strip().lower().rstrip(".") for h in allow_http_for_trusted_hosts)
    if scheme == "http":
        if hostname not in trusted_hosts:
            raise SSRFValidationError("Plaintext HTTP is not permitted for untrusted hosts.")
    elif scheme != "https":
        raise SSRFValidationError(f"Unsupported URL scheme: {scheme!r}.")

    if hostname in _BLOCKED_HOSTNAMES and hostname not in trusted_hosts:
        raise SSRFValidationError(f"Blocked internal or metadata hostname: {hostname!r}.")

    if any(hostname.endswith(suffix) for suffix in _BLOCKED_SUFFIXES) and hostname not in trusted_hosts:
        raise SSRFValidationError(f"Blocked internal hostname suffix: {hostname!r}.")

    ip_literal = _try_parse_ip(hostname)
    if ip_literal is not None:
        if _is_blocked_ip(ip_literal) and hostname not in trusted_hosts:
            raise SSRFValidationError(f"Blocked private or reserved IP address: {hostname!r}.")
        return url.strip()

    if dns_resolver is not None and hostname not in trusted_hosts:
        resolved_ips = dns_resolver(hostname)
        if not resolved_ips:
            raise SSRFValidationError(f"DNS resolution returned no addresses for {hostname!r}.")
        for raw_ip in resolved_ips:
            parsed_ip = _try_parse_ip(raw_ip)
            if parsed_ip is None or _is_blocked_ip(parsed_ip):
                raise SSRFValidationError(
                    f"Hostname {hostname!r} resolved to blocked address {raw_ip!r}."
                )

    return url.strip()


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Caller identity and authorization context."""

    principal_id: str
    tenant_id: str
    roles: tuple[str, ...] = ("viewer",)
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class RbacDecision:
    """Result of an RBAC authorization check."""

    allowed: bool
    reason: str
    cached: bool
    zed_token: str
    evaluated_at: float


class StandaloneRbacAuthorizer:
    """Standalone RBAC with 60s ZedToken read cache and fail-closed writes ([SES-1])."""

    _ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
        "viewer": frozenset({"graph:read"}),
        "reader": frozenset({"graph:read"}),
        "editor": frozenset({"graph:read", "graph:write"}),
        "writer": frozenset({"graph:read", "graph:write"}),
        "ingester": frozenset({"graph:read", "graph:write"}),
        "admin": frozenset({"graph:read", "graph:write", "graph:admin"}),
        "owner": frozenset({"graph:read", "graph:write", "graph:admin"}),
    }

    def __init__(
        self,
        *,
        read_cache_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        policy_checker: Callable[[AuthContext, str], bool] | None = None,
    ) -> None:
        self._read_cache_ttl = read_cache_ttl_seconds
        self._clock = clock
        self._policy_checker = policy_checker
        self._read_cache: dict[tuple[str, str, str, str], tuple[RbacDecision, float]] = {}

    def authorize(self, auth: AuthContext, action: str) -> RbacDecision:
        """Authorize ``action`` for ``auth``.

        - Read actions (``graph:read``) use a 60s ``ZedToken`` cache.
        - Write actions (``graph:write``, ``graph:admin``) never use cache and
          fail closed on missing token, insufficient roles, or policy errors.
        """
        now = self._clock()
        if not auth.tenant_id.strip() or not auth.principal_id.strip():
            raise AuthorizationError("Missing tenant_id or principal_id in auth context.")

        is_read = action == "graph:read"
        token = (auth.zed_token or "").strip()

        if is_read and token:
            cache_key = (auth.tenant_id, auth.principal_id, action, token)
            cached_entry = self._read_cache.get(cache_key)
            if cached_entry is not None:
                decision, expires_at = cached_entry
                if now < expires_at:
                    if not decision.allowed:
                        raise AuthorizationError(decision.reason)
                    return RbacDecision(
                        allowed=True,
                        reason=decision.reason,
                        cached=True,
                        zed_token=decision.zed_token,
                        evaluated_at=decision.evaluated_at,
                    )
                self._read_cache.pop(cache_key, None)

        if not is_read and not token:
            raise AuthorizationError("Fail-closed write denied: missing ZedToken.")

        granted: set[str] = set()
        for role in auth.roles:
            granted.update(self._ROLE_PERMISSIONS.get(role.strip().lower(), frozenset()))

        role_allowed = action in granted
        if not role_allowed:
            raise AuthorizationError(
                f"Principal {auth.principal_id!r} lacks permission {action!r} "
                f"for tenant {auth.tenant_id!r}."
            )

        if self._policy_checker is not None:
            try:
                backend_allowed = bool(self._policy_checker(auth, action))
            except Exception as exc:
                raise AuthorizationError(
                    f"Fail-closed authorization error for action {action!r}: {exc}"
                ) from exc
            if not backend_allowed:
                raise AuthorizationError(
                    f"Policy checker denied action {action!r} for principal {auth.principal_id!r}."
                )

        effective_token = token or f"zt_{uuid.uuid4().hex[:16]}"
        decision = RbacDecision(
            allowed=True,
            reason="authorized",
            cached=False,
            zed_token=effective_token,
            evaluated_at=now,
        )

        if is_read and token:
            cache_key = (auth.tenant_id, auth.principal_id, action, token)
            self._read_cache[cache_key] = (decision, now + self._read_cache_ttl)

        return decision

    def cache_size(self) -> int:
        return len(self._read_cache)

    def clear_cache(self) -> None:
        self._read_cache.clear()


@dataclass(frozen=True, slots=True)
class OtelSpan:
    """Immutable OpenTelemetry-compatible span stored in the ring buffer."""

    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, str | int | float | bool], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "attributes": dict(self.attributes),
        }


class OtelRingBufferEmitter:
    """Non-blocking OTel span emitter backed by a bounded 1000-event ring buffer ([SES-3])."""

    def __init__(self, *, capacity: int = 1000, enabled: bool = True) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._enabled = enabled
        self._buffer: deque[OtelSpan] = deque(maxlen=capacity)
        self._dropped_count = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    def emit(
        self,
        name: str,
        *,
        start_time_ns: int,
        end_time_ns: int,
        status: str = "OK",
        attributes: dict[str, str | int | float | bool] | None = None,
        trace_id: str | None = None,
    ) -> OtelSpan | None:
        if not self._enabled:
            return None
        if len(self._buffer) == self._capacity:
            self._dropped_count += 1
        duration_ms = max(0.0, (end_time_ns - start_time_ns) / 1_000_000.0)
        attr_items = tuple(sorted((attributes or {}).items()))
        span = OtelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_ns=start_time_ns,
            end_time_ns=end_time_ns,
            duration_ms=round(duration_ms, 4),
            status=status,
            attributes=attr_items,
        )
        self._buffer.append(span)
        return span

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: dict[str, str | int | float | bool] | None = None,
        trace_id: str | None = None,
    ) -> Iterator[dict[str, str | int | float | bool]]:
        span_attrs: dict[str, str | int | float | bool] = dict(attributes or {})
        start_ns = time.time_ns()
        status = "OK"
        try:
            yield span_attrs
        except Exception as exc:
            status = "ERROR"
            span_attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.time_ns()
            self.emit(
                name,
                start_time_ns=start_ns,
                end_time_ns=end_ns,
                status=status,
                attributes=span_attrs,
                trace_id=trace_id,
            )

    def snapshot(self) -> list[OtelSpan]:
        return list(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()
        self._dropped_count = 0


class CircuitBreaker:
    """Circuit breaker opening after 5 consecutive failures for 30s ([SES-2])."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold <= 0:
            raise ValueError("failure_threshold must be positive")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be positive")
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._state = CircuitBreakerState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitBreakerState:
        if self._state == CircuitBreakerState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                self._state = CircuitBreakerState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        return self.state != CircuitBreakerState.OPEN

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitBreakerState.CLOSED

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if (
            self._state == CircuitBreakerState.HALF_OPEN
            or self._consecutive_failures >= self._failure_threshold
        ):
            self._state = CircuitBreakerState.OPEN
            self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class RetryConfig:
    """Retry configuration for upstream 429/5xx responses ([SES-2])."""

    max_retries: int = 3
    base_delay_seconds: float = 0.05
    max_delay_seconds: float = 0.25
    retryable_statuses: frozenset[int] = frozenset({429, 500, 502, 503, 504})


class R42HttpTransport(Protocol):
    """Protocol for upstream R42 HTTP transport."""

    async def post_json(
        self,
        url: str,
        *,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float = 0.35,
    ) -> dict[str, Any]:
        """Execute an upstream POST request and return parsed JSON."""

    async def close(self) -> None:
        """Release underlying HTTP resources."""


class AiohttpR42Transport:
    """aiohttp transport with SSRF validation and 3 jittered retries on 429/5xx."""

    def __init__(
        self,
        *,
        retry_config: RetryConfig | None = None,
        allow_http_for_trusted_hosts: frozenset[str] = frozenset(),
        dns_resolver: Callable[[str], list[str]] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._retry = retry_config or RetryConfig()
        self._allow_http_for_trusted_hosts = allow_http_for_trusted_hosts
        self._dns_resolver = dns_resolver
        self._sleep = sleep_fn
        self._rng = rng_fn
        self._session: aiohttp.ClientSession | None = None

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def post_json(
        self,
        url: str,
        *,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float = 0.35,
    ) -> dict[str, Any]:
        validated_url = validate_upstream_url(
            url,
            allow_http_for_trusted_hosts=self._allow_http_for_trusted_hosts,
            dns_resolver=self._dns_resolver,
        )
        session = self._get_session()
        max_attempts = 1 + self._retry.max_retries
        last_status: int | None = None
        last_reason = "unknown error"

        for attempt in range(1, max_attempts + 1):
            try:
                timeout = aiohttp.ClientTimeout(total=timeout_seconds)
                async with session.post(
                    validated_url,
                    json=payload,
                    headers=headers,
                    timeout=timeout,
                ) as response:
                    status = response.status
                    if 200 <= status < 300:
                        data = await response.json()
                        if not isinstance(data, dict):
                            raise ProviderUnavailableError(
                                "Upstream R42 response was not a JSON object.",
                                retryable=False,
                                status_code=status,
                                attempts=attempt,
                            )
                        return data

                    last_status = status
                    last_reason = f"HTTP {status}"
                    if status not in self._retry.retryable_statuses:
                        raise ProviderUnavailableError(
                            f"Upstream R42 rejected request with HTTP {status}.",
                            retryable=False,
                            status_code=status,
                            attempts=attempt,
                        )
            except ProviderUnavailableError:
                raise
            except (aiohttp.ClientError, TimeoutError) as exc:
                last_status = None
                last_reason = f"{type(exc).__name__}: {exc}"

            if attempt < max_attempts:
                base = min(
                    self._retry.max_delay_seconds,
                    self._retry.base_delay_seconds * (2 ** (attempt - 1)),
                )
                jittered_delay = self._rng(base * 0.5, base)
                await self._sleep(jittered_delay)

        raise ProviderUnavailableError(
            f"Upstream R42 unavailable after {max_attempts} attempts ({last_reason}).",
            retryable=True,
            status_code=last_status,
            attempts=max_attempts,
        )

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None


@dataclass(frozen=True, slots=True)
class GraphEntity:
    """Typed entity node in a tenant-isolated LightRAG knowledge graph."""

    entity_id: str
    tenant_id: str
    label: str
    entity_type: str
    weight: float = 1.0
    metadata: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class GraphEdge:
    """Weighted directed edge in a tenant-isolated LightRAG knowledge graph."""

    edge_id: str
    tenant_id: str
    source_id: str
    target_id: str
    relation: str
    weight: float = 1.0
    evidence_count: int = 1


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    """Deterministic output of LightRAG incremental entity/edge extraction."""

    entities: tuple[GraphEntity, ...]
    edges: tuple[GraphEdge, ...]


@dataclass(frozen=True, slots=True)
class GraphSearchHit:
    """Ranked result from 2-hop hybrid graph traversal + RRF."""

    entity_id: str
    label: str
    entity_type: str
    local_score: float
    global_score: float
    rrf_score: float
    hop_distance: int
    path: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "label": self.label,
            "entity_type": self.entity_type,
            "local_score": round(self.local_score, 6),
            "global_score": round(self.global_score, 6),
            "rrf_score": round(self.rrf_score, 6),
            "hop_distance": self.hop_distance,
            "path": list(self.path),
        }


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")
    return cleaned or "unknown"


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _TOKEN_PATTERN.findall(text.lower()):
        if len(match) < 2 or match in _STOPWORDS:
            continue
        if match not in seen:
            seen.add(match)
            tokens.append(match)
    return tokens


def _make_entity_id(entity_type: str, label: str) -> str:
    return f"{_slugify(entity_type)}:{_slugify(label)}"


def _make_edge_id(source_id: str, relation: str, target_id: str) -> str:
    return f"{source_id}--{_slugify(relation)}-->{target_id}"


class LightRAGEntityEdgeExtractor:
    """Deterministic incremental entity and relation extractor for media metadata."""

    def extract(self, tenant_id: str, metadata: dict[str, Any]) -> ExtractionResult:
        entities_by_id: dict[str, GraphEntity] = {}
        edges_by_id: dict[str, GraphEdge] = {}

        def add_entity(
            label: str,
            entity_type: str,
            *,
            weight: float = 1.0,
            extra_meta: dict[str, str] | None = None,
            explicit_id: str | None = None,
        ) -> str:
            clean_label = label.strip()
            if not clean_label:
                return ""
            eid = explicit_id.strip() if explicit_id and explicit_id.strip() else _make_entity_id(
                entity_type, clean_label
            )
            meta_tuple = tuple(sorted((extra_meta or {}).items()))
            existing = entities_by_id.get(eid)
            if existing is None:
                entities_by_id[eid] = GraphEntity(
                    entity_id=eid,
                    tenant_id=tenant_id,
                    label=clean_label,
                    entity_type=entity_type,
                    weight=weight,
                    metadata=meta_tuple,
                )
            else:
                entities_by_id[eid] = GraphEntity(
                    entity_id=eid,
                    tenant_id=tenant_id,
                    label=existing.label,
                    entity_type=existing.entity_type,
                    weight=max(existing.weight, weight),
                    metadata=existing.metadata or meta_tuple,
                )
            return eid

        def add_edge(source_id: str, relation: str, target_id: str, weight: float = 0.8) -> None:
            if not source_id or not target_id:
                return
            rel = relation.strip().upper() or "RELATED_TO"
            edge_id = _make_edge_id(source_id, rel, target_id)
            existing = edges_by_id.get(edge_id)
            if existing is None:
                edges_by_id[edge_id] = GraphEdge(
                    edge_id=edge_id,
                    tenant_id=tenant_id,
                    source_id=source_id,
                    target_id=target_id,
                    relation=rel,
                    weight=max(0.05, float(weight)),
                    evidence_count=1,
                )
            else:
                edges_by_id[edge_id] = GraphEdge(
                    edge_id=edge_id,
                    tenant_id=tenant_id,
                    source_id=source_id,
                    target_id=target_id,
                    relation=rel,
                    weight=min(5.0, existing.weight + 0.1),
                    evidence_count=existing.evidence_count + 1,
                )

        def resolve_relation_node(raw_ref: str) -> str:
            if raw_ref in entities_by_id:
                return raw_ref
            if ":" in raw_ref:
                prefix, remainder = raw_ref.split(":", 1)
                clean_type = _slugify(prefix)
                clean_label = remainder.strip().replace("_", " ") or raw_ref
                explicit_id = f"{clean_type}:{_slugify(remainder)}"
                return add_entity(clean_label, clean_type, weight=0.9, explicit_id=explicit_id)
            return add_entity(raw_ref, "topic", weight=0.9)

        title = str(metadata.get("title") or "").strip()
        media_id = str(metadata.get("media_id") or "").strip()
        media_label = title or media_id or "untitled_media"
        media_eid = add_entity(
            media_label,
            "media",
            weight=1.2,
            explicit_id=f"media:{_slugify(media_id)}" if media_id else None,
        )

        creator = str(metadata.get("creator") or metadata.get("channel") or "").strip()
        if creator:
            creator_eid = add_entity(creator, "creator", weight=1.1)
            add_edge(media_eid, "CREATED_BY", creator_eid, weight=1.0)

        source_url = str(metadata.get("source_url") or "").strip()
        domain = str(metadata.get("domain") or "").strip()
        if not domain and source_url:
            domain = (urlparse(source_url).hostname or "").strip().lower()
        if domain:
            source_eid = add_entity(domain, "source", weight=0.9)
            add_edge(media_eid, "HOSTED_ON", source_eid, weight=0.85)

        codec = str(metadata.get("codec") or metadata.get("format") or "").strip()
        if codec:
            codec_eid = add_entity(codec, "codec", weight=0.85)
            add_edge(media_eid, "ENCODED_WITH", codec_eid, weight=0.75)

        topic_eids: list[str] = []
        raw_tags = metadata.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = [part.strip() for part in raw_tags.split(",") if part.strip()]
        if isinstance(raw_tags, Iterable):
            for raw_tag in raw_tags:
                tag_str = str(raw_tag).strip()
                if tag_str:
                    tag_eid = add_entity(tag_str, "tag", weight=0.95)
                    add_edge(media_eid, "TAGGED_WITH", tag_eid, weight=0.9)
                    topic_eids.append(tag_eid)

        text_corpus = " ".join(
            part
            for part in (
                title,
                str(metadata.get("description") or ""),
                str(metadata.get("text") or ""),
            )
            if part
        )
        extracted_phrases: list[str] = []
        for phrase in _PHRASE_PATTERN.findall(text_corpus):
            lowered = phrase.lower()
            if lowered not in _STOPWORDS and len(phrase) >= 3 and phrase not in extracted_phrases:
                extracted_phrases.append(phrase)
        for phrase in extracted_phrases[:8]:
            topic_eid = add_entity(phrase, "topic", weight=0.9)
            add_edge(media_eid, "MENTIONS", topic_eid, weight=0.8)
            topic_eids.append(topic_eid)

        for token in _tokenize(text_corpus)[:6]:
            kw_eid = add_entity(token, "keyword", weight=0.7)
            add_edge(media_eid, "MENTIONS", kw_eid, weight=0.65)
            if kw_eid not in topic_eids:
                topic_eids.append(kw_eid)

        # Connect co-occurring tags/topics to support 2-hop contextual traversal.
        unique_topics = list(dict.fromkeys(topic_eids))[:8]
        for idx, src in enumerate(unique_topics):
            for dst in unique_topics[idx + 1 : idx + 3]:
                if src != dst:
                    add_edge(src, "RELATED_TO", dst, weight=0.65)

        # Support explicit typed entities and directed relations.
        raw_entities = metadata.get("entities") or []
        if isinstance(raw_entities, list):
            for item in raw_entities:
                if isinstance(item, dict):
                    label = str(item.get("label") or "").strip()
                    etype = str(item.get("entity_type") or "topic").strip()
                    eid = str(item.get("entity_id") or "").strip() or None
                    weight = float(item.get("weight", 1.0))
                    if label:
                        add_entity(label, etype, weight=weight, explicit_id=eid)

        raw_relations = metadata.get("relations") or []
        if isinstance(raw_relations, list):
            for rel_item in raw_relations:
                if isinstance(rel_item, dict):
                    src_raw = str(rel_item.get("source") or "").strip()
                    dst_raw = str(rel_item.get("target") or "").strip()
                    rel_name = str(rel_item.get("relation") or "RELATED_TO").strip()
                    rel_weight = float(rel_item.get("weight", 0.85))
                    if not src_raw or not dst_raw:
                        continue
                    src_id = resolve_relation_node(src_raw)
                    dst_id = resolve_relation_node(dst_raw)
                    add_edge(src_id, rel_name, dst_id, weight=rel_weight)

        return ExtractionResult(
            entities=tuple(entities_by_id.values()),
            edges=tuple(edges_by_id.values()),
        )


class _TenantGraphPartition:
    """Isolated in-memory graph partition for a single tenant."""

    __slots__ = ("entities", "outgoing", "incoming", "token_index")

    def __init__(self) -> None:
        self.entities: dict[str, GraphEntity] = {}
        self.outgoing: dict[str, dict[str, GraphEdge]] = defaultdict(dict)
        self.incoming: dict[str, dict[str, GraphEdge]] = defaultdict(dict)
        self.token_index: dict[str, set[str]] = defaultdict(set)


class TenantKnowledgeGraph:
    """Tenant-isolated knowledge graph with 2-hop hybrid BFS + RRF scoring."""

    def __init__(self) -> None:
        self._partitions: dict[str, _TenantGraphPartition] = {}

    def _get_partition(self, tenant_id: str) -> _TenantGraphPartition:
        partition = self._partitions.get(tenant_id)
        if partition is None:
            partition = _TenantGraphPartition()
            self._partitions[tenant_id] = partition
        return partition

    def upsert_extraction(self, tenant_id: str, extraction: ExtractionResult) -> tuple[int, int]:
        """Incrementally upsert extracted entities and edges strictly within ``tenant_id``."""
        partition = self._get_partition(tenant_id)
        entities_upserted = 0
        edges_upserted = 0

        for entity in extraction.entities:
            if entity.tenant_id != tenant_id:
                continue
            existing = partition.entities.get(entity.entity_id)
            if existing is None:
                merged = entity
            else:
                merged_meta = dict(existing.metadata)
                merged_meta.update(dict(entity.metadata))
                merged = GraphEntity(
                    entity_id=existing.entity_id,
                    tenant_id=tenant_id,
                    label=existing.label,
                    entity_type=existing.entity_type,
                    weight=min(5.0, max(existing.weight, entity.weight) + 0.05),
                    metadata=tuple(sorted(merged_meta.items())),
                )
            partition.entities[merged.entity_id] = merged
            for tok in _tokenize(f"{merged.label} {merged.entity_type} {merged.entity_id}"):
                partition.token_index[tok].add(merged.entity_id)
            entities_upserted += 1

        for edge in extraction.edges:
            if edge.tenant_id != tenant_id:
                continue
            if edge.source_id not in partition.entities or edge.target_id not in partition.entities:
                continue
            existing_edge = partition.outgoing[edge.source_id].get(edge.edge_id)
            if existing_edge is None:
                merged_edge = edge
            else:
                merged_edge = GraphEdge(
                    edge_id=existing_edge.edge_id,
                    tenant_id=tenant_id,
                    source_id=existing_edge.source_id,
                    target_id=existing_edge.target_id,
                    relation=existing_edge.relation,
                    weight=min(5.0, existing_edge.weight + 0.15),
                    evidence_count=existing_edge.evidence_count + edge.evidence_count,
                )
            partition.outgoing[merged_edge.source_id][merged_edge.edge_id] = merged_edge
            partition.incoming[merged_edge.target_id][merged_edge.edge_id] = merged_edge
            edges_upserted += 1

        return entities_upserted, edges_upserted

    def stats(self, tenant_id: str) -> dict[str, int]:
        partition = self._partitions.get(tenant_id)
        if partition is None:
            return {"entities": 0, "edges": 0}
        edge_count = sum(len(edges) for edges in partition.outgoing.values())
        return {"entities": len(partition.entities), "edges": edge_count}

    def query_two_hop_hybrid(
        self,
        tenant_id: str,
        query: str,
        *,
        top_k: int = 10,
        max_hops: int = 2,
        rrf_k: int = 60,
    ) -> tuple[list[GraphSearchHit], int]:
        """Execute tenant-isolated 2-hop BFS with cycle protection and RRF fusion."""
        partition = self._partitions.get(tenant_id)
        if partition is None or not partition.entities:
            return [], 0

        bounded_hops = max(0, min(2, max_hops))
        query_lower = query.strip().lower()
        query_tokens = _tokenize(query)
        if not query_tokens and not query_lower:
            return [], 0

        # 1. Seed selection strictly inside the tenant's partition.
        candidate_seed_ids: set[str] = set()
        for tok in query_tokens:
            candidate_seed_ids.update(partition.token_index.get(tok, set()))
        if not candidate_seed_ids and query_lower:
            for eid, entity in partition.entities.items():
                if query_lower in entity.label.lower() or query_lower in eid.lower():
                    candidate_seed_ids.add(eid)

        if not candidate_seed_ids:
            return [], 0

        seed_scores: dict[str, float] = {}
        query_token_set = set(query_tokens)
        for eid in candidate_seed_ids:
            entity = partition.entities[eid]
            label_lower = entity.label.lower()
            entity_tokens = set(_tokenize(f"{entity.label} {entity.entity_type}"))
            overlap = len(query_token_set & entity_tokens)
            exact_bonus = 1.5 if query_lower and query_lower in label_lower else 0.0
            token_ratio = overlap / max(1, len(query_token_set))
            seed_scores[eid] = (token_ratio + exact_bonus) * entity.weight

        ordered_seeds = sorted(
            seed_scores.items(),
            key=lambda item: (-item[1], item[0]),
        )[: max(top_k * 2, 12)]

        # 2. 2-hop BFS traversal with strict cycle protection.
        best_hop: dict[str, int] = {}
        best_path: dict[str, tuple[str, ...]] = {}
        local_scores: dict[str, float] = defaultdict(float)
        path_edge_weights: dict[str, float] = defaultdict(float)
        max_hop_reached = 0

        queue: deque[tuple[str, int, float, tuple[str, ...]]] = deque()
        for seed_id, s_score in ordered_seeds:
            best_hop[seed_id] = 0
            best_path[seed_id] = (seed_id,)
            local_scores[seed_id] = max(local_scores[seed_id], s_score)
            path_edge_weights[seed_id] = max(path_edge_weights[seed_id], 1.0)
            queue.append((seed_id, 0, s_score, (seed_id,)))

        visited_edges: set[tuple[str, str, int]] = set()
        while queue:
            current_id, hop, propagated_score, path = queue.popleft()
            if hop >= bounded_hops:
                continue

            next_hop = hop + 1
            for edge in partition.outgoing.get(current_id, {}).values():
                target_id = edge.target_id
                # Cycle protection: never revisit an ancestor in the current path or self-loop.
                if target_id in path:
                    continue
                visit_key = (current_id, target_id, next_hop)
                if visit_key in visited_edges:
                    continue
                visited_edges.add(visit_key)

                max_hop_reached = max(max_hop_reached, next_hop)
                hop_decay = 1.0 / (1.0 + 0.5 * next_hop)
                step_local = propagated_score * hop_decay * min(2.0, edge.weight)
                step_global = edge.weight * (1.0 + 0.1 * (edge.evidence_count - 1)) * hop_decay

                if target_id not in best_hop or next_hop < best_hop[target_id]:
                    best_hop[target_id] = next_hop
                    best_path[target_id] = (*path, target_id)

                local_scores[target_id] += step_local
                path_edge_weights[target_id] += step_global

                if next_hop < bounded_hops:
                    queue.append((target_id, next_hop, step_local, (*path, target_id)))

        # 3. Compute local neighborhood & global edge-weight relevance scores.
        all_candidates = list(best_hop.keys())
        global_scores: dict[str, float] = {}
        final_local_scores: dict[str, float] = {}

        for eid in all_candidates:
            entity = partition.entities[eid]
            out_edges = partition.outgoing.get(eid, {})
            in_edges = partition.incoming.get(eid, {})
            degree_weight = 1.0 + 0.1 * (len(out_edges) + len(in_edges))
            incident_weight = sum(e.weight for e in out_edges.values()) + sum(
                e.weight for e in in_edges.values()
            )
            final_local_scores[eid] = local_scores[eid] * degree_weight
            global_scores[eid] = (path_edge_weights[eid] + 0.35 * incident_weight) * entity.weight

        # 4. Reciprocal Rank Fusion (RRF) combining local & global rankings.
        local_ranked = sorted(
            all_candidates,
            key=lambda eid: (-final_local_scores[eid], best_hop[eid], eid),
        )
        global_ranked = sorted(
            all_candidates,
            key=lambda eid: (-global_scores[eid], best_hop[eid], eid),
        )
        local_rank_map = {eid: rank for rank, eid in enumerate(local_ranked, start=1)}
        global_rank_map = {eid: rank for rank, eid in enumerate(global_ranked, start=1)}

        hits: list[GraphSearchHit] = []
        for eid in all_candidates:
            entity = partition.entities[eid]
            rrf = (1.0 / (rrf_k + local_rank_map[eid])) + (1.0 / (rrf_k + global_rank_map[eid]))
            hits.append(
                GraphSearchHit(
                    entity_id=eid,
                    label=entity.label,
                    entity_type=entity.entity_type,
                    local_score=final_local_scores[eid],
                    global_score=global_scores[eid],
                    rrf_score=rrf,
                    hop_distance=best_hop[eid],
                    path=best_path[eid],
                )
            )

        hits.sort(key=lambda h: (-h.rrf_score, h.hop_distance, h.entity_id))
        return hits[: max(1, top_k)], max_hop_reached


@dataclass(frozen=True, slots=True)
class GraphSyncRecord:
    """SQLite row model for ``supervideodownloader_graph_sync_entities_f28``."""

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


def compute_audit_checksum(tenant_id: str, idempotency_key: str, payload_json: str) -> str:
    """Compute canonical SHA-256 audit checksum normalized via ``app.checksum.parseChecksum``."""
    raw = f"{tenant_id}|{idempotency_key}|{payload_json}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return parseChecksum(digest)


class SQLiteGraphSyncStore:
    """SQLite persistence for ``supervideodownloader_graph_sync_entities_f28``."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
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
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant
                ON {SQLITE_TABLE_NAME}(tenant_id, created_at)
                """
            )

    def _row_to_record(self, row: sqlite3.Row) -> GraphSyncRecord:
        return GraphSyncRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def check_idempotency(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        canonical_payload_json: str,
    ) -> GraphSyncRecord | None:
        """Check whether ``(tenant_id, idempotency_key)`` already exists.

        Returns the existing record when the payload checksum matches (replay -> 200),
        raises ``IdempotencyConflictError`` when the payload differs (conflict -> 409),
        or returns ``None`` for a new key.
        """
        cursor = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        existing = self._row_to_record(row)
        expected_checksum = compute_audit_checksum(
            tenant_id, idempotency_key, canonical_payload_json
        )
        if existing.audit_checksum != expected_checksum:
            raise IdempotencyConflictError(
                f"Idempotency-Key {idempotency_key!r} already used with a different payload."
            )
        return existing

    def create_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        canonical_payload_json: str,
    ) -> tuple[GraphSyncRecord, int]:
        """Insert a new graph sync record or return an idempotent replay."""
        existing = self.check_idempotency(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            canonical_payload_json=canonical_payload_json,
        )
        if existing is not None:
            return existing, 200

        now_iso = datetime.now(UTC).isoformat()
        checksum = compute_audit_checksum(tenant_id, idempotency_key, canonical_payload_json)
        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    status,
                    canonical_payload_json,
                    checksum,
                    now_iso,
                    now_iso,
                ),
            )
        record = GraphSyncRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=canonical_payload_json,
            audit_checksum=checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        return record, 201

    def get_by_id(self, tenant_id: str, record_id: str) -> GraphSyncRecord | None:
        """Retrieve a record strictly scoped to ``tenant_id`` (cross-tenant -> None -> 404)."""
        cursor = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE id = ? AND tenant_id = ?
            """,
            (record_id, tenant_id),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[GraphSyncRecord]:
        cursor = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, limit),
        )
        return [self._row_to_record(row) for row in cursor.fetchall()]

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> SQLiteGraphSyncStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class R42LightRAGMultiHopContextEnrichmentAdapter:
    """Thin adapter for Feature R13-F28 (R42 LightRAG Multi-Hop Context Enrichment)."""

    def __init__(
        self,
        *,
        store: SQLiteGraphSyncStore,
        graph: TenantKnowledgeGraph | None = None,
        extractor: LightRAGEntityEdgeExtractor | None = None,
        authorizer: StandaloneRbacAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel_emitter: OtelRingBufferEmitter | None = None,
        transport: R42HttpTransport | None = None,
        upstream_url: str | None = None,
        feature_flags: StaticFeatureFlags | None = None,
        allow_http_for_trusted_hosts: frozenset[str] = frozenset(),
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._store = store
        self._graph = graph or TenantKnowledgeGraph()
        self._extractor = extractor or LightRAGEntityEdgeExtractor()
        self._authorizer = authorizer or StandaloneRbacAuthorizer()
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._feature_flags = feature_flags or StaticFeatureFlags()
        self._otel = otel_emitter or OtelRingBufferEmitter(
            capacity=1000,
            enabled=self._feature_flags.enable_otel_tracing,
        )
        self._allow_http_for_trusted_hosts = allow_http_for_trusted_hosts
        self._dns_resolver = dns_resolver
        self._upstream_url: str | None = None
        if upstream_url is not None:
            self._upstream_url = validate_upstream_url(
                upstream_url,
                allow_http_for_trusted_hosts=allow_http_for_trusted_hosts,
                dns_resolver=dns_resolver,
            )
        self._transport = transport or AiohttpR42Transport(
            allow_http_for_trusted_hosts=allow_http_for_trusted_hosts,
            dns_resolver=dns_resolver,
        )

    @property
    def store(self) -> SQLiteGraphSyncStore:
        return self._store

    @property
    def graph(self) -> TenantKnowledgeGraph:
        return self._graph

    @property
    def authorizer(self) -> StandaloneRbacAuthorizer:
        return self._authorizer

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def otel_emitter(self) -> OtelRingBufferEmitter:
        return self._otel

    @property
    def feature_flags(self) -> StaticFeatureFlags:
        return self._feature_flags

    @property
    def upstream_url(self) -> str | None:
        return self._upstream_url

    def build_cloudevent(
        self,
        *,
        operation: str,
        tenant_id: str,
        entity_id: str,
        correlation_id: str,
        idempotency_key: str,
        status: str,
        degraded_fallback_used: bool,
        latency_ms: float,
        audit_checksum: str,
        entities_extracted: int = 0,
        edges_extracted: int = 0,
        hops_traversed: int = 0,
        results: list[dict[str, Any]] | None = None,
        error: StructuredErrorEnvelope | None = None,
    ) -> dict[str, Any]:
        """Construct a schema-compliant OWN-08 CloudEvent v1.0 payload."""
        data: dict[str, Any] = {
            "contract": CONTRACT_ID,
            "owner": OWNER_ID,
            "owner_domain": OWNER_DOMAIN,
            "feature_id": FEATURE_ID,
            "operation": operation,
            "tenant_id": tenant_id,
            "entity_id": entity_id,
            "status": status,
            "degraded_fallback_used": degraded_fallback_used,
            "latency_ms": round(max(0.0, latency_ms), 4),
            "audit_checksum": audit_checksum,
            "entities_extracted": entities_extracted,
            "edges_extracted": edges_extracted,
            "hops_traversed": max(0, min(2, hops_traversed)),
            "results": results if results is not None else [],
            "error": error.to_dict() if error is not None else None,
        }
        return {
            "specversion": "1.0",
            "id": f"evt_{uuid.uuid4().hex}",
            "source": CLOUDEVENT_SOURCE,
            "type": CLOUDEVENT_TYPE,
            "time": datetime.now(UTC).isoformat(),
            "datacontenttype": "application/json",
            "subject": f"{tenant_id}/{entity_id}",
            "tenantid": tenant_id,
            "correlationid": correlation_id,
            "idempotencykey": idempotency_key,
            "data": data,
        }

    async def ingest(
        self,
        auth: AuthContext,
        *,
        idempotency_key: str,
        payload: dict[str, Any],
        correlation_id: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        """Incrementally extract & persist entities/edges for ``auth.tenant_id``."""
        corr_id = correlation_id or f"corr_{uuid.uuid4().hex[:16]}"
        clean_key = idempotency_key.strip()
        if not clean_key:
            raise ValueError("Idempotency-Key must be non-empty.")

        started = time.perf_counter()
        with self._otel.start_span(
            "r42.lightrag.ingest",
            attributes={
                "feature.id": FEATURE_ID,
                "tenant.id": auth.tenant_id,
                "correlation.id": corr_id,
            },
        ) as span_attrs:
            self._authorizer.authorize(auth, "graph:write")
            canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))

            existing = self._store.check_idempotency(
                tenant_id=auth.tenant_id,
                idempotency_key=clean_key,
                canonical_payload_json=canonical_payload,
            )
            if existing is not None:
                latency_ms = (time.perf_counter() - started) * 1000.0
                span_attrs["idempotency.replay"] = True
                event = self.build_cloudevent(
                    operation="ingest",
                    tenant_id=auth.tenant_id,
                    entity_id=existing.id,
                    correlation_id=corr_id,
                    idempotency_key=clean_key,
                    status=existing.status,
                    degraded_fallback_used=existing.status == "degraded_fallback",
                    latency_ms=latency_ms,
                    audit_checksum=existing.audit_checksum,
                )
                return event, 200

            extraction = self._extractor.extract(auth.tenant_id, payload)
            entities_count, edges_count = self._graph.upsert_extraction(auth.tenant_id, extraction)

            degraded = False
            error_envelope: StructuredErrorEnvelope | None = None
            status = "completed"

            if self._upstream_url and self._feature_flags.enable_remote_r42_enrichment:
                if not self._circuit_breaker.allow_request():
                    degraded = True
                    status = "degraded_fallback"
                    error_envelope = StructuredErrorEnvelope(
                        code=PROVIDER_UNAVAILABLE_CODE,
                        retryable=True,
                        degraded_fallback_used=True,
                        correlation_id=corr_id,
                        details={
                            "reason": "circuit_breaker_open",
                            "circuit_state": str(self._circuit_breaker.state),
                        },
                    )
                else:
                    try:
                        await self._transport.post_json(
                            f"{self._upstream_url.rstrip('/')}/ingest",
                            payload={
                                "tenant_id": auth.tenant_id,
                                "idempotency_key": clean_key,
                                "metadata": payload,
                            },
                            headers={
                                "X-Tenant-Id": auth.tenant_id,
                                "Idempotency-Key": clean_key,
                                "X-Correlation-Id": corr_id,
                            },
                        )
                        self._circuit_breaker.record_success()
                    except ProviderUnavailableError as exc:
                        self._circuit_breaker.record_failure()
                        if not self._feature_flags.enable_local_fallback:
                            raise
                        degraded = True
                        status = "degraded_fallback"
                        error_envelope = StructuredErrorEnvelope(
                            code=PROVIDER_UNAVAILABLE_CODE,
                            retryable=exc.retryable,
                            degraded_fallback_used=True,
                            correlation_id=corr_id,
                            details={
                                "reason": str(exc),
                                "status_code": exc.status_code,
                                "attempts": exc.attempts,
                                "circuit_state": str(self._circuit_breaker.state),
                            },
                        )

            record_id = f"gsync_{uuid.uuid4().hex[:16]}"
            record, http_status = self._store.create_record(
                record_id=record_id,
                tenant_id=auth.tenant_id,
                idempotency_key=clean_key,
                status=status,
                canonical_payload_json=canonical_payload,
            )
            latency_ms = (time.perf_counter() - started) * 1000.0
            span_attrs["entities.extracted"] = entities_count
            span_attrs["edges.extracted"] = edges_count
            span_attrs["degraded.fallback"] = degraded

            event = self.build_cloudevent(
                operation="ingest",
                tenant_id=auth.tenant_id,
                entity_id=record.id,
                correlation_id=corr_id,
                idempotency_key=clean_key,
                status=status,
                degraded_fallback_used=degraded,
                latency_ms=latency_ms,
                audit_checksum=record.audit_checksum,
                entities_extracted=entities_count,
                edges_extracted=edges_count,
                error=error_envelope,
            )
            return event, http_status

    async def query(
        self,
        auth: AuthContext,
        *,
        query_text: str,
        top_k: int = 10,
        max_hops: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Run a tenant-isolated 2-hop hybrid graph query with circuit-breaker fallback."""
        corr_id = correlation_id or f"corr_{uuid.uuid4().hex[:16]}"
        effective_hops = (
            self._feature_flags.max_hops if max_hops is None else max(0, min(2, max_hops))
        )
        started = time.perf_counter()

        with self._otel.start_span(
            "r42.lightrag.query",
            attributes={
                "feature.id": FEATURE_ID,
                "tenant.id": auth.tenant_id,
                "correlation.id": corr_id,
                "max.hops": effective_hops,
            },
        ) as span_attrs:
            decision = self._authorizer.authorize(auth, "graph:read")
            span_attrs["rbac.cached"] = decision.cached

            degraded = False
            status = "completed"
            error_envelope: StructuredErrorEnvelope | None = None
            result_dicts: list[dict[str, Any]] = []
            hops_traversed = 0

            use_remote = bool(
                self._upstream_url and self._feature_flags.enable_remote_r42_enrichment
            )
            remote_succeeded = False

            if use_remote and self._upstream_url is not None:
                if not self._circuit_breaker.allow_request():
                    degraded = True
                    status = "degraded_fallback"
                    error_envelope = StructuredErrorEnvelope(
                        code=PROVIDER_UNAVAILABLE_CODE,
                        retryable=True,
                        degraded_fallback_used=True,
                        correlation_id=corr_id,
                        details={
                            "reason": "circuit_breaker_open",
                            "circuit_state": str(self._circuit_breaker.state),
                        },
                    )
                else:
                    try:
                        remote_resp = await self._transport.post_json(
                            f"{self._upstream_url.rstrip('/')}/query",
                            payload={
                                "tenant_id": auth.tenant_id,
                                "query": query_text,
                                "top_k": top_k,
                                "max_hops": effective_hops,
                            },
                            headers={
                                "X-Tenant-Id": auth.tenant_id,
                                "X-Correlation-Id": corr_id,
                            },
                        )
                        self._circuit_breaker.record_success()
                        raw_results = remote_resp.get("results")
                        if isinstance(raw_results, list):
                            result_dicts = raw_results[:top_k]
                        hops_traversed = int(remote_resp.get("hops_traversed", effective_hops))
                        remote_succeeded = True
                    except ProviderUnavailableError as exc:
                        self._circuit_breaker.record_failure()
                        if not self._feature_flags.enable_local_fallback:
                            raise
                        degraded = True
                        status = "degraded_fallback"
                        error_envelope = StructuredErrorEnvelope(
                            code=PROVIDER_UNAVAILABLE_CODE,
                            retryable=exc.retryable,
                            degraded_fallback_used=True,
                            correlation_id=corr_id,
                            details={
                                "reason": str(exc),
                                "status_code": exc.status_code,
                                "attempts": exc.attempts,
                                "circuit_state": str(self._circuit_breaker.state),
                            },
                        )

            if not remote_succeeded:
                hits, hops_traversed = self._graph.query_two_hop_hybrid(
                    auth.tenant_id,
                    query_text,
                    top_k=top_k,
                    max_hops=effective_hops,
                    rrf_k=self._feature_flags.rrf_k,
                )
                result_dicts = [hit.to_dict() for hit in hits]

            latency_ms = (time.perf_counter() - started) * 1000.0
            query_id = f"qry_{uuid.uuid4().hex[:16]}"
            canonical_results = json.dumps(
                {"query": query_text, "results": result_dicts},
                sort_keys=True,
                separators=(",", ":"),
            )
            checksum = compute_audit_checksum(auth.tenant_id, query_id, canonical_results)
            span_attrs["results.count"] = len(result_dicts)
            span_attrs["hops.traversed"] = hops_traversed
            span_attrs["degraded.fallback"] = degraded

            return self.build_cloudevent(
                operation="query",
                tenant_id=auth.tenant_id,
                entity_id=query_id,
                correlation_id=corr_id,
                idempotency_key=query_id,
                status=status,
                degraded_fallback_used=degraded,
                latency_ms=latency_ms,
                audit_checksum=checksum,
                hops_traversed=hops_traversed,
                results=result_dicts,
                error=error_envelope,
            )

    async def get_sync_entity(
        self,
        auth: AuthContext,
        *,
        entity_id: str,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch a persisted sync entity strictly within ``auth.tenant_id`` (IDOR -> 404)."""
        corr_id = correlation_id or f"corr_{uuid.uuid4().hex[:16]}"
        with self._otel.start_span(
            "r42.lightrag.get_sync_entity",
            attributes={
                "feature.id": FEATURE_ID,
                "tenant.id": auth.tenant_id,
                "entity.id": entity_id,
                "correlation.id": corr_id,
            },
        ):
            self._authorizer.authorize(auth, "graph:read")
            record = self._store.get_by_id(auth.tenant_id, entity_id)
            if record is None:
                raise TenantNotFoundError(
                    f"Sync entity {entity_id!r} not found for tenant {auth.tenant_id!r}."
                )
            return record.to_dict()

    async def close(self) -> None:
        await self._transport.close()
        self._store.close()


ADAPTER_APP_KEY: web.AppKey[R42LightRAGMultiHopContextEnrichmentAdapter] = web.AppKey(
    "r42_lightrag_adapter",
    R42LightRAGMultiHopContextEnrichmentAdapter,
)


def _extract_auth_context(request: web.Request) -> AuthContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    principal_id = request.headers.get("X-Principal-Id", "").strip()
    raw_roles = request.headers.get("X-Roles", "viewer")
    roles = tuple(part.strip() for part in raw_roles.split(",") if part.strip()) or ("viewer",)
    zed_token = request.headers.get("X-Zed-Token")
    return AuthContext(
        principal_id=principal_id,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


async def _handle_ingest(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    corr_id = request.headers.get("X-Correlation-Id", f"corr_{uuid.uuid4().hex[:16]}")
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key:
        return web.json_response(
            {"error": "Missing required Idempotency-Key header.", "correlation_id": corr_id},
            status=400,
        )
    try:
        payload = await request.json()
    except Exception:
        return web.json_response(
            {"error": "Invalid JSON body.", "correlation_id": corr_id},
            status=400,
        )
    if not isinstance(payload, dict):
        return web.json_response(
            {"error": "JSON body must be an object.", "correlation_id": corr_id},
            status=400,
        )

    try:
        event, status_code = await adapter.ingest(
            auth,
            idempotency_key=idempotency_key,
            payload=payload,
            correlation_id=corr_id,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=409)
    except SSRFValidationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=400)

    return web.json_response(event, status=status_code)


async def _handle_query(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    corr_id = request.headers.get("X-Correlation-Id", f"corr_{uuid.uuid4().hex[:16]}")
    try:
        payload = await request.json()
    except Exception:
        return web.json_response(
            {"error": "Invalid JSON body.", "correlation_id": corr_id},
            status=400,
        )
    if not isinstance(payload, dict) or not str(payload.get("query") or "").strip():
        return web.json_response(
            {"error": "Request body must include non-empty 'query' string.", "correlation_id": corr_id},
            status=400,
        )

    top_k = int(payload.get("top_k", 10))
    max_hops = payload.get("max_hops")
    try:
        event = await adapter.query(
            auth,
            query_text=str(payload["query"]),
            top_k=top_k,
            max_hops=int(max_hops) if max_hops is not None else None,
            correlation_id=corr_id,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)

    return web.json_response(event, status=200)


async def _handle_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    corr_id = request.headers.get("X-Correlation-Id", f"corr_{uuid.uuid4().hex[:16]}")
    query_text = request.query.get("query", "").strip()
    top_k = int(request.query.get("top_k", "10"))

    if not adapter.feature_flags.enable_sse_streaming:
        return web.json_response(
            {"error": "SSE streaming disabled by feature flag.", "correlation_id": corr_id},
            status=503,
        )

    try:
        adapter.authorizer.authorize(auth, "graph:read")
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "X-Correlation-Id": corr_id,
        },
    )
    await response.prepare(request)

    async def send_sse(event_name: str, data: dict[str, Any]) -> None:
        chunk = f"event: {event_name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
        await response.write(chunk.encode("utf-8"))

    await send_sse(
        "progress",
        {"stage": "auth_verified", "progress_pct": 15, "tenant_id": auth.tenant_id},
    )
    await send_sse(
        "progress",
        {"stage": "seed_extraction", "progress_pct": 40, "query": query_text},
    )
    await send_sse(
        "progress",
        {"stage": "hop_2_rrf_fusion", "progress_pct": 80, "max_hops": adapter.feature_flags.max_hops},
    )

    event = await adapter.query(
        auth,
        query_text=query_text or "media",
        top_k=top_k,
        correlation_id=corr_id,
    )
    await send_sse("completed", event)
    await response.write_eof()
    return response


async def _handle_get_entity(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    corr_id = request.headers.get("X-Correlation-Id", f"corr_{uuid.uuid4().hex[:16]}")
    entity_id = request.match_info["entity_id"]
    try:
        record = await adapter.get_sync_entity(auth, entity_id=entity_id, correlation_id=corr_id)
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)
    except TenantNotFoundError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=404)

    return web.json_response(record, status=200)


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "owner_domain": OWNER_DOMAIN,
            "contract": CONTRACT_ID,
            "circuit_breaker_state": str(adapter.circuit_breaker.state),
            "feature_flags": adapter.feature_flags.to_dict(),
            "otel_buffered_spans": len(adapter.otel_emitter.snapshot()),
            "otel_dropped_spans": adapter.otel_emitter.dropped_count,
        },
        status=200,
    )


def create_app(adapter: R42LightRAGMultiHopContextEnrichmentAdapter) -> web.Application:
    """Create the aiohttp web application for Feature R13-F28."""
    app = web.Application()
    app[ADAPTER_APP_KEY] = adapter

    app.router.add_post(ENDPOINT_PATH, _handle_ingest)
    app.router.add_post(f"{ENDPOINT_PATH}/query", _handle_query)
    app.router.add_get(f"{ENDPOINT_PATH}/stream", _handle_stream)
    app.router.add_get(f"{ENDPOINT_PATH}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_PATH}/{{entity_id}}", _handle_get_entity)

    async def _on_cleanup(application: web.Application) -> None:
        await application[ADAPTER_APP_KEY].close()

    app.on_cleanup.append(_on_cleanup)
    return app


__all__ = [
    "ADAPTER_APP_KEY",
    "AiohttpR42Transport",
    "AdapterError",
    "AuthContext",
    "AuthorizationError",
    "CLOUDEVENT_SOURCE",
    "CLOUDEVENT_TYPE",
    "CONTRACT_ID",
    "CircuitBreaker",
    "CircuitBreakerOpenError",
    "CircuitBreakerState",
    "ENDPOINT_PATH",
    "ExtractionResult",
    "FALLBACK_SLA_MS",
    "FEATURE_ID",
    "GraphEdge",
    "GraphEntity",
    "GraphSearchHit",
    "GraphSyncRecord",
    "IdempotencyConflictError",
    "LightRAGEntityEdgeExtractor",
    "OWNER_DOMAIN",
    "OWNER_ID",
    "OtelRingBufferEmitter",
    "OtelSpan",
    "PROVIDER_UNAVAILABLE_CODE",
    "ProviderUnavailableError",
    "QUERY_P95_SLA_MS",
    "R42HttpTransport",
    "R42LightRAGMultiHopContextEnrichmentAdapter",
    "RbacDecision",
    "RetryConfig",
    "SQLITE_TABLE_NAME",
    "SQLiteGraphSyncStore",
    "SSRFValidationError",
    "StandaloneRbacAuthorizer",
    "StaticFeatureFlags",
    "StructuredErrorEnvelope",
    "TenantKnowledgeGraph",
    "TenantNotFoundError",
    "compute_audit_checksum",
    "create_app",
    "validate_upstream_url",
]
