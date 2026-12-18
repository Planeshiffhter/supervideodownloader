"""R13-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs Adapter.

Owner: R13 (CANONICAL-OWNER, Core-Unique internal.core.v1, [SES-5]).
Endpoint: /api/v2/supervideodownloader/frozen-v1-0-openapi-grpc-typed-client-sdks
CloudEvent: com.aether.r13.frozen_v1_0_openapi_grpc_typed_client_sdks.v1
SQLite Entity: supervideodownloader_api_key_grants_f16
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import random
import re
import secrets
import socket
import sqlite3
import threading
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Canonical Feature Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F16"
OWNER_REPO = "R13"
OWNERSHIP_MODE = "CANONICAL-OWNER"
CONTRACT_TIER = "internal.core.v1"
CLOUDEVENT_TYPE = "com.aether.r13.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"
API_BASE_PATH = "/api/v2/supervideodownloader/frozen-v1-0-openapi-grpc-typed-client-sdks"
SQLITE_TABLE = "supervideodownloader_api_key_grants_f16"
FROZEN_SPEC_VERSION = "1.0.0"
OPENAPI_VERSION = "3.1.0"
GRPC_PACKAGE = "aether.supervideodownloader.v1"
GATEWAY_AUTH_SLA_MS = 15.0
FALLBACK_SLA_MS = 500.0
OTEL_RING_BUFFER_CAPACITY = 1000

_SENSITIVE_KEY_TOKENS = frozenset(
    {"secret", "raw_key", "api_key", "plaintext", "password", "authorization", "token"}
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Exceptions & Structured Error Envelope ([SES-2])
# ---------------------------------------------------------------------------


class SSRFValidationError(Exception):
    """Raised when an upstream URL fails SSRF validation."""


class FrozenSpecViolationError(Exception):
    """Raised when a contract spec deviates from the frozen v1.0 SHA-256 fingerprint."""


class AuthorizationError(Exception):
    """Raised when RBAC or fail-closed authorization denies an operation."""


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different request payload."""


class TenantNotFoundError(Exception):
    """Raised when a resource is missing or belongs to another tenant (IDOR -> 404)."""


class SchemaValidationError(Exception):
    """Raised when a request payload fails frozen v1.0 schema validation."""


class UpstreamRetryableError(Exception):
    """Raised by an upstream gateway/codegen provider on retryable 429/5xx failures."""

    def __init__(self, status_code: int, message: str = "Upstream retryable error") -> None:
        super().__init__(message)
        self.status_code = status_code


class ProviderUnavailableError(Exception):
    """Raised when the circuit breaker is open or retries are exhausted."""

    def __init__(self, message: str, *, retryable: bool = True, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.details = details or {}


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """Structured error envelope for [SES-2] resilience reporting."""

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
# Static Feature Flags & Non-Blocking OTel Ring Buffer ([SES-3])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F16."""

    enable_openapi_codegen: bool = True
    enable_grpc_codegen: bool = True
    enable_upstream_registry_sync: bool = True
    enable_sse_progress: bool = True
    enable_strict_fingerprint_lock: bool = True
    enable_otel_export: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_openapi_codegen": self.enable_openapi_codegen,
            "enable_grpc_codegen": self.enable_grpc_codegen,
            "enable_upstream_registry_sync": self.enable_upstream_registry_sync,
            "enable_sse_progress": self.enable_sse_progress,
            "enable_strict_fingerprint_lock": self.enable_strict_fingerprint_lock,
            "enable_otel_export": self.enable_otel_export,
        }


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Immutable OpenTelemetry-compatible span record."""

    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status: str
    attributes: dict[str, Any]


def _sanitize_attributes(attributes: Mapping[str, Any] | None) -> dict[str, Any]:
    if not attributes:
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in attributes.items():
        lowered = key.lower()
        if any(token in lowered for token in _SENSITIVE_KEY_TOKENS):
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, str) and value.startswith("svd_v1_"):
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = value
    return cleaned


class OTelSpanRingBuffer:
    """Non-blocking, fixed-capacity 1000-event OTel span ring buffer."""

    def __init__(self, capacity: int = OTEL_RING_BUFFER_CAPACITY, *, enabled: bool = True) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._enabled = enabled
        self._buffer: deque[OTelSpan] = deque(maxlen=capacity)
        self._lock = threading.Lock()

    @property
    def capacity(self) -> int:
        return self._capacity

    def emit(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        status: str = "OK",
        start_time_ns: int | None = None,
        trace_id: str | None = None,
    ) -> OTelSpan:
        end_ns = time.time_ns()
        start_ns = start_time_ns if start_time_ns is not None else end_ns
        duration_ms = max(0.0, (end_ns - start_ns) / 1_000_000.0)
        span = OTelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_ns=start_ns,
            end_time_ns=end_ns,
            duration_ms=round(duration_ms, 4),
            status=status,
            attributes=_sanitize_attributes(attributes),
        )
        if self._enabled:
            with self._lock:
                self._buffer.append(span)
        return span

    def snapshot(self) -> list[OTelSpan]:
        with self._lock:
            return list(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buffer)


# ---------------------------------------------------------------------------
# SSRF Protection ([SES-1])
# ---------------------------------------------------------------------------


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _default_dns_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    resolved: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            resolved.append(str(sockaddr[0]))
    return resolved


def validate_upstream_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate an upstream gateway or codegen registry URL against SSRF rules."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(f"Unsupported URL scheme '{parsed.scheme}'; only https is allowed")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Credentials in upstream URL are forbidden")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFValidationError("Upstream URL must include a valid hostname")

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        raise SSRFValidationError(f"Blocked internal/metadata hostname: {host}")

    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            raise SSRFValidationError(f"Blocked non-public IP literal: {host}")
    else:
        if allowed_hosts is not None and host not in allowed_hosts:
            raise SSRFValidationError(f"Hostname '{host}' is not in allowed_hosts")
        resolve_fn = resolver if resolver is not None else _default_dns_resolver
        for ip_str in resolve_fn(host):
            resolved_ip = _parse_ip_literal(ip_str)
            if resolved_ip is None:
                raise SSRFValidationError(f"Invalid resolved IP address '{ip_str}' for host '{host}'")
            if _is_blocked_ip(resolved_ip):
                raise SSRFValidationError(f"Hostname '{host}' resolved to blocked IP '{ip_str}'")

    return url.strip()


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes ([SES-1])
# ---------------------------------------------------------------------------

READ_PERMISSIONS = frozenset({"sdk:read", "keys:read", "keys:verify", "spec:verify"})
WRITE_PERMISSIONS = frozenset({"keys:write", "keys:revoke", "sdk:generate"})

DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": READ_PERMISSIONS | WRITE_PERMISSIONS,
    "developer": frozenset({"sdk:read", "sdk:generate", "keys:read", "keys:verify", "spec:verify"}),
    "gateway": frozenset({"keys:verify", "spec:verify"}),
    "viewer": frozenset({"sdk:read", "keys:read", "spec:verify"}),
}


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Caller identity for RBAC and tenant scoping."""

    tenant_id: str
    subject: str
    roles: frozenset[str]
    scopes: frozenset[str] = field(default_factory=frozenset)
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class ZedCacheEntry:
    """Cached read authorization decision bound to a ZedToken."""

    allowed: bool
    zed_token: str
    expires_at: float


class StandaloneRBACEngine:
    """Standalone RBAC engine with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        role_permissions: Mapping[str, frozenset[str]] | None = None,
        zed_cache_ttl_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        policy_evaluator: Callable[[AuthPrincipal, str], bool] | None = None,
    ) -> None:
        self._role_permissions = dict(role_permissions or DEFAULT_ROLE_PERMISSIONS)
        self._zed_cache_ttl_s = zed_cache_ttl_s
        self._clock = clock
        self._policy_evaluator = policy_evaluator
        self._read_cache: dict[tuple[str, str, str, str], ZedCacheEntry] = {}
        self._lock = threading.Lock()
        self.cache_hits = 0
        self.cache_misses = 0

    def _evaluate_local(self, principal: AuthPrincipal, permission: str) -> bool:
        if not principal.tenant_id or not principal.subject:
            return False
        for role in principal.roles:
            if permission in self._role_permissions.get(role, frozenset()):
                return True
        return permission in principal.scopes

    def authorize(self, principal: AuthPrincipal, permission: str) -> bool:
        is_write = permission in WRITE_PERMISSIONS
        now = self._clock()

        if not is_write and principal.zed_token:
            cache_key = (principal.tenant_id, principal.subject, permission, principal.zed_token)
            with self._lock:
                entry = self._read_cache.get(cache_key)
                if entry is not None and entry.expires_at > now:
                    self.cache_hits += 1
                    return entry.allowed
                if entry is not None:
                    self._read_cache.pop(cache_key, None)
            self.cache_misses += 1

        try:
            if self._policy_evaluator is not None:
                allowed = bool(self._policy_evaluator(principal, permission))
            else:
                allowed = self._evaluate_local(principal, permission)
        except Exception:
            # Fail-closed for all write operations and uncached reads
            return False

        if not is_write and principal.zed_token:
            cache_key = (principal.tenant_id, principal.subject, permission, principal.zed_token)
            with self._lock:
                self._read_cache[cache_key] = ZedCacheEntry(
                    allowed=allowed,
                    zed_token=principal.zed_token,
                    expires_at=now + self._zed_cache_ttl_s,
                )

        return allowed

    def require(self, principal: AuthPrincipal, permission: str) -> None:
        if not self.authorize(principal, permission):
            raise AuthorizationError(
                f"Subject '{principal.subject}' lacks permission '{permission}' in tenant '{principal.tenant_id}'"
            )

    def invalidate_cache(self) -> None:
        with self._lock:
            self._read_cache.clear()


# ---------------------------------------------------------------------------
# Circuit Breaker & Jittered Retries ([SES-2])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    """Configuration for [SES-2] circuit breaker and jittered retry policy."""

    failure_threshold: int = 5
    recovery_timeout_s: float = 30.0
    max_retries: int = 3
    base_backoff_s: float = 0.02
    max_backoff_s: float = 0.2


class CircuitBreaker:
    """5-failure / 30-second circuit breaker with 3 jittered retries on 429/5xx."""

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        rng: Callable[[float, float], float] = random.uniform,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._config = config or CircuitBreakerConfig()
        self._clock = clock
        self._rng = rng
        self._sleeper = sleeper
        self._consecutive_failures = 0
        self._state = "CLOSED"
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if self._state == "OPEN" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._config.recovery_timeout_s:
                return "HALF_OPEN"
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._state = "CLOSED"
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._config.failure_threshold:
            self._state = "OPEN"
            self._opened_at = self._clock()

    def allow_request(self) -> bool:
        current = self.state
        if current == "OPEN":
            return False
        if current == "HALF_OPEN":
            self._state = "HALF_OPEN"
        return True

    async def execute_with_retry(self, operation: Callable[[], Awaitable[Any]]) -> Any:
        if not self.allow_request():
            raise ProviderUnavailableError(
                "Upstream circuit breaker is OPEN",
                retryable=True,
                details={
                    "circuit_state": self.state,
                    "consecutive_failures": self._consecutive_failures,
                },
            )

        last_error: Exception | None = None
        total_attempts = 1 + self._config.max_retries
        for attempt in range(total_attempts):
            try:
                result = await operation()
                self.record_success()
                return result
            except UpstreamRetryableError as exc:
                last_error = exc
                self.record_failure()
                is_retryable_status = exc.status_code == 429 or 500 <= exc.status_code <= 599
                if not is_retryable_status or attempt >= self._config.max_retries or not self.allow_request():
                    break
                delay = min(
                    self._config.max_backoff_s,
                    self._config.base_backoff_s * (2**attempt),
                )
                jitter = self._rng(0.0, delay)
                await self._sleeper(jitter)
            except Exception as exc:
                last_error = exc
                self.record_failure()
                break

        raise ProviderUnavailableError(
            f"Upstream provider unavailable after retries: {last_error}",
            retryable=True,
            details={
                "circuit_state": self.state,
                "consecutive_failures": self._consecutive_failures,
                "last_error": str(last_error) if last_error else "unknown",
            },
        )


# ---------------------------------------------------------------------------
# Frozen v1.0 OpenAPI 3.1 / gRPC v1.0 Spec & Schema-First Codegen Engine
# ---------------------------------------------------------------------------


def build_default_frozen_v1_contract() -> dict[str, Any]:
    """Return the canonical Frozen v1.0 OpenAPI 3.1 / gRPC v1.0 contract specification."""
    return {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "SuperVideoDownloader Frozen v1.0 API",
            "version": FROZEN_SPEC_VERSION,
            "x-owner": OWNER_REPO,
            "x-feature-id": FEATURE_ID,
            "x-contract-tier": CONTRACT_TIER,
        },
        "grpc": {
            "package": GRPC_PACKAGE,
            "service": "SuperVideoDownloaderV1Service",
            "version": FROZEN_SPEC_VERSION,
        },
        "schemas": {
            "DownloadJobRequest": {
                "additionalProperties": False,
                "required": ["source_url", "format_id"],
                "properties": {
                    "source_url": {"type": "string"},
                    "format_id": {"type": "string"},
                    "max_bitrate_kbps": {"type": "integer"},
                    "extract_audio": {"type": "boolean"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
            },
            "DownloadJobResponse": {
                "additionalProperties": False,
                "required": ["job_id", "status", "progress_pct"],
                "properties": {
                    "job_id": {"type": "string"},
                    "status": {"type": "string"},
                    "progress_pct": {"type": "number"},
                    "output_checksum_sha256": {"type": "string"},
                },
            },
            "ApiKeyGrantRequest": {
                "additionalProperties": False,
                "required": ["subject", "scopes"],
                "properties": {
                    "subject": {"type": "string"},
                    "scopes": {"type": "array", "items": {"type": "string"}},
                    "expires_in_seconds": {"type": "integer"},
                },
            },
            "ApiKeyGrantResponse": {
                "additionalProperties": False,
                "required": ["grant_id", "tenant_id", "status", "key_prefix", "scopes"],
                "properties": {
                    "grant_id": {"type": "string"},
                    "tenant_id": {"type": "string"},
                    "status": {"type": "string"},
                    "key_prefix": {"type": "string"},
                    "scopes": {"type": "array", "items": {"type": "string"}},
                    "expires_at": {"type": "string"},
                },
            },
        },
        "endpoints": [
            {
                "operation_id": "CreateDownloadJob",
                "method": "POST",
                "path": "/v1/downloads",
                "request_schema": "DownloadJobRequest",
                "response_schema": "DownloadJobResponse",
                "required_scope": "downloads:write",
                "grpc_rpc": "CreateDownloadJob",
            },
            {
                "operation_id": "GetDownloadJob",
                "method": "GET",
                "path": "/v1/downloads/{job_id}",
                "request_schema": None,
                "response_schema": "DownloadJobResponse",
                "required_scope": "downloads:read",
                "grpc_rpc": "GetDownloadJob",
            },
            {
                "operation_id": "IssueApiKeyGrant",
                "method": "POST",
                "path": "/v1/api-keys",
                "request_schema": "ApiKeyGrantRequest",
                "response_schema": "ApiKeyGrantResponse",
                "required_scope": "keys:write",
                "grpc_rpc": "IssueApiKeyGrant",
            },
        ],
    }


def compute_spec_fingerprint(spec: Mapping[str, Any]) -> str:
    """Compute a deterministic canonical SHA-256 fingerprint for a contract spec."""
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return parseChecksum(digest)


def _to_snake_case(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _to_camel_case(name: str) -> str:
    if not name:
        return name
    return name[0].lower() + name[1:]


def _py_type(prop: Mapping[str, Any], required: bool) -> str:
    t = prop.get("type", "string")
    if t == "string":
        base = "str"
    elif t == "integer":
        base = "int"
    elif t == "number":
        base = "float"
    elif t == "boolean":
        base = "bool"
    elif t == "array":
        item_t = prop.get("items", {}).get("type", "string")
        item_base = {"string": "str", "integer": "int", "number": "float", "boolean": "bool"}.get(
            item_t, "str"
        )
        base = f"tuple[{item_base}, ...]"
    else:
        base = "str"
    return base if required else f"{base} | None"


def _ts_type(prop: Mapping[str, Any]) -> str:
    t = prop.get("type", "string")
    if t == "string":
        return "string"
    if t in ("integer", "number"):
        return "number"
    if t == "boolean":
        return "boolean"
    if t == "array":
        item_t = prop.get("items", {}).get("type", "string")
        item_base = {"string": "string", "integer": "number", "number": "number", "boolean": "boolean"}.get(
            item_t, "string"
        )
        return f"readonly {item_base}[]"
    return "string"


def _proto_type(prop: Mapping[str, Any]) -> str:
    t = prop.get("type", "string")
    if t == "string":
        return "string"
    if t == "integer":
        return "int64"
    if t == "number":
        return "double"
    if t == "boolean":
        return "bool"
    if t == "array":
        item_t = prop.get("items", {}).get("type", "string")
        item_base = {"string": "string", "integer": "int64", "number": "double", "boolean": "bool"}.get(
            item_t, "string"
        )
        return f"repeated {item_base}"
    return "string"


@dataclass(frozen=True, slots=True)
class GeneratedSdkBundle:
    """Deterministic output of the Schema-First Code Generation Engine."""

    spec_version: str
    spec_fingerprint_sha256: str
    languages: tuple[str, ...]
    artifacts: dict[str, str]
    artifact_checksums: dict[str, str]
    degraded_fallback_used: bool
    generation_latency_ms: float


class FrozenSpecCodegenEngine:
    """Deterministic schema-first codegen engine with SHA-256 frozen v1.0 lock."""

    def __init__(
        self,
        frozen_spec: Mapping[str, Any] | None = None,
        *,
        expected_fingerprint: str | None = None,
        strict_lock: bool = True,
    ) -> None:
        self._spec: dict[str, Any] = dict(frozen_spec) if frozen_spec is not None else build_default_frozen_v1_contract()
        self._fingerprint = compute_spec_fingerprint(self._spec)
        self._strict_lock = strict_lock
        if expected_fingerprint is not None:
            self.verify_fingerprint(self._spec, expected_fingerprint)

    @property
    def spec(self) -> dict[str, Any]:
        return self._spec

    @property
    def fingerprint(self) -> str:
        return self._fingerprint

    def verify_fingerprint(
        self,
        candidate_spec: Mapping[str, Any],
        expected_fingerprint: str | None = None,
    ) -> str:
        """Verify candidate spec matches frozen v1.0 SHA-256 fingerprint."""
        target = parseChecksum(expected_fingerprint) if expected_fingerprint is not None else self._fingerprint
        actual = compute_spec_fingerprint(candidate_spec)
        if not hmac.compare_digest(actual, target):
            if self._strict_lock:
                raise FrozenSpecViolationError(
                    f"Frozen v1.0 spec fingerprint mismatch: expected {target}, got {actual}"
                )
        return actual

    def validate_payload(self, schema_name: str, payload: Mapping[str, Any]) -> None:
        """Validate a request payload against a schema in the frozen v1.0 contract."""
        schemas = self._spec.get("schemas", {})
        if schema_name not in schemas:
            raise SchemaValidationError(f"Unknown schema '{schema_name}' in frozen v1.0 contract")
        if not isinstance(payload, Mapping):
            raise SchemaValidationError("Request payload must be a JSON object")

        schema_def = schemas[schema_name]
        properties: Mapping[str, Any] = schema_def.get("properties", {})
        required_fields: Sequence[str] = schema_def.get("required", ())

        for req in required_fields:
            if req not in payload or payload[req] is None:
                raise SchemaValidationError(f"Missing required field '{req}' for schema '{schema_name}'")

        if schema_def.get("additionalProperties") is False:
            unknown = sorted(set(payload.keys()) - set(properties.keys()))
            if unknown:
                raise SchemaValidationError(f"Unexpected fields {unknown} for schema '{schema_name}'")

        for key, value in payload.items():
            if value is None:
                continue
            prop = properties.get(key)
            if prop is None:
                continue
            expected_type = prop.get("type")
            if expected_type == "string" and not isinstance(value, str):
                raise SchemaValidationError(f"Field '{key}' must be a string")
            elif expected_type == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
                raise SchemaValidationError(f"Field '{key}' must be an integer")
            elif expected_type == "number" and (isinstance(value, bool) or not isinstance(value, (int, float))):
                raise SchemaValidationError(f"Field '{key}' must be a number")
            elif expected_type == "boolean" and not isinstance(value, bool):
                raise SchemaValidationError(f"Field '{key}' must be a boolean")
            elif expected_type == "array":
                if not isinstance(value, (list, tuple)):
                    raise SchemaValidationError(f"Field '{key}' must be an array")
                item_type = prop.get("items", {}).get("type")
                if item_type == "string" and any(not isinstance(item, str) for item in value):
                    raise SchemaValidationError(f"Field '{key}' items must all be strings")

    def generate_python_sdk(self, spec: Mapping[str, Any] | None = None) -> str:
        target_spec = spec if spec is not None else self._spec
        fp = self.verify_fingerprint(target_spec)
        version = target_spec.get("info", {}).get("version", FROZEN_SPEC_VERSION)
        grpc_pkg = target_spec.get("grpc", {}).get("package", GRPC_PACKAGE)
        schemas: Mapping[str, Any] = target_spec.get("schemas", {})
        endpoints: Sequence[Mapping[str, Any]] = target_spec.get("endpoints", ())

        lines: list[str] = [
            f'"""Auto-generated Frozen v{version} Python Client SDK.',
            f"Spec-SHA256: {fp}",
            f"gRPC-Package: {grpc_pkg}",
            '"""',
            "",
            "from __future__ import annotations",
            "",
            "from dataclasses import asdict, dataclass",
            "from typing import Any",
            "",
            "import aiohttp",
            "",
            f'SPEC_VERSION = "{version}"',
            f'SPEC_FINGERPRINT_SHA256 = "{fp}"',
            f'GRPC_PACKAGE = "{grpc_pkg}"',
            "",
        ]

        for model_name in sorted(schemas.keys()):
            if not _IDENTIFIER_RE.match(model_name):
                raise SchemaValidationError(f"Invalid model identifier: {model_name}")
            model_def = schemas[model_name]
            req_set = set(model_def.get("required", ()))
            props: Mapping[str, Any] = model_def.get("properties", {})
            lines.append("@dataclass(frozen=True, slots=True)")
            lines.append(f"class {model_name}:")
            req_fields = [k for k in sorted(props.keys()) if k in req_set]
            opt_fields = [k for k in sorted(props.keys()) if k not in req_set]
            for field_name in req_fields:
                lines.append(f"    {field_name}: {_py_type(props[field_name], True)}")
            for field_name in opt_fields:
                lines.append(f"    {field_name}: {_py_type(props[field_name], False)} = None")
            if not req_fields and not opt_fields:
                lines.append("    pass")
            lines.append("")

        lines.extend(
            [
                "class SuperVideoDownloaderV1Client:",
                '    """Typed async client for SuperVideoDownloader Frozen v1.0 API."""',
                "",
                "    def __init__(self, base_url: str, api_key: str, session: aiohttp.ClientSession) -> None:",
                '        self._base_url = base_url.rstrip("/")',
                "        self._api_key = api_key",
                "        self._session = session",
                "",
                "    def _headers(self, idempotency_key: str | None = None) -> dict[str, str]:",
                '        headers = {"X-API-Key": self._api_key, "X-Spec-Fingerprint": SPEC_FINGERPRINT_SHA256}',
                "        if idempotency_key:",
                '            headers["Idempotency-Key"] = idempotency_key',
                "        return headers",
                "",
            ]
        )

        for ep in endpoints:
            op_name = _to_snake_case(ep["operation_id"])
            method = ep["method"].upper()
            path = ep["path"]
            req_schema = ep.get("request_schema")
            resp_schema = ep.get("response_schema", "dict[str, Any]")
            path_params = re.findall(r"\{([a-zA-Z0-9_]+)\}", path)

            params = ["self"]
            for p in path_params:
                params.append(f"{p}: str")
            if req_schema:
                params.append(f"payload: {req_schema}")
            params.append("*, idempotency_key: str | None = None")
            lines.append(f"    async def {op_name}({', '.join(params)}) -> {resp_schema}:")
            lines.append(f'        url = f"{{self._base_url}}{path}"')
            if req_schema:
                lines.append(
                    f'        async with self._session.request("{method}", url, json=asdict(payload), headers=self._headers(idempotency_key)) as resp:'
                )
            else:
                lines.append(
                    f'        async with self._session.request("{method}", url, headers=self._headers(idempotency_key)) as resp:'
                )
            lines.append("            resp.raise_for_status()")
            lines.append("            data: dict[str, Any] = await resp.json()")
            lines.append(f"            return {resp_schema}(**data)")
            lines.append("")

        return "\n".join(lines)

    def generate_typescript_sdk(self, spec: Mapping[str, Any] | None = None) -> str:
        target_spec = spec if spec is not None else self._spec
        fp = self.verify_fingerprint(target_spec)
        version = target_spec.get("info", {}).get("version", FROZEN_SPEC_VERSION)
        grpc_pkg = target_spec.get("grpc", {}).get("package", GRPC_PACKAGE)
        schemas: Mapping[str, Any] = target_spec.get("schemas", {})
        endpoints: Sequence[Mapping[str, Any]] = target_spec.get("endpoints", ())

        lines: list[str] = [
            f"// Auto-generated Frozen v{version} TypeScript Client SDK",
            f"// Spec-SHA256: {fp}",
            f"// gRPC-Package: {grpc_pkg}",
            "",
            f'export const SPEC_VERSION = "{version}" as const;',
            f'export const SPEC_FINGERPRINT_SHA256 = "{fp}" as const;',
            f'export const GRPC_PACKAGE = "{grpc_pkg}" as const;',
            "",
        ]

        for model_name in sorted(schemas.keys()):
            if not _IDENTIFIER_RE.match(model_name):
                raise SchemaValidationError(f"Invalid model identifier: {model_name}")
            model_def = schemas[model_name]
            req_set = set(model_def.get("required", ()))
            props: Mapping[str, Any] = model_def.get("properties", {})
            lines.append(f"export interface {model_name} {{")
            for field_name in sorted(props.keys()):
                opt = "" if field_name in req_set else "?"
                lines.append(f"  readonly {field_name}{opt}: {_ts_type(props[field_name])};")
            lines.append("}")
            lines.append("")

        lines.extend(
            [
                "export class SuperVideoDownloaderV1Client {",
                "  private readonly baseUrl: string;",
                "  private readonly apiKey: string;",
                "",
                "  constructor(baseUrl: string, apiKey: string) {",
                '    this.baseUrl = baseUrl.replace(/\\/+$/, "");',
                "    this.apiKey = apiKey;",
                "  }",
                "",
                "  private buildHeaders(idempotencyKey?: string): Record<string, string> {",
                "    const headers: Record<string, string> = {",
                '      "Content-Type": "application/json",',
                '      "X-API-Key": this.apiKey,',
                '      "X-Spec-Fingerprint": SPEC_FINGERPRINT_SHA256,',
                "    };",
                '    if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;',
                "    return headers;",
                "  }",
                "",
            ]
        )

        for ep in endpoints:
            op_name = _to_camel_case(ep["operation_id"])
            method = ep["method"].upper()
            path = ep["path"]
            req_schema = ep.get("request_schema")
            resp_schema = ep.get("response_schema", "Record<string, unknown>")
            path_params = re.findall(r"\{([a-zA-Z0-9_]+)\}", path)
            ts_path = re.sub(r"\{([a-zA-Z0-9_]+)\}", r"${encodeURIComponent(\1)}", path)

            params: list[str] = [f"{p}: string" for p in path_params]
            if req_schema:
                params.append(f"payload: {req_schema}")
            params.append("idempotencyKey?: string")
            lines.append(f"  async {op_name}({', '.join(params)}): Promise<{resp_schema}> {{")
            lines.append(f"    const response = await fetch(`${{this.baseUrl}}{ts_path}`, {{")
            lines.append(f'      method: "{method}",')
            lines.append("      headers: this.buildHeaders(idempotencyKey),")
            if req_schema:
                lines.append("      body: JSON.stringify(payload),")
            lines.append("    });")
            lines.append('    if (!response.ok) throw new Error(`HTTP ${response.status}`);')
            lines.append(f"    return (await response.json()) as {resp_schema};")
            lines.append("  }")
            lines.append("")

        lines.append("}")
        lines.append("")
        return "\n".join(lines)

    def generate_grpc_proto(self, spec: Mapping[str, Any] | None = None) -> str:
        target_spec = spec if spec is not None else self._spec
        fp = self.verify_fingerprint(target_spec)
        grpc_meta = target_spec.get("grpc", {})
        pkg = grpc_meta.get("package", GRPC_PACKAGE)
        svc = grpc_meta.get("service", "SuperVideoDownloaderV1Service")
        schemas: Mapping[str, Any] = target_spec.get("schemas", {})
        endpoints: Sequence[Mapping[str, Any]] = target_spec.get("endpoints", ())

        lines: list[str] = [
            f"// Frozen v1.0 gRPC Contract — Spec-SHA256: {fp}",
            'syntax = "proto3";',
            f"package {pkg};",
            "",
        ]
        for model_name in sorted(schemas.keys()):
            props: Mapping[str, Any] = schemas[model_name].get("properties", {})
            lines.append(f"message {model_name} {{")
            for idx, field_name in enumerate(sorted(props.keys()), start=1):
                lines.append(f"  {_proto_type(props[field_name])} {field_name} = {idx};")
            lines.append("}")
            lines.append("")

        lines.append("message GetDownloadJobRequest {")
        lines.append("  string job_id = 1;")
        lines.append("}")
        lines.append("")
        lines.append(f"service {svc} {{")
        for ep in endpoints:
            rpc_name = ep.get("grpc_rpc", ep["operation_id"])
            req_msg = ep.get("request_schema") or f"{rpc_name}Request"
            resp_msg = ep.get("response_schema", "DownloadJobResponse")
            lines.append(f"  rpc {rpc_name} ({req_msg}) returns ({resp_msg});")
        lines.append("}")
        lines.append("")
        return "\n".join(lines)

    def generate_bundle(
        self,
        languages: Sequence[str] = ("python", "typescript", "grpc"),
        *,
        spec: Mapping[str, Any] | None = None,
        expected_fingerprint: str | None = None,
        degraded_fallback_used: bool = False,
    ) -> GeneratedSdkBundle:
        start = time.perf_counter()
        target_spec = spec if spec is not None else self._spec
        fp = self.verify_fingerprint(target_spec, expected_fingerprint)

        normalized_langs: list[str] = []
        artifacts: dict[str, str] = {}
        checksums: dict[str, str] = {}
        for lang in languages:
            lowered = lang.strip().lower()
            if lowered in normalized_langs:
                continue
            if lowered == "python":
                code = self.generate_python_sdk(target_spec)
            elif lowered == "typescript":
                code = self.generate_typescript_sdk(target_spec)
            elif lowered == "grpc":
                code = self.generate_grpc_proto(target_spec)
            else:
                raise SchemaValidationError(f"Unsupported target language '{lang}'")
            normalized_langs.append(lowered)
            artifacts[lowered] = code
            checksums[lowered] = hashlib.sha256(code.encode("utf-8")).hexdigest()

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return GeneratedSdkBundle(
            spec_version=target_spec.get("info", {}).get("version", FROZEN_SPEC_VERSION),
            spec_fingerprint_sha256=fp,
            languages=tuple(normalized_langs),
            artifacts=artifacts,
            artifact_checksums=checksums,
            degraded_fallback_used=degraded_fallback_used,
            generation_latency_ms=round(elapsed_ms, 4),
        )


# ---------------------------------------------------------------------------
# SQLite Storage (supervideodownloader_api_key_grants_f16)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ApiKeyGrantRecord:
    """Stored API key grant record (NEVER contains plaintext secret)."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    key_prefix: str
    salt: str
    key_hash_sha256: str
    scopes: tuple[str, ...]
    subject: str
    expires_at: str
    request_fingerprint: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize grant metadata safely without salt or plaintext secret."""
        return {
            "grant_id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "key_prefix": self.key_prefix,
            "key_hash_sha256": self.key_hash_sha256,
            "scopes": list(self.scopes),
            "subject": self.subject,
            "expires_at": self.expires_at,
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _compute_audit_checksum(
    grant_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    material = f"{grant_id}|{tenant_id}|{idempotency_key}|{status}|{payload_json}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class ApiKeyGrantStore:
    """Tenant-isolated SQLite store for supervideodownloader_api_key_grants_f16."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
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
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_status
                ON {SQLITE_TABLE}(tenant_id, status)
                """
            )
            self._conn.commit()

    def _row_to_record(self, row: sqlite3.Row) -> ApiKeyGrantRecord:
        payload = json.loads(row["payload_json"])
        return ApiKeyGrantRecord(
            id=row["id"],
            tenant_id=row["tenant_id"],
            idempotency_key=row["idempotency_key"],
            status=row["status"],
            key_prefix=payload["key_prefix"],
            salt=payload["salt"],
            key_hash_sha256=payload["key_hash_sha256"],
            scopes=tuple(payload["scopes"]),
            subject=payload["subject"],
            expires_at=payload["expires_at"],
            request_fingerprint=payload["request_fingerprint"],
            audit_checksum=row["audit_checksum"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> ApiKeyGrantRecord | None:
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            )
            row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, grant_id: str) -> ApiKeyGrantRecord | None:
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            )
            row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_active_for_tenant(self, tenant_id: str) -> list[ApiKeyGrantRecord]:
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND status = 'ACTIVE'",
                (tenant_id,),
            )
            rows = cur.fetchall()
        return [self._row_to_record(row) for row in rows]

    def insert_grant(
        self,
        *,
        grant_id: str,
        tenant_id: str,
        idempotency_key: str,
        key_prefix: str,
        salt: str,
        key_hash_sha256: str,
        scopes: Sequence[str],
        subject: str,
        expires_at: str,
        request_fingerprint: str,
    ) -> ApiKeyGrantRecord:
        now_iso = datetime.now(UTC).isoformat()
        payload = {
            "key_prefix": key_prefix,
            "salt": salt,
            "key_hash_sha256": key_hash_sha256,
            "scopes": sorted(set(scopes)),
            "subject": subject,
            "expires_at": expires_at,
            "request_fingerprint": request_fingerprint,
        }
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        status = "ACTIVE"
        audit_checksum = _compute_audit_checksum(grant_id, tenant_id, idempotency_key, status, payload_json)

        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (grant_id, tenant_id, idempotency_key, status, payload_json, audit_checksum, now_iso, now_iso),
            )
            self._conn.commit()

        return ApiKeyGrantRecord(
            id=grant_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            key_prefix=key_prefix,
            salt=salt,
            key_hash_sha256=key_hash_sha256,
            scopes=tuple(sorted(set(scopes))),
            subject=subject,
            expires_at=expires_at,
            request_fingerprint=request_fingerprint,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )

    def revoke_grant(self, tenant_id: str, grant_id: str) -> ApiKeyGrantRecord:
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            )
            row = cur.fetchone()
            if row is None:
                raise TenantNotFoundError(f"Grant '{grant_id}' not found for tenant '{tenant_id}'")

            now_iso = datetime.now(UTC).isoformat()
            new_status = "REVOKED"
            payload_json = row["payload_json"]
            new_checksum = _compute_audit_checksum(
                row["id"], row["tenant_id"], row["idempotency_key"], new_status, payload_json
            )
            self._conn.execute(
                f"""
                UPDATE {SQLITE_TABLE}
                SET status = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (new_status, new_checksum, now_iso, grant_id, tenant_id),
            )
            self._conn.commit()
            cur = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            )
            updated_row = cur.fetchone()

        return self._row_to_record(updated_row)

    def raw_dump_all_text(self) -> str:
        """Return concatenated raw SQLite table content for zero-plaintext security audits."""
        with self._lock:
            cur = self._conn.execute(f"SELECT * FROM {SQLITE_TABLE}")
            rows = [dict(r) for r in cur.fetchall()]
        return json.dumps(rows)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> ApiKeyGrantStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# API Gateway Auth & Validation Engine (<15ms SLA)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class IssuedApiKeyResult:
    """Result of an idempotent API key issuance request."""

    record: ApiKeyGrantRecord
    raw_api_key: str | None
    replayed: bool
    http_status: int


@dataclass(frozen=True, slots=True)
class GatewayAuthResult:
    """Result of constant-time API key verification and request schema validation."""

    authenticated: bool
    authorized: bool
    schema_valid: bool
    grant_id: str | None
    tenant_id: str
    scopes: tuple[str, ...]
    latency_ms: float
    reason: str
    degraded_fallback_used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "authenticated": self.authenticated,
            "authorized": self.authorized,
            "schema_valid": self.schema_valid,
            "grant_id": self.grant_id,
            "tenant_id": self.tenant_id,
            "scopes": list(self.scopes),
            "latency_ms": self.latency_ms,
            "reason": self.reason,
            "degraded_fallback_used": self.degraded_fallback_used,
        }


def _hash_api_key(salt: str, raw_key: str) -> str:
    return hashlib.sha256(f"{salt}:{raw_key}".encode("utf-8")).hexdigest()


class ApiGatewayAuthEngine:
    """Tenant-scoped API key grant, constant-time verify, and <15ms schema validator."""

    def __init__(
        self,
        store: ApiKeyGrantStore,
        codegen_engine: FrozenSpecCodegenEngine,
        *,
        now_provider: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store = store
        self._codegen = codegen_engine
        self._now = now_provider
        self._prefix_index: dict[tuple[str, str], ApiKeyGrantRecord] = {}
        self._lock = threading.Lock()

    def _compute_request_fingerprint(
        self,
        *,
        subject: str,
        scopes: Sequence[str],
        expires_in_seconds: int,
    ) -> str:
        payload = {
            "subject": subject,
            "scopes": sorted(set(scopes)),
            "expires_in_seconds": int(expires_in_seconds),
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def issue_key(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        subject: str,
        scopes: Sequence[str],
        expires_in_seconds: int = 86400,
    ) -> IssuedApiKeyResult:
        if not tenant_id or not idempotency_key:
            raise SchemaValidationError("tenant_id and idempotency_key are required")
        if not subject or not scopes:
            raise SchemaValidationError("subject and at least one scope are required")
        if expires_in_seconds <= 0:
            raise SchemaValidationError("expires_in_seconds must be positive")

        req_fp = self._compute_request_fingerprint(
            subject=subject, scopes=scopes, expires_in_seconds=expires_in_seconds
        )
        existing = self._store.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            if not hmac.compare_digest(existing.request_fingerprint, req_fp):
                raise IdempotencyConflictError(
                    f"Idempotency-Key '{idempotency_key}' already used with a different payload"
                )
            return IssuedApiKeyResult(
                record=existing,
                raw_api_key=None,
                replayed=True,
                http_status=200,
            )

        grant_id = f"grant_{uuid.uuid4().hex[:16]}"
        key_prefix = f"svd_v1_{secrets.token_hex(4)}"
        raw_secret = secrets.token_urlsafe(32)
        raw_api_key = f"{key_prefix}_{raw_secret}"
        salt = secrets.token_hex(16)
        key_hash = _hash_api_key(salt, raw_api_key)
        expires_at = (self._now() + timedelta(seconds=expires_in_seconds)).isoformat()

        record = self._store.insert_grant(
            grant_id=grant_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            key_prefix=key_prefix,
            salt=salt,
            key_hash_sha256=key_hash,
            scopes=scopes,
            subject=subject,
            expires_at=expires_at,
            request_fingerprint=req_fp,
        )
        with self._lock:
            self._prefix_index[(tenant_id, key_prefix)] = record

        return IssuedApiKeyResult(
            record=record,
            raw_api_key=raw_api_key,
            replayed=False,
            http_status=201,
        )

    def revoke_key(self, *, tenant_id: str, grant_id: str) -> ApiKeyGrantRecord:
        revoked = self._store.revoke_grant(tenant_id, grant_id)
        with self._lock:
            self._prefix_index.pop((tenant_id, revoked.key_prefix), None)
        return revoked

    def _lookup_candidate(self, tenant_id: str, key_prefix: str) -> ApiKeyGrantRecord | None:
        with self._lock:
            cached = self._prefix_index.get((tenant_id, key_prefix))
            if cached is not None:
                return cached
        for record in self._store.list_active_for_tenant(tenant_id):
            if record.key_prefix == key_prefix:
                with self._lock:
                    self._prefix_index[(tenant_id, key_prefix)] = record
                return record
        return None

    def verify_and_validate(
        self,
        *,
        tenant_id: str,
        raw_api_key: str,
        required_scope: str,
        request_payload: Mapping[str, Any] | None = None,
        schema_name: str | None = None,
        degraded_fallback_used: bool = False,
    ) -> GatewayAuthResult:
        start = time.perf_counter()

        def _finish(
            *,
            authenticated: bool,
            authorized: bool,
            schema_valid: bool,
            grant_id: str | None,
            scopes: tuple[str, ...],
            reason: str,
        ) -> GatewayAuthResult:
            latency_ms = round((time.perf_counter() - start) * 1000.0, 4)
            return GatewayAuthResult(
                authenticated=authenticated,
                authorized=authorized,
                schema_valid=schema_valid,
                grant_id=grant_id,
                tenant_id=tenant_id,
                scopes=scopes,
                latency_ms=latency_ms,
                reason=reason,
                degraded_fallback_used=degraded_fallback_used,
            )

        if not raw_api_key or not raw_api_key.startswith("svd_v1_"):
            return _finish(
                authenticated=False,
                authorized=False,
                schema_valid=False,
                grant_id=None,
                scopes=(),
                reason="invalid_key_format",
            )

        parts = raw_api_key.split("_", 3)
        if len(parts) < 4:
            return _finish(
                authenticated=False,
                authorized=False,
                schema_valid=False,
                grant_id=None,
                scopes=(),
                reason="invalid_key_format",
            )
        key_prefix = f"{parts[0]}_{parts[1]}_{parts[2]}"
        candidate = self._lookup_candidate(tenant_id, key_prefix)
        if candidate is None:
            # Perform dummy hash comparison to preserve constant-time behavior
            dummy = _hash_api_key("0" * 32, raw_api_key)
            hmac.compare_digest(dummy, "0" * 64)
            return _finish(
                authenticated=False,
                authorized=False,
                schema_valid=False,
                grant_id=None,
                scopes=(),
                reason="key_not_found_or_revoked",
            )

        computed_hash = _hash_api_key(candidate.salt, raw_api_key)
        if not hmac.compare_digest(computed_hash, candidate.key_hash_sha256):
            return _finish(
                authenticated=False,
                authorized=False,
                schema_valid=False,
                grant_id=candidate.id,
                scopes=(),
                reason="invalid_credentials",
            )

        if candidate.status != "ACTIVE":
            return _finish(
                authenticated=False,
                authorized=False,
                schema_valid=False,
                grant_id=candidate.id,
                scopes=(),
                reason="key_revoked",
            )

        expires_dt = datetime.fromisoformat(candidate.expires_at)
        if expires_dt <= self._now():
            return _finish(
                authenticated=False,
                authorized=False,
                schema_valid=False,
                grant_id=candidate.id,
                scopes=candidate.scopes,
                reason="key_expired",
            )

        if required_scope and required_scope not in candidate.scopes:
            return _finish(
                authenticated=True,
                authorized=False,
                schema_valid=False,
                grant_id=candidate.id,
                scopes=candidate.scopes,
                reason=f"missing_scope:{required_scope}",
            )

        if schema_name is not None:
            if request_payload is None:
                return _finish(
                    authenticated=True,
                    authorized=True,
                    schema_valid=False,
                    grant_id=candidate.id,
                    scopes=candidate.scopes,
                    reason="missing_request_payload",
                )
            try:
                self._codegen.validate_payload(schema_name, request_payload)
            except SchemaValidationError as exc:
                return _finish(
                    authenticated=True,
                    authorized=True,
                    schema_valid=False,
                    grant_id=candidate.id,
                    scopes=candidate.scopes,
                    reason=f"schema_invalid:{exc}",
                )

        return _finish(
            authenticated=True,
            authorized=True,
            schema_valid=True,
            grant_id=candidate.id,
            scopes=candidate.scopes,
            reason="ok",
        )


# ---------------------------------------------------------------------------
# CloudEvent Builder & Core-Unique Service Facade
# ---------------------------------------------------------------------------


UpstreamCodegenFn = Callable[[str, Sequence[str]], Awaitable[dict[str, Any]]]


class FrozenSdkGatewayService:
    """Orchestrates R13-F16 codegen, API key auth, RBAC, SSRF, circuit breaker, and OTel."""

    def __init__(
        self,
        *,
        store: ApiKeyGrantStore | None = None,
        codegen_engine: FrozenSpecCodegenEngine | None = None,
        auth_engine: ApiGatewayAuthEngine | None = None,
        rbac: StandaloneRBACEngine | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel: OTelSpanRingBuffer | None = None,
        flags: FeatureFlags | None = None,
        upstream_codegen_client: UpstreamCodegenFn | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        allowed_upstream_hosts: frozenset[str] | None = None,
    ) -> None:
        self.flags = flags or FeatureFlags()
        self.store = store or ApiKeyGrantStore(":memory:")
        self.codegen = codegen_engine or FrozenSpecCodegenEngine(
            strict_lock=self.flags.enable_strict_fingerprint_lock
        )
        self.auth = auth_engine or ApiGatewayAuthEngine(self.store, self.codegen)
        self.rbac = rbac or StandaloneRBACEngine()
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.otel = otel or OTelSpanRingBuffer(
            capacity=OTEL_RING_BUFFER_CAPACITY,
            enabled=self.flags.enable_otel_export,
        )
        self._upstream_client = upstream_codegen_client
        self._dns_resolver = dns_resolver
        self._allowed_upstream_hosts = allowed_upstream_hosts

    def build_cloudevent(
        self,
        *,
        tenant_id: str,
        operation: str,
        status: str,
        correlation_id: str,
        grant_id: str | None = None,
        idempotency_key: str | None = None,
        key_prefix: str | None = None,
        key_hash_sha256: str | None = None,
        scopes: Sequence[str] = (),
        expires_at: str | None = None,
        languages: Sequence[str] = (),
        audit_checksum: str | None = None,
        degraded_fallback_used: bool = False,
        gateway_latency_ms: float | None = None,
    ) -> dict[str, Any]:
        checksum_val = audit_checksum or hashlib.sha256(
            f"{tenant_id}|{operation}|{status}|{correlation_id}".encode("utf-8")
        ).hexdigest()
        # Verify checksum formatting using repo checksum helper
        normalized_checksum = parseChecksum(checksum_val)
        if not matchChecksum({"sha256": normalized_checksum}, normalized_checksum):
            raise SchemaValidationError("Invalid audit checksum")

        return {
            "specversion": "1.0",
            "id": f"evt_{uuid.uuid4().hex}",
            "source": API_BASE_PATH,
            "type": CLOUDEVENT_TYPE,
            "subject": grant_id or f"tenant:{tenant_id}:{operation}",
            "time": datetime.now(UTC).isoformat(),
            "datacontenttype": "application/json",
            "tenantid": tenant_id,
            "correlationid": correlation_id,
            "data": {
                "contract_tier": CONTRACT_TIER,
                "ownership": OWNERSHIP_MODE,
                "owner_repo": OWNER_REPO,
                "feature_id": FEATURE_ID,
                "operation": operation,
                "tenant_id": tenant_id,
                "grant_id": grant_id,
                "idempotency_key": idempotency_key,
                "status": status,
                "key_prefix": key_prefix,
                "key_hash_sha256": key_hash_sha256,
                "scopes": list(scopes),
                "expires_at": expires_at,
                "spec_version": FROZEN_SPEC_VERSION,
                "spec_fingerprint_sha256": self.codegen.fingerprint,
                "languages": list(languages),
                "audit_checksum": normalized_checksum,
                "degraded_fallback_used": degraded_fallback_used,
                "gateway_latency_ms": gateway_latency_ms,
            },
        }

    def issue_api_key(
        self,
        *,
        principal: AuthPrincipal,
        idempotency_key: str,
        subject: str,
        scopes: Sequence[str],
        expires_in_seconds: int = 86400,
        correlation_id: str | None = None,
    ) -> tuple[IssuedApiKeyResult, dict[str, Any]]:
        corr_id = correlation_id or uuid.uuid4().hex
        start_ns = time.time_ns()
        self.rbac.require(principal, "keys:write")
        result = self.auth.issue_key(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            subject=subject,
            scopes=scopes,
            expires_in_seconds=expires_in_seconds,
        )
        event = self.build_cloudevent(
            tenant_id=principal.tenant_id,
            operation="grant_api_key",
            status=result.record.status,
            correlation_id=corr_id,
            grant_id=result.record.id,
            idempotency_key=result.record.idempotency_key,
            key_prefix=result.record.key_prefix,
            key_hash_sha256=result.record.key_hash_sha256,
            scopes=result.record.scopes,
            expires_at=result.record.expires_at,
            audit_checksum=result.record.audit_checksum,
        )
        self.otel.emit(
            "r13_f16.issue_api_key",
            start_time_ns=start_ns,
            attributes={
                "tenant_id": principal.tenant_id,
                "grant_id": result.record.id,
                "replayed": result.replayed,
                "correlation_id": corr_id,
            },
        )
        return result, event

    def get_api_key_grant(
        self,
        *,
        principal: AuthPrincipal,
        grant_id: str,
        correlation_id: str | None = None,
    ) -> ApiKeyGrantRecord:
        corr_id = correlation_id or uuid.uuid4().hex
        start_ns = time.time_ns()
        self.rbac.require(principal, "keys:read")
        record = self.store.get_by_id(principal.tenant_id, grant_id)
        if record is None:
            self.otel.emit(
                "r13_f16.get_api_key_grant",
                start_time_ns=start_ns,
                status="NOT_FOUND",
                attributes={"tenant_id": principal.tenant_id, "grant_id": grant_id, "correlation_id": corr_id},
            )
            raise TenantNotFoundError(f"Grant '{grant_id}' not found")
        self.otel.emit(
            "r13_f16.get_api_key_grant",
            start_time_ns=start_ns,
            attributes={"tenant_id": principal.tenant_id, "grant_id": grant_id, "correlation_id": corr_id},
        )
        return record

    def revoke_api_key(
        self,
        *,
        principal: AuthPrincipal,
        grant_id: str,
        correlation_id: str | None = None,
    ) -> tuple[ApiKeyGrantRecord, dict[str, Any]]:
        corr_id = correlation_id or uuid.uuid4().hex
        start_ns = time.time_ns()
        self.rbac.require(principal, "keys:revoke")
        revoked = self.auth.revoke_key(tenant_id=principal.tenant_id, grant_id=grant_id)
        event = self.build_cloudevent(
            tenant_id=principal.tenant_id,
            operation="revoke_api_key",
            status=revoked.status,
            correlation_id=corr_id,
            grant_id=revoked.id,
            idempotency_key=revoked.idempotency_key,
            key_prefix=revoked.key_prefix,
            key_hash_sha256=revoked.key_hash_sha256,
            scopes=revoked.scopes,
            expires_at=revoked.expires_at,
            audit_checksum=revoked.audit_checksum,
        )
        self.otel.emit(
            "r13_f16.revoke_api_key",
            start_time_ns=start_ns,
            attributes={"tenant_id": principal.tenant_id, "grant_id": revoked.id, "correlation_id": corr_id},
        )
        return revoked, event

    def verify_gateway_request(
        self,
        *,
        tenant_id: str,
        raw_api_key: str,
        required_scope: str,
        request_payload: Mapping[str, Any] | None = None,
        schema_name: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[GatewayAuthResult, dict[str, Any]]:
        corr_id = correlation_id or uuid.uuid4().hex
        start_ns = time.time_ns()
        result = self.auth.verify_and_validate(
            tenant_id=tenant_id,
            raw_api_key=raw_api_key,
            required_scope=required_scope,
            request_payload=request_payload,
            schema_name=schema_name,
        )
        status = "VERIFIED" if (result.authenticated and result.authorized and result.schema_valid) else "DENIED"
        event = self.build_cloudevent(
            tenant_id=tenant_id,
            operation="verify_api_key",
            status=status,
            correlation_id=corr_id,
            grant_id=result.grant_id,
            scopes=result.scopes,
            degraded_fallback_used=result.degraded_fallback_used,
            gateway_latency_ms=result.latency_ms,
        )
        self.otel.emit(
            "r13_f16.gateway_verify",
            start_time_ns=start_ns,
            status="OK" if status == "VERIFIED" else "DENIED",
            attributes={
                "tenant_id": tenant_id,
                "grant_id": result.grant_id,
                "latency_ms": result.latency_ms,
                "reason": result.reason,
                "correlation_id": corr_id,
            },
        )
        return result, event

    async def generate_sdks(
        self,
        *,
        principal: AuthPrincipal,
        languages: Sequence[str] = ("python", "typescript", "grpc"),
        candidate_spec: Mapping[str, Any] | None = None,
        expected_fingerprint: str | None = None,
        upstream_registry_url: str | None = None,
        allow_fallback: bool = True,
        correlation_id: str | None = None,
    ) -> tuple[GeneratedSdkBundle, dict[str, Any], ErrorEnvelope | None]:
        corr_id = correlation_id or uuid.uuid4().hex
        start_ns = time.time_ns()
        self.rbac.require(principal, "sdk:generate")

        error_envelope: ErrorEnvelope | None = None
        degraded_fallback = False

        if upstream_registry_url is not None:
            validated_url = validate_upstream_url(
                upstream_registry_url,
                allowed_hosts=self._allowed_upstream_hosts,
                resolver=self._dns_resolver,
            )
            if self.flags.enable_upstream_registry_sync and self._upstream_client is not None:
                try:
                    upstream_data = await self.circuit_breaker.execute_with_retry(
                        lambda: self._upstream_client(validated_url, languages)  # type: ignore[misc]
                    )
                    if isinstance(upstream_data, Mapping) and "spec" in upstream_data:
                        candidate_spec = upstream_data["spec"]
                except ProviderUnavailableError as exc:
                    error_envelope = ErrorEnvelope(
                        code="CORE_PROVIDER_UNAVAILABLE",
                        retryable=exc.retryable,
                        degraded_fallback_used=allow_fallback,
                        correlation_id=corr_id,
                        details=exc.details,
                    )
                    if not allow_fallback:
                        self.otel.emit(
                            "r13_f16.generate_sdks",
                            start_time_ns=start_ns,
                            status="ERROR",
                            attributes={
                                "tenant_id": principal.tenant_id,
                                "correlation_id": corr_id,
                                "error_code": "CORE_PROVIDER_UNAVAILABLE",
                            },
                        )
                        raise
                    degraded_fallback = True

        bundle = self.codegen.generate_bundle(
            languages=languages,
            spec=candidate_spec,
            expected_fingerprint=expected_fingerprint,
            degraded_fallback_used=degraded_fallback,
        )
        event = self.build_cloudevent(
            tenant_id=principal.tenant_id,
            operation="generate_sdk",
            status="DEGRADED" if degraded_fallback else "GENERATED",
            correlation_id=corr_id,
            languages=bundle.languages,
            degraded_fallback_used=degraded_fallback,
            gateway_latency_ms=bundle.generation_latency_ms,
        )
        self.otel.emit(
            "r13_f16.generate_sdks",
            start_time_ns=start_ns,
            status="DEGRADED" if degraded_fallback else "OK",
            attributes={
                "tenant_id": principal.tenant_id,
                "languages": list(bundle.languages),
                "spec_fingerprint_sha256": bundle.spec_fingerprint_sha256,
                "degraded_fallback_used": degraded_fallback,
                "correlation_id": corr_id,
            },
        )
        return bundle, event, error_envelope

    def close(self) -> None:
        self.store.close()


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Application (uses web.AppKey, NEVER string keys)
# ---------------------------------------------------------------------------

SERVICE_APP_KEY: web.AppKey[FrozenSdkGatewayService] = web.AppKey(
    "frozen_sdk_service", FrozenSdkGatewayService
)


def _extract_principal(request: web.Request) -> AuthPrincipal:
    tenant_id = request.headers.get("X-Tenant-ID", "").strip()
    subject = request.headers.get("X-Subject", "anonymous").strip()
    raw_roles = request.headers.get("X-Roles", "")
    roles = frozenset(r.strip() for r in raw_roles.split(",") if r.strip())
    raw_scopes = request.headers.get("X-Scopes", "")
    scopes = frozenset(s.strip() for s in raw_scopes.split(",") if s.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return AuthPrincipal(
        tenant_id=tenant_id,
        subject=subject,
        roles=roles,
        scopes=scopes,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-ID", "").strip() or uuid.uuid4().hex


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    return web.json_response(
        {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "owner": OWNER_REPO,
            "contract_tier": CONTRACT_TIER,
            "spec_version": FROZEN_SPEC_VERSION,
            "spec_fingerprint_sha256": service.codegen.fingerprint,
            "circuit_state": service.circuit_breaker.state,
            "feature_flags": service.flags.to_dict(),
            "otel_buffered_spans": len(service.otel),
        }
    )


async def _handle_issue_api_key(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    corr_id = _correlation_id(request)
    principal = _extract_principal(request)
    idem_key = request.headers.get("Idempotency-Key", "").strip()

    if not principal.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-ID header"}, status=400)
    if not idem_key:
        return web.json_response({"error": "Missing Idempotency-Key header"}, status=400)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    try:
        result, event = service.issue_api_key(
            principal=principal,
            idempotency_key=idem_key,
            subject=body.get("subject", ""),
            scopes=body.get("scopes", ()),
            expires_in_seconds=int(body.get("expires_in_seconds", 86400)),
            correlation_id=corr_id,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=409)
    except (SchemaValidationError, ValueError, TypeError) as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=400)

    response_payload = {
        "grant": result.record.to_public_dict(),
        "api_key": result.raw_api_key,
        "replayed": result.replayed,
        "cloudevent": event,
    }
    return web.json_response(response_payload, status=result.http_status)


async def _handle_get_api_key(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    corr_id = _correlation_id(request)
    principal = _extract_principal(request)
    grant_id = request.match_info["grant_id"]

    if not principal.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-ID header"}, status=400)

    try:
        record = service.get_api_key_grant(
            principal=principal, grant_id=grant_id, correlation_id=corr_id
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)
    except TenantNotFoundError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=404)

    return web.json_response({"grant": record.to_public_dict()}, status=200)


async def _handle_revoke_api_key(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    corr_id = _correlation_id(request)
    principal = _extract_principal(request)
    grant_id = request.match_info["grant_id"]

    if not principal.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-ID header"}, status=400)

    try:
        record, event = service.revoke_api_key(
            principal=principal, grant_id=grant_id, correlation_id=corr_id
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)
    except TenantNotFoundError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=404)

    return web.json_response({"grant": record.to_public_dict(), "cloudevent": event}, status=200)


async def _handle_gateway_verify(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    corr_id = _correlation_id(request)
    tenant_id = request.headers.get("X-Tenant-ID", "").strip()
    raw_api_key = request.headers.get("X-API-Key", "").strip()

    if not tenant_id:
        return web.json_response({"error": "Missing X-Tenant-ID header"}, status=400)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    result, event = service.verify_gateway_request(
        tenant_id=tenant_id,
        raw_api_key=raw_api_key,
        required_scope=str(body.get("required_scope", "")),
        request_payload=body.get("request_payload"),
        schema_name=body.get("schema_name"),
        correlation_id=corr_id,
    )

    if not result.authenticated:
        status_code = 401
    elif not result.authorized:
        status_code = 403
    elif not result.schema_valid:
        status_code = 422
    else:
        status_code = 200

    return web.json_response({"result": result.to_dict(), "cloudevent": event}, status=status_code)


async def _handle_codegen(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    corr_id = _correlation_id(request)
    principal = _extract_principal(request)

    if not principal.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-ID header"}, status=400)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    try:
        bundle, event, err_envelope = await service.generate_sdks(
            principal=principal,
            languages=body.get("languages", ("python", "typescript", "grpc")),
            candidate_spec=body.get("spec"),
            expected_fingerprint=body.get("expected_fingerprint"),
            upstream_registry_url=body.get("upstream_registry_url"),
            allow_fallback=bool(body.get("allow_fallback", True)),
            correlation_id=corr_id,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)
    except SSRFValidationError as exc:
        return web.json_response({"error": str(exc), "code": "SSRF_BLOCKED", "correlation_id": corr_id}, status=400)
    except FrozenSpecViolationError as exc:
        return web.json_response(
            {"error": str(exc), "code": "FROZEN_SPEC_VIOLATION", "correlation_id": corr_id}, status=409
        )
    except SchemaValidationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=400)
    except ProviderUnavailableError as exc:
        envelope = ErrorEnvelope(
            code="CORE_PROVIDER_UNAVAILABLE",
            retryable=exc.retryable,
            degraded_fallback_used=False,
            correlation_id=corr_id,
            details=exc.details,
        )
        return web.json_response(envelope.to_dict(), status=503)

    payload: dict[str, Any] = {
        "spec_version": bundle.spec_version,
        "spec_fingerprint_sha256": bundle.spec_fingerprint_sha256,
        "languages": list(bundle.languages),
        "artifacts": bundle.artifacts,
        "artifact_checksums": bundle.artifact_checksums,
        "degraded_fallback_used": bundle.degraded_fallback_used,
        "generation_latency_ms": bundle.generation_latency_ms,
        "cloudevent": event,
    }
    if err_envelope is not None:
        payload["degraded_error"] = err_envelope.to_dict()
    return web.json_response(payload, status=200)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    corr_id = _correlation_id(request)
    principal = _extract_principal(request)

    if not principal.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-ID header"}, status=400)
    try:
        service.rbac.require(principal, "sdk:read")
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=403)

    raw_langs = request.query.get("languages", "python,typescript,grpc")
    languages = [lang.strip() for lang in raw_langs.split(",") if lang.strip()]

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "X-Correlation-ID": corr_id,
        },
    )
    await response.prepare(request)

    stages = [
        ("fingerprint_verified", 25, {"spec_fingerprint_sha256": service.codegen.fingerprint}),
    ]
    bundle = service.codegen.generate_bundle(languages=languages)
    step = 65 // max(1, len(bundle.languages))
    pct = 25
    for lang in bundle.languages:
        pct = min(90, pct + step)
        stages.append(
            (
                f"generated_{lang}",
                pct,
                {"language": lang, "checksum_sha256": bundle.artifact_checksums[lang]},
            )
        )
    stages.append(
        (
            "complete",
            100,
            {
                "spec_version": bundle.spec_version,
                "spec_fingerprint_sha256": bundle.spec_fingerprint_sha256,
                "languages": list(bundle.languages),
            },
        )
    )

    for stage_name, progress, detail in stages:
        event_name = "complete" if stage_name == "complete" else "progress"
        data = {
            "correlation_id": corr_id,
            "stage": stage_name,
            "progress_pct": progress,
            **detail,
        }
        chunk = f"event: {event_name}\ndata: {json.dumps(data, sort_keys=True)}\n\n".encode("utf-8")
        await response.write(chunk)

    await response.write_eof()
    return response


def register_routes(app: web.Application, service: FrozenSdkGatewayService) -> None:
    """Register R13-F16 REST and SSE routes on an aiohttp Application using web.AppKey."""
    app[SERVICE_APP_KEY] = service
    app.router.add_get(f"{API_BASE_PATH}/health", _handle_health)
    app.router.add_post(f"{API_BASE_PATH}/api-keys", _handle_issue_api_key)
    app.router.add_get(f"{API_BASE_PATH}/api-keys/{{grant_id}}", _handle_get_api_key)
    app.router.add_post(f"{API_BASE_PATH}/api-keys/{{grant_id}}/revoke", _handle_revoke_api_key)
    app.router.add_post(f"{API_BASE_PATH}/gateway/verify", _handle_gateway_verify)
    app.router.add_post(f"{API_BASE_PATH}/codegen", _handle_codegen)
    app.router.add_get(f"{API_BASE_PATH}/stream", _handle_sse_stream)


async def _on_cleanup(app: web.Application) -> None:
    service = app.get(SERVICE_APP_KEY)
    if service is not None:
        service.close()


def create_app(service: FrozenSdkGatewayService | None = None) -> web.Application:
    """Create a standalone aiohttp Application for R13-F16 with clean resource teardown."""
    app = web.Application()
    svc = service or FrozenSdkGatewayService()
    register_routes(app, svc)
    app.on_cleanup.append(_on_cleanup)
    return app
