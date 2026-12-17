"""R13-F09: R22 Authzed ReBAC & Tenant Isolation Thin Adapter (OWN-19).

Implements a thin adapter over R22 ``contracts.auth.rebac.grpc.v1`` providing:
- [SES-1] Fail-closed write authorization, 60s ZedToken read cache, strict
  tenant isolation (cross-tenant IDOR returns 404/deny without existence leak),
  and SSRF validation on upstream R22 endpoints.
- Adaptive per-tenant token-bucket rate limiting under burst/error pressure.
- [SES-2] Sliding-window circuit breaker (5 failures / 30s, 15s /healthz probe),
  3 jittered retries on 429/5xx, structured OWN19_PROVIDER_UNAVAILABLE error
  envelope, and <500ms deterministic local RBAC read fallback.
- Atomic SQLite persistence (``supervideodownloader_reliability_incidents_f09``
  and ``supervideodownloader_outbox_f09``) with transactional outbox replay and
  idempotency deduplication.
- [SES-3] Non-blocking 1000-event OTel span ring buffer and static feature flags.
- aiohttp REST + SSE + gRPC-style thin client interface.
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
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

ENDPOINT_PATH = "/api/v2/supervideodownloader/r22-authzed-rebac-tenant-isolation"
CLOUD_EVENT_TYPE = "com.aether.r13.r22_authzed_rebac_tenant_isolation.v1"
CONTRACT_NAME = "contracts.auth.rebac.grpc.v1"
OWNER_ID = "R22"
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN19_PROVIDER_UNAVAILABLE"

INCIDENTS_TABLE = "supervideodownloader_reliability_incidents_f09"
OUTBOX_TABLE = "supervideodownloader_outbox_f09"

WRITE_PERMISSIONS: frozenset[str] = frozenset(
    {
        "write",
        "edit",
        "update",
        "delete",
        "admin",
        "manage",
        "grant",
        "revoke",
        "create",
    }
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "own-19"
    / "com.aether.r13.r22_authzed_rebac_tenant_isolation.v1.schema.json"
)

_TENANT_PREFIX_RE = re.compile(r"^tenant:([^/:]+)[/:]")
_FORBIDDEN_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan")
_FORBIDDEN_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

_ADAPTER_APP_KEY: web.AppKey[R22AuthzedRebacAdapter] = web.AppKey(
    "r22_authzed_rebac_adapter",
    object,  # type: ignore[arg-type]
)


class SSRFValidationError(ValueError):
    """Raised when an upstream R22 endpoint fails SSRF validation."""


class TenantIsolationError(PermissionError):
    """Raised when a cross-tenant access attempt is detected."""


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused with a different payload."""


class RateLimitExceededError(RuntimeError):
    """Raised when a tenant exceeds its adaptive token-bucket allowance."""

    def __init__(self, decision: RateLimitDecision) -> None:
        self.decision = decision
        super().__init__(
            f"Rate limit exceeded; retry after {decision.retry_after_seconds:.3f}s"
        )


class UpstreamTransportError(RuntimeError):
    """Represents a failure communicating with upstream R22."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class CircuitState(StrEnum):
    """States of the sliding-window circuit breaker."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


def compute_audit_checksum(payload: Mapping[str, Any]) -> str:
    """Return a deterministic SHA-256 hex digest for canonicalized JSON payload."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return parseChecksum(hashlib.sha256(canonical).hexdigest())


def verify_audit_checksum(payload: Mapping[str, Any], expected: str) -> bool:
    """Verify a payload's canonical SHA-256 digest using ``app.checksum``."""
    digest = compute_audit_checksum(payload)
    return matchChecksum({"sha256": digest}, expected) == "sha256"


def is_write_permission(permission: str) -> bool:
    """Return True if the permission represents a mutating/write operation."""
    normalized = permission.strip().lower()
    if normalized in WRITE_PERMISSIONS:
        return True
    return any(
        normalized.startswith(f"{verb}_") or normalized.endswith(f"_{verb}")
        for verb in WRITE_PERMISSIONS
    )


def validate_upstream_endpoint(
    url: str,
    *,
    allowed_hosts: frozenset[str] = frozenset(),
) -> str:
    """Validate upstream R22 endpoint URL against SSRF threats [SES-1]."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream endpoint must be a non-empty URL")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Upstream endpoint must use https scheme, got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Upstream endpoint must not contain userinfo")
    if not parsed.hostname:
        raise SSRFValidationError("Upstream endpoint must include a hostname")

    host = parsed.hostname.rstrip(".").lower()
    if host in _FORBIDDEN_EXACT_HOSTS or any(
        host.endswith(suffix) for suffix in _FORBIDDEN_HOST_SUFFIXES
    ):
        raise SSRFValidationError(f"Forbidden internal/local host: {host!r}")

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
        raise SSRFValidationError(f"Forbidden non-public IP address: {host!r}")

    if allowed_hosts:
        normalized_allowlist = {h.rstrip(".").lower() for h in allowed_hosts}
        if host not in normalized_allowlist:
            raise SSRFValidationError(
                f"Host {host!r} is not in allowed_hosts allowlist"
            )

    return url.strip().rstrip("/")


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "object":
        return isinstance(value, Mapping)
    if expected_type == "array":
        return isinstance(value, list)
    return True


def _validate_node(
    value: Any,
    schema: Mapping[str, Any],
    path: str,
    errors: list[str],
) -> None:
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = (
            [expected_type] if isinstance(expected_type, str) else list(expected_type)
        )
        if not any(_matches_json_type(value, t) for t in allowed_types):
            errors.append(
                f"{path}: expected type {allowed_types}, got {type(value).__name__}"
            )
            return

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: value {value!r} does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "date-time":
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"{path}: invalid RFC3339 date-time {value!r}")

    if isinstance(value, Mapping):
        for req_key in schema.get("required", ()):
            if req_key not in value:
                errors.append(f"{path}: missing required field {req_key!r}")

        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra_keys = set(value.keys()) - set(properties.keys())
            for extra in sorted(extra_keys):
                errors.append(f"{path}: unexpected additional property {extra!r}")

        for prop_key, prop_schema in properties.items():
            if prop_key in value:
                _validate_node(value[prop_key], prop_schema, f"{path}.{prop_key}", errors)


def validate_cloudevent_against_schema(
    event: Mapping[str, Any],
    schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate a CloudEvent dict against the OWN-19 JSON Schema using stdlib."""
    loaded_schema = schema
    if loaded_schema is None:
        loaded_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    errors: list[str] = []
    _validate_node(event, loaded_schema, "$", errors)
    return errors


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F09 [SES-3]."""

    enable_zedtoken_cache: bool = True
    enable_adaptive_rate_limiter: bool = True
    enable_local_rbac_fallback: bool = True
    enable_transactional_outbox: bool = True
    enable_sse_stream: bool = True
    enable_ssrf_guard: bool = True
    enable_otel_spans: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_zedtoken_cache": self.enable_zedtoken_cache,
            "enable_adaptive_rate_limiter": self.enable_adaptive_rate_limiter,
            "enable_local_rbac_fallback": self.enable_local_rbac_fallback,
            "enable_transactional_outbox": self.enable_transactional_outbox,
            "enable_sse_stream": self.enable_sse_stream,
            "enable_ssrf_guard": self.enable_ssrf_guard,
            "enable_otel_spans": self.enable_otel_spans,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveRateLimitConfig:
    """Configuration for per-tenant adaptive token-bucket rate limiting."""

    capacity: float = 20.0
    base_refill_rate: float = 10.0
    min_refill_rate: float = 1.0
    max_refill_rate: float = 20.0
    decrease_factor: float = 0.5
    recovery_step: float = 1.0
    recovery_success_threshold: int = 5


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    """Configuration for [SES-2] sliding-window circuit breaker."""

    failure_threshold: int = 5
    window_seconds: float = 30.0
    probe_interval_seconds: float = 15.0


@dataclass(frozen=True, slots=True)
class R22AdapterConfig:
    """Immutable configuration for R22AuthzedRebacAdapter."""

    upstream_endpoint: str = "https://authzed.r22.aether.example"
    allowed_hosts: frozenset[str] = frozenset()
    zedtoken_cache_ttl_seconds: float = 60.0
    zedtoken_cache_max_entries: int = 10_000
    max_retries: int = 3
    retry_base_delay_seconds: float = 0.02
    retry_max_delay_seconds: float = 0.10
    request_timeout_seconds: float = 0.35
    otel_ring_buffer_size: int = 1000
    sse_max_buffer_per_tenant: int = 200
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    rate_limit: AdaptiveRateLimitConfig = field(default_factory=AdaptiveRateLimitConfig)
    feature_flags: FeatureFlags = field(default_factory=FeatureFlags)


@dataclass(frozen=True, slots=True)
class Own19ErrorEnvelope:
    """Structured OWN-19 provider error envelope [SES-2]."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class CheckPermissionRequest:
    """Request DTO for gRPC-style CheckPermission."""

    tenant_id: str
    subject_id: str
    permission: str
    resource_type: str
    resource_id: str
    resource_tenant_id: str | None = None
    zed_token: str | None = None
    subject_roles: tuple[str, ...] = ()
    is_write: bool | None = None


@dataclass(frozen=True, slots=True)
class UpstreamCheckResponse:
    """Response from upstream R22 CheckPermission."""

    allowed: bool
    zed_token: str


@dataclass(frozen=True, slots=True)
class CheckPermissionResult:
    """Adapter result for CheckPermission."""

    allowed: bool
    tenant_id: str
    zed_token: str | None
    cache_hit: bool
    degraded_fallback_used: bool
    denied_cross_tenant: bool
    correlation_id: str
    latency_ms: float
    error_envelope: Own19ErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "tenant_id": self.tenant_id,
            "zed_token": self.zed_token,
            "cache_hit": self.cache_hit,
            "degraded_fallback_used": self.degraded_fallback_used,
            "denied_cross_tenant": self.denied_cross_tenant,
            "correlation_id": self.correlation_id,
            "latency_ms": round(self.latency_ms, 3),
            "error_envelope": (
                self.error_envelope.to_dict() if self.error_envelope else None
            ),
        }


@dataclass(frozen=True, slots=True)
class RelationshipMutation:
    """Single relationship tuple update for WriteRelationships."""

    operation: str
    resource_type: str
    resource_id: str
    relation: str
    subject_id: str

    def to_dict(self) -> dict[str, str]:
        return {
            "operation": self.operation,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "relation": self.relation,
            "subject_id": self.subject_id,
        }


@dataclass(frozen=True, slots=True)
class WriteRelationshipsRequest:
    """Request DTO for gRPC-style WriteRelationships."""

    tenant_id: str
    idempotency_key: str
    mutations: tuple[RelationshipMutation, ...]
    resource_tenant_id: str | None = None
    enqueue_on_outage: bool = True


@dataclass(frozen=True, slots=True)
class UpstreamWriteResponse:
    """Response from upstream R22 WriteRelationships."""

    written_at_token: str
    applied_count: int


@dataclass(frozen=True, slots=True)
class WriteRelationshipsResult:
    """Adapter result for WriteRelationships (fail-closed on outage)."""

    written: bool
    status: str
    tenant_id: str
    idempotency_key: str
    zed_token: str | None
    outbox_id: str | None
    degraded_fallback_used: bool
    denied_cross_tenant: bool
    correlation_id: str
    latency_ms: float
    error_envelope: Own19ErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "written": self.written,
            "status": self.status,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "zed_token": self.zed_token,
            "outbox_id": self.outbox_id,
            "degraded_fallback_used": self.degraded_fallback_used,
            "denied_cross_tenant": self.denied_cross_tenant,
            "correlation_id": self.correlation_id,
            "latency_ms": round(self.latency_ms, 3),
            "error_envelope": (
                self.error_envelope.to_dict() if self.error_envelope else None
            ),
        }


@dataclass(frozen=True, slots=True)
class IncidentRecord:
    """Persisted row in ``supervideodownloader_reliability_incidents_f09``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload: Mapping[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": dict(self.payload),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class OutboxRecord:
    """Persisted row in ``supervideodownloader_outbox_f09``."""

    id: str
    tenant_id: str
    idempotency_key: str
    event_type: str
    payload: Mapping[str, Any]
    audit_checksum: str
    status: str
    attempts: int
    last_error: str | None
    created_at: str
    updated_at: str
    replayed_at: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "event_type": self.event_type,
            "payload": dict(self.payload),
            "audit_checksum": self.audit_checksum,
            "status": self.status,
            "attempts": self.attempts,
            "last_error": self.last_error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "replayed_at": self.replayed_at,
        }


@dataclass(frozen=True, slots=True)
class OutboxReplaySummary:
    """Summary metrics returned by the transactional outbox replay engine."""

    attempted: int
    replayed: int
    deduplicated: int
    failed: int
    remaining: int

    def to_dict(self) -> dict[str, int]:
        return {
            "attempted": self.attempted,
            "replayed": self.replayed,
            "deduplicated": self.deduplicated,
            "failed": self.failed,
            "remaining": self.remaining,
        }


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Outcome of an adaptive token-bucket admission check."""

    allowed: bool
    remaining_tokens: float
    current_refill_rate: float
    retry_after_seconds: float


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Immutable span record stored in the 1000-event OTel ring buffer."""

    trace_id: str
    span_id: str
    name: str
    status: str
    duration_ms: float
    timestamp: str
    attributes: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
            "timestamp": self.timestamp,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    """CloudEvents 1.0 envelope for OWN-19 R13-F09 events."""

    id: str
    source: str
    type: str
    time: str
    subject: str
    tenantid: str
    correlationid: str
    data: Mapping[str, Any]
    specversion: str = "1.0"
    datacontenttype: str = "application/json"
    contract: str = CONTRACT_NAME
    owner: str = OWNER_ID

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "subject": self.subject,
            "tenantid": self.tenantid,
            "correlationid": self.correlationid,
            "contract": self.contract,
            "owner": self.owner,
            "data": dict(self.data),
        }


class R22RebacTransport(Protocol):
    """Thin gRPC-style client protocol for ``contracts.auth.rebac.grpc.v1``."""

    async def check_permission(
        self,
        request: CheckPermissionRequest,
        correlation_id: str,
    ) -> UpstreamCheckResponse:
        ...

    async def write_relationships(
        self,
        request: WriteRelationshipsRequest,
        correlation_id: str,
    ) -> UpstreamWriteResponse:
        ...

    async def healthz(self, correlation_id: str) -> bool:
        ...

    async def close(self) -> None:
        ...


class AiohttpR22Transport:
    """Production aiohttp thin client for R22 gRPC-gateway endpoints."""

    __slots__ = (
        "_base_url",
        "_timeout",
        "_session",
        "_owns_session",
    )

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 0.35,
        allowed_hosts: frozenset[str] = frozenset(),
        enable_ssrf_guard: bool = True,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        if enable_ssrf_guard:
            self._base_url = validate_upstream_endpoint(
                base_url,
                allowed_hosts=allowed_hosts,
            )
        else:
            self._base_url = base_url.strip().rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self._session = session
        self._owns_session = session is None

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
            self._owns_session = True
        return self._session

    async def check_permission(
        self,
        request: CheckPermissionRequest,
        correlation_id: str,
    ) -> UpstreamCheckResponse:
        url = (
            f"{self._base_url}/"
            f"{CONTRACT_NAME}.PermissionsService/CheckPermission"
        )
        payload = {
            "tenant_id": request.tenant_id,
            "subject_id": request.subject_id,
            "permission": request.permission,
            "resource_type": request.resource_type,
            "resource_id": request.resource_id,
            "zed_token": request.zed_token,
        }
        headers = {
            "X-Correlation-Id": correlation_id,
            "X-Tenant-Id": request.tenant_id,
            "X-Contract": CONTRACT_NAME,
        }
        data = await self._post_json(url, payload, headers)
        return UpstreamCheckResponse(
            allowed=bool(data.get("allowed", False)),
            zed_token=str(data.get("zed_token", "")),
        )

    async def write_relationships(
        self,
        request: WriteRelationshipsRequest,
        correlation_id: str,
    ) -> UpstreamWriteResponse:
        url = (
            f"{self._base_url}/"
            f"{CONTRACT_NAME}.PermissionsService/WriteRelationships"
        )
        payload = {
            "tenant_id": request.tenant_id,
            "idempotency_key": request.idempotency_key,
            "mutations": [m.to_dict() for m in request.mutations],
        }
        headers = {
            "X-Correlation-Id": correlation_id,
            "X-Tenant-Id": request.tenant_id,
            "Idempotency-Key": request.idempotency_key,
            "X-Contract": CONTRACT_NAME,
        }
        data = await self._post_json(url, payload, headers)
        return UpstreamWriteResponse(
            written_at_token=str(data.get("written_at_token", "")),
            applied_count=int(data.get("applied_count", len(request.mutations))),
        )

    async def healthz(self, correlation_id: str) -> bool:
        url = f"{self._base_url}/healthz"
        session = self._get_session()
        try:
            async with session.get(
                url,
                headers={"X-Correlation-Id": correlation_id},
            ) as resp:
                return resp.status == 200
        except (aiohttp.ClientError, TimeoutError):
            return False

    async def _post_json(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> dict[str, Any]:
        session = self._get_session()
        try:
            async with session.post(url, json=dict(payload), headers=dict(headers)) as resp:
                status = resp.status
                text = await resp.text()
                if status == 429 or status >= 500:
                    raise UpstreamTransportError(
                        f"Upstream R22 transient error HTTP {status}: {text[:200]}",
                        status_code=status,
                        retryable=True,
                    )
                if status >= 400:
                    raise UpstreamTransportError(
                        f"Upstream R22 client error HTTP {status}: {text[:200]}",
                        status_code=status,
                        retryable=False,
                    )
                parsed = json.loads(text) if text else {}
                if not isinstance(parsed, dict):
                    raise UpstreamTransportError(
                        "Upstream R22 returned non-object JSON response",
                        status_code=502,
                        retryable=True,
                    )
                return parsed
        except UpstreamTransportError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise UpstreamTransportError(
                f"Upstream R22 network failure: {exc}",
                status_code=503,
                retryable=True,
            ) from exc

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()


class LocalRBACFallbackPolicy:
    """Deterministic local RBAC fallback for reads; always fail-closed for writes."""

    __slots__ = ("_role_read_permissions",)

    DEFAULT_ROLE_READ_PERMISSIONS: Mapping[str, frozenset[str]] = {
        "viewer": frozenset({"read", "view", "list", "download"}),
        "editor": frozenset({"read", "view", "list", "download"}),
        "admin": frozenset({"read", "view", "list", "download", "audit"}),
    }

    def __init__(
        self,
        role_read_permissions: Mapping[str, frozenset[str]] | None = None,
    ) -> None:
        source = (
            role_read_permissions
            if role_read_permissions is not None
            else self.DEFAULT_ROLE_READ_PERMISSIONS
        )
        # Strip any write permission even if misconfigured so reads-only invariant holds.
        self._role_read_permissions: dict[str, frozenset[str]] = {
            role.lower(): frozenset(
                p.lower() for p in perms if not is_write_permission(p)
            )
            for role, perms in source.items()
        }

    def evaluate_read(self, request: CheckPermissionRequest) -> bool:
        """Deterministically evaluate a read check; never grants writes."""
        if request.is_write is True or is_write_permission(request.permission):
            return False
        perm = request.permission.strip().lower()
        for role in request.subject_roles:
            allowed_perms = self._role_read_permissions.get(role.strip().lower())
            if allowed_perms is not None and perm in allowed_perms:
                return True
        return False


class ZedTokenReadCache:
    """60s TTL bounded LRU cache for CheckPermission read decisions [SES-1]."""

    __slots__ = ("_ttl_seconds", "_max_entries", "_clock", "_entries")

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max(1, max_entries)
        self._clock = clock
        self._entries: OrderedDict[tuple[str, ...], tuple[bool, str, float]] = OrderedDict()

    @staticmethod
    def make_key(request: CheckPermissionRequest) -> tuple[str, ...]:
        return (
            request.tenant_id,
            request.subject_id,
            request.permission,
            request.resource_type,
            request.resource_id,
            request.zed_token or "",
        )

    def get(self, key: tuple[str, ...]) -> tuple[bool, str] | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        allowed, zed_token, expires_at = entry
        if self._clock() >= expires_at:
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return allowed, zed_token

    def put(self, key: tuple[str, ...], allowed: bool, zed_token: str) -> None:
        expires_at = self._clock() + self._ttl_seconds
        self._entries[key] = (allowed, zed_token, expires_at)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def invalidate_resource(
        self,
        tenant_id: str,
        resource_type: str,
        resource_id: str,
    ) -> int:
        keys_to_remove = [
            k
            for k in self._entries
            if k[0] == tenant_id and k[3] == resource_type and k[4] == resource_id
        ]
        for k in keys_to_remove:
            self._entries.pop(k, None)
        return len(keys_to_remove)

    def invalidate_tenant(self, tenant_id: str) -> int:
        keys_to_remove = [k for k in self._entries if k[0] == tenant_id]
        for k in keys_to_remove:
            self._entries.pop(k, None)
        return len(keys_to_remove)

    def size(self) -> int:
        return len(self._entries)


class _TenantBucketState:
    __slots__ = (
        "tokens",
        "current_refill_rate",
        "last_refill_at",
        "clean_successes",
        "pressure_events",
    )

    def __init__(self, capacity: float, refill_rate: float, now: float) -> None:
        self.tokens = capacity
        self.current_refill_rate = refill_rate
        self.last_refill_at = now
        self.clean_successes = 0
        self.pressure_events = 0


class AdaptiveTokenBucketLimiter:
    """Per-tenant adaptive token-bucket rate limiter."""

    __slots__ = ("_config", "_clock", "_buckets")

    def __init__(
        self,
        config: AdaptiveRateLimitConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or AdaptiveRateLimitConfig()
        self._clock = clock
        self._buckets: dict[str, _TenantBucketState] = {}

    def _get_or_create(self, tenant_id: str, now: float) -> _TenantBucketState:
        bucket = self._buckets.get(tenant_id)
        if bucket is None:
            bucket = _TenantBucketState(
                capacity=self._config.capacity,
                refill_rate=self._config.base_refill_rate,
                now=now,
            )
            self._buckets[tenant_id] = bucket
        return bucket

    def _refill(self, bucket: _TenantBucketState, now: float) -> None:
        elapsed = max(0.0, now - bucket.last_refill_at)
        if elapsed > 0.0:
            bucket.tokens = min(
                self._config.capacity,
                bucket.tokens + elapsed * bucket.current_refill_rate,
            )
            bucket.last_refill_at = now

    def allow(self, tenant_id: str, cost: float = 1.0) -> RateLimitDecision:
        now = self._clock()
        bucket = self._get_or_create(tenant_id, now)
        self._refill(bucket, now)

        if bucket.tokens >= cost:
            bucket.tokens -= cost
            bucket.clean_successes += 1
            if bucket.current_refill_rate < self._config.base_refill_rate and bucket.clean_successes >= self._config.recovery_success_threshold:
                bucket.current_refill_rate = min(
                    self._config.max_refill_rate,
                    bucket.current_refill_rate + self._config.recovery_step,
                )
                bucket.clean_successes = 0
            return RateLimitDecision(
                allowed=True,
                remaining_tokens=bucket.tokens,
                current_refill_rate=bucket.current_refill_rate,
                retry_after_seconds=0.0,
            )

        # Burst pressure: adaptively decrease refill rate
        bucket.pressure_events += 1
        bucket.clean_successes = 0
        bucket.current_refill_rate = max(
            self._config.min_refill_rate,
            bucket.current_refill_rate * self._config.decrease_factor,
        )
        deficit = max(0.0, cost - bucket.tokens)
        retry_after = deficit / max(bucket.current_refill_rate, 1e-6)
        return RateLimitDecision(
            allowed=False,
            remaining_tokens=bucket.tokens,
            current_refill_rate=bucket.current_refill_rate,
            retry_after_seconds=retry_after,
        )

    def record_upstream_error(self, tenant_id: str) -> float:
        """Reduce tenant refill rate when upstream R22 signals error/429 pressure."""
        now = self._clock()
        bucket = self._get_or_create(tenant_id, now)
        self._refill(bucket, now)
        bucket.pressure_events += 1
        bucket.clean_successes = 0
        bucket.current_refill_rate = max(
            self._config.min_refill_rate,
            bucket.current_refill_rate * self._config.decrease_factor,
        )
        return bucket.current_refill_rate

    def get_tenant_rate(self, tenant_id: str) -> float:
        bucket = self._buckets.get(tenant_id)
        return (
            bucket.current_refill_rate
            if bucket is not None
            else self._config.base_refill_rate
        )


class SlidingWindowCircuitBreaker:
    """Sliding-window circuit breaker: 5 failures / 30s, 15s /healthz probe [SES-2]."""

    __slots__ = (
        "_config",
        "_clock",
        "_failures",
        "_state",
        "_opened_at",
    )

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or CircuitBreakerConfig()
        self._clock = clock
        self._failures: deque[float] = deque()
        self._state = CircuitState.CLOSED
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        return self._state

    @property
    def failure_count(self) -> int:
        self._prune(self._clock())
        return len(self._failures)

    def _prune(self, now: float) -> None:
        cutoff = now - self._config.window_seconds
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    def check_state(self) -> tuple[bool, bool]:
        """Return ``(allow_upstream_call, should_probe_healthz)``."""
        now = self._clock()
        if self._state == CircuitState.CLOSED:
            self._prune(now)
            return True, False
        if self._state == CircuitState.HALF_OPEN:
            return True, False
        # OPEN state: check whether 15s probe interval has elapsed
        if (
            self._opened_at is not None
            and (now - self._opened_at) >= self._config.probe_interval_seconds
        ):
            return False, True
        return False, False

    def on_probe_success(self) -> None:
        """Transition OPEN -> HALF_OPEN after a successful /healthz probe."""
        self._state = CircuitState.HALF_OPEN

    def on_probe_failure(self) -> None:
        """Keep circuit OPEN and reset the 15s probe timer."""
        self._state = CircuitState.OPEN
        self._opened_at = self._clock()

    def record_success(self) -> None:
        """Close the circuit and clear sliding-window failure history."""
        self._failures.clear()
        self._state = CircuitState.CLOSED
        self._opened_at = None

    def record_failure(self) -> CircuitState:
        """Record a transient failure and trip OPEN if threshold reached."""
        now = self._clock()
        if self._state == CircuitState.HALF_OPEN:
            self._state = CircuitState.OPEN
            self._opened_at = now
            return self._state

        self._prune(now)
        self._failures.append(now)
        if len(self._failures) >= self._config.failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = now
        return self._state


class OTelRingBufferEmitter:
    """Non-blocking OTel span emitter backed by a 1000-event ring buffer [SES-3]."""

    __slots__ = ("_buffer", "_max_events", "_total_emitted")

    def __init__(self, max_events: int = 1000) -> None:
        self._max_events = max(1, max_events)
        self._buffer: deque[OTelSpan] = deque(maxlen=self._max_events)
        self._total_emitted = 0

    def emit(
        self,
        name: str,
        *,
        status: str,
        duration_ms: float,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpan:
        attr_pairs: tuple[tuple[str, str], ...] = tuple(
            (str(k), str(v)) for k, v in sorted((attributes or {}).items())
        )
        span = OTelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            duration_ms=duration_ms,
            timestamp=datetime.now(UTC).isoformat(),
            attributes=attr_pairs,
        )
        self._buffer.append(span)
        self._total_emitted += 1
        return span

    def snapshot(self) -> tuple[OTelSpan, ...]:
        return tuple(self._buffer)

    @property
    def count(self) -> int:
        return len(self._buffer)

    @property
    def dropped_count(self) -> int:
        return max(0, self._total_emitted - self._max_events)


class SQLiteRebacStore:
    """SQLite store for F09 reliability incidents and transactional outbox."""

    __slots__ = ("_db_path", "_conn", "_closed")

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {INCIDENTS_TABLE} (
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
            CREATE INDEX IF NOT EXISTS idx_{INCIDENTS_TABLE}_tenant
            ON {INCIDENTS_TABLE} (tenant_id, created_at)
            """
        )
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {OUTBOX_TABLE} (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                audit_checksum TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                replayed_at TEXT,
                UNIQUE(tenant_id, idempotency_key)
            )
            """
        )
        self._conn.execute(
            f"""
            CREATE INDEX IF NOT EXISTS idx_{OUTBOX_TABLE}_status
            ON {OUTBOX_TABLE} (status, tenant_id, created_at)
            """
        )

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> SQLiteRebacStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> IncidentRecord:
        return IncidentRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_outbox(row: sqlite3.Row) -> OutboxRecord:
        return OutboxRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            event_type=str(row["event_type"]),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            status=str(row["status"]),
            attempts=int(row["attempts"]),
            last_error=str(row["last_error"]) if row["last_error"] is not None else None,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            replayed_at=(
                str(row["replayed_at"]) if row["replayed_at"] is not None else None
            ),
        )

    def record_incident(
        self,
        tenant_id: str,
        idempotency_key: str,
        payload: Mapping[str, Any],
        *,
        status: str = "RECORDED",
        enqueue_outbox: bool = False,
        outbox_event_type: str = CLOUD_EVENT_TYPE,
    ) -> tuple[IncidentRecord, bool, OutboxRecord | None]:
        """Atomically persist an incident (and optional outbox entry) with idempotency."""
        payload_dict = dict(payload)
        payload_json = json.dumps(
            payload_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        checksum = compute_audit_checksum(payload_dict)
        now_iso = datetime.now(UTC).isoformat()

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                f"SELECT * FROM {INCIDENTS_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                record = self._row_to_incident(existing)
                self._conn.execute("COMMIT")
                if not verify_audit_checksum(payload_dict, record.audit_checksum):
                    raise IdempotencyConflictError(
                        "Idempotency key already used with a different payload"
                    )
                return record, False, None

            incident_id = f"inc-{uuid.uuid4().hex}"
            self._conn.execute(
                f"""
                INSERT INTO {INCIDENTS_TABLE} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    checksum,
                    now_iso,
                    now_iso,
                ),
            )
            outbox_record: OutboxRecord | None = None
            if enqueue_outbox:
                outbox_id = f"out-{uuid.uuid4().hex}"
                self._conn.execute(
                    f"""
                    INSERT OR IGNORE INTO {OUTBOX_TABLE} (
                        id, tenant_id, idempotency_key, event_type,
                        payload_json, audit_checksum, status, attempts,
                        last_error, created_at, updated_at, replayed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, NULL, ?, ?, NULL)
                    """,
                    (
                        outbox_id,
                        tenant_id,
                        idempotency_key,
                        outbox_event_type,
                        payload_json,
                        checksum,
                        now_iso,
                        now_iso,
                    ),
                )
                outbox_row = self._conn.execute(
                    f"SELECT * FROM {OUTBOX_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
                    (tenant_id, idempotency_key),
                ).fetchone()
                if outbox_row is not None:
                    outbox_record = self._row_to_outbox(outbox_row)

            self._conn.execute("COMMIT")
            incident = IncidentRecord(
                id=incident_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload=payload_dict,
                audit_checksum=checksum,
                created_at=now_iso,
                updated_at=now_iso,
            )
            return incident, True, outbox_record
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def get_incident(self, tenant_id: str, incident_id: str) -> IncidentRecord | None:
        """Fetch an incident strictly scoped to ``tenant_id``."""
        row = self._conn.execute(
            f"SELECT * FROM {INCIDENTS_TABLE} WHERE id = ? AND tenant_id = ?",
            (incident_id, tenant_id),
        ).fetchone()
        return self._row_to_incident(row) if row is not None else None

    def list_incidents(
        self,
        tenant_id: str,
        *,
        limit: int = 100,
    ) -> list[IncidentRecord]:
        rows = self._conn.execute(
            f"""
            SELECT * FROM {INCIDENTS_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, limit)),
        ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    def enqueue_outbox(
        self,
        tenant_id: str,
        idempotency_key: str,
        event_type: str,
        payload: Mapping[str, Any],
    ) -> tuple[OutboxRecord, bool]:
        """Atomically enqueue an outbox event with idempotency deduplication."""
        payload_dict = dict(payload)
        payload_json = json.dumps(
            payload_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        checksum = compute_audit_checksum(payload_dict)
        now_iso = datetime.now(UTC).isoformat()

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                f"SELECT * FROM {OUTBOX_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                record = self._row_to_outbox(existing)
                self._conn.execute("COMMIT")
                if not verify_audit_checksum(payload_dict, record.audit_checksum):
                    raise IdempotencyConflictError(
                        "Outbox idempotency key already used with a different payload"
                    )
                return record, False

            outbox_id = f"out-{uuid.uuid4().hex}"
            self._conn.execute(
                f"""
                INSERT INTO {OUTBOX_TABLE} (
                    id, tenant_id, idempotency_key, event_type,
                    payload_json, audit_checksum, status, attempts,
                    last_error, created_at, updated_at, replayed_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, NULL, ?, ?, NULL)
                """,
                (
                    outbox_id,
                    tenant_id,
                    idempotency_key,
                    event_type,
                    payload_json,
                    checksum,
                    now_iso,
                    now_iso,
                ),
            )
            self._conn.execute("COMMIT")
            return (
                OutboxRecord(
                    id=outbox_id,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    event_type=event_type,
                    payload=payload_dict,
                    audit_checksum=checksum,
                    status="PENDING",
                    attempts=0,
                    last_error=None,
                    created_at=now_iso,
                    updated_at=now_iso,
                    replayed_at=None,
                ),
                True,
            )
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def list_pending_outbox(
        self,
        *,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[OutboxRecord]:
        if tenant_id is not None:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {OUTBOX_TABLE}
                WHERE status = 'PENDING' AND tenant_id = ?
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (tenant_id, max(1, limit)),
            ).fetchall()
        else:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {OUTBOX_TABLE}
                WHERE status = 'PENDING'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (max(1, limit),),
            ).fetchall()
        return [self._row_to_outbox(r) for r in rows]

    def get_outbox_by_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OutboxRecord | None:
        row = self._conn.execute(
            f"SELECT * FROM {OUTBOX_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        ).fetchone()
        return self._row_to_outbox(row) if row is not None else None

    def mark_outbox_replayed(self, outbox_id: str) -> bool:
        """Atomically mark PENDING -> REPLAYED; returns True only on first transition."""
        now_iso = datetime.now(UTC).isoformat()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cursor = self._conn.execute(
                f"""
                UPDATE {OUTBOX_TABLE}
                SET status = 'REPLAYED',
                    attempts = attempts + 1,
                    last_error = NULL,
                    updated_at = ?,
                    replayed_at = ?
                WHERE id = ? AND status = 'PENDING'
                """,
                (now_iso, now_iso, outbox_id),
            )
            changed = cursor.rowcount > 0
            if changed:
                row = self._conn.execute(
                    f"SELECT tenant_id, idempotency_key FROM {OUTBOX_TABLE} WHERE id = ?",
                    (outbox_id,),
                ).fetchone()
                if row is not None:
                    self._conn.execute(
                        f"""
                        UPDATE {INCIDENTS_TABLE}
                        SET status = 'REPLAYED', updated_at = ?
                        WHERE tenant_id = ? AND idempotency_key = ?
                        """,
                        (now_iso, str(row["tenant_id"]), str(row["idempotency_key"])),
                    )
            self._conn.execute("COMMIT")
            return changed
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def mark_outbox_attempt_failed(self, outbox_id: str, error_msg: str) -> None:
        now_iso = datetime.now(UTC).isoformat()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                f"""
                UPDATE {OUTBOX_TABLE}
                SET attempts = attempts + 1,
                    last_error = ?,
                    updated_at = ?
                WHERE id = ? AND status = 'PENDING'
                """,
                (error_msg[:500], now_iso, outbox_id),
            )
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def count_pending_outbox(self, tenant_id: str | None = None) -> int:
        if tenant_id is not None:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM {OUTBOX_TABLE} WHERE status = 'PENDING' AND tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        else:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM {OUTBOX_TABLE} WHERE status = 'PENDING'",
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0


class R22AuthzedRebacAdapter:
    """Thin adapter for R22 Authzed ReBAC & Tenant Isolation (R13-F09, OWN-19)."""

    __slots__ = (
        "_store",
        "_transport",
        "_config",
        "_fallback_policy",
        "_clock",
        "_sleep",
        "_rng",
        "_cache",
        "_rate_limiter",
        "_circuit_breaker",
        "_otel",
        "_replay_lock",
        "_tenant_events",
        "_subscribers",
    )

    def __init__(
        self,
        *,
        store: SQLiteRebacStore,
        transport: R22RebacTransport,
        config: R22AdapterConfig | None = None,
        fallback_policy: LocalRBACFallbackPolicy | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self._config = config or R22AdapterConfig()
        if self._config.feature_flags.enable_ssrf_guard:
            validate_upstream_endpoint(
                self._config.upstream_endpoint,
                allowed_hosts=self._config.allowed_hosts,
            )
        self._store = store
        self._transport = transport
        self._fallback_policy = fallback_policy or LocalRBACFallbackPolicy()
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._cache = ZedTokenReadCache(
            ttl_seconds=self._config.zedtoken_cache_ttl_seconds,
            max_entries=self._config.zedtoken_cache_max_entries,
            clock=self._clock,
        )
        self._rate_limiter = AdaptiveTokenBucketLimiter(
            self._config.rate_limit,
            clock=self._clock,
        )
        self._circuit_breaker = SlidingWindowCircuitBreaker(
            self._config.circuit_breaker,
            clock=self._clock,
        )
        self._otel = OTelRingBufferEmitter(
            max_events=self._config.otel_ring_buffer_size
        )
        self._replay_lock = asyncio.Lock()
        self._tenant_events: dict[str, deque[CloudEventEnvelope]] = {}
        self._subscribers: dict[str, set[asyncio.Queue[CloudEventEnvelope]]] = {}

    @property
    def config(self) -> R22AdapterConfig:
        return self._config

    @property
    def store(self) -> SQLiteRebacStore:
        return self._store

    @property
    def cache(self) -> ZedTokenReadCache:
        return self._cache

    @property
    def rate_limiter(self) -> AdaptiveTokenBucketLimiter:
        return self._rate_limiter

    @property
    def circuit_breaker(self) -> SlidingWindowCircuitBreaker:
        return self._circuit_breaker

    @property
    def otel(self) -> OTelRingBufferEmitter:
        return self._otel

    async def close(self) -> None:
        await self._transport.close()
        self._store.close()

    @staticmethod
    def _is_cross_tenant(
        caller_tenant_id: str,
        resource_tenant_id: str | None,
        resource_ids: Sequence[str],
    ) -> bool:
        if not caller_tenant_id or not caller_tenant_id.strip():
            return True
        if resource_tenant_id is not None and resource_tenant_id != caller_tenant_id:
            return True
        for rid in resource_ids:
            match = _TENANT_PREFIX_RE.match(rid)
            if match is not None and match.group(1) != caller_tenant_id:
                return True
        return False

    def _emit_span(
        self,
        name: str,
        *,
        status: str,
        start_time: float,
        correlation_id: str,
        attributes: Mapping[str, Any] | None = None,
    ) -> None:
        if not self._config.feature_flags.enable_otel_spans:
            return
        duration_ms = max(0.0, (self._clock() - start_time) * 1000.0)
        self._otel.emit(
            name,
            status=status,
            duration_ms=duration_ms,
            attributes=attributes,
            trace_id=correlation_id,
        )

    def _publish_cloudevent(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        subject: str,
        operation: str,
        status: str,
        degraded_fallback_used: bool,
        incident_id: str | None = None,
        idempotency_key: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        permission: str | None = None,
        subject_id: str | None = None,
        zed_token: str | None = None,
        cache_hit: bool = False,
        error_envelope: Own19ErrorEnvelope | None = None,
    ) -> CloudEventEnvelope:
        data_without_checksum: dict[str, Any] = {
            "incident_id": incident_id,
            "idempotency_key": idempotency_key,
            "operation": operation,
            "tenant_id": tenant_id,
            "status": status,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "permission": permission,
            "subject_id": subject_id,
            "zed_token": zed_token,
            "cache_hit": cache_hit,
            "degraded_fallback_used": degraded_fallback_used,
            "error_envelope": (
                error_envelope.to_dict() if error_envelope is not None else None
            ),
        }
        checksum = compute_audit_checksum(data_without_checksum)
        data_payload = {**data_without_checksum, "audit_checksum": checksum}

        event = CloudEventEnvelope(
            id=f"evt-{uuid.uuid4().hex}",
            source=ENDPOINT_PATH,
            type=CLOUD_EVENT_TYPE,
            time=datetime.now(UTC).isoformat(),
            subject=subject,
            tenantid=tenant_id,
            correlationid=correlation_id,
            data=data_payload,
        )
        history = self._tenant_events.get(tenant_id)
        if history is None:
            history = deque(maxlen=self._config.sse_max_buffer_per_tenant)
            self._tenant_events[tenant_id] = history
        history.append(event)

        if self._config.feature_flags.enable_sse_stream:
            for queue in list(self._subscribers.get(tenant_id, ())):
                try:
                    queue.put_nowait(event)
                except asyncio.QueueFull:
                    pass
        return event

    def recent_events(self, tenant_id: str) -> tuple[CloudEventEnvelope, ...]:
        """Return recent CloudEvents strictly for ``tenant_id``."""
        return tuple(self._tenant_events.get(tenant_id, ()))

    def subscribe_sse(self, tenant_id: str) -> asyncio.Queue[CloudEventEnvelope]:
        """Register a tenant-isolated SSE subscriber queue."""
        queue: asyncio.Queue[CloudEventEnvelope] = asyncio.Queue(
            maxsize=self._config.sse_max_buffer_per_tenant
        )
        self._subscribers.setdefault(tenant_id, set()).add(queue)
        return queue

    def unsubscribe_sse(
        self,
        tenant_id: str,
        queue: asyncio.Queue[CloudEventEnvelope],
    ) -> None:
        subs = self._subscribers.get(tenant_id)
        if subs is not None:
            subs.discard(queue)
            if not subs:
                self._subscribers.pop(tenant_id, None)

    def _enforce_rate_limit(self, tenant_id: str) -> None:
        if not self._config.feature_flags.enable_adaptive_rate_limiter:
            return
        decision = self._rate_limiter.allow(tenant_id)
        if not decision.allowed:
            raise RateLimitExceededError(decision)

    async def _call_upstream_with_resilience(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        call: Callable[[], Awaitable[Any]],
    ) -> Any:
        """Execute upstream call with sliding-window breaker + 3 jittered retries."""
        allow_call, should_probe = self._circuit_breaker.check_state()
        if not allow_call:
            if should_probe:
                healthy = await self._transport.healthz(correlation_id)
                if healthy:
                    self._circuit_breaker.on_probe_success()
                else:
                    self._circuit_breaker.on_probe_failure()
                    raise UpstreamTransportError(
                        "Circuit breaker OPEN; /healthz probe failed",
                        status_code=503,
                        retryable=True,
                    )
            else:
                raise UpstreamTransportError(
                    "Circuit breaker OPEN; fast-failing to degraded path",
                    status_code=503,
                    retryable=True,
                )

        last_exc: UpstreamTransportError | None = None
        max_attempts = 1 + max(0, self._config.max_retries)
        for attempt in range(max_attempts):
            try:
                result = await call()
                self._circuit_breaker.record_success()
                return result
            except UpstreamTransportError as exc:
                last_exc = exc
                if not exc.retryable:
                    raise
                self._rate_limiter.record_upstream_error(tenant_id)
                state = self._circuit_breaker.record_failure()
                if state == CircuitState.OPEN:
                    raise
                if attempt < max_attempts - 1:
                    base = self._config.retry_base_delay_seconds * (2**attempt)
                    capped = min(base, self._config.retry_max_delay_seconds)
                    jittered = self._rng.uniform(0.0, capped)
                    if jittered > 0.0:
                        await self._sleep(jittered)

        assert last_exc is not None
        raise last_exc

    async def check_permission(
        self,
        request: CheckPermissionRequest,
        *,
        correlation_id: str | None = None,
    ) -> CheckPermissionResult:
        """Check ReBAC permission with tenant isolation, 60s ZedToken cache & fallback."""
        start = self._clock()
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex}"

        if self._is_cross_tenant(
            request.tenant_id,
            request.resource_tenant_id,
            (request.resource_id,),
        ):
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self._emit_span(
                "r22.check_permission",
                status="DENIED_CROSS_TENANT",
                start_time=start,
                correlation_id=corr_id,
                attributes={"tenant_id": request.tenant_id, "cross_tenant": True},
            )
            self._publish_cloudevent(
                tenant_id=request.tenant_id or "unknown",
                correlation_id=corr_id,
                subject=f"{request.resource_type}/{request.resource_id}",
                operation="check_permission",
                status="DENIED",
                degraded_fallback_used=False,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                permission=request.permission,
                subject_id=request.subject_id,
            )
            return CheckPermissionResult(
                allowed=False,
                tenant_id=request.tenant_id,
                zed_token=None,
                cache_hit=False,
                degraded_fallback_used=False,
                denied_cross_tenant=True,
                correlation_id=corr_id,
                latency_ms=latency_ms,
            )

        self._enforce_rate_limit(request.tenant_id)
        write_op = (
            request.is_write
            if request.is_write is not None
            else is_write_permission(request.permission)
        )

        # 60s ZedToken read cache (reads only; writes never use cache)
        cache_key = ZedTokenReadCache.make_key(request)
        if not write_op and self._config.feature_flags.enable_zedtoken_cache:
            cached = self._cache.get(cache_key)
            if cached is not None:
                allowed, zed_token = cached
                latency_ms = max(0.0, (self._clock() - start) * 1000.0)
                self._emit_span(
                    "r22.check_permission",
                    status="CACHE_HIT",
                    start_time=start,
                    correlation_id=corr_id,
                    attributes={"tenant_id": request.tenant_id, "cache_hit": True},
                )
                self._publish_cloudevent(
                    tenant_id=request.tenant_id,
                    correlation_id=corr_id,
                    subject=f"{request.resource_type}/{request.resource_id}",
                    operation="check_permission",
                    status="ALLOWED" if allowed else "DENIED",
                    degraded_fallback_used=False,
                    resource_type=request.resource_type,
                    resource_id=request.resource_id,
                    permission=request.permission,
                    subject_id=request.subject_id,
                    zed_token=zed_token or None,
                    cache_hit=True,
                )
                return CheckPermissionResult(
                    allowed=allowed,
                    tenant_id=request.tenant_id,
                    zed_token=zed_token or None,
                    cache_hit=True,
                    degraded_fallback_used=False,
                    denied_cross_tenant=False,
                    correlation_id=corr_id,
                    latency_ms=latency_ms,
                )

        try:
            upstream = await self._call_upstream_with_resilience(
                tenant_id=request.tenant_id,
                correlation_id=corr_id,
                call=lambda: self._transport.check_permission(request, corr_id),
            )
            if not write_op and self._config.feature_flags.enable_zedtoken_cache:
                self._cache.put(cache_key, upstream.allowed, upstream.zed_token)

            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self._emit_span(
                "r22.check_permission",
                status="OK",
                start_time=start,
                correlation_id=corr_id,
                attributes={
                    "tenant_id": request.tenant_id,
                    "allowed": upstream.allowed,
                    "write": write_op,
                },
            )
            self._publish_cloudevent(
                tenant_id=request.tenant_id,
                correlation_id=corr_id,
                subject=f"{request.resource_type}/{request.resource_id}",
                operation="check_permission",
                status="ALLOWED" if upstream.allowed else "DENIED",
                degraded_fallback_used=False,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                permission=request.permission,
                subject_id=request.subject_id,
                zed_token=upstream.zed_token or None,
                cache_hit=False,
            )
            return CheckPermissionResult(
                allowed=upstream.allowed,
                tenant_id=request.tenant_id,
                zed_token=upstream.zed_token or None,
                cache_hit=False,
                degraded_fallback_used=False,
                denied_cross_tenant=False,
                correlation_id=corr_id,
                latency_ms=latency_ms,
            )
        except UpstreamTransportError as exc:
            # [SES-1] & [SES-2]: Fail-closed writes; deterministic local RBAC fallback for reads
            if write_op:
                fallback_allowed = False
                event_status = "FAILED_CLOSED"
            elif self._config.feature_flags.enable_local_rbac_fallback:
                fallback_allowed = self._fallback_policy.evaluate_read(request)
                event_status = "DEGRADED"
            else:
                fallback_allowed = False
                event_status = "FAILED_CLOSED"

            envelope = Own19ErrorEnvelope(
                code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                retryable=exc.retryable,
                degraded_fallback_used=True,
                correlation_id=corr_id,
                details={
                    "upstream_status": exc.status_code,
                    "circuit_state": self._circuit_breaker.state.value,
                    "write_operation": write_op,
                    "reason": str(exc),
                },
            )
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self._emit_span(
                "r22.check_permission",
                status=event_status,
                start_time=start,
                correlation_id=corr_id,
                attributes={
                    "tenant_id": request.tenant_id,
                    "degraded_fallback_used": True,
                    "allowed": fallback_allowed,
                    "write": write_op,
                },
            )
            self._publish_cloudevent(
                tenant_id=request.tenant_id,
                correlation_id=corr_id,
                subject=f"{request.resource_type}/{request.resource_id}",
                operation="check_permission",
                status=event_status,
                degraded_fallback_used=True,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                permission=request.permission,
                subject_id=request.subject_id,
                error_envelope=envelope,
            )
            return CheckPermissionResult(
                allowed=fallback_allowed,
                tenant_id=request.tenant_id,
                zed_token=None,
                cache_hit=False,
                degraded_fallback_used=True,
                denied_cross_tenant=False,
                correlation_id=corr_id,
                latency_ms=latency_ms,
                error_envelope=envelope,
            )

    async def write_relationships(
        self,
        request: WriteRelationshipsRequest,
        *,
        correlation_id: str | None = None,
    ) -> WriteRelationshipsResult:
        """Write ReBAC relationships with fail-closed semantics and transactional outbox."""
        start = self._clock()
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex}"

        resource_ids = tuple(m.resource_id for m in request.mutations)
        if self._is_cross_tenant(
            request.tenant_id,
            request.resource_tenant_id,
            resource_ids,
        ):
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self._emit_span(
                "r22.write_relationships",
                status="DENIED_CROSS_TENANT",
                start_time=start,
                correlation_id=corr_id,
                attributes={"tenant_id": request.tenant_id, "cross_tenant": True},
            )
            return WriteRelationshipsResult(
                written=False,
                status="DENIED",
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                zed_token=None,
                outbox_id=None,
                degraded_fallback_used=False,
                denied_cross_tenant=True,
                correlation_id=corr_id,
                latency_ms=latency_ms,
            )

        self._enforce_rate_limit(request.tenant_id)

        try:
            upstream = await self._call_upstream_with_resilience(
                tenant_id=request.tenant_id,
                correlation_id=corr_id,
                call=lambda: self._transport.write_relationships(request, corr_id),
            )
            for mutation in request.mutations:
                self._cache.invalidate_resource(
                    request.tenant_id,
                    mutation.resource_type,
                    mutation.resource_id,
                )
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self._emit_span(
                "r22.write_relationships",
                status="COMMITTED",
                start_time=start,
                correlation_id=corr_id,
                attributes={
                    "tenant_id": request.tenant_id,
                    "applied_count": upstream.applied_count,
                },
            )
            self._publish_cloudevent(
                tenant_id=request.tenant_id,
                correlation_id=corr_id,
                subject=f"relationships/{request.idempotency_key}",
                operation="write_relationships",
                status="COMMITTED",
                degraded_fallback_used=False,
                idempotency_key=request.idempotency_key,
                zed_token=upstream.written_at_token or None,
            )
            return WriteRelationshipsResult(
                written=True,
                status="COMMITTED",
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                zed_token=upstream.written_at_token or None,
                outbox_id=None,
                degraded_fallback_used=False,
                denied_cross_tenant=False,
                correlation_id=corr_id,
                latency_ms=latency_ms,
            )
        except UpstreamTransportError as exc:
            outbox_id: str | None = None
            status = "FAILED_CLOSED"
            if (
                request.enqueue_on_outage
                and self._config.feature_flags.enable_transactional_outbox
            ):
                outbox_payload = {
                    "tenant_id": request.tenant_id,
                    "idempotency_key": request.idempotency_key,
                    "mutations": [m.to_dict() for m in request.mutations],
                }
                outbox_record, _ = self._store.enqueue_outbox(
                    tenant_id=request.tenant_id,
                    idempotency_key=request.idempotency_key,
                    event_type=CLOUD_EVENT_TYPE,
                    payload=outbox_payload,
                )
                outbox_id = outbox_record.id
                status = "PENDING_OUTBOX"

            envelope = Own19ErrorEnvelope(
                code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                retryable=exc.retryable,
                degraded_fallback_used=True,
                correlation_id=corr_id,
                details={
                    "upstream_status": exc.status_code,
                    "circuit_state": self._circuit_breaker.state.value,
                    "outbox_id": outbox_id,
                    "reason": str(exc),
                },
            )
            latency_ms = max(0.0, (self._clock() - start) * 1000.0)
            self._emit_span(
                "r22.write_relationships",
                status=status,
                start_time=start,
                correlation_id=corr_id,
                attributes={
                    "tenant_id": request.tenant_id,
                    "outbox_id": outbox_id or "",
                },
            )
            self._publish_cloudevent(
                tenant_id=request.tenant_id,
                correlation_id=corr_id,
                subject=f"relationships/{request.idempotency_key}",
                operation="outbox_enqueued" if outbox_id else "write_relationships",
                status=status,
                degraded_fallback_used=True,
                idempotency_key=request.idempotency_key,
                error_envelope=envelope,
            )
            return WriteRelationshipsResult(
                written=False,
                status=status,
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                zed_token=None,
                outbox_id=outbox_id,
                degraded_fallback_used=True,
                denied_cross_tenant=False,
                correlation_id=corr_id,
                latency_ms=latency_ms,
                error_envelope=envelope,
            )

    def record_incident(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: Mapping[str, Any],
        enqueue_outbox: bool = False,
        correlation_id: str | None = None,
    ) -> tuple[IncidentRecord, bool]:
        """Record a tenant-isolated reliability incident with idempotency semantics."""
        start = self._clock()
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex}"
        self._enforce_rate_limit(tenant_id)

        record, created, _ = self._store.record_incident(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            payload=payload,
            status="PENDING_OUTBOX" if enqueue_outbox else "RECORDED",
            enqueue_outbox=enqueue_outbox and self._config.feature_flags.enable_transactional_outbox,
        )
        self._emit_span(
            "r22.record_incident",
            status="CREATED" if created else "IDEMPOTENT_REPLAY",
            start_time=start,
            correlation_id=corr_id,
            attributes={"tenant_id": tenant_id, "incident_id": record.id},
        )
        self._publish_cloudevent(
            tenant_id=tenant_id,
            correlation_id=corr_id,
            subject=f"incidents/{record.id}",
            operation="incident_recorded",
            status=record.status,
            degraded_fallback_used=False,
            incident_id=record.id,
            idempotency_key=idempotency_key,
        )
        return record, created

    def get_incident(self, tenant_id: str, incident_id: str) -> IncidentRecord | None:
        """Return incident only if owned by ``tenant_id`` (else None -> 404)."""
        return self._store.get_incident(tenant_id, incident_id)

    def list_incidents(self, tenant_id: str, *, limit: int = 100) -> list[IncidentRecord]:
        return self._store.list_incidents(tenant_id, limit=limit)

    async def replay_outbox(
        self,
        *,
        tenant_id: str | None = None,
        batch_size: int = 100,
        correlation_id: str | None = None,
    ) -> OutboxReplaySummary:
        """Replay pending transactional outbox events with zero duplicates."""
        start = self._clock()
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex}"

        async with self._replay_lock:
            pending = self._store.list_pending_outbox(
                tenant_id=tenant_id,
                limit=batch_size,
            )
            attempted = 0
            replayed = 0
            deduplicated = 0
            failed = 0

            for record in pending:
                attempted += 1
                raw_mutations = record.payload.get("mutations", ())
                mutations = tuple(
                    RelationshipMutation(
                        operation=str(m.get("operation", "TOUCH")),
                        resource_type=str(m.get("resource_type", "incident")),
                        resource_id=str(m.get("resource_id", record.id)),
                        relation=str(m.get("relation", "recorded")),
                        subject_id=str(m.get("subject_id", f"tenant:{record.tenant_id}")),
                    )
                    for m in raw_mutations
                )
                if not mutations:
                    mutations = (
                        RelationshipMutation(
                            operation="TOUCH",
                            resource_type="incident",
                            resource_id=record.id,
                            relation="recorded",
                            subject_id=f"tenant:{record.tenant_id}",
                        ),
                    )

                write_req = WriteRelationshipsRequest(
                    tenant_id=record.tenant_id,
                    idempotency_key=record.idempotency_key,
                    mutations=mutations,
                    enqueue_on_outage=False,
                )
                try:
                    await self._call_upstream_with_resilience(
                        tenant_id=record.tenant_id,
                        correlation_id=corr_id,
                        call=lambda req=write_req: self._transport.write_relationships(
                            req, corr_id
                        ),
                    )
                    transitioned = self._store.mark_outbox_replayed(record.id)
                    if transitioned:
                        replayed += 1
                        for m in mutations:
                            self._cache.invalidate_resource(
                                record.tenant_id,
                                m.resource_type,
                                m.resource_id,
                            )
                        self._publish_cloudevent(
                            tenant_id=record.tenant_id,
                            correlation_id=corr_id,
                            subject=f"outbox/{record.id}",
                            operation="outbox_replayed",
                            status="REPLAYED",
                            degraded_fallback_used=False,
                            idempotency_key=record.idempotency_key,
                        )
                    else:
                        deduplicated += 1
                except UpstreamTransportError as exc:
                    failed += 1
                    self._store.mark_outbox_attempt_failed(record.id, str(exc))

            remaining = self._store.count_pending_outbox(tenant_id=tenant_id)
            self._emit_span(
                "r22.outbox_replay",
                status="OK" if failed == 0 else "PARTIAL",
                start_time=start,
                correlation_id=corr_id,
                attributes={
                    "attempted": attempted,
                    "replayed": replayed,
                    "failed": failed,
                    "remaining": remaining,
                },
            )
            return OutboxReplaySummary(
                attempted=attempted,
                replayed=replayed,
                deduplicated=deduplicated,
                failed=failed,
                remaining=remaining,
            )

    def health_snapshot(self) -> dict[str, Any]:
        return {
            "service": "supervideodownloader",
            "feature": "R13-F09",
            "owner": OWNER_ID,
            "contract": CONTRACT_NAME,
            "endpoint": ENDPOINT_PATH,
            "circuit_state": self._circuit_breaker.state.value,
            "circuit_failures_in_window": self._circuit_breaker.failure_count,
            "cache_entries": self._cache.size(),
            "pending_outbox": self._store.count_pending_outbox(),
            "otel_buffered_spans": self._otel.count,
            "otel_dropped_spans": self._otel.dropped_count,
            "feature_flags": self._config.feature_flags.to_dict(),
        }


def _extract_tenant_id(request: web.Request, body: Mapping[str, Any] | None = None) -> str:
    header_tenant = request.headers.get("X-Tenant-Id", "").strip()
    if header_tenant:
        return header_tenant
    if body and isinstance(body.get("tenant_id"), str):
        return str(body["tenant_id"]).strip()
    return ""


async def _parse_json_body(request: web.Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except (json.JSONDecodeError, ValueError) as exc:
        raise web.HTTPBadRequest(
            text=json.dumps({"code": "INVALID_JSON", "message": str(exc)}),
            content_type="application/json",
        ) from exc
    if not isinstance(data, dict):
        raise web.HTTPBadRequest(
            text=json.dumps({"code": "INVALID_JSON", "message": "Body must be a JSON object"}),
            content_type="application/json",
        )
    return data


async def _handle_create_incident(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    body = await _parse_json_body(request)
    tenant_id = _extract_tenant_id(request, body)
    if not tenant_id:
        return web.json_response(
            {"code": "MISSING_TENANT_ID", "message": "X-Tenant-Id header is required"},
            status=400,
        )
    idempotency_key = (
        request.headers.get("Idempotency-Key", "").strip()
        or str(body.get("idempotency_key", "")).strip()
    )
    if not idempotency_key:
        return web.json_response(
            {"code": "MISSING_IDEMPOTENCY_KEY", "message": "Idempotency-Key is required"},
            status=400,
        )

    payload = body.get("payload", body)
    if not isinstance(payload, Mapping):
        return web.json_response(
            {"code": "INVALID_PAYLOAD", "message": "payload must be an object"},
            status=400,
        )
    enqueue_outbox = bool(body.get("enqueue_outbox", False))
    corr_id = request.headers.get("X-Correlation-Id")

    try:
        record, created = adapter.record_incident(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            payload=payload,
            enqueue_outbox=enqueue_outbox,
            correlation_id=corr_id,
        )
    except IdempotencyConflictError as exc:
        return web.json_response(
            {"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
            status=409,
        )
    except RateLimitExceededError as exc:
        return web.json_response(
            {
                "code": "RATE_LIMIT_EXCEEDED",
                "retry_after_seconds": round(exc.decision.retry_after_seconds, 3),
                "current_refill_rate": round(exc.decision.current_refill_rate, 3),
            },
            status=429,
            headers={"Retry-After": str(max(1, int(exc.decision.retry_after_seconds)))},
        )

    return web.json_response(record.to_dict(), status=201 if created else 200)


async def _handle_list_incidents(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    tenant_id = _extract_tenant_id(request)
    if not tenant_id:
        return web.json_response(
            {"code": "MISSING_TENANT_ID", "message": "X-Tenant-Id header is required"},
            status=400,
        )
    limit = int(request.query.get("limit", "100"))
    records = adapter.list_incidents(tenant_id, limit=limit)
    return web.json_response(
        {"tenant_id": tenant_id, "items": [r.to_dict() for r in records]},
        status=200,
    )


async def _handle_get_incident(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    tenant_id = _extract_tenant_id(request)
    if not tenant_id:
        return web.json_response(
            {"code": "MISSING_TENANT_ID", "message": "X-Tenant-Id header is required"},
            status=400,
        )
    incident_id = request.match_info["incident_id"]
    record = adapter.get_incident(tenant_id, incident_id)
    if record is None:
        # Identical 404 for both non-existent and cross-tenant resources (no existence leak)
        return web.json_response(
            {"code": "RESOURCE_NOT_FOUND", "message": "Resource not found"},
            status=404,
        )
    return web.json_response(record.to_dict(), status=200)


async def _handle_check_permission(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    body = await _parse_json_body(request)
    tenant_id = _extract_tenant_id(request, body)
    if not tenant_id:
        return web.json_response(
            {"code": "MISSING_TENANT_ID", "message": "X-Tenant-Id header is required"},
            status=400,
        )
    raw_roles = body.get("subject_roles", ())
    roles = tuple(str(r) for r in raw_roles) if isinstance(raw_roles, list) else ()
    check_req = CheckPermissionRequest(
        tenant_id=tenant_id,
        subject_id=str(body.get("subject_id", "")),
        permission=str(body.get("permission", "")),
        resource_type=str(body.get("resource_type", "")),
        resource_id=str(body.get("resource_id", "")),
        resource_tenant_id=(
            str(body["resource_tenant_id"])
            if body.get("resource_tenant_id") is not None
            else None
        ),
        zed_token=str(body["zed_token"]) if body.get("zed_token") is not None else None,
        subject_roles=roles,
        is_write=bool(body["is_write"]) if "is_write" in body else None,
    )
    try:
        result = await adapter.check_permission(
            check_req,
            correlation_id=request.headers.get("X-Correlation-Id"),
        )
    except RateLimitExceededError as exc:
        return web.json_response(
            {
                "code": "RATE_LIMIT_EXCEEDED",
                "retry_after_seconds": round(exc.decision.retry_after_seconds, 3),
                "current_refill_rate": round(exc.decision.current_refill_rate, 3),
            },
            status=429,
            headers={"Retry-After": str(max(1, int(exc.decision.retry_after_seconds)))},
        )

    if result.denied_cross_tenant:
        return web.json_response(
            {"code": "RESOURCE_NOT_FOUND", "message": "Resource not found"},
            status=404,
        )
    return web.json_response(result.to_dict(), status=200)


async def _handle_write_relationships(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    body = await _parse_json_body(request)
    tenant_id = _extract_tenant_id(request, body)
    if not tenant_id:
        return web.json_response(
            {"code": "MISSING_TENANT_ID", "message": "X-Tenant-Id header is required"},
            status=400,
        )
    idempotency_key = (
        request.headers.get("Idempotency-Key", "").strip()
        or str(body.get("idempotency_key", "")).strip()
    )
    if not idempotency_key:
        return web.json_response(
            {"code": "MISSING_IDEMPOTENCY_KEY", "message": "Idempotency-Key is required"},
            status=400,
        )

    raw_mutations = body.get("mutations", [])
    if not isinstance(raw_mutations, list) or not raw_mutations:
        return web.json_response(
            {"code": "INVALID_MUTATIONS", "message": "mutations must be a non-empty list"},
            status=400,
        )
    mutations = tuple(
        RelationshipMutation(
            operation=str(m.get("operation", "TOUCH")),
            resource_type=str(m.get("resource_type", "")),
            resource_id=str(m.get("resource_id", "")),
            relation=str(m.get("relation", "")),
            subject_id=str(m.get("subject_id", "")),
        )
        for m in raw_mutations
    )
    write_req = WriteRelationshipsRequest(
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        mutations=mutations,
        resource_tenant_id=(
            str(body["resource_tenant_id"])
            if body.get("resource_tenant_id") is not None
            else None
        ),
        enqueue_on_outage=bool(body.get("enqueue_on_outage", True)),
    )
    try:
        result = await adapter.write_relationships(
            write_req,
            correlation_id=request.headers.get("X-Correlation-Id"),
        )
    except RateLimitExceededError as exc:
        return web.json_response(
            {
                "code": "RATE_LIMIT_EXCEEDED",
                "retry_after_seconds": round(exc.decision.retry_after_seconds, 3),
                "current_refill_rate": round(exc.decision.current_refill_rate, 3),
            },
            status=429,
            headers={"Retry-After": str(max(1, int(exc.decision.retry_after_seconds)))},
        )

    if result.denied_cross_tenant:
        return web.json_response(
            {"code": "RESOURCE_NOT_FOUND", "message": "Resource not found"},
            status=404,
        )
    status_code = 200 if result.written else 503
    return web.json_response(result.to_dict(), status=status_code)


async def _handle_outbox_replay(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    tenant_id = request.headers.get("X-Tenant-Id", "").strip() or None
    batch_size = int(request.query.get("batch_size", "100"))
    summary = await adapter.replay_outbox(
        tenant_id=tenant_id,
        batch_size=batch_size,
        correlation_id=request.headers.get("X-Correlation-Id"),
    )
    return web.json_response(summary.to_dict(), status=200)


async def _handle_healthz(request: web.Request) -> web.Response:
    adapter = request.app[_ADAPTER_APP_KEY]
    return web.json_response(adapter.health_snapshot(), status=200)


async def _handle_sse_events(request: web.Request) -> web.StreamResponse:
    adapter = request.app[_ADAPTER_APP_KEY]
    tenant_id = _extract_tenant_id(request)
    if not tenant_id:
        return web.json_response(
            {"code": "MISSING_TENANT_ID", "message": "X-Tenant-Id header is required"},
            status=400,
        )

    max_events = int(request.query.get("max_events", "10"))
    replay_recent = request.query.get("replay_recent", "1") != "0"
    wait_timeout = float(request.query.get("timeout", "0.25"))

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Tenant-Id": tenant_id,
        },
    )
    await response.prepare(request)

    sent = 0
    queue = adapter.subscribe_sse(tenant_id)
    try:
        if replay_recent:
            for event in adapter.recent_events(tenant_id):
                payload = json.dumps(event.to_dict(), separators=(",", ":"))
                frame = f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n"
                await response.write(frame.encode("utf-8"))
                sent += 1
                if sent >= max_events:
                    return response

        while sent < max_events:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=wait_timeout)
            except TimeoutError:
                break
            payload = json.dumps(event.to_dict(), separators=(",", ":"))
            frame = f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n"
            await response.write(frame.encode("utf-8"))
            sent += 1
    finally:
        adapter.unsubscribe_sse(tenant_id, queue)
        await response.write_eof()

    return response


def register_r22_rebac_routes(
    app: web.Application,
    adapter: R22AuthzedRebacAdapter,
) -> None:
    """Register all R13-F09 REST, gRPC-style, healthz, and SSE routes."""
    app[_ADAPTER_APP_KEY] = adapter
    app.router.add_post(ENDPOINT_PATH, _handle_create_incident)
    app.router.add_get(ENDPOINT_PATH, _handle_list_incidents)
    app.router.add_get(f"{ENDPOINT_PATH}/healthz", _handle_healthz)
    app.router.add_get(f"{ENDPOINT_PATH}/events", _handle_sse_events)
    app.router.add_post(f"{ENDPOINT_PATH}/check-permission", _handle_check_permission)
    app.router.add_post(f"{ENDPOINT_PATH}/write-relationships", _handle_write_relationships)
    app.router.add_post(f"{ENDPOINT_PATH}/outbox/replay", _handle_outbox_replay)
    app.router.add_get(f"{ENDPOINT_PATH}/{{incident_id}}", _handle_get_incident)


def build_r22_rebac_app(
    adapter: R22AuthzedRebacAdapter,
    *,
    close_adapter_on_cleanup: bool = False,
) -> web.Application:
    """Create a configured aiohttp Application for R13-F09."""
    app = web.Application()
    register_r22_rebac_routes(app, adapter)
    if close_adapter_on_cleanup:
        async def _cleanup(application: web.Application) -> None:
            await application[_ADAPTER_APP_KEY].close()

        app.on_cleanup.append(_cleanup)
    return app
