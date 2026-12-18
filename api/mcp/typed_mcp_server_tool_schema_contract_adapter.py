"""Feature R13-F12: Typed MCP Server & Tool-Schema Contract (THIN-ADAPTER).

Owner: R38 | Contract: OWN-20 (contracts.mcp.gateway.v1) | Deps: R22, R38 [SES-5]
CloudEvent: com.aether.r13.typed_mcp_server_tool_schema_contract.v1
Endpoint: /api/v2/supervideodownloader/typed-mcp-server-tool-schema-contract
SQLite Entity: supervideodownloader_mcp_tool_invocations_f12
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import random
import re
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from aiohttp import ClientError, ClientSession, ClientTimeout, web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F12"
OWNER_ID = "R38"
CONTRACT_ID = "OWN-20"
CONTRACT_NAMESPACE = "contracts.mcp.gateway.v1"
CLOUDEVENT_TYPE = "com.aether.r13.typed_mcp_server_tool_schema_contract.v1"
ENDPOINT_BASE = "/api/v2/supervideodownloader/typed-mcp-server-tool-schema-contract"
SQLITE_TABLE = "supervideodownloader_mcp_tool_invocations_f12"
PROVIDER_UNAVAILABLE_CODE = "OWN20_PROVIDER_UNAVAILABLE"

POLICY_PROXY_SLA_MS = 8.0
FALLBACK_SLA_MS = 500.0
ZED_TOKEN_CACHE_TTL_SECONDS = 60.0
OTEL_RING_BUFFER_CAPACITY = 1000

STATUS_PENDING_APPROVAL = "PENDING_APPROVAL"
STATUS_APPROVED = "APPROVED"
STATUS_REJECTED = "REJECTED"
STATUS_EXECUTED = "EXECUTED"
STATUS_DEGRADED_FALLBACK = "DEGRADED_FALLBACK"
STATUS_FAILED = "FAILED"

_GENESIS_CHECKSUM = "0" * 64
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
        "100.100.100.200",
    }
)
_BLOCKED_HOSTNAME_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


# ---------------------------------------------------------------------------
# Exceptions (explicitly separate from ValueError to avoid accidental catching)
# ---------------------------------------------------------------------------


class MCPAdapterError(Exception):
    """Base exception for the R13-F12 MCP adapter."""

    def __init__(self, message: str, *, status_code: int = 400, code: str = "MCP_ADAPTER_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class SSRFValidationError(MCPAdapterError):
    """Raised when an upstream MCP gateway URL fails SSRF validation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=400, code="SSRF_BLOCKED")


class SchemaValidationError(MCPAdapterError):
    """Raised when tool arguments fail strict JSON-Schema validation."""

    def __init__(self, violations: list[str] | tuple[str, ...]) -> None:
        self.violations = tuple(violations)
        summary = "; ".join(self.violations) if self.violations else "Schema validation failed"
        super().__init__(summary, status_code=422, code="SCHEMA_VALIDATION_FAILED")


class CapabilityTokenError(MCPAdapterError):
    """Raised when an R22 capability token is missing, invalid, expired, or unauthorized."""

    def __init__(self, message: str, *, status_code: int = 403) -> None:
        super().__init__(message, status_code=status_code, code="CAPABILITY_TOKEN_REJECTED")


class ApprovalStateError(MCPAdapterError):
    """Raised when a HITL approval state transition or execution is invalid."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409, code="APPROVAL_STATE_CONFLICT")


class IdempotencyConflictError(MCPAdapterError):
    """Raised when an Idempotency-Key is reused with a different request payload."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409, code="IDEMPOTENCY_CONFLICT")


class NotFoundError(MCPAdapterError):
    """Raised when a tenant-scoped invocation or tool cannot be found."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=404, code="NOT_FOUND")


class ProviderUnavailableError(MCPAdapterError):
    """Raised when the upstream MCP gateway is unavailable and fallback is disabled."""

    def __init__(self, envelope: StructuredErrorEnvelope) -> None:
        self.error_envelope = envelope
        super().__init__(
            envelope.details.get("reason", "Upstream MCP provider unavailable"),
            status_code=503,
            code=envelope.code,
        )


# ---------------------------------------------------------------------------
# Frozen Domain Models (slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StaticFeatureFlags:
    """Static feature flags for R13-F12 [SES-3]."""

    enable_strict_schema_validation: bool = True
    enable_r22_capability_tokens: bool = True
    enable_hitl_approval: bool = True
    enable_ssrf_guard: bool = True
    enable_circuit_breaker: bool = True
    enable_offline_fallback: bool = True
    enable_otel_ring_buffer: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_strict_schema_validation": self.enable_strict_schema_validation,
            "enable_r22_capability_tokens": self.enable_r22_capability_tokens,
            "enable_hitl_approval": self.enable_hitl_approval,
            "enable_ssrf_guard": self.enable_ssrf_guard,
            "enable_circuit_breaker": self.enable_circuit_breaker,
            "enable_offline_fallback": self.enable_offline_fallback,
            "enable_otel_ring_buffer": self.enable_otel_ring_buffer,
        }


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    """Circuit breaker and retry parameters [SES-2]."""

    failure_threshold: int = 5
    recovery_timeout_seconds: float = 30.0
    max_retries: int = 3
    base_backoff_seconds: float = 0.02
    max_jitter_seconds: float = 0.015


@dataclass(frozen=True, slots=True)
class AdapterConfig:
    """Explicit dependency configuration for TypedMCPGatewayService."""

    db_path: str = ":memory:"
    hmac_secret: str = "r13-f12-own20-signing-key"
    upstream_gateway_url: str | None = None
    upstream_timeout_seconds: float = 2.0
    allowed_upstream_hosts: tuple[str, ...] = ()
    feature_flags: StaticFeatureFlags = field(default_factory=StaticFeatureFlags)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    zed_cache_ttl_seconds: float = ZED_TOKEN_CACHE_TTL_SECONDS


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Structured OWN-20 error envelope [SES-2]."""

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
class ToolSchemaDefinition:
    """Typed MCP tool schema registration."""

    name: str
    description: str
    input_schema: dict[str, Any]
    requires_approval: bool = False
    risk_level: str = "low"
    version: str = "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "requires_approval": self.requires_approval,
            "risk_level": self.risk_level,
            "version": self.version,
        }


@dataclass(frozen=True, slots=True)
class CapabilityClaims:
    """Verified R22 tenant-scoped capability token claims."""

    tenant_id: str
    principal: str
    allowed_tools: tuple[str, ...]
    exp: int
    zed_token: str
    issued_at: int = 0


@dataclass(frozen=True, slots=True)
class ApprovalAuditEntry:
    """Immutable HITL approval and execution audit entry."""

    actor: str
    action: str
    from_status: str
    to_status: str
    reason: str
    timestamp: str
    prev_checksum: str
    audit_checksum: str

    def to_dict(self) -> dict[str, str]:
        return {
            "actor": self.actor,
            "action": self.action,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "prev_checksum": self.prev_checksum,
            "audit_checksum": self.audit_checksum,
        }


@dataclass(frozen=True, slots=True)
class InvocationRecord:
    """Persisted SQLite row for supervideodownloader_mcp_tool_invocations_f12."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload: dict[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": self.payload,
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Non-blocking OTel span record stored in the 1000-event ring buffer."""

    trace_id: str
    span_id: str
    name: str
    tenant_id: str
    status: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "tenant_id": self.tenant_id,
            "status": self.status,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "duration_ms": round(self.duration_ms, 4),
            "attributes": dict(self.attributes),
        }


# ---------------------------------------------------------------------------
# Helpers: Canonical JSON, Audit Checksum Chain, CloudEvent, SSRF Guard
# ---------------------------------------------------------------------------


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def compute_audit_checksum(
    *,
    prev_checksum: str,
    invocation_id: str,
    tenant_id: str,
    status: str,
    payload: Mapping[str, Any],
    actor: str,
    timestamp: str,
) -> str:
    """Compute chained SHA-256 audit checksum normalized via app.checksum.parseChecksum."""
    body = _canonical_json(
        {
            "prev_checksum": prev_checksum,
            "invocation_id": invocation_id,
            "tenant_id": tenant_id,
            "status": status,
            "payload": dict(payload),
            "actor": actor,
            "timestamp": timestamp,
        }
    ).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    return parseChecksum(digest)


def build_cloudevent(
    *,
    record: InvocationRecord,
    correlation_id: str,
) -> dict[str, Any]:
    """Build an OWN-20 CloudEvent envelope for an invocation record."""
    payload = record.payload
    event_data: dict[str, Any] = {
        "invocation_id": record.id,
        "tenant_id": record.tenant_id,
        "tool_name": payload["tool_name"],
        "principal": payload["principal"],
        "status": record.status,
        "requires_approval": bool(payload["requires_approval"]),
        "arguments": payload["arguments"],
        "result": payload.get("result"),
        "degraded_fallback_used": bool(payload.get("degraded_fallback_used", False)),
        "policy_overhead_ms": float(payload.get("policy_overhead_ms", 0.0)),
        "zed_token": payload["zed_token"],
        "approval_actor": payload.get("approval_actor"),
        "approval_reason": payload.get("approval_reason"),
        "audit_checksum": record.audit_checksum,
        "audit_trail": payload.get("audit_trail", []),
        "error": payload.get("error"),
    }
    return {
        "specversion": "1.0",
        "id": f"evt-{uuid.uuid4().hex}",
        "source": ENDPOINT_BASE,
        "type": CLOUDEVENT_TYPE,
        "time": record.updated_at,
        "datacontenttype": "application/json",
        "subject": f"{record.tenant_id}/{record.id}",
        "tenant_id": record.tenant_id,
        "correlation_id": correlation_id,
        "audit_checksum": record.audit_checksum,
        "data": event_data,
    }


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def validate_upstream_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = (),
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Validate upstream MCP gateway URL against SSRF attacks [SES-1].

    Raises SSRFValidationError (never ValueError) on disallowed schemes, credentials,
    localhost/metadata hostnames, or non-public IP addresses.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream gateway URL must be a non-empty string")

    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")

    if not host:
        raise SSRFValidationError("Upstream gateway URL must contain a valid hostname")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Upstream gateway URL must not contain embedded credentials")

    normalized_allowlist = frozenset(h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip())
    is_explicitly_allowed = host in normalized_allowlist

    if scheme == "https":
        pass
    elif scheme == "http" and is_explicitly_allowed:
        pass
    else:
        raise SSRFValidationError(f"Disallowed URL scheme for upstream MCP gateway: {scheme!r}")

    if is_explicitly_allowed:
        return url.strip()

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_HOSTNAME_SUFFIXES):
        raise SSRFValidationError(f"Blocked internal or metadata hostname: {host}")

    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            raise SSRFValidationError(f"Blocked non-public IP address: {host}")
        return url.strip()

    if dns_resolver is not None:
        resolved_ips = dns_resolver(host)
        if not resolved_ips:
            raise SSRFValidationError(f"DNS resolution returned no addresses for host: {host}")
        for resolved in resolved_ips:
            resolved_addr = _parse_ip_literal(resolved)
            if resolved_addr is None or _is_blocked_ip(resolved_addr):
                raise SSRFValidationError(f"DNS resolved to blocked address {resolved!r} for host: {host}")

    return url.strip()


# ---------------------------------------------------------------------------
# Strict JSON-Schema Parameter Validator
# ---------------------------------------------------------------------------


class StrictJsonSchemaValidator:
    """Deterministic strict JSON-Schema parameter validator.

    Enforces: type, const, required, additionalProperties, enum, minimum, maximum,
    exclusiveMinimum, exclusiveMaximum, minLength, maxLength, pattern, items,
    minItems, maxItems, and nested properties.
    """

    def __init__(self) -> None:
        self._pattern_cache: dict[str, re.Pattern[str]] = {}

    def _compile_pattern(self, pattern: str) -> re.Pattern[str]:
        compiled = self._pattern_cache.get(pattern)
        if compiled is None:
            compiled = re.compile(pattern)
            self._pattern_cache[pattern] = compiled
        return compiled

    def validate(self, instance: Any, schema: Mapping[str, Any], *, path: str = "$") -> None:
        violations: list[str] = []
        self._validate_node(instance, schema, path, violations)
        if violations:
            raise SchemaValidationError(violations)

    @staticmethod
    def _matches_type(value: Any, expected_type: str) -> bool:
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
        if expected_type == "array":
            return isinstance(value, list)
        if expected_type == "object":
            return isinstance(value, dict)
        return False

    @staticmethod
    def _enum_contains(enum_values: list[Any], value: Any) -> bool:
        for candidate in enum_values:
            if type(candidate) is bool or type(value) is bool:
                if type(candidate) is type(value) and candidate == value:
                    return True
            elif candidate == value:
                return True
        return False

    def _validate_node(
        self,
        value: Any,
        schema: Mapping[str, Any],
        path: str,
        violations: list[str],
    ) -> None:
        if "type" in schema:
            expected = schema["type"]
            allowed_types = [expected] if isinstance(expected, str) else list(expected)
            if not any(self._matches_type(value, t) for t in allowed_types):
                violations.append(
                    f"{path}: expected type {'|'.join(allowed_types)}, got {type(value).__name__}"
                )
                return

        if "const" in schema:
            expected_const = schema["const"]
            if type(expected_const) is bool or type(value) is bool:
                matches_const = type(expected_const) is type(value) and value == expected_const
            else:
                matches_const = value == expected_const
            if not matches_const:
                violations.append(f"{path}: value {value!r} does not match const {expected_const!r}")

        if "enum" in schema:
            if not self._enum_contains(schema["enum"], value):
                violations.append(f"{path}: value {value!r} is not in enum {schema['enum']!r}")

        if isinstance(value, str):
            min_len = schema.get("minLength")
            if min_len is not None and len(value) < min_len:
                violations.append(f"{path}: length {len(value)} < minLength {min_len}")
            max_len = schema.get("maxLength")
            if max_len is not None and len(value) > max_len:
                violations.append(f"{path}: length {len(value)} > maxLength {max_len}")
            pattern = schema.get("pattern")
            if pattern is not None and self._compile_pattern(pattern).search(value) is None:
                violations.append(f"{path}: value {value!r} does not match pattern {pattern!r}")

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = schema.get("minimum")
            if minimum is not None and value < minimum:
                violations.append(f"{path}: value {value} < minimum {minimum}")
            maximum = schema.get("maximum")
            if maximum is not None and value > maximum:
                violations.append(f"{path}: value {value} > maximum {maximum}")
            excl_min = schema.get("exclusiveMinimum")
            if excl_min is not None and value <= excl_min:
                violations.append(f"{path}: value {value} <= exclusiveMinimum {excl_min}")
            excl_max = schema.get("exclusiveMaximum")
            if excl_max is not None and value >= excl_max:
                violations.append(f"{path}: value {value} >= exclusiveMaximum {excl_max}")

        if isinstance(value, list):
            min_items = schema.get("minItems")
            if min_items is not None and len(value) < min_items:
                violations.append(f"{path}: array length {len(value)} < minItems {min_items}")
            max_items = schema.get("maxItems")
            if max_items is not None and len(value) > max_items:
                violations.append(f"{path}: array length {len(value)} > maxItems {max_items}")
            item_schema = schema.get("items")
            if isinstance(item_schema, Mapping):
                for idx, item in enumerate(value):
                    self._validate_node(item, item_schema, f"{path}[{idx}]", violations)

        if isinstance(value, dict):
            properties = schema.get("properties", {})
            required = schema.get("required", [])
            for req_key in required:
                if req_key not in value:
                    violations.append(f"{path}.{req_key}: missing required property")

            additional = schema.get("additionalProperties", True)
            for key, prop_val in value.items():
                prop_path = f"{path}.{key}"
                if key in properties:
                    self._validate_node(prop_val, properties[key], prop_path, violations)
                elif additional is False:
                    violations.append(f"{prop_path}: additional property is not allowed")
                elif isinstance(additional, Mapping):
                    self._validate_node(prop_val, additional, prop_path, violations)


# ---------------------------------------------------------------------------
# R22 Capability Token Checker (HMAC-SHA256 + 60s ZedToken read cache + fail-closed writes)
# ---------------------------------------------------------------------------


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def mint_capability_token(
    *,
    secret: str,
    tenant_id: str,
    principal: str,
    allowed_tools: list[str] | tuple[str, ...],
    exp: int,
    zed_token: str,
    issued_at: int | None = None,
) -> str:
    """Mint an HMAC-SHA256 signed R22 tenant-scoped capability token."""
    payload = {
        "tenant_id": tenant_id,
        "principal": principal,
        "allowed_tools": list(allowed_tools),
        "exp": int(exp),
        "zed_token": zed_token,
        "iat": int(issued_at if issued_at is not None else time.time()),
    }
    encoded_payload = _b64url_encode(_canonical_json(payload).encode("utf-8"))
    signature = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{encoded_payload}.{signature}"


class R22CapabilityTokenVerifier:
    """Verifies HMAC-signed R22 capability tokens with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        hmac_secret: str,
        zed_cache_ttl_seconds: float = ZED_TOKEN_CACHE_TTL_SECONDS,
        wall_clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] = time.monotonic,
        zed_consistency_checker: Callable[[str, str], bool] | None = None,
    ) -> None:
        self._secret_bytes = hmac_secret.encode("utf-8")
        self._zed_cache_ttl = zed_cache_ttl_seconds
        self._wall_clock = wall_clock
        self._mono_clock = mono_clock
        self._revoked_zed_tokens: set[tuple[str, str]] = set()
        self._zed_checker = zed_consistency_checker or self._default_zed_check
        self._zed_read_cache: dict[tuple[str, str], tuple[bool, float]] = {}
        self._cache_hits = 0
        self._cache_misses = 0

    @property
    def cache_hits(self) -> int:
        return self._cache_hits

    @property
    def cache_misses(self) -> int:
        return self._cache_misses

    def _default_zed_check(self, tenant_id: str, zed_token: str) -> bool:
        return bool(zed_token) and (tenant_id, zed_token) not in self._revoked_zed_tokens

    def revoke_zed_token(self, tenant_id: str, zed_token: str) -> None:
        """Mark a ZedToken as revoked (writes immediately fail closed; cached reads expire per TTL)."""
        self._revoked_zed_tokens.add((tenant_id, zed_token))

    def clear_read_cache(self) -> None:
        self._zed_read_cache.clear()

    def verify(
        self,
        *,
        token: str | None,
        expected_tenant_id: str,
        tool_name: str | None = None,
        is_write: bool = False,
    ) -> CapabilityClaims:
        if not token or not isinstance(token, str):
            raise CapabilityTokenError("Missing R22 capability token", status_code=401)

        parts = token.strip().split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise CapabilityTokenError("Malformed R22 capability token", status_code=401)

        encoded_payload, provided_sig = parts
        expected_sig = hmac.new(
            self._secret_bytes,
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(provided_sig.lower(), expected_sig):
            raise CapabilityTokenError("Invalid R22 capability token signature", status_code=401)

        try:
            raw = _b64url_decode(encoded_payload)
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise CapabilityTokenError("Corrupted R22 capability token payload", status_code=401) from exc

        if not isinstance(data, dict):
            raise CapabilityTokenError("R22 capability token payload must be a JSON object", status_code=401)

        tenant_id = data.get("tenant_id")
        principal = data.get("principal")
        allowed_tools = data.get("allowed_tools")
        exp = data.get("exp")
        zed_token = data.get("zed_token")
        iat = data.get("iat", 0)

        if (
            not isinstance(tenant_id, str)
            or not tenant_id
            or not isinstance(principal, str)
            or not principal
            or not isinstance(allowed_tools, list)
            or not all(isinstance(t, str) and t for t in allowed_tools)
            or not isinstance(exp, int)
            or isinstance(exp, bool)
            or not isinstance(zed_token, str)
            or not zed_token
        ):
            raise CapabilityTokenError("R22 capability token missing required claims", status_code=401)

        now_epoch = int(self._wall_clock())
        if exp <= now_epoch:
            raise CapabilityTokenError("R22 capability token has expired", status_code=401)

        if tenant_id != expected_tenant_id:
            raise CapabilityTokenError("R22 capability token tenant mismatch", status_code=403)

        if tool_name is not None and "*" not in allowed_tools and tool_name not in allowed_tools:
            raise CapabilityTokenError(
                f"Principal {principal!r} is not authorized to invoke tool {tool_name!r}",
                status_code=403,
            )

        self._verify_zed_token(tenant_id=tenant_id, zed_token=zed_token, is_write=is_write)

        return CapabilityClaims(
            tenant_id=tenant_id,
            principal=principal,
            allowed_tools=tuple(allowed_tools),
            exp=exp,
            zed_token=zed_token,
            issued_at=int(iat) if isinstance(iat, int) and not isinstance(iat, bool) else 0,
        )

    def _verify_zed_token(self, *, tenant_id: str, zed_token: str, is_write: bool) -> None:
        cache_key = (tenant_id, zed_token)
        now_mono = self._mono_clock()

        if not is_write:
            cached = self._zed_read_cache.get(cache_key)
            if cached is not None:
                is_valid, expires_at = cached
                if now_mono < expires_at:
                    self._cache_hits += 1
                    if not is_valid:
                        raise CapabilityTokenError("ZedToken revoked (cached read)", status_code=403)
                    return

        self._cache_misses += 1
        try:
            consistent = bool(self._zed_checker(tenant_id, zed_token))
        except Exception as exc:
            if is_write:
                raise CapabilityTokenError(
                    "ZedToken consistency check unavailable (fail-closed write)",
                    status_code=403,
                ) from exc
            raise CapabilityTokenError("ZedToken consistency check failed", status_code=403) from exc

        if not is_write:
            self._zed_read_cache[cache_key] = (consistent, now_mono + self._zed_cache_ttl)

        if not consistent:
            mode = "fail-closed write" if is_write else "read"
            raise CapabilityTokenError(f"ZedToken consistency rejected ({mode})", status_code=403)


# ---------------------------------------------------------------------------
# Non-Blocking OTel Span Emitter (1000-event Ring Buffer) [SES-3]
# ---------------------------------------------------------------------------


class OTelRingBuffer:
    """Non-blocking bounded OTel span emitter backed by a 1000-event ring buffer."""

    def __init__(self, *, maxlen: int = OTEL_RING_BUFFER_CAPACITY, enabled: bool = True) -> None:
        self._buffer: deque[OTelSpan] = deque(maxlen=maxlen)
        self._maxlen = maxlen
        self._enabled = enabled

    @property
    def maxlen(self) -> int:
        return self._maxlen

    @property
    def count(self) -> int:
        return len(self._buffer)

    def emit(self, span: OTelSpan) -> None:
        if self._enabled:
            self._buffer.append(span)

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        tenant_id: str,
        trace_id: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        attrs: dict[str, Any] = dict(attributes or {})
        start_ns = time.time_ns()
        start_perf = time.perf_counter()
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.time_ns()
            duration_ms = (time.perf_counter() - start_perf) * 1000.0
            self.emit(
                OTelSpan(
                    trace_id=trace_id or uuid.uuid4().hex,
                    span_id=uuid.uuid4().hex[:16],
                    name=name,
                    tenant_id=tenant_id,
                    status=status,
                    start_time_ns=start_ns,
                    end_time_ns=end_ns,
                    duration_ms=duration_ms,
                    attributes=attrs,
                )
            )

    def snapshot(self) -> list[dict[str, Any]]:
        return [span.to_dict() for span in self._buffer]

    def clear(self) -> None:
        self._buffer.clear()


# ---------------------------------------------------------------------------
# Circuit Breaker [SES-2]
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Three-state circuit breaker (5 consecutive fails -> open for 30s)."""

    def __init__(
        self,
        config: CircuitBreakerConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._clock = clock
        self._state = "CLOSED"
        self._failure_count = 0
        self._opened_at: float | None = None
        self._total_trips = 0

    @property
    def state(self) -> str:
        if self._state == "OPEN" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._config.recovery_timeout_seconds:
                self._state = "HALF_OPEN"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    @property
    def total_trips(self) -> int:
        return self._total_trips

    def allow_request(self) -> bool:
        current = self.state
        return current in ("CLOSED", "HALF_OPEN")

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = "CLOSED"

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "HALF_OPEN" or self._failure_count >= self._config.failure_threshold:
            self._state = "OPEN"
            self._opened_at = self._clock()
            self._total_trips += 1

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "failure_count": self._failure_count,
            "failure_threshold": self._config.failure_threshold,
            "recovery_timeout_seconds": self._config.recovery_timeout_seconds,
            "total_trips": self._total_trips,
        }


# ---------------------------------------------------------------------------
# SQLite Repository (Tenant-Isolated, Idempotent, Audit-Chained)
# ---------------------------------------------------------------------------


class MCPInvocationRepository:
    """SQLite persistence for supervideodownloader_mcp_tool_invocations_f12."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise MCPAdapterError("Repository connection is closed", status_code=500, code="DB_CLOSED")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        conn.execute(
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
        conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> InvocationRecord:
        return InvocationRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> InvocationRecord | None:
        conn = self._require_conn()
        cur = conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, invocation_id: str) -> InvocationRecord | None:
        """Strictly tenant-scoped lookup to prevent cross-tenant IDOR."""
        conn = self._require_conn()
        cur = conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND id = ?",
            (tenant_id, invocation_id),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, *, limit: int = 100) -> list[InvocationRecord]:
        conn = self._require_conn()
        cur = conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit),
        )
        return [self._row_to_record(row) for row in cur.fetchall()]

    def insert(self, record: InvocationRecord) -> None:
        conn = self._require_conn()
        conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.tenant_id,
                record.idempotency_key,
                record.status,
                _canonical_json(record.payload),
                record.audit_checksum,
                record.created_at,
                record.updated_at,
            ),
        )
        conn.commit()

    def update(self, record: InvocationRecord) -> None:
        conn = self._require_conn()
        cur = conn.execute(
            f"""
            UPDATE {SQLITE_TABLE}
            SET status = ?, payload_json = ?, audit_checksum = ?, updated_at = ?
            WHERE tenant_id = ? AND id = ?
            """,
            (
                record.status,
                _canonical_json(record.payload),
                record.audit_checksum,
                record.updated_at,
                record.tenant_id,
                record.id,
            ),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise NotFoundError(f"Invocation {record.id!r} not found for tenant {record.tenant_id!r}")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


# ---------------------------------------------------------------------------
# Default SuperVideoDownloader Typed Tool Catalog & Offline Fallback Executor
# ---------------------------------------------------------------------------


def default_tool_registry() -> dict[str, ToolSchemaDefinition]:
    """Built-in typed MCP tools for supervideodownloader."""
    tools = (
        ToolSchemaDefinition(
            name="video.inspect_metadata",
            description="Inspect stream metadata and available formats for a remote media URL.",
            requires_approval=False,
            risk_level="low",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["url"],
                "properties": {
                    "url": {
                        "type": "string",
                        "minLength": 8,
                        "maxLength": 2048,
                        "pattern": r"^https://.+",
                    },
                    "include_streams": {"type": "boolean"},
                    "max_streams": {"type": "integer", "minimum": 1, "maximum": 50},
                },
            },
        ),
        ToolSchemaDefinition(
            name="download.enqueue",
            description="Enqueue a typed media download job with checksum verification.",
            requires_approval=False,
            risk_level="medium",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["url", "format"],
                "properties": {
                    "url": {
                        "type": "string",
                        "minLength": 8,
                        "maxLength": 2048,
                        "pattern": r"^https://.+",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["mp4", "mkv", "webm", "m4a", "mp3"],
                    },
                    "quality": {
                        "type": "string",
                        "enum": ["best", "2160p", "1080p", "720p", "480p", "audio"],
                    },
                    "checksum_algorithm": {
                        "type": "string",
                        "enum": ["md5", "sha1", "sha256", "sha512"],
                    },
                },
            },
        ),
        ToolSchemaDefinition(
            name="download.purge_tenant_cache",
            description="High-risk HITL tool to purge tenant download cache entries.",
            requires_approval=True,
            risk_level="high",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["scope", "reason"],
                "properties": {
                    "scope": {
                        "type": "string",
                        "enum": ["completed", "failed", "all"],
                    },
                    "older_than_hours": {"type": "integer", "minimum": 0, "maximum": 8760},
                    "reason": {"type": "string", "minLength": 5, "maxLength": 256},
                },
            },
        ),
        ToolSchemaDefinition(
            name="policy.rotate_gateway_key",
            description="Critical HITL tool to schedule MCP gateway signing key rotation.",
            requires_approval=True,
            risk_level="critical",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["key_id"],
                "properties": {
                    "key_id": {
                        "type": "string",
                        "minLength": 4,
                        "maxLength": 64,
                        "pattern": r"^[a-zA-Z0-9_-]+$",
                    },
                    "grace_period_seconds": {"type": "integer", "minimum": 60, "maximum": 86400},
                },
            },
        ),
    )
    return {tool.name: tool for tool in tools}


def execute_deterministic_local_tool(
    *,
    tenant_id: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    offline_fallback: bool = False,
) -> dict[str, Any]:
    """Deterministic local tool executor (also serves as <500ms offline fallback)."""
    arg_digest = parseChecksum(
        hashlib.sha256(_canonical_json({"tenant_id": tenant_id, "tool": tool_name, "args": dict(arguments)}).encode("utf-8")).hexdigest()
    )
    mode = "offline_fallback" if offline_fallback else "local_adapter"
    if tool_name == "video.inspect_metadata":
        return {
            "execution_mode": mode,
            "url": arguments["url"],
            "stream_count": min(int(arguments.get("max_streams", 4)), 4),
            "include_streams": bool(arguments.get("include_streams", True)),
            "metadata_digest": arg_digest[:16],
        }
    if tool_name == "download.enqueue":
        return {
            "execution_mode": mode,
            "job_id": f"dl-{arg_digest[:12]}",
            "url": arguments["url"],
            "format": arguments["format"],
            "quality": arguments.get("quality", "best"),
            "checksum_algorithm": arguments.get("checksum_algorithm", "sha256"),
            "queued": True,
        }
    if tool_name == "download.purge_tenant_cache":
        return {
            "execution_mode": mode,
            "tenant_id": tenant_id,
            "scope": arguments["scope"],
            "older_than_hours": int(arguments.get("older_than_hours", 0)),
            "purged": True,
            "receipt_digest": arg_digest[:16],
        }
    if tool_name == "policy.rotate_gateway_key":
        return {
            "execution_mode": mode,
            "key_id": arguments["key_id"],
            "grace_period_seconds": int(arguments.get("grace_period_seconds", 300)),
            "rotation_scheduled": True,
            "receipt_digest": arg_digest[:16],
        }
    return {
        "execution_mode": mode,
        "tool_name": tool_name,
        "accepted": True,
        "result_digest": arg_digest[:16],
    }


# ---------------------------------------------------------------------------
# Typed MCP Gateway Service (Core THIN-ADAPTER)
# ---------------------------------------------------------------------------


UpstreamTransport = Callable[[str, dict[str, Any], dict[str, str]], Awaitable[tuple[int, dict[str, Any]]]]


class TypedMCPGatewayService:
    """Thin-adapter service for R13-F12 Typed MCP Server & Tool-Schema Contract."""

    def __init__(
        self,
        config: AdapterConfig,
        *,
        repository: MCPInvocationRepository | None = None,
        validator: StrictJsonSchemaValidator | None = None,
        token_verifier: R22CapabilityTokenVerifier | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel_buffer: OTelRingBuffer | None = None,
        tools: Mapping[str, ToolSchemaDefinition] | None = None,
        upstream_transport: UpstreamTransport | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self._config = config
        self._flags = config.feature_flags
        self._repo = repository if repository is not None else MCPInvocationRepository(config.db_path)
        self._validator = validator if validator is not None else StrictJsonSchemaValidator()
        self._token_verifier = (
            token_verifier
            if token_verifier is not None
            else R22CapabilityTokenVerifier(
                hmac_secret=config.hmac_secret,
                zed_cache_ttl_seconds=config.zed_cache_ttl_seconds,
            )
        )
        self._breaker = circuit_breaker if circuit_breaker is not None else CircuitBreaker(config.circuit_breaker)
        self._otel = (
            otel_buffer
            if otel_buffer is not None
            else OTelRingBuffer(enabled=config.feature_flags.enable_otel_ring_buffer)
        )
        self._tools: dict[str, ToolSchemaDefinition] = dict(tools) if tools is not None else default_tool_registry()
        self._upstream_transport = upstream_transport
        self._dns_resolver = dns_resolver
        self._sleep_fn = sleep_fn
        self._rng = rng if rng is not None else random.Random(42)
        self._http_session: ClientSession | None = None

    @property
    def config(self) -> AdapterConfig:
        return self._config

    @property
    def token_verifier(self) -> R22CapabilityTokenVerifier:
        return self._token_verifier

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._breaker

    @property
    def otel_buffer(self) -> OTelRingBuffer:
        return self._otel

    @property
    def repository(self) -> MCPInvocationRepository:
        return self._repo

    def register_tool(self, tool: ToolSchemaDefinition) -> None:
        self._tools[tool.name] = tool

    def get_tool(self, tool_name: str) -> ToolSchemaDefinition:
        tool = self._tools.get(tool_name)
        if tool is None:
            raise NotFoundError(f"Unknown MCP tool: {tool_name!r}")
        return tool

    def list_tools(
        self,
        *,
        tenant_id: str,
        capability_token: str | None,
        correlation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        corr = correlation_id or uuid.uuid4().hex
        with self._otel.start_span("mcp.tools.list", tenant_id=tenant_id, trace_id=corr) as attrs:
            claims = self._verify_capability(
                token=capability_token,
                tenant_id=tenant_id,
                tool_name=None,
                is_write=False,
            )
            allowed = set(claims.allowed_tools)
            allow_all = "*" in allowed
            visible = [
                tool.to_dict()
                for tool in self._tools.values()
                if allow_all or tool.name in allowed
            ]
            attrs["tool_count"] = len(visible)
            return visible

    def _verify_capability(
        self,
        *,
        token: str | None,
        tenant_id: str,
        tool_name: str | None,
        is_write: bool,
    ) -> CapabilityClaims:
        if not self._flags.enable_r22_capability_tokens:
            return CapabilityClaims(
                tenant_id=tenant_id,
                principal="anonymous-local",
                allowed_tools=("*",),
                exp=int(time.time()) + 3600,
                zed_token="local-bypass",
            )
        return self._token_verifier.verify(
            token=token,
            expected_tenant_id=tenant_id,
            tool_name=tool_name,
            is_write=is_write,
        )

    @staticmethod
    def _request_fingerprint(tool_name: str, arguments: Mapping[str, Any]) -> str:
        return parseChecksum(
            hashlib.sha256(_canonical_json({"tool_name": tool_name, "arguments": dict(arguments)}).encode("utf-8")).hexdigest()
        )

    async def invoke_tool(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        capability_token: str | None,
        tool_name: str,
        arguments: dict[str, Any],
        correlation_id: str | None = None,
        upstream_url_override: str | None = None,
    ) -> tuple[InvocationRecord, int, dict[str, Any]]:
        """Invoke a typed MCP tool with policy checks, idempotency, HITL gate, and fallback.

        Returns (record, http_status_code, cloudevent).
        """
        corr = correlation_id or uuid.uuid4().hex
        if not tenant_id or not tenant_id.strip():
            raise MCPAdapterError("X-Tenant-Id header is required", status_code=400, code="MISSING_TENANT")
        if not idempotency_key or not idempotency_key.strip():
            raise MCPAdapterError("Idempotency-Key header is required", status_code=400, code="MISSING_IDEMPOTENCY_KEY")

        with self._otel.start_span(
            "mcp.tool.invoke",
            tenant_id=tenant_id,
            trace_id=corr,
            attributes={"tool.name": tool_name},
        ) as attrs:
            # --- Policy proxy overhead measurement (< 8ms SLA) ---
            policy_start = time.perf_counter()
            tool = self.get_tool(tool_name)
            claims = self._verify_capability(
                token=capability_token,
                tenant_id=tenant_id,
                tool_name=tool.name,
                is_write=True,
            )
            if self._flags.enable_strict_schema_validation:
                self._validator.validate(arguments, tool.input_schema)
            policy_overhead_ms = round((time.perf_counter() - policy_start) * 1000.0, 4)
            attrs["policy.overhead_ms"] = policy_overhead_ms

            fingerprint = self._request_fingerprint(tool.name, arguments)
            existing = self._repo.get_by_idempotency_key(tenant_id, idempotency_key)
            if existing is not None:
                existing_fp = existing.payload.get("request_fingerprint")
                if existing_fp != fingerprint:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key {idempotency_key!r} already used with a different payload"
                    )
                attrs["idempotency.replayed"] = True
                return existing, 200, build_cloudevent(record=existing, correlation_id=corr)

            invocation_id = f"inv-{uuid.uuid4().hex[:16]}"
            now_iso = _utc_now_iso()

            # High-risk HITL approval gate
            if self._flags.enable_hitl_approval and tool.requires_approval:
                initial_payload: dict[str, Any] = {
                    "tool_name": tool.name,
                    "principal": claims.principal,
                    "requires_approval": True,
                    "arguments": dict(arguments),
                    "result": None,
                    "degraded_fallback_used": False,
                    "policy_overhead_ms": policy_overhead_ms,
                    "zed_token": claims.zed_token,
                    "approval_actor": None,
                    "approval_reason": None,
                    "request_fingerprint": fingerprint,
                    "error": None,
                    "audit_trail": [],
                }
                checksum = compute_audit_checksum(
                    prev_checksum=_GENESIS_CHECKSUM,
                    invocation_id=invocation_id,
                    tenant_id=tenant_id,
                    status=STATUS_PENDING_APPROVAL,
                    payload=initial_payload,
                    actor=claims.principal,
                    timestamp=now_iso,
                )
                audit_entry = ApprovalAuditEntry(
                    actor=claims.principal,
                    action="REQUEST_APPROVAL",
                    from_status="NEW",
                    to_status=STATUS_PENDING_APPROVAL,
                    reason=f"High-risk tool {tool.name} requires HITL approval",
                    timestamp=now_iso,
                    prev_checksum=_GENESIS_CHECKSUM,
                    audit_checksum=checksum,
                )
                initial_payload["audit_trail"] = [audit_entry.to_dict()]
                record = InvocationRecord(
                    id=invocation_id,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    status=STATUS_PENDING_APPROVAL,
                    payload=initial_payload,
                    audit_checksum=checksum,
                    created_at=now_iso,
                    updated_at=now_iso,
                )
                self._repo.insert(record)
                attrs["invocation.status"] = STATUS_PENDING_APPROVAL
                return record, 201, build_cloudevent(record=record, correlation_id=corr)

            # Standard immediate execution (upstream with fallback or local adapter)
            exec_status, result_data, degraded_used, error_envelope = await self._execute_with_resilience(
                tenant_id=tenant_id,
                tool_name=tool.name,
                arguments=arguments,
                correlation_id=corr,
                upstream_url_override=upstream_url_override,
            )
            payload: dict[str, Any] = {
                "tool_name": tool.name,
                "principal": claims.principal,
                "requires_approval": False,
                "arguments": dict(arguments),
                "result": result_data,
                "degraded_fallback_used": degraded_used,
                "policy_overhead_ms": policy_overhead_ms,
                "zed_token": claims.zed_token,
                "approval_actor": None,
                "approval_reason": None,
                "request_fingerprint": fingerprint,
                "error": error_envelope.to_dict() if error_envelope is not None else None,
                "audit_trail": [],
            }
            checksum = compute_audit_checksum(
                prev_checksum=_GENESIS_CHECKSUM,
                invocation_id=invocation_id,
                tenant_id=tenant_id,
                status=exec_status,
                payload=payload,
                actor=claims.principal,
                timestamp=now_iso,
            )
            audit_entry = ApprovalAuditEntry(
                actor=claims.principal,
                action="EXECUTE",
                from_status="NEW",
                to_status=exec_status,
                reason="Direct tool execution",
                timestamp=now_iso,
                prev_checksum=_GENESIS_CHECKSUM,
                audit_checksum=checksum,
            )
            payload["audit_trail"] = [audit_entry.to_dict()]
            record = InvocationRecord(
                id=invocation_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=exec_status,
                payload=payload,
                audit_checksum=checksum,
                created_at=now_iso,
                updated_at=now_iso,
            )
            self._repo.insert(record)
            attrs["invocation.status"] = exec_status
            attrs["degraded_fallback_used"] = degraded_used
            return record, 201, build_cloudevent(record=record, correlation_id=corr)

    def get_invocation(
        self,
        *,
        tenant_id: str,
        invocation_id: str,
        capability_token: str | None,
        correlation_id: str | None = None,
    ) -> tuple[InvocationRecord, dict[str, Any]]:
        """Retrieve a tenant-scoped invocation record (404 on cross-tenant IDOR)."""
        corr = correlation_id or uuid.uuid4().hex
        with self._otel.start_span("mcp.invocation.get", tenant_id=tenant_id, trace_id=corr):
            self._verify_capability(
                token=capability_token,
                tenant_id=tenant_id,
                tool_name=None,
                is_write=False,
            )
            record = self._repo.get_by_id(tenant_id, invocation_id)
            if record is None:
                raise NotFoundError(f"Invocation {invocation_id!r} not found")
            return record, build_cloudevent(record=record, correlation_id=corr)

    def approve_invocation(
        self,
        *,
        tenant_id: str,
        invocation_id: str,
        capability_token: str | None,
        actor: str,
        reason: str = "Approved by human reviewer",
        correlation_id: str | None = None,
    ) -> tuple[InvocationRecord, dict[str, Any]]:
        """Transition HITL invocation PENDING_APPROVAL -> APPROVED with chained audit checksum."""
        corr = correlation_id or uuid.uuid4().hex
        if not actor or not actor.strip():
            raise MCPAdapterError("Approval actor is required", status_code=400, code="MISSING_ACTOR")

        with self._otel.start_span("mcp.hitl.approve", tenant_id=tenant_id, trace_id=corr):
            self._verify_capability(
                token=capability_token,
                tenant_id=tenant_id,
                tool_name=None,
                is_write=True,
            )
            record = self._repo.get_by_id(tenant_id, invocation_id)
            if record is None:
                raise NotFoundError(f"Invocation {invocation_id!r} not found")
            if record.status != STATUS_PENDING_APPROVAL:
                raise ApprovalStateError(
                    f"Cannot approve invocation in state {record.status!r}; expected {STATUS_PENDING_APPROVAL!r}"
                )

            now_iso = _utc_now_iso()
            updated_payload = dict(record.payload)
            updated_payload["approval_actor"] = actor.strip()
            updated_payload["approval_reason"] = reason
            prev_checksum = record.audit_checksum
            next_checksum = compute_audit_checksum(
                prev_checksum=prev_checksum,
                invocation_id=record.id,
                tenant_id=tenant_id,
                status=STATUS_APPROVED,
                payload=updated_payload,
                actor=actor.strip(),
                timestamp=now_iso,
            )
            trail = list(updated_payload.get("audit_trail", []))
            trail.append(
                ApprovalAuditEntry(
                    actor=actor.strip(),
                    action="APPROVE",
                    from_status=record.status,
                    to_status=STATUS_APPROVED,
                    reason=reason,
                    timestamp=now_iso,
                    prev_checksum=prev_checksum,
                    audit_checksum=next_checksum,
                ).to_dict()
            )
            updated_payload["audit_trail"] = trail
            updated_record = InvocationRecord(
                id=record.id,
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=STATUS_APPROVED,
                payload=updated_payload,
                audit_checksum=next_checksum,
                created_at=record.created_at,
                updated_at=now_iso,
            )
            self._repo.update(updated_record)
            return updated_record, build_cloudevent(record=updated_record, correlation_id=corr)

    def reject_invocation(
        self,
        *,
        tenant_id: str,
        invocation_id: str,
        capability_token: str | None,
        actor: str,
        reason: str = "Rejected by human reviewer",
        correlation_id: str | None = None,
    ) -> tuple[InvocationRecord, dict[str, Any]]:
        """Transition HITL invocation PENDING_APPROVAL -> REJECTED with chained audit checksum."""
        corr = correlation_id or uuid.uuid4().hex
        if not actor or not actor.strip():
            raise MCPAdapterError("Rejection actor is required", status_code=400, code="MISSING_ACTOR")

        with self._otel.start_span("mcp.hitl.reject", tenant_id=tenant_id, trace_id=corr):
            self._verify_capability(
                token=capability_token,
                tenant_id=tenant_id,
                tool_name=None,
                is_write=True,
            )
            record = self._repo.get_by_id(tenant_id, invocation_id)
            if record is None:
                raise NotFoundError(f"Invocation {invocation_id!r} not found")
            if record.status != STATUS_PENDING_APPROVAL:
                raise ApprovalStateError(
                    f"Cannot reject invocation in state {record.status!r}; expected {STATUS_PENDING_APPROVAL!r}"
                )

            now_iso = _utc_now_iso()
            updated_payload = dict(record.payload)
            updated_payload["approval_actor"] = actor.strip()
            updated_payload["approval_reason"] = reason
            prev_checksum = record.audit_checksum
            next_checksum = compute_audit_checksum(
                prev_checksum=prev_checksum,
                invocation_id=record.id,
                tenant_id=tenant_id,
                status=STATUS_REJECTED,
                payload=updated_payload,
                actor=actor.strip(),
                timestamp=now_iso,
            )
            trail = list(updated_payload.get("audit_trail", []))
            trail.append(
                ApprovalAuditEntry(
                    actor=actor.strip(),
                    action="REJECT",
                    from_status=record.status,
                    to_status=STATUS_REJECTED,
                    reason=reason,
                    timestamp=now_iso,
                    prev_checksum=prev_checksum,
                    audit_checksum=next_checksum,
                ).to_dict()
            )
            updated_payload["audit_trail"] = trail
            updated_record = InvocationRecord(
                id=record.id,
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=STATUS_REJECTED,
                payload=updated_payload,
                audit_checksum=next_checksum,
                created_at=record.created_at,
                updated_at=now_iso,
            )
            self._repo.update(updated_record)
            return updated_record, build_cloudevent(record=updated_record, correlation_id=corr)

    async def execute_approved_invocation(
        self,
        *,
        tenant_id: str,
        invocation_id: str,
        capability_token: str | None,
        correlation_id: str | None = None,
        upstream_url_override: str | None = None,
    ) -> tuple[InvocationRecord, dict[str, Any]]:
        """Execute an APPROVED HITL invocation (APPROVED -> EXECUTED / DEGRADED_FALLBACK)."""
        corr = correlation_id or uuid.uuid4().hex
        with self._otel.start_span("mcp.hitl.execute", tenant_id=tenant_id, trace_id=corr):
            record = self._repo.get_by_id(tenant_id, invocation_id)
            if record is None:
                # Verify token first so unauthenticated callers cannot probe IDs
                self._verify_capability(
                    token=capability_token,
                    tenant_id=tenant_id,
                    tool_name=None,
                    is_write=True,
                )
                raise NotFoundError(f"Invocation {invocation_id!r} not found")

            tool_name = str(record.payload["tool_name"])
            claims = self._verify_capability(
                token=capability_token,
                tenant_id=tenant_id,
                tool_name=tool_name,
                is_write=True,
            )
            if record.status != STATUS_APPROVED:
                raise ApprovalStateError(
                    f"Cannot execute invocation in state {record.status!r}; approval is required"
                )

            exec_status, result_data, degraded_used, error_envelope = await self._execute_with_resilience(
                tenant_id=tenant_id,
                tool_name=tool_name,
                arguments=record.payload["arguments"],
                correlation_id=corr,
                upstream_url_override=upstream_url_override,
            )
            now_iso = _utc_now_iso()
            updated_payload = dict(record.payload)
            updated_payload["result"] = result_data
            updated_payload["degraded_fallback_used"] = degraded_used
            updated_payload["error"] = error_envelope.to_dict() if error_envelope is not None else None

            prev_checksum = record.audit_checksum
            next_checksum = compute_audit_checksum(
                prev_checksum=prev_checksum,
                invocation_id=record.id,
                tenant_id=tenant_id,
                status=exec_status,
                payload=updated_payload,
                actor=claims.principal,
                timestamp=now_iso,
            )
            trail = list(updated_payload.get("audit_trail", []))
            trail.append(
                ApprovalAuditEntry(
                    actor=claims.principal,
                    action="EXECUTE_APPROVED",
                    from_status=record.status,
                    to_status=exec_status,
                    reason="Executed after HITL approval",
                    timestamp=now_iso,
                    prev_checksum=prev_checksum,
                    audit_checksum=next_checksum,
                ).to_dict()
            )
            updated_payload["audit_trail"] = trail
            updated_record = InvocationRecord(
                id=record.id,
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=exec_status,
                payload=updated_payload,
                audit_checksum=next_checksum,
                created_at=record.created_at,
                updated_at=now_iso,
            )
            self._repo.update(updated_record)
            return updated_record, build_cloudevent(record=updated_record, correlation_id=corr)

    async def _execute_with_resilience(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        correlation_id: str,
        upstream_url_override: str | None = None,
    ) -> tuple[str, dict[str, Any], bool, StructuredErrorEnvelope | None]:
        """Execute via SSRF-guarded upstream gateway with retries + circuit breaker, or local fallback."""
        target_url = upstream_url_override if upstream_url_override is not None else self._config.upstream_gateway_url
        if not target_url:
            result = execute_deterministic_local_tool(
                tenant_id=tenant_id,
                tool_name=tool_name,
                arguments=arguments,
                offline_fallback=False,
            )
            return STATUS_EXECUTED, result, False, None

        if self._flags.enable_ssrf_guard:
            target_url = validate_upstream_url(
                target_url,
                allowed_hosts=self._config.allowed_upstream_hosts,
                dns_resolver=self._dns_resolver,
            )

        if self._flags.enable_circuit_breaker and not self._breaker.allow_request():
            return self._handle_provider_unavailable(
                tenant_id=tenant_id,
                tool_name=tool_name,
                arguments=arguments,
                correlation_id=correlation_id,
                reason="Circuit breaker is OPEN for upstream MCP gateway",
                attempts=0,
                last_status=503,
            )

        cb_cfg = self._config.circuit_breaker
        max_attempts = 1 + max(0, cb_cfg.max_retries)
        last_reason = "Upstream MCP gateway call failed"
        last_status: int | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                status_code, body = await self._call_upstream(
                    url=target_url,
                    payload={
                        "tenant_id": tenant_id,
                        "tool_name": tool_name,
                        "arguments": dict(arguments),
                        "correlation_id": correlation_id,
                    },
                    headers={
                        "Content-Type": "application/json",
                        "X-Tenant-Id": tenant_id,
                        "X-Correlation-Id": correlation_id,
                    },
                )
                last_status = status_code
                if 200 <= status_code < 300:
                    if self._flags.enable_circuit_breaker:
                        self._breaker.record_success()
                    return STATUS_EXECUTED, body, False, None

                last_reason = f"Upstream MCP gateway returned HTTP {status_code}"
                if status_code not in _RETRYABLE_STATUS_CODES:
                    if self._flags.enable_circuit_breaker:
                        self._breaker.record_failure()
                    break
            except (ClientError, TimeoutError, OSError) as exc:
                last_reason = f"Upstream MCP gateway transport error: {type(exc).__name__}: {exc}"

            if attempt < max_attempts:
                backoff = cb_cfg.base_backoff_seconds * (2 ** (attempt - 1))
                jitter = self._rng.uniform(0.0, cb_cfg.max_jitter_seconds)
                await self._sleep_fn(backoff + jitter)

        if self._flags.enable_circuit_breaker:
            self._breaker.record_failure()

        return self._handle_provider_unavailable(
            tenant_id=tenant_id,
            tool_name=tool_name,
            arguments=arguments,
            correlation_id=correlation_id,
            reason=last_reason,
            attempts=max_attempts,
            last_status=last_status,
        )

    def _handle_provider_unavailable(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        correlation_id: str,
        reason: str,
        attempts: int,
        last_status: int | None,
    ) -> tuple[str, dict[str, Any], bool, StructuredErrorEnvelope]:
        details: dict[str, Any] = {
            "reason": reason,
            "attempts": attempts,
            "circuit_state": self._breaker.state,
            "tool_name": tool_name,
        }
        if last_status is not None:
            details["upstream_status"] = last_status

        if self._flags.enable_offline_fallback:
            fb_start = time.perf_counter()
            fallback_result = execute_deterministic_local_tool(
                tenant_id=tenant_id,
                tool_name=tool_name,
                arguments=arguments,
                offline_fallback=True,
            )
            details["fallback_duration_ms"] = round((time.perf_counter() - fb_start) * 1000.0, 4)
            envelope = StructuredErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=correlation_id,
                details=details,
            )
            return STATUS_DEGRADED_FALLBACK, fallback_result, True, envelope

        envelope = StructuredErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )
        raise ProviderUnavailableError(envelope)

    async def _call_upstream(
        self,
        *,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> tuple[int, dict[str, Any]]:
        if self._upstream_transport is not None:
            return await self._upstream_transport(url, payload, headers)

        if self._http_session is None or self._http_session.closed:
            timeout = ClientTimeout(total=self._config.upstream_timeout_seconds)
            self._http_session = ClientSession(timeout=timeout)

        async with self._http_session.post(url, json=payload, headers=headers) as resp:
            try:
                body = await resp.json()
            except Exception:
                body = {"raw": await resp.text()}
            return resp.status, body if isinstance(body, dict) else {"value": body}

    async def handle_jsonrpc(
        self,
        *,
        tenant_id: str,
        capability_token: str | None,
        idempotency_key: str | None,
        correlation_id: str,
        request_body: dict[str, Any],
    ) -> dict[str, Any]:
        """Handle JSON-RPC 2.0 MCP tool listing, invocation, approval, and status calls."""
        req_id = request_body.get("id")
        if request_body.get("jsonrpc") != "2.0" or not isinstance(request_body.get("method"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
            }

        method = request_body["method"]
        params = request_body.get("params") or {}
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "JSON-RPC params must be an object"},
            }

        try:
            if method == "tools/list":
                tools = self.list_tools(
                    tenant_id=tenant_id,
                    capability_token=capability_token,
                    correlation_id=correlation_id,
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

            if method == "tools/call":
                tool_name = params.get("name")
                arguments = params.get("arguments", {})
                if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "tools/call requires string 'name' and object 'arguments'"},
                    }
                idem = idempotency_key or str(params.get("idempotency_key") or f"rpc-{uuid.uuid4().hex}")
                record, http_status, event = await self.invoke_tool(
                    tenant_id=tenant_id,
                    idempotency_key=idem,
                    capability_token=capability_token,
                    tool_name=tool_name,
                    arguments=arguments,
                    correlation_id=correlation_id,
                    upstream_url_override=params.get("upstream_gateway_url"),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"http_status": http_status, "invocation": record.to_dict(), "event": event},
                }

            if method == "tools/approve":
                record, event = self.approve_invocation(
                    tenant_id=tenant_id,
                    invocation_id=str(params.get("invocation_id", "")),
                    capability_token=capability_token,
                    actor=str(params.get("actor", "")),
                    reason=str(params.get("reason", "Approved via JSON-RPC")),
                    correlation_id=correlation_id,
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"invocation": record.to_dict(), "event": event}}

            if method == "tools/reject":
                record, event = self.reject_invocation(
                    tenant_id=tenant_id,
                    invocation_id=str(params.get("invocation_id", "")),
                    capability_token=capability_token,
                    actor=str(params.get("actor", "")),
                    reason=str(params.get("reason", "Rejected via JSON-RPC")),
                    correlation_id=correlation_id,
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"invocation": record.to_dict(), "event": event}}

            if method == "tools/execute":
                record, event = await self.execute_approved_invocation(
                    tenant_id=tenant_id,
                    invocation_id=str(params.get("invocation_id", "")),
                    capability_token=capability_token,
                    correlation_id=correlation_id,
                    upstream_url_override=params.get("upstream_gateway_url"),
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"invocation": record.to_dict(), "event": event}}

            if method == "tools/status":
                record, event = self.get_invocation(
                    tenant_id=tenant_id,
                    invocation_id=str(params.get("invocation_id", "")),
                    capability_token=capability_token,
                    correlation_id=correlation_id,
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"invocation": record.to_dict(), "event": event}}

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except SchemaValidationError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": exc.message, "data": {"violations": list(exc.violations)}},
            }
        except CapabilityTokenError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32001, "message": exc.message, "data": {"code": exc.code}},
            }
        except NotFoundError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32004, "message": exc.message, "data": {"code": exc.code}},
            }
        except (ApprovalStateError, IdempotencyConflictError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32009, "message": exc.message, "data": {"code": exc.code}},
            }
        except ProviderUnavailableError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32053, "message": exc.message, "data": exc.error_envelope.to_dict()},
            }
        except MCPAdapterError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": exc.message, "data": {"code": exc.code}},
            }

    async def close(self) -> None:
        """Close SQLite connection and any open aiohttp ClientSession cleanly."""
        if self._http_session is not None and not self._http_session.closed:
            await self._http_session.close()
        self._http_session = None
        self._repo.close()


# ---------------------------------------------------------------------------
# aiohttp Web Application (REST + SSE + JSON-RPC 2.0) using web.AppKey
# ---------------------------------------------------------------------------


MCP_SERVICE_KEY: web.AppKey[TypedMCPGatewayService] = web.AppKey("mcp_service", TypedMCPGatewayService)


def _error_response(exc: MCPAdapterError, correlation_id: str) -> web.Response:
    if isinstance(exc, ProviderUnavailableError):
        return web.json_response(exc.error_envelope.to_dict(), status=exc.status_code)
    body: dict[str, Any] = {
        "code": exc.code,
        "message": exc.message,
        "correlation_id": correlation_id,
    }
    if isinstance(exc, SchemaValidationError):
        body["violations"] = list(exc.violations)
    return web.json_response(body, status=exc.status_code)


def _extract_headers(request: web.Request) -> tuple[str, str | None, str | None, str]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    token = request.headers.get("X-Capability-Token")
    idem_key = request.headers.get("Idempotency-Key")
    corr_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    return tenant_id, token, idem_key, corr_id


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract": CONTRACT_ID,
            "namespace": CONTRACT_NAMESPACE,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "feature_flags": service.config.feature_flags.to_dict(),
            "circuit_breaker": service.circuit_breaker.snapshot(),
        }
    )


async def _handle_telemetry(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    return web.json_response(
        {
            "otel_spans_count": service.otel_buffer.count,
            "otel_ring_capacity": service.otel_buffer.maxlen,
            "spans": service.otel_buffer.snapshot(),
            "circuit_breaker": service.circuit_breaker.snapshot(),
        }
    )


async def _handle_list_tools(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, _, corr_id = _extract_headers(request)
    try:
        tools = service.list_tools(
            tenant_id=tenant_id,
            capability_token=token,
            correlation_id=corr_id,
        )
        return web.json_response({"tools": tools, "correlation_id": corr_id})
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)


async def _handle_create_invocation(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, idem_key, corr_id = _extract_headers(request)
    try:
        body = await request.json()
    except Exception:
        return web.json_response(
            {"code": "INVALID_JSON", "message": "Request body must be valid JSON", "correlation_id": corr_id},
            status=400,
        )

    if not isinstance(body, dict) or not isinstance(body.get("tool_name"), str) or not isinstance(body.get("arguments", {}), dict):
        return web.json_response(
            {
                "code": "INVALID_REQUEST",
                "message": "Body requires string 'tool_name' and object 'arguments'",
                "correlation_id": corr_id,
            },
            status=400,
        )

    try:
        record, status_code, event = await service.invoke_tool(
            tenant_id=tenant_id,
            idempotency_key=idem_key or "",
            capability_token=token,
            tool_name=body["tool_name"],
            arguments=body.get("arguments", {}),
            correlation_id=corr_id,
            upstream_url_override=body.get("upstream_gateway_url"),
        )
        return web.json_response(
            {"invocation": record.to_dict(), "event": event, "correlation_id": corr_id},
            status=status_code,
        )
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)


async def _handle_get_invocation(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, _, corr_id = _extract_headers(request)
    invocation_id = request.match_info["invocation_id"]
    try:
        record, event = service.get_invocation(
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            capability_token=token,
            correlation_id=corr_id,
        )
        return web.json_response({"invocation": record.to_dict(), "event": event, "correlation_id": corr_id})
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)


async def _handle_approve_invocation(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, _, corr_id = _extract_headers(request)
    invocation_id = request.match_info["invocation_id"]
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    try:
        record, event = service.approve_invocation(
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            capability_token=token,
            actor=str(body.get("actor", "")),
            reason=str(body.get("reason", "Approved by human reviewer")),
            correlation_id=corr_id,
        )
        return web.json_response({"invocation": record.to_dict(), "event": event, "correlation_id": corr_id})
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)


async def _handle_reject_invocation(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, _, corr_id = _extract_headers(request)
    invocation_id = request.match_info["invocation_id"]
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    try:
        record, event = service.reject_invocation(
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            capability_token=token,
            actor=str(body.get("actor", "")),
            reason=str(body.get("reason", "Rejected by human reviewer")),
            correlation_id=corr_id,
        )
        return web.json_response({"invocation": record.to_dict(), "event": event, "correlation_id": corr_id})
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)


async def _handle_execute_invocation(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, _, corr_id = _extract_headers(request)
    invocation_id = request.match_info["invocation_id"]
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    try:
        record, event = await service.execute_approved_invocation(
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            capability_token=token,
            correlation_id=corr_id,
            upstream_url_override=body.get("upstream_gateway_url"),
        )
        return web.json_response({"invocation": record.to_dict(), "event": event, "correlation_id": corr_id})
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)


async def _handle_sse_events(request: web.Request) -> web.StreamResponse:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, _, corr_id = _extract_headers(request)
    invocation_id = request.match_info["invocation_id"]
    try:
        record, event = service.get_invocation(
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            capability_token=token,
            correlation_id=corr_id,
        )
    except MCPAdapterError as exc:
        return _error_response(exc, corr_id)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": corr_id,
        },
    )
    await response.prepare(request)

    trail = record.payload.get("audit_trail", [])
    for idx, step in enumerate(trail, start=1):
        frame = (
            f"id: {record.id}-step-{idx}\n"
            f"event: {CLOUDEVENT_TYPE}\n"
            f"data: {_canonical_json({'step': idx, 'transition': step, 'invocation_id': record.id, 'tenant_id': record.tenant_id})}\n\n"
        )
        await response.write(frame.encode("utf-8"))

    final_frame = (
        f"id: {event['id']}\n"
        f"event: {CLOUDEVENT_TYPE}\n"
        f"data: {_canonical_json(event)}\n\n"
    )
    await response.write(final_frame.encode("utf-8"))
    await response.write_eof()
    return response


async def _handle_jsonrpc(request: web.Request) -> web.Response:
    service = request.app[MCP_SERVICE_KEY]
    tenant_id, token, idem_key, corr_id = _extract_headers(request)
    try:
        body = await request.json()
    except Exception:
        return web.json_response(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status=400,
        )
    if not isinstance(body, dict):
        return web.json_response(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
            status=400,
        )
    rpc_result = await service.handle_jsonrpc(
        tenant_id=tenant_id,
        capability_token=token,
        idempotency_key=idem_key,
        correlation_id=corr_id,
        request_body=body,
    )
    return web.json_response(rpc_result, status=200)


async def _on_cleanup(app: web.Application) -> None:
    await app[MCP_SERVICE_KEY].close()


def create_mcp_app(service: TypedMCPGatewayService) -> web.Application:
    """Create the aiohttp web.Application for R13-F12 using web.AppKey."""
    app = web.Application()
    app[MCP_SERVICE_KEY] = service
    app.on_cleanup.append(_on_cleanup)

    app.router.add_get(f"{ENDPOINT_BASE}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_BASE}/telemetry", _handle_telemetry)
    app.router.add_get(f"{ENDPOINT_BASE}/tools", _handle_list_tools)
    app.router.add_post(f"{ENDPOINT_BASE}/invocations", _handle_create_invocation)
    app.router.add_get(f"{ENDPOINT_BASE}/invocations/{{invocation_id}}", _handle_get_invocation)
    app.router.add_post(f"{ENDPOINT_BASE}/invocations/{{invocation_id}}/approve", _handle_approve_invocation)
    app.router.add_post(f"{ENDPOINT_BASE}/invocations/{{invocation_id}}/reject", _handle_reject_invocation)
    app.router.add_post(f"{ENDPOINT_BASE}/invocations/{{invocation_id}}/execute", _handle_execute_invocation)
    app.router.add_get(f"{ENDPOINT_BASE}/invocations/{{invocation_id}}/events", _handle_sse_events)
    app.router.add_post(f"{ENDPOINT_BASE}/rpc", _handle_jsonrpc)
    return app
