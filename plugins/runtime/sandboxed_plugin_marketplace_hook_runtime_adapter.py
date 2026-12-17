"""Sandboxed Plugin & Marketplace Hook Runtime adapter for supervideodownloader (R13-F32).

Owner: R13 | Contract Tier: Core-Unique (internal.core.v1) | Deps: R22, [SES-5]
CloudEvent: com.aether.r13.sandboxed_plugin_marketplace_hook_runtime.v1
SQLite Table: supervideodownloader_installed_extensions_f32
Endpoint: /api/v2/supervideodownloader/sandboxed-plugin-marketplace-hook-runtime
"""

from __future__ import annotations

import ast
import asyncio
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
from collections.abc import Awaitable, Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from aiohttp import ClientError, ClientSession, ClientTimeout, web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F32"
OWNER_ID = "R13"
CONTRACT_TIER = "Core-Unique"
CONTRACT_VERSION = "internal.core.v1"
CLOUDEVENT_TYPE = "com.aether.r13.sandboxed_plugin_marketplace_hook_runtime.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r13-f32/sandboxed-plugin-marketplace-hook-runtime"
API_BASE_PATH = "/api/v2/supervideodownloader/sandboxed-plugin-marketplace-hook-runtime"
SQLITE_TABLE = "supervideodownloader_installed_extensions_f32"

ALLOWED_CAPABILITIES: frozenset[str] = frozenset(
    {
        "read:queue",
        "transform:metadata",
        "emit:webhook",
        "net:egress_allowlist",
    }
)

MAX_COLD_START_SLA_MS = 20.0
MAX_FALLBACK_SLA_MS = 500.0
DEFAULT_HOOK_WALL_CLOCK_BUDGET_MS = 15.0
DEFAULT_MAX_OUTPUT_BYTES = 65_536
DEFAULT_MAX_AST_NODES = 300
DEFAULT_MAX_ITERATIONS = 10_000
DEFAULT_ZEDTOKEN_TTL_SECONDS = 60.0
DEFAULT_OTEL_RING_BUFFER_SIZE = 1000
DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 5
DEFAULT_CIRCUIT_RECOVERY_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".localhost",
    ".internal",
    ".home.arpa",
)
_HEX_64_RE = re.compile(r"^[a-f0-9]{64}$")
_PLUGIN_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
_VERSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$")
_HOOK_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")

_FORBIDDEN_SANDBOX_NAMES: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "open",
        "input",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "breakpoint",
        "memoryview",
        "type",
        "object",
        "super",
        "help",
        "exit",
        "quit",
        "os",
        "sys",
        "subprocess",
        "socket",
        "ctypes",
        "importlib",
        "builtins",
        "shutil",
        "pathlib",
        "pickle",
        "marshal",
        "inspect",
    }
)

_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.FunctionDef,
    ast.arguments,
    ast.arg,
    ast.Return,
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.If,
    ast.For,
    ast.Break,
    ast.Continue,
    ast.Pass,
    ast.Expr,
    ast.BoolOp,
    ast.BinOp,
    ast.UnaryOp,
    ast.IfExp,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.comprehension,
    ast.Compare,
    ast.Call,
    ast.FormattedValue,
    ast.JoinedStr,
    ast.Constant,
    ast.Attribute,
    ast.Subscript,
    ast.Starred,
    ast.Name,
    ast.List,
    ast.Tuple,
    ast.Slice,
    ast.Load,
    ast.Store,
    ast.And,
    ast.Or,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
    ast.UAdd,
    ast.USub,
    ast.Not,
)


# ---------------------------------------------------------------------------
# Feature Flags & Structured Errors ([SES-2], [SES-3])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RuntimeFeatureFlags:
    """Static feature flags controlling R13-F32 runtime behavior."""

    enable_marketplace_remote_verify: bool = True
    enable_builtin_fallback: bool = True
    enable_sse_streaming: bool = True
    enable_otel_tracing: bool = True
    strict_manifest_signatures: bool = True


class PluginRuntimeError(Exception):
    """Base error for R13-F32 plugin runtime failures."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "PLUGIN_RUNTIME_ERROR",
        status_code: int = 400,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.retryable = retryable
        self.details: dict[str, Any] = details or {}


class SSRFValidationError(PluginRuntimeError):
    """Raised when an egress or marketplace registry URL fails SSRF validation."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SSRF_BLOCKED",
            status_code=400,
            retryable=False,
            details=details,
        )


class ManifestVerificationError(PluginRuntimeError):
    """Raised when a plugin manifest checksum, signature, or schema is invalid."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="MANIFEST_VERIFICATION_FAILED",
            status_code=422,
            retryable=False,
            details=details,
        )


class CapabilityViolationError(PluginRuntimeError):
    """Raised when a plugin attempts an undeclared or unauthorized capability."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="CAPABILITY_DENIED",
            status_code=403,
            retryable=False,
            details=details,
        )


class SandboxSecurityError(PluginRuntimeError):
    """Raised when plugin source code contains forbidden AST nodes or builtins."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SANDBOX_SECURITY_VIOLATION",
            status_code=403,
            retryable=False,
            details=details,
        )


class SandboxBudgetExceededError(PluginRuntimeError):
    """Raised when a sandboxed hook exceeds wall-clock, iteration, or output caps."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SANDBOX_BUDGET_EXCEEDED",
            status_code=408,
            retryable=False,
            details=details,
        )


class RBACDeniedError(PluginRuntimeError):
    """Raised when RBAC authorization fails (fail-closed on writes)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="RBAC_DENIED",
            status_code=403,
            retryable=False,
            details=details,
        )


class IdempotencyConflictError(PluginRuntimeError):
    """Raised when an Idempotency-Key is reused with a mismatched payload."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="IDEMPOTENCY_CONFLICT",
            status_code=409,
            retryable=False,
            details=details,
        )


class ExtensionNotFoundError(PluginRuntimeError):
    """Raised when an extension is missing or belongs to another tenant (IDOR 404)."""

    def __init__(self, message: str = "Extension not found", *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="EXTENSION_NOT_FOUND",
            status_code=404,
            retryable=False,
            details=details,
        )


class CoreProviderUnavailableError(PluginRuntimeError):
    """Raised when the upstream marketplace verification provider is unavailable."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="CORE_PROVIDER_UNAVAILABLE",
            status_code=503,
            retryable=True,
            details=details,
        )


def build_error_envelope(
    *,
    code: str,
    retryable: bool,
    degraded_fallback_used: bool,
    correlation_id: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct the [SES-2] structured error envelope."""
    return {
        "code": code,
        "retryable": retryable,
        "degraded_fallback_used": degraded_fallback_used,
        "correlation_id": correlation_id,
        "details": details or {},
    }


# ---------------------------------------------------------------------------
# SSRF Protection ([SES-1])
# ---------------------------------------------------------------------------


def _parse_ip_literal(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IPv4/IPv6 literal, returning None for non-IP hostnames."""
    cleaned = hostname.strip("[]")
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_obfuscated_ip_host(hostname: str) -> bool:
    """Detect decimal, hex, or octal IPv4 encodings such as 2130706433 or 0x7f000001."""
    lower = hostname.lower()
    if lower.isdigit() or lower.startswith("0x"):
        return True
    parts = lower.split(".")
    if len(parts) in (2, 3, 4) and all(
        part.isdigit() or part.startswith("0x") for part in parts if part
    ):
        return True
    return False


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check whether an IP address is non-public or unsafe for egress."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_blocked_ip(ip_obj.ipv4_mapped)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_egress_url(
    url: str,
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    """Validate an outbound marketplace registry or webhook URL against SSRF rules."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("URL must be a non-empty string", details={"url": url})

    normalized = url.strip()
    parsed = urlsplit(normalized)

    if parsed.scheme.lower() not in ("https", "http"):
        raise SSRFValidationError(
            f"Disallowed URL scheme: {parsed.scheme!r}",
            details={"scheme": parsed.scheme, "url": normalized},
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError(
            "Embedded credentials in URL are forbidden",
            details={"url": normalized},
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("URL is missing a valid hostname", details={"url": normalized})

    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
    ):
        raise SSRFValidationError(
            f"Blocked internal or metadata hostname: {hostname}",
            details={"hostname": hostname},
        )

    ip_obj = _parse_ip_literal(hostname)
    if ip_obj is not None:
        if _is_blocked_ip(ip_obj):
            raise SSRFValidationError(
                f"Blocked non-public IP address: {hostname}",
                details={"hostname": hostname},
            )
    elif _is_obfuscated_ip_host(hostname):
        raise SSRFValidationError(
            f"Blocked obfuscated numeric IP hostname: {hostname}",
            details={"hostname": hostname},
        )

    if allowed_hosts is not None:
        normalized_allowlist = {h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip()}
        if hostname not in normalized_allowlist:
            raise SSRFValidationError(
                f"Host {hostname!r} is not in the plugin net:egress_allowlist",
                details={"hostname": hostname, "allowed_hosts": sorted(normalized_allowlist)},
            )

    return normalized


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes ([SES-1])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Authenticated tenant and subject identity for a runtime request."""

    tenant_id: str
    subject_id: str
    roles: frozenset[str]
    zed_token: str | None = None


_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset(
        {
            "extension:read",
            "extension:install",
            "extension:execute",
            "extension:verify",
            "extension:delete",
        }
    ),
    "operator": frozenset(
        {
            "extension:read",
            "extension:install",
            "extension:execute",
            "extension:verify",
        }
    ),
    "developer": frozenset(
        {
            "extension:read",
            "extension:execute",
            "extension:verify",
        }
    ),
    "viewer": frozenset({"extension:read"}),
}

_READ_PERMISSIONS: frozenset[str] = frozenset({"extension:read"})


class StandaloneRBACAuthorizer:
    """Standalone RBAC authorizer with a 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        zed_token_ttl_seconds: float = DEFAULT_ZEDTOKEN_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        healthy: bool = True,
    ) -> None:
        self._ttl = zed_token_ttl_seconds
        self._clock = clock
        self._healthy = healthy
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}
        self.cache_hits: int = 0
        self.cache_misses: int = 0

    def set_healthy(self, healthy: bool) -> None:
        """Toggle authorizer backend health (writes always fail closed when unhealthy)."""
        self._healthy = healthy

    def authorize(self, auth: AuthContext, permission: str) -> None:
        """Authorize a permission for the given AuthContext or raise RBACDeniedError."""
        if not auth.tenant_id.strip() or not auth.subject_id.strip():
            raise RBACDeniedError(
                "Missing tenant_id or subject_id in authentication context",
                details={"permission": permission},
            )

        is_read = permission in _READ_PERMISSIONS
        now = self._clock()

        if is_read and auth.zed_token:
            cache_key = (auth.tenant_id, auth.subject_id, permission, auth.zed_token)
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if now < expires_at:
                    self.cache_hits += 1
                    if not allowed:
                        raise RBACDeniedError(
                            f"Permission {permission!r} denied (cached ZedToken)",
                            details={"permission": permission, "cached": True},
                        )
                    return
                self._read_cache.pop(cache_key, None)
            self.cache_misses += 1

        if not self._healthy:
            raise RBACDeniedError(
                f"Authorization service unavailable; fail-closed for {permission!r}",
                details={"permission": permission, "fail_closed": True},
            )

        granted: set[str] = set()
        for role in auth.roles:
            granted.update(_ROLE_PERMISSIONS.get(role.strip().lower(), frozenset()))

        allowed = permission in granted

        if is_read and auth.zed_token:
            cache_key = (auth.tenant_id, auth.subject_id, permission, auth.zed_token)
            self._read_cache[cache_key] = (allowed, now + self._ttl)

        if not allowed:
            raise RBACDeniedError(
                f"Subject {auth.subject_id!r} lacks permission {permission!r}",
                details={"permission": permission, "roles": sorted(auth.roles)},
            )


# ---------------------------------------------------------------------------
# Non-Blocking OTel Span Emitter (1000-event Ring Buffer) ([SES-3])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Immutable OpenTelemetry span record stored in the ring buffer."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_iso: str
    duration_ms: float
    attributes: dict[str, Any]


class OTelRingBufferEmitter:
    """Non-blocking OTel span emitter backed by a bounded 1000-event ring buffer."""

    def __init__(self, *, max_events: int = DEFAULT_OTEL_RING_BUFFER_SIZE, enabled: bool = True) -> None:
        self._max_events = max(1, max_events)
        self._enabled = enabled
        self._buffer: deque[OTelSpan] = deque(maxlen=self._max_events)

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def count(self) -> int:
        return len(self._buffer)

    def emit_span(
        self,
        name: str,
        *,
        status: str = "OK",
        duration_ms: float = 0.0,
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpan | None:
        """Append a span in O(1) without blocking."""
        if not self._enabled:
            return None
        span = OTelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            start_time_iso=datetime.now(UTC).isoformat(),
            duration_ms=round(max(0.0, duration_ms), 4),
            attributes=dict(attributes or {}),
        )
        self._buffer.append(span)
        return span

    @contextmanager
    def trace_span(
        self,
        name: str,
        *,
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Context manager that records elapsed wall-clock duration non-blockingly."""
        span_attrs = dict(attributes or {})
        start = time.perf_counter()
        status = "OK"
        try:
            yield span_attrs
        except Exception as exc:
            status = "ERROR"
            span_attrs["error.type"] = type(exc).__name__
            raise
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self.emit_span(
                name,
                status=status,
                duration_ms=elapsed_ms,
                attributes=span_attrs,
                trace_id=trace_id,
            )

    def snapshot(self) -> tuple[OTelSpan, ...]:
        """Return an immutable snapshot of all spans currently in the ring buffer."""
        return tuple(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()


# ---------------------------------------------------------------------------
# Circuit Breaker (5 fails / 30s) & Marketplace Verification Client ([SES-2])
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Deterministic circuit breaker opening after 5 failures for 30 seconds."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = DEFAULT_CIRCUIT_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        if (self._clock() - self._opened_at) >= self._recovery_timeout:
            return "half_open"
        return "open"

    def allow_request(self) -> bool:
        return self.state in ("closed", "half_open")

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._failure_threshold:
            self._opened_at = self._clock()


TransportCallable = Callable[[str, dict[str, Any]], Awaitable[tuple[int, dict[str, Any]]]]


class MarketplaceVerificationClient:
    """Remote marketplace verification client with SSRF checks, circuit breaker, and 3 jittered retries."""

    def __init__(
        self,
        *,
        circuit_breaker: CircuitBreaker | None = None,
        transport: TransportCallable | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff_seconds: float = 0.05,
        timeout_seconds: float = 2.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self._transport = transport
        self._max_retries = max_retries
        self._base_backoff = base_backoff_seconds
        self._timeout_seconds = timeout_seconds
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn
        self._session: ClientSession | None = None
        self.retry_delays: list[float] = []

    async def _default_transport(
        self,
        url: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        if self._session is None or self._session.closed:
            self._session = ClientSession(timeout=ClientTimeout(total=self._timeout_seconds))
        async with self._session.post(url, json=payload) as resp:
            try:
                body = await resp.json(content_type=None)
            except (ValueError, ClientError):
                body = {"raw_status": resp.status}
            return resp.status, body if isinstance(body, dict) else {"data": body}

    async def verify_remote(
        self,
        registry_url: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Verify a plugin manifest against an SSRF-validated marketplace registry URL."""
        safe_url = validate_egress_url(registry_url)

        if not self.circuit_breaker.allow_request():
            raise CoreProviderUnavailableError(
                "Marketplace verification circuit breaker is open",
                details={"circuit_state": self.circuit_breaker.state, "registry_url": safe_url},
            )

        transport = self._transport or self._default_transport
        last_error_details: dict[str, Any] = {"registry_url": safe_url}

        for attempt in range(self._max_retries + 1):
            try:
                status_code, body = await transport(safe_url, payload)
                if 200 <= status_code < 300:
                    self.circuit_breaker.record_success()
                    return body
                if status_code == 429 or 500 <= status_code <= 599:
                    last_error_details = {
                        "registry_url": safe_url,
                        "upstream_status": status_code,
                        "attempt": attempt + 1,
                    }
                    self.circuit_breaker.record_failure()
                else:
                    raise ManifestVerificationError(
                        f"Marketplace registry rejected manifest with HTTP {status_code}",
                        details={"upstream_status": status_code, "body": body},
                    )
            except (ClientError, TimeoutError, OSError) as exc:
                last_error_details = {
                    "registry_url": safe_url,
                    "error": type(exc).__name__,
                    "attempt": attempt + 1,
                }
                self.circuit_breaker.record_failure()

            if attempt < self._max_retries:
                if not self.circuit_breaker.allow_request():
                    break
                delay = self._base_backoff * (2**attempt) + self._jitter_fn(0.0, self._base_backoff)
                self.retry_delays.append(delay)
                await self._sleep_fn(delay)

        raise CoreProviderUnavailableError(
            "Marketplace verification provider unavailable after retries",
            details={
                **last_error_details,
                "circuit_state": self.circuit_breaker.state,
                "retries_attempted": self._max_retries,
            },
        )

    async def aclose(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None


# ---------------------------------------------------------------------------
# Plugin Manifest, Signing & Capability-Sandboxed Hook Dispatcher (<20ms SLA)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PluginManifest:
    """Signed plugin manifest declaring explicit capabilities and hook source."""

    plugin_name: str
    plugin_version: str
    entrypoint_hook: str
    capabilities: frozenset[str]
    source_code: str
    code_sha256: str
    marketplace_signature: str
    egress_allowlist: frozenset[str] = frozenset()
    registry_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin_name": self.plugin_name,
            "plugin_version": self.plugin_version,
            "entrypoint_hook": self.entrypoint_hook,
            "capabilities": sorted(self.capabilities),
            "source_code": self.source_code,
            "code_sha256": self.code_sha256,
            "marketplace_signature": self.marketplace_signature,
            "egress_allowlist": sorted(self.egress_allowlist),
            "registry_url": self.registry_url,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PluginManifest:
        if not isinstance(data, dict):
            raise ManifestVerificationError("Manifest payload must be a JSON object")
        raw_caps = data.get("capabilities", [])
        if not isinstance(raw_caps, list) or not all(isinstance(c, str) for c in raw_caps):
            raise ManifestVerificationError("Manifest capabilities must be a list of strings")
        raw_allowlist = data.get("egress_allowlist", [])
        if not isinstance(raw_allowlist, list) or not all(isinstance(h, str) for h in raw_allowlist):
            raise ManifestVerificationError("Manifest egress_allowlist must be a list of host strings")
        return cls(
            plugin_name=str(data.get("plugin_name", "")).strip(),
            plugin_version=str(data.get("plugin_version", "")).strip(),
            entrypoint_hook=str(data.get("entrypoint_hook", "run")).strip(),
            capabilities=frozenset(raw_caps),
            source_code=str(data.get("source_code", "")),
            code_sha256=parseChecksum(str(data.get("code_sha256", ""))),
            marketplace_signature=str(data.get("marketplace_signature", "")).strip().lower(),
            egress_allowlist=frozenset(h.strip().lower() for h in raw_allowlist if h.strip()),
            registry_url=(str(data["registry_url"]).strip() if data.get("registry_url") else None),
        )


def _canonical_manifest_bytes(
    *,
    plugin_name: str,
    plugin_version: str,
    entrypoint_hook: str,
    capabilities: frozenset[str],
    code_sha256: str,
    egress_allowlist: frozenset[str],
    registry_url: str | None,
) -> bytes:
    canonical = {
        "plugin_name": plugin_name,
        "plugin_version": plugin_version,
        "entrypoint_hook": entrypoint_hook,
        "capabilities": sorted(capabilities),
        "code_sha256": parseChecksum(code_sha256),
        "egress_allowlist": sorted(h.strip().lower() for h in egress_allowlist if h.strip()),
        "registry_url": registry_url or "",
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest_payload(
    *,
    plugin_name: str,
    plugin_version: str,
    entrypoint_hook: str,
    capabilities: frozenset[str] | list[str] | set[str],
    source_code: str,
    signing_secret: str,
    egress_allowlist: frozenset[str] | list[str] | set[str] = frozenset(),
    registry_url: str | None = None,
) -> tuple[str, str]:
    """Compute (code_sha256, marketplace_signature) for a plugin manifest."""
    code_sha256 = hashlib.sha256(source_code.encode("utf-8")).hexdigest()
    payload_bytes = _canonical_manifest_bytes(
        plugin_name=plugin_name,
        plugin_version=plugin_version,
        entrypoint_hook=entrypoint_hook,
        capabilities=frozenset(capabilities),
        code_sha256=code_sha256,
        egress_allowlist=frozenset(egress_allowlist),
        registry_url=registry_url,
    )
    signature = hmac.new(signing_secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return code_sha256, signature


@dataclass(frozen=True, slots=True)
class HookExecutionResult:
    """Result of executing a sandboxed plugin hook or local builtin fallback."""

    extension_id: str
    plugin_name: str
    hook_name: str
    output: dict[str, Any]
    metadata_patches: tuple[dict[str, Any], ...]
    queued_webhooks: tuple[dict[str, Any], ...]
    cold_start_ms: float
    execution_ms: float
    degraded_fallback_used: bool
    capabilities_used: frozenset[str]


class _CapabilityScopedContext:
    """Capability-gated host bridge passed to sandboxed plugin hooks."""

    def __init__(
        self,
        *,
        granted_capabilities: frozenset[str],
        egress_allowlist: frozenset[str],
        queue_snapshot: tuple[dict[str, Any], ...],
        hook_input: dict[str, Any],
        deadline_perf: float,
        max_output_bytes: int,
    ) -> None:
        self._granted = granted_capabilities
        self._allowlist = egress_allowlist
        self._queue_snapshot = queue_snapshot
        self._hook_input = dict(hook_input)
        self._deadline_perf = deadline_perf
        self._max_output_bytes = max_output_bytes
        self._metadata_patches: list[dict[str, Any]] = []
        self._queued_webhooks: list[dict[str, Any]] = []
        self._capabilities_used: set[str] = set()

    def _check_budget(self) -> None:
        if time.perf_counter() > self._deadline_perf:
            raise SandboxBudgetExceededError("Sandboxed hook exceeded wall-clock execution budget")

    def get_input(self) -> dict[str, Any]:
        self._check_budget()
        return dict(self._hook_input)

    def read_queue(self) -> list[dict[str, Any]]:
        self._check_budget()
        if "read:queue" not in self._granted:
            raise CapabilityViolationError(
                "Plugin attempted 'read:queue' without declared capability",
                details={"required_capability": "read:queue"},
            )
        self._capabilities_used.add("read:queue")
        return [dict(item) for item in self._queue_snapshot]

    def transform_metadata(self, patch: dict[str, Any]) -> dict[str, Any]:
        self._check_budget()
        if "transform:metadata" not in self._granted:
            raise CapabilityViolationError(
                "Plugin attempted 'transform:metadata' without declared capability",
                details={"required_capability": "transform:metadata"},
            )
        if not isinstance(patch, dict):
            raise SandboxSecurityError("transform_metadata requires a dict patch")
        encoded_size = len(json.dumps(patch, sort_keys=True).encode("utf-8"))
        if encoded_size > self._max_output_bytes:
            raise SandboxBudgetExceededError(
                "Metadata patch exceeds max output size cap",
                details={"size_bytes": encoded_size, "max_bytes": self._max_output_bytes},
            )
        self._capabilities_used.add("transform:metadata")
        copied = dict(patch)
        self._metadata_patches.append(copied)
        return copied

    def emit_webhook(self, url: str, body: dict[str, Any]) -> dict[str, Any]:
        self._check_budget()
        if "emit:webhook" not in self._granted:
            raise CapabilityViolationError(
                "Plugin attempted 'emit:webhook' without declared capability",
                details={"required_capability": "emit:webhook"},
            )
        if "net:egress_allowlist" not in self._granted:
            raise CapabilityViolationError(
                "Plugin attempted outbound webhook without 'net:egress_allowlist' capability",
                details={"required_capability": "net:egress_allowlist"},
            )
        if not isinstance(body, dict):
            raise SandboxSecurityError("emit_webhook requires a dict body")
        safe_url = validate_egress_url(url, allowed_hosts=self._allowlist)
        encoded_size = len(json.dumps(body, sort_keys=True).encode("utf-8"))
        if encoded_size > self._max_output_bytes:
            raise SandboxBudgetExceededError(
                "Webhook payload exceeds max output size cap",
                details={"size_bytes": encoded_size, "max_bytes": self._max_output_bytes},
            )
        self._capabilities_used.add("emit:webhook")
        self._capabilities_used.add("net:egress_allowlist")
        event = {"url": safe_url, "body": dict(body)}
        self._queued_webhooks.append(event)
        return dict(event)


class SandboxedHookDispatcher:
    """Validates signed plugin manifests and executes hooks inside a <20ms AST sandbox."""

    def __init__(
        self,
        *,
        signing_secret: str,
        strict_signatures: bool = True,
        max_wall_clock_ms: float = DEFAULT_HOOK_WALL_CLOCK_BUDGET_MS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_ast_nodes: int = DEFAULT_MAX_AST_NODES,
        max_iterations: int = DEFAULT_MAX_ITERATIONS,
    ) -> None:
        self._signing_secret = signing_secret
        self._strict_signatures = strict_signatures
        self._max_wall_clock_ms = max_wall_clock_ms
        self._max_output_bytes = max_output_bytes
        self._max_ast_nodes = max_ast_nodes
        self._max_iterations = max_iterations
        self._compiled_cache: dict[str, Any] = {}

    def verify_manifest(self, manifest: PluginManifest) -> None:
        """Verify manifest structure, SHA-256 checksum, HMAC-SHA256 signature, and capabilities."""
        if not _PLUGIN_NAME_RE.match(manifest.plugin_name):
            raise ManifestVerificationError(
                f"Invalid plugin_name: {manifest.plugin_name!r}",
                details={"plugin_name": manifest.plugin_name},
            )
        if not _VERSION_RE.match(manifest.plugin_version):
            raise ManifestVerificationError(
                f"Invalid plugin_version: {manifest.plugin_version!r}",
                details={"plugin_version": manifest.plugin_version},
            )
        if not _HOOK_NAME_RE.match(manifest.entrypoint_hook):
            raise ManifestVerificationError(
                f"Invalid entrypoint_hook: {manifest.entrypoint_hook!r}",
                details={"entrypoint_hook": manifest.entrypoint_hook},
            )

        unknown_caps = manifest.capabilities - ALLOWED_CAPABILITIES
        if unknown_caps:
            raise CapabilityViolationError(
                f"Undeclared or unsupported capabilities requested: {sorted(unknown_caps)}",
                details={"unknown_capabilities": sorted(unknown_caps)},
            )

        if not manifest.source_code.strip():
            raise ManifestVerificationError("Manifest source_code cannot be empty")

        actual_sha256 = hashlib.sha256(manifest.source_code.encode("utf-8")).hexdigest()
        matched_algo = matchChecksum({"sha256": actual_sha256}, manifest.code_sha256)
        if matched_algo != "sha256" or not hmac.compare_digest(actual_sha256, manifest.code_sha256):
            raise ManifestVerificationError(
                "Manifest code_sha256 does not match plugin source_code",
                details={"expected": manifest.code_sha256, "actual": actual_sha256},
            )

        if self._strict_signatures:
            expected_sig = hmac.new(
                self._signing_secret.encode("utf-8"),
                _canonical_manifest_bytes(
                    plugin_name=manifest.plugin_name,
                    plugin_version=manifest.plugin_version,
                    entrypoint_hook=manifest.entrypoint_hook,
                    capabilities=manifest.capabilities,
                    code_sha256=actual_sha256,
                    egress_allowlist=manifest.egress_allowlist,
                    registry_url=manifest.registry_url,
                ),
                hashlib.sha256,
            ).hexdigest()
            if not _HEX_64_RE.match(manifest.marketplace_signature) or not hmac.compare_digest(
                expected_sig, manifest.marketplace_signature
            ):
                raise ManifestVerificationError(
                    "Invalid marketplace HMAC-SHA256 signature",
                    details={"plugin_name": manifest.plugin_name},
                )

        if manifest.registry_url is not None:
            validate_egress_url(manifest.registry_url)

        for host in manifest.egress_allowlist:
            validate_egress_url(f"https://{host}/")

        self.validate_source_ast(manifest.source_code, manifest.entrypoint_hook)

    def validate_source_ast(self, source_code: str, entrypoint_hook: str) -> ast.Module:
        """Statically audit plugin Python AST to block dangerous builtins and attributes."""
        try:
            tree = ast.parse(source_code, mode="exec")
        except SyntaxError as exc:
            raise ManifestVerificationError(
                f"Plugin hook syntax error: {exc.msg}",
                details={"lineno": exc.lineno},
            ) from exc

        node_count = 0
        has_entrypoint = False
        for node in ast.walk(tree):
            node_count += 1
            if node_count > self._max_ast_nodes:
                raise SandboxBudgetExceededError(
                    "Plugin AST exceeds maximum node complexity cap",
                    details={"max_ast_nodes": self._max_ast_nodes},
                )
            if not isinstance(node, _ALLOWED_AST_NODES):
                raise SandboxSecurityError(
                    f"Forbidden AST construct in plugin hook: {type(node).__name__}",
                    details={"node_type": type(node).__name__},
                )
            if isinstance(node, ast.FunctionDef):
                if node.name.startswith("_"):
                    raise SandboxSecurityError(
                        f"Private or dunder function name forbidden: {node.name!r}",
                        details={"function": node.name},
                    )
                if node.decorator_list:
                    raise SandboxSecurityError(
                        "Decorators are forbidden in sandboxed plugin hooks",
                        details={"function": node.name},
                    )
                if node.name == entrypoint_hook:
                    has_entrypoint = True
            elif isinstance(node, ast.Attribute):
                if node.attr.startswith("_"):
                    raise SandboxSecurityError(
                        f"Dunder or private attribute access forbidden: {node.attr!r}",
                        details={"attribute": node.attr},
                    )
            elif isinstance(node, ast.Name):
                if node.id.startswith("_") or node.id in _FORBIDDEN_SANDBOX_NAMES:
                    raise SandboxSecurityError(
                        f"Forbidden identifier or builtin referenced: {node.id!r}",
                        details={"identifier": node.id},
                    )
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
                if isinstance(node.right, ast.Constant) and isinstance(node.right.value, (int, float)):
                    if node.right.value > 100:
                        raise SandboxBudgetExceededError(
                            "Exponent exceeds safe sandbox arithmetic cap",
                            details={"exponent": node.right.value},
                        )

        if not has_entrypoint:
            raise ManifestVerificationError(
                f"Entrypoint hook function {entrypoint_hook!r} not found in source_code",
                details={"entrypoint_hook": entrypoint_hook},
            )

        return tree

    def _build_safe_builtins(self, deadline_perf: float) -> dict[str, Any]:
        max_iters = self._max_iterations

        def _bounded_range(*args: int) -> range:
            if time.perf_counter() > deadline_perf:
                raise SandboxBudgetExceededError("Sandboxed hook exceeded wall-clock budget")
            r = range(*args)
            if len(r) > max_iters:
                raise SandboxBudgetExceededError(
                    f"Loop range size {len(r)} exceeds cap of {max_iters}",
                    details={"requested": len(r), "max_iterations": max_iters},
                )
            return r

        return {
            "len": len,
            "min": min,
            "max": max,
            "sum": sum,
            "sorted": sorted,
            "abs": abs,
            "round": round,
            "str": str,
            "int": int,
            "float": float,
            "bool": bool,
            "dict": dict,
            "list": list,
            "tuple": tuple,
            "set": set,
            "enumerate": enumerate,
            "zip": zip,
            "range": _bounded_range,
            "isinstance": isinstance,
            "any": any,
            "all": all,
        }

    def execute_hook(
        self,
        *,
        extension_id: str,
        manifest: PluginManifest,
        hook_input: dict[str, Any],
        queue_snapshot: tuple[dict[str, Any], ...] = (),
        bypass_compile_cache: bool = False,
    ) -> HookExecutionResult:
        """Execute a verified plugin hook in a deterministic capability sandbox."""
        cold_start_begin = time.perf_counter()

        cache_key = f"{manifest.code_sha256}:{manifest.entrypoint_hook}"
        code_obj = None if bypass_compile_cache else self._compiled_cache.get(cache_key)
        if code_obj is None:
            tree = self.validate_source_ast(manifest.source_code, manifest.entrypoint_hook)
            code_obj = compile(tree, f"<sandbox:{manifest.plugin_name}>", "exec")
            self._compiled_cache[cache_key] = code_obj

        deadline_perf = time.perf_counter() + (self._max_wall_clock_ms / 1000.0)
        exec_globals: dict[str, Any] = {"__builtins__": self._build_safe_builtins(deadline_perf)}
        exec_locals: dict[str, Any] = {}
        exec(code_obj, exec_globals, exec_locals)  # noqa: S102 - AST-validated restricted sandbox

        hook_fn = exec_locals.get(manifest.entrypoint_hook)
        if not callable(hook_fn):
            raise ManifestVerificationError(
                f"Entrypoint {manifest.entrypoint_hook!r} is not callable",
                details={"entrypoint_hook": manifest.entrypoint_hook},
            )

        cold_start_ms = (time.perf_counter() - cold_start_begin) * 1000.0

        ctx = _CapabilityScopedContext(
            granted_capabilities=manifest.capabilities,
            egress_allowlist=manifest.egress_allowlist,
            queue_snapshot=queue_snapshot,
            hook_input=hook_input,
            deadline_perf=deadline_perf,
            max_output_bytes=self._max_output_bytes,
        )

        exec_begin = time.perf_counter()
        raw_output = hook_fn(ctx)
        execution_ms = (time.perf_counter() - exec_begin) * 1000.0

        if execution_ms > self._max_wall_clock_ms:
            raise SandboxBudgetExceededError(
                f"Hook execution ({execution_ms:.2f}ms) exceeded budget ({self._max_wall_clock_ms:.2f}ms)",
                details={"execution_ms": round(execution_ms, 3), "budget_ms": self._max_wall_clock_ms},
            )

        if not isinstance(raw_output, dict):
            raise SandboxSecurityError(
                "Sandboxed hook must return a JSON-serializable dict",
                details={"returned_type": type(raw_output).__name__},
            )

        try:
            encoded = json.dumps(raw_output, sort_keys=True).encode("utf-8")
        except TypeError as exc:
            raise SandboxSecurityError(
                "Sandboxed hook returned non-JSON-serializable value",
                details={"error": str(exc)},
            ) from exc

        if len(encoded) > self._max_output_bytes:
            raise SandboxBudgetExceededError(
                "Hook output exceeds max output byte cap",
                details={"output_bytes": len(encoded), "max_output_bytes": self._max_output_bytes},
            )

        return HookExecutionResult(
            extension_id=extension_id,
            plugin_name=manifest.plugin_name,
            hook_name=manifest.entrypoint_hook,
            output=raw_output,
            metadata_patches=tuple(ctx._metadata_patches),
            queued_webhooks=tuple(ctx._queued_webhooks),
            cold_start_ms=round(cold_start_ms, 4),
            execution_ms=round(execution_ms, 4),
            degraded_fallback_used=False,
            capabilities_used=frozenset(ctx._capabilities_used),
        )


# ---------------------------------------------------------------------------
# Local Verified-Builtin Hook Fallback (<500ms SLA) ([SES-2])
# ---------------------------------------------------------------------------


class BuiltinVerifiedHookRegistry:
    """Deterministic local verified-builtin hooks used for <500ms degraded fallback."""

    def execute_fallback(
        self,
        *,
        plugin_name: str,
        hook_name: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute a deterministic local builtin verification/transform fallback."""
        start = time.perf_counter()
        title = str(payload.get("title", plugin_name)).strip()
        sanitized = re.sub(r"[^a-zA-Z0-9._ -]+", "_", title).strip("_") or "untitled"
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 4)
        return {
            "fallback_hook": f"builtin:{hook_name or 'normalize_metadata'}",
            "plugin_name": plugin_name,
            "sanitized_title": sanitized,
            "verified_locally": True,
            "execution_ms": elapsed_ms,
        }


# ---------------------------------------------------------------------------
# SQLite Persistence (supervideodownloader_installed_extensions_f32)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExtensionRecord:
    """Persisted extension row in supervideodownloader_installed_extensions_f32."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def parsed_payload(self) -> dict[str, Any]:
        return json.loads(self.payload_json)

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": self.parsed_payload(),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _compute_audit_checksum(
    *,
    extension_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    raw = f"{extension_id}|{tenant_id}|{idempotency_key}|{status}|{payload_json}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class SQLiteExtensionRepository:
    """Tenant-isolated SQLite repository for supervideodownloader_installed_extensions_f32."""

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

    def _row_to_record(self, row: sqlite3.Row) -> ExtensionRecord:
        return ExtensionRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def install_extension(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: dict[str, Any],
    ) -> tuple[ExtensionRecord, bool]:
        """Insert a new extension or replay/conflict on (tenant_id, idempotency_key)."""
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        existing_row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()

        if existing_row is not None:
            existing = self._row_to_record(existing_row)
            if existing.payload_json == payload_json:
                return existing, False
            raise IdempotencyConflictError(
                "Idempotency-Key already used with a different manifest payload",
                details={"idempotency_key": idempotency_key, "existing_id": existing.id},
            )

        extension_id = f"ext_{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(UTC).isoformat()
        audit_checksum = _compute_audit_checksum(
            extension_id=extension_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
        )
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE} (
                id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                extension_id,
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
            ExtensionRecord(
                id=extension_id,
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

    def get_extension(self, *, tenant_id: str, extension_id: str) -> ExtensionRecord | None:
        """Fetch an extension strictly scoped to tenant_id."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (extension_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_extensions(self, *, tenant_id: str) -> list[ExtensionRecord]:
        """List all extensions installed for tenant_id."""
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> SQLiteExtensionRepository:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# CloudEvent Builder & Core-Unique Schema Validator
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    tenant_id: str,
    correlation_id: str,
    extension_id: str,
    plugin_name: str,
    plugin_version: str,
    event_action: str,
    status: str,
    capabilities_granted: frozenset[str] | list[str],
    hook_name: str,
    cold_start_ms: float,
    execution_ms: float,
    degraded_fallback_used: bool,
    marketplace_verified: bool,
    audit_checksum: str,
    payload_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a CloudEvent conforming to com.aether.r13.sandboxed_plugin_marketplace_hook_runtime.v1."""
    return {
        "specversion": "1.0",
        "id": f"evt_{uuid.uuid4().hex}",
        "source": CLOUDEVENT_SOURCE,
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "subject": f"{tenant_id}/{extension_id}/{hook_name}",
        "time": datetime.now(UTC).isoformat(),
        "tenant_id": tenant_id,
        "correlation_id": correlation_id,
        "owner": OWNER_ID,
        "contract_tier": CONTRACT_TIER,
        "contract_version": CONTRACT_VERSION,
        "data": {
            "extension_id": extension_id,
            "plugin_name": plugin_name,
            "plugin_version": plugin_version,
            "event_action": event_action,
            "status": status,
            "capabilities_granted": sorted(set(capabilities_granted)),
            "hook_name": hook_name,
            "cold_start_ms": round(max(0.0, cold_start_ms), 4),
            "execution_ms": round(max(0.0, execution_ms), 4),
            "degraded_fallback_used": degraded_fallback_used,
            "marketplace_verified": marketplace_verified,
            "audit_checksum": audit_checksum,
            "payload_summary": payload_summary or {},
        },
    }


def _validate_object_against_schema(
    obj: Any,
    schema: dict[str, Any],
    path: str = "$",
) -> list[str]:
    """Pure-stdlib JSON Schema Draft 2020-12 subset validator for CloudEvent contracts."""
    errors: list[str] = []
    expected_type = schema.get("type")

    if expected_type == "object":
        if not isinstance(obj, dict):
            return [f"{path}: expected object, got {type(obj).__name__}"]
        required = schema.get("required", [])
        for key in required:
            if key not in obj:
                errors.append(f"{path}.{key}: missing required field")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in obj:
                if key not in props:
                    errors.append(f"{path}.{key}: additional property not allowed")
        for key, prop_schema in props.items():
            if key in obj:
                errors.extend(_validate_object_against_schema(obj[key], prop_schema, f"{path}.{key}"))
    elif expected_type == "string":
        if not isinstance(obj, str):
            return [f"{path}: expected string, got {type(obj).__name__}"]
        if "const" in schema and obj != schema["const"]:
            errors.append(f"{path}: expected const {schema['const']!r}, got {obj!r}")
        if "enum" in schema and obj not in schema["enum"]:
            errors.append(f"{path}: value {obj!r} not in enum {schema['enum']!r}")
        if "minLength" in schema and len(obj) < schema["minLength"]:
            errors.append(f"{path}: length {len(obj)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(obj) > schema["maxLength"]:
            errors.append(f"{path}: length {len(obj)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], obj) is None:
            errors.append(f"{path}: value {obj!r} does not match pattern {schema['pattern']!r}")
    elif expected_type == "number":
        if isinstance(obj, bool) or not isinstance(obj, (int, float)):
            return [f"{path}: expected number, got {type(obj).__name__}"]
        if "minimum" in schema and obj < schema["minimum"]:
            errors.append(f"{path}: value {obj} < minimum {schema['minimum']}")
    elif expected_type == "boolean":
        if not isinstance(obj, bool):
            return [f"{path}: expected boolean, got {type(obj).__name__}"]
    elif expected_type == "array":
        if not isinstance(obj, list):
            return [f"{path}: expected array, got {type(obj).__name__}"]
        if schema.get("uniqueItems") and len(obj) != len(set(obj)):
            errors.append(f"{path}: array items must be unique")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(obj):
                errors.extend(_validate_object_against_schema(item, item_schema, f"{path}[{idx}]"))

    return errors


def validate_cloudevent_against_schema(
    event: dict[str, Any],
    schema: dict[str, Any],
) -> list[str]:
    """Validate a CloudEvent dict against a loaded Core-Unique JSON schema dict."""
    return _validate_object_against_schema(event, schema, "$")


# ---------------------------------------------------------------------------
# Service Layer & Marketplace Verification Result
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MarketplaceVerificationResult:
    """Outcome of a marketplace verification call, including fallback status."""

    plugin_name: str
    plugin_version: str
    marketplace_verified: bool
    degraded_fallback_used: bool
    fallback_latency_ms: float
    correlation_id: str
    cloudevent: dict[str, Any]
    provider_response: dict[str, Any] | None = None
    fallback_output: dict[str, Any] | None = None
    error_envelope: dict[str, Any] | None = None


class SandboxedPluginMarketplaceHookRuntimeService:
    """Core service coordinating manifest installation, sandboxed hooks, and marketplace verification."""

    def __init__(
        self,
        *,
        repository: SQLiteExtensionRepository,
        dispatcher: SandboxedHookDispatcher,
        authorizer: StandaloneRBACAuthorizer,
        marketplace_client: MarketplaceVerificationClient,
        builtin_registry: BuiltinVerifiedHookRegistry | None = None,
        otel_emitter: OTelRingBufferEmitter | None = None,
        feature_flags: RuntimeFeatureFlags | None = None,
    ) -> None:
        self.repository = repository
        self.dispatcher = dispatcher
        self.authorizer = authorizer
        self.marketplace_client = marketplace_client
        self.builtin_registry = builtin_registry or BuiltinVerifiedHookRegistry()
        self.feature_flags = feature_flags or RuntimeFeatureFlags()
        self.otel = otel_emitter or OTelRingBufferEmitter(enabled=self.feature_flags.enable_otel_tracing)

    def install_plugin_manifest(
        self,
        *,
        auth: AuthContext,
        idempotency_key: str,
        manifest_data: dict[str, Any],
        correlation_id: str,
    ) -> tuple[ExtensionRecord, bool, dict[str, Any]]:
        """Verify and install a signed plugin manifest with idempotency and tenant isolation."""
        with self.otel.trace_span(
            "r13_f32.install_plugin_manifest",
            attributes={"tenant_id": auth.tenant_id, "correlation_id": correlation_id},
        ) as attrs:
            self.authorizer.authorize(auth, "extension:install")
            if not idempotency_key.strip():
                raise PluginRuntimeError(
                    "Idempotency-Key header is required",
                    code="MISSING_IDEMPOTENCY_KEY",
                    status_code=400,
                )

            manifest = PluginManifest.from_dict(manifest_data)
            self.dispatcher.verify_manifest(manifest)

            record, created = self.repository.install_extension(
                tenant_id=auth.tenant_id,
                idempotency_key=idempotency_key.strip(),
                status="installed",
                payload=manifest.to_dict(),
            )
            attrs["extension_id"] = record.id
            attrs["created"] = created

            event = build_cloudevent(
                tenant_id=auth.tenant_id,
                correlation_id=correlation_id,
                extension_id=record.id,
                plugin_name=manifest.plugin_name,
                plugin_version=manifest.plugin_version,
                event_action="manifest_installed",
                status=record.status,
                capabilities_granted=manifest.capabilities,
                hook_name=manifest.entrypoint_hook,
                cold_start_ms=0.0,
                execution_ms=0.0,
                degraded_fallback_used=False,
                marketplace_verified=True,
                audit_checksum=record.audit_checksum,
                payload_summary={"created": created, "idempotency_key": record.idempotency_key},
            )
            return record, created, event

    def get_extension(self, *, auth: AuthContext, extension_id: str) -> ExtensionRecord:
        """Retrieve an installed extension strictly scoped to the caller's tenant (IDOR -> 404)."""
        with self.otel.trace_span(
            "r13_f32.get_extension",
            attributes={"tenant_id": auth.tenant_id, "extension_id": extension_id},
        ):
            self.authorizer.authorize(auth, "extension:read")
            record = self.repository.get_extension(tenant_id=auth.tenant_id, extension_id=extension_id)
            if record is None:
                raise ExtensionNotFoundError(details={"extension_id": extension_id})
            return record

    def list_extensions(self, *, auth: AuthContext) -> list[ExtensionRecord]:
        """List installed extensions for the authenticated tenant."""
        with self.otel.trace_span(
            "r13_f32.list_extensions",
            attributes={"tenant_id": auth.tenant_id},
        ):
            self.authorizer.authorize(auth, "extension:read")
            return self.repository.list_extensions(tenant_id=auth.tenant_id)

    def execute_extension_hook(
        self,
        *,
        auth: AuthContext,
        extension_id: str,
        hook_input: dict[str, Any],
        queue_snapshot: tuple[dict[str, Any], ...],
        correlation_id: str,
    ) -> tuple[HookExecutionResult, dict[str, Any]]:
        """Execute an installed extension's hook inside the capability sandbox."""
        with self.otel.trace_span(
            "r13_f32.execute_extension_hook",
            attributes={
                "tenant_id": auth.tenant_id,
                "extension_id": extension_id,
                "correlation_id": correlation_id,
            },
        ) as attrs:
            self.authorizer.authorize(auth, "extension:execute")
            record = self.repository.get_extension(tenant_id=auth.tenant_id, extension_id=extension_id)
            if record is None:
                raise ExtensionNotFoundError(details={"extension_id": extension_id})

            manifest = PluginManifest.from_dict(record.parsed_payload())
            result = self.dispatcher.execute_hook(
                extension_id=record.id,
                manifest=manifest,
                hook_input=hook_input,
                queue_snapshot=queue_snapshot,
            )
            attrs["cold_start_ms"] = result.cold_start_ms
            attrs["execution_ms"] = result.execution_ms

            event = build_cloudevent(
                tenant_id=auth.tenant_id,
                correlation_id=correlation_id,
                extension_id=record.id,
                plugin_name=manifest.plugin_name,
                plugin_version=manifest.plugin_version,
                event_action="hook_executed",
                status="completed",
                capabilities_granted=manifest.capabilities,
                hook_name=manifest.entrypoint_hook,
                cold_start_ms=result.cold_start_ms,
                execution_ms=result.execution_ms,
                degraded_fallback_used=False,
                marketplace_verified=True,
                audit_checksum=record.audit_checksum,
                payload_summary={
                    "output_keys": sorted(result.output.keys()),
                    "metadata_patch_count": len(result.metadata_patches),
                    "webhook_count": len(result.queued_webhooks),
                },
            )
            return result, event

    async def verify_marketplace_manifest(
        self,
        *,
        auth: AuthContext,
        manifest_data: dict[str, Any],
        registry_url: str,
        correlation_id: str,
    ) -> MarketplaceVerificationResult:
        """Verify a manifest against the marketplace registry with <500ms local builtin fallback."""
        with self.otel.trace_span(
            "r13_f32.verify_marketplace_manifest",
            attributes={"tenant_id": auth.tenant_id, "correlation_id": correlation_id},
        ) as attrs:
            self.authorizer.authorize(auth, "extension:verify")
            manifest = PluginManifest.from_dict(manifest_data)
            self.dispatcher.verify_manifest(manifest)

            safe_registry_url = validate_egress_url(registry_url)
            audit_checksum = hashlib.sha256(
                f"{auth.tenant_id}|{manifest.plugin_name}|{manifest.code_sha256}".encode("utf-8")
            ).hexdigest()

            if self.feature_flags.enable_marketplace_remote_verify:
                try:
                    provider_response = await self.marketplace_client.verify_remote(
                        safe_registry_url,
                        {
                            "plugin_name": manifest.plugin_name,
                            "plugin_version": manifest.plugin_version,
                            "code_sha256": manifest.code_sha256,
                            "marketplace_signature": manifest.marketplace_signature,
                        },
                    )
                    attrs["degraded_fallback_used"] = False
                    event = build_cloudevent(
                        tenant_id=auth.tenant_id,
                        correlation_id=correlation_id,
                        extension_id=f"mkt_{manifest.plugin_name}",
                        plugin_name=manifest.plugin_name,
                        plugin_version=manifest.plugin_version,
                        event_action="marketplace_verified",
                        status="active",
                        capabilities_granted=manifest.capabilities,
                        hook_name=manifest.entrypoint_hook,
                        cold_start_ms=0.0,
                        execution_ms=0.0,
                        degraded_fallback_used=False,
                        marketplace_verified=True,
                        audit_checksum=audit_checksum,
                        payload_summary={"registry_url": safe_registry_url},
                    )
                    return MarketplaceVerificationResult(
                        plugin_name=manifest.plugin_name,
                        plugin_version=manifest.plugin_version,
                        marketplace_verified=True,
                        degraded_fallback_used=False,
                        fallback_latency_ms=0.0,
                        correlation_id=correlation_id,
                        cloudevent=event,
                        provider_response=provider_response,
                    )
                except CoreProviderUnavailableError as exc:
                    if not self.feature_flags.enable_builtin_fallback:
                        raise
                    fallback_start = time.perf_counter()
                    fallback_out = self.builtin_registry.execute_fallback(
                        plugin_name=manifest.plugin_name,
                        hook_name=manifest.entrypoint_hook,
                        payload={"title": manifest.plugin_name},
                    )
                    fallback_latency_ms = round((time.perf_counter() - fallback_start) * 1000.0, 4)
                    attrs["degraded_fallback_used"] = True
                    attrs["fallback_latency_ms"] = fallback_latency_ms
                    envelope = build_error_envelope(
                        code="CORE_PROVIDER_UNAVAILABLE",
                        retryable=True,
                        degraded_fallback_used=True,
                        correlation_id=correlation_id,
                        details=exc.details,
                    )
                    event = build_cloudevent(
                        tenant_id=auth.tenant_id,
                        correlation_id=correlation_id,
                        extension_id=f"mkt_{manifest.plugin_name}",
                        plugin_name=manifest.plugin_name,
                        plugin_version=manifest.plugin_version,
                        event_action="hook_degraded_fallback",
                        status="degraded",
                        capabilities_granted=manifest.capabilities,
                        hook_name=manifest.entrypoint_hook,
                        cold_start_ms=0.0,
                        execution_ms=fallback_latency_ms,
                        degraded_fallback_used=True,
                        marketplace_verified=False,
                        audit_checksum=audit_checksum,
                        payload_summary={"fallback_hook": fallback_out["fallback_hook"]},
                    )
                    return MarketplaceVerificationResult(
                        plugin_name=manifest.plugin_name,
                        plugin_version=manifest.plugin_version,
                        marketplace_verified=False,
                        degraded_fallback_used=True,
                        fallback_latency_ms=fallback_latency_ms,
                        correlation_id=correlation_id,
                        cloudevent=event,
                        fallback_output=fallback_out,
                        error_envelope=envelope,
                    )

            fallback_start = time.perf_counter()
            fallback_out = self.builtin_registry.execute_fallback(
                plugin_name=manifest.plugin_name,
                hook_name=manifest.entrypoint_hook,
                payload={"title": manifest.plugin_name},
            )
            fallback_latency_ms = round((time.perf_counter() - fallback_start) * 1000.0, 4)
            event = build_cloudevent(
                tenant_id=auth.tenant_id,
                correlation_id=correlation_id,
                extension_id=f"mkt_{manifest.plugin_name}",
                plugin_name=manifest.plugin_name,
                plugin_version=manifest.plugin_version,
                event_action="hook_degraded_fallback",
                status="degraded",
                capabilities_granted=manifest.capabilities,
                hook_name=manifest.entrypoint_hook,
                cold_start_ms=0.0,
                execution_ms=fallback_latency_ms,
                degraded_fallback_used=True,
                marketplace_verified=False,
                audit_checksum=audit_checksum,
                payload_summary={"fallback_hook": fallback_out["fallback_hook"]},
            )
            return MarketplaceVerificationResult(
                plugin_name=manifest.plugin_name,
                plugin_version=manifest.plugin_version,
                marketplace_verified=False,
                degraded_fallback_used=True,
                fallback_latency_ms=fallback_latency_ms,
                correlation_id=correlation_id,
                cloudevent=event,
                fallback_output=fallback_out,
            )

    async def aclose(self) -> None:
        """Close SQLite connection and outbound aiohttp ClientSession cleanly."""
        await self.marketplace_client.aclose()
        self.repository.close()


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Progress Streaming Application
# ---------------------------------------------------------------------------

SERVICE_APP_KEY: web.AppKey[SandboxedPluginMarketplaceHookRuntimeService] = web.AppKey(
    "r13_f32_service",
    SandboxedPluginMarketplaceHookRuntimeService,
)


def _extract_auth_context(request: web.Request) -> AuthContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject_id = request.headers.get("X-Subject-Id", "").strip()
    roles_raw = request.headers.get("X-Roles", "")
    roles = frozenset(r.strip().lower() for r in roles_raw.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return AuthContext(
        tenant_id=tenant_id,
        subject_id=subject_id,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _extract_correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-Id", "").strip() or f"corr_{uuid.uuid4().hex[:16]}"


def _error_response(exc: PluginRuntimeError, correlation_id: str) -> web.Response:
    envelope = build_error_envelope(
        code=exc.code,
        retryable=exc.retryable,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={"message": exc.message, **exc.details},
    )
    return web.json_response(envelope, status=exc.status_code)


async def _handle_install_extension(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        idempotency_key = request.headers.get("Idempotency-Key", "")
        body = await request.json()
        record, created, cloudevent = service.install_plugin_manifest(
            auth=auth,
            idempotency_key=idempotency_key,
            manifest_data=body,
            correlation_id=correlation_id,
        )
        return web.json_response(
            {
                "extension": record.to_api_dict(),
                "idempotent_replay": not created,
                "cloudevent": cloudevent,
            },
            status=201 if created else 200,
        )
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)
    except ValueError as exc:
        return web.json_response(
            build_error_envelope(
                code="INVALID_JSON",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"message": str(exc)},
            ),
            status=400,
        )


async def _handle_get_extension(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        extension_id = request.match_info["extension_id"]
        record = service.get_extension(auth=auth, extension_id=extension_id)
        return web.json_response({"extension": record.to_api_dict()}, status=200)
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)


async def _handle_list_extensions(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        records = service.list_extensions(auth=auth)
        return web.json_response(
            {"extensions": [r.to_api_dict() for r in records], "count": len(records)},
            status=200,
        )
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)


async def _handle_execute_hook(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        extension_id = request.match_info["extension_id"]
        body = await request.json()
        hook_input = body.get("hook_input", {}) if isinstance(body, dict) else {}
        queue_items = body.get("queue_snapshot", []) if isinstance(body, dict) else []
        result, cloudevent = service.execute_extension_hook(
            auth=auth,
            extension_id=extension_id,
            hook_input=hook_input if isinstance(hook_input, dict) else {},
            queue_snapshot=tuple(item for item in queue_items if isinstance(item, dict)),
            correlation_id=correlation_id,
        )
        return web.json_response(
            {
                "extension_id": result.extension_id,
                "plugin_name": result.plugin_name,
                "hook_name": result.hook_name,
                "output": result.output,
                "metadata_patches": list(result.metadata_patches),
                "queued_webhooks": list(result.queued_webhooks),
                "cold_start_ms": result.cold_start_ms,
                "execution_ms": result.execution_ms,
                "degraded_fallback_used": result.degraded_fallback_used,
                "capabilities_used": sorted(result.capabilities_used),
                "cloudevent": cloudevent,
            },
            status=200,
        )
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)
    except ValueError as exc:
        return web.json_response(
            build_error_envelope(
                code="INVALID_JSON",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"message": str(exc)},
            ),
            status=400,
        )


async def _handle_marketplace_verify(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        body = await request.json()
        if not isinstance(body, dict):
            raise ManifestVerificationError("Request body must be a JSON object")
        manifest_data = body.get("manifest", {})
        registry_url = str(body.get("registry_url", ""))
        verification = await service.verify_marketplace_manifest(
            auth=auth,
            manifest_data=manifest_data,
            registry_url=registry_url,
            correlation_id=correlation_id,
        )
        response_payload: dict[str, Any] = {
            "plugin_name": verification.plugin_name,
            "plugin_version": verification.plugin_version,
            "marketplace_verified": verification.marketplace_verified,
            "degraded_fallback_used": verification.degraded_fallback_used,
            "fallback_latency_ms": verification.fallback_latency_ms,
            "correlation_id": verification.correlation_id,
            "cloudevent": verification.cloudevent,
        }
        if verification.provider_response is not None:
            response_payload["provider_response"] = verification.provider_response
        if verification.fallback_output is not None:
            response_payload["fallback_output"] = verification.fallback_output
        if verification.error_envelope is not None:
            response_payload["error"] = verification.error_envelope
        return web.json_response(response_payload, status=200)
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)
    except ValueError as exc:
        return web.json_response(
            build_error_envelope(
                code="INVALID_JSON",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"message": str(exc)},
            ),
            status=400,
        )


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        service.authorizer.authorize(auth, "extension:read")
        extension_id = request.query.get("extension_id")
        extension_status = "ready"
        plugin_name = "runtime"
        if extension_id:
            record = service.get_extension(auth=auth, extension_id=extension_id)
            extension_status = record.status
            plugin_name = str(record.parsed_payload().get("plugin_name", "unknown"))
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": correlation_id,
        },
    )
    await response.prepare(request)

    stages = (
        ("manifest_validated", 25),
        ("sandbox_initialized", 50),
        ("hook_ready", 75),
        ("cloudevent_emitted", 100),
    )
    for stage, progress in stages:
        frame = {
            "stage": stage,
            "progress": progress,
            "tenant_id": auth.tenant_id,
            "extension_id": extension_id or "runtime",
            "plugin_name": plugin_name,
            "status": extension_status,
            "correlation_id": correlation_id,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        payload = f"event: progress\ndata: {json.dumps(frame, sort_keys=True)}\n\n"
        await response.write(payload.encode("utf-8"))

    complete_frame = {
        "stage": "complete",
        "progress": 100,
        "correlation_id": correlation_id,
        "feature_id": FEATURE_ID,
    }
    await response.write(f"event: complete\ndata: {json.dumps(complete_frame, sort_keys=True)}\n\n".encode("utf-8"))
    await response.write_eof()
    return response


async def _handle_telemetry_spans(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        auth = _extract_auth_context(request)
        service.authorizer.authorize(auth, "extension:read")
        spans = [
            {
                "trace_id": s.trace_id,
                "span_id": s.span_id,
                "name": s.name,
                "status": s.status,
                "start_time_iso": s.start_time_iso,
                "duration_ms": s.duration_ms,
                "attributes": s.attributes,
            }
            for s in service.otel.snapshot()
        ]
        return web.json_response({"spans": spans, "count": len(spans)}, status=200)
    except PluginRuntimeError as exc:
        return _error_response(exc, correlation_id)


async def _on_app_cleanup(app: web.Application) -> None:
    service = app.get(SERVICE_APP_KEY)
    if service is not None:
        await service.aclose()


def create_runtime_app(service: SandboxedPluginMarketplaceHookRuntimeService) -> web.Application:
    """Create the aiohttp Application with explicit DI and web.AppKey storage."""
    app = web.Application()
    app[SERVICE_APP_KEY] = service
    app.on_cleanup.append(_on_app_cleanup)

    app.router.add_post(f"{API_BASE_PATH}/extensions", _handle_install_extension)
    app.router.add_get(f"{API_BASE_PATH}/extensions", _handle_list_extensions)
    app.router.add_get(f"{API_BASE_PATH}/extensions/{{extension_id}}", _handle_get_extension)
    app.router.add_post(f"{API_BASE_PATH}/extensions/{{extension_id}}/execute", _handle_execute_hook)
    app.router.add_post(f"{API_BASE_PATH}/marketplace/verify", _handle_marketplace_verify)
    app.router.add_get(f"{API_BASE_PATH}/stream", _handle_sse_stream)
    app.router.add_get(f"{API_BASE_PATH}/telemetry/spans", _handle_telemetry_spans)
    return app
