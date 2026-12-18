"""R13-F20: Stripe/Usage Metering & Self-Serve Billing Thin Adapter (OWN-14, Owner R07).

Provides:
- Windowed usage aggregation engine (sliding & tumbling windows) with exact
  integer/Decimal accounting and idempotency-deduplicated metering (0 double-billing).
- TTL-cached plan-tier entitlement evaluator (<10ms cached lookup SLA) with
  feature gates and soft/hard quota caps.
- Stripe HMAC-SHA256 webhook signature & replay-window verification.
- [SES-1] Tenant isolation, Idempotency-Key (201/200/409), cross-tenant IDOR (404),
  SSRF validation on upstream billing URLs, standalone RBAC with 60s ZedToken read
  cache and fail-closed writes.
- [SES-2] Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx,
  structured OWN14_PROVIDER_UNAVAILABLE error envelope, and <500ms local fallback.
- [SES-3] Non-blocking 1000-event OTel span ring buffer and static feature flags.
- aiohttp REST + SSE progress streaming endpoints.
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
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F20"
OWNER_ID = "R07"
CONTRACT_NAME = "contracts.telemetry.otel.v1"
CLOUDEVENT_TYPE = "com.aether.r13.stripe_usage_metering_self_serve_billing.v1"
ENDPOINT_PREFIX = "/api/v2/supervideodownloader/stripe-usage-metering-self-serve-billing"
ENTITY_TABLE = "supervideodownloader_billing_entitlements_f20"
PROVIDER_UNAVAILABLE_CODE = "OWN14_PROVIDER_UNAVAILABLE"

_TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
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
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa")
_DECIMAL_QUANT = Decimal("0.000001")


class PlanTier(StrEnum):
    FREE = "free"
    PRO = "pro"
    TEAM = "team"
    ENTERPRISE = "enterprise"


class MeteredMetric(StrEnum):
    BYTES_DOWNLOADED = "bytes_downloaded"
    QUIC_STREAMS = "quic_streams"
    AI_TOKENS = "ai_tokens"
    API_CALLS = "api_calls"


METERED_METRICS: frozenset[str] = frozenset(metric.value for metric in MeteredMetric)


class WindowMode(StrEnum):
    SLIDING = "sliding"
    TUMBLING = "tumbling"


class CircuitBreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class SSRFValidationError(Exception):
    """Raised when an upstream billing URL fails SSRF validation."""


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload."""


class WebhookSignatureError(Exception):
    """Raised when Stripe webhook HMAC-SHA256 or replay validation fails."""


class RBACDeniedError(Exception):
    """Raised when RBAC authorization denies a read or write operation."""


class ValidationError(Exception):
    """Raised when request parameters or payloads are invalid."""


class ProviderCallError(Exception):
    """Raised when an upstream Stripe/R07 billing provider call fails."""

    def __init__(self, status_code: int, *, retryable: bool, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.retryable = retryable
        self.detail = detail


@dataclass(frozen=True, slots=True)
class StaticFeatureFlags:
    enable_usage_metering: bool = True
    enable_entitlement_cache: bool = True
    enable_stripe_webhooks: bool = True
    enable_sse_streaming: bool = True
    enable_degraded_fallback: bool = True
    enable_otel_ring_buffer: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_usage_metering": self.enable_usage_metering,
            "enable_entitlement_cache": self.enable_entitlement_cache,
            "enable_stripe_webhooks": self.enable_stripe_webhooks,
            "enable_sse_streaming": self.enable_sse_streaming,
            "enable_degraded_fallback": self.enable_degraded_fallback,
            "enable_otel_ring_buffer": self.enable_otel_ring_buffer,
        }


@dataclass(frozen=True, slots=True)
class PlanTierPolicy:
    tier: PlanTier
    feature_gates: frozenset[str]
    soft_caps: Mapping[str, int]
    hard_caps: Mapping[str, int | None]
    monthly_base_price_usd: Decimal


DEFAULT_PLAN_POLICIES: Mapping[PlanTier, PlanTierPolicy] = {
    PlanTier.FREE: PlanTierPolicy(
        tier=PlanTier.FREE,
        feature_gates=frozenset({"basic_downloads"}),
        soft_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 8 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 80,
            MeteredMetric.AI_TOKENS.value: 8_000,
            MeteredMetric.API_CALLS.value: 800,
        },
        hard_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 10 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 100,
            MeteredMetric.AI_TOKENS.value: 10_000,
            MeteredMetric.API_CALLS.value: 1_000,
        },
        monthly_base_price_usd=Decimal("0.00"),
    ),
    PlanTier.PRO: PlanTierPolicy(
        tier=PlanTier.PRO,
        feature_gates=frozenset(
            {"basic_downloads", "quic_multistream", "ai_summarizer", "priority_queue"}
        ),
        soft_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 400 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 4_000,
            MeteredMetric.AI_TOKENS.value: 400_000,
            MeteredMetric.API_CALLS.value: 40_000,
        },
        hard_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 500 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 5_000,
            MeteredMetric.AI_TOKENS.value: 500_000,
            MeteredMetric.API_CALLS.value: 50_000,
        },
        monthly_base_price_usd=Decimal("29.00"),
    ),
    PlanTier.TEAM: PlanTierPolicy(
        tier=PlanTier.TEAM,
        feature_gates=frozenset(
            {
                "basic_downloads",
                "quic_multistream",
                "ai_summarizer",
                "priority_queue",
                "team_workspaces",
                "custom_webhooks",
            }
        ),
        soft_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 4_000 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 40_000,
            MeteredMetric.AI_TOKENS.value: 4_000_000,
            MeteredMetric.API_CALLS.value: 400_000,
        },
        hard_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 5_000 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 50_000,
            MeteredMetric.AI_TOKENS.value: 5_000_000,
            MeteredMetric.API_CALLS.value: 500_000,
        },
        monthly_base_price_usd=Decimal("149.00"),
    ),
    PlanTier.ENTERPRISE: PlanTierPolicy(
        tier=PlanTier.ENTERPRISE,
        feature_gates=frozenset(
            {
                "basic_downloads",
                "quic_multistream",
                "ai_summarizer",
                "priority_queue",
                "team_workspaces",
                "custom_webhooks",
                "sso_saml",
                "dedicated_billing_export",
            }
        ),
        soft_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: 100_000 * 1024**3,
            MeteredMetric.QUIC_STREAMS.value: 1_000_000,
            MeteredMetric.AI_TOKENS.value: 100_000_000,
            MeteredMetric.API_CALLS.value: 10_000_000,
        },
        hard_caps={
            MeteredMetric.BYTES_DOWNLOADED.value: None,
            MeteredMetric.QUIC_STREAMS.value: None,
            MeteredMetric.AI_TOKENS.value: None,
            MeteredMetric.API_CALLS.value: None,
        },
        monthly_base_price_usd=Decimal("999.00"),
    ),
}

DEFAULT_UNIT_RATES_USD: Mapping[str, Decimal] = {
    MeteredMetric.BYTES_DOWNLOADED.value: Decimal("0.0000000001"),
    MeteredMetric.QUIC_STREAMS.value: Decimal("0.001000"),
    MeteredMetric.AI_TOKENS.value: Decimal("0.000002"),
    MeteredMetric.API_CALLS.value: Decimal("0.000500"),
}


@dataclass(frozen=True, slots=True)
class UsageEventInput:
    tenant_id: str
    idempotency_key: str
    metric: MeteredMetric
    quantity: int
    occurred_at: datetime
    correlation_id: str
    metadata: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class BillingEntitlementRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def payload_dict(self) -> dict[str, Any]:
        loaded = json.loads(self.payload_json)
        if not isinstance(loaded, dict):
            return {}
        return loaded

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": self.payload_dict(),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class UsageAggregationResult:
    tenant_id: str
    window_mode: WindowMode
    window_seconds: int
    window_start: str
    window_end: str
    totals: Mapping[str, int]
    costs_usd: Mapping[str, Decimal]
    total_cost_usd: Decimal
    event_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "window_mode": self.window_mode.value,
            "window_seconds": self.window_seconds,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "totals": dict(self.totals),
            "costs_usd": {
                metric: str(cost.quantize(_DECIMAL_QUANT, rounding=ROUND_HALF_UP))
                for metric, cost in self.costs_usd.items()
            },
            "total_cost_usd": str(
                self.total_cost_usd.quantize(_DECIMAL_QUANT, rounding=ROUND_HALF_UP)
            ),
            "event_count": self.event_count,
        }


@dataclass(frozen=True, slots=True)
class EntitlementDecision:
    tenant_id: str
    plan_tier: PlanTier
    allowed: bool
    feature: str | None
    metric: str | None
    requested_units: int
    current_usage: int
    soft_cap: int | None
    hard_cap: int | None
    soft_cap_exceeded: bool
    hard_cap_exceeded: bool
    remaining_units: int | None
    enabled_features: tuple[str, ...]
    cache_hit: bool
    degraded_fallback_used: bool
    latency_ms: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "plan_tier": self.plan_tier.value,
            "allowed": self.allowed,
            "feature": self.feature,
            "metric": self.metric,
            "requested_units": self.requested_units,
            "current_usage": self.current_usage,
            "soft_cap": self.soft_cap,
            "hard_cap": self.hard_cap,
            "soft_cap_exceeded": self.soft_cap_exceeded,
            "hard_cap_exceeded": self.hard_cap_exceeded,
            "remaining_units": self.remaining_units,
            "enabled_features": list(self.enabled_features),
            "cache_hit": self.cache_hit,
            "degraded_fallback_used": self.degraded_fallback_used,
            "latency_ms": round(self.latency_ms, 4),
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ProviderErrorEnvelope:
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
class OTelSpan:
    trace_id: str
    span_id: str
    name: str
    start_time: str
    end_time: str
    duration_ms: float
    status: str
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_ms": round(self.duration_ms, 4),
            "status": self.status,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    specversion: str
    id: str
    source: str
    type: str
    time: str
    datacontenttype: str
    subject: str
    tenant_id: str
    correlation_id: str
    contract: str
    owner: str
    feature_id: str
    otel_trace_id: str
    otel_span_id: str
    audit_checksum: str
    data: Mapping[str, Any]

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
            "contract": self.contract,
            "owner": self.owner,
            "feature_id": self.feature_id,
            "otel_trace_id": self.otel_trace_id,
            "otel_span_id": self.otel_span_id,
            "audit_checksum": self.audit_checksum,
            "data": dict(self.data),
        }


@dataclass(frozen=True, slots=True)
class ZedTokenCacheEntry:
    allowed: bool
    expires_at: float
    zed_token: str


def compute_audit_checksum(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 checksum for an audit payload."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return parseChecksum(digest)


def _parse_ip_address(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_obfuscated_ip_hostname(hostname: str) -> bool:
    if hostname.isdigit():
        return True
    if hostname.startswith("0x") and all(
        ch in "0123456789abcdef" for ch in hostname[2:]
    ):
        return True
    parts = hostname.split(".")
    if len(parts) == 4 and all(
        p.isdigit() or (p.startswith("0x") and len(p) > 2) for p in parts
    ):
        return True
    return False


def validate_upstream_url(url: str) -> str:
    """Validate an upstream Stripe/R07 billing URL against SSRF rules."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")
    trimmed = url.strip()
    parsed = urlparse(trimmed)
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Upstream URL scheme '{parsed.scheme}' is not allowed; only https is permitted"
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Upstream URL must not embed credentials")
    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFValidationError("Upstream URL must include a valid hostname")
    hostname = raw_host.lower().rstrip(".")
    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_SUFFIXES
    ):
        raise SSRFValidationError(
            f"Upstream hostname '{hostname}' is blocked by SSRF policy"
        )
    ip_obj = _parse_ip_address(hostname)
    if ip_obj is not None:
        mapped_v4 = (
            ip_obj.ipv4_mapped
            if isinstance(ip_obj, ipaddress.IPv6Address)
            else None
        )
        candidates = [ip_obj] + ([mapped_v4] if mapped_v4 is not None else [])
        for candidate in candidates:
            if (
                candidate.is_private
                or candidate.is_loopback
                or candidate.is_link_local
                or candidate.is_multicast
                or candidate.is_reserved
                or candidate.is_unspecified
            ):
                raise SSRFValidationError(
                    f"Upstream IP address '{hostname}' is not publicly routable"
                )
            if isinstance(candidate, ipaddress.IPv4Address) and candidate in _CGNAT_NETWORK:
                raise SSRFValidationError(
                    f"Upstream IP address '{hostname}' falls in carrier-grade NAT range"
                )
    elif _is_obfuscated_ip_hostname(hostname):
        raise SSRFValidationError(
            f"Upstream hostname '{hostname}' appears to be an obfuscated IP literal"
        )
    return trimmed


def _validate_tenant_id(tenant_id: str | None) -> str:
    if not tenant_id or not _TENANT_ID_PATTERN.match(tenant_id.strip()):
        raise ValidationError("Missing or invalid X-Tenant-Id header")
    return tenant_id.strip()


def _validate_idempotency_key(key: str | None) -> str:
    if not key or not key.strip() or len(key.strip()) > 128:
        raise ValidationError("Missing or invalid Idempotency-Key header")
    return key.strip()


def _parse_iso_datetime(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    normalized = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValidationError(f"Invalid ISO-8601 timestamp: {value}") from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class OTelSpanRingBuffer:
    """Non-blocking fixed-capacity ring buffer (default 1000 events) for OTel spans."""

    def __init__(self, max_size: int = 1000) -> None:
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        self._max_size = max_size
        self._buffer: deque[OTelSpan] = deque(maxlen=max_size)
        self._total_emitted = 0

    @property
    def max_size(self) -> int:
        return self._max_size

    @property
    def total_emitted(self) -> int:
        return self._total_emitted

    @property
    def dropped_count(self) -> int:
        return max(0, self._total_emitted - len(self._buffer))

    def emit(self, span: OTelSpan) -> None:
        self._buffer.append(span)
        self._total_emitted += 1

    def record(
        self,
        name: str,
        *,
        start_perf: float,
        status: str = "OK",
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
        span_id: str | None = None,
    ) -> OTelSpan:
        end_dt = datetime.now(UTC)
        duration_ms = max(0.0, (time.perf_counter() - start_perf) * 1000.0)
        start_dt = end_dt - timedelta(milliseconds=duration_ms)
        span = OTelSpan(
            trace_id=trace_id or secrets.token_hex(16),
            span_id=span_id or secrets.token_hex(8),
            name=name,
            start_time=start_dt.isoformat(),
            end_time=end_dt.isoformat(),
            duration_ms=duration_ms,
            status=status,
            attributes=dict(attributes or {}),
        )
        self.emit(span)
        return span

    def snapshot(self) -> list[OTelSpan]:
        return list(self._buffer)

    def __len__(self) -> int:
        return len(self._buffer)


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    DEFAULT_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
        "billing_viewer": frozenset({"billing:read"}),
        "billing_operator": frozenset({"billing:read", "billing:meter:write"}),
        "billing_admin": frozenset(
            {
                "billing:read",
                "billing:meter:write",
                "billing:plan:write",
                "billing:webhook:write",
            }
        ),
        "service_r07": frozenset(
            {
                "billing:read",
                "billing:meter:write",
                "billing:plan:write",
                "billing:webhook:write",
            }
        ),
    }

    def __init__(
        self,
        *,
        zed_token_ttl_seconds: float = 60.0,
        role_permissions: Mapping[str, frozenset[str]] | None = None,
        policy_evaluator: Callable[[str, str, str, str], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = zed_token_ttl_seconds
        self._role_permissions = role_permissions or self.DEFAULT_ROLE_PERMISSIONS
        self._policy_evaluator = policy_evaluator
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], ZedTokenCacheEntry] = {}

    def _evaluate_policy(
        self, tenant_id: str, principal_id: str, role: str, permission: str
    ) -> bool:
        if not principal_id or not role:
            return False
        if self._policy_evaluator is not None:
            try:
                return bool(
                    self._policy_evaluator(tenant_id, principal_id, role, permission)
                )
            except Exception:
                return False
        allowed_perms = self._role_permissions.get(role)
        if allowed_perms is None:
            return False
        return permission in allowed_perms

    def authorize_read(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        permission: str = "billing:read",
        zed_token: str | None = None,
    ) -> bool:
        """Authorize a read operation using the 60s ZedToken cache when provided."""
        now = self._clock()
        token_key = (zed_token or "").strip()
        cache_key = (tenant_id, principal_id, permission, token_key)
        if token_key:
            cached = self._read_cache.get(cache_key)
            if cached is not None and now < cached.expires_at:
                if not cached.allowed:
                    raise RBACDeniedError(
                        f"Cached ZedToken denied '{permission}' for principal '{principal_id}'"
                    )
                return True
        allowed = self._evaluate_policy(tenant_id, principal_id, role, permission)
        if token_key:
            self._read_cache[cache_key] = ZedTokenCacheEntry(
                allowed=allowed,
                expires_at=now + self._ttl,
                zed_token=token_key,
            )
        if not allowed:
            raise RBACDeniedError(
                f"Role '{role}' is not authorized for '{permission}'"
            )
        return False

    def authorize_write(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        permission: str,
    ) -> None:
        """Fail-closed write authorization (never uses read cache)."""
        allowed = self._evaluate_policy(tenant_id, principal_id, role, permission)
        if not allowed:
            raise RBACDeniedError(
                f"Write denied (fail-closed) for principal '{principal_id}' on '{permission}'"
            )

    def clear_cache(self) -> None:
        self._read_cache.clear()


class CircuitBreaker:
    """Circuit breaker with 5-failure threshold and 30s open recovery window."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._state = CircuitBreakerState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitBreakerState:
        if (
            self._state is CircuitBreakerState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout
        ):
            return CircuitBreakerState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def before_call(self) -> None:
        current = self.state
        if current is CircuitBreakerState.OPEN:
            raise ProviderCallError(
                503,
                retryable=True,
                detail="Circuit breaker is open for upstream Stripe/R07 billing provider",
            )
        if current is CircuitBreakerState.HALF_OPEN:
            self._state = CircuitBreakerState.HALF_OPEN

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitBreakerState.CLOSED

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if (
            self._state is CircuitBreakerState.HALF_OPEN
            or self._consecutive_failures >= self._failure_threshold
        ):
            self._state = CircuitBreakerState.OPEN
            self._opened_at = self._clock()


class BillingProviderClient(Protocol):
    """Protocol for upstream Stripe/R07 billing provider communication."""

    async def report_usage(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        metric: str,
        quantity: int,
        correlation_id: str,
    ) -> dict[str, Any]: ...

    async def update_subscription_plan(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        plan_tier: str,
        correlation_id: str,
    ) -> dict[str, Any]: ...

    async def close(self) -> None: ...


class HttpStripeBillingProviderClient:
    """HTTP client for upstream Stripe/R07 billing endpoints with SSRF protection."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str = "",
        timeout_seconds: float = 0.2,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        self._base_url = validate_upstream_url(base_url).rstrip("/")
        self._api_key = api_key
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self._session = session
        self._owns_session = session is None

    @property
    def base_url(self) -> str:
        return self._base_url

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
            self._owns_session = True
        return self._session

    async def _post_json(
        self,
        path: str,
        payload: Mapping[str, Any],
        *,
        idempotency_key: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        target_url = validate_upstream_url(f"{self._base_url}{path}")
        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
            "X-Correlation-Id": correlation_id,
        }
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        session = self._get_session()
        try:
            async with session.post(target_url, json=dict(payload), headers=headers) as resp:
                text = await resp.text()
                if resp.status == 429 or resp.status >= 500:
                    raise ProviderCallError(
                        resp.status,
                        retryable=True,
                        detail=f"Upstream provider returned HTTP {resp.status}",
                    )
                if resp.status >= 400:
                    raise ProviderCallError(
                        resp.status,
                        retryable=False,
                        detail=f"Upstream provider rejected request with HTTP {resp.status}",
                    )
                if not text.strip():
                    return {"ok": True}
                parsed = json.loads(text)
                return parsed if isinstance(parsed, dict) else {"result": parsed}
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ProviderCallError(
                503,
                retryable=True,
                detail=f"Upstream provider transport error: {exc}",
            ) from exc

    async def report_usage(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        metric: str,
        quantity: int,
        correlation_id: str,
    ) -> dict[str, Any]:
        return await self._post_json(
            "/v1/billing/meter_events",
            {
                "tenant_id": tenant_id,
                "metric": metric,
                "quantity": quantity,
            },
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )

    async def update_subscription_plan(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        plan_tier: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        return await self._post_json(
            "/v1/subscriptions/plan_change",
            {
                "tenant_id": tenant_id,
                "plan_tier": plan_tier,
            },
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()


class StripeWebhookVerifier:
    """HMAC-SHA256 Stripe webhook verifier (`t=<ts>,v1=<sig>`) with replay protection."""

    def __init__(
        self,
        webhook_secret: str,
        *,
        tolerance_seconds: int = 300,
        time_provider: Callable[[], float] = time.time,
    ) -> None:
        if not webhook_secret:
            raise ValueError("webhook_secret must be non-empty")
        self._secret = webhook_secret.encode("utf-8")
        self._tolerance_seconds = tolerance_seconds
        self._time_provider = time_provider
        self._seen_signatures: dict[str, int] = {}

    def sign(self, payload: bytes, *, timestamp: int | None = None) -> str:
        ts = int(self._time_provider()) if timestamp is None else int(timestamp)
        signed_payload = f"{ts}.".encode("utf-8") + payload
        digest = hmac.new(self._secret, signed_payload, hashlib.sha256).hexdigest()
        return f"t={ts},v1={digest}"

    def _prune_replay_cache(self, now_ts: int) -> None:
        cutoff = now_ts - self._tolerance_seconds
        expired = [key for key, seen_ts in self._seen_signatures.items() if seen_ts < cutoff]
        for key in expired:
            del self._seen_signatures[key]

    def verify(
        self,
        payload: bytes,
        signature_header: str | None,
        *,
        event_id: str | None = None,
    ) -> int:
        if not signature_header or not signature_header.strip():
            raise WebhookSignatureError("Missing Stripe-Signature header")
        timestamp: int | None = None
        v1_signatures: list[str] = []
        for part in signature_header.split(","):
            key, sep, value = part.strip().partition("=")
            if not sep:
                continue
            if key == "t":
                if not value.isdigit():
                    raise WebhookSignatureError("Invalid timestamp in Stripe-Signature header")
                timestamp = int(value)
            elif key == "v1" and value:
                v1_signatures.append(value.lower())
        if timestamp is None or not v1_signatures:
            raise WebhookSignatureError(
                "Malformed Stripe-Signature header; expected t=<ts>,v1=<sig>"
            )
        now_ts = int(self._time_provider())
        if abs(now_ts - timestamp) > self._tolerance_seconds:
            raise WebhookSignatureError(
                "Stripe webhook timestamp outside allowed replay tolerance window"
            )
        signed_payload = f"{timestamp}.".encode("utf-8") + payload
        expected_sig = hmac.new(self._secret, signed_payload, hashlib.sha256).hexdigest()
        matched_sig: str | None = None
        for candidate in v1_signatures:
            if hmac.compare_digest(expected_sig, candidate):
                matched_sig = candidate
                break
        if matched_sig is None:
            raise WebhookSignatureError("Stripe webhook HMAC-SHA256 signature mismatch")
        self._prune_replay_cache(now_ts)
        replay_key = f"evt:{event_id}" if event_id else f"sig:{timestamp}:{matched_sig}"
        if replay_key in self._seen_signatures:
            raise WebhookSignatureError("Stripe webhook replay detected")
        self._seen_signatures[replay_key] = timestamp
        return timestamp


class BillingRepository:
    """SQLite persistence for `supervideodownloader_billing_entitlements_f20`."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {ENTITY_TABLE} (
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
                CREATE INDEX IF NOT EXISTS idx_{ENTITY_TABLE}_tenant_created
                ON {ENTITY_TABLE} (tenant_id, created_at)
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{ENTITY_TABLE}_tenant_status
                ON {ENTITY_TABLE} (tenant_id, status)
                """
            )

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> BillingRepository:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> BillingEntitlementRecord:
        return BillingEntitlementRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def insert_or_get_idempotent(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
        created_at: str | None = None,
    ) -> tuple[BillingEntitlementRecord, bool]:
        """Insert a record or return existing idempotent match; raise 409 on checksum conflict."""
        now_iso = created_at or datetime.now(UTC).isoformat()
        payload_json = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        checksum = compute_audit_checksum(payload)
        existing_row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        if existing_row is not None:
            existing = self._row_to_record(existing_row)
            if existing.audit_checksum != checksum:
                raise IdempotencyConflictError(
                    f"Idempotency-Key '{idempotency_key}' already used with a different payload"
                )
            return existing, False
        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_TABLE} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    checksum,
                    now_iso,
                    now_iso,
                ),
            )
        record = BillingEntitlementRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        return record, True

    def update_status(
        self, *, tenant_id: str, record_id: str, status: str
    ) -> BillingEntitlementRecord | None:
        now_iso = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.execute(
                f"""
                UPDATE {ENTITY_TABLE}
                SET status = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (status, now_iso, tenant_id, record_id),
            )
        return self.get_by_id(tenant_id=tenant_id, record_id=record_id)

    def get_by_id(
        self, *, tenant_id: str, record_id: str
    ) -> BillingEntitlementRecord | None:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE}
            WHERE tenant_id = ? AND id = ?
            """,
            (tenant_id, record_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_records(
        self,
        *,
        tenant_id: str,
        limit: int = 100,
        record_type: str | None = None,
    ) -> list[BillingEntitlementRecord]:
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
            """,
            (tenant_id, limit),
        ).fetchall()
        records = [self._row_to_record(row) for row in rows]
        if record_type is not None:
            records = [
                rec
                for rec in records
                if rec.payload_dict().get("record_type") == record_type
            ]
        return records

    def list_usage_records(self, *, tenant_id: str) -> list[BillingEntitlementRecord]:
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at ASC, rowid ASC
            """,
            (tenant_id,),
        ).fetchall()
        result: list[BillingEntitlementRecord] = []
        for row in rows:
            rec = self._row_to_record(row)
            if rec.payload_dict().get("record_type") == "usage_meter":
                result.append(rec)
        return result

    def get_latest_plan_tier(self, *, tenant_id: str) -> PlanTier:
        rows = self._conn.execute(
            f"""
            SELECT payload_json
            FROM {ENTITY_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC, rowid DESC
            """,
            (tenant_id,),
        ).fetchall()
        for row in rows:
            payload = json.loads(str(row["payload_json"]))
            if not isinstance(payload, dict):
                continue
            if payload.get("record_type") in {"entitlement_plan", "stripe_webhook"}:
                tier_val = payload.get("plan_tier")
                if isinstance(tier_val, str):
                    try:
                        return PlanTier(tier_val)
                    except ValueError:
                        continue
        return PlanTier.FREE


class WindowedUsageAggregationEngine:
    """Aggregates per-tenant metered usage across sliding or tumbling windows with exact Decimal math."""

    def __init__(
        self,
        repository: BillingRepository,
        *,
        unit_rates_usd: Mapping[str, Decimal] | None = None,
        now_provider: Callable[[], datetime] | None = None,
    ) -> None:
        self._repository = repository
        self._unit_rates = dict(unit_rates_usd or DEFAULT_UNIT_RATES_USD)
        self._now_provider = now_provider or (lambda: datetime.now(UTC))

    def compute_window_bounds(
        self,
        *,
        window_mode: WindowMode,
        window_seconds: int,
        reference_time: datetime | None = None,
    ) -> tuple[datetime, datetime]:
        if window_seconds < 60:
            raise ValidationError("window_seconds must be at least 60")
        now = (reference_time or self._now_provider()).astimezone(UTC)
        if window_mode is WindowMode.SLIDING:
            return now - timedelta(seconds=window_seconds), now
        epoch_sec = int(now.timestamp())
        bucket_start_sec = (epoch_sec // window_seconds) * window_seconds
        bucket_start = datetime.fromtimestamp(bucket_start_sec, tz=UTC)
        bucket_end = bucket_start + timedelta(seconds=window_seconds)
        return bucket_start, bucket_end

    def calculate_cost_usd(self, metric: str, quantity: int) -> Decimal:
        rate = self._unit_rates.get(metric, Decimal("0"))
        return (Decimal(quantity) * rate).quantize(_DECIMAL_QUANT, rounding=ROUND_HALF_UP)

    def aggregate(
        self,
        *,
        tenant_id: str,
        window_mode: WindowMode = WindowMode.SLIDING,
        window_seconds: int = 86_400,
        reference_time: datetime | None = None,
    ) -> UsageAggregationResult:
        window_start, window_end = self.compute_window_bounds(
            window_mode=window_mode,
            window_seconds=window_seconds,
            reference_time=reference_time,
        )
        totals: dict[str, int] = {metric: 0 for metric in METERED_METRICS}
        event_count = 0
        for record in self._repository.list_usage_records(tenant_id=tenant_id):
            payload = record.payload_dict()
            metric = payload.get("metric")
            quantity = payload.get("quantity")
            occurred_str = payload.get("occurred_at") or record.created_at
            if metric not in METERED_METRICS or not isinstance(quantity, int) or quantity < 0:
                continue
            occurred_dt = _parse_iso_datetime(str(occurred_str))
            if window_mode is WindowMode.TUMBLING:
                in_window = window_start <= occurred_dt < window_end
            else:
                in_window = window_start <= occurred_dt <= window_end
            if in_window:
                totals[metric] += quantity
                event_count += 1

        costs_usd: dict[str, Decimal] = {}
        total_cost = Decimal("0.000000")
        for metric, qty in totals.items():
            cost = self.calculate_cost_usd(metric, qty)
            costs_usd[metric] = cost
            total_cost += cost
        total_cost = total_cost.quantize(_DECIMAL_QUANT, rounding=ROUND_HALF_UP)

        return UsageAggregationResult(
            tenant_id=tenant_id,
            window_mode=window_mode,
            window_seconds=window_seconds,
            window_start=window_start.isoformat(),
            window_end=window_end.isoformat(),
            totals=totals,
            costs_usd=costs_usd,
            total_cost_usd=total_cost,
            event_count=event_count,
        )


@dataclass(slots=True)
class _EntitlementCacheEntry:
    plan_tier: PlanTier
    usage_totals: dict[str, int]
    expires_at: float


class CachedEntitlementEvaluator:
    """TTL-cached plan-tier entitlement & quota evaluator (<10ms cached lookup SLA)."""

    def __init__(
        self,
        repository: BillingRepository,
        aggregation_engine: WindowedUsageAggregationEngine,
        *,
        policies: Mapping[PlanTier, PlanTierPolicy] | None = None,
        cache_ttl_seconds: float = 30.0,
        quota_window_seconds: int = 2_592_000,
        feature_flags: StaticFeatureFlags | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._repository = repository
        self._aggregation_engine = aggregation_engine
        self._policies = policies or DEFAULT_PLAN_POLICIES
        self._cache_ttl_seconds = cache_ttl_seconds
        self._quota_window_seconds = quota_window_seconds
        self._feature_flags = feature_flags or StaticFeatureFlags()
        self._clock = clock
        self._cache: dict[str, _EntitlementCacheEntry] = {}

    def invalidate(self, tenant_id: str) -> None:
        self._cache.pop(tenant_id, None)

    def clear_cache(self) -> None:
        self._cache.clear()

    def record_usage_delta(self, tenant_id: str, metric: str, quantity: int) -> None:
        entry = self._cache.get(tenant_id)
        if entry is not None and metric in entry.usage_totals:
            entry.usage_totals[metric] += quantity

    def evaluate(
        self,
        *,
        tenant_id: str,
        feature: str | None = None,
        metric: str | None = None,
        requested_units: int = 0,
        degraded_fallback_used: bool = False,
    ) -> EntitlementDecision:
        start_perf = time.perf_counter()
        if requested_units < 0:
            raise ValidationError("requested_units must be non-negative")
        if metric is not None and metric not in METERED_METRICS:
            raise ValidationError(f"Unsupported metric: {metric}")

        now_mono = self._clock()
        cache_hit = False
        entry: _EntitlementCacheEntry | None = None
        if self._feature_flags.enable_entitlement_cache:
            cached = self._cache.get(tenant_id)
            if cached is not None and now_mono < cached.expires_at:
                entry = cached
                cache_hit = True

        if entry is None:
            plan_tier = self._repository.get_latest_plan_tier(tenant_id=tenant_id)
            agg = self._aggregation_engine.aggregate(
                tenant_id=tenant_id,
                window_mode=WindowMode.SLIDING,
                window_seconds=self._quota_window_seconds,
            )
            entry = _EntitlementCacheEntry(
                plan_tier=plan_tier,
                usage_totals=dict(agg.totals),
                expires_at=now_mono + self._cache_ttl_seconds,
            )
            if self._feature_flags.enable_entitlement_cache:
                self._cache[tenant_id] = entry

        policy = self._policies[entry.plan_tier]
        allowed = True
        reason = "allowed"
        if feature is not None and feature not in policy.feature_gates:
            allowed = False
            reason = f"feature_not_enabled_for_tier:{entry.plan_tier.value}"

        current_usage = entry.usage_totals.get(metric, 0) if metric else 0
        soft_cap = policy.soft_caps.get(metric) if metric else None
        hard_cap = policy.hard_caps.get(metric) if metric else None
        projected = current_usage + requested_units

        soft_cap_exceeded = soft_cap is not None and projected > soft_cap
        hard_cap_exceeded = hard_cap is not None and projected > hard_cap
        remaining_units = (
            max(0, hard_cap - current_usage) if hard_cap is not None else None
        )

        if hard_cap_exceeded:
            allowed = False
            reason = "hard_quota_exceeded"
        elif allowed and soft_cap_exceeded:
            reason = "soft_quota_warning"

        latency_ms = (time.perf_counter() - start_perf) * 1000.0
        return EntitlementDecision(
            tenant_id=tenant_id,
            plan_tier=entry.plan_tier,
            allowed=allowed,
            feature=feature,
            metric=metric,
            requested_units=requested_units,
            current_usage=current_usage,
            soft_cap=soft_cap,
            hard_cap=hard_cap,
            soft_cap_exceeded=soft_cap_exceeded,
            hard_cap_exceeded=hard_cap_exceeded,
            remaining_units=remaining_units,
            enabled_features=tuple(sorted(policy.feature_gates)),
            cache_hit=cache_hit,
            degraded_fallback_used=degraded_fallback_used,
            latency_ms=latency_ms,
            reason=reason,
        )


class StripeUsageMeteringSelfServeBillingAdapter:
    """Thin-adapter orchestrating R13-F20 metering, entitlements, webhooks, and telemetry."""

    def __init__(
        self,
        *,
        repository: BillingRepository,
        provider_client: BillingProviderClient | None = None,
        webhook_verifier: StripeWebhookVerifier | None = None,
        rbac_authorizer: RBACAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel_buffer: OTelSpanRingBuffer | None = None,
        feature_flags: StaticFeatureFlags | None = None,
        aggregation_engine: WindowedUsageAggregationEngine | None = None,
        entitlement_evaluator: CachedEntitlementEvaluator | None = None,
        max_retries: int = 3,
        retry_base_delay_seconds: float = 0.015,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.repository = repository
        self.provider_client = provider_client
        self.webhook_verifier = webhook_verifier
        self.rbac = rbac_authorizer or RBACAuthorizer()
        self.circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=5, recovery_timeout_seconds=30.0
        )
        self.otel_buffer = otel_buffer or OTelSpanRingBuffer(max_size=1000)
        self.feature_flags = feature_flags or StaticFeatureFlags()
        self.aggregation_engine = aggregation_engine or WindowedUsageAggregationEngine(
            repository
        )
        self.entitlement_evaluator = entitlement_evaluator or CachedEntitlementEvaluator(
            repository,
            self.aggregation_engine,
            feature_flags=self.feature_flags,
        )
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay_seconds
        self._sleep = sleep_fn
        self._jitter = jitter_fn
        self._sse_events: dict[str, deque[CloudEventEnvelope]] = {}

    async def close(self) -> None:
        self.repository.close()
        if self.provider_client is not None:
            await self.provider_client.close()

    def _emit_span(
        self,
        name: str,
        *,
        start_perf: float,
        status: str = "OK",
        attributes: Mapping[str, Any] | None = None,
    ) -> OTelSpan:
        trace_id = secrets.token_hex(16)
        span_id = secrets.token_hex(8)
        if not self.feature_flags.enable_otel_ring_buffer:
            now_iso = datetime.now(UTC).isoformat()
            return OTelSpan(
                trace_id=trace_id,
                span_id=span_id,
                name=name,
                start_time=now_iso,
                end_time=now_iso,
                duration_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
                status=status,
                attributes=dict(attributes or {}),
            )
        return self.otel_buffer.record(
            name,
            start_perf=start_perf,
            status=status,
            attributes=attributes,
            trace_id=trace_id,
            span_id=span_id,
        )

    def _build_cloudevent(
        self,
        *,
        tenant_id: str,
        subject: str,
        correlation_id: str,
        audit_checksum: str,
        span: OTelSpan,
        data: Mapping[str, Any],
    ) -> CloudEventEnvelope:
        envelope = CloudEventEnvelope(
            specversion="1.0",
            id=f"evt_{uuid.uuid4().hex}",
            source=ENDPOINT_PREFIX,
            type=CLOUDEVENT_TYPE,
            time=datetime.now(UTC).isoformat(),
            datacontenttype="application/json",
            subject=subject,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            contract=CONTRACT_NAME,
            owner=OWNER_ID,
            feature_id=FEATURE_ID,
            otel_trace_id=span.trace_id,
            otel_span_id=span.span_id,
            audit_checksum=audit_checksum,
            data=data,
        )
        tenant_queue = self._sse_events.setdefault(tenant_id, deque(maxlen=100))
        tenant_queue.append(envelope)
        return envelope

    def get_tenant_events(self, tenant_id: str) -> list[CloudEventEnvelope]:
        return list(self._sse_events.get(tenant_id, ()))

    async def _call_provider_with_resilience(
        self,
        operation: Callable[[], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        last_error: ProviderCallError | None = None
        for attempt in range(self._max_retries + 1):
            self.circuit_breaker.before_call()
            try:
                result = await operation()
                self.circuit_breaker.record_success()
                return result
            except ProviderCallError as exc:
                last_error = exc
                if exc.retryable:
                    self.circuit_breaker.record_failure()
                if not exc.retryable or attempt >= self._max_retries:
                    raise
                if self.circuit_breaker.state is CircuitBreakerState.OPEN:
                    raise
                delay = self._retry_base_delay * (2**attempt)
                jittered = max(0.0, delay + self._jitter(0.0, self._retry_base_delay))
                await self._sleep(jittered)
        assert last_error is not None
        raise last_error

    async def ingest_usage_event(
        self,
        event: UsageEventInput,
        *,
        principal_id: str,
        role: str,
    ) -> tuple[dict[str, Any], int]:
        start_perf = time.perf_counter()
        self.rbac.authorize_write(
            tenant_id=event.tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:meter:write",
        )
        if not self.feature_flags.enable_usage_metering:
            raise ValidationError("Usage metering is disabled by feature flag")
        if event.quantity < 0:
            raise ValidationError("Usage quantity must be a non-negative integer")

        estimated_cost = self.aggregation_engine.calculate_cost_usd(
            event.metric.value, event.quantity
        )
        payload: dict[str, Any] = {
            "record_type": "usage_meter",
            "metric": event.metric.value,
            "quantity": event.quantity,
            "estimated_cost_usd": str(estimated_cost),
            "occurred_at": event.occurred_at.astimezone(UTC).isoformat(),
            "metadata": dict(event.metadata),
        }
        record, created = self.repository.insert_or_get_idempotent(
            record_id=f"mtr_{uuid.uuid4().hex}",
            tenant_id=event.tenant_id,
            idempotency_key=event.idempotency_key,
            status="buffered_local",
            payload=payload,
            created_at=event.occurred_at.astimezone(UTC).isoformat(),
        )
        plan_tier = self.repository.get_latest_plan_tier(tenant_id=event.tenant_id)
        if not created:
            span = self._emit_span(
                "r13_f20.usage_meter.idempotent_replay",
                start_perf=start_perf,
                attributes={
                    "tenant_id": event.tenant_id,
                    "metric": event.metric.value,
                    "deduplicated": True,
                },
            )
            return (
                {
                    "record": record.to_dict(),
                    "deduplicated": True,
                    "degraded_fallback_used": record.status == "buffered_local",
                    "correlation_id": event.correlation_id,
                    "otel_trace_id": span.trace_id,
                },
                200,
            )

        self.entitlement_evaluator.record_usage_delta(
            event.tenant_id, event.metric.value, event.quantity
        )

        degraded_fallback_used = False
        error_envelope: ProviderErrorEnvelope | None = None
        final_status = "synced"
        if self.provider_client is not None:
            try:
                await self._call_provider_with_resilience(
                    lambda: self.provider_client.report_usage(  # type: ignore[union-attr]
                        tenant_id=event.tenant_id,
                        idempotency_key=event.idempotency_key,
                        metric=event.metric.value,
                        quantity=event.quantity,
                        correlation_id=event.correlation_id,
                    )
                )
            except ProviderCallError as exc:
                if not self.feature_flags.enable_degraded_fallback:
                    raise
                degraded_fallback_used = True
                final_status = "buffered_local"
                error_envelope = ProviderErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=True,
                    correlation_id=event.correlation_id,
                    details={
                        "upstream_status": exc.status_code,
                        "reason": exc.detail,
                        "buffered_record_id": record.id,
                        "circuit_breaker_state": self.circuit_breaker.state.value,
                    },
                )
        else:
            final_status = "synced"

        updated = (
            self.repository.update_status(
                tenant_id=event.tenant_id, record_id=record.id, status=final_status
            )
            or record
        )
        span = self._emit_span(
            "r13_f20.usage_meter.ingest",
            start_perf=start_perf,
            status="DEGRADED" if degraded_fallback_used else "OK",
            attributes={
                "tenant_id": event.tenant_id,
                "metric": event.metric.value,
                "quantity": event.quantity,
                "degraded_fallback_used": degraded_fallback_used,
            },
        )
        cloudevent = self._build_cloudevent(
            tenant_id=event.tenant_id,
            subject=f"usage/{updated.id}",
            correlation_id=event.correlation_id,
            audit_checksum=updated.audit_checksum,
            span=span,
            data={
                "event_kind": (
                    "usage_buffered_local" if degraded_fallback_used else "usage_metered"
                ),
                "record_id": updated.id,
                "idempotency_key": updated.idempotency_key,
                "status": updated.status,
                "plan_tier": plan_tier.value,
                "metric": event.metric.value,
                "quantity": event.quantity,
                "estimated_cost_usd": str(estimated_cost),
                "window_mode": None,
                "window_seconds": None,
                "allowed": None,
                "soft_cap_exceeded": None,
                "hard_cap_exceeded": None,
                "cache_hit": None,
                "latency_ms": round(span.duration_ms, 4),
                "degraded_fallback_used": degraded_fallback_used,
                "error_code": (
                    PROVIDER_UNAVAILABLE_CODE if degraded_fallback_used else None
                ),
            },
        )
        response: dict[str, Any] = {
            "record": updated.to_dict(),
            "deduplicated": False,
            "degraded_fallback_used": degraded_fallback_used,
            "correlation_id": event.correlation_id,
            "cloudevent": cloudevent.to_dict(),
        }
        if error_envelope is not None:
            response["error"] = error_envelope.to_dict()
        return response, 201

    def evaluate_entitlement(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        zed_token: str | None = None,
        feature: str | None = None,
        metric: str | None = None,
        requested_units: int = 0,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        start_perf = time.perf_counter()
        self.rbac.authorize_read(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:read",
            zed_token=zed_token,
        )
        degraded = self.circuit_breaker.state is CircuitBreakerState.OPEN
        decision = self.entitlement_evaluator.evaluate(
            tenant_id=tenant_id,
            feature=feature,
            metric=metric,
            requested_units=requested_units,
            degraded_fallback_used=degraded,
        )
        span = self._emit_span(
            "r13_f20.entitlement.evaluate",
            start_perf=start_perf,
            status="DEGRADED" if degraded else "OK",
            attributes={
                "tenant_id": tenant_id,
                "plan_tier": decision.plan_tier.value,
                "cache_hit": decision.cache_hit,
                "allowed": decision.allowed,
            },
        )
        corr_id = correlation_id or f"corr_{uuid.uuid4().hex[:12]}"
        result: dict[str, Any] = {
            "entitlement": decision.to_dict(),
            "correlation_id": corr_id,
            "otel_trace_id": span.trace_id,
        }
        if degraded:
            result["error"] = ProviderErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=corr_id,
                details={"circuit_breaker_state": self.circuit_breaker.state.value},
            ).to_dict()
        return result

    def get_usage_summary(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        zed_token: str | None = None,
        window_mode: WindowMode = WindowMode.SLIDING,
        window_seconds: int = 86_400,
        reference_time: datetime | None = None,
    ) -> dict[str, Any]:
        start_perf = time.perf_counter()
        self.rbac.authorize_read(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:read",
            zed_token=zed_token,
        )
        summary = self.aggregation_engine.aggregate(
            tenant_id=tenant_id,
            window_mode=window_mode,
            window_seconds=window_seconds,
            reference_time=reference_time,
        )
        self._emit_span(
            "r13_f20.usage.aggregate",
            start_perf=start_perf,
            attributes={
                "tenant_id": tenant_id,
                "window_mode": window_mode.value,
                "window_seconds": window_seconds,
                "event_count": summary.event_count,
            },
        )
        return summary.to_dict()

    async def change_plan(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        plan_tier: PlanTier,
        principal_id: str,
        role: str,
        correlation_id: str,
    ) -> tuple[dict[str, Any], int]:
        start_perf = time.perf_counter()
        self.rbac.authorize_write(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:plan:write",
        )
        payload = {
            "record_type": "entitlement_plan",
            "plan_tier": plan_tier.value,
            "changed_by": principal_id,
        }
        record, created = self.repository.insert_or_get_idempotent(
            record_id=f"pln_{uuid.uuid4().hex}",
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status="active",
            payload=payload,
        )
        if not created:
            return (
                {
                    "record": record.to_dict(),
                    "deduplicated": True,
                    "plan_tier": plan_tier.value,
                    "correlation_id": correlation_id,
                },
                200,
            )

        degraded_fallback_used = False
        error_envelope: ProviderErrorEnvelope | None = None
        if self.provider_client is not None:
            try:
                await self._call_provider_with_resilience(
                    lambda: self.provider_client.update_subscription_plan(  # type: ignore[union-attr]
                        tenant_id=tenant_id,
                        idempotency_key=idempotency_key,
                        plan_tier=plan_tier.value,
                        correlation_id=correlation_id,
                    )
                )
            except ProviderCallError as exc:
                degraded_fallback_used = True
                self.repository.update_status(
                    tenant_id=tenant_id, record_id=record.id, status="degraded"
                )
                error_envelope = ProviderErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=True,
                    correlation_id=correlation_id,
                    details={
                        "upstream_status": exc.status_code,
                        "reason": exc.detail,
                        "circuit_breaker_state": self.circuit_breaker.state.value,
                    },
                )

        self.entitlement_evaluator.invalidate(tenant_id)
        refreshed = (
            self.repository.get_by_id(tenant_id=tenant_id, record_id=record.id) or record
        )
        span = self._emit_span(
            "r13_f20.plan.change",
            start_perf=start_perf,
            status="DEGRADED" if degraded_fallback_used else "OK",
            attributes={"tenant_id": tenant_id, "plan_tier": plan_tier.value},
        )
        cloudevent = self._build_cloudevent(
            tenant_id=tenant_id,
            subject=f"plan/{refreshed.id}",
            correlation_id=correlation_id,
            audit_checksum=refreshed.audit_checksum,
            span=span,
            data={
                "event_kind": "plan_changed",
                "record_id": refreshed.id,
                "idempotency_key": refreshed.idempotency_key,
                "status": refreshed.status,
                "plan_tier": plan_tier.value,
                "metric": None,
                "quantity": None,
                "estimated_cost_usd": None,
                "window_mode": None,
                "window_seconds": None,
                "allowed": None,
                "soft_cap_exceeded": None,
                "hard_cap_exceeded": None,
                "cache_hit": None,
                "latency_ms": round(span.duration_ms, 4),
                "degraded_fallback_used": degraded_fallback_used,
                "error_code": (
                    PROVIDER_UNAVAILABLE_CODE if degraded_fallback_used else None
                ),
            },
        )
        body: dict[str, Any] = {
            "record": refreshed.to_dict(),
            "deduplicated": False,
            "plan_tier": plan_tier.value,
            "degraded_fallback_used": degraded_fallback_used,
            "correlation_id": correlation_id,
            "cloudevent": cloudevent.to_dict(),
        }
        if error_envelope is not None:
            body["error"] = error_envelope.to_dict()
        return body, 201

    def handle_stripe_webhook(
        self,
        *,
        raw_body: bytes,
        signature_header: str | None,
        correlation_id: str,
    ) -> tuple[dict[str, Any], int]:
        start_perf = time.perf_counter()
        if not self.feature_flags.enable_stripe_webhooks:
            raise ValidationError("Stripe webhooks are disabled by feature flag")
        if self.webhook_verifier is None:
            raise WebhookSignatureError("Stripe webhook verifier is not configured")
        try:
            event_obj = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("Webhook body must be valid UTF-8 JSON") from exc
        if not isinstance(event_obj, dict):
            raise ValidationError("Webhook body must be a JSON object")

        event_id = str(event_obj.get("id") or "").strip()
        if not event_id:
            raise ValidationError("Stripe webhook payload missing event id")
        self.webhook_verifier.verify(raw_body, signature_header, event_id=event_id)

        event_type = str(event_obj.get("type") or "").strip()
        data_obj = event_obj.get("data", {}).get("object", {})
        if not isinstance(data_obj, dict):
            raise ValidationError("Stripe webhook missing data.object")
        metadata = data_obj.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
        tenant_id = _validate_tenant_id(metadata.get("tenant_id"))
        raw_tier = str(
            metadata.get("plan_tier") or data_obj.get("plan_tier") or PlanTier.FREE.value
        ).lower()
        if event_type == "customer.subscription.deleted":
            plan_tier = PlanTier.FREE
        else:
            try:
                plan_tier = PlanTier(raw_tier)
            except ValueError as exc:
                raise ValidationError(f"Unsupported plan_tier '{raw_tier}'") from exc

        payload = {
            "record_type": "stripe_webhook",
            "stripe_event_id": event_id,
            "stripe_event_type": event_type,
            "plan_tier": plan_tier.value,
        }
        record, created = self.repository.insert_or_get_idempotent(
            record_id=f"whk_{uuid.uuid4().hex}",
            tenant_id=tenant_id,
            idempotency_key=f"stripe:{event_id}",
            status="webhook_applied",
            payload=payload,
        )
        self.entitlement_evaluator.invalidate(tenant_id)
        span = self._emit_span(
            "r13_f20.stripe_webhook.process",
            start_perf=start_perf,
            attributes={
                "tenant_id": tenant_id,
                "stripe_event_type": event_type,
                "plan_tier": plan_tier.value,
            },
        )
        cloudevent = self._build_cloudevent(
            tenant_id=tenant_id,
            subject=f"webhook/{event_id}",
            correlation_id=correlation_id,
            audit_checksum=record.audit_checksum,
            span=span,
            data={
                "event_kind": "stripe_webhook_processed",
                "record_id": record.id,
                "idempotency_key": record.idempotency_key,
                "status": record.status,
                "plan_tier": plan_tier.value,
                "metric": None,
                "quantity": None,
                "estimated_cost_usd": None,
                "window_mode": None,
                "window_seconds": None,
                "allowed": None,
                "soft_cap_exceeded": None,
                "hard_cap_exceeded": None,
                "cache_hit": None,
                "latency_ms": round(span.duration_ms, 4),
                "degraded_fallback_used": False,
                "error_code": None,
            },
        )
        return (
            {
                "record": record.to_dict(),
                "plan_tier": plan_tier.value,
                "deduplicated": not created,
                "correlation_id": correlation_id,
                "cloudevent": cloudevent.to_dict(),
            },
            201 if created else 200,
        )

    def get_record(
        self,
        *,
        tenant_id: str,
        record_id: str,
        principal_id: str,
        role: str,
        zed_token: str | None = None,
    ) -> BillingEntitlementRecord | None:
        self.rbac.authorize_read(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:read",
            zed_token=zed_token,
        )
        return self.repository.get_by_id(tenant_id=tenant_id, record_id=record_id)

    def list_records(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        zed_token: str | None = None,
        limit: int = 100,
    ) -> list[BillingEntitlementRecord]:
        self.rbac.authorize_read(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:read",
            zed_token=zed_token,
        )
        return self.repository.list_records(tenant_id=tenant_id, limit=limit)


ADAPTER_APP_KEY: web.AppKey[StripeUsageMeteringSelfServeBillingAdapter] = web.AppKey(
    "r13_f20_stripe_usage_metering_adapter",
    StripeUsageMeteringSelfServeBillingAdapter,
)


def _extract_auth_headers(request: web.Request) -> tuple[str, str, str, str | None, str]:
    tenant_id = _validate_tenant_id(request.headers.get("X-Tenant-Id"))
    principal_id = (request.headers.get("X-Principal-Id") or "").strip()
    role = (request.headers.get("X-RBAC-Role") or "").strip()
    zed_token = request.headers.get("X-Zed-Token")
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    return tenant_id, principal_id, role, zed_token, correlation_id


def _error_json(status: int, code: str, message: str, correlation_id: str) -> web.Response:
    return web.json_response(
        {"code": code, "message": message, "correlation_id": correlation_id},
        status=status,
    )


async def _handle_ingest_usage(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, _, correlation_id = _extract_auth_headers(request)
        idempotency_key = _validate_idempotency_key(request.headers.get("Idempotency-Key"))
        body = await request.json()
        if not isinstance(body, dict):
            raise ValidationError("Request body must be a JSON object")
        raw_metric = body.get("metric")
        if not isinstance(raw_metric, str) or raw_metric not in METERED_METRICS:
            raise ValidationError(f"Invalid metric '{raw_metric}'")
        quantity = body.get("quantity")
        if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 0:
            raise ValidationError("quantity must be a non-negative integer")
        occurred_at = _parse_iso_datetime(body.get("occurred_at"))
        raw_meta = body.get("metadata") or {}
        if not isinstance(raw_meta, dict):
            raise ValidationError("metadata must be an object")
        event = UsageEventInput(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            metric=MeteredMetric(raw_metric),
            quantity=quantity,
            occurred_at=occurred_at,
            correlation_id=correlation_id,
            metadata={str(k): str(v) for k, v in raw_meta.items()},
        )
        result, status_code = await adapter.ingest_usage_event(
            event, principal_id=principal_id, role=role
        )
        return web.json_response(result, status=status_code)
    except ValidationError as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except json.JSONDecodeError:
        return _error_json(400, "INVALID_JSON", "Malformed JSON body", correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)
    except IdempotencyConflictError as exc:
        return _error_json(409, "IDEMPOTENCY_CONFLICT", str(exc), correlation_id)
    except ProviderCallError as exc:
        envelope = ProviderErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=exc.retryable,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details={"reason": exc.detail, "upstream_status": exc.status_code},
        )
        return web.json_response(envelope.to_dict(), status=503)


async def _handle_list_records(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_headers(
            request
        )
        limit_str = request.query.get("limit", "100")
        limit = max(1, min(500, int(limit_str)))
        records = adapter.list_records(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            zed_token=zed_token,
            limit=limit,
        )
        return web.json_response(
            {
                "tenant_id": tenant_id,
                "records": [rec.to_dict() for rec in records],
                "count": len(records),
                "correlation_id": correlation_id,
            },
            status=200,
        )
    except (ValidationError, ValueError) as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)


async def _handle_get_record(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_headers(
            request
        )
        record_id = request.match_info["record_id"]
        record = adapter.get_record(
            tenant_id=tenant_id,
            record_id=record_id,
            principal_id=principal_id,
            role=role,
            zed_token=zed_token,
        )
        if record is None:
            return _error_json(404, "NOT_FOUND", "Billing record not found", correlation_id)
        return web.json_response(
            {"record": record.to_dict(), "correlation_id": correlation_id},
            status=200,
        )
    except ValidationError as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)


async def _handle_get_entitlements(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_headers(
            request
        )
        feature = request.query.get("feature") or None
        metric = request.query.get("metric") or None
        req_units_raw = request.query.get("requested_units", "0")
        requested_units = int(req_units_raw)
        result = adapter.evaluate_entitlement(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            zed_token=zed_token,
            feature=feature,
            metric=metric,
            requested_units=requested_units,
            correlation_id=correlation_id,
        )
        return web.json_response(result, status=200)
    except (ValidationError, ValueError) as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)


async def _handle_get_usage(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_headers(
            request
        )
        mode_str = request.query.get("window_mode", WindowMode.SLIDING.value)
        window_mode = WindowMode(mode_str)
        window_seconds = int(request.query.get("window_seconds", "86400"))
        summary = adapter.get_usage_summary(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            zed_token=zed_token,
            window_mode=window_mode,
            window_seconds=window_seconds,
        )
        summary["correlation_id"] = correlation_id
        return web.json_response(summary, status=200)
    except (ValidationError, ValueError) as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)


async def _handle_plan_change(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, _, correlation_id = _extract_auth_headers(request)
        idempotency_key = _validate_idempotency_key(request.headers.get("Idempotency-Key"))
        body = await request.json()
        if not isinstance(body, dict):
            raise ValidationError("Request body must be a JSON object")
        raw_tier = body.get("plan_tier")
        if not isinstance(raw_tier, str):
            raise ValidationError("plan_tier is required")
        plan_tier = PlanTier(raw_tier.lower())
        result, status_code = await adapter.change_plan(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            plan_tier=plan_tier,
            principal_id=principal_id,
            role=role,
            correlation_id=correlation_id,
        )
        return web.json_response(result, status=status_code)
    except (ValidationError, ValueError, json.JSONDecodeError) as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)
    except IdempotencyConflictError as exc:
        return _error_json(409, "IDEMPOTENCY_CONFLICT", str(exc), correlation_id)


async def _handle_stripe_webhook(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        raw_body = await request.read()
        sig_header = request.headers.get("Stripe-Signature")
        result, status_code = adapter.handle_stripe_webhook(
            raw_body=raw_body,
            signature_header=sig_header,
            correlation_id=correlation_id,
        )
        return web.json_response(result, status=status_code)
    except WebhookSignatureError as exc:
        return _error_json(401, "INVALID_WEBHOOK_SIGNATURE", str(exc), correlation_id)
    except ValidationError as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except IdempotencyConflictError as exc:
        return _error_json(409, "IDEMPOTENCY_CONFLICT", str(exc), correlation_id)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = (
        request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex[:12]}"
    ).strip()
    try:
        tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_headers(
            request
        )
        adapter.rbac.authorize_read(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="billing:read",
            zed_token=zed_token,
        )
    except ValidationError as exc:
        return _error_json(400, "INVALID_REQUEST", str(exc), correlation_id)
    except RBACDeniedError as exc:
        return _error_json(403, "RBAC_DENIED", str(exc), correlation_id)

    if not adapter.feature_flags.enable_sse_streaming:
        return _error_json(503, "SSE_DISABLED", "SSE streaming is disabled", correlation_id)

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
    await response.write(b"retry: 3000\n\n")
    events = adapter.get_tenant_events(tenant_id)
    for event in events:
        payload_line = json.dumps(event.to_dict(), separators=(",", ":"))
        chunk = (
            f"id: {event.id}\n"
            f"event: {CLOUDEVENT_TYPE}\n"
            f"data: {payload_line}\n\n"
        ).encode("utf-8")
        await response.write(chunk)
    summary_payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "events_emitted": len(events),
            "status": "stream_complete",
            "correlation_id": correlation_id,
        },
        separators=(",", ":"),
    )
    await response.write(
        f"event: billing.progress\ndata: {summary_payload}\n\n".encode("utf-8")
    )
    await response.write_eof()
    return response


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract": CONTRACT_NAME,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "circuit_breaker_state": adapter.circuit_breaker.state.value,
            "otel_buffered_spans": len(adapter.otel_buffer),
            "otel_total_emitted": adapter.otel_buffer.total_emitted,
            "feature_flags": adapter.feature_flags.to_dict(),
        },
        status=200,
    )


async def _cleanup_billing_adapter(app: web.Application) -> None:
    adapter = app.get(ADAPTER_APP_KEY)
    if adapter is not None:
        await adapter.close()


def register_billing_routes(
    app: web.Application,
    adapter: StripeUsageMeteringSelfServeBillingAdapter,
) -> None:
    """Register R13-F20 billing REST and SSE routes onto an aiohttp Application."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_get(f"{ENDPOINT_PREFIX}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_PREFIX}/entitlements", _handle_get_entitlements)
    app.router.add_get(f"{ENDPOINT_PREFIX}/usage", _handle_get_usage)
    app.router.add_get(f"{ENDPOINT_PREFIX}/stream", _handle_sse_stream)
    app.router.add_post(f"{ENDPOINT_PREFIX}/webhooks/stripe", _handle_stripe_webhook)
    app.router.add_post(f"{ENDPOINT_PREFIX}/plan-change", _handle_plan_change)
    app.router.add_post(ENDPOINT_PREFIX, _handle_ingest_usage)
    app.router.add_get(ENDPOINT_PREFIX, _handle_list_records)
    app.router.add_get(f"{ENDPOINT_PREFIX}/{{record_id}}", _handle_get_record)
    app.on_cleanup.append(_cleanup_billing_adapter)


def create_billing_app(
    adapter: StripeUsageMeteringSelfServeBillingAdapter,
) -> web.Application:
    """Create a standalone aiohttp Application wired with R13-F20 billing routes."""
    app = web.Application()
    register_billing_routes(app, adapter)
    return app
