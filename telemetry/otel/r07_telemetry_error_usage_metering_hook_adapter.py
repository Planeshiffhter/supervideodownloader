"""R13-F11: R07 Telemetry, Error & Usage Metering Hook (THIN-ADAPTER, OWN-14).

Implements a lightweight OpenTelemetry thin adapter over R07
``contracts.telemetry.otel.v1`` featuring:
- Deterministic head + tail-based adaptive sampling preserving 100% of error,
  high-latency, and cost-anomaly traces while sampling baseline traffic.
- Per-tenant sliding SLO window aggregation & usage metering (error budget
  burn rate, P95 latency, metered bytes/tokens/requests, usage cost).
- [SES-1] Tenant isolation, ``Idempotency-Key`` deduplication (201/200/409),
  cross-tenant IDOR protection (404), SSRF protection on R07 OTLP collector
  URLs, standalone RBAC + 60s ``ZedToken`` read cache, and fail-closed writes.
- [SES-2] Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx,
  structured ``OWN14_PROVIDER_UNAVAILABLE`` error envelope, and non-blocking
  1000-event local ring-buffer fallback (<500ms).
- aiohttp REST + SSE streaming endpoint at
  ``/api/v2/supervideodownloader/r07-telemetry-error-usage-metering-hook``.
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
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

FEATURE_ID = "R13-F11"
OWNER_ID = "R07"
OWN_CONTRACT = "OWN-14"
CONTRACT_ID = "contracts.telemetry.otel.v1"
CLOUDEVENT_TYPE = "com.aether.r13.r07_telemetry_error_usage_metering_hook.v1"
ENDPOINT_PATH = "/api/v2/supervideodownloader/r07-telemetry-error-usage-metering-hook"
DATASCHEMA_URI = (
    "https://aether.dev/contracts/own-14/"
    "com.aether.r13.r07_telemetry_error_usage_metering_hook.v1.schema.json"
)
SQLITE_TABLE = "supervideodownloader_telemetry_slo_windows_f11"
PROVIDER_UNAVAILABLE_CODE = "OWN14_PROVIDER_UNAVAILABLE"

DEFAULT_RING_BUFFER_CAPACITY = 1000
DEFAULT_CB_FAILURE_THRESHOLD = 5
DEFAULT_CB_RECOVERY_TIMEOUT_S = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_ZEDTOKEN_TTL_S = 60.0

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_SPAN_STATUSES = frozenset({"OK", "ERROR", "UNSET"})
_VALID_RECORD_STATUSES = frozenset(
    {"RECORDED", "DEGRADED_BUFFERED", "FLUSHED", "WINDOW_CLOSED"}
)
_VALID_POLICY_REASONS = frozenset(
    {
        "TAIL_ERROR",
        "TAIL_HIGH_LATENCY",
        "TAIL_COST_ANOMALY",
        "HEAD_BASELINE",
        "HEAD_DROPPED",
    }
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
_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"telemetry:read"}),
    "telemetry_reader": frozenset({"telemetry:read"}),
    "operator": frozenset({"telemetry:read", "telemetry:write"}),
    "telemetry_writer": frozenset({"telemetry:read", "telemetry:write"}),
    "admin": frozenset({"telemetry:read", "telemetry:write", "telemetry:admin"}),
}

ResolverFn = Callable[[str, int], list[tuple[Any, ...]]]
TransportFn = Callable[[str, dict[str, Any], dict[str, str], float], Awaitable[tuple[int, str]]]
PolicyBackendFn = Callable[["AuthPrincipal", str, str], bool]


class SsrfBlockedError(ValueError):
    """Raised when an upstream R07 OTLP collector URL fails SSRF validation."""


class AuthorizationError(PermissionError):
    """Raised when RBAC or fail-closed write authorization denies access."""


class ValidationError(ValueError):
    """Raised when an incoming telemetry payload or CloudEvent is invalid."""


def _utc_now_iso(clock: Callable[[], float] | None = None) -> str:
    ts = clock() if clock is not None else time.time()
    return datetime.fromtimestamp(ts, tz=UTC).isoformat()


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_audit_checksum(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest normalized via app.checksum."""
    digest = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
    return parseChecksum(digest)


def verify_audit_checksum(payload: Any, expected_checksum: str) -> bool:
    """Verify payload digest against expected checksum using app.checksum.matchChecksum."""
    actual = compute_audit_checksum(payload)
    return matchChecksum({"sha256": actual}, expected_checksum) == "sha256"


@dataclass(frozen=True, slots=True)
class SamplingPolicyConfig:
    """Adaptive head + tail sampling and SLO window parameters."""

    head_sample_rate: float = 0.10
    latency_threshold_ms: float = 1000.0
    cost_anomaly_threshold_usd: float = 1.00
    slo_target_availability: float = 0.999
    slo_window_seconds: int = 300

    def __post_init__(self) -> None:
        if not (0.0 <= self.head_sample_rate <= 1.0):
            raise ValidationError("head_sample_rate must be between 0.0 and 1.0")
        if self.latency_threshold_ms < 0.0:
            raise ValidationError("latency_threshold_ms must be >= 0.0")
        if self.cost_anomaly_threshold_usd < 0.0:
            raise ValidationError("cost_anomaly_threshold_usd must be >= 0.0")
        if not (0.0 < self.slo_target_availability < 1.0):
            raise ValidationError("slo_target_availability must be in (0.0, 1.0)")
        if self.slo_window_seconds < 1:
            raise ValidationError("slo_window_seconds must be >= 1")


@dataclass(frozen=True, slots=True)
class CollectorConfig:
    """Configuration for upstream R07 OTLP collector dispatch & resilience."""

    collector_url: str
    timeout_s: float = 0.12
    max_retries: int = DEFAULT_MAX_RETRIES
    base_backoff_s: float = 0.015
    max_backoff_s: float = 0.06
    fallback_budget_s: float = 0.45
    cb_failure_threshold: int = DEFAULT_CB_FAILURE_THRESHOLD
    cb_recovery_timeout_s: float = DEFAULT_CB_RECOVERY_TIMEOUT_S
    ring_buffer_capacity: int = DEFAULT_RING_BUFFER_CAPACITY
    allow_http_for_testing: bool = False

    def __post_init__(self) -> None:
        if self.timeout_s <= 0.0:
            raise ValidationError("timeout_s must be > 0.0")
        if self.max_retries < 0:
            raise ValidationError("max_retries must be >= 0")
        if self.cb_failure_threshold < 1:
            raise ValidationError("cb_failure_threshold must be >= 1")
        if self.cb_recovery_timeout_s <= 0.0:
            raise ValidationError("cb_recovery_timeout_s must be > 0.0")
        if self.ring_buffer_capacity < 1:
            raise ValidationError("ring_buffer_capacity must be >= 1")
        if self.fallback_budget_s <= 0.0:
            raise ValidationError("fallback_budget_s must be > 0.0")


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Authenticated caller principal extracted from request headers."""

    subject: str
    tenant_id: str
    roles: frozenset[str]
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class TelemetrySpanRecord:
    """Lightweight immutable OTel span & usage metering record."""

    trace_id: str
    span_id: str
    operation_name: str
    status: str
    duration_ms: float
    usage_cost_usd: float = 0.0
    metered_bytes: int = 0
    metered_tokens: int = 0
    metered_requests: int = 1
    error_code: str | None = None
    attributes: tuple[tuple[str, str], ...] = ()
    recorded_at: str = ""

    def __post_init__(self) -> None:
        if not self.trace_id or not self.span_id or not self.operation_name:
            raise ValidationError("trace_id, span_id, and operation_name are required")
        if self.status not in _VALID_SPAN_STATUSES:
            raise ValidationError(f"Unsupported span status: {self.status!r}")
        if self.duration_ms < 0.0 or not math.isfinite(self.duration_ms):
            raise ValidationError("duration_ms must be a finite number >= 0.0")
        if self.usage_cost_usd < 0.0 or not math.isfinite(self.usage_cost_usd):
            raise ValidationError("usage_cost_usd must be a finite number >= 0.0")
        if self.metered_bytes < 0 or self.metered_tokens < 0 or self.metered_requests < 0:
            raise ValidationError("metered counters must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "operation_name": self.operation_name,
            "status": self.status,
            "duration_ms": float(self.duration_ms),
            "usage_cost_usd": float(self.usage_cost_usd),
            "metered_bytes": int(self.metered_bytes),
            "metered_tokens": int(self.metered_tokens),
            "metered_requests": int(self.metered_requests),
            "error_code": self.error_code,
            "attributes": dict(self.attributes),
            "recorded_at": self.recorded_at or _utc_now_iso(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, recorded_at: str | None = None) -> TelemetrySpanRecord:
        if not isinstance(data, dict):
            raise ValidationError("Span payload must be a JSON object")
        raw_attrs = data.get("attributes") or {}
        if not isinstance(raw_attrs, dict):
            raise ValidationError("attributes must be a JSON object")
        attrs = tuple(sorted((str(k), str(v)) for k, v in raw_attrs.items()))
        error_code = data.get("error_code")
        if error_code is not None and not isinstance(error_code, str):
            raise ValidationError("error_code must be a string or null")
        try:
            duration_ms = float(data["duration_ms"])
            usage_cost_usd = float(data.get("usage_cost_usd", 0.0))
            metered_bytes = int(data.get("metered_bytes", 0))
            metered_tokens = int(data.get("metered_tokens", 0))
            metered_requests = int(data.get("metered_requests", 1))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError(f"Invalid numeric span field: {exc}") from exc

        return cls(
            trace_id=str(data.get("trace_id", "")).strip(),
            span_id=str(data.get("span_id", "")).strip(),
            operation_name=str(data.get("operation_name", "")).strip(),
            status=str(data.get("status", "OK")).strip().upper(),
            duration_ms=duration_ms,
            usage_cost_usd=usage_cost_usd,
            metered_bytes=metered_bytes,
            metered_tokens=metered_tokens,
            metered_requests=metered_requests,
            error_code=error_code,
            attributes=attrs,
            recorded_at=str(data.get("recorded_at") or recorded_at or _utc_now_iso()),
        )


@dataclass(frozen=True, slots=True)
class SamplingDecision:
    """Result of head + tail adaptive sampling evaluation."""

    sampled: bool
    policy_reason: str
    head_sample_rate: float
    trace_id: str
    hash_bucket: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "sampled": self.sampled,
            "policy_reason": self.policy_reason,
            "head_sample_rate": self.head_sample_rate,
            "trace_id": self.trace_id,
            "hash_bucket": self.hash_bucket,
        }


@dataclass(frozen=True, slots=True)
class SloWindowSnapshot:
    """Per-tenant sliding SLO window and usage metering summary."""

    window_id: str
    tenant_id: str
    window_start: str
    window_end: str
    window_seconds: int
    total_requests: int
    error_requests: int
    error_rate: float
    slo_target_availability: float
    error_budget_burn_rate: float
    p95_latency_ms: float
    total_metered_bytes: int
    total_metered_tokens: int
    total_metered_requests: int
    total_usage_cost_usd: float
    sampled_spans: int
    preserved_anomaly_spans: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_id": self.window_id,
            "tenant_id": self.tenant_id,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "window_seconds": self.window_seconds,
            "total_requests": self.total_requests,
            "error_requests": self.error_requests,
            "error_rate": self.error_rate,
            "slo_target_availability": self.slo_target_availability,
            "error_budget_burn_rate": self.error_budget_burn_rate,
            "p95_latency_ms": self.p95_latency_ms,
            "total_metered_bytes": self.total_metered_bytes,
            "total_metered_tokens": self.total_metered_tokens,
            "total_metered_requests": self.total_metered_requests,
            "total_usage_cost_usd": self.total_usage_cost_usd,
            "sampled_spans": self.sampled_spans,
            "preserved_anomaly_spans": self.preserved_anomaly_spans,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """[SES-2] Structured error envelope for R07 collector degradation."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: tuple[tuple[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class DispatchResult:
    """Outcome of dispatching a CloudEvent to the upstream R07 OTLP collector."""

    delivered: bool
    degraded_fallback_used: bool
    attempts: int
    elapsed_ms: float
    error_envelope: StructuredErrorEnvelope | None = None


@dataclass(frozen=True, slots=True)
class StoredSloRecord:
    """Persisted row in ``supervideodownloader_telemetry_slo_windows_f11``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload: dict[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_collector_url(
    url: str,
    *,
    allow_http_for_testing: bool = False,
    resolver: ResolverFn | None = None,
) -> str:
    """[SES-1] Validate upstream R07 OTLP collector URL against SSRF vectors."""
    if not isinstance(url, str) or not url.strip():
        raise SsrfBlockedError("Collector URL must be a non-empty string")
    parsed = urlparse(url.strip())
    allowed_schemes = {"https", "http"} if allow_http_for_testing else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise SsrfBlockedError(f"Disallowed URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SsrfBlockedError("Embedded credentials in collector URL are forbidden")
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SsrfBlockedError("Collector URL must include a valid hostname")
    if (
        hostname in _BLOCKED_HOSTNAMES
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise SsrfBlockedError(f"Blocked internal/metadata hostname: {hostname!r}")

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            raise SsrfBlockedError(f"Blocked non-public IP address: {hostname!r}")
        return url.strip()

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    resolve_fn = resolver if resolver is not None else socket.getaddrinfo
    try:
        addr_infos = resolve_fn(hostname, port)
    except OSError as exc:
        raise SsrfBlockedError(f"Failed to resolve collector hostname {hostname!r}: {exc}") from exc

    if not addr_infos:
        raise SsrfBlockedError(f"Collector hostname {hostname!r} resolved to no addresses")

    for info in addr_infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if _is_blocked_ip(ip_obj):
            raise SsrfBlockedError(
                f"Collector hostname {hostname!r} resolved to blocked IP {raw_ip!r}"
            )
    return url.strip()


class HeadTailAdaptiveSampler:
    """Lightweight __slots__ head + tail adaptive sampler (<1.5% CPU overhead).

    Tail policy guarantees 100% preservation of:
    1. Error traces (``status == "ERROR"``)
    2. High-latency traces (``duration_ms >= latency_threshold_ms``)
    3. Cost-anomaly traces (``usage_cost_usd >= cost_anomaly_threshold_usd``)
    Baseline normal traces are deterministically head-sampled by ``trace_id``.
    """

    __slots__ = ("_policy",)

    def __init__(self, policy: SamplingPolicyConfig) -> None:
        self._policy = policy

    @property
    def policy(self) -> SamplingPolicyConfig:
        return self._policy

    @staticmethod
    def _hash_trace_bucket(trace_id: str) -> float:
        digest = hashlib.blake2b(trace_id.encode("utf-8"), digest_size=8).digest()
        return int.from_bytes(digest, "big") / 18446744073709551616.0

    def evaluate(self, span: TelemetrySpanRecord) -> SamplingDecision:
        bucket = self._hash_trace_bucket(span.trace_id)
        policy = self._policy

        if span.status == "ERROR":
            return SamplingDecision(
                sampled=True,
                policy_reason="TAIL_ERROR",
                head_sample_rate=policy.head_sample_rate,
                trace_id=span.trace_id,
                hash_bucket=bucket,
            )
        if span.duration_ms >= policy.latency_threshold_ms:
            return SamplingDecision(
                sampled=True,
                policy_reason="TAIL_HIGH_LATENCY",
                head_sample_rate=policy.head_sample_rate,
                trace_id=span.trace_id,
                hash_bucket=bucket,
            )
        if span.usage_cost_usd >= policy.cost_anomaly_threshold_usd:
            return SamplingDecision(
                sampled=True,
                policy_reason="TAIL_COST_ANOMALY",
                head_sample_rate=policy.head_sample_rate,
                trace_id=span.trace_id,
                hash_bucket=bucket,
            )
        if bucket < policy.head_sample_rate:
            return SamplingDecision(
                sampled=True,
                policy_reason="HEAD_BASELINE",
                head_sample_rate=policy.head_sample_rate,
                trace_id=span.trace_id,
                hash_bucket=bucket,
            )
        return SamplingDecision(
            sampled=False,
            policy_reason="HEAD_DROPPED",
            head_sample_rate=policy.head_sample_rate,
            trace_id=span.trace_id,
            hash_bucket=bucket,
        )


class _MeteredSample:
    """Compact __slots__ entry stored inside per-tenant sliding SLO windows."""

    __slots__ = (
        "ts",
        "duration_ms",
        "is_error",
        "usage_cost_usd",
        "metered_bytes",
        "metered_tokens",
        "metered_requests",
        "sampled",
        "is_anomaly",
    )

    def __init__(
        self,
        ts: float,
        duration_ms: float,
        is_error: bool,
        usage_cost_usd: float,
        metered_bytes: int,
        metered_tokens: int,
        metered_requests: int,
        sampled: bool,
        is_anomaly: bool,
    ) -> None:
        self.ts = ts
        self.duration_ms = duration_ms
        self.is_error = is_error
        self.usage_cost_usd = usage_cost_usd
        self.metered_bytes = metered_bytes
        self.metered_tokens = metered_tokens
        self.metered_requests = metered_requests
        self.sampled = sampled
        self.is_anomaly = is_anomaly


class TenantSloWindowTracker:
    """Per-tenant sliding SLO window & usage metering aggregator."""

    __slots__ = ("_policy", "_clock", "_windows")

    def __init__(
        self,
        policy: SamplingPolicyConfig,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._policy = policy
        self._clock = clock if clock is not None else time.time
        self._windows: dict[str, deque[_MeteredSample]] = {}

    def _prune(self, bucket: deque[_MeteredSample], now: float) -> None:
        cutoff = now - self._policy.slo_window_seconds
        while bucket and bucket[0].ts < cutoff:
            bucket.popleft()

    @staticmethod
    def _compute_p95(durations: list[float]) -> float:
        if not durations:
            return 0.0
        durations.sort()
        idx = max(0, math.ceil(0.95 * len(durations)) - 1)
        return round(durations[idx], 4)

    def record(self, tenant_id: str, span: TelemetrySpanRecord, decision: SamplingDecision) -> SloWindowSnapshot:
        now = self._clock()
        bucket = self._windows.get(tenant_id)
        if bucket is None:
            bucket = deque()
            self._windows[tenant_id] = bucket
        self._prune(bucket, now)
        is_anomaly = decision.policy_reason in {
            "TAIL_ERROR",
            "TAIL_HIGH_LATENCY",
            "TAIL_COST_ANOMALY",
        }
        bucket.append(
            _MeteredSample(
                ts=now,
                duration_ms=span.duration_ms,
                is_error=span.status == "ERROR",
                usage_cost_usd=span.usage_cost_usd,
                metered_bytes=span.metered_bytes,
                metered_tokens=span.metered_tokens,
                metered_requests=span.metered_requests,
                sampled=decision.sampled,
                is_anomaly=is_anomaly,
            )
        )
        return self.snapshot(tenant_id, now=now)

    def snapshot(self, tenant_id: str, *, now: float | None = None) -> SloWindowSnapshot:
        current = self._clock() if now is None else now
        bucket = self._windows.get(tenant_id)
        if bucket is not None:
            self._prune(bucket, current)
        entries = list(bucket) if bucket else []

        total_requests = len(entries)
        error_requests = sum(1 for e in entries if e.is_error)
        error_rate = round(error_requests / total_requests, 6) if total_requests else 0.0
        allowed_error_rate = 1.0 - self._policy.slo_target_availability
        burn_rate = round(error_rate / allowed_error_rate, 6) if allowed_error_rate > 0 else 0.0
        p95_latency_ms = self._compute_p95([e.duration_ms for e in entries])

        window_end_dt = datetime.fromtimestamp(current, tz=UTC)
        window_start_dt = datetime.fromtimestamp(
            current - self._policy.slo_window_seconds, tz=UTC
        )
        window_bucket_id = int(current // self._policy.slo_window_seconds)
        return SloWindowSnapshot(
            window_id=f"slo-{tenant_id}-{window_bucket_id}",
            tenant_id=tenant_id,
            window_start=window_start_dt.isoformat(),
            window_end=window_end_dt.isoformat(),
            window_seconds=self._policy.slo_window_seconds,
            total_requests=total_requests,
            error_requests=error_requests,
            error_rate=error_rate,
            slo_target_availability=self._policy.slo_target_availability,
            error_budget_burn_rate=burn_rate,
            p95_latency_ms=p95_latency_ms,
            total_metered_bytes=sum(e.metered_bytes for e in entries),
            total_metered_tokens=sum(e.metered_tokens for e in entries),
            total_metered_requests=sum(e.metered_requests for e in entries),
            total_usage_cost_usd=round(sum(e.usage_cost_usd for e in entries), 6),
            sampled_spans=sum(1 for e in entries if e.sampled),
            preserved_anomaly_spans=sum(1 for e in entries if e.is_anomaly),
        )


class RbacAuthorizer:
    """[SES-1] Standalone RBAC + 60s ZedToken read cache + fail-closed writes."""

    __slots__ = ("_zed_ttl_s", "_monotonic", "_policy_backend", "_read_cache", "_cache_hits")

    def __init__(
        self,
        *,
        zed_token_ttl_s: float = DEFAULT_ZEDTOKEN_TTL_S,
        monotonic_clock: Callable[[], float] | None = None,
        policy_backend: PolicyBackendFn | None = None,
    ) -> None:
        self._zed_ttl_s = zed_token_ttl_s
        self._monotonic = monotonic_clock if monotonic_clock is not None else time.monotonic
        self._policy_backend = policy_backend
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}
        self._cache_hits = 0

    @property
    def read_cache_hits(self) -> int:
        return self._cache_hits

    @staticmethod
    def _default_policy_check(principal: AuthPrincipal, permission: str, tenant_id: str) -> bool:
        if not principal.subject or not principal.tenant_id:
            return False
        if principal.tenant_id != tenant_id:
            return False
        for role in principal.roles:
            if permission in _ROLE_PERMISSIONS.get(role, frozenset()):
                return True
        return False

    def authorize(self, principal: AuthPrincipal, permission: str, tenant_id: str) -> None:
        is_read = permission == "telemetry:read"
        now = self._monotonic()

        if is_read and principal.zed_token:
            cache_key = (tenant_id, principal.subject, permission, principal.zed_token)
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if now < expires_at:
                    self._cache_hits += 1
                    if not allowed:
                        raise AuthorizationError("Cached RBAC denial for read operation")
                    return
                del self._read_cache[cache_key]

        try:
            if self._policy_backend is not None:
                allowed = bool(self._policy_backend(principal, permission, tenant_id))
            else:
                allowed = self._default_policy_check(principal, permission, tenant_id)
        except Exception as exc:
            # Fail-closed on any policy backend error, especially writes.
            raise AuthorizationError(f"Authorization backend unavailable (fail-closed): {exc}") from exc

        if is_read and principal.zed_token:
            cache_key = (tenant_id, principal.subject, permission, principal.zed_token)
            self._read_cache[cache_key] = (allowed, now + self._zed_ttl_s)

        if not allowed:
            raise AuthorizationError(
                f"Principal {principal.subject!r} lacks {permission!r} for tenant {tenant_id!r}"
            )


class CircuitBreaker:
    """[SES-2] Deterministic circuit breaker (5 failures / 30s recovery window)."""

    __slots__ = (
        "_failure_threshold",
        "_recovery_timeout_s",
        "_monotonic",
        "_state",
        "_failure_count",
        "_opened_at",
    )

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_CB_FAILURE_THRESHOLD,
        recovery_timeout_s: float = DEFAULT_CB_RECOVERY_TIMEOUT_S,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_s = recovery_timeout_s
        self._monotonic = monotonic_clock if monotonic_clock is not None else time.monotonic
        self._state = "CLOSED"
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if self._state == "OPEN" and self._opened_at is not None:
            if (self._monotonic() - self._opened_at) >= self._recovery_timeout_s:
                return "HALF_OPEN"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        if current == "HALF_OPEN":
            self._state = "HALF_OPEN"
            return True
        return current == "CLOSED"

    def record_success(self) -> None:
        self._state = "CLOSED"
        self._failure_count = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "HALF_OPEN" or self._failure_count >= self._failure_threshold:
            self._state = "OPEN"
            self._opened_at = self._monotonic()


class LocalRingBuffer:
    """[SES-2] Non-blocking O(1) 1000-event ring buffer for degraded fallback."""

    __slots__ = ("_capacity", "_buffer", "_dropped_count", "_total_buffered")

    def __init__(self, capacity: int = DEFAULT_RING_BUFFER_CAPACITY) -> None:
        if capacity < 1:
            raise ValidationError("Ring buffer capacity must be >= 1")
        self._capacity = capacity
        self._buffer: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._dropped_count = 0
        self._total_buffered = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @property
    def total_buffered(self) -> int:
        return self._total_buffered

    def __len__(self) -> int:
        return len(self._buffer)

    def push(self, event: dict[str, Any]) -> None:
        if len(self._buffer) >= self._capacity:
            self._dropped_count += 1
        self._buffer.append(event)
        self._total_buffered += 1

    def snapshot(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if tenant_id is None:
            return list(self._buffer)
        return [item for item in self._buffer if item.get("tenantid") == tenant_id]

    def drain(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if tenant_id is None:
            items = list(self._buffer)
            self._buffer.clear()
            return items
        matched: list[dict[str, Any]] = []
        retained: deque[dict[str, Any]] = deque(maxlen=self._capacity)
        for item in self._buffer:
            if item.get("tenantid") == tenant_id:
                matched.append(item)
            else:
                retained.append(item)
        self._buffer = retained
        return matched


class OtlpCollectorClient:
    """Resilient R07 OTLP collector client with SSRF guard, CB, retries, and ring-buffer fallback."""

    __slots__ = (
        "_config",
        "_circuit_breaker",
        "_ring_buffer",
        "_transport",
        "_session",
        "_owns_session",
        "_resolver",
        "_rng",
        "_sleep",
        "_monotonic",
    )

    def __init__(
        self,
        config: CollectorConfig,
        *,
        circuit_breaker: CircuitBreaker | None = None,
        ring_buffer: LocalRingBuffer | None = None,
        transport: TransportFn | None = None,
        session: aiohttp.ClientSession | None = None,
        resolver: ResolverFn | None = None,
        rng: random.Random | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        validate_collector_url(
            config.collector_url,
            allow_http_for_testing=config.allow_http_for_testing,
            resolver=resolver,
        )
        self._config = config
        self._monotonic = monotonic_clock if monotonic_clock is not None else time.monotonic
        self._circuit_breaker = (
            circuit_breaker
            if circuit_breaker is not None
            else CircuitBreaker(
                failure_threshold=config.cb_failure_threshold,
                recovery_timeout_s=config.cb_recovery_timeout_s,
                monotonic_clock=self._monotonic,
            )
        )
        self._ring_buffer = (
            ring_buffer
            if ring_buffer is not None
            else LocalRingBuffer(capacity=config.ring_buffer_capacity)
        )
        self._transport = transport
        self._session = session
        self._owns_session = False
        self._resolver = resolver
        self._rng = rng if rng is not None else random.Random()
        self._sleep = sleep_fn if sleep_fn is not None else asyncio.sleep

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def ring_buffer(self) -> LocalRingBuffer:
        return self._ring_buffer

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
            self._session = None

    async def _default_transport(
        self, url: str, payload: dict[str, Any], headers: dict[str, str], timeout_s: float
    ) -> tuple[int, str]:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._owns_session = True
        timeout = aiohttp.ClientTimeout(total=timeout_s)
        async with self._session.post(url, json=payload, headers=headers, timeout=timeout) as resp:
            text = await resp.text()
            return resp.status, text

    async def dispatch(self, cloudevent: dict[str, Any], *, correlation_id: str) -> DispatchResult:
        started = self._monotonic()
        url = validate_collector_url(
            self._config.collector_url,
            allow_http_for_testing=self._config.allow_http_for_testing,
            resolver=self._resolver,
        )

        if not self._circuit_breaker.allow_request():
            self._ring_buffer.push(cloudevent)
            elapsed_ms = round((self._monotonic() - started) * 1000.0, 3)
            envelope = StructuredErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=correlation_id,
                details=(
                    ("reason", "circuit_breaker_open"),
                    ("circuit_state", self._circuit_breaker.state),
                    ("ring_buffer_depth", len(self._ring_buffer)),
                ),
            )
            return DispatchResult(
                delivered=False,
                degraded_fallback_used=True,
                attempts=0,
                elapsed_ms=elapsed_ms,
                error_envelope=envelope,
            )

        transport = self._transport if self._transport is not None else self._default_transport
        headers = {
            "Content-Type": "application/cloudevents+json",
            "X-Correlation-Id": correlation_id,
            "X-Aether-Contract": CONTRACT_ID,
        }

        max_attempts = 1 + self._config.max_retries
        last_status: int | None = None
        last_error = "unknown_error"
        attempts = 0

        for attempt in range(max_attempts):
            elapsed = self._monotonic() - started
            remaining = self._config.fallback_budget_s - elapsed
            if remaining <= 0.0:
                last_error = "fallback_budget_exhausted"
                break

            attempts += 1
            call_timeout = min(self._config.timeout_s, remaining)
            try:
                status_code, body = await asyncio.wait_for(
                    transport(url, cloudevent, headers, call_timeout),
                    timeout=call_timeout,
                )
                last_status = status_code
                if 200 <= status_code < 300:
                    self._circuit_breaker.record_success()
                    elapsed_ms = round((self._monotonic() - started) * 1000.0, 3)
                    return DispatchResult(
                        delivered=True,
                        degraded_fallback_used=False,
                        attempts=attempts,
                        elapsed_ms=elapsed_ms,
                        error_envelope=None,
                    )
                retryable = status_code == 429 or 500 <= status_code < 600
                last_error = f"http_{status_code}:{body[:120]}"
                if not retryable:
                    self._circuit_breaker.record_failure()
                    break
            except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                last_error = f"{type(exc).__name__}:{exc}"

            if attempt < max_attempts - 1:
                raw_delay = min(
                    self._config.max_backoff_s,
                    self._config.base_backoff_s * (2**attempt),
                )
                jittered = raw_delay * self._rng.uniform(0.5, 1.0)
                remaining_after = self._config.fallback_budget_s - (self._monotonic() - started)
                if remaining_after <= 0.005:
                    break
                await self._sleep(min(jittered, max(0.0, remaining_after - 0.005)))

        self._circuit_breaker.record_failure()
        self._ring_buffer.push(cloudevent)
        elapsed_ms = round((self._monotonic() - started) * 1000.0, 3)
        envelope = StructuredErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            degraded_fallback_used=True,
            correlation_id=correlation_id,
            details=(
                ("attempts", attempts),
                ("last_status", last_status),
                ("last_error", last_error),
                ("circuit_state", self._circuit_breaker.state),
                ("ring_buffer_depth", len(self._ring_buffer)),
            ),
        )
        return DispatchResult(
            delivered=False,
            degraded_fallback_used=True,
            attempts=attempts,
            elapsed_ms=elapsed_ms,
            error_envelope=envelope,
        )


class TelemetrySloWindowStore:
    """SQLite persistence for ``supervideodownloader_telemetry_slo_windows_f11``."""

    __slots__ = ("_db_path", "_conn")

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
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

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> TelemetrySloWindowStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> StoredSloRecord:
        return StoredSloRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> StoredSloRecord | None:
        cur = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: dict[str, Any],
        audit_checksum: str,
        now_iso: str,
    ) -> StoredSloRecord:
        payload_json = _canonical_json(payload)
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE}
                (id, tenant_id, idempotency_key, status, payload_json,
                 audit_checksum, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
        return StoredSloRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=payload,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )

    def get_by_id(self, tenant_id: str, record_id: str) -> StoredSloRecord | None:
        """Fetch a record strictly scoped to tenant_id (prevents cross-tenant IDOR)."""
        cur = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (record_id, tenant_id),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, *, limit: int = 50) -> list[StoredSloRecord]:
        cur = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, min(limit, 500))),
        )
        return [self._row_to_record(row) for row in cur.fetchall()]


def build_cloudevent(
    *,
    event_id: str,
    tenant_id: str,
    correlation_id: str,
    status: str,
    span: TelemetrySpanRecord,
    sampling_decision: SamplingDecision,
    slo_window: SloWindowSnapshot,
    degraded_fallback_used: bool,
    audit_checksum: str,
    event_time: str,
    error_envelope: StructuredErrorEnvelope | None = None,
) -> dict[str, Any]:
    """Build an OWN-14 CloudEvents v1.0 payload for R13-F11."""
    data: dict[str, Any] = {
        "window_id": slo_window.window_id,
        "tenant_id": tenant_id,
        "contract": CONTRACT_ID,
        "owner": OWNER_ID,
        "feature_id": FEATURE_ID,
        "status": status,
        "sampling_decision": sampling_decision.to_dict(),
        "span": span.to_dict(),
        "slo_window": slo_window.to_dict(),
        "degraded_fallback_used": degraded_fallback_used,
        "audit_checksum": audit_checksum,
        "error": error_envelope.to_dict() if error_envelope is not None else None,
    }
    return {
        "specversion": "1.0",
        "id": event_id,
        "source": ENDPOINT_PATH,
        "type": CLOUDEVENT_TYPE,
        "subject": f"tenant/{tenant_id}/trace/{span.trace_id}",
        "time": event_time,
        "datacontenttype": "application/json",
        "dataschema": DATASCHEMA_URI,
        "tenantid": tenant_id,
        "correlationid": correlation_id,
        "data": data,
    }


def validate_cloudevent_against_own14(event: dict[str, Any]) -> list[str]:
    """Validate a CloudEvent dict against the OWN-14 R13-F11 contract schema.

    Returns a list of human-readable validation errors (empty list means valid).
    """
    errors: list[str] = []
    if not isinstance(event, dict):
        return ["CloudEvent must be a JSON object"]

    required_top = (
        "specversion",
        "id",
        "source",
        "type",
        "subject",
        "time",
        "datacontenttype",
        "dataschema",
        "tenantid",
        "correlationid",
        "data",
    )
    for field in required_top:
        if field not in event:
            errors.append(f"Missing required top-level field: {field}")
    extra_top = set(event.keys()) - set(required_top)
    if extra_top:
        errors.append(f"Unexpected top-level fields: {sorted(extra_top)}")

    if event.get("specversion") != "1.0":
        errors.append("specversion must be '1.0'")
    if event.get("source") != ENDPOINT_PATH:
        errors.append(f"source must be {ENDPOINT_PATH!r}")
    if event.get("type") != CLOUDEVENT_TYPE:
        errors.append(f"type must be {CLOUDEVENT_TYPE!r}")
    if event.get("datacontenttype") != "application/json":
        errors.append("datacontenttype must be 'application/json'")
    if event.get("dataschema") != DATASCHEMA_URI:
        errors.append(f"dataschema must be {DATASCHEMA_URI!r}")

    for non_empty in ("id", "subject", "time", "tenantid", "correlationid"):
        val = event.get(non_empty)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{non_empty} must be a non-empty string")

    data = event.get("data")
    if not isinstance(data, dict):
        errors.append("data must be an object")
        return errors

    required_data = (
        "window_id",
        "tenant_id",
        "contract",
        "owner",
        "feature_id",
        "status",
        "sampling_decision",
        "span",
        "slo_window",
        "degraded_fallback_used",
        "audit_checksum",
    )
    for field in required_data:
        if field not in data:
            errors.append(f"Missing required data field: {field}")
    allowed_data = set(required_data) | {"error"}
    extra_data = set(data.keys()) - allowed_data
    if extra_data:
        errors.append(f"Unexpected data fields: {sorted(extra_data)}")

    if data.get("contract") != CONTRACT_ID:
        errors.append(f"data.contract must be {CONTRACT_ID!r}")
    if data.get("owner") != OWNER_ID:
        errors.append(f"data.owner must be {OWNER_ID!r}")
    if data.get("feature_id") != FEATURE_ID:
        errors.append(f"data.feature_id must be {FEATURE_ID!r}")
    if data.get("status") not in _VALID_RECORD_STATUSES:
        errors.append(f"Invalid data.status: {data.get('status')!r}")
    if not isinstance(data.get("degraded_fallback_used"), bool):
        errors.append("data.degraded_fallback_used must be boolean")

    checksum = data.get("audit_checksum")
    if not isinstance(checksum, str) or not _HEX64_RE.match(checksum):
        errors.append("data.audit_checksum must be a 64-char lowercase hex SHA-256")

    sd = data.get("sampling_decision")
    if not isinstance(sd, dict):
        errors.append("data.sampling_decision must be an object")
    else:
        if not isinstance(sd.get("sampled"), bool):
            errors.append("sampling_decision.sampled must be boolean")
        if sd.get("policy_reason") not in _VALID_POLICY_REASONS:
            errors.append(f"Invalid sampling_decision.policy_reason: {sd.get('policy_reason')!r}")

    span = data.get("span")
    if not isinstance(span, dict):
        errors.append("data.span must be an object")
    else:
        if span.get("status") not in _VALID_SPAN_STATUSES:
            errors.append(f"Invalid span.status: {span.get('status')!r}")
        if not isinstance(span.get("duration_ms"), (int, float)) or span["duration_ms"] < 0:
            errors.append("span.duration_ms must be >= 0")

    slo = data.get("slo_window")
    if not isinstance(slo, dict):
        errors.append("data.slo_window must be an object")
    else:
        for int_key in (
            "window_seconds",
            "total_requests",
            "error_requests",
            "total_metered_bytes",
            "total_metered_tokens",
            "total_metered_requests",
            "sampled_spans",
            "preserved_anomaly_spans",
        ):
            val = slo.get(int_key)
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                errors.append(f"slo_window.{int_key} must be a non-negative integer")

    err = data.get("error")
    if err is not None:
        if not isinstance(err, dict):
            errors.append("data.error must be an object or null")
        elif err.get("code") != PROVIDER_UNAVAILABLE_CODE:
            errors.append(f"data.error.code must be {PROVIDER_UNAVAILABLE_CODE!r}")

    return errors


class R07TelemetryHookService:
    """Orchestrates sampling, SLO metering, SQLite persistence, OTLP dispatch, and SSE."""

    __slots__ = (
        "_store",
        "_sampler",
        "_tracker",
        "_collector",
        "_authorizer",
        "_clock",
        "_subscribers",
    )

    def __init__(
        self,
        *,
        store: TelemetrySloWindowStore,
        sampler: HeadTailAdaptiveSampler,
        tracker: TenantSloWindowTracker,
        collector: OtlpCollectorClient,
        authorizer: RbacAuthorizer,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._store = store
        self._sampler = sampler
        self._tracker = tracker
        self._collector = collector
        self._authorizer = authorizer
        self._clock = clock if clock is not None else time.time
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = {}

    @property
    def store(self) -> TelemetrySloWindowStore:
        return self._store

    @property
    def sampler(self) -> HeadTailAdaptiveSampler:
        return self._sampler

    @property
    def tracker(self) -> TenantSloWindowTracker:
        return self._tracker

    @property
    def collector(self) -> OtlpCollectorClient:
        return self._collector

    @property
    def authorizer(self) -> RbacAuthorizer:
        return self._authorizer

    async def close(self) -> None:
        await self._collector.close()
        self._store.close()

    def subscribe(self, tenant_id: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.setdefault(tenant_id, set()).add(queue)
        return queue

    def unsubscribe(self, tenant_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        subs = self._subscribers.get(tenant_id)
        if subs is not None:
            subs.discard(queue)
            if not subs:
                del self._subscribers[tenant_id]

    def _publish_sse(self, tenant_id: str, cloudevent: dict[str, Any]) -> None:
        subs = self._subscribers.get(tenant_id)
        if not subs:
            return
        for queue in list(subs):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(cloudevent)
            except asyncio.QueueFull:
                pass

    async def ingest_span(
        self,
        *,
        principal: AuthPrincipal,
        tenant_id: str,
        idempotency_key: str,
        span_payload: dict[str, Any],
        correlation_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Ingest a telemetry span with idempotency, sampling, SLO metering, and OTLP dispatch."""
        self._authorizer.authorize(principal, "telemetry:write", tenant_id)

        if not idempotency_key or not idempotency_key.strip():
            raise ValidationError("Idempotency-Key header is required")
        key = idempotency_key.strip()
        corr_id = (correlation_id or uuid.uuid4().hex).strip()
        now_iso = _utc_now_iso(self._clock)

        span = TelemetrySpanRecord.from_dict(span_payload, recorded_at=now_iso)
        request_fingerprint = compute_audit_checksum(
            {
                "tenant_id": tenant_id,
                "trace_id": span.trace_id,
                "span_id": span.span_id,
                "operation_name": span.operation_name,
                "status": span.status,
                "duration_ms": span.duration_ms,
                "usage_cost_usd": span.usage_cost_usd,
                "metered_bytes": span.metered_bytes,
                "metered_tokens": span.metered_tokens,
                "metered_requests": span.metered_requests,
                "error_code": span.error_code,
                "attributes": dict(span.attributes),
            }
        )

        existing = self._store.get_by_idempotency_key(tenant_id, key)
        if existing is not None:
            existing_fp = existing.payload.get("request_fingerprint")
            if existing_fp == request_fingerprint:
                replay_body = dict(existing.payload)
                replay_body["idempotent_replay"] = True
                return 200, replay_body
            return 409, {
                "code": "IDEMPOTENCY_CONFLICT",
                "message": "Idempotency-Key already used with a different payload",
                "correlation_id": corr_id,
                "existing_record_id": existing.id,
            }

        decision = self._sampler.evaluate(span)
        slo_snapshot = self._tracker.record(tenant_id, span, decision)
        record_id = f"f11-{uuid.uuid4().hex}"

        dispatch_result: DispatchResult | None = None
        degraded_fallback_used = False
        error_envelope: StructuredErrorEnvelope | None = None
        record_status = "RECORDED"

        audit_basis = {
            "record_id": record_id,
            "tenant_id": tenant_id,
            "idempotency_key": key,
            "request_fingerprint": request_fingerprint,
            "sampling_decision": decision.to_dict(),
            "slo_window": slo_snapshot.to_dict(),
        }
        audit_checksum = compute_audit_checksum(audit_basis)

        provisional_event = build_cloudevent(
            event_id=record_id,
            tenant_id=tenant_id,
            correlation_id=corr_id,
            status=record_status,
            span=span,
            sampling_decision=decision,
            slo_window=slo_snapshot,
            degraded_fallback_used=False,
            audit_checksum=audit_checksum,
            event_time=now_iso,
            error_envelope=None,
        )

        if decision.sampled:
            dispatch_result = await self._collector.dispatch(
                provisional_event, correlation_id=corr_id
            )
            if dispatch_result.degraded_fallback_used:
                degraded_fallback_used = True
                error_envelope = dispatch_result.error_envelope
                record_status = "DEGRADED_BUFFERED"

        final_event = build_cloudevent(
            event_id=record_id,
            tenant_id=tenant_id,
            correlation_id=corr_id,
            status=record_status,
            span=span,
            sampling_decision=decision,
            slo_window=slo_snapshot,
            degraded_fallback_used=degraded_fallback_used,
            audit_checksum=audit_checksum,
            event_time=now_iso,
            error_envelope=error_envelope,
        )

        response_body: dict[str, Any] = {
            "id": record_id,
            "tenant_id": tenant_id,
            "idempotency_key": key,
            "status": record_status,
            "request_fingerprint": request_fingerprint,
            "sampling_decision": decision.to_dict(),
            "slo_window": slo_snapshot.to_dict(),
            "cloudevent": final_event,
            "degraded_fallback_used": degraded_fallback_used,
            "error": error_envelope.to_dict() if error_envelope is not None else None,
            "audit_checksum": audit_checksum,
            "idempotent_replay": False,
        }

        self._store.insert_record(
            record_id=record_id,
            tenant_id=tenant_id,
            idempotency_key=key,
            status=record_status,
            payload=response_body,
            audit_checksum=audit_checksum,
            now_iso=now_iso,
        )
        self._publish_sse(tenant_id, final_event)
        return 201, response_body

    def query_slo_window(
        self,
        *,
        principal: AuthPrincipal,
        tenant_id: str,
        limit: int = 50,
    ) -> dict[str, Any]:
        self._authorizer.authorize(principal, "telemetry:read", tenant_id)
        snapshot = self._tracker.snapshot(tenant_id)
        records = self._store.list_by_tenant(tenant_id, limit=limit)
        return {
            "tenant_id": tenant_id,
            "contract": CONTRACT_ID,
            "owner": OWNER_ID,
            "feature_id": FEATURE_ID,
            "slo_window": snapshot.to_dict(),
            "records": [
                {
                    "id": rec.id,
                    "status": rec.status,
                    "audit_checksum": rec.audit_checksum,
                    "created_at": rec.created_at,
                }
                for rec in records
            ],
            "ring_buffer_depth": len(self._collector.ring_buffer),
            "circuit_breaker_state": self._collector.circuit_breaker.state,
        }

    def get_record(
        self,
        *,
        principal: AuthPrincipal,
        tenant_id: str,
        record_id: str,
    ) -> StoredSloRecord | None:
        self._authorizer.authorize(principal, "telemetry:read", tenant_id)
        return self._store.get_by_id(tenant_id, record_id)


def _extract_principal(request: web.Request) -> tuple[AuthPrincipal, str]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "").strip()
    raw_roles = request.headers.get("X-Roles", "").strip()
    roles = frozenset(r.strip().lower() for r in raw_roles.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    zed_token_clean = zed_token.strip() if zed_token and zed_token.strip() else None
    if not tenant_id:
        raise ValidationError("X-Tenant-Id header is required")
    if not subject:
        raise AuthorizationError("X-Subject header is required")
    principal_tenant = request.headers.get("X-Principal-Tenant-Id", tenant_id).strip()
    return (
        AuthPrincipal(
            subject=subject,
            tenant_id=principal_tenant,
            roles=roles,
            zed_token=zed_token_clean,
        ),
        tenant_id,
    )


TELEMETRY_HOOK_SERVICE_KEY: web.AppKey[R07TelemetryHookService] = web.AppKey(
    "telemetry_hook_service", R07TelemetryHookService
)


def create_telemetry_hook_app(service: R07TelemetryHookService) -> web.Application:
    """Create the aiohttp Application exposing the R13-F11 REST & SSE endpoints."""
    app = web.Application()
    app[TELEMETRY_HOOK_SERVICE_KEY] = service

    async def _on_cleanup(_app: web.Application) -> None:
        await service.close()

    app.on_cleanup.append(_on_cleanup)

    async def handle_post(request: web.Request) -> web.Response:
        try:
            principal, tenant_id = _extract_principal(request)
            idempotency_key = request.headers.get("Idempotency-Key", "")
            correlation_id = request.headers.get("X-Correlation-Id")
            body = await request.json()
            status_code, payload = await service.ingest_span(
                principal=principal,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                span_payload=body,
                correlation_id=correlation_id,
            )
            return web.json_response(payload, status=status_code)
        except AuthorizationError as exc:
            return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
        except (ValidationError, json.JSONDecodeError) as exc:
            return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)
        except SsrfBlockedError as exc:
            return web.json_response({"code": "SSRF_BLOCKED", "message": str(exc)}, status=400)

    async def handle_get_window(request: web.Request) -> web.Response:
        try:
            principal, tenant_id = _extract_principal(request)
            limit = int(request.query.get("limit", "50"))
            payload = service.query_slo_window(
                principal=principal, tenant_id=tenant_id, limit=limit
            )
            return web.json_response(payload, status=200)
        except AuthorizationError as exc:
            return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
        except (ValidationError, ValueError) as exc:
            return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)

    async def handle_get_record(request: web.Request) -> web.Response:
        try:
            principal, tenant_id = _extract_principal(request)
            record_id = request.match_info["record_id"]
            record = service.get_record(
                principal=principal, tenant_id=tenant_id, record_id=record_id
            )
            if record is None:
                return web.json_response(
                    {"code": "NOT_FOUND", "message": "Telemetry SLO record not found"},
                    status=404,
                )
            return web.json_response(record.payload, status=200)
        except AuthorizationError as exc:
            return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
        except ValidationError as exc:
            return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)

    async def handle_sse_stream(request: web.Request) -> web.StreamResponse:
        try:
            principal, tenant_id = _extract_principal(request)
            service.authorizer.authorize(principal, "telemetry:read", tenant_id)
            max_events = int(request.query.get("max_events", "1"))
            timeout_s = float(request.query.get("timeout_s", "2.0"))
        except AuthorizationError as exc:
            return web.json_response({"code": "FORBIDDEN", "message": str(exc)}, status=403)
        except (ValidationError, ValueError) as exc:
            return web.json_response({"code": "BAD_REQUEST", "message": str(exc)}, status=400)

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
        queue = service.subscribe(tenant_id)
        emitted = 0
        try:
            while emitted < max_events:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=timeout_s)
                except TimeoutError:
                    await response.write(b": keep-alive\n\n")
                    break
                frame = (
                    f"id: {event['id']}\n"
                    f"event: {CLOUDEVENT_TYPE}\n"
                    f"data: {_canonical_json(event)}\n\n"
                ).encode("utf-8")
                await response.write(frame)
                emitted += 1
        finally:
            service.unsubscribe(tenant_id, queue)
            await response.write_eof()
        return response

    app.router.add_post(ENDPOINT_PATH, handle_post)
    app.router.add_get(ENDPOINT_PATH, handle_get_window)
    app.router.add_get(f"{ENDPOINT_PATH}/stream", handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_PATH}/{{record_id}}", handle_get_record)
    return app
