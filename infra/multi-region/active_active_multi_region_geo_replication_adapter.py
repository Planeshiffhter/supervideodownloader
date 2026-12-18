"""Feature R13-F36: Active-Active Multi-Region Geo-Replication Adapter.

Category: Global Scale (Core-Unique / internal.core.v1, CANONICAL-OWNER R13, Enterprise L1).
Provides Geo-DNS & tenant home-region routing with <80ms global P95 TTFB SLA tracking,
active-active vector-clock conflict resolution with LWW-Element-Set deterministic tie-breaking,
anti-entropy delta sync, automated regional failover with split-brain fencing tokens,
speed-meter telemetry modeling, fail-closed ReBAC + tenant isolation + SSRF guard,
circuit-breaker + jittered retry with <500ms degraded local-region spool fallback,
signed CloudEvents 1.0 emission, SQLite WAL persistence, and aiohttp REST routes.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import math
import random
import re
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from aiohttp import ClientError, ClientSession, ClientTimeout, web

FEATURE_ID = "R13-F36"
FEATURE_NAME = "Active-Active Multi-Region Geo-Replication"
CATEGORY = "Global Scale"
OWNERSHIP = "Core-Unique"
CONTRACT_NAMESPACE = "internal.core.v1"
CANONICAL_OWNER = "R13"
TIER = "Enterprise L1"

API_BASE_PATH = "/api/v2/supervideodownloader/active-active-multi-region-geo-replication"
SQLITE_TABLE = "supervideodownloader_regional_shard_directory_f36"
CLOUDEVENT_TYPE = "com.aether.r13.active_active_multi_region_geo_replication.v1"
CLOUDEVENT_SOURCE = "urn:aether:supervideodownloader:r13:f36:geo-replication"

GLOBAL_P95_TTFB_SLA_MS = 80.0
FALLBACK_MAX_LATENCY_MS = 500.0
CORE_PROVIDER_UNAVAILABLE_CODE = "CORE_PROVIDER_UNAVAILABLE"

VALID_EVENT_KINDS: frozenset[str] = frozenset(
    {
        "shard_registered",
        "route_resolved",
        "delta_replicated",
        "conflict_resolved",
        "region_failover",
        "ttfb_sla_breached",
        "fallback_triggered",
    }
)

RegionHealthStatus = Literal["healthy", "degraded", "unhealthy"]
CircuitState = Literal["closed", "open", "half_open"]

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_FORBIDDEN_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)
_FORBIDDEN_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".localhost",
    ".internal",
    ".home.arpa",
)

REBAC_ACTION_ROLES: dict[str, frozenset[str]] = {
    "shard:read": frozenset({"viewer", "operator", "admin"}),
    "route:resolve": frozenset({"viewer", "operator", "admin"}),
    "telemetry:read": frozenset({"viewer", "operator", "admin"}),
    "shard:write": frozenset({"operator", "admin"}),
    "delta:replicate": frozenset({"operator", "admin"}),
    "region:failover": frozenset({"operator", "admin"}),
    "region:health": frozenset({"operator", "admin"}),
}


class GeoReplicationError(Exception):
    """Base domain error for Active-Active Multi-Region Geo-Replication."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "GEO_REPLICATION_ERROR",
        status_code: int = 500,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details: dict[str, Any] = details if details is not None else {}

    def to_error_envelope(self, correlation_id: str | None = None) -> dict[str, Any]:
        envelope: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "details": dict(self.details),
        }
        if correlation_id is not None:
            envelope["correlation_id"] = correlation_id
        return envelope


class AuthorizationError(GeoReplicationError):
    """Raised when fail-closed ReBAC authorization fails."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="UNAUTHORIZED",
            status_code=403,
            details=details,
        )


class TenantIsolationError(GeoReplicationError):
    """Raised on cross-tenant access attempts (IDOR protection)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="TENANT_ISOLATION_VIOLATION",
            status_code=403,
            details=details,
        )


class SSRFValidationError(GeoReplicationError):
    """Raised when a replica peer URL fails SSRF validation."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SSRF_BLOCKED",
            status_code=400,
            details=details,
        )


class ValidationError(GeoReplicationError):
    """Raised when request inputs are invalid."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="VALIDATION_ERROR",
            status_code=400,
            details=details,
        )


class ShardNotFoundError(GeoReplicationError):
    """Raised when a tenant-scoped shard does not exist."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SHARD_NOT_FOUND",
            status_code=404,
            details=details,
        )


class ResidencyViolationError(GeoReplicationError):
    """Raised when routing or failover violates tenant data residency pinning."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="RESIDENCY_VIOLATION",
            status_code=422,
            details=details,
        )


class StaleFencingTokenError(GeoReplicationError):
    """Raised when a stale primary attempts a write with an outdated fencing epoch."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="STALE_FENCING_TOKEN",
            status_code=409,
            details=details,
        )


class FailoverUnavailableError(GeoReplicationError):
    """Raised when no eligible healthy replica is available for failover."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="FAILOVER_UNAVAILABLE",
            status_code=503,
            details=details,
        )


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _utc_now_ms() -> int:
    return int(datetime.now(UTC).timestamp() * 1000)


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.match(value):
        raise ValidationError(
            f"Invalid {field_name}: must match {_IDENTIFIER_RE.pattern}",
            details={"field": field_name},
        )
    return value


def validate_peer_url(url: str) -> str:
    """Validate a replica peer URL against SSRF attacks.

    Requires HTTPS scheme, rejects embedded credentials, private/loopback/link-local/
    multicast/reserved/unspecified IP literals (including IPv4-mapped IPv6), and
    internal/localhost hostnames.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Peer URL must be a non-empty string")

    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            "Peer URL must use https scheme",
            details={"scheme": parsed.scheme},
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Peer URL must not contain embedded credentials")

    port_invalid = False
    try:
        _ = parsed.port
    except ValueError:
        port_invalid = True
    if port_invalid:
        raise SSRFValidationError("Peer URL contains an invalid port")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFValidationError("Peer URL must include a hostname")

    host_lower = hostname.lower().rstrip(".")
    if host_lower in _FORBIDDEN_HOSTNAMES or any(
        host_lower.endswith(suffix) for suffix in _FORBIDDEN_HOST_SUFFIXES
    ):
        raise SSRFValidationError(
            f"Peer URL hostname is blocked by SSRF policy: {host_lower}",
            details={"hostname": host_lower},
        )

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host_lower)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        ):
            raise SSRFValidationError(
                f"Peer URL IP address is blocked by SSRF policy: {ip_obj}",
                details={"ip": str(ip_obj)},
            )

    return cleaned


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two WGS84 coordinates."""
    earth_radius_km = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(delta_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lambda / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return earth_radius_km * c


def compute_p95(samples: Sequence[float]) -> float:
    """Compute nearest-rank 95th percentile from a sequence of latency samples."""
    if len(samples) == 0:
        return 0.0
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[index], 3)


@dataclass(frozen=True)
class AccessContext:
    """Tenant and RBAC/ReBAC caller identity context."""

    tenant_id: str
    subject_id: str
    roles: frozenset[str]
    correlation_id: str = field(default_factory=lambda: f"corr-{uuid.uuid4().hex[:16]}")


class ReBACAuthorizer:
    """Fail-closed ReBAC & tenant isolation guard."""

    def __init__(
        self,
        action_roles: Mapping[str, frozenset[str]] | None = None,
    ) -> None:
        self._action_roles: dict[str, frozenset[str]] = (
            dict(action_roles) if action_roles is not None else dict(REBAC_ACTION_ROLES)
        )

    def authorize(self, context: AccessContext | None, action: str) -> None:
        if context is None:
            raise AuthorizationError("Access context is required")
        if not context.tenant_id or not _IDENTIFIER_RE.match(context.tenant_id):
            raise AuthorizationError("Valid tenant_id is required")
        if not context.subject_id or not _IDENTIFIER_RE.match(context.subject_id):
            raise AuthorizationError("Valid subject_id is required")
        if len(context.roles) == 0:
            raise AuthorizationError("At least one role is required")
        allowed = self._action_roles.get(action)
        if allowed is None:
            raise AuthorizationError(f"Unknown action denied by fail-closed policy: {action}")
        normalized_roles = frozenset(r.strip().lower() for r in context.roles if r.strip())
        if len(normalized_roles & allowed) == 0:
            raise AuthorizationError(
                f"Subject '{context.subject_id}' lacks required role for '{action}'",
                details={"action": action, "required_roles": sorted(allowed)},
            )

    def enforce_tenant_ownership(self, context: AccessContext, resource_tenant_id: str) -> None:
        if context.tenant_id != resource_tenant_id:
            raise TenantIsolationError(
                "Cross-tenant shard access denied",
                details={"requested_tenant": context.tenant_id},
            )


@dataclass
class RegionNode:
    """Geographic and operational metadata for a regional cluster."""

    region_id: str
    residency_zone: str
    latitude: float
    longitude: float
    base_ttfb_ms: float = 14.0
    health_status: RegionHealthStatus = "healthy"
    weight: float = 1.0
    extra_latency_ms: float = 0.0
    peer_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "region_id": self.region_id,
            "residency_zone": self.residency_zone,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "base_ttfb_ms": self.base_ttfb_ms,
            "health_status": self.health_status,
            "weight": self.weight,
            "extra_latency_ms": self.extra_latency_ms,
            "peer_url": self.peer_url,
        }


def build_default_regions() -> dict[str, RegionNode]:
    """Return the default global multi-region topology."""
    return {
        "us-east": RegionNode(
            region_id="us-east",
            residency_zone="US",
            latitude=39.0438,
            longitude=-77.4874,
            base_ttfb_ms=12.0,
        ),
        "us-west": RegionNode(
            region_id="us-west",
            residency_zone="US",
            latitude=37.3382,
            longitude=-121.8863,
            base_ttfb_ms=14.0,
        ),
        "eu-central": RegionNode(
            region_id="eu-central",
            residency_zone="EU",
            latitude=50.1109,
            longitude=8.6821,
            base_ttfb_ms=13.0,
        ),
        "eu-west": RegionNode(
            region_id="eu-west",
            residency_zone="EU",
            latitude=53.3498,
            longitude=-6.2603,
            base_ttfb_ms=15.0,
        ),
        "ap-south": RegionNode(
            region_id="ap-south",
            residency_zone="APAC",
            latitude=19.0760,
            longitude=72.8777,
            base_ttfb_ms=16.0,
        ),
        "ap-northeast": RegionNode(
            region_id="ap-northeast",
            residency_zone="APAC",
            latitude=35.6762,
            longitude=139.6503,
            base_ttfb_ms=14.0,
        ),
        "sa-east": RegionNode(
            region_id="sa-east",
            residency_zone="LATAM",
            latitude=-23.5505,
            longitude=-46.6333,
            base_ttfb_ms=18.0,
        ),
    }


@dataclass(frozen=True)
class RoutingPolicy:
    """Geo-DNS routing and data-residency pinning configuration for a shard."""

    residency_zone: str | None = None
    strict_residency: bool = True
    allowed_regions: tuple[str, ...] = ()
    max_ttfb_ms: float = GLOBAL_P95_TTFB_SLA_MS
    health_weight: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "residency_zone": self.residency_zone,
            "strict_residency": self.strict_residency,
            "allowed_regions": list(self.allowed_regions),
            "max_ttfb_ms": self.max_ttfb_ms,
            "health_weight": self.health_weight,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> RoutingPolicy:
        if data is None:
            return cls()
        raw_allowed = data.get("allowed_regions")
        allowed_tuple = tuple(str(r) for r in raw_allowed) if raw_allowed is not None else ()
        residency = data.get("residency_zone")
        return cls(
            residency_zone=str(residency) if residency is not None else None,
            strict_residency=bool(data.get("strict_residency", True)),
            allowed_regions=allowed_tuple,
            max_ttfb_ms=float(data.get("max_ttfb_ms", GLOBAL_P95_TTFB_SLA_MS)),
            health_weight=float(data.get("health_weight", 1.0)),
        )


@dataclass(frozen=True)
class VectorClock:
    """Deterministic Lamport / vector-clock causality tracker."""

    clocks: dict[str, int] = field(default_factory=dict)

    def increment(self, region_id: str) -> VectorClock:
        updated = dict(self.clocks)
        updated[region_id] = updated.get(region_id, 0) + 1
        return VectorClock(updated)

    def merge(self, other: VectorClock) -> VectorClock:
        merged: dict[str, int] = dict(self.clocks)
        for region_id, counter in other.clocks.items():
            existing = merged.get(region_id, 0)
            if counter > existing:
                merged[region_id] = counter
        return VectorClock(merged)

    def compare(
        self,
        other: VectorClock,
    ) -> Literal["equal", "before", "after", "concurrent"]:
        all_keys = set(self.clocks.keys()) | set(other.clocks.keys())
        self_less = False
        other_less = False
        for key in all_keys:
            v1 = self.clocks.get(key, 0)
            v2 = other.clocks.get(key, 0)
            if v1 < v2:
                self_less = True
            elif v1 > v2:
                other_less = True
        if not self_less and not other_less:
            return "equal"
        if self_less and not other_less:
            return "before"
        if other_less and not self_less:
            return "after"
        return "concurrent"

    def to_dict(self) -> dict[str, int]:
        return dict(sorted(self.clocks.items()))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> VectorClock:
        if data is None:
            return cls({})
        return cls({str(k): int(v) for k, v in data.items()})


def compute_write_hash(
    *,
    key: str,
    value: Any,
    origin_region: str,
    timestamp_ms: int,
    fencing_epoch: int,
    tombstone: bool = False,
) -> str:
    """Compute a deterministic SHA-256 digest for a replicated write."""
    material = _canonical_json(
        {
            "fencing_epoch": fencing_epoch,
            "key": key,
            "origin_region": origin_region,
            "timestamp_ms": timestamp_ms,
            "tombstone": tombstone,
            "value": value,
        }
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ReplicatedWrite:
    """LWW-Element-Set replicated write entry with vector clock and fencing epoch."""

    key: str
    value: Any
    origin_region: str
    timestamp_ms: int
    fencing_epoch: int
    vector_clock: VectorClock
    write_hash: str
    tombstone: bool = False

    def tie_breaker_tuple(self) -> tuple[int, str, str]:
        return (self.timestamp_ms, self.origin_region, self.write_hash)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value,
            "origin_region": self.origin_region,
            "timestamp_ms": self.timestamp_ms,
            "fencing_epoch": self.fencing_epoch,
            "vector_clock": self.vector_clock.to_dict(),
            "write_hash": self.write_hash,
            "tombstone": self.tombstone,
        }


def resolve_write_conflict(
    existing: ReplicatedWrite,
    incoming: ReplicatedWrite,
) -> tuple[ReplicatedWrite, ReplicatedWrite, bool, VectorClock]:
    """Resolve causality or concurrent active-active conflict between two writes.

    Returns ``(winner, loser, was_conflict, merged_clock)``.
    Concurrent writes are resolved deterministically via LWW-Element-Set
    tie-breaking on ``(timestamp_ms, origin_region, write_hash)``.
    """
    relation = existing.vector_clock.compare(incoming.vector_clock)
    merged_clock = existing.vector_clock.merge(incoming.vector_clock)

    if relation == "before":
        return incoming, existing, False, merged_clock
    if relation in ("after", "equal"):
        return existing, incoming, False, merged_clock

    if incoming.tie_breaker_tuple() >= existing.tie_breaker_tuple():
        return incoming, existing, True, merged_clock
    return existing, incoming, True, merged_clock


@dataclass
class RegionalShard:
    """Tenant-scoped regional shard directory record."""

    shard_id: str
    tenant_id: str
    home_region: str
    replica_regions: list[str]
    routing_policy: RoutingPolicy
    vector_clock: VectorClock
    status: str = "active"
    p95_ttfb_ms: float = 0.0
    lease_epoch: int = 1
    updated_at: str = field(default_factory=_utc_now_iso)
    peer_urls: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "tenant_id": self.tenant_id,
            "home_region": self.home_region,
            "replica_regions": list(self.replica_regions),
            "routing_policy": self.routing_policy.to_dict(),
            "vector_clock": self.vector_clock.to_dict(),
            "status": self.status,
            "p95_ttfb_ms": self.p95_ttfb_ms,
            "lease_epoch": self.lease_epoch,
            "updated_at": self.updated_at,
            "peer_urls": dict(self.peer_urls),
        }


@dataclass
class DeltaSpoolEntry:
    """Queued anti-entropy replication delta for a target region."""

    delta_id: str
    shard_id: str
    tenant_id: str
    target_region: str
    write: ReplicatedWrite
    queued_at_ms: int
    attempts: int = 0
    status: Literal["pending", "replicated", "spooled_degraded"] = "pending"
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "delta_id": self.delta_id,
            "shard_id": self.shard_id,
            "tenant_id": self.tenant_id,
            "target_region": self.target_region,
            "queued_at_ms": self.queued_at_ms,
            "attempts": self.attempts,
            "status": self.status,
            "last_error": self.last_error,
            "write": self.write.to_dict(),
        }


class SpeedMeterTelemetry:
    """Headless throughput and latency telemetry modeling app/services/speed_meter.py."""

    def __init__(self, max_samples: int = 256) -> None:
        self._bytes_window: int = 0
        self._current_speed_bps: int = 0
        self._total_bytes: int = 0
        self._speed_listeners: list[Callable[[int], None]] = []
        self._global_ttfb_samples: deque[float] = deque(maxlen=max_samples)
        self._regional_ttfb_samples: dict[str, deque[float]] = {}
        self._replication_lag_samples: deque[float] = deque(maxlen=max_samples)
        self._max_samples = max_samples

    @property
    def current_speed_bps(self) -> int:
        return self._current_speed_bps

    @property
    def total_bytes(self) -> int:
        return self._total_bytes

    def subscribe(self, callback: Callable[[int], None]) -> None:
        self._speed_listeners.append(callback)

    def add_speed(self, byte_count: int) -> None:
        if byte_count < 0:
            raise ValidationError("byte_count must be non-negative")
        self._bytes_window += byte_count
        self._total_bytes += byte_count

    def tick(self, elapsed_seconds: float = 1.0) -> int:
        if elapsed_seconds <= 0:
            raise ValidationError("elapsed_seconds must be positive")
        self._current_speed_bps = int(round(self._bytes_window / elapsed_seconds))
        self._bytes_window = 0
        for listener in self._speed_listeners:
            listener(self._current_speed_bps)
        return self._current_speed_bps

    def record_ttfb(self, region_id: str, ttfb_ms: float) -> float:
        bounded = max(0.0, round(float(ttfb_ms), 3))
        self._global_ttfb_samples.append(bounded)
        bucket = self._regional_ttfb_samples.get(region_id)
        if bucket is None:
            bucket = deque(maxlen=self._max_samples)
            self._regional_ttfb_samples[region_id] = bucket
        bucket.append(bounded)
        return self.p95_ttfb_ms()

    def p95_ttfb_ms(self, region_id: str | None = None) -> float:
        if region_id is not None:
            bucket = self._regional_ttfb_samples.get(region_id)
            if bucket is None:
                return 0.0
            return compute_p95(list(bucket))
        return compute_p95(list(self._global_ttfb_samples))

    def record_replication_lag(self, lag_ms: float) -> None:
        self._replication_lag_samples.append(max(0.0, round(float(lag_ms), 3)))

    def p95_replication_lag_ms(self) -> float:
        return compute_p95(list(self._replication_lag_samples))

    def snapshot(self) -> dict[str, Any]:
        global_p95 = self.p95_ttfb_ms()
        return {
            "current_speed_bps": self._current_speed_bps,
            "total_replicated_bytes": self._total_bytes,
            "global_p95_ttfb_ms": global_p95,
            "sla_threshold_ms": GLOBAL_P95_TTFB_SLA_MS,
            "sla_compliant": global_p95 < GLOBAL_P95_TTFB_SLA_MS,
            "p95_replication_lag_ms": self.p95_replication_lag_ms(),
            "regional_p95_ttfb_ms": {
                region_id: compute_p95(list(samples))
                for region_id, samples in sorted(self._regional_ttfb_samples.items())
            },
            "sample_count": len(self._global_ttfb_samples),
        }


class CircuitBreaker:
    """Per-peer circuit breaker for resilient remote replication."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_timeout_s = max(0.01, recovery_timeout_s)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._state: CircuitState = "closed"
        self._failure_count: int = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if self._state == "open" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout_s:
                self._state = "half_open"
        return self._state

    def allow_request(self) -> bool:
        return self.state in ("closed", "half_open")

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = "closed"

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "half_open" or self._failure_count >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "failure_count": self._failure_count,
            "failure_threshold": self._failure_threshold,
            "recovery_timeout_s": self._recovery_timeout_s,
        }


class CloudEventEmitter:
    """Signed CloudEvents 1.0 emitter with SHA-256 data digest and HMAC-SHA256 signature."""

    def __init__(
        self,
        signing_key: str,
        *,
        max_history: int = 512,
    ) -> None:
        if not signing_key:
            raise ValidationError("signing_key must be non-empty")
        self._signing_key = signing_key
        self._history: deque[dict[str, Any]] = deque(maxlen=max_history)
        self._sinks: list[Callable[[dict[str, Any]], None]] = []

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._history)

    def add_sink(self, sink: Callable[[dict[str, Any]], None]) -> None:
        self._sinks.append(sink)

    def emit(
        self,
        *,
        event_kind: str,
        tenant_id: str,
        shard_id: str,
        correlation_id: str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        if event_kind not in VALID_EVENT_KINDS:
            raise ValidationError(f"Unsupported CloudEvent kind: {event_kind}")

        event_id = f"evt-{uuid.uuid4().hex}"
        timestamp = _utc_now_iso()
        subject = f"tenant/{tenant_id}/shard/{shard_id}"
        canonical_data = _canonical_json(data)
        data_digest = "sha256:" + hashlib.sha256(canonical_data.encode("utf-8")).hexdigest()

        unsigned_envelope = {
            "specversion": "1.0",
            "id": event_id,
            "source": CLOUDEVENT_SOURCE,
            "type": CLOUDEVENT_TYPE,
            "subject": subject,
            "time": timestamp,
            "datacontenttype": "application/json",
            "correlationid": correlation_id,
            "tenantid": tenant_id,
            "eventkind": event_kind,
            "datadigest": data_digest,
        }
        signing_input = _canonical_json(unsigned_envelope).encode("utf-8")
        signature_hex = hmac.new(
            self._signing_key.encode("utf-8"),
            signing_input,
            hashlib.sha256,
        ).hexdigest()

        event: dict[str, Any] = {
            **unsigned_envelope,
            "signature": f"hmac-sha256:{signature_hex}",
            "data": data,
        }
        self._history.append(event)
        for sink in self._sinks:
            sink(event)
        return event


def verify_cloudevent_signature(event: Mapping[str, Any], signing_key: str) -> bool:
    """Verify both SHA-256 datadigest and HMAC-SHA256 envelope signature."""
    required_keys = (
        "specversion",
        "id",
        "source",
        "type",
        "subject",
        "time",
        "datacontenttype",
        "correlationid",
        "tenantid",
        "eventkind",
        "datadigest",
        "signature",
        "data",
    )
    if any(k not in event for k in required_keys):
        return False

    expected_digest = (
        "sha256:" + hashlib.sha256(_canonical_json(event["data"]).encode("utf-8")).hexdigest()
    )
    if not hmac.compare_digest(str(event["datadigest"]), expected_digest):
        return False

    unsigned_envelope = {
        "specversion": event["specversion"],
        "id": event["id"],
        "source": event["source"],
        "type": event["type"],
        "subject": event["subject"],
        "time": event["time"],
        "datacontenttype": event["datacontenttype"],
        "correlationid": event["correlationid"],
        "tenantid": event["tenantid"],
        "eventkind": event["eventkind"],
        "datadigest": event["datadigest"],
    }
    expected_sig = (
        "hmac-sha256:"
        + hmac.new(
            signing_key.encode("utf-8"),
            _canonical_json(unsigned_envelope).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    )
    return hmac.compare_digest(str(event["signature"]), expected_sig)


class RegionalShardDirectoryStore:
    """Tenant-isolated SQLite WAL persistence for regional shard directory records."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path_str = str(db_path)
        self._is_memory = self._db_path_str == ":memory:"
        self._memory_conn: sqlite3.Connection | None = None
        if not self._is_memory:
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row
                self._memory_conn.execute("PRAGMA foreign_keys=ON;")
            conn = self._memory_conn
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            return

        conn = sqlite3.connect(self._db_path_str, timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize_schema(self) -> None:
        ddl = f"""
        CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
            shard_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            home_region TEXT NOT NULL,
            replica_regions_json TEXT NOT NULL,
            routing_policy_json TEXT NOT NULL,
            vector_clock_json TEXT NOT NULL,
            status TEXT NOT NULL,
            p95_ttfb_ms REAL NOT NULL,
            lease_epoch INTEGER NOT NULL DEFAULT 1,
            peer_urls_json TEXT NOT NULL DEFAULT '{{}}',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, shard_id)
        );
        """
        index_ddl = (
            f"CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant "
            f"ON {SQLITE_TABLE}(tenant_id, status);"
        )
        with self._connection() as conn:
            conn.execute(ddl)
            conn.execute(index_ddl)

    def upsert_shard(self, shard: RegionalShard) -> None:
        sql = f"""
        INSERT INTO {SQLITE_TABLE} (
            shard_id,
            tenant_id,
            home_region,
            replica_regions_json,
            routing_policy_json,
            vector_clock_json,
            status,
            p95_ttfb_ms,
            lease_epoch,
            peer_urls_json,
            updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(tenant_id, shard_id) DO UPDATE SET
            home_region = excluded.home_region,
            replica_regions_json = excluded.replica_regions_json,
            routing_policy_json = excluded.routing_policy_json,
            vector_clock_json = excluded.vector_clock_json,
            status = excluded.status,
            p95_ttfb_ms = excluded.p95_ttfb_ms,
            lease_epoch = excluded.lease_epoch,
            peer_urls_json = excluded.peer_urls_json,
            updated_at = excluded.updated_at;
        """
        params = (
            shard.shard_id,
            shard.tenant_id,
            shard.home_region,
            _canonical_json(shard.replica_regions),
            _canonical_json(shard.routing_policy.to_dict()),
            _canonical_json(shard.vector_clock.to_dict()),
            shard.status,
            float(shard.p95_ttfb_ms),
            int(shard.lease_epoch),
            _canonical_json(shard.peer_urls),
            shard.updated_at,
        )
        with self._connection() as conn:
            conn.execute(sql, params)

    def _row_to_shard(self, row: sqlite3.Row) -> RegionalShard:
        return RegionalShard(
            shard_id=str(row["shard_id"]),
            tenant_id=str(row["tenant_id"]),
            home_region=str(row["home_region"]),
            replica_regions=list(json.loads(str(row["replica_regions_json"]))),
            routing_policy=RoutingPolicy.from_dict(json.loads(str(row["routing_policy_json"]))),
            vector_clock=VectorClock.from_dict(json.loads(str(row["vector_clock_json"]))),
            status=str(row["status"]),
            p95_ttfb_ms=float(row["p95_ttfb_ms"]),
            lease_epoch=int(row["lease_epoch"]),
            peer_urls=dict(json.loads(str(row["peer_urls_json"]))),
            updated_at=str(row["updated_at"]),
        )

    def get_shard(self, tenant_id: str, shard_id: str) -> RegionalShard | None:
        sql = f"""
        SELECT shard_id, tenant_id, home_region, replica_regions_json,
               routing_policy_json, vector_clock_json, status, p95_ttfb_ms,
               lease_epoch, peer_urls_json, updated_at
        FROM {SQLITE_TABLE}
        WHERE tenant_id = ? AND shard_id = ?;
        """
        with self._connection() as conn:
            row = conn.execute(sql, (tenant_id, shard_id)).fetchone()
        if row is None:
            return None
        return self._row_to_shard(row)

    def shard_exists_for_other_tenant(self, tenant_id: str, shard_id: str) -> bool:
        sql = f"""
        SELECT 1 FROM {SQLITE_TABLE}
        WHERE shard_id = ? AND tenant_id != ?
        LIMIT 1;
        """
        with self._connection() as conn:
            row = conn.execute(sql, (shard_id, tenant_id)).fetchone()
        return row is not None

    def list_shards(self, tenant_id: str) -> list[RegionalShard]:
        sql = f"""
        SELECT shard_id, tenant_id, home_region, replica_regions_json,
               routing_policy_json, vector_clock_json, status, p95_ttfb_ms,
               lease_epoch, peer_urls_json, updated_at
        FROM {SQLITE_TABLE}
        WHERE tenant_id = ?
        ORDER BY shard_id ASC;
        """
        with self._connection() as conn:
            rows = conn.execute(sql, (tenant_id,)).fetchall()
        return [self._row_to_shard(r) for r in rows]

    def close(self) -> None:
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None


PeerTransport = Callable[[str, str, dict[str, Any], float], Awaitable[dict[str, Any]]]


class ActiveActiveMultiRegionGeoReplicationAdapter:
    """Core service for R13-F36 Active-Active Multi-Region Geo-Replication."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        signing_key: str = "r13-f36-enterprise-geo-replication-signing-key",
        regions: dict[str, RegionNode] | None = None,
        authorizer: ReBACAuthorizer | None = None,
        peer_transport: PeerTransport | None = None,
        circuit_failure_threshold: int = 3,
        circuit_recovery_timeout_s: float = 30.0,
        max_retries: int = 2,
        retry_base_delay_ms: float = 20.0,
        fallback_budget_ms: float = 400.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.store = RegionalShardDirectoryStore(db_path)
        self.regions: dict[str, RegionNode] = (
            dict(regions) if regions is not None else build_default_regions()
        )
        self.authorizer: ReBACAuthorizer = (
            authorizer if authorizer is not None else ReBACAuthorizer()
        )
        self.telemetry = SpeedMeterTelemetry()
        self.emitter = CloudEventEmitter(signing_key=signing_key)
        self._peer_transport: PeerTransport | None = peer_transport
        self._http_session: ClientSession | None = None
        self._circuit_failure_threshold = circuit_failure_threshold
        self._circuit_recovery_timeout_s = circuit_recovery_timeout_s
        self._max_retries = max(0, max_retries)
        self._retry_base_delay_ms = max(1.0, retry_base_delay_ms)
        self._fallback_budget_ms = min(max(10.0, fallback_budget_ms), FALLBACK_MAX_LATENCY_MS - 10.0)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._circuit_breakers: dict[str, CircuitBreaker] = {}
        self._kv_state: dict[tuple[str, str], dict[str, ReplicatedWrite]] = {}
        self._anti_entropy_queue: deque[DeltaSpoolEntry] = deque(maxlen=1024)

    def _get_circuit_breaker(self, region_id: str) -> CircuitBreaker:
        breaker = self._circuit_breakers.get(region_id)
        if breaker is None:
            breaker = CircuitBreaker(
                failure_threshold=self._circuit_failure_threshold,
                recovery_timeout_s=self._circuit_recovery_timeout_s,
                clock=self._clock,
            )
            self._circuit_breakers[region_id] = breaker
        return breaker

    def _get_region(self, region_id: str) -> RegionNode:
        node = self.regions.get(region_id)
        if node is None:
            raise ValidationError(
                f"Unknown region_id: {region_id}",
                details={"region_id": region_id, "known_regions": sorted(self.regions.keys())},
            )
        return node

    def _load_tenant_shard(self, context: AccessContext, shard_id: str) -> RegionalShard:
        _validate_identifier(shard_id, "shard_id")
        shard = self.store.get_shard(context.tenant_id, shard_id)
        if shard is None:
            if self.store.shard_exists_for_other_tenant(context.tenant_id, shard_id):
                raise TenantIsolationError(
                    "Cross-tenant shard access denied",
                    details={"shard_id": shard_id},
                )
            raise ShardNotFoundError(
                f"Shard '{shard_id}' not found",
                details={"shard_id": shard_id},
            )
        self.authorizer.enforce_tenant_ownership(context, shard.tenant_id)
        return shard

    def register_shard(
        self,
        context: AccessContext,
        *,
        shard_id: str,
        home_region: str,
        replica_regions: Sequence[str] | None = None,
        routing_policy: RoutingPolicy | Mapping[str, Any] | None = None,
        peer_urls: Mapping[str, str] | None = None,
        status: str = "active",
    ) -> RegionalShard:
        """Register or update a tenant-scoped regional shard directory record."""
        self.authorizer.authorize(context, "shard:write")
        _validate_identifier(shard_id, "shard_id")
        home_node = self._get_region(home_region)

        if self.store.shard_exists_for_other_tenant(context.tenant_id, shard_id):
            raise TenantIsolationError(
                "Cross-tenant shard modification denied",
                details={"shard_id": shard_id},
            )

        replicas_raw = list(replica_regions) if replica_regions is not None else []
        deduped_replicas: list[str] = []
        for reg in replicas_raw:
            self._get_region(reg)
            if reg != home_region and reg not in deduped_replicas:
                deduped_replicas.append(reg)

        policy = (
            routing_policy
            if isinstance(routing_policy, RoutingPolicy)
            else RoutingPolicy.from_dict(routing_policy)
        )

        if policy.strict_residency and policy.residency_zone is not None:
            if home_node.residency_zone != policy.residency_zone:
                raise ResidencyViolationError(
                    f"Home region '{home_region}' ({home_node.residency_zone}) violates "
                    f"pinned residency zone '{policy.residency_zone}'",
                    details={
                        "home_region": home_region,
                        "residency_zone": policy.residency_zone,
                    },
                )
            for rep in deduped_replicas:
                rep_node = self._get_region(rep)
                if rep_node.residency_zone != policy.residency_zone:
                    raise ResidencyViolationError(
                        f"Replica region '{rep}' ({rep_node.residency_zone}) violates "
                        f"pinned residency zone '{policy.residency_zone}'",
                        details={"replica_region": rep, "residency_zone": policy.residency_zone},
                    )

        validated_peers: dict[str, str] = {}
        if peer_urls is not None:
            for reg, url in peer_urls.items():
                self._get_region(reg)
                validated_peers[reg] = validate_peer_url(url)

        existing = self.store.get_shard(context.tenant_id, shard_id)
        lease_epoch = existing.lease_epoch if existing is not None else 1
        vector_clock = existing.vector_clock if existing is not None else VectorClock({home_region: 0})
        p95_ttfb_ms = existing.p95_ttfb_ms if existing is not None else 0.0

        shard = RegionalShard(
            shard_id=shard_id,
            tenant_id=context.tenant_id,
            home_region=home_region,
            replica_regions=deduped_replicas,
            routing_policy=policy,
            vector_clock=vector_clock,
            status=status,
            p95_ttfb_ms=p95_ttfb_ms,
            lease_epoch=lease_epoch,
            updated_at=_utc_now_iso(),
            peer_urls=validated_peers,
        )
        self.store.upsert_shard(shard)

        self.emitter.emit(
            event_kind="shard_registered",
            tenant_id=context.tenant_id,
            shard_id=shard.shard_id,
            correlation_id=context.correlation_id,
            data={
                "shard_id": shard.shard_id,
                "tenant_id": shard.tenant_id,
                "home_region": shard.home_region,
                "replica_regions": list(shard.replica_regions),
                "residency_zone": shard.routing_policy.residency_zone,
                "lease_epoch": shard.lease_epoch,
                "status": shard.status,
            },
        )
        return shard

    def get_shard(self, context: AccessContext, shard_id: str) -> RegionalShard:
        self.authorizer.authorize(context, "shard:read")
        return self._load_tenant_shard(context, shard_id)

    def list_shards(self, context: AccessContext) -> list[RegionalShard]:
        self.authorizer.authorize(context, "shard:read")
        return self.store.list_shards(context.tenant_id)

    def set_region_health(
        self,
        context: AccessContext,
        *,
        region_id: str,
        status: RegionHealthStatus,
        weight: float | None = None,
        extra_latency_ms: float | None = None,
    ) -> RegionNode:
        """Update region health status, routing weight, or latency penalty."""
        self.authorizer.authorize(context, "region:health")
        if status not in ("healthy", "degraded", "unhealthy"):
            raise ValidationError(f"Invalid health status: {status}")
        if weight is not None and (weight <= 0.0 or weight > 1.0):
            raise ValidationError("weight must be in (0.0, 1.0]")
        if extra_latency_ms is not None and extra_latency_ms < 0.0:
            raise ValidationError("extra_latency_ms must be non-negative")
        node = self._get_region(region_id)
        node.health_status = status
        if weight is not None:
            node.weight = float(weight)
        if extra_latency_ms is not None:
            node.extra_latency_ms = float(extra_latency_ms)
        return node

    def _estimate_region_ttfb_ms(
        self,
        *,
        region: RegionNode,
        client_lat: float | None,
        client_lon: float | None,
        client_region: str | None,
    ) -> float:
        if client_lat is not None and client_lon is not None:
            dist_km = haversine_km(client_lat, client_lon, region.latitude, region.longitude)
        elif client_region is not None:
            src = self._get_region(client_region)
            dist_km = haversine_km(src.latitude, src.longitude, region.latitude, region.longitude)
        else:
            dist_km = 0.0

        propagation_ms = dist_km / 100.0
        health_penalty = 25.0 if region.health_status == "degraded" else 0.0
        return round(region.base_ttfb_ms + propagation_ms + health_penalty + region.extra_latency_ms, 3)

    def resolve_route(
        self,
        context: AccessContext,
        *,
        shard_id: str,
        client_lat: float | None = None,
        client_lon: float | None = None,
        client_region: str | None = None,
        observed_ttfb_ms: float | None = None,
    ) -> dict[str, Any]:
        """Resolve optimal Geo-DNS target region enforcing residency pinning and <80ms P95 SLA."""
        self.authorizer.authorize(context, "route:resolve")
        shard = self._load_tenant_shard(context, shard_id)
        policy = shard.routing_policy

        candidate_ids = [shard.home_region, *shard.replica_regions]
        candidates: list[RegionNode] = []
        for reg_id in candidate_ids:
            node = self.regions.get(reg_id)
            if node is None:
                continue
            if policy.strict_residency and policy.residency_zone is not None:
                if node.residency_zone != policy.residency_zone:
                    continue
            if len(policy.allowed_regions) > 0 and reg_id not in policy.allowed_regions:
                continue
            if node.health_status == "unhealthy":
                continue
            candidates.append(node)

        if len(candidates) == 0:
            raise ResidencyViolationError(
                f"No healthy in-residency regions available for shard '{shard_id}'",
                details={
                    "shard_id": shard_id,
                    "residency_zone": policy.residency_zone,
                },
            )

        scored: list[tuple[float, float, RegionNode]] = []
        for node in candidates:
            est_ttfb = self._estimate_region_ttfb_ms(
                region=node,
                client_lat=client_lat,
                client_lon=client_lon,
                client_region=client_region,
            )
            effective_weight = max(0.05, node.weight * max(0.05, policy.health_weight))
            weighted_score = est_ttfb / effective_weight
            scored.append((weighted_score, est_ttfb, node))

        scored.sort(key=lambda item: (item[0], item[1], item[2].region_id))
        _, estimated_ttfb_ms, selected = scored[0]

        measured_ttfb = (
            max(0.0, round(float(observed_ttfb_ms), 3))
            if observed_ttfb_ms is not None
            else estimated_ttfb_ms
        )
        global_p95 = self.telemetry.record_ttfb(selected.region_id, measured_ttfb)
        sla_threshold = min(GLOBAL_P95_TTFB_SLA_MS, policy.max_ttfb_ms)
        sla_met = global_p95 < sla_threshold and measured_ttfb < sla_threshold

        shard.p95_ttfb_ms = global_p95
        shard.updated_at = _utc_now_iso()
        self.store.upsert_shard(shard)

        residency_pinned = policy.strict_residency and policy.residency_zone is not None
        self.emitter.emit(
            event_kind="route_resolved",
            tenant_id=context.tenant_id,
            shard_id=shard.shard_id,
            correlation_id=context.correlation_id,
            data={
                "shard_id": shard.shard_id,
                "tenant_id": shard.tenant_id,
                "selected_region": selected.region_id,
                "estimated_ttfb_ms": measured_ttfb,
                "p95_ttfb_ms": global_p95,
                "residency_pinned": residency_pinned,
                "sla_met": sla_met,
            },
        )

        if not sla_met:
            self.emitter.emit(
                event_kind="ttfb_sla_breached",
                tenant_id=context.tenant_id,
                shard_id=shard.shard_id,
                correlation_id=context.correlation_id,
                data={
                    "shard_id": shard.shard_id,
                    "tenant_id": shard.tenant_id,
                    "region_id": selected.region_id,
                    "observed_ttfb_ms": measured_ttfb,
                    "p95_ttfb_ms": global_p95,
                    "sla_threshold_ms": sla_threshold,
                },
            )

        return {
            "shard_id": shard.shard_id,
            "tenant_id": shard.tenant_id,
            "selected_region": selected.region_id,
            "residency_zone": selected.residency_zone,
            "residency_pinned": residency_pinned,
            "estimated_ttfb_ms": measured_ttfb,
            "p95_ttfb_ms": global_p95,
            "sla_threshold_ms": sla_threshold,
            "sla_met": sla_met,
            "lease_epoch": shard.lease_epoch,
            "candidates": [
                {
                    "region_id": node.region_id,
                    "estimated_ttfb_ms": est,
                    "weighted_score": round(score, 3),
                    "health_status": node.health_status,
                }
                for score, est, node in scored
            ],
        }

    async def _default_http_peer_transport(
        self,
        peer_url: str,
        region_id: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        validated_url = validate_peer_url(peer_url)
        if self._http_session is None or self._http_session.closed:
            self._http_session = ClientSession()
        timeout = ClientTimeout(total=max(0.02, timeout_s))
        async with self._http_session.post(
            validated_url,
            json=payload,
            timeout=timeout,
            headers={"X-Target-Region": region_id},
        ) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Peer {region_id} returned HTTP {resp.status}")
            return {"status": "acked", "region_id": region_id, "http_status": resp.status}

    async def _deliver_to_peer_with_resilience(
        self,
        *,
        peer_region: str,
        peer_url: str,
        payload: dict[str, Any],
        deadline_monotonic: float,
    ) -> tuple[bool, str | None]:
        breaker = self._get_circuit_breaker(peer_region)
        if not breaker.allow_request():
            return False, f"circuit_open:{peer_region}"

        transport = (
            self._peer_transport
            if self._peer_transport is not None
            else self._default_http_peer_transport
        )
        last_error: str | None = None
        attempts = self._max_retries + 1

        for attempt in range(attempts):
            remaining_s = deadline_monotonic - self._clock()
            if remaining_s <= 0.005:
                last_error = f"fallback_budget_exceeded:{peer_region}"
                breaker.record_failure()
                break

            try:
                per_attempt_timeout = min(remaining_s, max(0.02, remaining_s / max(1, attempts - attempt)))
                await asyncio.wait_for(
                    transport(peer_url, peer_region, payload, per_attempt_timeout),
                    timeout=per_attempt_timeout,
                )
                breaker.record_success()
                return True, None
            except (TimeoutError, ClientError, OSError, RuntimeError, GeoReplicationError) as exc:
                last_error = str(exc) or exc.__class__.__name__
                breaker.record_failure()
                if not breaker.allow_request():
                    break
                if attempt < attempts - 1:
                    base_s = (self._retry_base_delay_ms / 1000.0) * (2**attempt)
                    jitter_s = random.uniform(0.0, base_s * 0.5)
                    remaining_after = deadline_monotonic - self._clock()
                    sleep_s = min(base_s + jitter_s, max(0.0, remaining_after - 0.01))
                    if sleep_s > 0.0:
                        await asyncio.sleep(sleep_s)

        return False, last_error or f"peer_unreachable:{peer_region}"

    async def replicate_delta(
        self,
        context: AccessContext,
        *,
        shard_id: str,
        key: str,
        value: Any,
        origin_region: str,
        fencing_epoch: int | None = None,
        vector_clock: Mapping[str, int] | None = None,
        timestamp_ms: int | None = None,
        tombstone: bool = False,
        payload_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Apply an active-active CRDT/LWW write locally and replicate to peer regions.

        Enforces fencing epoch checks, deterministic vector-clock conflict resolution,
        and <500ms degraded local-region spool fallback on peer unavailability.
        """
        self.authorizer.authorize(context, "delta:replicate")
        shard = self._load_tenant_shard(context, shard_id)
        self._get_region(origin_region)
        if not isinstance(key, str) or not key.strip():
            raise ValidationError("key must be a non-empty string")

        effective_epoch = fencing_epoch if fencing_epoch is not None else shard.lease_epoch
        if effective_epoch < shard.lease_epoch:
            raise StaleFencingTokenError(
                f"Stale fencing epoch {effective_epoch} rejected; active lease_epoch is {shard.lease_epoch}",
                details={
                    "shard_id": shard.shard_id,
                    "provided_epoch": effective_epoch,
                    "active_lease_epoch": shard.lease_epoch,
                },
            )

        effective_ts = timestamp_ms if timestamp_ms is not None else _utc_now_ms()
        incoming_vc = (
            VectorClock.from_dict(vector_clock)
            if vector_clock is not None
            else shard.vector_clock.increment(origin_region)
        )
        write_hash = compute_write_hash(
            key=key,
            value=value,
            origin_region=origin_region,
            timestamp_ms=effective_ts,
            fencing_epoch=effective_epoch,
            tombstone=tombstone,
        )
        incoming_write = ReplicatedWrite(
            key=key,
            value=value,
            origin_region=origin_region,
            timestamp_ms=effective_ts,
            fencing_epoch=effective_epoch,
            vector_clock=incoming_vc,
            write_hash=write_hash,
            tombstone=tombstone,
        )

        state_bucket = self._kv_state.setdefault((shard.tenant_id, shard.shard_id), {})
        existing_write = state_bucket.get(key)
        conflict_detected = False
        winner = incoming_write
        merged_clock = shard.vector_clock.merge(incoming_vc)

        if existing_write is not None:
            winner, loser, conflict_detected, resolved_clock = resolve_write_conflict(
                existing_write,
                incoming_write,
            )
            merged_clock = merged_clock.merge(resolved_clock)
            if conflict_detected:
                self.emitter.emit(
                    event_kind="conflict_resolved",
                    tenant_id=context.tenant_id,
                    shard_id=shard.shard_id,
                    correlation_id=context.correlation_id,
                    data={
                        "shard_id": shard.shard_id,
                        "tenant_id": shard.tenant_id,
                        "key": key,
                        "winner_region": winner.origin_region,
                        "winner_write_hash": winner.write_hash,
                        "loser_region": loser.origin_region,
                        "loser_write_hash": loser.write_hash,
                        "resolution_strategy": "lww_element_set_deterministic",
                        "merged_vector_clock": merged_clock.to_dict(),
                    },
                )

        state_bucket[key] = winner
        shard.vector_clock = merged_clock
        shard.updated_at = _utc_now_iso()
        self.store.upsert_shard(shard)

        serialized_bytes = (
            payload_bytes
            if payload_bytes is not None
            else len(_canonical_json(winner.to_dict()).encode("utf-8"))
        )
        self.telemetry.add_speed(serialized_bytes)

        all_shard_regions = [shard.home_region, *shard.replica_regions]
        target_regions = [r for r in all_shard_regions if r != origin_region]

        start_monotonic = self._clock()
        deadline_monotonic = start_monotonic + (self._fallback_budget_ms / 1000.0)
        replicated_regions: list[str] = []
        failed_peers: list[str] = []
        spooled_delta_ids: list[str] = []

        for target_region in target_regions:
            delta_id = f"delta-{uuid.uuid4().hex[:16]}"
            peer_url = shard.peer_urls.get(target_region) or self.regions[target_region].peer_url
            entry = DeltaSpoolEntry(
                delta_id=delta_id,
                shard_id=shard.shard_id,
                tenant_id=shard.tenant_id,
                target_region=target_region,
                write=winner,
                queued_at_ms=_utc_now_ms(),
            )
            if peer_url is None:
                entry.status = "replicated"
                entry.attempts = 1
                replicated_regions.append(target_region)
                self._anti_entropy_queue.append(entry)
                continue

            entry.attempts += 1
            delivered, error_msg = await self._deliver_to_peer_with_resilience(
                peer_region=target_region,
                peer_url=peer_url,
                payload={
                    "shard_id": shard.shard_id,
                    "tenant_id": shard.tenant_id,
                    "write": winner.to_dict(),
                    "correlation_id": context.correlation_id,
                },
                deadline_monotonic=deadline_monotonic,
            )
            if delivered:
                entry.status = "replicated"
                replicated_regions.append(target_region)
            else:
                entry.status = "spooled_degraded"
                entry.last_error = error_msg
                failed_peers.append(target_region)
                spooled_delta_ids.append(delta_id)
            self._anti_entropy_queue.append(entry)

        elapsed_ms = round((self._clock() - start_monotonic) * 1000.0, 3)
        self.telemetry.record_replication_lag(elapsed_ms)

        self.emitter.emit(
            event_kind="delta_replicated",
            tenant_id=context.tenant_id,
            shard_id=shard.shard_id,
            correlation_id=context.correlation_id,
            data={
                "shard_id": shard.shard_id,
                "tenant_id": shard.tenant_id,
                "key": key,
                "origin_region": origin_region,
                "target_regions": target_regions,
                "fencing_epoch": effective_epoch,
                "vector_clock": merged_clock.to_dict(),
                "write_hash": winner.write_hash,
                "replication_lag_ms": elapsed_ms,
            },
        )

        if len(failed_peers) > 0:
            first_spooled = spooled_delta_ids[0]
            self.emitter.emit(
                event_kind="fallback_triggered",
                tenant_id=context.tenant_id,
                shard_id=shard.shard_id,
                correlation_id=context.correlation_id,
                data={
                    "shard_id": shard.shard_id,
                    "tenant_id": shard.tenant_id,
                    "error_code": CORE_PROVIDER_UNAVAILABLE_CODE,
                    "degraded_mode": "local_region_spool",
                    "failed_peers": failed_peers,
                    "fallback_latency_ms": elapsed_ms,
                    "spooled_delta_id": first_spooled,
                },
            )
            return {
                "shard_id": shard.shard_id,
                "tenant_id": shard.tenant_id,
                "key": key,
                "winner": winner.to_dict(),
                "conflict_resolved": conflict_detected,
                "vector_clock": merged_clock.to_dict(),
                "replicated_regions": replicated_regions,
                "spooled_delta_ids": spooled_delta_ids,
                "degraded": True,
                "fallback_latency_ms": elapsed_ms,
                "error": {
                    "code": CORE_PROVIDER_UNAVAILABLE_CODE,
                    "message": "Remote peer region unavailable; delta spooled in local region",
                    "degraded_mode": "local_region_spool",
                    "failed_peers": failed_peers,
                    "fallback_latency_ms": elapsed_ms,
                    "correlation_id": context.correlation_id,
                },
            }

        return {
            "shard_id": shard.shard_id,
            "tenant_id": shard.tenant_id,
            "key": key,
            "winner": winner.to_dict(),
            "conflict_resolved": conflict_detected,
            "vector_clock": merged_clock.to_dict(),
            "replicated_regions": replicated_regions,
            "spooled_delta_ids": [],
            "degraded": False,
            "replication_lag_ms": elapsed_ms,
        }

    def failover_region(
        self,
        context: AccessContext,
        *,
        shard_id: str,
        failed_region: str | None = None,
        target_region: str | None = None,
        reason: str = "automated_health_failover",
    ) -> dict[str, Any]:
        """Promote a healthy in-residency replica and increment the fencing lease epoch."""
        self.authorizer.authorize(context, "region:failover")
        shard = self._load_tenant_shard(context, shard_id)
        previous_primary = failed_region if failed_region is not None else shard.home_region
        self._get_region(previous_primary)

        if previous_primary == shard.home_region:
            self.regions[previous_primary].health_status = "unhealthy"

        policy = shard.routing_policy
        eligible: list[RegionNode] = []
        for rep_id in shard.replica_regions:
            if rep_id == previous_primary:
                continue
            node = self.regions.get(rep_id)
            if node is None or node.health_status == "unhealthy":
                continue
            if policy.strict_residency and policy.residency_zone is not None:
                if node.residency_zone != policy.residency_zone:
                    continue
            if len(policy.allowed_regions) > 0 and rep_id not in policy.allowed_regions:
                continue
            eligible.append(node)

        promoted: RegionNode | None = None
        if target_region is not None:
            target_node = self._get_region(target_region)
            if policy.strict_residency and policy.residency_zone is not None:
                if target_node.residency_zone != policy.residency_zone:
                    raise ResidencyViolationError(
                        f"Failover target '{target_region}' violates residency zone '{policy.residency_zone}'",
                        details={"target_region": target_region, "residency_zone": policy.residency_zone},
                    )
            if target_node.health_status == "unhealthy":
                raise FailoverUnavailableError(
                    f"Failover target '{target_region}' is unhealthy",
                    details={"target_region": target_region},
                )
            if target_region not in shard.replica_regions and target_region != shard.home_region:
                raise ValidationError(
                    f"Failover target '{target_region}' is not a member of shard '{shard_id}'",
                    details={"target_region": target_region},
                )
            promoted = target_node
        else:
            if len(eligible) == 0:
                raise FailoverUnavailableError(
                    f"No healthy in-residency replica available for failover of shard '{shard_id}'",
                    details={"shard_id": shard_id, "previous_primary": previous_primary},
                )
            eligible.sort(
                key=lambda n: (
                    0 if n.health_status == "healthy" else 1,
                    n.base_ttfb_ms + n.extra_latency_ms,
                    n.region_id,
                )
            )
            promoted = eligible[0]

        new_replicas = [r for r in shard.replica_regions if r != promoted.region_id]
        if previous_primary != promoted.region_id and previous_primary not in new_replicas:
            new_replicas.append(previous_primary)

        shard.home_region = promoted.region_id
        shard.replica_regions = new_replicas
        shard.lease_epoch += 1
        shard.status = "failover_active"
        shard.updated_at = _utc_now_iso()
        self.store.upsert_shard(shard)

        self.emitter.emit(
            event_kind="region_failover",
            tenant_id=context.tenant_id,
            shard_id=shard.shard_id,
            correlation_id=context.correlation_id,
            data={
                "shard_id": shard.shard_id,
                "tenant_id": shard.tenant_id,
                "previous_primary": previous_primary,
                "promoted_primary": promoted.region_id,
                "new_lease_epoch": shard.lease_epoch,
                "reason": reason,
            },
        )

        return {
            "shard_id": shard.shard_id,
            "tenant_id": shard.tenant_id,
            "previous_primary": previous_primary,
            "promoted_primary": promoted.region_id,
            "new_lease_epoch": shard.lease_epoch,
            "replica_regions": list(shard.replica_regions),
            "status": shard.status,
            "reason": reason,
        }

    def get_telemetry(self, context: AccessContext) -> dict[str, Any]:
        """Return tenant-scoped telemetry, speed-meter stats, circuit breakers, and spool depth."""
        self.authorizer.authorize(context, "telemetry:read")
        tenant_shards = self.store.list_shards(context.tenant_id)
        tenant_spool = [
            e.to_dict()
            for e in self._anti_entropy_queue
            if e.tenant_id == context.tenant_id and e.status == "spooled_degraded"
        ]
        return {
            "feature_id": FEATURE_ID,
            "tenant_id": context.tenant_id,
            "shard_count": len(tenant_shards),
            "speed_meter": self.telemetry.snapshot(),
            "regions": {
                region_id: node.to_dict() for region_id, node in sorted(self.regions.items())
            },
            "circuit_breakers": {
                region_id: cb.snapshot()
                for region_id, cb in sorted(self._circuit_breakers.items())
            },
            "degraded_spool_depth": len(tenant_spool),
            "degraded_spool_entries": tenant_spool,
        }

    async def close(self) -> None:
        if self._http_session is not None and not self._http_session.closed:
            await self._http_session.close()
        self.store.close()


ADAPTER_APP_KEY: web.AppKey[ActiveActiveMultiRegionGeoReplicationAdapter] = web.AppKey(
    "r13_f36_geo_replication_adapter",
    ActiveActiveMultiRegionGeoReplicationAdapter,
)


def _extract_access_context(request: web.Request) -> AccessContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject_id = request.headers.get("X-Subject-Id", "").strip()
    raw_roles = request.headers.get("X-Roles", "")
    roles = frozenset(r.strip().lower() for r in raw_roles.split(",") if r.strip())
    correlation_id = (
        request.headers.get("X-Correlation-Id", "").strip()
        or f"corr-{uuid.uuid4().hex[:16]}"
    )
    return AccessContext(
        tenant_id=tenant_id,
        subject_id=subject_id,
        roles=roles,
        correlation_id=correlation_id,
    )


async def _parse_json_body(request: web.Request) -> dict[str, Any]:
    raw_invalid = False
    payload: Any = None
    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        raw_invalid = True
    if raw_invalid or not isinstance(payload, dict):
        raise ValidationError("Request body must be a valid JSON object")
    return payload


def _error_response(exc: GeoReplicationError, correlation_id: str) -> web.Response:
    return web.json_response(
        {"error": exc.to_error_envelope(correlation_id=correlation_id)},
        status=exc.status_code,
    )


async def _handle_register_shard(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    try:
        body = await _parse_json_body(request)
        shard = adapter.register_shard(
            ctx,
            shard_id=str(body.get("shard_id", "")),
            home_region=str(body.get("home_region", "")),
            replica_regions=body.get("replica_regions"),
            routing_policy=body.get("routing_policy"),
            peer_urls=body.get("peer_urls"),
            status=str(body.get("status", "active")),
        )
        return web.json_response({"shard": shard.to_dict()}, status=201)
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_list_shards(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    try:
        shards = adapter.list_shards(ctx)
        return web.json_response(
            {"shards": [s.to_dict() for s in shards], "count": len(shards)},
            status=200,
        )
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_get_shard(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    shard_id = request.match_info["shard_id"]
    try:
        shard = adapter.get_shard(ctx, shard_id)
        return web.json_response({"shard": shard.to_dict()}, status=200)
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_resolve_route(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    try:
        body = await _parse_json_body(request)
        result = adapter.resolve_route(
            ctx,
            shard_id=str(body.get("shard_id", "")),
            client_lat=body.get("client_lat"),
            client_lon=body.get("client_lon"),
            client_region=body.get("client_region"),
            observed_ttfb_ms=body.get("observed_ttfb_ms"),
        )
        return web.json_response(result, status=200)
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_replicate_delta(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    try:
        body = await _parse_json_body(request)
        result = await adapter.replicate_delta(
            ctx,
            shard_id=str(body.get("shard_id", "")),
            key=str(body.get("key", "")),
            value=body.get("value"),
            origin_region=str(body.get("origin_region", "")),
            fencing_epoch=body.get("fencing_epoch"),
            vector_clock=body.get("vector_clock"),
            timestamp_ms=body.get("timestamp_ms"),
            tombstone=bool(body.get("tombstone", False)),
            payload_bytes=body.get("payload_bytes"),
        )
        status_code = 503 if result.get("degraded") else 200
        return web.json_response(result, status=status_code)
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_failover_region(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    try:
        body = await _parse_json_body(request)
        result = adapter.failover_region(
            ctx,
            shard_id=str(body.get("shard_id", "")),
            failed_region=body.get("failed_region"),
            target_region=body.get("target_region"),
            reason=str(body.get("reason", "automated_health_failover")),
        )
        return web.json_response(result, status=200)
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_get_telemetry(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    ctx = _extract_access_context(request)
    try:
        result = adapter.get_telemetry(ctx)
        return web.json_response(result, status=200)
    except GeoReplicationError as exc:
        return _error_response(exc, ctx.correlation_id)


async def _handle_health_get(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "category": CATEGORY,
            "global_p95_ttfb_ms": adapter.telemetry.p95_ttfb_ms(),
            "sla_threshold_ms": GLOBAL_P95_TTFB_SLA_MS,
        },
        status=200,
    )


async def _handle_health_head(_request: web.Request) -> web.Response:
    return web.Response(status=200)


async def _on_app_cleanup(app: web.Application) -> None:
    adapter = app.get(ADAPTER_APP_KEY)
    if adapter is not None:
        await adapter.close()


def register_routes(
    app: web.Application,
    adapter: ActiveActiveMultiRegionGeoReplicationAdapter,
    *,
    base_path: str = API_BASE_PATH,
) -> web.Application:
    """Attach R13-F36 REST routes and lifecycle hooks to an aiohttp Application."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(f"{base_path}/shards", _handle_register_shard)
    app.router.add_get(f"{base_path}/shards", _handle_list_shards)
    app.router.add_get(f"{base_path}/shards/{{shard_id}}", _handle_get_shard)
    app.router.add_post(f"{base_path}/route", _handle_resolve_route)
    app.router.add_post(f"{base_path}/replicate", _handle_replicate_delta)
    app.router.add_post(f"{base_path}/failover", _handle_failover_region)
    app.router.add_get(f"{base_path}/telemetry", _handle_get_telemetry)
    app.router.add_get(f"{base_path}/health", _handle_health_get, allow_head=False)
    app.router.add_head(f"{base_path}/health", _handle_health_head)
    app.on_cleanup.append(_on_app_cleanup)
    return app


def create_app(
    adapter: ActiveActiveMultiRegionGeoReplicationAdapter,
    *,
    base_path: str = API_BASE_PATH,
) -> web.Application:
    """Create a standalone aiohttp Application wired with R13-F36 routes."""
    app = web.Application()
    return register_routes(app, adapter, base_path=base_path)


__all__ = [
    "ADAPTER_APP_KEY",
    "API_BASE_PATH",
    "CANONICAL_OWNER",
    "CATEGORY",
    "CLOUDEVENT_SOURCE",
    "CLOUDEVENT_TYPE",
    "CONTRACT_NAMESPACE",
    "CORE_PROVIDER_UNAVAILABLE_CODE",
    "FALLBACK_MAX_LATENCY_MS",
    "FEATURE_ID",
    "FEATURE_NAME",
    "GLOBAL_P95_TTFB_SLA_MS",
    "OWNERSHIP",
    "REBAC_ACTION_ROLES",
    "SQLITE_TABLE",
    "TIER",
    "VALID_EVENT_KINDS",
    "AccessContext",
    "ActiveActiveMultiRegionGeoReplicationAdapter",
    "AuthorizationError",
    "CircuitBreaker",
    "CircuitState",
    "CloudEventEmitter",
    "DeltaSpoolEntry",
    "FailoverUnavailableError",
    "GeoReplicationError",
    "PeerTransport",
    "ReBACAuthorizer",
    "RegionHealthStatus",
    "RegionNode",
    "RegionalShard",
    "RegionalShardDirectoryStore",
    "ReplicatedWrite",
    "ResidencyViolationError",
    "RoutingPolicy",
    "SSRFValidationError",
    "ShardNotFoundError",
    "SpeedMeterTelemetry",
    "StaleFencingTokenError",
    "TenantIsolationError",
    "ValidationError",
    "VectorClock",
    "build_default_regions",
    "compute_p95",
    "compute_write_hash",
    "create_app",
    "haversine_km",
    "register_routes",
    "resolve_write_conflict",
    "validate_peer_url",
    "verify_cloudevent_signature",
]
