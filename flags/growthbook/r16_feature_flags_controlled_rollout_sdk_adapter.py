"""R13-F25: R16 Feature Flags & Controlled Rollout SDK (THIN-ADAPTER, OWN-14).

Provides:
- Deterministic pure-Python 3.13 MurmurHash3_x86_32 sticky bucketing in [0.0, 1.0)
- Local SDK flag evaluation (<2ms SLA): sticky rollouts, multi-variant experiments,
  targeting rules (eq, in, gte, lte), kill-switches, and force-overrides
- [SES-1] Tenant isolation, Idempotency-Key deduplication (201/200/409), cross-tenant
  IDOR protection (404), SSRF protection on upstream R16/GrowthBook endpoints,
  standalone RBAC with 60s ZedToken read cache and fail-closed writes
- [SES-2] Circuit breaker (5 fails / 30s), 3 jittered retries on 429/5xx, structured
  OWN14_PROVIDER_UNAVAILABLE error envelope, static local default fallback (<500ms)
- [SES-3] Non-blocking OTel span emitter with 1000-event ring buffer
- SQLite persistence (`supervideodownloader_experiment_assignments_f25`)
- aiohttp REST + SSE progress streaming API
"""

from __future__ import annotations

import asyncio
import collections
import hashlib
import ipaddress
import json
import math
import random
import socket
import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F25"
OWNER_ID = "R16"
CONTRACT_ID = "contracts.telemetry.otel.v1"
SERVICE_NAME = "supervideodownloader"
ENDPOINT_BASE_PATH = "/api/v2/supervideodownloader/r16-feature-flags-controlled-rollout-sdk"
CLOUDEVENT_TYPE = "com.aether.r13.r16_feature_flags_controlled_rollout_sdk.v1"
SQLITE_TABLE_NAME = "supervideodownloader_experiment_assignments_f25"
OWN14_PROVIDER_UNAVAILABLE = "OWN14_PROVIDER_UNAVAILABLE"

SUPPORTED_TARGETING_OPERATORS = frozenset({"eq", "in", "gte", "lte"})
READ_PERMISSIONS = frozenset({"flags:read", "assignments:read", "flags:evaluate", "stream:read"})
WRITE_PERMISSIONS = frozenset({"assignments:write", "flags:write", "flags:sync"})

DEFAULT_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "viewer": READ_PERMISSIONS,
        "operator": READ_PERMISSIONS | frozenset({"assignments:write", "flags:sync"}),
        "admin": READ_PERMISSIONS | WRITE_PERMISSIONS,
    }
)

FORBIDDEN_SSRF_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
    }
)

FORBIDDEN_SSRF_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SSRFValidationError(Exception):
    """Raised when an upstream R16/GrowthBook URL violates SSRF protections."""


class RBACAuthorizationError(Exception):
    """Raised when RBAC authorization denies access or fails closed."""


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload."""


class ProviderUnavailableError(Exception):
    """Raised when the upstream R16/GrowthBook provider is unavailable."""

    def __init__(self, envelope: StructuredErrorEnvelope) -> None:
        super().__init__(f"{envelope.code}: {envelope.details}")
        self.envelope = envelope


# ---------------------------------------------------------------------------
# Pure Python 3.13 MurmurHash3 (32-bit x86) Sticky Bucketing
# ---------------------------------------------------------------------------


def murmurhash3_x86_32(data: bytes | str, seed: int = 0) -> int:
    """Compute canonical unsigned 32-bit MurmurHash3_x86_32 in pure Python 3.13."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    length = len(raw)
    nblocks = length // 4

    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    mask = 0xFFFFFFFF

    h1 = seed & mask

    for block_start in range(0, nblocks * 4, 4):
        k1 = (
            raw[block_start]
            | (raw[block_start + 1] << 8)
            | (raw[block_start + 2] << 16)
            | (raw[block_start + 3] << 24)
        )
        k1 = (k1 * c1) & mask
        k1 = ((k1 << 15) | (k1 >> 17)) & mask
        k1 = (k1 * c2) & mask

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & mask
        h1 = (h1 * 5 + 0xE6546B64) & mask

    tail_index = nblocks * 4
    tail_size = length & 3
    k1 = 0
    if tail_size == 3:
        k1 ^= raw[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= raw[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= raw[tail_index]
        k1 = (k1 * c1) & mask
        k1 = ((k1 << 15) | (k1 >> 17)) & mask
        k1 = (k1 * c2) & mask
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & mask
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & mask
    h1 ^= h1 >> 16

    return h1


def compute_sticky_bucket(
    tenant_id: str,
    flag_key: str,
    subject_id: str,
    salt: str = "",
    seed: int = 0,
) -> float:
    """Compute a deterministic uniform bucket in [0.0, 1.0) over tenant/flag/subject/salt."""
    composite = f"{tenant_id}:{flag_key}:{subject_id}:{salt}"
    hashed = murmurhash3_x86_32(composite, seed=seed)
    return hashed / 0x100000000


def compute_audit_checksum(payload: Mapping[str, Any]) -> str:
    """Compute a canonical SHA-256 hex digest for payload integrity and idempotency checks."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return parseChecksum(hashlib.sha256(canonical).hexdigest())


def verify_audit_checksum(payload: Mapping[str, Any], expected_checksum: str) -> bool:
    """Verify a payload's SHA-256 digest using app.checksum.matchChecksum."""
    computed = compute_audit_checksum(payload)
    return matchChecksum({"sha256": computed}, expected_checksum) == "sha256"


# ---------------------------------------------------------------------------
# SSRF Validation [SES-1]
# ---------------------------------------------------------------------------


def _try_parse_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal without raising ValueError into callers."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, or otherwise unsafe."""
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


def validate_upstream_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    dns_resolver: Callable[[str, int], Sequence[tuple[Any, ...]]] | None = None,
    resolve_dns: bool = False,
) -> str:
    """Validate an upstream R16/GrowthBook endpoint URL against SSRF vectors.

    Raises SSRFValidationError on any forbidden scheme, credentialed URL,
    localhost/metadata hostname, private/loopback/link-local IP, or host
    outside an optional allowlist.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Upstream URL scheme '{parsed.scheme}' is forbidden; only 'https' is permitted"
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Upstream URL must not embed credentials")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Upstream URL must include a valid hostname")

    if hostname in FORBIDDEN_SSRF_HOSTS or any(
        hostname.endswith(suffix) for suffix in FORBIDDEN_SSRF_SUFFIXES
    ):
        raise SSRFValidationError(f"Upstream hostname '{hostname}' is blocked by SSRF policy")

    if allowed_hosts is not None and hostname not in {h.lower() for h in allowed_hosts}:
        raise SSRFValidationError(f"Upstream hostname '{hostname}' is not in the host allowlist")

    ip_literal = _try_parse_ip(hostname)
    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise SSRFValidationError(f"Upstream IP '{ip_literal}' is blocked by SSRF policy")
        return url.strip()

    if resolve_dns or dns_resolver is not None:
        resolver = dns_resolver or socket.getaddrinfo
        port = parsed.port or 443
        try:
            addr_infos = resolver(hostname, port)
        except OSError as exc:
            raise SSRFValidationError(f"Failed to resolve upstream host '{hostname}'") from exc

        if not addr_infos:
            raise SSRFValidationError(f"Upstream host '{hostname}' resolved to no addresses")

        for info in addr_infos:
            sockaddr = info[4]
            resolved_host = str(sockaddr[0])
            resolved_ip = _try_parse_ip(resolved_host)
            if resolved_ip is None or _is_forbidden_ip(resolved_ip):
                raise SSRFValidationError(
                    f"Upstream host '{hostname}' resolved to forbidden IP '{resolved_host}'"
                )

    return url.strip()


# ---------------------------------------------------------------------------
# Frozen Domain Models (slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TargetingCondition:
    """Single attribute predicate supporting eq, in, gte, lte."""

    attribute: str
    operator: str
    value: Any

    def __post_init__(self) -> None:
        if not self.attribute:
            raise ValueError("TargetingCondition.attribute must be non-empty")
        if self.operator not in SUPPORTED_TARGETING_OPERATORS:
            raise ValueError(
                f"Unsupported targeting operator '{self.operator}'; "
                f"expected one of {sorted(SUPPORTED_TARGETING_OPERATORS)}"
            )
        if self.operator == "in" and isinstance(self.value, list):
            object.__setattr__(self, "value", tuple(self.value))

    def matches(self, attributes: Mapping[str, Any]) -> bool:
        if self.attribute not in attributes:
            return False
        actual = attributes[self.attribute]
        if actual is None:
            return False

        op = self.operator
        if op == "eq":
            if isinstance(actual, bool) != isinstance(self.value, bool):
                return False
            return bool(actual == self.value)
        if op == "in":
            if isinstance(self.value, (str, bytes)):
                return False
            try:
                return actual in self.value
            except TypeError:
                return False
        if op == "gte":
            if isinstance(actual, bool) or isinstance(self.value, bool):
                return False
            try:
                return bool(actual >= self.value)
            except TypeError:
                return False
        if op == "lte":
            if isinstance(actual, bool) or isinstance(self.value, bool):
                return False
            try:
                return bool(actual <= self.value)
            except TypeError:
                return False
        return False


@dataclass(frozen=True, slots=True)
class TargetingRule:
    """Ordered targeting rule with AND-ed conditions and optional rollout percentage."""

    name: str
    conditions: tuple[TargetingCondition, ...]
    value: Any
    variant: str = "targeted"
    rollout_percentage: float = 1.0

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("TargetingRule.name must be non-empty")
        if not (0.0 <= self.rollout_percentage <= 1.0):
            raise ValueError("TargetingRule.rollout_percentage must be in [0.0, 1.0]")
        if not isinstance(self.conditions, tuple):
            object.__setattr__(self, "conditions", tuple(self.conditions))

    def matches(self, attributes: Mapping[str, Any]) -> bool:
        return all(cond.matches(attributes) for cond in self.conditions)


@dataclass(frozen=True, slots=True)
class ExperimentVariant:
    """Single variant in a multi-variant experiment."""

    key: str
    weight: float
    value: Any

    def __post_init__(self) -> None:
        if not self.key:
            raise ValueError("ExperimentVariant.key must be non-empty")
        if not (0.0 <= self.weight <= 1.0):
            raise ValueError(f"Variant '{self.key}' weight must be in [0.0, 1.0]")


@dataclass(frozen=True, slots=True)
class FeatureFlagDefinition:
    """Immutable feature flag & rollout definition."""

    flag_key: str
    default_value: Any
    enabled: bool = True
    kill_switch: bool = False
    salt: str = ""
    rollout_percentage: float = 1.0
    rollout_value: Any = True
    variants: tuple[ExperimentVariant, ...] = ()
    targeting_rules: tuple[TargetingRule, ...] = ()
    force_overrides: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not self.flag_key:
            raise ValueError("FeatureFlagDefinition.flag_key must be non-empty")
        if not (0.0 <= self.rollout_percentage <= 1.0):
            raise ValueError("FeatureFlagDefinition.rollout_percentage must be in [0.0, 1.0]")
        if not isinstance(self.variants, tuple):
            object.__setattr__(self, "variants", tuple(self.variants))
        if not isinstance(self.targeting_rules, tuple):
            object.__setattr__(self, "targeting_rules", tuple(self.targeting_rules))
        if not isinstance(self.force_overrides, MappingProxyType):
            object.__setattr__(self, "force_overrides", MappingProxyType(dict(self.force_overrides)))
        if self.variants:
            total_weight = sum(v.weight for v in self.variants)
            if not math.isclose(total_weight, 1.0, rel_tol=0.0, abs_tol=1e-6):
                raise ValueError(
                    f"Experiment variants for '{self.flag_key}' must sum to 1.0, got {total_weight}"
                )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FeatureFlagDefinition:
        variants = tuple(
            ExperimentVariant(
                key=str(v["key"]),
                weight=float(v["weight"]),
                value=v["value"],
            )
            for v in data.get("variants", ())
        )
        rules: list[TargetingRule] = []
        for idx, raw_rule in enumerate(data.get("targeting_rules", ())):
            if "conditions" in raw_rule:
                conditions = tuple(
                    TargetingCondition(
                        attribute=str(c["attribute"]),
                        operator=str(c["operator"]),
                        value=c["value"],
                    )
                    for c in raw_rule["conditions"]
                )
            else:
                conditions = (
                    TargetingCondition(
                        attribute=str(raw_rule["attribute"]),
                        operator=str(raw_rule["operator"]),
                        value=raw_rule["value"],
                    ),
                )
            rules.append(
                TargetingRule(
                    name=str(raw_rule.get("name", f"rule_{idx}")),
                    conditions=conditions,
                    value=raw_rule["value"],
                    variant=str(raw_rule.get("variant", f"rule_{idx}")),
                    rollout_percentage=float(raw_rule.get("rollout_percentage", 1.0)),
                )
            )
        return cls(
            flag_key=str(data["flag_key"]),
            default_value=data.get("default_value", False),
            enabled=bool(data.get("enabled", True)),
            kill_switch=bool(data.get("kill_switch", False)),
            salt=str(data.get("salt", "")),
            rollout_percentage=float(data.get("rollout_percentage", 1.0)),
            rollout_value=data.get("rollout_value", True),
            variants=variants,
            targeting_rules=tuple(rules),
            force_overrides=dict(data.get("force_overrides", {})),
        )


@dataclass(frozen=True, slots=True)
class FlagEvaluationResult:
    """Result of a local or fallback flag evaluation."""

    flag_key: str
    tenant_id: str
    subject_id: str
    value: Any
    variant: str
    bucket: float
    reason: str
    rule_matched: str | None
    degraded_fallback_used: bool
    latency_ms: float
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "flag_key": self.flag_key,
            "tenant_id": self.tenant_id,
            "subject_id": self.subject_id,
            "value": self.value,
            "variant": self.variant,
            "bucket": self.bucket,
            "reason": self.reason,
            "rule_matched": self.rule_matched,
            "degraded_fallback_used": self.degraded_fallback_used,
            "latency_ms": self.latency_ms,
            "evaluated_at": self.evaluated_at,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """[SES-2] Structured error envelope for upstream R16 provider degradation."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.details, MappingProxyType):
            object.__setattr__(self, "details", MappingProxyType(dict(self.details)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class AssignmentRecord:
    """Persisted row in `supervideodownloader_experiment_assignments_f25`."""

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


# ---------------------------------------------------------------------------
# Local SDK Flag Evaluator (<2ms SLA)
# ---------------------------------------------------------------------------


class FlagEvaluator:
    """Deterministic, low-latency local feature flag evaluator."""

    def evaluate(
        self,
        flag: FeatureFlagDefinition | None,
        *,
        tenant_id: str,
        flag_key: str,
        subject_id: str,
        attributes: Mapping[str, Any] | None = None,
        degraded_fallback_used: bool = False,
    ) -> FlagEvaluationResult:
        start_ns = time.perf_counter_ns()
        attrs = attributes or {}
        salt = flag.salt if flag is not None else ""
        bucket = compute_sticky_bucket(tenant_id, flag_key, subject_id, salt=salt)
        evaluated_at = datetime.now(UTC).isoformat()

        if flag is None:
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return FlagEvaluationResult(
                flag_key=flag_key,
                tenant_id=tenant_id,
                subject_id=subject_id,
                value=False,
                variant="default_fallback",
                bucket=bucket,
                reason="default_fallback",
                rule_matched=None,
                degraded_fallback_used=degraded_fallback_used,
                latency_ms=latency_ms,
                evaluated_at=evaluated_at,
            )

        # 1. Kill-switch takes absolute precedence
        if flag.kill_switch:
            return self._build(
                flag_key,
                tenant_id,
                subject_id,
                value=flag.default_value,
                variant="kill_switch_off",
                bucket=bucket,
                reason="kill_switch",
                rule_matched=None,
                degraded_fallback_used=degraded_fallback_used,
                start_ns=start_ns,
                evaluated_at=evaluated_at,
            )

        # 2. Disabled flag
        if not flag.enabled:
            return self._build(
                flag_key,
                tenant_id,
                subject_id,
                value=flag.default_value,
                variant="disabled",
                bucket=bucket,
                reason="disabled",
                rule_matched=None,
                degraded_fallback_used=degraded_fallback_used,
                start_ns=start_ns,
                evaluated_at=evaluated_at,
            )

        # 3. Force overrides by subject_id
        if subject_id in flag.force_overrides:
            return self._build(
                flag_key,
                tenant_id,
                subject_id,
                value=flag.force_overrides[subject_id],
                variant=f"override:{subject_id}",
                bucket=bucket,
                reason="force_override",
                rule_matched=None,
                degraded_fallback_used=degraded_fallback_used,
                start_ns=start_ns,
                evaluated_at=evaluated_at,
            )

        # 4. Ordered targeting rules
        for rule in flag.targeting_rules:
            if rule.matches(attrs):
                if bucket < rule.rollout_percentage:
                    return self._build(
                        flag_key,
                        tenant_id,
                        subject_id,
                        value=rule.value,
                        variant=rule.variant,
                        bucket=bucket,
                        reason="targeting_rule",
                        rule_matched=rule.name,
                        degraded_fallback_used=degraded_fallback_used,
                        start_ns=start_ns,
                        evaluated_at=evaluated_at,
                    )

        # 5. Multi-variant experiment
        if flag.variants:
            if flag.rollout_percentage <= 0.0 or bucket >= flag.rollout_percentage:
                return self._build(
                    flag_key,
                    tenant_id,
                    subject_id,
                    value=flag.default_value,
                    variant="rollout_excluded",
                    bucket=bucket,
                    reason="rollout_excluded",
                    rule_matched=None,
                    degraded_fallback_used=degraded_fallback_used,
                    start_ns=start_ns,
                    evaluated_at=evaluated_at,
                )
            scaled_bucket = (
                bucket / flag.rollout_percentage if flag.rollout_percentage < 1.0 else bucket
            )
            cumulative = 0.0
            chosen = flag.variants[-1]
            for variant in flag.variants:
                cumulative += variant.weight
                if scaled_bucket < cumulative:
                    chosen = variant
                    break
            return self._build(
                flag_key,
                tenant_id,
                subject_id,
                value=chosen.value,
                variant=chosen.key,
                bucket=bucket,
                reason="experiment_variant",
                rule_matched=None,
                degraded_fallback_used=degraded_fallback_used,
                start_ns=start_ns,
                evaluated_at=evaluated_at,
            )

        # 6. Sticky percentage rollout
        if flag.rollout_percentage > 0.0 and bucket < flag.rollout_percentage:
            return self._build(
                flag_key,
                tenant_id,
                subject_id,
                value=flag.rollout_value,
                variant="on",
                bucket=bucket,
                reason="sticky_rollout",
                rule_matched=None,
                degraded_fallback_used=degraded_fallback_used,
                start_ns=start_ns,
                evaluated_at=evaluated_at,
            )

        return self._build(
            flag_key,
            tenant_id,
            subject_id,
            value=flag.default_value,
            variant="off",
            bucket=bucket,
            reason="rollout_excluded",
            rule_matched=None,
            degraded_fallback_used=degraded_fallback_used,
            start_ns=start_ns,
            evaluated_at=evaluated_at,
        )

    @staticmethod
    def _build(
        flag_key: str,
        tenant_id: str,
        subject_id: str,
        *,
        value: Any,
        variant: str,
        bucket: float,
        reason: str,
        rule_matched: str | None,
        degraded_fallback_used: bool,
        start_ns: int,
        evaluated_at: str,
    ) -> FlagEvaluationResult:
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return FlagEvaluationResult(
            flag_key=flag_key,
            tenant_id=tenant_id,
            subject_id=subject_id,
            value=value,
            variant=variant,
            bucket=bucket,
            reason=reason,
            rule_matched=rule_matched,
            degraded_fallback_used=degraded_fallback_used,
            latency_ms=latency_ms,
            evaluated_at=evaluated_at,
        )


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RBACDecision:
    """Authorization decision returned by RBACAuthorizer."""

    allowed: bool
    tenant_id: str
    principal_id: str
    role: str
    permission: str
    cache_hit: bool
    zed_token: str | None


@dataclass(frozen=True, slots=True)
class _ZedCacheEntry:
    allowed: bool
    expires_at: float


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        policy_fn: Callable[[str, str, str, str], bool] | None = None,
        zed_token_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._policy_fn = policy_fn
        self._ttl = zed_token_ttl_seconds
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str, str], _ZedCacheEntry] = {}

    def _default_policy(self, tenant_id: str, principal_id: str, role: str, permission: str) -> bool:
        if not tenant_id or not principal_id or not role:
            return False
        return permission in DEFAULT_ROLE_PERMISSIONS.get(role, frozenset())

    def authorize(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        permission: str,
        zed_token: str | None = None,
    ) -> RBACDecision:
        if not tenant_id or not principal_id or not role:
            raise RBACAuthorizationError("Missing tenant, principal, or role credentials")

        is_read = permission in READ_PERMISSIONS
        now = self._clock()

        if is_read and zed_token:
            cache_key = (tenant_id, principal_id, role, permission, zed_token)
            entry = self._read_cache.get(cache_key)
            if entry is not None and now < entry.expires_at:
                if not entry.allowed:
                    raise RBACAuthorizationError(
                        f"Role '{role}' denied '{permission}' (cached ZedToken)"
                    )
                return RBACDecision(
                    allowed=True,
                    tenant_id=tenant_id,
                    principal_id=principal_id,
                    role=role,
                    permission=permission,
                    cache_hit=True,
                    zed_token=zed_token,
                )

        evaluator = self._policy_fn or self._default_policy
        try:
            allowed = bool(evaluator(tenant_id, principal_id, role, permission))
        except Exception as exc:
            # Fail-closed on any policy backend failure (strictly enforced for writes and reads)
            raise RBACAuthorizationError(
                f"Authorization failed closed for '{permission}': {exc}"
            ) from exc

        if is_read and zed_token:
            cache_key = (tenant_id, principal_id, role, permission, zed_token)
            self._read_cache[cache_key] = _ZedCacheEntry(
                allowed=allowed,
                expires_at=now + self._ttl,
            )

        if not allowed:
            raise RBACAuthorizationError(
                f"Principal '{principal_id}' with role '{role}' is not authorized for '{permission}'"
            )

        return RBACDecision(
            allowed=True,
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission=permission,
            cache_hit=False,
            zed_token=zed_token if is_read else None,
        )

    def purge_expired(self) -> int:
        now = self._clock()
        expired = [k for k, v in self._read_cache.items() if now >= v.expires_at]
        for key in expired:
            del self._read_cache[key]
        return len(expired)


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 fails / 30s) & Jittered Retries (3 retries)
# ---------------------------------------------------------------------------


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """5-failure / 30-second recovery circuit breaker with injectable clock."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be > 0")
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout
        ):
            self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        return self.state != CircuitState.OPEN

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == CircuitState.HALF_OPEN or self._failure_count >= self._failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Jittered exponential backoff retry policy for 429 and 5xx upstream errors."""

    max_retries: int = 3
    base_delay_seconds: float = 0.02
    max_delay_seconds: float = 0.15
    retryable_statuses: frozenset[int] = field(
        default_factory=lambda: frozenset({429, 500, 502, 503, 504})
    )

    def compute_delay(self, attempt: int, rng: random.Random) -> float:
        cap = min(self.max_delay_seconds, self.base_delay_seconds * (2**attempt))
        return rng.uniform(0.0, cap)


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-event ring buffer)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Immutable OpenTelemetry span aligned with OWN-14 contracts.telemetry.otel.v1."""

    trace_id: str
    span_id: str
    name: str
    service_name: str
    contract: str
    owner: str
    status: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    attributes: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.attributes, MappingProxyType):
            object.__setattr__(self, "attributes", MappingProxyType(dict(self.attributes)))

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-01"

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "traceparent": self.traceparent,
            "name": self.name,
            "service_name": self.service_name,
            "contract": self.contract,
            "owner": self.owner,
            "status": self.status,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "duration_ms": self.duration_ms,
            "attributes": dict(self.attributes),
        }


class OTelRingBufferEmitter:
    """Non-blocking O(1) OTel span emitter backed by a 1000-event ring buffer."""

    def __init__(self, max_events: int = 1000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._max_events = max_events
        self._buffer: collections.deque[OTelSpan] = collections.deque(maxlen=max_events)
        self._total_emitted = 0

    @property
    def capacity(self) -> int:
        return self._max_events

    @property
    def total_emitted(self) -> int:
        return self._total_emitted

    @property
    def dropped_count(self) -> int:
        return max(0, self._total_emitted - len(self._buffer))

    def emit(self, span: OTelSpan) -> None:
        """Append a span in O(1) without blocking."""
        self._buffer.append(span)
        self._total_emitted += 1

    def record_span(
        self,
        name: str,
        *,
        status: str = "OK",
        start_time_ns: int | None = None,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpan:
        end_ns = time.time_ns()
        start_ns = start_time_ns if start_time_ns is not None else end_ns
        duration_ms = max(0.0, (end_ns - start_ns) / 1_000_000.0)
        resolved_trace = trace_id or uuid.uuid4().hex
        span_id = uuid.uuid4().hex[:16]
        span = OTelSpan(
            trace_id=resolved_trace,
            span_id=span_id,
            name=name,
            service_name=SERVICE_NAME,
            contract=CONTRACT_ID,
            owner=OWNER_ID,
            status=status,
            start_time_ns=start_ns,
            end_time_ns=end_ns,
            duration_ms=duration_ms,
            attributes=dict(attributes or {}),
        )
        self.emit(span)
        return span

    def snapshot(self) -> list[OTelSpan]:
        return list(self._buffer)

    def drain(self) -> list[OTelSpan]:
        items = list(self._buffer)
        self._buffer.clear()
        return items

    def __len__(self) -> int:
        return len(self._buffer)


# ---------------------------------------------------------------------------
# SQLite Repository (`supervideodownloader_experiment_assignments_f25`)
# ---------------------------------------------------------------------------


class AssignmentRepository:
    """Tenant-isolated SQLite repository with idempotency deduplication."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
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
            CREATE INDEX IF NOT EXISTS idx_f25_tenant_created
            ON {SQLITE_TABLE_NAME} (tenant_id, created_at DESC)
            """
        )
        self._conn.commit()

    def create_or_replay(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
        request_checksum: str,
    ) -> tuple[AssignmentRecord, int]:
        """Insert a new assignment (201), replay an identical one (200), or raise 409."""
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
            if matchChecksum({"sha256": record.audit_checksum}, request_checksum) == "sha256":
                return record, 200
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' was already used with a different payload"
            )

        now_iso = datetime.now(UTC).isoformat()
        assignment_id = f"asgn_{uuid.uuid4().hex}"
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))

        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE_NAME} (
                id, tenant_id, idempotency_key, status,
                payload_json, audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assignment_id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                request_checksum,
                now_iso,
                now_iso,
            ),
        )
        self._conn.commit()

        return (
            AssignmentRecord(
                id=assignment_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload_json=payload_json,
                audit_checksum=request_checksum,
                created_at=now_iso,
                updated_at=now_iso,
            ),
            201,
        )

    def get_by_id(self, *, tenant_id: str, assignment_id: str) -> AssignmentRecord | None:
        """Fetch an assignment strictly scoped to tenant_id (returns None on cross-tenant)."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE id = ? AND tenant_id = ?
            """,
            (assignment_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_for_tenant(self, *, tenant_id: str, limit: int = 50) -> list[AssignmentRecord]:
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, limit),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AssignmentRecord:
        return AssignmentRecord(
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
# CloudEvent Builder (OWN-14)
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    event_kind: str,
    evaluation: FlagEvaluationResult,
    audit_checksum: str,
    correlation_id: str,
    traceparent: str,
    assignment_id: str | None = None,
    idempotency_key: str | None = None,
    error: StructuredErrorEnvelope | None = None,
) -> dict[str, Any]:
    """Construct an OWN-14 compliant CloudEvent v1.0 payload."""
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": ENDPOINT_BASE_PATH,
        "type": CLOUDEVENT_TYPE,
        "subject": f"{evaluation.tenant_id}/{evaluation.flag_key}/{evaluation.subject_id}",
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "tenantid": evaluation.tenant_id,
        "correlationid": correlation_id,
        "traceparent": traceparent,
        "data": {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract": CONTRACT_ID,
            "event_kind": event_kind,
            "assignment_id": assignment_id,
            "idempotency_key": idempotency_key,
            "tenant_id": evaluation.tenant_id,
            "flag_key": evaluation.flag_key,
            "subject_id": evaluation.subject_id,
            "variant": evaluation.variant,
            "value": evaluation.value,
            "bucket": evaluation.bucket,
            "reason": evaluation.reason,
            "rule_matched": evaluation.rule_matched,
            "degraded_fallback_used": evaluation.degraded_fallback_used,
            "latency_ms": evaluation.latency_ms,
            "audit_checksum": audit_checksum,
            "error": error.to_dict() if error is not None else None,
        },
    }


# ---------------------------------------------------------------------------
# Upstream Transport Type & Main Thin-Adapter Service
# ---------------------------------------------------------------------------

UpstreamFetcher = Callable[[str, Mapping[str, str]], Awaitable[tuple[int, dict[str, Any]]]]


@dataclass(frozen=True, slots=True)
class SyncResult:
    """Outcome of syncing flag definitions from the upstream R16/GrowthBook provider."""

    synced: bool
    flags_loaded: int
    degraded_fallback_used: bool
    attempts: int
    circuit_state: str
    error: StructuredErrorEnvelope | None = None


class R16FeatureFlagsAdapter:
    """Thin-adapter SDK for R16 Feature Flags & Controlled Rollout (R13-F25)."""

    def __init__(
        self,
        *,
        repository: AssignmentRepository | None = None,
        evaluator: FlagEvaluator | None = None,
        rbac: RBACAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        retry_policy: RetryPolicy | None = None,
        otel: OTelRingBufferEmitter | None = None,
        static_defaults: Mapping[str, FeatureFlagDefinition] | None = None,
        upstream_url: str | None = None,
        allowed_upstream_hosts: frozenset[str] | None = None,
        dns_resolver: Callable[[str, int], Sequence[tuple[Any, ...]]] | None = None,
        upstream_fetcher: UpstreamFetcher | None = None,
        http_session: aiohttp.ClientSession | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
        request_timeout_seconds: float = 0.25,
    ) -> None:
        self.repository = repository or AssignmentRepository(":memory:")
        self.evaluator = evaluator or FlagEvaluator()
        self.rbac = rbac or RBACAuthorizer()
        self.circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=5, recovery_timeout_seconds=30.0
        )
        self.retry_policy = retry_policy or RetryPolicy(max_retries=3)
        self.otel = otel or OTelRingBufferEmitter(max_events=1000)
        self._static_defaults: dict[str, FeatureFlagDefinition] = dict(static_defaults or {})
        self._active_flags: dict[str, FeatureFlagDefinition] = dict(self._static_defaults)
        self._allowed_upstream_hosts = allowed_upstream_hosts
        self._dns_resolver = dns_resolver
        self._upstream_url = (
            validate_upstream_url(
                upstream_url,
                allowed_hosts=allowed_upstream_hosts,
                dns_resolver=dns_resolver,
            )
            if upstream_url is not None
            else None
        )
        self._upstream_fetcher = upstream_fetcher
        self._http_session = http_session
        self._owns_session = False
        self._sleep_fn = sleep_fn
        self._rng = rng or random.Random()
        self._request_timeout_seconds = request_timeout_seconds

    def register_flag(
        self, flag: FeatureFlagDefinition, *, is_static_default: bool = False
    ) -> None:
        """Register or update a flag definition in the local SDK cache."""
        self._active_flags[flag.flag_key] = flag
        if is_static_default:
            self._static_defaults[flag.flag_key] = flag

    def get_flag(self, flag_key: str) -> FeatureFlagDefinition | None:
        return self._active_flags.get(flag_key) or self._static_defaults.get(flag_key)

    def list_flag_keys(self) -> list[str]:
        return sorted(set(self._active_flags) | set(self._static_defaults))

    def evaluate_flag(
        self,
        *,
        tenant_id: str,
        flag_key: str,
        subject_id: str,
        attributes: Mapping[str, Any] | None = None,
        correlation_id: str | None = None,
        degraded_fallback_used: bool = False,
    ) -> tuple[FlagEvaluationResult, dict[str, Any]]:
        """Evaluate a flag locally (<2ms SLA) and emit a non-blocking OTel span + CloudEvent."""
        start_ns = time.time_ns()
        corr_id = correlation_id or str(uuid.uuid4())
        source_map = self._static_defaults if degraded_fallback_used else self._active_flags
        flag_def = source_map.get(flag_key) or self._static_defaults.get(flag_key)

        result = self.evaluator.evaluate(
            flag_def,
            tenant_id=tenant_id,
            flag_key=flag_key,
            subject_id=subject_id,
            attributes=attributes,
            degraded_fallback_used=degraded_fallback_used,
        )

        span = self.otel.record_span(
            "r16.flag.evaluate",
            status="OK",
            start_time_ns=start_ns,
            attributes={
                "tenant_id": tenant_id,
                "flag_key": flag_key,
                "variant": result.variant,
                "reason": result.reason,
                "degraded_fallback_used": degraded_fallback_used,
                "latency_ms": result.latency_ms,
                "correlation_id": corr_id,
            },
        )

        checksum = compute_audit_checksum(
            {
                "tenant_id": tenant_id,
                "flag_key": flag_key,
                "subject_id": subject_id,
                "variant": result.variant,
                "value": result.value,
                "bucket": result.bucket,
            }
        )
        event = build_cloudevent(
            event_kind="flags.degraded_fallback" if degraded_fallback_used else "flag.evaluated",
            evaluation=result,
            audit_checksum=checksum,
            correlation_id=corr_id,
            traceparent=span.traceparent,
        )
        return result, event

    def assign_rollout(
        self,
        *,
        tenant_id: str,
        flag_key: str,
        subject_id: str,
        idempotency_key: str,
        attributes: Mapping[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> tuple[AssignmentRecord, int, dict[str, Any]]:
        """Evaluate and persist a sticky rollout assignment with Idempotency-Key deduplication."""
        start_ns = time.time_ns()
        corr_id = correlation_id or str(uuid.uuid4())
        attrs_dict = dict(attributes or {})
        request_fingerprint = compute_audit_checksum(
            {
                "tenant_id": tenant_id,
                "flag_key": flag_key,
                "subject_id": subject_id,
                "attributes": attrs_dict,
            }
        )

        flag_def = self._active_flags.get(flag_key) or self._static_defaults.get(flag_key)
        evaluation = self.evaluator.evaluate(
            flag_def,
            tenant_id=tenant_id,
            flag_key=flag_key,
            subject_id=subject_id,
            attributes=attrs_dict,
            degraded_fallback_used=False,
        )

        record, status_code = self.repository.create_or_replay(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status="assigned",
            payload=evaluation.to_dict(),
            request_checksum=request_fingerprint,
        )

        span = self.otel.record_span(
            "r16.assignment.persist",
            status="OK",
            start_time_ns=start_ns,
            attributes={
                "tenant_id": tenant_id,
                "flag_key": flag_key,
                "assignment_id": record.id,
                "status_code": status_code,
                "correlation_id": corr_id,
            },
        )

        stored_eval = FlagEvaluationResult(**json.loads(record.payload_json))
        event = build_cloudevent(
            event_kind="assignment.created" if status_code == 201 else "assignment.replayed",
            evaluation=stored_eval,
            audit_checksum=record.audit_checksum,
            correlation_id=corr_id,
            traceparent=span.traceparent,
            assignment_id=record.id,
            idempotency_key=idempotency_key,
        )
        return record, status_code, event

    async def sync_from_upstream(
        self,
        *,
        tenant_id: str,
        upstream_url: str | None = None,
        correlation_id: str | None = None,
    ) -> SyncResult:
        """Fetch flag definitions from upstream R16/GrowthBook with SSRF, CB, retries, and fallback."""
        start_ns = time.time_ns()
        corr_id = correlation_id or str(uuid.uuid4())
        target_url = upstream_url or self._upstream_url
        if target_url is None:
            raise SSRFValidationError("No upstream R16/GrowthBook URL configured")

        validated_url = validate_upstream_url(
            target_url,
            allowed_hosts=self._allowed_upstream_hosts,
            dns_resolver=self._dns_resolver,
        )

        if not self.circuit_breaker.allow_request():
            envelope = StructuredErrorEnvelope(
                code=OWN14_PROVIDER_UNAVAILABLE,
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=corr_id,
                details={
                    "reason": "circuit_breaker_open",
                    "circuit_state": str(self.circuit_breaker.state),
                    "tenant_id": tenant_id,
                },
            )
            self._active_flags = dict(self._static_defaults)
            self.otel.record_span(
                "r16.upstream.sync",
                status="ERROR",
                start_time_ns=start_ns,
                attributes={
                    "tenant_id": tenant_id,
                    "error_code": OWN14_PROVIDER_UNAVAILABLE,
                    "circuit_state": str(self.circuit_breaker.state),
                    "degraded_fallback_used": True,
                },
            )
            return SyncResult(
                synced=False,
                flags_loaded=len(self._active_flags),
                degraded_fallback_used=True,
                attempts=0,
                circuit_state=str(self.circuit_breaker.state),
                error=envelope,
            )

        headers = {
            "X-Tenant-ID": tenant_id,
            "X-Correlation-ID": corr_id,
            "Accept": "application/json",
        }
        last_error_detail: dict[str, Any] = {}
        attempts = 0
        max_attempts = 1 + self.retry_policy.max_retries

        for attempt in range(max_attempts):
            attempts = attempt + 1
            try:
                status_code, body = await self._perform_upstream_fetch(validated_url, headers)
                if 200 <= status_code < 300:
                    raw_flags = body.get("flags", [])
                    loaded: dict[str, FeatureFlagDefinition] = dict(self._static_defaults)
                    for item in raw_flags:
                        definition = FeatureFlagDefinition.from_dict(item)
                        loaded[definition.flag_key] = definition
                    self._active_flags = loaded
                    self.circuit_breaker.record_success()
                    self.otel.record_span(
                        "r16.upstream.sync",
                        status="OK",
                        start_time_ns=start_ns,
                        attributes={
                            "tenant_id": tenant_id,
                            "flags_loaded": len(loaded),
                            "attempts": attempts,
                        },
                    )
                    return SyncResult(
                        synced=True,
                        flags_loaded=len(loaded),
                        degraded_fallback_used=False,
                        attempts=attempts,
                        circuit_state=str(self.circuit_breaker.state),
                        error=None,
                    )

                last_error_detail = {"http_status": status_code, "upstream_url": validated_url}
                if (
                    status_code in self.retry_policy.retryable_statuses
                    and attempt < self.retry_policy.max_retries
                ):
                    delay = self.retry_policy.compute_delay(attempt, self._rng)
                    await self._sleep_fn(delay)
                    continue
                break
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                last_error_detail = {
                    "exception": type(exc).__name__,
                    "message": str(exc),
                    "upstream_url": validated_url,
                }
                if attempt < self.retry_policy.max_retries:
                    delay = self.retry_policy.compute_delay(attempt, self._rng)
                    await self._sleep_fn(delay)
                    continue
                break

        # Upstream failed: record CB failure and fall back to static local defaults
        self.circuit_breaker.record_failure()
        self._active_flags = dict(self._static_defaults)
        envelope = StructuredErrorEnvelope(
            code=OWN14_PROVIDER_UNAVAILABLE,
            retryable=True,
            degraded_fallback_used=True,
            correlation_id=corr_id,
            details={
                **last_error_detail,
                "attempts": attempts,
                "circuit_state": str(self.circuit_breaker.state),
            },
        )
        self.otel.record_span(
            "r16.upstream.sync",
            status="ERROR",
            start_time_ns=start_ns,
            attributes={
                "tenant_id": tenant_id,
                "error_code": OWN14_PROVIDER_UNAVAILABLE,
                "attempts": attempts,
                "circuit_state": str(self.circuit_breaker.state),
                "degraded_fallback_used": True,
            },
        )
        return SyncResult(
            synced=False,
            flags_loaded=len(self._active_flags),
            degraded_fallback_used=True,
            attempts=attempts,
            circuit_state=str(self.circuit_breaker.state),
            error=envelope,
        )

    async def evaluate_with_fallback(
        self,
        *,
        tenant_id: str,
        flag_key: str,
        subject_id: str,
        attributes: Mapping[str, Any] | None = None,
        refresh_upstream: bool = False,
        upstream_url: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[FlagEvaluationResult, dict[str, Any], StructuredErrorEnvelope | None]:
        """Evaluate a flag, optionally refreshing upstream and falling back to static defaults."""
        corr_id = correlation_id or str(uuid.uuid4())
        error_envelope: StructuredErrorEnvelope | None = None
        degraded = False

        if refresh_upstream:
            sync_result = await self.sync_from_upstream(
                tenant_id=tenant_id,
                upstream_url=upstream_url,
                correlation_id=corr_id,
            )
            if sync_result.degraded_fallback_used:
                degraded = True
                error_envelope = sync_result.error

        result, event = self.evaluate_flag(
            tenant_id=tenant_id,
            flag_key=flag_key,
            subject_id=subject_id,
            attributes=attributes,
            correlation_id=corr_id,
            degraded_fallback_used=degraded,
        )
        if error_envelope is not None:
            event["data"]["error"] = error_envelope.to_dict()
        return result, event, error_envelope

    async def _perform_upstream_fetch(
        self, url: str, headers: Mapping[str, str]
    ) -> tuple[int, dict[str, Any]]:
        if self._upstream_fetcher is not None:
            return await self._upstream_fetcher(url, headers)

        if self._http_session is None:
            timeout = aiohttp.ClientTimeout(total=self._request_timeout_seconds)
            self._http_session = aiohttp.ClientSession(timeout=timeout)
            self._owns_session = True

        async with self._http_session.get(url, headers=dict(headers)) as resp:
            status = resp.status
            if 200 <= status < 300:
                payload = await resp.json()
                return status, payload if isinstance(payload, dict) else {}
            return status, {}

    async def aclose(self) -> None:
        """Close owned HTTP sessions and SQLite connections cleanly."""
        if self._owns_session and self._http_session is not None and not self._http_session.closed:
            await self._http_session.close()
        self.repository.close()


# ---------------------------------------------------------------------------
# aiohttp Web Application & Routes (web.AppKey ONLY)
# ---------------------------------------------------------------------------

ADAPTER_APP_KEY: web.AppKey[R16FeatureFlagsAdapter] = web.AppKey(
    "r16_feature_flags_adapter", R16FeatureFlagsAdapter
)


def _extract_auth_context(request: web.Request) -> tuple[str, str, str, str | None, str]:
    tenant_id = request.headers.get("X-Tenant-ID", "").strip()
    principal_id = request.headers.get("X-Principal-ID", "").strip()
    role = request.headers.get("X-Role", "").strip().lower()
    zed_token = request.headers.get("X-Zed-Token")
    correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
    return tenant_id, principal_id, role, zed_token, correlation_id


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract": CONTRACT_ID,
            "circuit_state": str(adapter.circuit_breaker.state),
            "flags_count": len(adapter.list_flag_keys()),
            "otel_buffered_spans": len(adapter.otel),
            "otel_dropped_spans": adapter.otel.dropped_count,
        }
    )


async def _handle_evaluate(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)

    try:
        decision = adapter.rbac.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="flags:evaluate",
            zed_token=zed_token,
        )
    except RBACAuthorizationError as exc:
        return web.json_response(
            {"error": {"code": "FORBIDDEN", "message": str(exc), "correlation_id": correlation_id}},
            status=403,
        )

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response(
            {
                "error": {
                    "code": "INVALID_JSON",
                    "message": "Request body must be valid JSON",
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    flag_key = str(body.get("flag_key", "")).strip()
    subject_id = str(body.get("subject_id", "")).strip()
    if not flag_key or not subject_id:
        return web.json_response(
            {
                "error": {
                    "code": "INVALID_REQUEST",
                    "message": "flag_key and subject_id are required",
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    attributes = body.get("attributes") or {}
    refresh_upstream = bool(body.get("refresh_upstream", False))
    upstream_url = body.get("upstream_url")

    try:
        evaluation, cloudevent, error_envelope = await adapter.evaluate_with_fallback(
            tenant_id=tenant_id,
            flag_key=flag_key,
            subject_id=subject_id,
            attributes=attributes,
            refresh_upstream=refresh_upstream,
            upstream_url=upstream_url,
            correlation_id=correlation_id,
        )
    except SSRFValidationError as exc:
        return web.json_response(
            {
                "error": {
                    "code": "SSRF_BLOCKED",
                    "message": str(exc),
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    response_payload: dict[str, Any] = {
        "evaluation": evaluation.to_dict(),
        "cloudevent": cloudevent,
        "rbac_cache_hit": decision.cache_hit,
        "correlation_id": correlation_id,
    }
    if error_envelope is not None:
        response_payload["error"] = error_envelope.to_dict()

    return web.json_response(response_payload, status=200)


async def _handle_create_assignment(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)

    try:
        adapter.rbac.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="assignments:write",
            zed_token=zed_token,
        )
    except RBACAuthorizationError as exc:
        return web.json_response(
            {"error": {"code": "FORBIDDEN", "message": str(exc), "correlation_id": correlation_id}},
            status=403,
        )

    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key:
        return web.json_response(
            {
                "error": {
                    "code": "MISSING_IDEMPOTENCY_KEY",
                    "message": "Idempotency-Key header is required",
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response(
            {
                "error": {
                    "code": "INVALID_JSON",
                    "message": "Request body must be valid JSON",
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    flag_key = str(body.get("flag_key", "")).strip()
    subject_id = str(body.get("subject_id", "")).strip()
    if not flag_key or not subject_id:
        return web.json_response(
            {
                "error": {
                    "code": "INVALID_REQUEST",
                    "message": "flag_key and subject_id are required",
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    attributes = body.get("attributes") or {}

    try:
        record, status_code, cloudevent = adapter.assign_rollout(
            tenant_id=tenant_id,
            flag_key=flag_key,
            subject_id=subject_id,
            idempotency_key=idempotency_key,
            attributes=attributes,
            correlation_id=correlation_id,
        )
    except IdempotencyConflictError as exc:
        return web.json_response(
            {
                "error": {
                    "code": "IDEMPOTENCY_CONFLICT",
                    "message": str(exc),
                    "correlation_id": correlation_id,
                }
            },
            status=409,
        )

    return web.json_response(
        {
            "assignment": record.to_dict(),
            "idempotent_replay": status_code == 200,
            "cloudevent": cloudevent,
            "correlation_id": correlation_id,
        },
        status=status_code,
    )


async def _handle_list_assignments(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)

    try:
        decision = adapter.rbac.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="assignments:read",
            zed_token=zed_token,
        )
    except RBACAuthorizationError as exc:
        return web.json_response(
            {"error": {"code": "FORBIDDEN", "message": str(exc), "correlation_id": correlation_id}},
            status=403,
        )

    limit_raw = request.query.get("limit", "50")
    try:
        limit = max(1, min(200, int(limit_raw)))
    except ValueError:
        limit = 50

    records = adapter.repository.list_for_tenant(tenant_id=tenant_id, limit=limit)
    return web.json_response(
        {
            "assignments": [r.to_dict() for r in records],
            "count": len(records),
            "rbac_cache_hit": decision.cache_hit,
            "correlation_id": correlation_id,
        }
    )


async def _handle_get_assignment(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)

    try:
        decision = adapter.rbac.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="assignments:read",
            zed_token=zed_token,
        )
    except RBACAuthorizationError as exc:
        return web.json_response(
            {"error": {"code": "FORBIDDEN", "message": str(exc), "correlation_id": correlation_id}},
            status=403,
        )

    assignment_id = request.match_info["assignment_id"]
    record = adapter.repository.get_by_id(tenant_id=tenant_id, assignment_id=assignment_id)
    if record is None:
        # Cross-tenant IDOR protection: return 404 (never 403)
        return web.json_response(
            {
                "error": {
                    "code": "NOT_FOUND",
                    "message": f"Assignment '{assignment_id}' not found",
                    "correlation_id": correlation_id,
                }
            },
            status=404,
        )

    return web.json_response(
        {
            "assignment": record.to_dict(),
            "rbac_cache_hit": decision.cache_hit,
            "correlation_id": correlation_id,
        }
    )


async def _handle_sync(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)

    try:
        adapter.rbac.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="flags:sync",
            zed_token=zed_token,
        )
    except RBACAuthorizationError as exc:
        return web.json_response(
            {"error": {"code": "FORBIDDEN", "message": str(exc), "correlation_id": correlation_id}},
            status=403,
        )

    upstream_url: str | None = None
    if request.can_read_body:
        raw_body = await request.text()
        if raw_body.strip():
            try:
                parsed = json.loads(raw_body)
                upstream_url = parsed.get("upstream_url")
            except (json.JSONDecodeError, ValueError):
                return web.json_response(
                    {
                        "error": {
                            "code": "INVALID_JSON",
                            "message": "Request body must be valid JSON",
                            "correlation_id": correlation_id,
                        }
                    },
                    status=400,
                )

    try:
        sync_result = await adapter.sync_from_upstream(
            tenant_id=tenant_id,
            upstream_url=upstream_url,
            correlation_id=correlation_id,
        )
    except SSRFValidationError as exc:
        return web.json_response(
            {
                "error": {
                    "code": "SSRF_BLOCKED",
                    "message": str(exc),
                    "correlation_id": correlation_id,
                }
            },
            status=400,
        )

    payload: dict[str, Any] = {
        "synced": sync_result.synced,
        "flags_loaded": sync_result.flags_loaded,
        "degraded_fallback_used": sync_result.degraded_fallback_used,
        "attempts": sync_result.attempts,
        "circuit_state": sync_result.circuit_state,
        "correlation_id": correlation_id,
    }
    if sync_result.error is not None:
        payload["error"] = sync_result.error.to_dict()

    status = 200 if sync_result.synced else 503
    return web.json_response(payload, status=status)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    """SSE progress streaming endpoint for batch flag evaluation & rollout telemetry."""
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, principal_id, role, zed_token, correlation_id = _extract_auth_context(request)

    try:
        adapter.rbac.authorize(
            tenant_id=tenant_id,
            principal_id=principal_id,
            role=role,
            permission="stream:read",
            zed_token=zed_token,
        )
    except RBACAuthorizationError as exc:
        return web.json_response(
            {"error": {"code": "FORBIDDEN", "message": str(exc), "correlation_id": correlation_id}},
            status=403,
        )

    subject_id = request.query.get("subject_id", "anonymous").strip() or "anonymous"
    flags_param = request.query.get("flags", "").strip()
    flag_keys = (
        [k.strip() for k in flags_param.split(",") if k.strip()]
        if flags_param
        else adapter.list_flag_keys()
    )

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-ID": correlation_id,
        },
    )
    await response.prepare(request)

    total = len(flag_keys)
    start_payload = json.dumps(
        {
            "stage": "started",
            "total": total,
            "completed": 0,
            "progress_pct": 0,
            "tenant_id": tenant_id,
            "subject_id": subject_id,
            "correlation_id": correlation_id,
        }
    )
    await response.write(f"event: progress\ndata: {start_payload}\n\n".encode())

    for idx, flag_key in enumerate(flag_keys, start=1):
        evaluation, cloudevent = adapter.evaluate_flag(
            tenant_id=tenant_id,
            flag_key=flag_key,
            subject_id=subject_id,
            correlation_id=correlation_id,
        )
        progress_pct = int((idx / total) * 100) if total else 100
        item_payload = json.dumps(
            {
                "stage": "evaluated",
                "completed": idx,
                "total": total,
                "progress_pct": progress_pct,
                "evaluation": evaluation.to_dict(),
                "cloudevent": cloudevent,
            }
        )
        await response.write(f"event: evaluation\ndata: {item_payload}\n\n".encode())

    done_payload = json.dumps(
        {
            "stage": "completed",
            "completed": total,
            "total": total,
            "progress_pct": 100,
            "correlation_id": correlation_id,
        }
    )
    await response.write(f"event: complete\ndata: {done_payload}\n\n".encode())
    await response.write_eof()
    return response


def register_routes(app: web.Application, adapter: R16FeatureFlagsAdapter) -> None:
    """Attach the R13-F25 routes, AppKey, and cleanup hook to an aiohttp Application."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_get(f"{ENDPOINT_BASE_PATH}/health", _handle_health)
    app.router.add_post(f"{ENDPOINT_BASE_PATH}/evaluate", _handle_evaluate)
    app.router.add_post(f"{ENDPOINT_BASE_PATH}/assignments", _handle_create_assignment)
    app.router.add_get(f"{ENDPOINT_BASE_PATH}/assignments", _handle_list_assignments)
    app.router.add_get(
        f"{ENDPOINT_BASE_PATH}/assignments/{{assignment_id}}", _handle_get_assignment
    )
    app.router.add_post(f"{ENDPOINT_BASE_PATH}/sync", _handle_sync)
    app.router.add_get(f"{ENDPOINT_BASE_PATH}/stream", _handle_sse_stream)

    async def _cleanup(application: web.Application) -> None:
        await application[ADAPTER_APP_KEY].aclose()

    app.on_cleanup.append(_cleanup)


def build_application(adapter: R16FeatureFlagsAdapter | None = None) -> web.Application:
    """Create a standalone aiohttp web.Application wired with R13-F25 routes."""
    app = web.Application()
    register_routes(app, adapter or R16FeatureFlagsAdapter())
    return app
