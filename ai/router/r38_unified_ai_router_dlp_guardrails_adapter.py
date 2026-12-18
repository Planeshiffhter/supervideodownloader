"""R13-F10: R38 Unified AI Router & DLP Guardrails Thin Adapter (OWN-04).

Thin adapter over R38 ``contracts.ai.router.openai.v1`` providing:
- Pareto cost-latency-quality routing (<10ms P99 router overhead).
- Pre-dispatch and post-response deterministic DLP PII/secret scanning & redaction/blocking.
- Tenant isolation, Idempotency-Key deduplication (201/200/409), cross-tenant IDOR (404),
  SSRF protection on upstream R38 base URLs, and standalone RBAC with 60s ZedToken read cache
  plus fail-closed writes.
- Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx, structured error envelope
  (``OWN04_PROVIDER_UNAVAILABLE``), and deterministic local rule-based fallback (<500ms).
- Non-blocking OTel 1000-event ring buffer emitter and static feature flags.
- aiohttp REST + SSE streaming endpoint and SQLite persistence
  (``supervideodownloader_ai_routing_traces_f10``).
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import hashlib
import ipaddress
import json
from pathlib import Path
import random
import re
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import urlparse
import uuid

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

CONTRACT_ID = "contracts.ai.router.openai.v1"
CONTRACT_OWNER = "R38"
OWNERSHIP_GROUP = "OWN-04"
CLOUDEVENT_TYPE = "com.aether.r13.r38_unified_ai_router_dlp_guardrails.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/ai/router/r38-f10"
ENDPOINT_PATH = "/api/v2/supervideodownloader/r38-unified-ai-router-dlp-guardrails"
SQLITE_TABLE = "supervideodownloader_ai_routing_traces_f10"
PROVIDER_UNAVAILABLE_CODE = "OWN04_PROVIDER_UNAVAILABLE"

DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "own-04"
    / "com.aether.r13.r38_unified_ai_router_dlp_guardrails.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SSRFValidationError(ValueError):
    """Raised when an upstream R38 URL violates SSRF protection rules."""


class NoEligibleModelError(ValueError):
    """Raised when no candidate model satisfies routing constraints."""


class DLPBlockedError(PermissionError):
    """Raised when DLP policy is BLOCK and sensitive data is detected."""

    def __init__(self, message: str, findings: tuple[DLPFinding, ...]) -> None:
        super().__init__(message)
        self.findings = findings


class IdempotencyConflictError(ValueError):
    """Raised when an Idempotency-Key is reused with a different request payload."""


# ---------------------------------------------------------------------------
# Enums & Frozen Data Models (slots=True)
# ---------------------------------------------------------------------------


class DLPPolicy(StrEnum):
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class DLPCategory(StrEnum):
    PRIVATE_KEY = "PRIVATE_KEY"
    BEARER_TOKEN = "BEARER_TOKEN"
    API_KEY = "API_KEY"
    CREDIT_CARD = "CREDIT_CARD"
    SSN = "SSN"
    EMAIL = "EMAIL"


class Permission(StrEnum):
    ROUTE_INVOKE = "ai_router:invoke"
    TRACE_READ = "ai_router:trace:read"
    POLICY_WRITE = "ai_router:policy:write"


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass(frozen=True, slots=True)
class RouterFeatureFlags:
    """Static feature flags for R13-F10 ([SES-3])."""

    enable_pareto_routing: bool = True
    enable_dlp_pre_dispatch: bool = True
    enable_dlp_post_response: bool = True
    enable_sse_streaming: bool = True
    enable_local_fallback: bool = True
    enable_otel_spans: bool = True


@dataclass(frozen=True, slots=True)
class ModelCandidate:
    """Candidate model endpoint for Pareto cost-latency-quality routing."""

    model_id: str
    provider: str
    endpoint_url: str
    cost_per_1k_tokens: float
    p95_latency_ms: float
    quality_score: float
    max_tokens: int = 8192
    supports_streaming: bool = True

    def __post_init__(self) -> None:
        if not self.model_id:
            raise ValueError("model_id must be non-empty")
        if self.cost_per_1k_tokens < 0:
            raise ValueError("cost_per_1k_tokens must be >= 0")
        if self.p95_latency_ms <= 0:
            raise ValueError("p95_latency_ms must be > 0")
        if not (0.0 <= self.quality_score <= 1.0):
            raise ValueError("quality_score must be in [0.0, 1.0]")


@dataclass(frozen=True, slots=True)
class RoutingPreferences:
    """Weighted objectives and hard constraints for Pareto model selection."""

    cost_weight: float = 0.34
    latency_weight: float = 0.33
    quality_weight: float = 0.33
    max_cost_per_1k_tokens: float | None = None
    max_p95_latency_ms: float | None = None
    min_quality_score: float | None = None
    require_streaming: bool = False


@dataclass(frozen=True, slots=True)
class ParetoRoutingDecision:
    """Result of Pareto frontier computation and optimal model selection."""

    selected: ModelCandidate
    pareto_frontier: tuple[ModelCandidate, ...]
    dominated_count: int
    utility_score: float
    router_overhead_ms: float


@dataclass(frozen=True, slots=True)
class DLPFinding:
    """Metadata-only DLP finding (never stores raw secret values)."""

    category: DLPCategory
    start: int
    end: int
    redacted_token: str


@dataclass(frozen=True, slots=True)
class DLPScanResult:
    """Result of scanning a text string with the DLP guardrails engine."""

    sanitized_text: str
    findings: tuple[DLPFinding, ...]
    blocked: bool
    policy: DLPPolicy


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Authenticated caller identity for standalone RBAC checks."""

    subject: str
    tenant_id: str
    roles: frozenset[str]
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class AuthzDecision:
    """Authorization decision with ZedToken cache status."""

    allowed: bool
    reason: str
    cached: bool = False
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Immutable OpenTelemetry span stored in the non-blocking ring buffer."""

    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, str | int | float | bool], ...]


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Standardized OWN-04 structured error payload ([SES-2])."""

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
class RoutingTraceRecord:
    """SQLite row representation for ``supervideodownloader_ai_routing_traces_f10``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class RouterConfig:
    """Configuration for ``R38UnifiedAIRouterAdapter``."""

    upstream_base_url: str = "https://r38-router.aether.internal.example.com"
    default_candidates: tuple[ModelCandidate, ...] = ()
    upstream_timeout_seconds: float = 2.0
    max_retries: int = 3
    retry_base_delay_seconds: float = 0.05
    retry_max_jitter_seconds: float = 0.025
    circuit_failure_threshold: int = 5
    circuit_recovery_timeout_seconds: float = 30.0
    allow_insecure_test_urls: bool = False
    allowed_test_hosts: frozenset[str] = frozenset()


# ---------------------------------------------------------------------------
# Audit Checksum & CloudEvent Schema Validation
# ---------------------------------------------------------------------------


def compute_audit_checksum(
    *,
    trace_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    """Compute a deterministic SHA-256 audit checksum over trace fields."""
    canonical = json.dumps(
        {
            "id": trace_id,
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "status": status,
            "payload_json": payload_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return parseChecksum(digest)


def _check_json_type(value: Any, expected: str | Sequence[str]) -> bool:
    allowed = (expected,) if isinstance(expected, str) else tuple(expected)
    for typ in allowed:
        if typ == "null" and value is None:
            return True
        if typ == "boolean" and isinstance(value, bool):
            return True
        if typ == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if typ == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if typ == "string" and isinstance(value, str):
            return True
        if typ == "array" and isinstance(value, list):
            return True
        if typ == "object" and isinstance(value, Mapping):
            return True
    return False


def _validate_node(value: Any, schema: Mapping[str, Any], path: str, errors: list[str]) -> None:
    if "type" in schema and not _check_json_type(value, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']}, got {type(value).__name__}")
        return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and re.fullmatch(schema["pattern"], value) is None:
            errors.append(f"{path}: string does not match pattern {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: value {value} < minimum {schema['minimum']}")
    if isinstance(value, list) and "items" in schema:
        for idx, item in enumerate(value):
            _validate_node(item, schema["items"], f"{path}[{idx}]", errors)
    if isinstance(value, Mapping):
        props = schema.get("properties", {})
        for req in schema.get("required", ()):
            if req not in value:
                errors.append(f"{path}: missing required field {req!r}")
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected additional property {key!r}")
        for key, prop_schema in props.items():
            if key in value:
                _validate_node(value[key], prop_schema, f"{path}.{key}", errors)


def validate_cloudevent_against_schema(
    event: Mapping[str, Any],
    schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate a CloudEvent dict against the OWN-04 JSON schema (stdlib-only)."""
    loaded_schema = schema
    if loaded_schema is None:
        loaded_schema = json.loads(DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors: list[str] = []
    _validate_node(event, loaded_schema, "$", errors)
    return errors


# ---------------------------------------------------------------------------
# SSRF Protection ([SES-1])
# ---------------------------------------------------------------------------

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
    }
)


def _is_forbidden_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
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


def validate_upstream_url(
    url: str,
    *,
    allow_insecure_test_urls: bool = False,
    allowed_test_hosts: frozenset[str] = frozenset(),
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate upstream R38 base URL against SSRF attacks."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Credentials in upstream URL are forbidden")
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Upstream URL must include a valid hostname")

    if allow_insecure_test_urls and hostname in allowed_test_hosts and scheme in {"http", "https"}:
        return url.strip().rstrip("/")

    if scheme != "https":
        raise SSRFValidationError(f"Unsupported scheme {scheme!r}; only 'https' is permitted")

    if (
        hostname in _BLOCKED_HOSTNAMES
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise SSRFValidationError(f"Blocked internal/metadata hostname: {hostname}")

    is_ip = False
    try:
        is_forbidden = _is_forbidden_ip(hostname)
        is_ip = True
    except ValueError:
        is_forbidden = False
    if is_ip and is_forbidden:
        raise SSRFValidationError(f"Blocked non-public IP address: {hostname}")
    if not is_ip:
        if dns_resolver is not None:
            for resolved_ip in dns_resolver(hostname):
                try:
                    resolved_forbidden = _is_forbidden_ip(resolved_ip)
                except ValueError as exc:
                    raise SSRFValidationError(
                        f"Invalid IP returned by resolver: {resolved_ip!r}"
                    ) from exc
                if resolved_forbidden:
                    raise SSRFValidationError(
                        f"Hostname {hostname!r} resolved to forbidden IP {resolved_ip!r}"
                    )

    return url.strip().rstrip("/")


# ---------------------------------------------------------------------------
# DLP Guardrails Engine (Pre-Dispatch & Post-Response)
# ---------------------------------------------------------------------------

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    r"[\s\S]*?"
    r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*")
_API_KEY_RE = re.compile(
    r"(?:\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b"
    r"|\bAIza[0-9A-Za-z\-_]{20,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|(?i:\b(?:api[_-]?key|x-api-key|secret[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9\-._~+/]{12,}['\"]?))"
)
_CREDIT_CARD_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_DLP_PRIORITY: Mapping[DLPCategory, int] = {
    DLPCategory.PRIVATE_KEY: 0,
    DLPCategory.BEARER_TOKEN: 1,
    DLPCategory.API_KEY: 2,
    DLPCategory.CREDIT_CARD: 3,
    DLPCategory.SSN: 4,
    DLPCategory.EMAIL: 5,
}


def is_valid_luhn(candidate: str) -> bool:
    """Validate a credit card number string using the Luhn mod-10 algorithm."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


class DLPGuardrailsEngine:
    """Deterministic PII and secret scanner/redactor with per-tenant policy."""

    def __init__(
        self,
        *,
        default_policy: DLPPolicy = DLPPolicy.REDACT,
        tenant_policies: Mapping[str, DLPPolicy] | None = None,
    ) -> None:
        self._default_policy = default_policy
        self._tenant_policies: dict[str, DLPPolicy] = dict(tenant_policies or {})

    def set_tenant_policy(self, tenant_id: str, policy: DLPPolicy) -> None:
        self._tenant_policies[tenant_id] = policy

    def get_tenant_policy(self, tenant_id: str) -> DLPPolicy:
        return self._tenant_policies.get(tenant_id, self._default_policy)

    def scan_text(
        self,
        text: str,
        *,
        tenant_id: str = "default",
        policy_override: DLPPolicy | None = None,
    ) -> DLPScanResult:
        policy = policy_override or self.get_tenant_policy(tenant_id)
        if not text:
            return DLPScanResult(sanitized_text=text, findings=(), blocked=False, policy=policy)

        raw_spans: list[tuple[int, int, DLPCategory]] = []
        for match in _PRIVATE_KEY_RE.finditer(text):
            raw_spans.append((match.start(), match.end(), DLPCategory.PRIVATE_KEY))
        for match in _BEARER_TOKEN_RE.finditer(text):
            raw_spans.append((match.start(), match.end(), DLPCategory.BEARER_TOKEN))
        for match in _API_KEY_RE.finditer(text):
            raw_spans.append((match.start(), match.end(), DLPCategory.API_KEY))
        for match in _CREDIT_CARD_RE.finditer(text):
            if is_valid_luhn(match.group(0)):
                raw_spans.append((match.start(), match.end(), DLPCategory.CREDIT_CARD))
        for match in _SSN_RE.finditer(text):
            raw_spans.append((match.start(), match.end(), DLPCategory.SSN))
        for match in _EMAIL_RE.finditer(text):
            raw_spans.append((match.start(), match.end(), DLPCategory.EMAIL))

        if not raw_spans:
            return DLPScanResult(sanitized_text=text, findings=(), blocked=False, policy=policy)

        raw_spans.sort(key=lambda item: (item[0], _DLP_PRIORITY[item[2]], -(item[1] - item[0])))
        selected: list[tuple[int, int, DLPCategory]] = []
        last_end = -1
        for start, end, category in raw_spans:
            if start >= last_end:
                selected.append((start, end, category))
                last_end = end

        parts: list[str] = []
        findings: list[DLPFinding] = []
        cursor = 0
        for start, end, category in selected:
            parts.append(text[cursor:start])
            token = f"[REDACTED:{category.value}]"
            parts.append(token)
            findings.append(DLPFinding(category=category, start=start, end=end, redacted_token=token))
            cursor = end
        parts.append(text[cursor:])

        sanitized = "".join(parts)
        findings_tuple = tuple(findings)
        blocked = policy == DLPPolicy.BLOCK and len(findings_tuple) > 0
        return DLPScanResult(
            sanitized_text=sanitized,
            findings=findings_tuple,
            blocked=blocked,
            policy=policy,
        )

    def scan_messages(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        tenant_id: str,
        policy_override: DLPPolicy | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[DLPFinding, ...], bool]:
        sanitized_messages: list[dict[str, Any]] = []
        all_findings: list[DLPFinding] = []
        blocked = False
        for msg in messages:
            copied = dict(msg)
            content = copied.get("content")
            if isinstance(content, str):
                result = self.scan_text(content, tenant_id=tenant_id, policy_override=policy_override)
                copied["content"] = result.sanitized_text
                all_findings.extend(result.findings)
                if result.blocked:
                    blocked = True
            sanitized_messages.append(copied)
        return sanitized_messages, tuple(all_findings), blocked


# ---------------------------------------------------------------------------
# Pareto Cost-Latency-Quality Routing (<10ms P99)
# ---------------------------------------------------------------------------


def _dominates(a: ModelCandidate, b: ModelCandidate) -> bool:
    """Return True if candidate ``a`` Pareto-dominates candidate ``b``."""
    no_worse = (
        a.cost_per_1k_tokens <= b.cost_per_1k_tokens
        and a.p95_latency_ms <= b.p95_latency_ms
        and a.quality_score >= b.quality_score
    )
    strictly_better = (
        a.cost_per_1k_tokens < b.cost_per_1k_tokens
        or a.p95_latency_ms < b.p95_latency_ms
        or a.quality_score > b.quality_score
    )
    return no_worse and strictly_better


def compute_pareto_frontier(candidates: Sequence[ModelCandidate]) -> tuple[ModelCandidate, ...]:
    """Compute the non-dominated Pareto frontier over (min cost, min latency, max quality)."""
    if not candidates:
        return ()
    ordered = sorted(
        candidates,
        key=lambda c: (c.cost_per_1k_tokens, c.p95_latency_ms, -c.quality_score, c.model_id),
    )
    frontier: list[ModelCandidate] = []
    for candidate in ordered:
        dominated = False
        for existing in frontier:
            if _dominates(existing, candidate):
                dominated = True
                break
        if not dominated:
            frontier = [existing for existing in frontier if not _dominates(candidate, existing)]
            frontier.append(candidate)
    return tuple(frontier)


def select_optimal_route(
    candidates: Sequence[ModelCandidate],
    preferences: RoutingPreferences | None = None,
) -> ParetoRoutingDecision:
    """Filter eligible candidates, compute the Pareto frontier, and pick the optimal model."""
    start_ns = time.perf_counter_ns()
    prefs = preferences or RoutingPreferences()

    eligible = [
        c
        for c in candidates
        if (prefs.max_cost_per_1k_tokens is None or c.cost_per_1k_tokens <= prefs.max_cost_per_1k_tokens)
        and (prefs.max_p95_latency_ms is None or c.p95_latency_ms <= prefs.max_p95_latency_ms)
        and (prefs.min_quality_score is None or c.quality_score >= prefs.min_quality_score)
        and (not prefs.require_streaming or c.supports_streaming)
    ]
    if not eligible:
        raise NoEligibleModelError("No candidate models satisfy the requested routing constraints")

    frontier = compute_pareto_frontier(eligible)
    dominated_count = len(eligible) - len(frontier)

    weight_sum = max(0.0, prefs.cost_weight) + max(0.0, prefs.latency_weight) + max(0.0, prefs.quality_weight)
    if weight_sum <= 0.0:
        w_cost, w_lat, w_qual = 1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0
    else:
        w_cost = max(0.0, prefs.cost_weight) / weight_sum
        w_lat = max(0.0, prefs.latency_weight) / weight_sum
        w_qual = max(0.0, prefs.quality_weight) / weight_sum

    costs = [c.cost_per_1k_tokens for c in frontier]
    latencies = [c.p95_latency_ms for c in frontier]
    qualities = [c.quality_score for c in frontier]

    min_c, max_c = min(costs), max(costs)
    min_l, max_l = min(latencies), max(latencies)
    min_q, max_q = min(qualities), max(qualities)

    span_c = max_c - min_c
    span_l = max_l - min_l
    span_q = max_q - min_q

    best_candidate: ModelCandidate | None = None
    best_utility = -1.0
    best_sort_key: tuple[float, float, float, float, str] | None = None

    for candidate in frontier:
        norm_c = 1.0 if span_c == 0.0 else 1.0 - ((candidate.cost_per_1k_tokens - min_c) / span_c)
        norm_l = 1.0 if span_l == 0.0 else 1.0 - ((candidate.p95_latency_ms - min_l) / span_l)
        norm_q = 1.0 if span_q == 0.0 else (candidate.quality_score - min_q) / span_q
        utility = (w_cost * norm_c) + (w_lat * norm_l) + (w_qual * norm_q)
        sort_key = (
            -round(utility, 12),
            candidate.cost_per_1k_tokens,
            candidate.p95_latency_ms,
            -candidate.quality_score,
            candidate.model_id,
        )
        if best_sort_key is None or sort_key < best_sort_key:
            best_sort_key = sort_key
            best_candidate = candidate
            best_utility = utility

    assert best_candidate is not None
    overhead_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return ParetoRoutingDecision(
        selected=best_candidate,
        pareto_frontier=frontier,
        dominated_count=dominated_count,
        utility_score=round(best_utility, 6),
        router_overhead_ms=round(overhead_ms, 4),
    )


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes ([SES-1])
# ---------------------------------------------------------------------------

_DEFAULT_ROLE_PERMISSIONS: Mapping[str, frozenset[Permission]] = {
    "admin": frozenset({Permission.ROUTE_INVOKE, Permission.TRACE_READ, Permission.POLICY_WRITE}),
    "operator": frozenset({Permission.ROUTE_INVOKE, Permission.TRACE_READ}),
    "viewer": frozenset({Permission.TRACE_READ}),
}

_WRITE_PERMISSIONS: frozenset[Permission] = frozenset(
    {Permission.ROUTE_INVOKE, Permission.POLICY_WRITE}
)


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        role_permissions: Mapping[str, frozenset[Permission]] | None = None,
        read_cache_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        live_evaluator: Callable[[AuthPrincipal, Permission], bool] | None = None,
    ) -> None:
        self._role_permissions = dict(role_permissions or _DEFAULT_ROLE_PERMISSIONS)
        self._ttl = read_cache_ttl_seconds
        self._clock = clock
        self._live_evaluator = live_evaluator
        self._read_cache: dict[tuple[str, str, Permission, str], tuple[bool, float]] = {}
        self._lock = threading.Lock()

    def _evaluate_live(self, principal: AuthPrincipal, permission: Permission) -> bool:
        if not principal.subject or not principal.tenant_id:
            return False
        if self._live_evaluator is not None:
            return bool(self._live_evaluator(principal, permission))
        for role in principal.roles:
            if permission in self._role_permissions.get(role, frozenset()):
                return True
        return False

    def authorize(self, principal: AuthPrincipal, permission: Permission) -> AuthzDecision:
        is_write = permission in _WRITE_PERMISSIONS
        now = self._clock()

        if not is_write and principal.zed_token:
            cache_key = (principal.subject, principal.tenant_id, permission, principal.zed_token)
            with self._lock:
                cached_entry = self._read_cache.get(cache_key)
                if cached_entry is not None:
                    cached_allowed, expires_at = cached_entry
                    if now < expires_at:
                        return AuthzDecision(
                            allowed=cached_allowed,
                            reason="zedtoken_cache_hit" if cached_allowed else "zedtoken_cache_denied",
                            cached=True,
                            zed_token=principal.zed_token,
                        )
                    self._read_cache.pop(cache_key, None)

        try:
            allowed = self._evaluate_live(principal, permission)
        except Exception:
            return AuthzDecision(
                allowed=False,
                reason="fail_closed_evaluator_error",
                cached=False,
                zed_token=principal.zed_token,
            )

        if not is_write and principal.zed_token:
            cache_key = (principal.subject, principal.tenant_id, permission, principal.zed_token)
            with self._lock:
                self._read_cache[cache_key] = (allowed, now + self._ttl)

        return AuthzDecision(
            allowed=allowed,
            reason="live_rbac_allow" if allowed else "live_rbac_deny",
            cached=False,
            zed_token=principal.zed_token,
        )


# ---------------------------------------------------------------------------
# Circuit Breaker ([SES-2])
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """5-failure / 30-second circuit breaker protecting upstream R38 calls."""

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
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._lock = threading.Lock()

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._maybe_transition_to_half_open()
            return self._state

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._consecutive_failures

    def _maybe_transition_to_half_open(self) -> None:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout
        ):
            self._state = CircuitState.HALF_OPEN

    def allow_request(self) -> bool:
        with self._lock:
            self._maybe_transition_to_half_open()
            return self._state in {CircuitState.CLOSED, CircuitState.HALF_OPEN}

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None
            self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == CircuitState.HALF_OPEN or self._consecutive_failures >= self._failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Non-blocking OTel Span Ring Buffer Emitter ([SES-3])
# ---------------------------------------------------------------------------


class OTelRingBufferEmitter:
    """Thread-safe non-blocking 1000-event ring buffer for OTel spans."""

    def __init__(
        self,
        *,
        max_events: int = 1000,
        dlp_engine: DLPGuardrailsEngine | None = None,
    ) -> None:
        self._buffer: deque[OTelSpan] = deque(maxlen=max_events)
        self._dlp = dlp_engine or DLPGuardrailsEngine(default_policy=DLPPolicy.REDACT)
        self._lock = threading.Lock()

    def emit(
        self,
        *,
        trace_id: str,
        name: str,
        start_time_ns: int,
        end_time_ns: int,
        status: str = "OK",
        attributes: Mapping[str, str | int | float | bool] | None = None,
    ) -> OTelSpan:
        safe_attrs: list[tuple[str, str | int | float | bool]] = []
        for key, value in (attributes or {}).items():
            if isinstance(value, str):
                scanned = self._dlp.scan_text(value, policy_override=DLPPolicy.REDACT)
                safe_attrs.append((key, scanned.sanitized_text))
            else:
                safe_attrs.append((key, value))

        duration_ms = max(0.0, (end_time_ns - start_time_ns) / 1_000_000.0)
        span = OTelSpan(
            trace_id=trace_id,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_ns=start_time_ns,
            end_time_ns=end_time_ns,
            duration_ms=round(duration_ms, 4),
            status=status,
            attributes=tuple(safe_attrs),
        )
        with self._lock:
            self._buffer.append(span)
        return span

    def snapshot(self) -> tuple[OTelSpan, ...]:
        with self._lock:
            return tuple(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buffer)


# ---------------------------------------------------------------------------
# SQLite Repository (supervideodownloader_ai_routing_traces_f10)
# ---------------------------------------------------------------------------


class RoutingTraceRepository:
    """SQLite persistence for ``supervideodownloader_ai_routing_traces_f10``."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._closed = False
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
            self._conn.commit()

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> RoutingTraceRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, trace_id: str) -> RoutingTraceRecord | None:
        """Tenant-scoped lookup preventing cross-tenant IDOR."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE id = ? AND tenant_id = ?
                """,
                (trace_id, tenant_id),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_trace(self, record: RoutingTraceRecord) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE} (
                    id, tenant_id, idempotency_key, status, payload_json,
                    audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.tenant_id,
                    record.idempotency_key,
                    record.status,
                    record.payload_json,
                    record.audit_checksum,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()

    def dump_all_payloads(self) -> list[str]:
        """Return all stored payload_json strings (for DLP audit verification)."""
        with self._lock:
            rows = self._conn.execute(f"SELECT payload_json FROM {SQLITE_TABLE}").fetchall()
        return [str(row["payload_json"]) for row in rows]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> RoutingTraceRecord:
        return RoutingTraceRecord(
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
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> RoutingTraceRepository:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Deterministic Local Rule-Based Fallback (<500ms)
# ---------------------------------------------------------------------------


def _build_local_fallback_response(
    sanitized_messages: Sequence[Mapping[str, Any]],
    correlation_id: str,
) -> dict[str, Any]:
    """Deterministic local rule-based OpenAI-compatible response (<500ms)."""
    last_user_text = ""
    for msg in reversed(sanitized_messages):
        if msg.get("role") == "user" and isinstance(msg.get("content"), str):
            last_user_text = msg["content"].strip()
            break

    lowered = last_user_text.lower()
    if any(kw in lowered for kw in ("download", "video", "stream", "url", "playlist")):
        reply = (
            "[Degraded Local Fallback] Upstream R38 AI router is temporarily unavailable. "
            "Media download metadata requests can proceed with standard queue validation."
        )
    elif any(kw in lowered for kw in ("summarize", "summary", "explain")):
        preview = last_user_text[:120]
        reply = (
            f"[Degraded Local Fallback] Upstream R38 AI router is temporarily unavailable. "
            f"Deterministic excerpt: {preview}"
        )
    else:
        reply = (
            "[Degraded Local Fallback] Upstream R38 AI router is temporarily unavailable. "
            "Request acknowledged safely under local rule-based fallback."
        )

    prompt_tokens = sum(len(str(m.get("content", "")).split()) for m in sanitized_messages)
    completion_tokens = len(reply.split())
    return {
        "id": f"chatcmpl-fallback-{correlation_id[:12]}",
        "object": "chat.completion",
        "created": int(datetime.now(UTC).timestamp()),
        "model": "local-rule-fallback-v1",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": reply},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


# ---------------------------------------------------------------------------
# R38 Unified AI Router & DLP Guardrails Thin Adapter
# ---------------------------------------------------------------------------

UpstreamCaller = Callable[
    [str, dict[str, Any], dict[str, str], float],
    Awaitable[tuple[int, dict[str, Any]]],
]


def default_model_catalog(base_url: str) -> tuple[ModelCandidate, ...]:
    """Default R38 candidate catalog for Pareto cost-latency-quality routing."""
    clean_base = base_url.rstrip("/")
    return (
        ModelCandidate(
            model_id="r38-flash-lite",
            provider="r38",
            endpoint_url=f"{clean_base}/v1/chat/completions",
            cost_per_1k_tokens=0.0005,
            p95_latency_ms=140.0,
            quality_score=0.78,
        ),
        ModelCandidate(
            model_id="r38-balanced-pro",
            provider="r38",
            endpoint_url=f"{clean_base}/v1/chat/completions",
            cost_per_1k_tokens=0.0030,
            p95_latency_ms=260.0,
            quality_score=0.90,
        ),
        ModelCandidate(
            model_id="r38-ultra-reasoner",
            provider="r38",
            endpoint_url=f"{clean_base}/v1/chat/completions",
            cost_per_1k_tokens=0.0120,
            p95_latency_ms=520.0,
            quality_score=0.97,
        ),
    )


class R38UnifiedAIRouterAdapter:
    """Thin adapter implementing R13-F10 over R38 ``contracts.ai.router.openai.v1``."""

    def __init__(
        self,
        *,
        config: RouterConfig,
        repository: RoutingTraceRepository,
        dlp_engine: DLPGuardrailsEngine | None = None,
        authorizer: RBACAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel_emitter: OTelRingBufferEmitter | None = None,
        feature_flags: RouterFeatureFlags | None = None,
        http_session: aiohttp.ClientSession | None = None,
        upstream_caller: UpstreamCaller | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._config = config
        self._validated_base_url = validate_upstream_url(
            config.upstream_base_url,
            allow_insecure_test_urls=config.allow_insecure_test_urls,
            allowed_test_hosts=config.allowed_test_hosts,
            dns_resolver=dns_resolver,
        )
        self._repository = repository
        self._dlp = dlp_engine or DLPGuardrailsEngine()
        self._authorizer = authorizer or RBACAuthorizer()
        self._circuit = circuit_breaker or CircuitBreaker(
            failure_threshold=config.circuit_failure_threshold,
            recovery_timeout_seconds=config.circuit_recovery_timeout_seconds,
        )
        self._otel = otel_emitter or OTelRingBufferEmitter(dlp_engine=self._dlp)
        self._flags = feature_flags or RouterFeatureFlags()
        self._http_session = http_session
        self._owns_session = False
        self._upstream_caller = upstream_caller
        self._sleep_fn = sleep_fn
        self._rng = rng or random.Random(42)
        self._dns_resolver = dns_resolver
        self._default_candidates = (
            config.default_candidates
            if config.default_candidates
            else default_model_catalog(self._validated_base_url)
        )

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit

    @property
    def otel_emitter(self) -> OTelRingBufferEmitter:
        return self._otel

    @property
    def feature_flags(self) -> RouterFeatureFlags:
        return self._flags

    @property
    def repository(self) -> RoutingTraceRepository:
        return self._repository

    async def close(self) -> None:
        if self._owns_session and self._http_session is not None and not self._http_session.closed:
            await self._http_session.close()
            self._http_session = None
            self._owns_session = False

    async def _get_http_session(self) -> aiohttp.ClientSession:
        if self._http_session is None or self._http_session.closed:
            self._http_session = aiohttp.ClientSession()
            self._owns_session = True
        return self._http_session

    async def _invoke_upstream_once(
        self,
        endpoint_url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float,
    ) -> tuple[int, dict[str, Any]]:
        if self._upstream_caller is not None:
            return await self._upstream_caller(endpoint_url, payload, headers, timeout_seconds)
        session = await self._get_http_session()
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with session.post(endpoint_url, json=payload, headers=headers, timeout=timeout) as resp:
            status = resp.status
            body = await resp.json(content_type=None)
            return status, body if isinstance(body, dict) else {"raw": body}

    async def _call_upstream_with_resilience(
        self,
        *,
        endpoint_url: str,
        payload: dict[str, Any],
        correlation_id: str,
    ) -> tuple[dict[str, Any] | None, StructuredErrorEnvelope | None]:
        """Call upstream R38 with circuit breaker + 3 jittered retries on 429/5xx."""
        if not self._circuit.allow_request():
            return None, StructuredErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=self._flags.enable_local_fallback,
                correlation_id=correlation_id,
                details={
                    "reason": "circuit_breaker_open",
                    "circuit_state": self._circuit.state.value,
                },
            )

        headers = {
            "Content-Type": "application/json",
            "X-Correlation-Id": correlation_id,
            "X-Contract-Id": CONTRACT_ID,
        }
        last_reason = "unknown_error"
        last_status: int | None = None

        max_attempts = 1 + max(0, self._config.max_retries)
        for attempt in range(max_attempts):
            try:
                status, body = await self._invoke_upstream_once(
                    endpoint_url,
                    payload,
                    headers,
                    self._config.upstream_timeout_seconds,
                )
                last_status = status
                if 200 <= status < 300:
                    self._circuit.record_success()
                    return body, None
                if status == 429 or 500 <= status < 600:
                    last_reason = f"upstream_http_{status}"
                    self._circuit.record_failure()
                    if not self._circuit.allow_request():
                        break
                else:
                    return None, StructuredErrorEnvelope(
                        code=PROVIDER_UNAVAILABLE_CODE,
                        retryable=False,
                        degraded_fallback_used=self._flags.enable_local_fallback,
                        correlation_id=correlation_id,
                        details={"reason": f"upstream_http_{status}", "http_status": status},
                    )
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                last_reason = f"transport_error:{type(exc).__name__}"
                self._circuit.record_failure()
                if not self._circuit.allow_request():
                    break

            if attempt < max_attempts - 1:
                delay = (self._config.retry_base_delay_seconds * (2**attempt)) + (
                    self._rng.uniform(0.0, self._config.retry_max_jitter_seconds)
                )
                await self._sleep_fn(delay)

        return None, StructuredErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            degraded_fallback_used=self._flags.enable_local_fallback,
            correlation_id=correlation_id,
            details={
                "reason": last_reason,
                "last_http_status": last_status,
                "circuit_state": self._circuit.state.value,
                "attempts": max_attempts,
            },
        )

    def _compute_request_fingerprint(
        self,
        *,
        tenant_id: str,
        raw_messages: Sequence[Mapping[str, Any]],
        stream: bool,
        preferences: RoutingPreferences,
        candidates: Sequence[ModelCandidate],
        policy_override: DLPPolicy | None,
        upstream_base_url: str,
    ) -> str:
        """One-way SHA-256 fingerprint for idempotency conflict checks (stores no raw secrets)."""
        canonical = json.dumps(
            {
                "tenant_id": tenant_id,
                "messages": list(raw_messages),
                "stream": stream,
                "preferences": {
                    "cost_weight": preferences.cost_weight,
                    "latency_weight": preferences.latency_weight,
                    "quality_weight": preferences.quality_weight,
                    "max_cost_per_1k_tokens": preferences.max_cost_per_1k_tokens,
                    "max_p95_latency_ms": preferences.max_p95_latency_ms,
                    "min_quality_score": preferences.min_quality_score,
                    "require_streaming": preferences.require_streaming,
                },
                "candidates": [c.model_id for c in candidates],
                "policy_override": policy_override.value if policy_override else None,
                "upstream_base_url": upstream_base_url,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _build_cloudevent(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str,
        status: str,
        selected_model: str | None,
        selected_endpoint: str | None,
        pareto_frontier_models: list[str],
        router_overhead_ms: float,
        degraded_fallback_used: bool,
        dlp_summary: dict[str, Any],
        audit_checksum: str,
        error_code: str | None,
    ) -> dict[str, Any]:
        return {
            "specversion": "1.0",
            "id": str(uuid.uuid4()),
            "source": CLOUDEVENT_SOURCE,
            "type": CLOUDEVENT_TYPE,
            "time": datetime.now(UTC).isoformat(),
            "datacontenttype": "application/json",
            "subject": trace_id,
            "tenantid": tenant_id,
            "correlationid": correlation_id,
            "contract": CONTRACT_ID,
            "data": {
                "trace_id": trace_id,
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "status": status,
                "selected_model": selected_model,
                "selected_endpoint": selected_endpoint,
                "pareto_frontier_models": pareto_frontier_models,
                "router_overhead_ms": router_overhead_ms,
                "degraded_fallback_used": degraded_fallback_used,
                "dlp": dlp_summary,
                "audit_checksum": audit_checksum,
                "error_code": error_code,
            },
        }

    def _scan_openai_response(
        self,
        response_body: dict[str, Any],
        *,
        tenant_id: str,
        policy_override: DLPPolicy | None,
    ) -> tuple[dict[str, Any], tuple[DLPFinding, ...], bool]:
        """Post-response DLP scan over OpenAI-compatible choices."""
        sanitized_body = json.loads(json.dumps(response_body))
        all_findings: list[DLPFinding] = []
        blocked = False

        choices = sanitized_body.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                message = choice.get("message")
                if isinstance(message, dict) and isinstance(message.get("content"), str):
                    res = self._dlp.scan_text(
                        message["content"],
                        tenant_id=tenant_id,
                        policy_override=policy_override,
                    )
                    message["content"] = res.sanitized_text
                    all_findings.extend(res.findings)
                    if res.blocked:
                        blocked = True
                delta = choice.get("delta")
                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                    res = self._dlp.scan_text(
                        delta["content"],
                        tenant_id=tenant_id,
                        policy_override=policy_override,
                    )
                    delta["content"] = res.sanitized_text
                    all_findings.extend(res.findings)
                    if res.blocked:
                        blocked = True

        return sanitized_body, tuple(all_findings), blocked

    async def route_chat_completion(
        self,
        *,
        principal: AuthPrincipal,
        idempotency_key: str,
        messages: Sequence[Mapping[str, Any]],
        correlation_id: str | None = None,
        preferences: RoutingPreferences | None = None,
        candidates: Sequence[ModelCandidate] | None = None,
        dlp_policy_override: DLPPolicy | None = None,
        upstream_base_url_override: str | None = None,
        stream: bool = False,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Execute full R38 routing + DLP pipeline and persist sanitized trace."""
        span_start_ns = time.perf_counter_ns()
        corr_id = correlation_id or str(uuid.uuid4())
        trace_id = f"trc-{uuid.uuid4().hex}"

        authz = self._authorizer.authorize(principal, Permission.ROUTE_INVOKE)
        if not authz.allowed:
            return 403, {
                "error": {
                    "code": "RBAC_FORBIDDEN",
                    "reason": authz.reason,
                    "correlation_id": corr_id,
                }
            }

        if not idempotency_key or not idempotency_key.strip():
            return 400, {
                "error": {
                    "code": "MISSING_IDEMPOTENCY_KEY",
                    "reason": "Idempotency-Key header is required",
                    "correlation_id": corr_id,
                }
            }

        if not messages:
            return 400, {
                "error": {
                    "code": "INVALID_REQUEST",
                    "reason": "messages must be a non-empty list",
                    "correlation_id": corr_id,
                }
            }

        # SSRF validation on upstream base URL override and candidate endpoints.
        try:
            active_base_url = (
                validate_upstream_url(
                    upstream_base_url_override,
                    allow_insecure_test_urls=self._config.allow_insecure_test_urls,
                    allowed_test_hosts=self._config.allowed_test_hosts,
                    dns_resolver=self._dns_resolver,
                )
                if upstream_base_url_override is not None
                else self._validated_base_url
            )
            active_candidates = tuple(candidates) if candidates else self._default_candidates
            for cand in active_candidates:
                validate_upstream_url(
                    cand.endpoint_url,
                    allow_insecure_test_urls=self._config.allow_insecure_test_urls,
                    allowed_test_hosts=self._config.allowed_test_hosts,
                    dns_resolver=self._dns_resolver,
                )
        except SSRFValidationError as exc:
            if self._flags.enable_otel_spans:
                self._otel.emit(
                    trace_id=trace_id,
                    name="r38.ssrf.blocked",
                    start_time_ns=span_start_ns,
                    end_time_ns=time.perf_counter_ns(),
                    status="ERROR",
                    attributes={"tenant_id": principal.tenant_id, "error.code": "SSRF_BLOCKED"},
                )
            return 400, {
                "error": {
                    "code": "SSRF_BLOCKED",
                    "reason": str(exc),
                    "correlation_id": corr_id,
                }
            }

        active_prefs = preferences or RoutingPreferences(require_streaming=stream)
        if stream and not active_prefs.require_streaming:
            active_prefs = RoutingPreferences(
                cost_weight=active_prefs.cost_weight,
                latency_weight=active_prefs.latency_weight,
                quality_weight=active_prefs.quality_weight,
                max_cost_per_1k_tokens=active_prefs.max_cost_per_1k_tokens,
                max_p95_latency_ms=active_prefs.max_p95_latency_ms,
                min_quality_score=active_prefs.min_quality_score,
                require_streaming=True,
            )

        fingerprint = self._compute_request_fingerprint(
            tenant_id=principal.tenant_id,
            raw_messages=messages,
            stream=stream,
            preferences=active_prefs,
            candidates=active_candidates,
            policy_override=dlp_policy_override,
            upstream_base_url=active_base_url,
        )

        # Idempotency check (200 replay vs 409 conflict).
        existing = self._repository.get_by_idempotency_key(principal.tenant_id, idempotency_key)
        if existing is not None:
            stored_payload = json.loads(existing.payload_json)
            if stored_payload.get("request_fingerprint") != fingerprint:
                return 409, {
                    "error": {
                        "code": "IDEMPOTENCY_CONFLICT",
                        "reason": "Idempotency-Key reused with different request payload",
                        "correlation_id": corr_id,
                    }
                }
            replay_response = self._hydrate_response_from_record(existing, stored_payload)
            replay_response["idempotent_replay"] = True
            return 200, replay_response

        # Pre-dispatch DLP scan.
        effective_policy = dlp_policy_override or self._dlp.get_tenant_policy(principal.tenant_id)
        if self._flags.enable_dlp_pre_dispatch:
            sanitized_messages, pre_findings, pre_blocked = self._dlp.scan_messages(
                messages,
                tenant_id=principal.tenant_id,
                policy_override=effective_policy,
            )
        else:
            sanitized_messages = [dict(m) for m in messages]
            pre_findings = ()
            pre_blocked = False

        if pre_blocked:
            categories = sorted({f.category.value for f in pre_findings})
            dlp_summary = {
                "policy": effective_policy.value,
                "action_taken": "BLOCKED",
                "findings_count": len(pre_findings),
                "categories_detected": categories,
                "pre_dispatch_findings": len(pre_findings),
                "post_response_findings": 0,
            }
            return self._persist_and_return(
                http_status=422,
                trace_id=trace_id,
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                correlation_id=corr_id,
                status="BLOCKED_BY_DLP",
                fingerprint=fingerprint,
                routing_decision=None,
                dlp_summary=dlp_summary,
                openai_response=None,
                error_envelope={
                    "code": "DLP_POLICY_BLOCKED",
                    "retryable": False,
                    "degraded_fallback_used": False,
                    "correlation_id": corr_id,
                    "details": {"stage": "pre_dispatch", "categories": categories},
                },
                span_start_ns=span_start_ns,
            )

        # Pareto routing selection.
        try:
            if self._flags.enable_pareto_routing:
                decision = select_optimal_route(active_candidates, active_prefs)
            else:
                first = active_candidates[0]
                decision = ParetoRoutingDecision(
                    selected=first,
                    pareto_frontier=(first,),
                    dominated_count=max(0, len(active_candidates) - 1),
                    utility_score=1.0,
                    router_overhead_ms=0.0,
                )
        except (NoEligibleModelError, IndexError) as exc:
            return 400, {
                "error": {
                    "code": "NO_ELIGIBLE_MODEL",
                    "reason": str(exc),
                    "correlation_id": corr_id,
                }
            }

        target_endpoint = decision.selected.endpoint_url
        if upstream_base_url_override is not None:
            parsed_selected = urlparse(decision.selected.endpoint_url)
            path_suffix = parsed_selected.path or "/v1/chat/completions"
            target_endpoint = f"{active_base_url}{path_suffix}"

        upstream_payload: dict[str, Any] = {
            "model": decision.selected.model_id,
            "messages": sanitized_messages,
            "stream": False,
        }
        if temperature is not None:
            upstream_payload["temperature"] = temperature
        if max_tokens is not None:
            upstream_payload["max_tokens"] = max_tokens

        upstream_response, error_env = await self._call_upstream_with_resilience(
            endpoint_url=target_endpoint,
            payload=upstream_payload,
            correlation_id=corr_id,
        )

        degraded_fallback_used = False
        final_status = "COMPLETED"
        http_status = 201
        error_dict: dict[str, Any] | None = None

        if upstream_response is None:
            assert error_env is not None
            error_dict = error_env.to_dict()
            if self._flags.enable_local_fallback:
                degraded_fallback_used = True
                final_status = "DEGRADED_FALLBACK"
                upstream_response = _build_local_fallback_response(sanitized_messages, corr_id)
                http_status = 201
            else:
                final_status = "FAILED"
                http_status = 503

        # Post-response DLP scan.
        post_findings: tuple[DLPFinding, ...] = ()
        post_blocked = False
        if upstream_response is not None and self._flags.enable_dlp_post_response:
            upstream_response, post_findings, post_blocked = self._scan_openai_response(
                upstream_response,
                tenant_id=principal.tenant_id,
                policy_override=effective_policy,
            )

        all_findings = pre_findings + post_findings
        categories = sorted({f.category.value for f in all_findings})

        if post_blocked:
            dlp_summary = {
                "policy": effective_policy.value,
                "action_taken": "BLOCKED",
                "findings_count": len(all_findings),
                "categories_detected": categories,
                "pre_dispatch_findings": len(pre_findings),
                "post_response_findings": len(post_findings),
            }
            return self._persist_and_return(
                http_status=422,
                trace_id=trace_id,
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                correlation_id=corr_id,
                status="BLOCKED_BY_DLP",
                fingerprint=fingerprint,
                routing_decision=decision,
                dlp_summary=dlp_summary,
                openai_response=None,
                error_envelope={
                    "code": "DLP_POLICY_BLOCKED",
                    "retryable": False,
                    "degraded_fallback_used": degraded_fallback_used,
                    "correlation_id": corr_id,
                    "details": {"stage": "post_response", "categories": categories},
                },
                span_start_ns=span_start_ns,
            )

        action_taken = "REDACTED" if all_findings else "ALLOW"
        dlp_summary = {
            "policy": effective_policy.value,
            "action_taken": action_taken,
            "findings_count": len(all_findings),
            "categories_detected": categories,
            "pre_dispatch_findings": len(pre_findings),
            "post_response_findings": len(post_findings),
        }

        return self._persist_and_return(
            http_status=http_status,
            trace_id=trace_id,
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            correlation_id=corr_id,
            status=final_status,
            fingerprint=fingerprint,
            routing_decision=decision,
            dlp_summary=dlp_summary,
            openai_response=upstream_response,
            error_envelope=error_dict,
            span_start_ns=span_start_ns,
            degraded_fallback_used=degraded_fallback_used,
            selected_endpoint_override=target_endpoint,
        )

    def _hydrate_response_from_record(
        self,
        record: RoutingTraceRecord,
        stored_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Reconstruct full response with matching audit_checksum and CloudEvent."""
        response = json.loads(json.dumps(stored_payload["response"]))
        response["audit_checksum"] = record.audit_checksum
        cloudevent = response.get("cloudevent")
        if isinstance(cloudevent, dict) and isinstance(cloudevent.get("data"), dict):
            cloudevent["data"]["audit_checksum"] = record.audit_checksum
        return response

    def _persist_and_return(
        self,
        *,
        http_status: int,
        trace_id: str,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str,
        status: str,
        fingerprint: str,
        routing_decision: ParetoRoutingDecision | None,
        dlp_summary: dict[str, Any],
        openai_response: dict[str, Any] | None,
        error_envelope: dict[str, Any] | None,
        span_start_ns: int,
        degraded_fallback_used: bool = False,
        selected_endpoint_override: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        selected_model = routing_decision.selected.model_id if routing_decision else None
        selected_endpoint = (
            selected_endpoint_override
            if selected_endpoint_override is not None
            else (routing_decision.selected.endpoint_url if routing_decision else None)
        )
        frontier_models = (
            [c.model_id for c in routing_decision.pareto_frontier] if routing_decision else []
        )
        overhead_ms = routing_decision.router_overhead_ms if routing_decision else 0.0
        utility_score = routing_decision.utility_score if routing_decision else 0.0

        now_iso = datetime.now(UTC).isoformat()
        cloudevent_stub = self._build_cloudevent(
            trace_id=trace_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            status=status,
            selected_model=selected_model,
            selected_endpoint=selected_endpoint,
            pareto_frontier_models=frontier_models,
            router_overhead_ms=overhead_ms,
            degraded_fallback_used=degraded_fallback_used,
            dlp_summary=dlp_summary,
            audit_checksum="0" * 64,
            error_code=error_envelope["code"] if error_envelope else None,
        )

        stored_response: dict[str, Any] = {
            "trace_id": trace_id,
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "correlation_id": correlation_id,
            "status": status,
            "contract": CONTRACT_ID,
            "routing": {
                "selected_model": selected_model,
                "selected_endpoint": selected_endpoint,
                "pareto_frontier_models": frontier_models,
                "router_overhead_ms": overhead_ms,
                "utility_score": utility_score,
            },
            "dlp": dlp_summary,
            "openai_response": openai_response,
            "error": error_envelope,
            "cloudevent": cloudevent_stub,
            "idempotent_replay": False,
        }

        storage_envelope = {
            "request_fingerprint": fingerprint,
            "response": stored_response,
        }
        payload_json = json.dumps(storage_envelope, sort_keys=True, separators=(",", ":"))
        audit_checksum = compute_audit_checksum(
            trace_id=trace_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
        )

        record = RoutingTraceRecord(
            id=trace_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._repository.insert_trace(record)

        if self._flags.enable_otel_spans:
            self._otel.emit(
                trace_id=trace_id,
                name="r38.ai.route_chat_completion",
                start_time_ns=span_start_ns,
                end_time_ns=time.perf_counter_ns(),
                status="OK" if status in {"COMPLETED", "DEGRADED_FALLBACK"} else "ERROR",
                attributes={
                    "tenant_id": tenant_id,
                    "status": status,
                    "selected_model": selected_model or "none",
                    "router_overhead_ms": overhead_ms,
                    "dlp.action": str(dlp_summary["action_taken"]),
                    "dlp.findings_count": int(dlp_summary["findings_count"]),
                    "degraded_fallback_used": degraded_fallback_used,
                },
            )

        response_payload = self._hydrate_response_from_record(record, storage_envelope)
        return http_status, response_payload

    def get_trace(self, *, principal: AuthPrincipal, trace_id: str) -> tuple[int, dict[str, Any]]:
        """Retrieve a trace scoped strictly to the caller's tenant (IDOR -> 404)."""
        authz = self._authorizer.authorize(principal, Permission.TRACE_READ)
        if not authz.allowed:
            return 403, {
                "error": {
                    "code": "RBAC_FORBIDDEN",
                    "reason": authz.reason,
                }
            }
        record = self._repository.get_by_id(principal.tenant_id, trace_id)
        if record is None:
            return 404, {
                "error": {
                    "code": "TRACE_NOT_FOUND",
                    "reason": f"Trace {trace_id!r} not found for tenant",
                }
            }
        stored = json.loads(record.payload_json)
        return 200, {
            "trace_id": record.id,
            "tenant_id": record.tenant_id,
            "idempotency_key": record.idempotency_key,
            "status": record.status,
            "audit_checksum": record.audit_checksum,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "authz_cached": authz.cached,
            "response": self._hydrate_response_from_record(record, stored),
        }


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Streaming Handlers
# ---------------------------------------------------------------------------


def _principal_from_request(request: web.Request) -> AuthPrincipal:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "").strip()
    raw_roles = request.headers.get("X-Roles", "")
    roles = frozenset(r.strip() for r in raw_roles.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return AuthPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _parse_candidates(raw_candidates: Any) -> tuple[ModelCandidate, ...] | None:
    if raw_candidates is None:
        return None
    if not isinstance(raw_candidates, list):
        raise ValueError("candidates must be a list")
    parsed: list[ModelCandidate] = []
    for item in raw_candidates:
        if not isinstance(item, Mapping):
            raise ValueError("each candidate must be an object")
        parsed.append(
            ModelCandidate(
                model_id=str(item["model_id"]),
                provider=str(item.get("provider", "r38")),
                endpoint_url=str(item["endpoint_url"]),
                cost_per_1k_tokens=float(item["cost_per_1k_tokens"]),
                p95_latency_ms=float(item["p95_latency_ms"]),
                quality_score=float(item["quality_score"]),
                max_tokens=int(item.get("max_tokens", 8192)),
                supports_streaming=bool(item.get("supports_streaming", True)),
            )
        )
    return tuple(parsed)


def _parse_preferences(raw_prefs: Any, stream: bool) -> RoutingPreferences:
    if not isinstance(raw_prefs, Mapping):
        return RoutingPreferences(require_streaming=stream)
    return RoutingPreferences(
        cost_weight=float(raw_prefs.get("cost_weight", 0.34)),
        latency_weight=float(raw_prefs.get("latency_weight", 0.33)),
        quality_weight=float(raw_prefs.get("quality_weight", 0.33)),
        max_cost_per_1k_tokens=(
            float(raw_prefs["max_cost_per_1k_tokens"])
            if raw_prefs.get("max_cost_per_1k_tokens") is not None
            else None
        ),
        max_p95_latency_ms=(
            float(raw_prefs["max_p95_latency_ms"])
            if raw_prefs.get("max_p95_latency_ms") is not None
            else None
        ),
        min_quality_score=(
            float(raw_prefs["min_quality_score"])
            if raw_prefs.get("min_quality_score") is not None
            else None
        ),
        require_streaming=bool(raw_prefs.get("require_streaming", stream)),
    )


def register_routes(app: web.Application, adapter: R38UnifiedAIRouterAdapter) -> None:
    """Register R13-F10 aiohttp REST & SSE routes on an aiohttp web.Application."""

    async def handle_route_request(request: web.Request) -> web.StreamResponse:
        principal = _principal_from_request(request)
        if not principal.tenant_id:
            return web.json_response(
                {"error": {"code": "MISSING_TENANT_ID", "reason": "X-Tenant-Id header is required"}},
                status=400,
            )

        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())

        try:
            body = await request.json()
        except Exception:
            return web.json_response(
                {"error": {"code": "INVALID_JSON", "reason": "Request body must be valid JSON"}},
                status=400,
            )
        if not isinstance(body, Mapping):
            return web.json_response(
                {"error": {"code": "INVALID_JSON", "reason": "Request body must be a JSON object"}},
                status=400,
            )

        messages = body.get("messages")
        if not isinstance(messages, list):
            return web.json_response(
                {"error": {"code": "INVALID_REQUEST", "reason": "messages must be a list"}},
                status=400,
            )

        stream = bool(body.get("stream", False))
        try:
            parsed_candidates = _parse_candidates(body.get("candidates"))
            parsed_prefs = _parse_preferences(body.get("routing_preferences"), stream)
            raw_policy = body.get("dlp_policy")
            policy_override = DLPPolicy(str(raw_policy).upper()) if raw_policy is not None else None
        except (KeyError, TypeError, ValueError) as exc:
            return web.json_response(
                {"error": {"code": "INVALID_REQUEST", "reason": str(exc)}},
                status=400,
            )

        upstream_override = body.get("upstream_base_url")
        if upstream_override is not None and not isinstance(upstream_override, str):
            return web.json_response(
                {"error": {"code": "INVALID_REQUEST", "reason": "upstream_base_url must be a string"}},
                status=400,
            )

        http_status, payload = await adapter.route_chat_completion(
            principal=principal,
            idempotency_key=idempotency_key,
            messages=messages,
            correlation_id=correlation_id,
            preferences=parsed_prefs,
            candidates=parsed_candidates,
            dlp_policy_override=policy_override,
            upstream_base_url_override=upstream_override,
            stream=stream,
            temperature=body.get("temperature"),
            max_tokens=body.get("max_tokens"),
        )

        if not stream or http_status not in {200, 201} or not adapter.feature_flags.enable_sse_streaming:
            return web.json_response(payload, status=http_status)

        # OpenAI-compatible SSE streaming response.
        sse_response = web.StreamResponse(
            status=http_status,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "X-Correlation-Id": correlation_id,
                "X-Trace-Id": str(payload["trace_id"]),
            },
        )
        await sse_response.prepare(request)

        openai_resp = payload.get("openai_response") or {}
        choices = openai_resp.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], Mapping):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content", ""))

        chunk_id = str(openai_resp.get("id", f"chatcmpl-{payload['trace_id'][:12]}"))
        model_name = str(openai_resp.get("model", payload["routing"]["selected_model"] or "unknown"))
        created_ts = int(openai_resp.get("created", int(datetime.now(UTC).timestamp())))

        tokens = content.split(" ") if content else [""]
        for idx, tok in enumerate(tokens):
            piece = tok if idx == 0 else f" {tok}"
            chunk_obj = {
                "id": chunk_id,
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": model_name,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": piece} if idx == 0 else {"content": piece},
                        "finish_reason": None,
                    }
                ],
            }
            await sse_response.write(f"data: {json.dumps(chunk_obj, separators=(',', ':'))}\n\n".encode("utf-8"))

        final_chunk = {
            "id": chunk_id,
            "object": "chat.completion.chunk",
            "created": created_ts,
            "model": model_name,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "trace_id": payload["trace_id"],
            "dlp": payload["dlp"],
            "error": payload["error"],
        }
        await sse_response.write(f"data: {json.dumps(final_chunk, separators=(',', ':'))}\n\n".encode("utf-8"))
        await sse_response.write(b"data: [DONE]\n\n")
        await sse_response.write_eof()
        return sse_response

    async def handle_get_trace(request: web.Request) -> web.Response:
        principal = _principal_from_request(request)
        if not principal.tenant_id:
            return web.json_response(
                {"error": {"code": "MISSING_TENANT_ID", "reason": "X-Tenant-Id header is required"}},
                status=400,
            )
        trace_id = request.match_info["trace_id"]
        status_code, body = adapter.get_trace(principal=principal, trace_id=trace_id)
        return web.json_response(body, status=status_code)

    async def handle_health(_request: web.Request) -> web.Response:
        flags = adapter.feature_flags
        return web.json_response(
            {
                "status": "ok",
                "contract": CONTRACT_ID,
                "owner": CONTRACT_OWNER,
                "ownership_group": OWNERSHIP_GROUP,
                "circuit_state": adapter.circuit_breaker.state.value,
                "otel_buffered_spans": len(adapter.otel_emitter),
                "feature_flags": {
                    "enable_pareto_routing": flags.enable_pareto_routing,
                    "enable_dlp_pre_dispatch": flags.enable_dlp_pre_dispatch,
                    "enable_dlp_post_response": flags.enable_dlp_post_response,
                    "enable_sse_streaming": flags.enable_sse_streaming,
                    "enable_local_fallback": flags.enable_local_fallback,
                    "enable_otel_spans": flags.enable_otel_spans,
                },
            }
        )

    async def _on_cleanup(_app: web.Application) -> None:
        await adapter.close()

    app.router.add_post(ENDPOINT_PATH, handle_route_request)
    app.router.add_get(f"{ENDPOINT_PATH}/traces/{{trace_id}}", handle_get_trace)
    app.router.add_get(f"{ENDPOINT_PATH}/health", handle_health)
    app.on_cleanup.append(_on_cleanup)


def create_web_app(adapter: R38UnifiedAIRouterAdapter) -> web.Application:
    """Create a standalone aiohttp web.Application wired to the R38 adapter."""
    app = web.Application()
    register_routes(app, adapter)
    return app
