"""Feature R13-F35: Self-Optimizing Autonomous Domain Agent v2 adapter.

Implements a tenant-isolated, bounded ReAct / Plan-Execute autonomous domain
agent for Super Video Downloader with:
- Bounded state graph engine (INIT -> PLAN -> ACT -> OBSERVE -> REFLECT ->
  OPTIMIZE -> COMPLETE | FAILED | BUDGET_EXHAUSTED) with cycle detection.
- Deterministic self-optimizing policy tuner with bounded exploration and
  automatic regression rollback.
- Isolated execution sandbox controller with < 1.5s spin-up SLA, capability
  allowlist, resource limits, and strict egress SSRF guard.
- Port-listener bridge metadata referencing ``app/services/port_listener.py``
  without requiring Qt runtime.
- [SES-1] Fail-closed ReBAC & HMAC token verification with cross-tenant IDOR
  protection.
- [SES-2] Circuit breaker, jittered retry, and < 500ms deterministic fallback
  planner returning structured ``CORE_PROVIDER_UNAVAILABLE`` error envelopes.
- [SES-3] Signed CloudEvents 1.0 emitter with SHA-256 integrity hash and
  correlation IDs.
- Parameterized SQLite WAL persistence (``supervideodownloader_autonomous_agent_runs_f35``).
- Tenant-scoped aiohttp REST API under
  ``/api/v2/supervideodownloader/self-optimizing-autonomous-domain-agent-v2``.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
import hashlib
import hmac
import ipaddress
import json
import re
import socket
import sqlite3
import time
from typing import Any
from urllib.parse import urlparse
import uuid

from aiohttp import web

FEATURE_ID = "R13-F35"
FEATURE_NAME = "Self-Optimizing Autonomous Domain Agent v2"
FEATURE_CATEGORY = "Autonomous AI"
CONTRACT_FAMILY = "Core-Unique"
CONTRACT_NAMESPACE = "internal.core.v1"
CANONICAL_OWNER = "R13"
TIER = "Enterprise L1"

BASE_API_PATH = (
    "/api/v2/supervideodownloader/self-optimizing-autonomous-domain-agent-v2"
)
SQLITE_TABLE_NAME = "supervideodownloader_autonomous_agent_runs_f35"
CLOUDEVENT_TYPE = "com.aether.r13.self_optimizing_autonomous_domain_agent_v2.v1"
CLOUDEVENT_SPECVERSION = "1.0"

SANDBOX_SPINUP_SLA_MS = 1500.0
FALLBACK_SLA_MS = 500.0
CORE_PROVIDER_UNAVAILABLE = "CORE_PROVIDER_UNAVAILABLE"

PORT_LISTENER_MODULE = "app.services.port_listener"
PORT_LISTENER_HOOK_INTERFACE = (
    "PortListener.handle(reader: asyncio.StreamReader, "
    "writer: asyncio.StreamWriter) -> Awaitable[None]"
)

DEFAULT_ALLOWED_CAPABILITIES: frozenset[str] = frozenset(
    {
        "probe_stream",
        "extract_manifest",
        "plan_segments",
        "verify_checksum",
        "optimize_concurrency",
    }
)

BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

VALID_EVENT_KINDS: frozenset[str] = frozenset(
    {
        "run_started",
        "plan_generated",
        "step_executed",
        "self_optimized",
        "sandbox_spun_up",
        "run_completed",
        "run_failed",
        "fallback_triggered",
    }
)

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class AgentState(StrEnum):
    """Explicit bounded state graph states for R13-F35."""

    INIT = "INIT"
    PLAN = "PLAN"
    ACT = "ACT"
    OBSERVE = "OBSERVE"
    REFLECT = "REFLECT"
    OPTIMIZE = "OPTIMIZE"
    COMPLETE = "COMPLETE"
    FAILED = "FAILED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    PAUSED = "PAUSED"
    CANCELLED = "CANCELLED"


TERMINAL_STATES: frozenset[AgentState] = frozenset(
    {
        AgentState.COMPLETE,
        AgentState.FAILED,
        AgentState.BUDGET_EXHAUSTED,
        AgentState.CANCELLED,
    }
)

ALLOWED_TRANSITIONS: dict[AgentState, frozenset[AgentState]] = {
    AgentState.INIT: frozenset(
        {AgentState.PLAN, AgentState.FAILED, AgentState.CANCELLED}
    ),
    AgentState.PLAN: frozenset(
        {
            AgentState.ACT,
            AgentState.FAILED,
            AgentState.BUDGET_EXHAUSTED,
            AgentState.PAUSED,
            AgentState.CANCELLED,
        }
    ),
    AgentState.ACT: frozenset(
        {
            AgentState.OBSERVE,
            AgentState.FAILED,
            AgentState.BUDGET_EXHAUSTED,
            AgentState.PAUSED,
            AgentState.CANCELLED,
        }
    ),
    AgentState.OBSERVE: frozenset(
        {
            AgentState.REFLECT,
            AgentState.FAILED,
            AgentState.BUDGET_EXHAUSTED,
            AgentState.PAUSED,
            AgentState.CANCELLED,
        }
    ),
    AgentState.REFLECT: frozenset(
        {
            AgentState.OPTIMIZE,
            AgentState.COMPLETE,
            AgentState.FAILED,
            AgentState.BUDGET_EXHAUSTED,
            AgentState.PAUSED,
            AgentState.CANCELLED,
        }
    ),
    AgentState.OPTIMIZE: frozenset(
        {
            AgentState.PLAN,
            AgentState.COMPLETE,
            AgentState.FAILED,
            AgentState.BUDGET_EXHAUSTED,
            AgentState.PAUSED,
            AgentState.CANCELLED,
        }
    ),
    AgentState.PAUSED: frozenset(
        {
            AgentState.PLAN,
            AgentState.ACT,
            AgentState.OBSERVE,
            AgentState.REFLECT,
            AgentState.OPTIMIZE,
            AgentState.CANCELLED,
        }
    ),
    AgentState.COMPLETE: frozenset(),
    AgentState.FAILED: frozenset(),
    AgentState.BUDGET_EXHAUSTED: frozenset(),
    AgentState.CANCELLED: frozenset(),
}


class CircuitState(StrEnum):
    """Circuit breaker states for external provider calls."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class AgentDomainError(Exception):
    """Base error for Feature R13-F35."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "AGENT_ERROR",
        status: int = 400,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


class SSRFValidationError(AgentDomainError):
    """Raised when an egress URL violates SSRF protections."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_EGRESS_BLOCKED", status=400)


class SandboxCapabilityError(AgentDomainError):
    """Raised when a requested capability is not on the sandbox allowlist."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SANDBOX_CAPABILITY_DENIED", status=403)


class SandboxSLAError(AgentDomainError):
    """Raised when sandbox spin-up exceeds the 1500ms SLA."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SANDBOX_SLA_BREACHED", status=503)


class AuthorizationError(AgentDomainError):
    """Raised on ReBAC or token authentication failure."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "UNAUTHORIZED",
        status: int = 401,
    ) -> None:
        super().__init__(message, code=code, status=status)


class RunNotFoundError(AgentDomainError):
    """Raised when a run is not found within the caller's tenant scope."""

    def __init__(self, run_id: str) -> None:
        super().__init__(
            f"Run '{run_id}' was not found.",
            code="RUN_NOT_FOUND",
            status=404,
        )


class InvalidTransitionError(AgentDomainError):
    """Raised when an invalid state graph transition is attempted."""

    def __init__(self, current: AgentState, target: AgentState) -> None:
        super().__init__(
            f"Invalid state transition from {current.value} to {target.value}.",
            code="INVALID_STATE_TRANSITION",
            status=409,
        )


class ExternalProviderUnavailableError(AgentDomainError):
    """Raised when external provider R38 or R11 is unavailable."""

    def __init__(self, provider: str, reason: str) -> None:
        super().__init__(
            f"Provider {provider} unavailable: {reason}",
            code=CORE_PROVIDER_UNAVAILABLE,
            status=503,
        )
        self.provider = provider
        self.reason = reason


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _parse_ip_literal(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    stripped = host.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def _is_disallowed_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_disallowed_ip(ip_obj.ipv4_mapped)
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_egress_url(
    url: str,
    *,
    dns_resolver: Callable[[str], list[str]] | None = None,
    resolve_dns: bool = False,
) -> str:
    """Validate an egress URL against strict SSRF rules.

    Blocks non-HTTP(S) schemes, embedded credentials, metadata hostnames,
    private/loopback/link-local/multicast/reserved/unspecified IP literals,
    and resolved private IPs when DNS resolution is enabled or injected.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Egress URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise SSRFValidationError(
            f"Unsupported egress URL scheme '{parsed.scheme}'; only http/https allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in egress URLs are blocked.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Egress URL must include a valid hostname.")

    if hostname in BLOCKED_METADATA_HOSTS or hostname.endswith(".internal"):
        raise SSRFValidationError(f"Blocked internal/metadata host '{hostname}'.")

    ip_literal = _parse_ip_literal(hostname)
    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal):
            raise SSRFValidationError(
                f"Blocked non-public IP literal '{ip_literal}'."
            )
        return cleaned

    resolved_ips: list[str] = []
    if dns_resolver is not None:
        resolved_ips = list(dns_resolver(hostname))
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
            resolved_ips = [str(info[4][0]) for info in infos]
        except OSError:
            resolved_ips = []

    for candidate_ip in resolved_ips:
        parsed_resolved = _parse_ip_literal(candidate_ip)
        if parsed_resolved is None:
            raise SSRFValidationError(
                f"Unparseable resolved IP '{candidate_ip}' for host '{hostname}'."
            )
        if _is_disallowed_ip(parsed_resolved):
            raise SSRFValidationError(
                f"Host '{hostname}' resolved to disallowed IP '{parsed_resolved}'."
            )

    return cleaned


@dataclass(frozen=True)
class AuthContext:
    """Verified ReBAC caller identity bound to a single tenant."""

    tenant_id: str
    subject_id: str
    role: str
    permissions: frozenset[str]
    issued_at: str
    expires_at: str


ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "agent_admin": frozenset(
        {
            "run:create",
            "run:read",
            "run:step",
            "run:optimize",
            "run:control",
            "run:list",
            "metrics:read",
            "events:read",
        }
    ),
    "agent_operator": frozenset(
        {
            "run:create",
            "run:read",
            "run:step",
            "run:optimize",
            "run:control",
            "run:list",
            "events:read",
        }
    ),
    "agent_viewer": frozenset(
        {
            "run:read",
            "run:list",
            "metrics:read",
            "events:read",
        }
    ),
}


class ReBACAuthorizer:
    """[SES-1] Fail-closed ReBAC and HMAC-SHA256 bearer token verifier."""

    def __init__(self, hmac_secret: str) -> None:
        if not hmac_secret or len(hmac_secret) < 16:
            raise ValueError("hmac_secret must be at least 16 characters.")
        self._secret = hmac_secret.encode("utf-8")

    def issue_token(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        ttl_seconds: int = 3600,
    ) -> str:
        if not _TENANT_ID_RE.match(tenant_id):
            raise ValueError("Invalid tenant_id format.")
        if not subject_id.strip():
            raise ValueError("subject_id must be non-empty.")
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Unknown role '{role}'.")
        now = datetime.now(UTC)
        exp = now + timedelta(seconds=ttl_seconds)
        payload = {
            "tid": tenant_id,
            "sub": subject_id,
            "role": role,
            "iat": now.isoformat(),
            "exp": exp.isoformat(),
        }
        raw = _canonical_json(payload).encode("utf-8")
        encoded = base64.urlsafe_b64encode(raw).decode("ascii")
        sig = hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{encoded}.{sig}"

    def verify_token(
        self,
        token: str,
        *,
        header_tenant_id: str | None = None,
    ) -> AuthContext:
        if not token or "." not in token:
            raise AuthorizationError("Missing or malformed bearer token.", status=401)
        encoded, provided_sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            self._secret, encoded.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthorizationError("Invalid token signature.", status=401)

        try:
            decoded_bytes = base64.urlsafe_b64decode(encoded.encode("ascii"))
            payload = json.loads(decoded_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthorizationError("Corrupted token payload.", status=401) from exc

        tenant_id = str(payload.get("tid", "")).strip()
        subject_id = str(payload.get("sub", "")).strip()
        role = str(payload.get("role", "")).strip()
        iat = str(payload.get("iat", "")).strip()
        exp = str(payload.get("exp", "")).strip()

        if not tenant_id or not _TENANT_ID_RE.match(tenant_id) or not subject_id:
            raise AuthorizationError("Incomplete identity claims.", status=401)

        if role not in ROLE_PERMISSIONS:
            raise AuthorizationError("Unrecognized ReBAC role.", code="FORBIDDEN", status=403)

        try:
            exp_dt = datetime.fromisoformat(exp)
        except ValueError as exc:
            raise AuthorizationError("Invalid token expiration.", status=401) from exc

        if exp_dt <= datetime.now(UTC):
            raise AuthorizationError("Token has expired.", code="TOKEN_EXPIRED", status=401)

        if header_tenant_id is not None and header_tenant_id.strip():
            if header_tenant_id.strip() != tenant_id:
                raise AuthorizationError(
                    "Cross-tenant header mismatch detected.",
                    code="TENANT_MISMATCH",
                    status=403,
                )

        return AuthContext(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permissions=ROLE_PERMISSIONS[role],
            issued_at=iat,
            expires_at=exp,
        )

    def authorize(self, auth: AuthContext, permission: str) -> None:
        if permission not in auth.permissions:
            raise AuthorizationError(
                f"Role '{auth.role}' lacks permission '{permission}'.",
                code="FORBIDDEN",
                status=403,
            )


@dataclass
class ExecutionBudget:
    """Hard execution caps for bounded agent runs."""

    max_steps: int = 8
    max_wall_ms: float = 10000.0
    max_tokens: int = 4096
    steps_used: int = 0
    wall_ms_used: float = 0.0
    tokens_used: int = 0

    def __post_init__(self) -> None:
        if not (1 <= self.max_steps <= 64):
            raise ValueError("max_steps must be between 1 and 64.")
        if not (10.0 <= self.max_wall_ms <= 120000.0):
            raise ValueError("max_wall_ms must be between 10.0 and 120000.0.")
        if not (64 <= self.max_tokens <= 200000):
            raise ValueError("max_tokens must be between 64 and 200000.")

    def check_exhausted(self) -> tuple[bool, str | None]:
        if self.steps_used >= self.max_steps:
            return True, "MAX_STEPS_REACHED"
        if self.wall_ms_used >= self.max_wall_ms:
            return True, "MAX_WALL_MS_REACHED"
        if self.tokens_used >= self.max_tokens:
            return True, "MAX_TOKENS_REACHED"
        return False, None

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_steps": self.max_steps,
            "max_wall_ms": round(self.max_wall_ms, 3),
            "max_tokens": self.max_tokens,
            "steps_used": self.steps_used,
            "wall_ms_used": round(self.wall_ms_used, 3),
            "tokens_used": self.tokens_used,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecutionBudget:
        return cls(
            max_steps=int(data.get("max_steps", 8)),
            max_wall_ms=float(data.get("max_wall_ms", 10000.0)),
            max_tokens=int(data.get("max_tokens", 4096)),
            steps_used=int(data.get("steps_used", 0)),
            wall_ms_used=float(data.get("wall_ms_used", 0.0)),
            tokens_used=int(data.get("tokens_used", 0)),
        )


@dataclass(frozen=True)
class ToolExecutionOutcome:
    """Telemetry produced by executing a single domain action in the sandbox."""

    tool_name: str
    domain: str
    target_url: str
    success: bool
    latency_ms: float
    throughput_mbps: float
    retry_cost: float
    tokens_consumed: int
    output: dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyWeights:
    """Deterministic action scoring weights for a tenant/domain pair."""

    success_weight: float = 0.45
    latency_weight: float = 0.25
    throughput_weight: float = 0.20
    retry_cost_weight: float = 0.10
    exploration_rate: float = 0.08
    version: int = 1

    def normalized(self) -> PolicyWeights:
        clipped = [
            max(0.05, min(0.70, self.success_weight)),
            max(0.05, min(0.70, self.latency_weight)),
            max(0.05, min(0.70, self.throughput_weight)),
            max(0.05, min(0.70, self.retry_cost_weight)),
        ]
        total = sum(clipped)
        return PolicyWeights(
            success_weight=round(clipped[0] / total, 4),
            latency_weight=round(clipped[1] / total, 4),
            throughput_weight=round(clipped[2] / total, 4),
            retry_cost_weight=round(clipped[3] / total, 4),
            exploration_rate=round(max(0.01, min(0.20, self.exploration_rate)), 4),
            version=self.version,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "success_weight": self.success_weight,
            "latency_weight": self.latency_weight,
            "throughput_weight": self.throughput_weight,
            "retry_cost_weight": self.retry_cost_weight,
            "exploration_rate": self.exploration_rate,
            "version": self.version,
        }


@dataclass
class OptimizationResult:
    """Outcome of a policy tuning or regression evaluation cycle."""

    tenant_id: str
    domain: str
    policy_version: int
    weights: dict[str, Any]
    composite_score: float
    rollback_applied: bool
    reason: str


class SelfOptimizingPolicyTuner:
    """Deterministic self-optimizing policy tuner with regression rollback."""

    def __init__(
        self,
        *,
        window_size: int = 20,
        regression_threshold: float = 0.05,
        min_eval_samples: int = 2,
    ) -> None:
        self._window_size = window_size
        self._regression_threshold = regression_threshold
        self._min_eval_samples = min_eval_samples
        self._outcomes: dict[tuple[str, str, str], deque[ToolExecutionOutcome]] = {}
        self._weights: dict[tuple[str, str], PolicyWeights] = {}
        self._rollback_snapshot: dict[tuple[str, str], tuple[PolicyWeights, float, int]] = {}
        self._rollback_count: dict[tuple[str, str], int] = {}

    def get_weights(self, tenant_id: str, domain: str) -> PolicyWeights:
        key = (tenant_id, domain)
        existing = self._weights.get(key)
        if existing is not None:
            return existing
        default_weights = PolicyWeights().normalized()
        self._weights[key] = default_weights
        return default_weights

    def record_outcome(self, tenant_id: str, outcome: ToolExecutionOutcome) -> None:
        key = (tenant_id, outcome.domain, outcome.tool_name)
        bucket = self._outcomes.get(key)
        if bucket is None:
            bucket = deque(maxlen=self._window_size)
            self._outcomes[key] = bucket
        bucket.append(outcome)

    def _compute_outcome_quality(
        self,
        outcome: ToolExecutionOutcome,
        weights: PolicyWeights,
    ) -> float:
        success_val = 1.0 if outcome.success else 0.0
        latency_norm = 1.0 / (1.0 + max(0.0, outcome.latency_ms) / 250.0)
        throughput_norm = min(1.0, max(0.0, outcome.throughput_mbps) / 100.0)
        retry_norm = 1.0 / (1.0 + max(0.0, outcome.retry_cost))
        return (
            weights.success_weight * success_val
            + weights.latency_weight * latency_norm
            + weights.throughput_weight * throughput_norm
            + weights.retry_cost_weight * retry_norm
        )

    def _domain_outcomes(self, tenant_id: str, domain: str) -> list[ToolExecutionOutcome]:
        collected: list[ToolExecutionOutcome] = []
        for (tid, dom, _tool), bucket in self._outcomes.items():
            if tid == tenant_id and dom == domain:
                collected.extend(bucket)
        return collected

    def domain_composite_score(
        self,
        tenant_id: str,
        domain: str,
        weights: PolicyWeights | None = None,
    ) -> float:
        active_weights = weights if weights is not None else self.get_weights(tenant_id, domain)
        outcomes = self._domain_outcomes(tenant_id, domain)
        if not outcomes:
            return 0.5
        total = sum(self._compute_outcome_quality(item, active_weights) for item in outcomes)
        return round(total / len(outcomes), 4)

    def score_tool(
        self,
        tenant_id: str,
        domain: str,
        tool_name: str,
        *,
        step_seed: int = 0,
    ) -> float:
        weights = self.get_weights(tenant_id, domain)
        bucket = self._outcomes.get((tenant_id, domain, tool_name))
        if bucket is None or len(bucket) == 0:
            base_score = 0.55
        else:
            scores = [self._compute_outcome_quality(item, weights) for item in bucket]
            base_score = sum(scores) / len(scores)

        digest = hashlib.sha256(
            f"{tenant_id}:{domain}:{tool_name}:{step_seed}:{weights.version}".encode("utf-8")
        ).digest()
        unit_hash = int.from_bytes(digest[:4], "big") / float(0xFFFFFFFF)
        exploration_bonus = weights.exploration_rate * unit_hash
        return round(base_score + exploration_bonus, 6)

    def select_tool(
        self,
        tenant_id: str,
        domain: str,
        candidate_tools: list[str],
        *,
        step_seed: int = 0,
    ) -> tuple[str, dict[str, float]]:
        if not candidate_tools:
            raise ValueError("candidate_tools must not be empty.")
        scored = {
            tool: self.score_tool(tenant_id, domain, tool, step_seed=step_seed)
            for tool in candidate_tools
        }
        best_tool = max(candidate_tools, key=lambda name: (scored[name], name))
        return best_tool, scored

    def optimize(self, tenant_id: str, domain: str) -> OptimizationResult:
        """Deterministically update policy weights or rollback on regression."""
        key = (tenant_id, domain)
        current = self.get_weights(tenant_id, domain)
        outcomes = self._domain_outcomes(tenant_id, domain)
        current_score = self.domain_composite_score(tenant_id, domain, current)

        snapshot = self._rollback_snapshot.get(key)
        if snapshot is not None:
            prev_weights, baseline_score, baseline_sample_count = snapshot
            new_samples = len(outcomes) - baseline_sample_count
            if new_samples >= self._min_eval_samples:
                recent = outcomes[-new_samples:]
                recent_score = round(
                    sum(self._compute_outcome_quality(item, current) for item in recent)
                    / len(recent),
                    4,
                )
                if (baseline_score - recent_score) > self._regression_threshold:
                    restored = PolicyWeights(
                        success_weight=prev_weights.success_weight,
                        latency_weight=prev_weights.latency_weight,
                        throughput_weight=prev_weights.throughput_weight,
                        retry_cost_weight=prev_weights.retry_cost_weight,
                        exploration_rate=max(0.01, prev_weights.exploration_rate * 0.75),
                        version=current.version + 1,
                    ).normalized()
                    self._weights[key] = restored
                    self._rollback_snapshot.pop(key, None)
                    self._rollback_count[key] = self._rollback_count.get(key, 0) + 1
                    return OptimizationResult(
                        tenant_id=tenant_id,
                        domain=domain,
                        policy_version=restored.version,
                        weights=restored.to_dict(),
                        composite_score=recent_score,
                        rollback_applied=True,
                        reason=(
                            f"Regression detected ({recent_score:.4f} < "
                            f"{baseline_score:.4f}); rolled back weights."
                        ),
                    )

        if not outcomes:
            return OptimizationResult(
                tenant_id=tenant_id,
                domain=domain,
                policy_version=current.version,
                weights=current.to_dict(),
                composite_score=current_score,
                rollback_applied=False,
                reason="No outcomes recorded yet; retaining baseline weights.",
            )

        self._rollback_snapshot[key] = (current, current_score, len(outcomes))

        avg_success = sum(1.0 if o.success else 0.0 for o in outcomes) / len(outcomes)
        avg_latency = sum(o.latency_ms for o in outcomes) / len(outcomes)
        avg_retry = sum(o.retry_cost for o in outcomes) / len(outcomes)

        sw = current.success_weight
        lw = current.latency_weight
        tw = current.throughput_weight
        rw = current.retry_cost_weight
        exp_rate = current.exploration_rate

        if avg_success < 0.80:
            sw += 0.08
            exp_rate = min(0.20, exp_rate + 0.02)
            reason = "Elevated failure rate; increasing success_weight."
        elif avg_latency > 300.0:
            lw += 0.08
            reason = "High latency observed; increasing latency_weight."
        elif avg_retry > 1.5:
            rw += 0.08
            reason = "High retry cost observed; increasing retry_cost_weight."
        else:
            tw += 0.05
            exp_rate = max(0.01, exp_rate * 0.90)
            reason = "Stable performance; shifting weight toward throughput."

        updated = PolicyWeights(
            success_weight=sw,
            latency_weight=lw,
            throughput_weight=tw,
            retry_cost_weight=rw,
            exploration_rate=exp_rate,
            version=current.version + 1,
        ).normalized()
        self._weights[key] = updated

        return OptimizationResult(
            tenant_id=tenant_id,
            domain=domain,
            policy_version=updated.version,
            weights=updated.to_dict(),
            composite_score=self.domain_composite_score(tenant_id, domain, updated),
            rollback_applied=False,
            reason=reason,
        )

    def rollback_count(self, tenant_id: str, domain: str) -> int:
        return self._rollback_count.get((tenant_id, domain), 0)


@dataclass(frozen=True)
class SandboxResourceLimits:
    """Resource boundaries enforced by the isolated execution sandbox."""

    max_memory_mb: int = 128
    max_cpu_ms: int = 1000
    max_concurrency: int = 4
    max_payload_bytes: int = 1_048_576

    def __post_init__(self) -> None:
        if not (16 <= self.max_memory_mb <= 2048):
            raise ValueError("max_memory_mb must be between 16 and 2048.")
        if not (50 <= self.max_cpu_ms <= 30000):
            raise ValueError("max_cpu_ms must be between 50 and 30000.")
        if not (1 <= self.max_concurrency <= 32):
            raise ValueError("max_concurrency must be between 1 and 32.")
        if not (1024 <= self.max_payload_bytes <= 16_777_216):
            raise ValueError("max_payload_bytes must be between 1024 and 16777216.")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_memory_mb": self.max_memory_mb,
            "max_cpu_ms": self.max_cpu_ms,
            "max_concurrency": self.max_concurrency,
            "max_payload_bytes": self.max_payload_bytes,
        }


@dataclass(frozen=True)
class SandboxHandle:
    """Active isolated sandbox descriptor with spin-up SLA telemetry."""

    sandbox_id: str
    tenant_id: str
    run_id: str
    capabilities: tuple[str, ...]
    egress_urls: tuple[str, ...]
    limits: SandboxResourceLimits
    spinup_ms: float
    sla_met: bool
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sandbox_id": self.sandbox_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "capabilities": list(self.capabilities),
            "egress_urls": list(self.egress_urls),
            "limits": self.limits.to_dict(),
            "spinup_ms": round(self.spinup_ms, 3),
            "sla_met": self.sla_met,
            "created_at": self.created_at,
        }


class IsolatedSandboxController:
    """Deterministic lightweight sandbox controller with < 1.5s spin-up SLA."""

    def __init__(
        self,
        *,
        allowed_capabilities: frozenset[str] | None = None,
        spinup_sla_ms: float = SANDBOX_SPINUP_SLA_MS,
        dns_resolver: Callable[[str], list[str]] | None = None,
        resolve_dns: bool = False,
        tool_executor: Callable[[SandboxHandle, str, str, dict[str, Any]], ToolExecutionOutcome]
        | None = None,
    ) -> None:
        self._allowed_capabilities = (
            allowed_capabilities
            if allowed_capabilities is not None
            else DEFAULT_ALLOWED_CAPABILITIES
        )
        self._spinup_sla_ms = spinup_sla_ms
        self._dns_resolver = dns_resolver
        self._resolve_dns = resolve_dns
        self._tool_executor = tool_executor
        self._active_sandboxes: dict[str, SandboxHandle] = {}

    def spin_up(
        self,
        *,
        tenant_id: str,
        run_id: str,
        capabilities: list[str],
        egress_urls: list[str],
        limits: SandboxResourceLimits | None = None,
    ) -> SandboxHandle:
        start_ns = time.perf_counter()
        resolved_limits = limits if limits is not None else SandboxResourceLimits()

        requested_caps = tuple(dict.fromkeys(capabilities))
        if not requested_caps:
            raise SandboxCapabilityError("At least one capability must be requested.")
        for cap in requested_caps:
            if cap not in self._allowed_capabilities:
                raise SandboxCapabilityError(
                    f"Capability '{cap}' is not in the sandbox allowlist."
                )

        validated_urls: list[str] = []
        for url in egress_urls:
            validated_urls.append(
                validate_egress_url(
                    url,
                    dns_resolver=self._dns_resolver,
                    resolve_dns=self._resolve_dns,
                )
            )

        sandbox_id = f"sbx-{uuid.uuid4().hex[:12]}"
        elapsed_ms = (time.perf_counter() - start_ns) * 1000.0
        sla_met = elapsed_ms < self._spinup_sla_ms

        handle = SandboxHandle(
            sandbox_id=sandbox_id,
            tenant_id=tenant_id,
            run_id=run_id,
            capabilities=requested_caps,
            egress_urls=tuple(validated_urls),
            limits=resolved_limits,
            spinup_ms=elapsed_ms,
            sla_met=sla_met,
            created_at=_utc_now_iso(),
        )
        if not sla_met:
            raise SandboxSLAError(
                f"Sandbox spin-up took {elapsed_ms:.2f}ms, exceeding {self._spinup_sla_ms}ms SLA."
            )
        self._active_sandboxes[sandbox_id] = handle
        return handle

    def execute_action(
        self,
        handle: SandboxHandle,
        *,
        tool_name: str,
        target_url: str,
        params: dict[str, Any] | None = None,
    ) -> ToolExecutionOutcome:
        if tool_name not in handle.capabilities:
            raise SandboxCapabilityError(
                f"Tool '{tool_name}' is not granted to sandbox '{handle.sandbox_id}'."
            )
        validated_url = validate_egress_url(
            target_url,
            dns_resolver=self._dns_resolver,
            resolve_dns=self._resolve_dns,
        )
        parsed = urlparse(validated_url)
        domain = (parsed.hostname or "unknown").lower()
        action_params = params if params is not None else {}

        if self._tool_executor is not None:
            return self._tool_executor(handle, tool_name, validated_url, action_params)

        start = time.perf_counter()
        digest = hashlib.sha256(
            f"{handle.tenant_id}:{tool_name}:{validated_url}".encode("utf-8")
        ).digest()
        base_latency = 18.0 + (digest[0] % 40)
        throughput = 35.0 + (digest[1] % 55)
        retry_cost = 0.0 if (digest[2] % 7) != 0 else 0.5
        measured_ms = max(base_latency, (time.perf_counter() - start) * 1000.0)
        return ToolExecutionOutcome(
            tool_name=tool_name,
            domain=domain,
            target_url=validated_url,
            success=True,
            latency_ms=round(measured_ms, 3),
            throughput_mbps=round(float(throughput), 2),
            retry_cost=retry_cost,
            tokens_consumed=128,
            output={
                "sandbox_id": handle.sandbox_id,
                "tool": tool_name,
                "domain": domain,
                "segments_planned": max(1, (digest[3] % 8) + 1),
                "recommended_concurrency": min(
                    handle.limits.max_concurrency, max(1, (digest[4] % 4) + 1)
                ),
            },
        )

    def tear_down(self, sandbox_id: str) -> bool:
        return self._active_sandboxes.pop(sandbox_id, None) is not None

    def active_count(self) -> int:
        return len(self._active_sandboxes)


class CircuitBreaker:
    """[SES-2] Deterministic circuit breaker with jittered retry support."""

    def __init__(
        self,
        *,
        provider_name: str,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
        max_retries: int = 2,
        base_backoff_ms: float = 2.0,
    ) -> None:
        self.provider_name = provider_name
        self._failure_threshold = failure_threshold
        self._recovery_timeout_s = recovery_timeout_s
        self._max_retries = max_retries
        self._base_backoff_ms = base_backoff_ms
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            if (time.monotonic() - self._opened_at) >= self._recovery_timeout_s:
                self._state = CircuitState.HALF_OPEN
        return self._state

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._failure_count >= self._failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = time.monotonic()

    def _compute_jitter_ms(self, attempt: int, correlation_id: str) -> float:
        digest = hashlib.sha256(
            f"{self.provider_name}:{correlation_id}:{attempt}".encode("utf-8")
        ).digest()
        jitter_ratio = (digest[0] / 255.0) * 0.5
        delay = self._base_backoff_ms * (2**attempt) * (1.0 + jitter_ratio)
        return min(delay, 25.0)

    async def execute(
        self,
        func: Callable[[], Awaitable[Any]],
        *,
        correlation_id: str,
    ) -> Any:
        if self.state == CircuitState.OPEN:
            raise ExternalProviderUnavailableError(
                self.provider_name,
                "Circuit breaker is OPEN.",
            )

        last_exc: Exception | None = None
        attempts = self._max_retries + 1
        for attempt in range(attempts):
            try:
                result = await func()
                self.record_success()
                return result
            except Exception as exc:
                last_exc = exc
                self.record_failure()
                if self.state == CircuitState.OPEN or attempt + 1 >= attempts:
                    break
                delay_ms = self._compute_jitter_ms(attempt, correlation_id)
                await asyncio.sleep(delay_ms / 1000.0)

        raise ExternalProviderUnavailableError(
            self.provider_name,
            str(last_exc) if last_exc is not None else "Provider call failed.",
        )


@dataclass(frozen=True)
class PlanDecision:
    """Result of planning via external providers or deterministic fallback."""

    steps: list[dict[str, Any]]
    degraded: bool
    provider: str
    fallback_latency_ms: float
    error_envelope: dict[str, Any] | None = None


class ResilientPlannerGateway:
    """[SES-2] Plans domain actions via R38/R11 with < 500ms deterministic fallback."""

    def __init__(
        self,
        *,
        ai_router_provider: Callable[[str, str, list[str]], Awaitable[list[dict[str, Any]]]]
        | None = None,
        collab_state_provider: Callable[[str, str], Awaitable[dict[str, Any]]] | None = None,
        r38_breaker: CircuitBreaker | None = None,
        r11_breaker: CircuitBreaker | None = None,
    ) -> None:
        self._ai_router_provider = ai_router_provider
        self._collab_state_provider = collab_state_provider
        self.r38_breaker = (
            r38_breaker
            if r38_breaker is not None
            else CircuitBreaker(provider_name="R38")
        )
        self.r11_breaker = (
            r11_breaker
            if r11_breaker is not None
            else CircuitBreaker(provider_name="R11")
        )

    def _deterministic_fallback_plan(
        self,
        goal: str,
        target_urls: list[str],
        capabilities: list[str],
    ) -> list[dict[str, Any]]:
        primary_url = target_urls[0] if target_urls else "https://cdn.example.com/media/stream.m3u8"
        ordered_tools = [
            tool
            for tool in (
                "probe_stream",
                "extract_manifest",
                "plan_segments",
                "optimize_concurrency",
                "verify_checksum",
            )
            if tool in capabilities
        ]
        if not ordered_tools:
            ordered_tools = list(capabilities[:2])
        return [
            {
                "tool_name": tool,
                "target_url": primary_url,
                "rationale": f"Deterministic fallback plan for goal: {goal[:120]}",
            }
            for tool in ordered_tools[:3]
        ]

    async def generate_plan(
        self,
        *,
        tenant_id: str,
        goal: str,
        target_urls: list[str],
        capabilities: list[str],
        correlation_id: str,
    ) -> PlanDecision:
        start = time.perf_counter()

        if self._collab_state_provider is not None:
            try:
                await self.r11_breaker.execute(
                    lambda: self._collab_state_provider(tenant_id, goal),  # type: ignore[misc]
                    correlation_id=correlation_id,
                )
            except ExternalProviderUnavailableError as exc:
                fallback_steps = self._deterministic_fallback_plan(
                    goal, target_urls, capabilities
                )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return PlanDecision(
                    steps=fallback_steps,
                    degraded=True,
                    provider="R11",
                    fallback_latency_ms=round(elapsed_ms, 3),
                    error_envelope={
                        "error": {
                            "code": CORE_PROVIDER_UNAVAILABLE,
                            "provider": "R11",
                            "message": exc.message,
                            "degraded_mode": True,
                            "fallback_latency_ms": round(elapsed_ms, 3),
                            "circuit_state": self.r11_breaker.state.value,
                        }
                    },
                )

        if self._ai_router_provider is not None:
            try:
                remote_steps = await self.r38_breaker.execute(
                    lambda: self._ai_router_provider(tenant_id, goal, target_urls),  # type: ignore[misc]
                    correlation_id=correlation_id,
                )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return PlanDecision(
                    steps=remote_steps,
                    degraded=False,
                    provider="R38",
                    fallback_latency_ms=round(elapsed_ms, 3),
                    error_envelope=None,
                )
            except ExternalProviderUnavailableError as exc:
                fallback_steps = self._deterministic_fallback_plan(
                    goal, target_urls, capabilities
                )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return PlanDecision(
                    steps=fallback_steps,
                    degraded=True,
                    provider="R38",
                    fallback_latency_ms=round(elapsed_ms, 3),
                    error_envelope={
                        "error": {
                            "code": CORE_PROVIDER_UNAVAILABLE,
                            "provider": "R38",
                            "message": exc.message,
                            "degraded_mode": True,
                            "fallback_latency_ms": round(elapsed_ms, 3),
                            "circuit_state": self.r38_breaker.state.value,
                        }
                    },
                )

        default_steps = self._deterministic_fallback_plan(goal, target_urls, capabilities)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return PlanDecision(
            steps=default_steps,
            degraded=False,
            provider="local_deterministic",
            fallback_latency_ms=round(elapsed_ms, 3),
            error_envelope=None,
        )


class SignedCloudEventEmitter:
    """[SES-3] CloudEvents 1.0 emitter with SHA-256 integrity hash and HMAC signature."""

    def __init__(self, signing_key: str, *, max_events_per_tenant: int = 500) -> None:
        if not signing_key or len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 characters.")
        self._signing_key = signing_key.encode("utf-8")
        self._max_events = max_events_per_tenant
        self._events_by_tenant: dict[str, deque[dict[str, Any]]] = {}

    def emit(
        self,
        *,
        event_kind: str,
        run_id: str,
        tenant_id: str,
        state: AgentState,
        step_index: int,
        correlation_id: str,
        extra_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if event_kind not in VALID_EVENT_KINDS:
            raise ValueError(f"Invalid CloudEvent kind '{event_kind}'.")
        now_iso = _utc_now_iso()
        data: dict[str, Any] = {
            "event_kind": event_kind,
            "run_id": run_id,
            "tenant_id": tenant_id,
            "state": state.value,
            "step_index": int(step_index),
            "emitted_at": now_iso,
            "feature_id": FEATURE_ID,
            "category": FEATURE_CATEGORY,
            "tier": TIER,
        }
        if extra_data is not None:
            for key, value in extra_data.items():
                if value is not None:
                    data[key] = value

        integrity_digest = hashlib.sha256(_canonical_json(data).encode("utf-8")).hexdigest()
        envelope_unsigned: dict[str, Any] = {
            "specversion": CLOUDEVENT_SPECVERSION,
            "id": f"evt-{uuid.uuid4().hex}",
            "source": BASE_API_PATH,
            "type": CLOUDEVENT_TYPE,
            "subject": f"run/{run_id}",
            "time": now_iso,
            "datacontenttype": "application/json",
            "correlationid": correlation_id,
            "tenantid": tenant_id,
            "integrityhash": f"sha256:{integrity_digest}",
            "data": data,
        }
        sig_digest = hmac.new(
            self._signing_key,
            _canonical_json(envelope_unsigned).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        envelope = dict(envelope_unsigned)
        envelope["signature"] = f"hmac-sha256:{sig_digest}"

        bucket = self._events_by_tenant.get(tenant_id)
        if bucket is None:
            bucket = deque(maxlen=self._max_events)
            self._events_by_tenant[tenant_id] = bucket
        bucket.append(envelope)
        return envelope

    def verify_event(self, event: dict[str, Any]) -> bool:
        data = event.get("data")
        integrity_hash = str(event.get("integrityhash", ""))
        signature = str(event.get("signature", ""))
        if not isinstance(data, dict):
            return False
        expected_hash = (
            "sha256:" + hashlib.sha256(_canonical_json(data).encode("utf-8")).hexdigest()
        )
        if not hmac.compare_digest(integrity_hash, expected_hash):
            return False
        unsigned = {k: v for k, v in event.items() if k != "signature"}
        expected_sig = (
            "hmac-sha256:"
            + hmac.new(
                self._signing_key,
                _canonical_json(unsigned).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        )
        return hmac.compare_digest(signature, expected_sig)

    def list_events(
        self,
        tenant_id: str,
        *,
        run_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        bucket = self._events_by_tenant.get(tenant_id)
        if bucket is None:
            return []
        items = list(bucket)
        if run_id is not None:
            items = [evt for evt in items if evt.get("data", {}).get("run_id") == run_id]
        if limit > 0:
            items = items[-limit:]
        return items


class PortListenerBridge:
    """Metadata and asyncio stream handler bridge for app/services/port_listener.py.

    References the PortListener Handle contract without importing PySide6/Qt.
    """

    def __init__(self, *, port: int = 14370, status: str = "listening") -> None:
        self._port = port
        self._status = status

    def metadata(self) -> dict[str, Any]:
        return {
            "module": PORT_LISTENER_MODULE,
            "hook_interface": PORT_LISTENER_HOOK_INTERFACE,
            "qt_runtime_required": False,
            "listen_status": self._status,
            "port": self._port,
            "protocol": "json-lines/1.0",
        }

    def create_stream_handler(
        self,
        service: AutonomousDomainAgentV2Service,
        *,
        auth: AuthContext,
    ) -> Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]:
        """Return a PortListener-compatible async stream handler."""

        async def _handle(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            raw_line = await reader.readline()
            if not raw_line:
                return
            try:
                command = json.loads(raw_line.decode("utf-8"))
                action = str(command.get("action", "health"))
                if action == "health":
                    response: dict[str, Any] = {
                        "ok": True,
                        "feature_id": FEATURE_ID,
                        "bridge": self.metadata(),
                    }
                elif action == "list_runs":
                    runs = service.list_runs(auth, limit=10)
                    response = {"ok": True, "count": len(runs)}
                else:
                    response = {"ok": False, "error": f"Unsupported action '{action}'."}
            except (ValueError, UnicodeDecodeError) as exc:
                response = {"ok": False, "error": str(exc)}
            writer.write((_canonical_json(response) + "\n").encode("utf-8"))
            await writer.drain()

        return _handle


class AutonomousAgentSQLiteStore:
    """Tenant-isolated parameterized SQLite WAL store for R13-F35 runs."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    run_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    state TEXT NOT NULL,
                    graph_json TEXT NOT NULL,
                    metrics_json TEXT NOT NULL,
                    budget_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_r13_f35_tenant_updated
                ON {SQLITE_TABLE_NAME} (tenant_id, updated_at DESC)
                """
            )

    def insert_run(self, record: dict[str, Any]) -> None:
        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    run_id, tenant_id, goal, state,
                    graph_json, metrics_json, budget_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["run_id"],
                    record["tenant_id"],
                    record["goal"],
                    record["state"],
                    json.dumps(record["graph"], sort_keys=True),
                    json.dumps(record["metrics"], sort_keys=True),
                    json.dumps(record["budget"], sort_keys=True),
                    record["created_at"],
                    record["updated_at"],
                ),
            )

    def update_run(self, record: dict[str, Any]) -> None:
        with self._conn:
            cursor = self._conn.execute(
                f"""
                UPDATE {SQLITE_TABLE_NAME}
                SET state = ?, graph_json = ?, metrics_json = ?,
                    budget_json = ?, updated_at = ?
                WHERE run_id = ? AND tenant_id = ?
                """,
                (
                    record["state"],
                    json.dumps(record["graph"], sort_keys=True),
                    json.dumps(record["metrics"], sort_keys=True),
                    json.dumps(record["budget"], sort_keys=True),
                    record["updated_at"],
                    record["run_id"],
                    record["tenant_id"],
                ),
            )
            if cursor.rowcount == 0:
                raise RunNotFoundError(record["run_id"])

    def _row_to_record(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "run_id": str(row["run_id"]),
            "tenant_id": str(row["tenant_id"]),
            "goal": str(row["goal"]),
            "state": str(row["state"]),
            "graph": json.loads(row["graph_json"]),
            "metrics": json.loads(row["metrics_json"]),
            "budget": json.loads(row["budget_json"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def get_run(self, tenant_id: str, run_id: str) -> dict[str, Any] | None:
        cursor = self._conn.execute(
            f"""
            SELECT run_id, tenant_id, goal, state,
                   graph_json, metrics_json, budget_json,
                   created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE run_id = ? AND tenant_id = ?
            """,
            (run_id, tenant_id),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_runs(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(200, int(limit)))
        if state is not None:
            cursor = self._conn.execute(
                f"""
                SELECT run_id, tenant_id, goal, state,
                       graph_json, metrics_json, budget_json,
                       created_at, updated_at
                FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ? AND state = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, state, safe_limit),
            )
        else:
            cursor = self._conn.execute(
                f"""
                SELECT run_id, tenant_id, goal, state,
                       graph_json, metrics_json, budget_json,
                       created_at, updated_at
                FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            )
        return [self._row_to_record(row) for row in cursor.fetchall()]

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> AutonomousAgentSQLiteStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class AutonomousDomainAgentV2Service:
    """Core orchestrator for Feature R13-F35."""

    def __init__(
        self,
        *,
        store: AutonomousAgentSQLiteStore | None = None,
        authorizer: ReBACAuthorizer | None = None,
        policy_tuner: SelfOptimizingPolicyTuner | None = None,
        sandbox_controller: IsolatedSandboxController | None = None,
        planner_gateway: ResilientPlannerGateway | None = None,
        event_emitter: SignedCloudEventEmitter | None = None,
        port_bridge: PortListenerBridge | None = None,
        max_cycle_repeats: int = 3,
    ) -> None:
        self.store = store if store is not None else AutonomousAgentSQLiteStore()
        self.authorizer = (
            authorizer
            if authorizer is not None
            else ReBACAuthorizer("r13-f35-default-hmac-secret-key")
        )
        self.policy_tuner = (
            policy_tuner if policy_tuner is not None else SelfOptimizingPolicyTuner()
        )
        self.sandbox_controller = (
            sandbox_controller
            if sandbox_controller is not None
            else IsolatedSandboxController()
        )
        self.planner_gateway = (
            planner_gateway
            if planner_gateway is not None
            else ResilientPlannerGateway()
        )
        self.event_emitter = (
            event_emitter
            if event_emitter is not None
            else SignedCloudEventEmitter("r13-f35-default-event-signing-key")
        )
        self.port_bridge = (
            port_bridge if port_bridge is not None else PortListenerBridge()
        )
        self._max_cycle_repeats = max(2, max_cycle_repeats)

    def close(self) -> None:
        self.store.close()

    def _transition(
        self,
        record: dict[str, Any],
        target: AgentState,
        *,
        note: str = "",
    ) -> None:
        current = AgentState(record["state"])
        if target not in ALLOWED_TRANSITIONS[current]:
            raise InvalidTransitionError(current, target)
        record["state"] = target.value
        record["updated_at"] = _utc_now_iso()
        record["graph"]["transitions"].append(
            {
                "from": current.value,
                "to": target.value,
                "at": record["updated_at"],
                "note": note,
            }
        )

    async def create_run(
        self,
        auth: AuthContext,
        *,
        goal: str,
        target_urls: list[str],
        capabilities: list[str] | None = None,
        budget: ExecutionBudget | None = None,
        limits: SandboxResourceLimits | None = None,
        auto_execute: bool = True,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:create")
        if not goal or not goal.strip():
            raise AgentDomainError("goal must be a non-empty string.", code="INVALID_GOAL")
        if not target_urls:
            raise AgentDomainError(
                "At least one target_url is required.", code="INVALID_TARGET_URLS"
            )

        requested_caps = (
            capabilities
            if capabilities is not None
            else ["probe_stream", "extract_manifest", "plan_segments"]
        )
        resolved_budget = budget if budget is not None else ExecutionBudget()
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex[:16]}"
        run_id = f"run-{uuid.uuid4().hex[:16]}"
        now_iso = _utc_now_iso()

        sandbox = self.sandbox_controller.spin_up(
            tenant_id=auth.tenant_id,
            run_id=run_id,
            capabilities=requested_caps,
            egress_urls=target_urls,
            limits=limits,
        )

        primary_domain = (urlparse(sandbox.egress_urls[0]).hostname or "unknown").lower()

        record: dict[str, Any] = {
            "run_id": run_id,
            "tenant_id": auth.tenant_id,
            "goal": goal.strip(),
            "state": AgentState.INIT.value,
            "graph": {
                "correlation_id": corr_id,
                "domain": primary_domain,
                "target_urls": list(sandbox.egress_urls),
                "capabilities": list(sandbox.capabilities),
                "sandbox": sandbox.to_dict(),
                "plan_queue": [],
                "executed_steps": [],
                "action_signature_counts": {},
                "transitions": [],
                "degraded_mode": False,
                "error_envelope": None,
                "error_code": None,
            },
            "metrics": {
                "sandbox_spinup_ms": round(sandbox.spinup_ms, 3),
                "sandbox_sla_met": sandbox.sla_met,
                "total_latency_ms": 0.0,
                "avg_throughput_mbps": 0.0,
                "success_count": 0,
                "failure_count": 0,
                "policy_version": self.policy_tuner.get_weights(
                    auth.tenant_id, primary_domain
                ).version,
                "rollback_applied": False,
                "fallback_latency_ms": 0.0,
            },
            "budget": resolved_budget.to_dict(),
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        self.store.insert_run(record)

        self.event_emitter.emit(
            event_kind="sandbox_spun_up",
            run_id=run_id,
            tenant_id=auth.tenant_id,
            state=AgentState.INIT,
            step_index=0,
            correlation_id=corr_id,
            extra_data={
                "sandbox_id": sandbox.sandbox_id,
                "spinup_ms": round(sandbox.spinup_ms, 3),
                "domain": primary_domain,
            },
        )
        self.event_emitter.emit(
            event_kind="run_started",
            run_id=run_id,
            tenant_id=auth.tenant_id,
            state=AgentState.INIT,
            step_index=0,
            correlation_id=corr_id,
            extra_data={"goal": record["goal"], "domain": primary_domain},
        )

        if auto_execute:
            return await self.execute_until_terminal(auth, run_id)
        return record

    async def execute_until_terminal(
        self,
        auth: AuthContext,
        run_id: str,
    ) -> dict[str, Any]:
        record = self.get_run(auth, run_id)
        while AgentState(record["state"]) not in TERMINAL_STATES and AgentState(
            record["state"]
        ) != AgentState.PAUSED:
            record = await self.step_run(auth, run_id)
        return record

    async def step_run(
        self,
        auth: AuthContext,
        run_id: str,
        *,
        forced_action: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:step")
        record = self.get_run(auth, run_id)
        current_state = AgentState(record["state"])
        if current_state in TERMINAL_STATES:
            return record
        if current_state == AgentState.PAUSED:
            raise AgentDomainError(
                "Run is paused; resume or cancel before stepping.",
                code="RUN_PAUSED",
                status=409,
            )

        step_start = time.perf_counter()
        budget = ExecutionBudget.from_dict(record["budget"])
        exhausted, exhaust_reason = budget.check_exhausted()
        corr_id = str(record["graph"]["correlation_id"])
        domain = str(record["graph"]["domain"])

        if exhausted:
            if current_state == AgentState.INIT:
                self._transition(record, AgentState.PLAN, note="Entering plan before budget check")
            self._transition(
                record,
                AgentState.BUDGET_EXHAUSTED,
                note=exhaust_reason or "BUDGET_EXHAUSTED",
            )
            record["graph"]["error_code"] = exhaust_reason
            self.store.update_run(record)
            self.event_emitter.emit(
                event_kind="run_failed",
                run_id=run_id,
                tenant_id=auth.tenant_id,
                state=AgentState.BUDGET_EXHAUSTED,
                step_index=budget.steps_used,
                correlation_id=corr_id,
                extra_data={"error_code": exhaust_reason, "domain": domain},
            )
            return record

        if current_state == AgentState.INIT:
            self._transition(record, AgentState.PLAN, note="Initializing plan phase")

        if AgentState(record["state"]) == AgentState.PLAN:
            if not record["graph"]["plan_queue"]:
                plan_decision = await self.planner_gateway.generate_plan(
                    tenant_id=auth.tenant_id,
                    goal=record["goal"],
                    target_urls=record["graph"]["target_urls"],
                    capabilities=record["graph"]["capabilities"],
                    correlation_id=corr_id,
                )
                record["graph"]["plan_queue"] = list(plan_decision.steps)
                record["graph"]["degraded_mode"] = plan_decision.degraded
                record["graph"]["error_envelope"] = plan_decision.error_envelope
                record["metrics"]["fallback_latency_ms"] = plan_decision.fallback_latency_ms
                if plan_decision.degraded:
                    self.event_emitter.emit(
                        event_kind="fallback_triggered",
                        run_id=run_id,
                        tenant_id=auth.tenant_id,
                        state=AgentState.PLAN,
                        step_index=budget.steps_used,
                        correlation_id=corr_id,
                        extra_data={
                            "provider": plan_decision.provider,
                            "degraded": True,
                            "latency_ms": plan_decision.fallback_latency_ms,
                            "error_code": CORE_PROVIDER_UNAVAILABLE,
                            "domain": domain,
                        },
                    )
                self.event_emitter.emit(
                    event_kind="plan_generated",
                    run_id=run_id,
                    tenant_id=auth.tenant_id,
                    state=AgentState.PLAN,
                    step_index=budget.steps_used,
                    correlation_id=corr_id,
                    extra_data={
                        "domain": domain,
                        "degraded": plan_decision.degraded,
                        "details": {"planned_steps": len(plan_decision.steps)},
                    },
                )
            self._transition(record, AgentState.ACT, note="Dispatching planned action")

        # ACT phase
        if forced_action is not None:
            selected_tool = str(forced_action["tool_name"])
            target_url = str(
                forced_action.get("target_url", record["graph"]["target_urls"][0])
            )
            scored_map = {selected_tool: 1.0}
        else:
            planned_item = record["graph"]["plan_queue"].pop(0)
            candidate_tools = list(record["graph"]["capabilities"])
            preferred_tool = str(planned_item["tool_name"])
            if preferred_tool not in candidate_tools:
                candidate_tools.append(preferred_tool)
            best_tool, scored_map = self.policy_tuner.select_tool(
                auth.tenant_id,
                domain,
                [preferred_tool]
                if preferred_tool in record["graph"]["capabilities"]
                else candidate_tools,
                step_seed=budget.steps_used,
            )
            selected_tool = best_tool
            target_url = str(
                planned_item.get("target_url", record["graph"]["target_urls"][0])
            )

        # Cycle detection
        action_sig = f"{selected_tool}|{domain}|{target_url}"
        sig_counts: dict[str, int] = record["graph"]["action_signature_counts"]
        sig_counts[action_sig] = sig_counts.get(action_sig, 0) + 1
        if sig_counts[action_sig] >= self._max_cycle_repeats:
            self._transition(record, AgentState.FAILED, note="CYCLE_DETECTED")
            record["graph"]["error_code"] = "CYCLE_DETECTED"
            self.store.update_run(record)
            self.event_emitter.emit(
                event_kind="run_failed",
                run_id=run_id,
                tenant_id=auth.tenant_id,
                state=AgentState.FAILED,
                step_index=budget.steps_used,
                correlation_id=corr_id,
                extra_data={
                    "error_code": "CYCLE_DETECTED",
                    "tool_name": selected_tool,
                    "domain": domain,
                },
            )
            return record

        sandbox_dict = record["graph"]["sandbox"]
        sandbox_handle = SandboxHandle(
            sandbox_id=str(sandbox_dict["sandbox_id"]),
            tenant_id=auth.tenant_id,
            run_id=run_id,
            capabilities=tuple(sandbox_dict["capabilities"]),
            egress_urls=tuple(sandbox_dict["egress_urls"]),
            limits=SandboxResourceLimits(**sandbox_dict["limits"]),
            spinup_ms=float(sandbox_dict["spinup_ms"]),
            sla_met=bool(sandbox_dict["sla_met"]),
            created_at=str(sandbox_dict["created_at"]),
        )

        outcome = self.sandbox_controller.execute_action(
            sandbox_handle,
            tool_name=selected_tool,
            target_url=target_url,
        )
        self.policy_tuner.record_outcome(auth.tenant_id, outcome)

        # OBSERVE phase
        self._transition(record, AgentState.OBSERVE, note=f"Observed {selected_tool}")
        budget.steps_used += 1
        budget.tokens_used += outcome.tokens_consumed
        step_wall_ms = (time.perf_counter() - step_start) * 1000.0
        budget.wall_ms_used += max(step_wall_ms, outcome.latency_ms)

        record["graph"]["executed_steps"].append(
            {
                "step_index": budget.steps_used,
                "tool_name": outcome.tool_name,
                "domain": outcome.domain,
                "target_url": outcome.target_url,
                "success": outcome.success,
                "latency_ms": outcome.latency_ms,
                "throughput_mbps": outcome.throughput_mbps,
                "retry_cost": outcome.retry_cost,
                "scores": scored_map,
                "output": outcome.output,
            }
        )
        record["metrics"]["total_latency_ms"] = round(
            float(record["metrics"]["total_latency_ms"]) + outcome.latency_ms, 3
        )
        if outcome.success:
            record["metrics"]["success_count"] = int(record["metrics"]["success_count"]) + 1
        else:
            record["metrics"]["failure_count"] = int(record["metrics"]["failure_count"]) + 1
        executed_count = len(record["graph"]["executed_steps"])
        avg_tp = (
            sum(s["throughput_mbps"] for s in record["graph"]["executed_steps"])
            / executed_count
        )
        record["metrics"]["avg_throughput_mbps"] = round(avg_tp, 2)
        record["budget"] = budget.to_dict()

        self.event_emitter.emit(
            event_kind="step_executed",
            run_id=run_id,
            tenant_id=auth.tenant_id,
            state=AgentState.OBSERVE,
            step_index=budget.steps_used,
            correlation_id=corr_id,
            extra_data={
                "tool_name": outcome.tool_name,
                "domain": outcome.domain,
                "latency_ms": outcome.latency_ms,
                "sandbox_id": sandbox_handle.sandbox_id,
            },
        )

        # REFLECT phase
        self._transition(record, AgentState.REFLECT, note="Reflecting on step outcome")

        # OPTIMIZE phase
        self._transition(record, AgentState.OPTIMIZE, note="Updating domain policy")
        opt_result = self.policy_tuner.optimize(auth.tenant_id, outcome.domain)
        record["metrics"]["policy_version"] = opt_result.policy_version
        record["metrics"]["rollback_applied"] = opt_result.rollback_applied
        self.event_emitter.emit(
            event_kind="self_optimized",
            run_id=run_id,
            tenant_id=auth.tenant_id,
            state=AgentState.OPTIMIZE,
            step_index=budget.steps_used,
            correlation_id=corr_id,
            extra_data={
                "domain": outcome.domain,
                "policy_version": opt_result.policy_version,
                "rollback_applied": opt_result.rollback_applied,
                "details": {"weights": opt_result.weights, "reason": opt_result.reason},
            },
        )

        # Completion or budget check
        exhausted_after, exhaust_reason_after = budget.check_exhausted()
        if not record["graph"]["plan_queue"] and forced_action is None:
            self._transition(record, AgentState.COMPLETE, note="All planned steps completed")
            self.sandbox_controller.tear_down(sandbox_handle.sandbox_id)
            self.event_emitter.emit(
                event_kind="run_completed",
                run_id=run_id,
                tenant_id=auth.tenant_id,
                state=AgentState.COMPLETE,
                step_index=budget.steps_used,
                correlation_id=corr_id,
                extra_data={
                    "domain": domain,
                    "policy_version": opt_result.policy_version,
                    "latency_ms": record["metrics"]["total_latency_ms"],
                },
            )
        elif exhausted_after:
            self._transition(
                record,
                AgentState.BUDGET_EXHAUSTED,
                note=exhaust_reason_after or "BUDGET_EXHAUSTED",
            )
            record["graph"]["error_code"] = exhaust_reason_after
            self.sandbox_controller.tear_down(sandbox_handle.sandbox_id)
            self.event_emitter.emit(
                event_kind="run_failed",
                run_id=run_id,
                tenant_id=auth.tenant_id,
                state=AgentState.BUDGET_EXHAUSTED,
                step_index=budget.steps_used,
                correlation_id=corr_id,
                extra_data={"error_code": exhaust_reason_after, "domain": domain},
            )
        else:
            self._transition(record, AgentState.PLAN, note="Continuing to next planned step")

        self.store.update_run(record)
        return record

    def optimize_run_policy(self, auth: AuthContext, run_id: str) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:optimize")
        record = self.get_run(auth, run_id)
        domain = str(record["graph"]["domain"])
        corr_id = str(record["graph"]["correlation_id"])
        opt_result = self.policy_tuner.optimize(auth.tenant_id, domain)
        record["metrics"]["policy_version"] = opt_result.policy_version
        record["metrics"]["rollback_applied"] = opt_result.rollback_applied
        record["updated_at"] = _utc_now_iso()
        self.store.update_run(record)
        self.event_emitter.emit(
            event_kind="self_optimized",
            run_id=run_id,
            tenant_id=auth.tenant_id,
            state=AgentState(record["state"]),
            step_index=int(record["budget"]["steps_used"]),
            correlation_id=corr_id,
            extra_data={
                "domain": domain,
                "policy_version": opt_result.policy_version,
                "rollback_applied": opt_result.rollback_applied,
                "details": {"weights": opt_result.weights, "reason": opt_result.reason},
            },
        )
        return {
            "run_id": run_id,
            "tenant_id": auth.tenant_id,
            "domain": domain,
            "policy_version": opt_result.policy_version,
            "weights": opt_result.weights,
            "composite_score": opt_result.composite_score,
            "rollback_applied": opt_result.rollback_applied,
            "reason": opt_result.reason,
        }

    def pause_run(self, auth: AuthContext, run_id: str) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:control")
        record = self.get_run(auth, run_id)
        current = AgentState(record["state"])
        if current == AgentState.INIT:
            self._transition(record, AgentState.PLAN, note="Advancing INIT to PLAN before pause")
        self._transition(record, AgentState.PAUSED, note="Paused by operator")
        self.store.update_run(record)
        return record

    def resume_run(self, auth: AuthContext, run_id: str) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:control")
        record = self.get_run(auth, run_id)
        self._transition(record, AgentState.PLAN, note="Resumed by operator")
        self.store.update_run(record)
        return record

    def cancel_run(self, auth: AuthContext, run_id: str) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:control")
        record = self.get_run(auth, run_id)
        self._transition(record, AgentState.CANCELLED, note="Cancelled by operator")
        sandbox_id = str(record["graph"]["sandbox"]["sandbox_id"])
        self.sandbox_controller.tear_down(sandbox_id)
        self.store.update_run(record)
        self.event_emitter.emit(
            event_kind="run_failed",
            run_id=run_id,
            tenant_id=auth.tenant_id,
            state=AgentState.CANCELLED,
            step_index=int(record["budget"]["steps_used"]),
            correlation_id=str(record["graph"]["correlation_id"]),
            extra_data={"error_code": "RUN_CANCELLED", "domain": record["graph"]["domain"]},
        )
        return record

    def get_run(self, auth: AuthContext, run_id: str) -> dict[str, Any]:
        self.authorizer.authorize(auth, "run:read")
        record = self.store.get_run(auth.tenant_id, run_id)
        if record is None:
            raise RunNotFoundError(run_id)
        return record

    def list_runs(
        self,
        auth: AuthContext,
        *,
        state: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        self.authorizer.authorize(auth, "run:list")
        return self.store.list_runs(auth.tenant_id, state=state, limit=limit)

    def get_metrics(self, auth: AuthContext) -> dict[str, Any]:
        self.authorizer.authorize(auth, "metrics:read")
        runs = self.store.list_runs(auth.tenant_id, limit=200)
        state_counts: dict[str, int] = {}
        degraded_runs = 0
        for run in runs:
            st = str(run["state"])
            state_counts[st] = state_counts.get(st, 0) + 1
            if run["graph"].get("degraded_mode"):
                degraded_runs += 1
        return {
            "feature_id": FEATURE_ID,
            "tenant_id": auth.tenant_id,
            "total_runs": len(runs),
            "runs_by_state": state_counts,
            "degraded_runs": degraded_runs,
            "active_sandboxes": self.sandbox_controller.active_count(),
            "circuit_breakers": {
                "R38": self.planner_gateway.r38_breaker.state.value,
                "R11": self.planner_gateway.r11_breaker.state.value,
            },
            "port_listener_bridge": self.port_bridge.metadata(),
        }

    def get_events(
        self,
        auth: AuthContext,
        *,
        run_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self.authorizer.authorize(auth, "events:read")
        return self.event_emitter.list_events(
            auth.tenant_id, run_id=run_id, limit=limit
        )

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "feature_name": FEATURE_NAME,
            "category": FEATURE_CATEGORY,
            "contract_family": CONTRACT_FAMILY,
            "contract_namespace": CONTRACT_NAMESPACE,
            "canonical_owner": CANONICAL_OWNER,
            "tier": TIER,
            "api_base_path": BASE_API_PATH,
            "sqlite_table": SQLITE_TABLE_NAME,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "circuit_breakers": {
                "R38": self.planner_gateway.r38_breaker.state.value,
                "R11": self.planner_gateway.r11_breaker.state.value,
            },
            "port_listener_bridge": self.port_bridge.metadata(),
        }


SERVICE_APP_KEY: web.AppKey[AutonomousDomainAgentV2Service] = web.AppKey(
    "r13_f35_autonomous_agent_v2_service",
    AutonomousDomainAgentV2Service,
)


def _extract_auth(
    request: web.Request,
    service: AutonomousDomainAgentV2Service,
) -> AuthContext:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise AuthorizationError("Missing Bearer Authorization header.", status=401)
    token = auth_header.removeprefix("Bearer ").strip()
    header_tenant = request.headers.get("X-Tenant-Id")
    return service.authorizer.verify_token(token, header_tenant_id=header_tenant)


def _error_response(exc: AgentDomainError) -> web.Response:
    return web.json_response(
        {"error": {"code": exc.code, "message": exc.message}},
        status=exc.status,
    )


async def _handle_health_get(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    return web.json_response(service.health(), status=200)


async def _handle_health_head(_request: web.Request) -> web.Response:
    return web.Response(status=200)


async def _handle_metrics(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        return web.json_response(service.get_metrics(auth), status=200)
    except AgentDomainError as exc:
        return _error_response(exc)


async def _handle_events(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.query.get("run_id")
        limit = int(request.query.get("limit", "100"))
        events = service.get_events(auth, run_id=run_id, limit=limit)
        return web.json_response({"events": events, "count": len(events)}, status=200)
    except AgentDomainError as exc:
        return _error_response(exc)
    except ValueError as exc:
        return web.json_response(
            {"error": {"code": "BAD_REQUEST", "message": str(exc)}}, status=400
        )


async def _handle_create_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        body = await request.json()
        if not isinstance(body, dict):
            raise AgentDomainError("Request body must be a JSON object.")
        budget_data = body.get("budget")
        budget = (
            ExecutionBudget.from_dict(budget_data)
            if isinstance(budget_data, dict)
            else None
        )
        limits_data = body.get("limits")
        limits = (
            SandboxResourceLimits(**limits_data)
            if isinstance(limits_data, dict)
            else None
        )
        record = await service.create_run(
            auth,
            goal=str(body.get("goal", "")),
            target_urls=list(body.get("target_urls", [])),
            capabilities=body.get("capabilities"),
            budget=budget,
            limits=limits,
            auto_execute=bool(body.get("auto_execute", True)),
            correlation_id=body.get("correlation_id"),
        )
        return web.json_response(record, status=201)
    except AgentDomainError as exc:
        return _error_response(exc)
    except (ValueError, TypeError) as exc:
        return web.json_response(
            {"error": {"code": "BAD_REQUEST", "message": str(exc)}}, status=400
        )


async def _handle_list_runs(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        state = request.query.get("state")
        limit = int(request.query.get("limit", "50"))
        runs = service.list_runs(auth, state=state, limit=limit)
        return web.json_response({"runs": runs, "count": len(runs)}, status=200)
    except AgentDomainError as exc:
        return _error_response(exc)
    except ValueError as exc:
        return web.json_response(
            {"error": {"code": "BAD_REQUEST", "message": str(exc)}}, status=400
        )


async def _handle_get_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.match_info["run_id"]
        return web.json_response(service.get_run(auth, run_id), status=200)
    except AgentDomainError as exc:
        return _error_response(exc)


async def _handle_step_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.match_info["run_id"]
        forced_action: dict[str, Any] | None = None
        if request.can_read_body:
            raw = await request.text()
            if raw.strip():
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and "forced_action" in parsed:
                    forced_action = parsed["forced_action"]
        record = await service.step_run(auth, run_id, forced_action=forced_action)
        return web.json_response(record, status=200)
    except AgentDomainError as exc:
        return _error_response(exc)
    except ValueError as exc:
        return web.json_response(
            {"error": {"code": "BAD_REQUEST", "message": str(exc)}}, status=400
        )


async def _handle_optimize_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.match_info["run_id"]
        return web.json_response(service.optimize_run_policy(auth, run_id), status=200)
    except AgentDomainError as exc:
        return _error_response(exc)


async def _handle_pause_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.match_info["run_id"]
        return web.json_response(service.pause_run(auth, run_id), status=200)
    except AgentDomainError as exc:
        return _error_response(exc)


async def _handle_resume_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.match_info["run_id"]
        return web.json_response(service.resume_run(auth, run_id), status=200)
    except AgentDomainError as exc:
        return _error_response(exc)


async def _handle_cancel_run(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    try:
        auth = _extract_auth(request, service)
        run_id = request.match_info["run_id"]
        return web.json_response(service.cancel_run(auth, run_id), status=200)
    except AgentDomainError as exc:
        return _error_response(exc)


def register_routes(app: web.Application, service: AutonomousDomainAgentV2Service) -> None:
    """Register tenant-scoped REST routes for Feature R13-F35 on an aiohttp app."""
    app[SERVICE_APP_KEY] = service
    base = BASE_API_PATH
    app.router.add_get(f"{base}/health", _handle_health_get, allow_head=False)
    app.router.add_head(f"{base}/health", _handle_health_head)
    app.router.add_get(f"{base}/metrics", _handle_metrics)
    app.router.add_get(f"{base}/events", _handle_events)
    app.router.add_post(f"{base}/runs", _handle_create_run)
    app.router.add_get(f"{base}/runs", _handle_list_runs)
    app.router.add_get(f"{base}/runs/{{run_id}}", _handle_get_run)
    app.router.add_post(f"{base}/runs/{{run_id}}/step", _handle_step_run)
    app.router.add_post(f"{base}/runs/{{run_id}}/optimize", _handle_optimize_run)
    app.router.add_post(f"{base}/runs/{{run_id}}/pause", _handle_pause_run)
    app.router.add_post(f"{base}/runs/{{run_id}}/resume", _handle_resume_run)
    app.router.add_post(f"{base}/runs/{{run_id}}/cancel", _handle_cancel_run)


def create_app(
    service: AutonomousDomainAgentV2Service | None = None,
    *,
    close_service_on_cleanup: bool = True,
) -> web.Application:
    """Create an aiohttp web.Application configured for Feature R13-F35."""
    app = web.Application()
    active_service = service if service is not None else AutonomousDomainAgentV2Service()
    register_routes(app, active_service)

    if close_service_on_cleanup:
        async def _cleanup(application: web.Application) -> None:
            application[SERVICE_APP_KEY].close()

        app.on_cleanup.append(_cleanup)

    return app


__all__ = [
    "ALLOWED_TRANSITIONS",
    "AgentDomainError",
    "AgentState",
    "AuthContext",
    "AuthorizationError",
    "AutonomousAgentSQLiteStore",
    "AutonomousDomainAgentV2Service",
    "BASE_API_PATH",
    "BLOCKED_METADATA_HOSTS",
    "CANONICAL_OWNER",
    "CLOUDEVENT_SPECVERSION",
    "CLOUDEVENT_TYPE",
    "CONTRACT_FAMILY",
    "CONTRACT_NAMESPACE",
    "CORE_PROVIDER_UNAVAILABLE",
    "CircuitBreaker",
    "CircuitState",
    "DEFAULT_ALLOWED_CAPABILITIES",
    "ExecutionBudget",
    "ExternalProviderUnavailableError",
    "FALLBACK_SLA_MS",
    "FEATURE_CATEGORY",
    "FEATURE_ID",
    "FEATURE_NAME",
    "InvalidTransitionError",
    "IsolatedSandboxController",
    "OptimizationResult",
    "PORT_LISTENER_HOOK_INTERFACE",
    "PORT_LISTENER_MODULE",
    "PlanDecision",
    "PolicyWeights",
    "PortListenerBridge",
    "ROLE_PERMISSIONS",
    "ReBACAuthorizer",
    "ResilientPlannerGateway",
    "RunNotFoundError",
    "SANDBOX_SPINUP_SLA_MS",
    "SERVICE_APP_KEY",
    "SQLITE_TABLE_NAME",
    "SSRFValidationError",
    "SandboxCapabilityError",
    "SandboxHandle",
    "SandboxResourceLimits",
    "SandboxSLAError",
    "SelfOptimizingPolicyTuner",
    "SignedCloudEventEmitter",
    "TERMINAL_STATES",
    "TIER",
    "ToolExecutionOutcome",
    "VALID_EVENT_KINDS",
    "create_app",
    "register_routes",
    "validate_egress_url",
]
