"""[SES-2] Circuit breaker, jittered retry, and graceful standalone fallback guard.

Protects Ghost Downloader 3 (R13) from sibling service outages across P8
(R28, R25, R31, R32, R03) and adjacent platform services (R38, R22/R08,
R07/R16, R24) while guaranteeing < 500ms standalone fallback continuity and
zero unhandled exceptions.
"""

from __future__ import annotations

import asyncio
import inspect
import random
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

SIBLING_SERVICES: dict[str, dict[str, str]] = {
    "R28": {
        "owner_code": "OWN28",
        "service_name": "QUIC/Reality & WireGuard Egress",
        "error_code": "OWN28_PROVIDER_UNAVAILABLE",
    },
    "R25": {
        "owner_code": "OWN25",
        "service_name": "Cloudflare Edge Email & OTP Extraction",
        "error_code": "OWN25_PROVIDER_UNAVAILABLE",
    },
    "R31": {
        "owner_code": "OWN31",
        "service_name": "HLS Proxy & Design/Skill QA",
        "error_code": "OWN31_PROVIDER_UNAVAILABLE",
    },
    "R32": {
        "owner_code": "OWN32",
        "service_name": "WebGPU 4D Geospatial Command",
        "error_code": "OWN32_PROVIDER_UNAVAILABLE",
    },
    "R03": {
        "owner_code": "OWN03",
        "service_name": "Automated Alerting",
        "error_code": "OWN03_PROVIDER_UNAVAILABLE",
    },
    "R38": {
        "owner_code": "OWN38",
        "service_name": "Aether Telemetry & Observability Mesh",
        "error_code": "OWN38_PROVIDER_UNAVAILABLE",
    },
    "R22": {
        "owner_code": "OWN22",
        "service_name": "ReBAC Authorization Engine",
        "error_code": "OWN22_PROVIDER_UNAVAILABLE",
    },
    "R08": {
        "owner_code": "OWN08",
        "service_name": "Identity & OIDC Federation",
        "error_code": "OWN08_PROVIDER_UNAVAILABLE",
    },
    "R22/R08": {
        "owner_code": "OWN22",
        "service_name": "ReBAC & OIDC Identity Plane",
        "error_code": "OWN22_PROVIDER_UNAVAILABLE",
    },
    "R07": {
        "owner_code": "OWN07",
        "service_name": "Billing & Credit Ledger",
        "error_code": "OWN07_PROVIDER_UNAVAILABLE",
    },
    "R16": {
        "owner_code": "OWN16",
        "service_name": "Entitlement & Metering Service",
        "error_code": "OWN16_PROVIDER_UNAVAILABLE",
    },
    "R07/R16": {
        "owner_code": "OWN07",
        "service_name": "Billing & Entitlement Plane",
        "error_code": "OWN07_PROVIDER_UNAVAILABLE",
    },
    "R24": {
        "owner_code": "OWN24",
        "service_name": "Cross-Repo Event Mesh",
        "error_code": "OWN24_PROVIDER_UNAVAILABLE",
    },
}

_REPO_DIGITS_RE = re.compile(r"R(\d{2})")


def resolve_service_metadata(service_id: str) -> dict[str, str]:
    """Return canonical owner code, service name, and OWNxx error code."""
    normalized = service_id.strip().upper()
    if normalized in SIBLING_SERVICES:
        return dict(SIBLING_SERVICES[normalized])
    match = _REPO_DIGITS_RE.search(normalized)
    digits = match.group(1) if match is not None else "00"
    return {
        "owner_code": f"OWN{digits}",
        "service_name": f"Sibling Service {normalized}",
        "error_code": f"OWN{digits}_PROVIDER_UNAVAILABLE",
    }


def resolve_error_code(service_id: str) -> str:
    """Resolve the OWNxx_PROVIDER_UNAVAILABLE code for a sibling service."""
    return resolve_service_metadata(service_id)["error_code"]


class CircuitState(StrEnum):
    """Finite state machine states for a per-service circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    """Timing and retry parameters enforcing < 500ms standalone fallback."""

    failure_threshold: int = 3
    recovery_timeout_s: float = 30.0
    max_retries: int = 2
    base_backoff_ms: float = 12.0
    max_backoff_ms: float = 60.0
    call_timeout_ms: float = 120.0
    fallback_budget_ms: float = 500.0
    jitter_ratio: float = 0.25


@dataclass(slots=True)
class FallbackEnvelope:
    """Structured OWNxx_PROVIDER_UNAVAILABLE envelope for degraded calls."""

    error_code: str
    service_id: str
    service_name: str
    standalone_mode: bool
    fallback_latency_ms: float
    reason: str
    circuit_state: str
    attempts: int
    local_result: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize envelope into JSON-safe dictionary."""
        return {
            "error_code": self.error_code,
            "service_id": self.service_id,
            "service_name": self.service_name,
            "standalone_mode": self.standalone_mode,
            "fallback_latency_ms": round(self.fallback_latency_ms, 3),
            "reason": self.reason,
            "circuit_state": self.circuit_state,
            "attempts": self.attempts,
            "local_result": dict(self.local_result),
            "timestamp": self.timestamp,
        }


@dataclass(slots=True)
class GuardResult:
    """Outcome of a guarded sibling service invocation."""

    ok: bool
    degraded: bool
    service_id: str
    latency_ms: float
    attempts: int
    data: dict[str, Any]
    fallback_envelope: FallbackEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize guard result into JSON-safe dictionary."""
        payload: dict[str, Any] = {
            "ok": self.ok,
            "degraded": self.degraded,
            "service_id": self.service_id,
            "latency_ms": round(self.latency_ms, 3),
            "attempts": self.attempts,
            "data": dict(self.data),
        }
        if self.fallback_envelope is not None:
            payload["fallback_envelope"] = self.fallback_envelope.to_dict()
        return payload


class ServiceCircuitBreaker:
    """Per-service circuit breaker tracking consecutive failures and cooldown."""

    def __init__(
        self,
        service_id: str,
        *,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.service_id = service_id.strip().upper()
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_s = max(0.0, recovery_timeout_s)
        self._clock = clock if clock is not None else time.monotonic
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._total_failures = 0
        self._total_successes = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        """Return current circuit state, transitioning OPEN -> HALF_OPEN after cooldown."""
        if self._state is CircuitState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self.recovery_timeout_s:
                self._state = CircuitState.HALF_OPEN
        return self._state

    def allow_request(self) -> bool:
        """Return True if a remote call attempt is permitted."""
        return self.state is not CircuitState.OPEN

    def record_success(self) -> None:
        """Reset failure streak and close the circuit."""
        self._total_successes += 1
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        """Increment failure count and open the circuit when threshold is reached."""
        self._total_failures += 1
        self._consecutive_failures += 1
        if (
            self._state is CircuitState.HALF_OPEN
            or self._consecutive_failures >= self.failure_threshold
        ):
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()

    def reset(self) -> None:
        """Restore breaker to initial CLOSED state."""
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at = None

    def snapshot(self) -> dict[str, Any]:
        """Return diagnostic state snapshot."""
        return {
            "service_id": self.service_id,
            "state": self.state.value,
            "consecutive_failures": self._consecutive_failures,
            "total_failures": self._total_failures,
            "total_successes": self._total_successes,
        }


async def _invoke_callable(
    fn: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]],
) -> dict[str, Any]:
    """Execute either a coroutine function or synchronous callable."""
    result = fn()
    if inspect.isawaitable(result):
        resolved = await result
        return dict(resolved) if isinstance(resolved, dict) else {"value": resolved}
    return dict(result) if isinstance(result, dict) else {"value": result}


class StandaloneFallbackGuard:
    """Executes sibling service calls with circuit breaking, jittered retries, and local fallback."""

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
        rng_seed: int | None = None,
    ) -> None:
        self.config = config if config is not None else CircuitBreakerConfig()
        self._clock = clock if clock is not None else time.monotonic
        self._rng = random.Random(rng_seed)
        self._breakers: dict[str, ServiceCircuitBreaker] = {}

    def get_breaker(self, service_id: str) -> ServiceCircuitBreaker:
        """Return or create the circuit breaker for a sibling service."""
        key = service_id.strip().upper()
        breaker = self._breakers.get(key)
        if breaker is None:
            breaker = ServiceCircuitBreaker(
                key,
                failure_threshold=self.config.failure_threshold,
                recovery_timeout_s=self.config.recovery_timeout_s,
                clock=self._clock,
            )
            self._breakers[key] = breaker
        return breaker

    def circuit_snapshot(self) -> dict[str, dict[str, Any]]:
        """Return status snapshots for all tracked sibling circuits."""
        return {sid: breaker.snapshot() for sid, breaker in self._breakers.items()}

    def reset_all(self) -> None:
        """Reset every tracked circuit breaker to CLOSED."""
        for breaker in self._breakers.values():
            breaker.reset()

    def _compute_backoff_s(self, attempt: int, remaining_budget_ms: float) -> float:
        """Compute bounded exponential backoff with jitter within remaining fallback budget."""
        raw_ms = min(
            self.config.max_backoff_ms,
            self.config.base_backoff_ms * (2**attempt),
        )
        jitter_span = raw_ms * self.config.jitter_ratio
        jittered_ms = max(0.0, raw_ms + self._rng.uniform(-jitter_span, jitter_span))
        capped_ms = min(jittered_ms, max(0.0, remaining_budget_ms - 15.0))
        return capped_ms / 1000.0

    async def _run_local_fallback(
        self,
        service_id: str,
        local_fallback: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]] | None,
    ) -> dict[str, Any]:
        """Run local standalone fallback safely with zero unhandled exceptions."""
        if local_fallback is not None:
            try:
                return await _invoke_callable(local_fallback)
            except Exception as exc:
                return {
                    "mode": "standalone_local",
                    "continuity": True,
                    "service_id": service_id,
                    "fallback_recovery_note": f"{type(exc).__name__}: {exc}",
                }
        return {
            "mode": "standalone_local",
            "continuity": True,
            "service_id": service_id,
        }

    async def execute(
        self,
        service_id: str,
        operation: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]],
        local_fallback: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
        *,
        timeout_ms: float | None = None,
    ) -> GuardResult:
        """Invoke a sibling service with bounded retries and < 500ms standalone fallback."""
        start = time.perf_counter()
        normalized_id = service_id.strip().upper()
        meta = resolve_service_metadata(normalized_id)
        breaker = self.get_breaker(normalized_id)
        per_call_timeout_ms = (
            timeout_ms if timeout_ms is not None else self.config.call_timeout_ms
        )
        budget_ms = self.config.fallback_budget_ms

        if not breaker.allow_request():
            local_data = await self._run_local_fallback(normalized_id, local_fallback)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            envelope = FallbackEnvelope(
                error_code=meta["error_code"],
                service_id=normalized_id,
                service_name=meta["service_name"],
                standalone_mode=True,
                fallback_latency_ms=elapsed_ms,
                reason="circuit_open_fast_fallback",
                circuit_state=breaker.state.value,
                attempts=0,
                local_result=local_data,
            )
            return GuardResult(
                ok=True,
                degraded=True,
                service_id=normalized_id,
                latency_ms=elapsed_ms,
                attempts=0,
                data=local_data,
                fallback_envelope=envelope,
            )

        max_attempts = max(1, self.config.max_retries + 1)
        last_reason = "unknown_provider_failure"
        attempts = 0

        for attempt in range(max_attempts):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            remaining_ms = budget_ms - elapsed_ms
            if remaining_ms <= 20.0:
                last_reason = "fallback_budget_exhausted"
                break

            attempts += 1
            step_timeout_s = max(0.005, min(per_call_timeout_ms, remaining_ms - 10.0) / 1000.0)
            try:
                data = await asyncio.wait_for(
                    _invoke_callable(operation),
                    timeout=step_timeout_s,
                )
                breaker.record_success()
                total_ms = (time.perf_counter() - start) * 1000.0
                return GuardResult(
                    ok=True,
                    degraded=False,
                    service_id=normalized_id,
                    latency_ms=total_ms,
                    attempts=attempts,
                    data=data,
                    fallback_envelope=None,
                )
            except TimeoutError:
                last_reason = f"timeout_after_{round(step_timeout_s * 1000.0, 1)}ms"
                breaker.record_failure()
            except Exception as exc:
                last_reason = f"{type(exc).__name__}: {exc}"
                breaker.record_failure()

            if not breaker.allow_request():
                break

            if attempt + 1 < max_attempts:
                remaining_after_ms = budget_ms - ((time.perf_counter() - start) * 1000.0)
                if remaining_after_ms <= 25.0:
                    break
                delay_s = self._compute_backoff_s(attempt, remaining_after_ms)
                if delay_s > 0.0:
                    await asyncio.sleep(delay_s)

        local_data = await self._run_local_fallback(normalized_id, local_fallback)
        total_ms = (time.perf_counter() - start) * 1000.0
        envelope = FallbackEnvelope(
            error_code=meta["error_code"],
            service_id=normalized_id,
            service_name=meta["service_name"],
            standalone_mode=True,
            fallback_latency_ms=total_ms,
            reason=last_reason,
            circuit_state=breaker.state.value,
            attempts=attempts,
            local_result=local_data,
        )
        return GuardResult(
            ok=True,
            degraded=True,
            service_id=normalized_id,
            latency_ms=total_ms,
            attempts=attempts,
            data=local_data,
            fallback_envelope=envelope,
        )


__all__ = [
    "CircuitBreakerConfig",
    "CircuitState",
    "FallbackEnvelope",
    "GuardResult",
    "SIBLING_SERVICES",
    "ServiceCircuitBreaker",
    "StandaloneFallbackGuard",
    "resolve_error_code",
    "resolve_service_metadata",
]
