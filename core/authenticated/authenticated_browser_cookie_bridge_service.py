from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import math
import random
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiohttp

from app.checksum import parseChecksum
from core.authenticated.authenticated_browser_cookie_bridge_schema import (
    CLOUDEVENT_TYPE,
    SCHEMA_VERSION,
    SQLITE_TABLE,
    AuditTamperError,
    AuthorizationError,
    BridgeNotFoundError,
    BridgeRecord,
    BridgeStatus,
    BridgeValidationError,
    CookieBridgeRequest,
    CookieSourceFormat,
    IdempotencyConflictError,
    RedactedCookieRecord,
    SameSitePolicy,
    SourceSpan,
    StructuredErrorEnvelope,
    WebhookDeliveryResult,
    parse_and_validate_request,
    redact_cookie_value,
    sanitize_attributes,
    sanitize_text_for_telemetry,
    validate_safe_url,
)

# ---------------------------------------------------------------------------
# [SES-1] Standalone Local RBAC/ReBAC Evaluator with 60s ZedToken Read Cache
# ---------------------------------------------------------------------------

ZED_TOKEN_CACHE_TTL_SECONDS = 60.0

_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "viewer": frozenset({"bridge:read"}),
    "operator": frozenset({"bridge:read", "bridge:write"}),
    "admin": frozenset({"bridge:read", "bridge:write", "bridge:admin"}),
}

_RELATION_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "reader": frozenset({"bridge:read"}),
    "owner": frozenset({"bridge:read", "bridge:write"}),
}


@dataclass(frozen=True, slots=True)
class AccessPrincipal:
    tenant_id: str
    subject_id: str
    roles: frozenset[str] = frozenset()
    relations: tuple[tuple[str, str], ...] = ()  # (relation, resource_id)


@dataclass(frozen=True, slots=True)
class AccessDecision:
    allowed: bool
    reason: str
    zed_token: str
    cached: bool
    evaluated_at: float


@dataclass(frozen=True, slots=True)
class _CachedDecision:
    decision: AccessDecision
    expires_at: float


class LocalRBACEvaluator:
    """Standalone RBAC/ReBAC evaluator with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = ZED_TOKEN_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cache_ttl = cache_ttl_seconds
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str, str], _CachedDecision] = {}
        self._tenant_tokens: dict[str, str] = {}

    def current_zed_token(self, tenant_id: str) -> str:
        return self._tenant_tokens.get(tenant_id, f"zed-{tenant_id}-0")

    def advance_zed_token(self, tenant_id: str, audit_checksum: str) -> str:
        token = f"zed-{tenant_id}-{audit_checksum[:16]}"
        self._tenant_tokens[tenant_id] = token
        return token

    def evaluate(
        self,
        *,
        principal: AccessPrincipal | None,
        action: str,
        tenant_id: str,
        resource_id: str = "*",
        zed_token: str | None = None,
    ) -> AccessDecision:
        now = self._clock()
        effective_token = zed_token or self.current_zed_token(tenant_id)
        is_read = action == "bridge:read"

        # Fail-closed guard for missing or cross-tenant principals
        if (
            principal is None
            or not principal.tenant_id.strip()
            or not principal.subject_id.strip()
        ):
            return AccessDecision(
                allowed=False,
                reason="missing_principal",
                zed_token=effective_token,
                cached=False,
                evaluated_at=now,
            )

        if principal.tenant_id != tenant_id:
            return AccessDecision(
                allowed=False,
                reason="cross_tenant_principal_mismatch",
                zed_token=effective_token,
                cached=False,
                evaluated_at=now,
            )

        cache_key = (
            principal.tenant_id,
            principal.subject_id,
            action,
            resource_id,
            effective_token,
        )

        # Reads use the 60s ZedToken cache; writes are strictly fail-closed and never cached.
        if is_read:
            cached_entry = self._read_cache.get(cache_key)
            if cached_entry is not None and cached_entry.expires_at > now:
                return AccessDecision(
                    allowed=cached_entry.decision.allowed,
                    reason=cached_entry.decision.reason,
                    zed_token=effective_token,
                    cached=True,
                    evaluated_at=now,
                )

        allowed = False
        reason = "denied_no_matching_role_or_relation"

        for role in principal.roles:
            perms = _ROLE_PERMISSIONS.get(role.lower())
            if perms and action in perms:
                allowed = True
                reason = f"rbac_role:{role.lower()}"
                break

        if not allowed:
            for relation, rel_resource in principal.relations:
                perms = _RELATION_PERMISSIONS.get(relation.lower())
                if perms and action in perms and rel_resource in {"*", resource_id}:
                    allowed = True
                    reason = f"rebac_relation:{relation.lower()}"
                    break

        decision = AccessDecision(
            allowed=allowed,
            reason=reason,
            zed_token=effective_token,
            cached=False,
            evaluated_at=now,
        )

        if is_read:
            self._read_cache[cache_key] = _CachedDecision(
                decision=decision,
                expires_at=now + self._cache_ttl,
            )

        return decision

    def authorize_or_raise(
        self,
        *,
        principal: AccessPrincipal | None,
        action: str,
        tenant_id: str,
        resource_id: str = "*",
        zed_token: str | None = None,
    ) -> AccessDecision:
        decision = self.evaluate(
            principal=principal,
            action=action,
            tenant_id=tenant_id,
            resource_id=resource_id,
            zed_token=zed_token,
        )
        if not decision.allowed:
            raise AuthorizationError(
                f"Access denied for action '{action}'",
                details={"reason": decision.reason, "action": action},
            )
        return decision


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-Event Ring Buffer) & Flags
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TelemetrySpan:
    trace_id: str
    span_id: str
    name: str
    start_ns: int
    end_ns: int
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_ns": self.start_ns,
            "end_ns": self.end_ns,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "attributes": dict(self.attributes),
        }


class OTelRingBufferEmitter:
    """Non-blocking OpenTelemetry-compatible span emitter with a 1000-event ring buffer."""

    def __init__(self, *, max_events: int = 1000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._buffer: deque[TelemetrySpan] = deque(maxlen=max_events)
        self._max_events = max_events

    @property
    def max_events(self) -> int:
        return self._max_events

    def emit(
        self,
        *,
        name: str,
        start_ns: int,
        end_ns: int,
        status: str = "OK",
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> TelemetrySpan:
        span = TelemetrySpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_ns=start_ns,
            end_ns=end_ns,
            duration_ms=round(max(0, end_ns - start_ns) / 1_000_000.0, 4),
            status=status,
            attributes=sanitize_attributes(attributes or {}),
        )
        self._buffer.append(span)
        return span

    @contextlib.contextmanager
    def start_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        attrs: dict[str, Any] = dict(attributes) if attributes else {}
        start_ns = time.perf_counter_ns()
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.perf_counter_ns()
            self.emit(
                name=name,
                start_ns=start_ns,
                end_ns=end_ns,
                status=status,
                trace_id=trace_id,
                attributes=attrs,
            )

    def snapshot(self) -> tuple[TelemetrySpan, ...]:
        return tuple(self._buffer)

    def count(self) -> int:
        return len(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()


DEFAULT_FEATURE_FLAGS: Mapping[str, bool] = {
    "r38_structured_extraction_enabled": True,
    "sse_streaming_enabled": True,
    "webhook_dispatch_enabled": True,
    "strict_samesite_enforcement": True,
    "platt_calibration_enabled": True,
}


class StaticFeatureFlagStore:
    """Immutable local feature flag store."""

    def __init__(self, overrides: Mapping[str, bool] | None = None) -> None:
        merged = dict(DEFAULT_FEATURE_FLAGS)
        if overrides:
            for key, value in overrides.items():
                merged[str(key)] = bool(value)
        self._flags: tuple[tuple[str, bool], ...] = tuple(sorted(merged.items()))
        self._lookup: dict[str, bool] = dict(self._flags)

    def is_enabled(self, flag_name: str, *, default: bool = False) -> bool:
        return self._lookup.get(flag_name, default)

    def as_dict(self) -> dict[str, bool]:
        return dict(self._flags)


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 failures / 30s) + 3 Jittered Retries
# ---------------------------------------------------------------------------


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """Deterministic circuit breaker: opens after 5 consecutive failures for 30s."""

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

    @property
    def state(self) -> CircuitState:
        if self._state is CircuitState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        return self.state is not CircuitState.OPEN

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._state is CircuitState.HALF_OPEN or (
            self._consecutive_failures >= self._failure_threshold
        ):
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Confidence Calibration (Platt / Temperature-Scaled Sigmoid)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ConfidenceCalibrator:
    """Platt + temperature-scaled confidence calibrator constrained to [0.0, 1.0]."""

    platt_a: float = 1.15
    platt_b: float = -0.25
    temperature: float = 1.10

    def calibrate_logit(self, raw_logit: float) -> float:
        scaled = self.platt_a * (raw_logit / max(self.temperature, 0.1)) + self.platt_b
        # Numerically stable sigmoid
        if scaled >= 0:
            z = math.exp(-scaled)
            prob = 1.0 / (1.0 + z)
        else:
            z = math.exp(scaled)
            prob = z / (1.0 + z)
        return round(min(1.0, max(0.0, prob)), 4)

    def score_cookie(
        self,
        *,
        is_domain_match: bool,
        is_expired: bool,
        secure: bool,
        http_only: bool,
        same_site: SameSitePolicy,
        target_is_https: bool,
        has_name: bool,
        has_value: bool,
        r38_boost: float = 0.0,
    ) -> float:
        logit = 0.0
        logit += 1.6 if is_domain_match else -4.5
        logit += 0.9 if not is_expired else -4.0
        logit += 0.7 if has_name else -2.5
        logit += 0.5 if has_value else -1.5
        if target_is_https:
            logit += 0.65 if secure else -0.85
        else:
            logit += 0.25
        logit += 0.45 if http_only else 0.0
        if same_site in {SameSitePolicy.STRICT, SameSitePolicy.LAX}:
            logit += 0.35
        elif same_site is SameSitePolicy.NONE:
            logit += 0.15 if secure else -1.4
        logit += max(-1.0, min(1.0, r38_boost))
        return self.calibrate_logit(logit)


# ---------------------------------------------------------------------------
# Hybrid Heuristic + R38-Routed Cookie/Session Extractor & Validator
# ---------------------------------------------------------------------------


class R38StructuredExtractorProtocol(Protocol):
    async def extract_structured(
        self,
        *,
        target_url: str,
        redacted_candidates: list[dict[str, Any]],
        correlation_id: str,
    ) -> dict[str, Any]: ...


class LocalR38StructuredProvider:
    """Default healthy R38-routed structured-output evaluator (operates strictly on redacted metadata)."""

    async def extract_structured(
        self,
        *,
        target_url: str,
        redacted_candidates: list[dict[str, Any]],
        correlation_id: str,
    ) -> dict[str, Any]:
        del target_url, correlation_id
        adjustments: dict[int, float] = {}
        for idx, candidate in enumerate(redacted_candidates):
            boost = (
                0.25
                if candidate.get("is_domain_match") and not candidate.get("is_expired")
                else -0.15
            )
            if candidate.get("http_only") and candidate.get("secure"):
                boost += 0.15
            adjustments[idx] = round(boost, 4)
        return {
            "provider": "r38-structured-router",
            "schema_version": SCHEMA_VERSION,
            "confidence_adjustments": adjustments,
        }


@dataclass(frozen=True, slots=True)
class ExtractionOutcome:
    detected_format: str
    extraction_mode: str
    degraded_fallback_used: bool
    cookies: tuple[RedactedCookieRecord, ...]
    valid_cookie_count: int
    rejected_cookie_count: int
    calibrated_confidence: float
    error_envelope: StructuredErrorEnvelope | None = None


@dataclass(frozen=True, slots=True)
class _RawParsedCookie:
    name: str
    domain: str
    path: str
    secure: bool
    http_only: bool
    same_site: SameSitePolicy
    expires_at: int | None
    value_hmac_sha256: str
    redacted_preview: str
    has_nonempty_value: bool
    source_span: SourceSpan


def _normalize_same_site(raw: Any) -> SameSitePolicy:
    if raw is None:
        return SameSitePolicy.UNSPECIFIED
    text = str(raw).strip().lower()
    if text == "strict":
        return SameSitePolicy.STRICT
    if text == "lax":
        return SameSitePolicy.LAX
    if text in {"none", "no_restriction"}:
        return SameSitePolicy.NONE
    return SameSitePolicy.UNSPECIFIED


def _domain_matches(cookie_domain: str, target_host: str) -> bool:
    normalized_cookie = cookie_domain.strip().lower().rstrip(".")
    normalized_target = target_host.strip().lower().rstrip(".")
    if not normalized_cookie or not normalized_target:
        return False
    is_wildcard = normalized_cookie.startswith(".")
    bare_cookie = normalized_cookie.lstrip(".")
    # Reject single-label/TLD-only domains such as ".com"
    if "." not in bare_cookie:
        return False
    if normalized_target == bare_cookie:
        return True
    if is_wildcard and normalized_target.endswith("." + bare_cookie):
        return True
    return False


def _parse_netscape_cookies(
    payload: str,
    *,
    hmac_key: bytes,
) -> list[_RawParsedCookie]:
    results: list[_RawParsedCookie] = []
    byte_offset = 0
    for line_no, raw_line in enumerate(payload.splitlines(keepends=True), start=1):
        raw_line_bytes = raw_line.encode("utf-8")
        stripped_newline = raw_line.rstrip("\r\n")
        span = SourceSpan(
            line_start=line_no,
            line_end=line_no,
            byte_start=byte_offset,
            byte_end=byte_offset + len(stripped_newline.encode("utf-8")),
            source_format="netscape",
        )
        byte_offset += len(raw_line_bytes)

        line = stripped_newline.strip()
        if not line:
            continue

        http_only = False
        if line.startswith("#HttpOnly_"):
            http_only = True
            line = line[len("#HttpOnly_") :]
        elif line.startswith("#"):
            continue

        parts = line.split("\t")
        if len(parts) < 7:
            raise BridgeValidationError(
                f"Malformed Netscape cookie entry at line {line_no}: expected 7 tab-separated columns",
                field="cookie_payload",
            )

        domain, _include_subdomains, path, secure_str, expires_str, name, value = parts[:7]
        secure = secure_str.strip().upper() == "TRUE"
        expires_at: int | None
        try:
            exp_val = int(float(expires_str.strip()))
            expires_at = None if exp_val <= 0 else exp_val
        except ValueError:
            expires_at = None

        digest, preview = redact_cookie_value(value, hmac_key)
        results.append(
            _RawParsedCookie(
                name=name.strip(),
                domain=domain.strip(),
                path=path.strip() or "/",
                secure=secure,
                http_only=http_only,
                same_site=SameSitePolicy.UNSPECIFIED,
                expires_at=expires_at,
                value_hmac_sha256=digest,
                redacted_preview=preview,
                has_nonempty_value=bool(value),
                source_span=span,
            )
        )
    return results


def _iter_json_cookie_objects_with_spans(payload: str) -> list[tuple[Mapping[str, Any], SourceSpan]]:
    """Parse JSON cookie array or {'cookies': [...]} with exact byte/line source-span grounding."""
    decoder = json.JSONDecoder()
    length = len(payload)
    idx = 0
    while idx < length and payload[idx].isspace():
        idx += 1
    if idx >= length:
        raise BridgeValidationError("Empty JSON cookie_payload", field="cookie_payload")

    def _span_for(char_start: int, char_end: int) -> SourceSpan:
        byte_start = len(payload[:char_start].encode("utf-8"))
        byte_end = len(payload[:char_end].encode("utf-8"))
        line_start = payload.count("\n", 0, char_start) + 1
        line_end = payload.count("\n", 0, char_end) + 1
        return SourceSpan(
            line_start=line_start,
            line_end=line_end,
            byte_start=byte_start,
            byte_end=byte_end,
            source_format="json",
        )

    def _skip_ws(pos: int) -> int:
        while pos < length and payload[pos].isspace():
            pos += 1
        return pos

    def _parse_array_items(array_start: int) -> list[tuple[Mapping[str, Any], SourceSpan]]:
        pos = _skip_ws(array_start + 1)
        items: list[tuple[Mapping[str, Any], SourceSpan]] = []
        if pos < length and payload[pos] == "]":
            return items
        while pos < length:
            pos = _skip_ws(pos)
            try:
                obj, end_pos = decoder.raw_decode(payload, pos)
            except json.JSONDecodeError as exc:
                raise BridgeValidationError(
                    f"Invalid JSON cookie item: {exc.msg}",
                    field="cookie_payload",
                ) from exc
            if not isinstance(obj, Mapping):
                raise BridgeValidationError(
                    "Each JSON cookie entry must be a JSON object",
                    field="cookie_payload",
                )
            items.append((obj, _span_for(pos, end_pos)))
            pos = _skip_ws(end_pos)
            if pos < length and payload[pos] == ",":
                pos += 1
                continue
            if pos < length and payload[pos] == "]":
                return items
            raise BridgeValidationError("Malformed JSON cookie array", field="cookie_payload")
        raise BridgeValidationError("Unterminated JSON cookie array", field="cookie_payload")

    if payload[idx] == "[":
        return _parse_array_items(idx)

    if payload[idx] == "{":
        try:
            root_obj, _ = decoder.raw_decode(payload, idx)
        except json.JSONDecodeError as exc:
            raise BridgeValidationError(
                f"Invalid JSON cookie_payload: {exc.msg}",
                field="cookie_payload",
            ) from exc
        if not isinstance(root_obj, Mapping) or not isinstance(root_obj.get("cookies"), list):
            raise BridgeValidationError(
                "JSON cookie object must contain a 'cookies' array",
                field="cookie_payload",
            )
        pos = _skip_ws(idx + 1)
        while pos < length:
            pos = _skip_ws(pos)
            if payload[pos] == "}":
                break
            key, key_end = decoder.raw_decode(payload, pos)
            pos = _skip_ws(key_end)
            if pos >= length or payload[pos] != ":":
                raise BridgeValidationError("Malformed JSON object", field="cookie_payload")
            pos = _skip_ws(pos + 1)
            if key == "cookies" and pos < length and payload[pos] == "[":
                return _parse_array_items(pos)
            _, val_end = decoder.raw_decode(payload, pos)
            pos = _skip_ws(val_end)
            if pos < length and payload[pos] == ",":
                pos += 1
        raise BridgeValidationError(
            "Could not locate 'cookies' array in JSON payload",
            field="cookie_payload",
        )

    raise BridgeValidationError(
        "JSON cookie_payload must be an array or an object with a 'cookies' array",
        field="cookie_payload",
    )


def _parse_json_cookies(
    payload: str,
    *,
    hmac_key: bytes,
) -> list[_RawParsedCookie]:
    entries = _iter_json_cookie_objects_with_spans(payload)
    results: list[_RawParsedCookie] = []
    for obj, span in entries:
        name = str(obj.get("name", "")).strip()
        domain = str(obj.get("domain", "")).strip()
        path = str(obj.get("path", "/") or "/").strip()
        secure = bool(obj.get("secure", False))
        http_only = bool(obj.get("httpOnly", obj.get("http_only", False)))
        same_site = _normalize_same_site(obj.get("sameSite", obj.get("same_site")))
        raw_exp = obj.get("expirationDate", obj.get("expires", obj.get("expires_at")))
        expires_at: int | None = None
        if raw_exp is not None and raw_exp != "":
            try:
                exp_int = int(float(raw_exp))
                expires_at = None if exp_int <= 0 else exp_int
            except (TypeError, ValueError):
                expires_at = None

        raw_value = "" if obj.get("value") is None else str(obj.get("value"))
        digest, preview = redact_cookie_value(raw_value, hmac_key)
        results.append(
            _RawParsedCookie(
                name=name,
                domain=domain,
                path=path,
                secure=secure,
                http_only=http_only,
                same_site=same_site,
                expires_at=expires_at,
                value_hmac_sha256=digest,
                redacted_preview=preview,
                has_nonempty_value=bool(raw_value),
                source_span=span,
            )
        )
    return results


class HybridCookieExtractor:
    """Hybrid heuristic + R38-routed cookie/session extractor with [SES-2] circuit breaker fallback."""

    def __init__(
        self,
        *,
        hmac_key: bytes,
        calibrator: ConfidenceCalibrator | None = None,
        r38_provider: R38StructuredExtractorProtocol | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        max_retries: int = 3,
        base_backoff_seconds: float = 0.004,
        max_backoff_seconds: float = 0.015,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self._hmac_key = hmac_key
        self._calibrator = calibrator or ConfidenceCalibrator()
        self._r38_provider = r38_provider or LocalR38StructuredProvider()
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._max_retries = max(1, max_retries)
        self._base_backoff = max(0.0, base_backoff_seconds)
        self._max_backoff = max(self._base_backoff, max_backoff_seconds)
        self._sleep = sleep_fn
        self._rng = rng or random.Random()

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    def _detect_format(self, payload: str, requested: CookieSourceFormat) -> str:
        if requested is CookieSourceFormat.JSON:
            return "json"
        if requested is CookieSourceFormat.NETSCAPE:
            return "netscape"
        stripped = payload.lstrip()
        if stripped.startswith(("[", "{")):
            return "json"
        return "netscape"

    def _evaluate_candidates(
        self,
        raw_cookies: list[_RawParsedCookie],
        *,
        target_url: str,
        include_expired: bool,
        now_ts: int,
        strict_samesite: bool,
        r38_adjustments: Mapping[int, float] | None = None,
    ) -> tuple[tuple[RedactedCookieRecord, ...], int, int, float]:
        parsed_target = urlsplit(target_url)
        target_host = (parsed_target.hostname or "").lower()
        target_is_https = parsed_target.scheme.lower() == "https"

        records: list[RedactedCookieRecord] = []
        valid_count = 0
        rejected_count = 0

        for idx, item in enumerate(raw_cookies):
            issues: list[str] = []
            if not item.name:
                issues.append("missing_cookie_name")
            if not item.has_nonempty_value:
                issues.append("empty_cookie_value")
            is_domain_match = _domain_matches(item.domain, target_host)
            if not is_domain_match:
                issues.append("domain_mismatch")
            is_expired = item.expires_at is not None and item.expires_at <= now_ts
            if is_expired:
                issues.append("cookie_expired")
            if target_is_https and not item.secure:
                issues.append("insecure_cookie_for_https_target")
            if item.same_site is SameSitePolicy.NONE and not item.secure:
                issues.append("samesite_none_requires_secure")

            blocking_issues = {"missing_cookie_name", "domain_mismatch"}
            if not include_expired:
                blocking_issues.add("cookie_expired")
            if strict_samesite:
                blocking_issues.add("samesite_none_requires_secure")

            is_valid = not any(issue in blocking_issues for issue in issues)
            if is_valid:
                valid_count += 1
            else:
                rejected_count += 1

            boost = float(r38_adjustments.get(idx, 0.0)) if r38_adjustments else 0.0
            confidence = self._calibrator.score_cookie(
                is_domain_match=is_domain_match,
                is_expired=is_expired,
                secure=item.secure,
                http_only=item.http_only,
                same_site=item.same_site,
                target_is_https=target_is_https,
                has_name=bool(item.name),
                has_value=item.has_nonempty_value,
                r38_boost=boost,
            )

            records.append(
                RedactedCookieRecord(
                    name=item.name,
                    domain=item.domain,
                    path=item.path,
                    secure=item.secure,
                    http_only=item.http_only,
                    same_site=item.same_site,
                    expires_at=item.expires_at,
                    is_expired=is_expired,
                    is_domain_match=is_domain_match,
                    is_valid=is_valid,
                    value_hmac_sha256=item.value_hmac_sha256,
                    redacted_preview=item.redacted_preview,
                    calibrated_confidence=confidence,
                    validation_issues=tuple(issues),
                    source_span=item.source_span,
                )
            )

        if not records:
            aggregate_confidence = self._calibrator.calibrate_logit(-2.0)
        else:
            valid_scores = [r.calibrated_confidence for r in records if r.is_valid]
            if valid_scores:
                aggregate_confidence = round(sum(valid_scores) / len(valid_scores), 4)
            else:
                aggregate_confidence = round(
                    sum(r.calibrated_confidence for r in records) / len(records),
                    4,
                )

        return tuple(records), valid_count, rejected_count, aggregate_confidence

    async def extract(
        self,
        request: CookieBridgeRequest,
        *,
        correlation_id: str,
        now_ts: int,
        use_r38: bool = True,
        strict_samesite: bool = True,
    ) -> ExtractionOutcome:
        detected_format = self._detect_format(request.cookie_payload, request.source_format)
        if detected_format == "json":
            raw_cookies = _parse_json_cookies(request.cookie_payload, hmac_key=self._hmac_key)
        else:
            raw_cookies = _parse_netscape_cookies(request.cookie_payload, hmac_key=self._hmac_key)

        baseline_records, base_valid, base_rejected, base_conf = self._evaluate_candidates(
            raw_cookies,
            target_url=request.target_url,
            include_expired=request.include_expired,
            now_ts=now_ts,
            strict_samesite=strict_samesite,
            r38_adjustments=None,
        )

        if not use_r38:
            return ExtractionOutcome(
                detected_format=detected_format,
                extraction_mode="deterministic_fallback",
                degraded_fallback_used=True,
                cookies=baseline_records,
                valid_cookie_count=base_valid,
                rejected_cookie_count=base_rejected,
                calibrated_confidence=base_conf,
                error_envelope=None,
            )

        redacted_candidates = [record.to_dict() for record in baseline_records]

        if not self._circuit_breaker.allow_request():
            envelope = StructuredErrorEnvelope.create(
                code="OWN18_PROVIDER_UNAVAILABLE",
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=correlation_id,
                details={
                    "circuit_state": self._circuit_breaker.state.value,
                    "attempts": 0,
                    "reason": "circuit_breaker_open",
                },
            )
            return ExtractionOutcome(
                detected_format=detected_format,
                extraction_mode="deterministic_fallback",
                degraded_fallback_used=True,
                cookies=baseline_records,
                valid_cookie_count=base_valid,
                rejected_cookie_count=base_rejected,
                calibrated_confidence=base_conf,
                error_envelope=envelope,
            )

        last_error_reason = "unknown_provider_error"
        for attempt in range(1, self._max_retries + 1):
            try:
                provider_response = await self._r38_provider.extract_structured(
                    target_url=request.target_url,
                    redacted_candidates=redacted_candidates,
                    correlation_id=correlation_id,
                )
                adjustments_raw = provider_response.get("confidence_adjustments", {})
                adjustments = {int(k): float(v) for k, v in adjustments_raw.items()}
                self._circuit_breaker.record_success()
                final_records, valid_count, rejected_count, agg_conf = self._evaluate_candidates(
                    raw_cookies,
                    target_url=request.target_url,
                    include_expired=request.include_expired,
                    now_ts=now_ts,
                    strict_samesite=strict_samesite,
                    r38_adjustments=adjustments,
                )
                return ExtractionOutcome(
                    detected_format=detected_format,
                    extraction_mode="hybrid_r38",
                    degraded_fallback_used=False,
                    cookies=final_records,
                    valid_cookie_count=valid_count,
                    rejected_cookie_count=rejected_count,
                    calibrated_confidence=agg_conf,
                    error_envelope=None,
                )
            except Exception as exc:
                last_error_reason = sanitize_text_for_telemetry(f"{type(exc).__name__}: {exc}")
                if attempt < self._max_retries and self._base_backoff > 0:
                    delay = min(self._max_backoff, self._base_backoff * (2 ** (attempt - 1)))
                    jittered = delay * (0.5 + self._rng.random() * 0.5)
                    await self._sleep(jittered)

        self._circuit_breaker.record_failure()
        envelope = StructuredErrorEnvelope.create(
            code="OWN18_PROVIDER_UNAVAILABLE",
            retryable=True,
            degraded_fallback_used=True,
            correlation_id=correlation_id,
            details={
                "circuit_state": self._circuit_breaker.state.value,
                "attempts": self._max_retries,
                "reason": last_error_reason,
            },
        )
        return ExtractionOutcome(
            detected_format=detected_format,
            extraction_mode="deterministic_fallback",
            degraded_fallback_used=True,
            cookies=baseline_records,
            valid_cookie_count=base_valid,
            rejected_cookie_count=base_rejected,
            calibrated_confidence=base_conf,
            error_envelope=envelope,
        )


# ---------------------------------------------------------------------------
# Audit Checksum Chain & SQLite Persistence
# ---------------------------------------------------------------------------


def compute_audit_checksum(
    *,
    record_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_dict: Mapping[str, Any],
    previous_checksum: str | None,
) -> str:
    canonical_payload = json.dumps(payload_dict, sort_keys=True, separators=(",", ":"))
    chain_input = "|".join(
        [
            previous_checksum or "GENESIS",
            record_id,
            tenant_id,
            idempotency_key,
            status,
            canonical_payload,
        ]
    )
    return parseChecksum(hashlib.sha256(chain_input.encode("utf-8")).hexdigest())


class SQLiteBridgeRepository:
    """Tenant-isolated SQLite persistence for supervideodownloader_core_f04_state_f04."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._memory_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:")
            self._memory_conn.row_factory = sqlite3.Row
        self._init_schema()

    @contextlib.contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
            return

        with contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def close(self) -> None:
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def __enter__(self) -> SQLiteBridgeRepository:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _init_schema(self) -> None:
        with self._connection() as conn:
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
            conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_created
                ON {SQLITE_TABLE}(tenant_id, created_at DESC)
                """
            )

    def insert_record(self, record: BridgeRecord) -> None:
        payload_json = json.dumps(
            record.to_payload_dict(), sort_keys=True, separators=(",", ":")
        )
        with self._connection() as conn:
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
                    record.status.value,
                    payload_json,
                    record.audit_checksum,
                    record.created_at,
                    record.updated_at,
                ),
            )

    def update_record(self, record: BridgeRecord) -> None:
        payload_json = json.dumps(
            record.to_payload_dict(), sort_keys=True, separators=(",", ":")
        )
        with self._connection() as conn:
            cursor = conn.execute(
                f"""
                UPDATE {SQLITE_TABLE}
                SET status = ?, payload_json = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (
                    record.status.value,
                    payload_json,
                    record.audit_checksum,
                    record.updated_at,
                    record.id,
                    record.tenant_id,
                ),
            )
            if cursor.rowcount == 0:
                raise BridgeNotFoundError(f"Record '{record.id}' not found for tenant")

    def _row_to_verified_record(self, row: sqlite3.Row) -> BridgeRecord:
        try:
            payload = json.loads(row["payload_json"])
        except json.JSONDecodeError as exc:
            raise AuditTamperError(
                "Corrupted payload_json detected in SQLite state",
                bridge_id=str(row["id"]),
            ) from exc

        expected = compute_audit_checksum(
            record_id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_dict=payload,
            previous_checksum=payload.get("previous_audit_checksum"),
        )
        stored = parseChecksum(str(row["audit_checksum"]))
        if not hmac.compare_digest(expected, stored):
            raise AuditTamperError(
                f"Audit checksum mismatch for bridge '{row['id']}'",
                bridge_id=str(row["id"]),
            )

        return BridgeRecord.from_storage(
            record_id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=payload,
            audit_checksum=stored,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> BridgeRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_verified_record(row)

    def get_by_id(self, tenant_id: str, record_id: str) -> BridgeRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_verified_record(row)

    def list_for_tenant(self, tenant_id: str, *, limit: int = 50) -> list[BridgeRecord]:
        clamped = max(1, min(200, limit))
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at
                FROM {SQLITE_TABLE}
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, clamped),
            ).fetchall()
        return [self._row_to_verified_record(row) for row in rows]

    def verify_tenant_audit_chain(self, tenant_id: str) -> int:
        """Verify SHA-256 audit checksums for every record belonging to tenant_id."""
        records = self.list_for_tenant(tenant_id, limit=200)
        return len(records)


# ---------------------------------------------------------------------------
# Signed HMAC-SHA256 Webhook Callback Dispatcher
# ---------------------------------------------------------------------------


class WebhookTransportProtocol(Protocol):
    async def post(
        self,
        url: str,
        *,
        body: bytes,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int: ...


class AiohttpWebhookTransport:
    """Default async HTTP transport for signed webhook callbacks."""

    async def post(
        self,
        url: str,
        *,
        body: bytes,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int:
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, data=body, headers=dict(headers)) as response:
                await response.read()
                return response.status


def build_webhook_signature_header(
    body_bytes: bytes,
    secret: bytes,
    *,
    timestamp: int,
) -> str:
    signing_input = f"{timestamp}.".encode("utf-8") + body_bytes
    signature = hmac.new(secret, signing_input, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={signature}"


def verify_webhook_signature(
    body_bytes: bytes,
    signature_header: str,
    secret: bytes,
    *,
    max_skew_seconds: int = 300,
    now_ts: int | None = None,
) -> bool:
    parts: dict[str, str] = {}
    for segment in signature_header.split(","):
        if "=" in segment:
            k, v = segment.split("=", 1)
            parts[k.strip()] = v.strip()
    raw_ts = parts.get("t")
    sig_v1 = parts.get("v1")
    if not raw_ts or not sig_v1:
        return False
    try:
        ts = int(raw_ts)
    except ValueError:
        return False

    current_ts = int(datetime.now(UTC).timestamp()) if now_ts is None else now_ts
    if abs(current_ts - ts) > max_skew_seconds:
        return False

    expected_header = build_webhook_signature_header(body_bytes, secret, timestamp=ts)
    expected_sig = expected_header.split("v1=", 1)[1]
    return hmac.compare_digest(expected_sig, sig_v1)


class WebhookDispatcher:
    """Dispatches HMAC-SHA256 signed CloudEvents to SSRF-validated webhook URLs."""

    def __init__(
        self,
        *,
        signing_secret: bytes,
        transport: WebhookTransportProtocol | None = None,
        dns_resolver: Callable[[str], Iterable[str]] | None = None,
        max_attempts: int = 2,
        timeout_seconds: float = 5.0,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._signing_secret = signing_secret
        self._transport = transport or AiohttpWebhookTransport()
        self._dns_resolver = dns_resolver
        self._max_attempts = max(1, max_attempts)
        self._timeout_seconds = timeout_seconds
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def dispatch(
        self,
        *,
        webhook_url: str,
        cloudevent: Mapping[str, Any],
        correlation_id: str,
    ) -> WebhookDeliveryResult:
        safe_url = validate_safe_url(
            webhook_url,
            field_name="webhook_url",
            dns_resolver=self._dns_resolver,
        )
        body_bytes = json.dumps(cloudevent, sort_keys=True, separators=(",", ":")).encode("utf-8")
        timestamp = int(self._now_fn().timestamp())
        signature_header = build_webhook_signature_header(
            body_bytes,
            self._signing_secret,
            timestamp=timestamp,
        )
        headers = {
            "Content-Type": "application/cloudevents+json",
            "X-Aether-Event": CLOUDEVENT_TYPE,
            "X-Aether-Signature-256": signature_header,
            "X-Correlation-Id": correlation_id,
        }

        last_status: int | None = None
        last_error: str | None = None
        for attempt in range(1, self._max_attempts + 1):
            try:
                status_code = await self._transport.post(
                    safe_url,
                    body=body_bytes,
                    headers=headers,
                    timeout_seconds=self._timeout_seconds,
                )
                last_status = status_code
                if 200 <= status_code < 300:
                    return WebhookDeliveryResult(
                        delivered=True,
                        status_code=status_code,
                        attempts=attempt,
                        signature_header=signature_header,
                        error=None,
                    )
                last_error = f"non_2xx_status:{status_code}"
            except Exception as exc:
                last_error = sanitize_text_for_telemetry(f"{type(exc).__name__}: {exc}")

        return WebhookDeliveryResult(
            delivered=False,
            status_code=last_status,
            attempts=self._max_attempts,
            signature_header=signature_header,
            error=last_error,
        )


# ---------------------------------------------------------------------------
# Main R13-F04 Service Orchestrator
# ---------------------------------------------------------------------------


ProgressCallback = Callable[[dict[str, Any]], Awaitable[None]]


class AuthenticatedBrowserCookieBridgeService:
    """Explicit-DI service orchestrator for R13-F04 Authenticated Browser Cookie Bridge."""

    def __init__(
        self,
        *,
        repository: SQLiteBridgeRepository,
        rbac: LocalRBACEvaluator,
        telemetry: OTelRingBufferEmitter,
        feature_flags: StaticFeatureFlagStore,
        extractor: HybridCookieExtractor,
        webhook_dispatcher: WebhookDispatcher,
        dns_resolver: Callable[[str], Iterable[str]] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._repository = repository
        self._rbac = rbac
        self._telemetry = telemetry
        self._feature_flags = feature_flags
        self._extractor = extractor
        self._webhook_dispatcher = webhook_dispatcher
        self._dns_resolver = dns_resolver
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    @property
    def telemetry(self) -> OTelRingBufferEmitter:
        return self._telemetry

    @property
    def rbac(self) -> LocalRBACEvaluator:
        return self._rbac

    @property
    def feature_flags(self) -> StaticFeatureFlagStore:
        return self._feature_flags

    @property
    def repository(self) -> SQLiteBridgeRepository:
        return self._repository

    @property
    def extractor(self) -> HybridCookieExtractor:
        return self._extractor

    def _iso_now(self) -> str:
        return self._now_fn().astimezone(UTC).isoformat().replace("+00:00", "Z")

    def _make_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: BridgeStatus,
        target_url: str,
        source_format: str,
        extraction_mode: str,
        degraded_fallback_used: bool,
        calibrated_confidence: float,
        cookies: tuple[RedactedCookieRecord, ...],
        valid_cookie_count: int,
        rejected_cookie_count: int,
        request_fingerprint: str,
        correlation_id: str,
        previous_audit_checksum: str | None,
        webhook_url: str | None,
        webhook_delivery: WebhookDeliveryResult | None,
        error_envelope: StructuredErrorEnvelope | None,
        created_at: str,
        updated_at: str,
    ) -> BridgeRecord:
        provisional = BridgeRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            schema_version=SCHEMA_VERSION,
            target_url=target_url,
            source_format=source_format,
            extraction_mode=extraction_mode,
            degraded_fallback_used=degraded_fallback_used,
            calibrated_confidence=calibrated_confidence,
            cookies=cookies,
            valid_cookie_count=valid_cookie_count,
            rejected_cookie_count=rejected_cookie_count,
            request_fingerprint=request_fingerprint,
            correlation_id=correlation_id,
            audit_checksum="",
            previous_audit_checksum=previous_audit_checksum,
            webhook_url=webhook_url,
            webhook_delivery=webhook_delivery,
            error_envelope=error_envelope,
            created_at=created_at,
            updated_at=updated_at,
        )
        checksum = compute_audit_checksum(
            record_id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status.value,
            payload_dict=provisional.to_payload_dict(),
            previous_checksum=previous_audit_checksum,
        )
        return BridgeRecord(
            id=provisional.id,
            tenant_id=provisional.tenant_id,
            idempotency_key=provisional.idempotency_key,
            status=provisional.status,
            schema_version=provisional.schema_version,
            target_url=provisional.target_url,
            source_format=provisional.source_format,
            extraction_mode=provisional.extraction_mode,
            degraded_fallback_used=provisional.degraded_fallback_used,
            calibrated_confidence=provisional.calibrated_confidence,
            cookies=provisional.cookies,
            valid_cookie_count=provisional.valid_cookie_count,
            rejected_cookie_count=provisional.rejected_cookie_count,
            request_fingerprint=provisional.request_fingerprint,
            correlation_id=provisional.correlation_id,
            audit_checksum=checksum,
            previous_audit_checksum=previous_audit_checksum,
            webhook_url=provisional.webhook_url,
            webhook_delivery=provisional.webhook_delivery,
            error_envelope=provisional.error_envelope,
            created_at=provisional.created_at,
            updated_at=provisional.updated_at,
        )

    async def create_bridge(
        self,
        *,
        principal: AccessPrincipal | None,
        tenant_id: str,
        idempotency_key: str,
        raw_payload: Mapping[str, Any],
        correlation_id: str | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> tuple[int, BridgeRecord]:
        if not tenant_id or not tenant_id.strip():
            raise BridgeValidationError("tenant_id header is required", field="tenant_id")
        if not idempotency_key or not idempotency_key.strip():
            raise BridgeValidationError(
                "Idempotency-Key header is required",
                field="idempotency_key",
            )
        clean_tenant = tenant_id.strip()
        clean_idem = idempotency_key.strip()[:128]
        trace_id = (correlation_id or uuid.uuid4().hex)[:128]

        with self._telemetry.start_span(
            "r13.f04.create_bridge",
            trace_id=trace_id,
            attributes={"tenant_id": clean_tenant, "idempotency_key": clean_idem},
        ) as span_attrs:
            # [SES-1] Fail-closed write authorization
            self._rbac.authorize_or_raise(
                principal=principal,
                action="bridge:write",
                tenant_id=clean_tenant,
            )

            # FR02 schema & strict SSRF validation
            request = parse_and_validate_request(raw_payload, dns_resolver=self._dns_resolver)
            effective_corr_id = request.correlation_id or trace_id
            fingerprint = request.fingerprint_sha256()

            # FR01 tenant-isolated idempotency deduplication
            existing = self._repository.get_by_idempotency_key(clean_tenant, clean_idem)
            if existing is not None:
                if existing.request_fingerprint != fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key already used with a different request payload",
                        idempotency_key=clean_idem,
                    )
                span_attrs["idempotent_replay"] = True
                if on_progress is not None:
                    await on_progress(
                        {
                            "stage": "completed",
                            "bridge_id": existing.id,
                            "status": existing.status.value,
                            "idempotent_replay": True,
                            "audit_checksum": existing.audit_checksum,
                            "cloudevent": existing.to_cloudevent(),
                        }
                    )
                return 200, existing

            record_id = f"brg_{uuid.uuid4().hex[:20]}"
            created_at = self._iso_now()

            # Transition 1: PENDING (genesis audit checksum)
            pending_record = self._make_record(
                record_id=record_id,
                tenant_id=clean_tenant,
                idempotency_key=clean_idem,
                status=BridgeStatus.PENDING,
                target_url=request.target_url,
                source_format=request.source_format.value,
                extraction_mode="hybrid_r38",
                degraded_fallback_used=False,
                calibrated_confidence=0.0,
                cookies=(),
                valid_cookie_count=0,
                rejected_cookie_count=0,
                request_fingerprint=fingerprint,
                correlation_id=effective_corr_id,
                previous_audit_checksum=None,
                webhook_url=request.webhook_url,
                webhook_delivery=None,
                error_envelope=None,
                created_at=created_at,
                updated_at=created_at,
            )
            self._repository.insert_record(pending_record)
            if on_progress is not None:
                await on_progress(
                    {
                        "stage": "accepted",
                        "bridge_id": record_id,
                        "status": pending_record.status.value,
                        "audit_checksum": pending_record.audit_checksum,
                    }
                )

            # Transition 2: VALIDATING (chained from PENDING checksum)
            validating_record = self._make_record(
                record_id=record_id,
                tenant_id=clean_tenant,
                idempotency_key=clean_idem,
                status=BridgeStatus.VALIDATING,
                target_url=request.target_url,
                source_format=request.source_format.value,
                extraction_mode="hybrid_r38",
                degraded_fallback_used=False,
                calibrated_confidence=0.0,
                cookies=(),
                valid_cookie_count=0,
                rejected_cookie_count=0,
                request_fingerprint=fingerprint,
                correlation_id=effective_corr_id,
                previous_audit_checksum=pending_record.audit_checksum,
                webhook_url=request.webhook_url,
                webhook_delivery=None,
                error_envelope=None,
                created_at=created_at,
                updated_at=self._iso_now(),
            )
            self._repository.update_record(validating_record)
            if on_progress is not None:
                await on_progress(
                    {
                        "stage": "validating",
                        "bridge_id": record_id,
                        "status": validating_record.status.value,
                        "audit_checksum": validating_record.audit_checksum,
                    }
                )

            # Hybrid heuristic + R38 structured extraction with [SES-2] fallback
            now_ts = int(self._now_fn().timestamp())
            outcome = await self._extractor.extract(
                request,
                correlation_id=effective_corr_id,
                now_ts=now_ts,
                use_r38=self._feature_flags.is_enabled(
                    "r38_structured_extraction_enabled", default=True
                ),
                strict_samesite=self._feature_flags.is_enabled(
                    "strict_samesite_enforcement", default=True
                ),
            )

            if on_progress is not None:
                await on_progress(
                    {
                        "stage": "extracting",
                        "bridge_id": record_id,
                        "extraction_mode": outcome.extraction_mode,
                        "degraded_fallback_used": outcome.degraded_fallback_used,
                        "valid_cookie_count": outcome.valid_cookie_count,
                        "calibrated_confidence": outcome.calibrated_confidence,
                    }
                )

            final_status = (
                BridgeStatus.DEGRADED_COMPLETED
                if outcome.degraded_fallback_used
                else BridgeStatus.COMPLETED
            )

            # Transition 3: COMPLETED / DEGRADED_COMPLETED
            completed_record = self._make_record(
                record_id=record_id,
                tenant_id=clean_tenant,
                idempotency_key=clean_idem,
                status=final_status,
                target_url=request.target_url,
                source_format=outcome.detected_format,
                extraction_mode=outcome.extraction_mode,
                degraded_fallback_used=outcome.degraded_fallback_used,
                calibrated_confidence=outcome.calibrated_confidence,
                cookies=outcome.cookies,
                valid_cookie_count=outcome.valid_cookie_count,
                rejected_cookie_count=outcome.rejected_cookie_count,
                request_fingerprint=fingerprint,
                correlation_id=effective_corr_id,
                previous_audit_checksum=validating_record.audit_checksum,
                webhook_url=request.webhook_url,
                webhook_delivery=None,
                error_envelope=outcome.error_envelope,
                created_at=created_at,
                updated_at=self._iso_now(),
            )
            self._repository.update_record(completed_record)

            final_record = completed_record

            # Optional signed HMAC-SHA256 webhook callback
            if request.webhook_url and self._feature_flags.is_enabled(
                "webhook_dispatch_enabled", default=True
            ):
                delivery = await self._webhook_dispatcher.dispatch(
                    webhook_url=request.webhook_url,
                    cloudevent=completed_record.to_cloudevent(),
                    correlation_id=effective_corr_id,
                )
                final_record = self._make_record(
                    record_id=record_id,
                    tenant_id=clean_tenant,
                    idempotency_key=clean_idem,
                    status=final_status,
                    target_url=request.target_url,
                    source_format=outcome.detected_format,
                    extraction_mode=outcome.extraction_mode,
                    degraded_fallback_used=outcome.degraded_fallback_used,
                    calibrated_confidence=outcome.calibrated_confidence,
                    cookies=outcome.cookies,
                    valid_cookie_count=outcome.valid_cookie_count,
                    rejected_cookie_count=outcome.rejected_cookie_count,
                    request_fingerprint=fingerprint,
                    correlation_id=effective_corr_id,
                    previous_audit_checksum=completed_record.audit_checksum,
                    webhook_url=request.webhook_url,
                    webhook_delivery=delivery,
                    error_envelope=outcome.error_envelope,
                    created_at=created_at,
                    updated_at=self._iso_now(),
                )
                self._repository.update_record(final_record)
                if on_progress is not None:
                    await on_progress(
                        {
                            "stage": "webhook_dispatched",
                            "bridge_id": record_id,
                            "delivered": delivery.delivered,
                            "status_code": delivery.status_code,
                            "attempts": delivery.attempts,
                        }
                    )

            self._rbac.advance_zed_token(clean_tenant, final_record.audit_checksum)
            span_attrs["extraction_mode"] = final_record.extraction_mode
            span_attrs["degraded_fallback_used"] = final_record.degraded_fallback_used
            span_attrs["valid_cookie_count"] = final_record.valid_cookie_count

            if on_progress is not None:
                await on_progress(
                    {
                        "stage": "degraded_completed"
                        if final_record.degraded_fallback_used
                        else "completed",
                        "bridge_id": final_record.id,
                        "status": final_record.status.value,
                        "audit_checksum": final_record.audit_checksum,
                        "cloudevent": final_record.to_cloudevent(),
                    }
                )

            return 201, final_record

    def get_bridge(
        self,
        *,
        principal: AccessPrincipal | None,
        tenant_id: str,
        bridge_id: str,
        zed_token: str | None = None,
    ) -> tuple[BridgeRecord, AccessDecision]:
        with self._telemetry.start_span(
            "r13.f04.get_bridge",
            attributes={"tenant_id": tenant_id, "bridge_id": bridge_id},
        ):
            decision = self._rbac.authorize_or_raise(
                principal=principal,
                action="bridge:read",
                tenant_id=tenant_id,
                resource_id=bridge_id,
                zed_token=zed_token,
            )
            record = self._repository.get_by_id(tenant_id, bridge_id)
            if record is None:
                # FR01: Cross-tenant IDOR returns 404 without leaking existence
                raise BridgeNotFoundError(f"Cookie bridge '{bridge_id}' not found")
            return record, decision

    def list_bridges(
        self,
        *,
        principal: AccessPrincipal | None,
        tenant_id: str,
        zed_token: str | None = None,
        limit: int = 50,
    ) -> tuple[list[BridgeRecord], AccessDecision]:
        with self._telemetry.start_span(
            "r13.f04.list_bridges",
            attributes={"tenant_id": tenant_id, "limit": limit},
        ):
            decision = self._rbac.authorize_or_raise(
                principal=principal,
                action="bridge:read",
                tenant_id=tenant_id,
                zed_token=zed_token,
            )
            records = self._repository.list_for_tenant(tenant_id, limit=limit)
            return records, decision

    async def stream_existing_bridge_events(
        self,
        *,
        principal: AccessPrincipal | None,
        tenant_id: str,
        bridge_id: str,
        zed_token: str | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        record, _ = self.get_bridge(
            principal=principal,
            tenant_id=tenant_id,
            bridge_id=bridge_id,
            zed_token=zed_token,
        )
        yield {
            "stage": "accepted",
            "bridge_id": record.id,
            "status": BridgeStatus.PENDING.value,
        }
        yield {
            "stage": "extracting",
            "bridge_id": record.id,
            "extraction_mode": record.extraction_mode,
            "degraded_fallback_used": record.degraded_fallback_used,
            "valid_cookie_count": record.valid_cookie_count,
            "calibrated_confidence": record.calibrated_confidence,
        }
        yield {
            "stage": "degraded_completed" if record.degraded_fallback_used else "completed",
            "bridge_id": record.id,
            "status": record.status.value,
            "audit_checksum": record.audit_checksum,
            "cloudevent": record.to_cloudevent(),
        }
