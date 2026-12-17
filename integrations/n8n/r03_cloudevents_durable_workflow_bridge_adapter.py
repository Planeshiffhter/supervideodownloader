"""R13-F13: R03 CloudEvents & Durable Workflow Bridge (THIN-ADAPTER, Owner R03, OWN-05).

Provides an aiohttp REST + SSE + transactional SQLite outbox polling bridge that
enqueues OWN-05 CloudEvents 1.0 envelopes atomically, dispatches them with lease
locking and HMAC-SHA256 signing to R03/n8n workflow endpoints, and degrades
gracefully to the durable local outbox when upstream providers fail.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import random
import re
import socket
import sqlite3
import threading
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

# ---------------------------------------------------------------------------
# Feature, Contract & Operational Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F13"
OWNER_ID = "R03"
CONTRACT_ID = "contracts.workflow.cloudevents.v1"
CLOUDEVENT_TYPE = "com.aether.r13.r03_cloudevents_durable_workflow_bridge.v1"
CLOUDEVENT_SPECVERSION = "1.0"
CLOUDEVENT_DATACONTENTTYPE = "application/json"
ENDPOINT_BASE = "/api/v2/supervideodownloader/r03-cloudevents-durable-workflow-bridge"
TABLE_NAME = "supervideodownloader_cloudevents_outbox_f13"
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN05_PROVIDER_UNAVAILABLE"

OTEL_RING_BUFFER_SIZE = 1000
ZEDTOKEN_CACHE_TTL_SECONDS = 60.0
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
DEFAULT_HTTP_RETRIES = 3
DEFAULT_MAX_OUTBOX_ATTEMPTS = 3

VALID_EVENT_ACTIONS: frozenset[str] = frozenset(
    {
        "enqueue",
        "dispatch",
        "delivered",
        "retry_scheduled",
        "dead_lettered",
        "replayed",
        "degraded_fallback",
    }
)
VALID_OUTBOX_STATUSES: frozenset[str] = frozenset(
    {
        "pending",
        "leased",
        "dispatched",
        "retry_scheduled",
        "dead_letter",
        "degraded_queued",
    }
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
        "0.0.0.0",
        "::",
        "::1",
    }
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class BridgeError(Exception):
    """Base error for R13-F13 CloudEvents & Durable Workflow Bridge."""


class SSRFValidationError(BridgeError):
    """Raised when an upstream workflow URL fails SSRF validation."""


class SchemaValidationError(BridgeError):
    """Raised when a CloudEvent 1.0 envelope violates the OWN-05 contract."""


class IdempotencyConflictError(BridgeError):
    """Raised when an Idempotency-Key is reused with a different payload."""


class AuthorizationError(BridgeError):
    """Raised when RBAC / ZedToken authorization fails or cannot be verified."""


class ProviderUnavailableError(BridgeError):
    """Raised when the upstream R03/n8n provider is unavailable."""


class RecordNotFoundError(BridgeError):
    """Raised when an outbox record does not exist for the requesting tenant."""


# ---------------------------------------------------------------------------
# Frozen Dataclasses (slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for [SES-3] runtime control."""

    enable_cloudevents_bridge: bool = True
    enable_durable_outbox_fallback: bool = True
    enable_hmac_signing: bool = True
    enable_sse_streaming: bool = True
    enable_otel_spans: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_cloudevents_bridge": self.enable_cloudevents_bridge,
            "enable_durable_outbox_fallback": self.enable_durable_outbox_fallback,
            "enable_hmac_signing": self.enable_hmac_signing,
            "enable_sse_streaming": self.enable_sse_streaming,
            "enable_otel_spans": self.enable_otel_spans,
        }


@dataclass(frozen=True, slots=True)
class BridgeConfig:
    """Configuration for R03 CloudEvents & Durable Workflow Bridge."""

    db_path: str | Path
    hmac_secret: str
    default_target_url: str
    max_attempts: int = DEFAULT_MAX_OUTBOX_ATTEMPTS
    http_retries: int = DEFAULT_HTTP_RETRIES
    lease_duration_seconds: float = 30.0
    retry_base_delay_seconds: float = 0.02
    retry_max_delay_seconds: float = 0.12
    outbox_backoff_base_seconds: float = 1.0
    outbox_backoff_max_seconds: float = 60.0
    circuit_failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD
    circuit_recovery_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS
    zedtoken_ttl_seconds: float = ZEDTOKEN_CACHE_TTL_SECONDS
    http_timeout_seconds: float = 0.35
    allowed_hosts: tuple[str, ...] = ()
    feature_flags: FeatureFlags = field(default_factory=FeatureFlags)


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    """OWN-05 CloudEvents 1.0 envelope."""

    specversion: str
    id: str
    source: str
    type: str
    time: str
    datacontenttype: str
    tenantid: str
    correlationid: str
    data: dict[str, Any]
    subject: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "tenantid": self.tenantid,
            "correlationid": self.correlationid,
            "data": dict(self.data),
        }
        if self.subject is not None:
            result["subject"] = self.subject
        return result


@dataclass(frozen=True, slots=True)
class OutboxRecord:
    """Row representation of supervideodownloader_cloudevents_outbox_f13."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str
    next_attempt_at: str
    attempt_count: int
    workflow_id: str
    lease_owner: str | None = None
    lease_expires_at: str | None = None
    last_error: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": json.loads(self.payload_json),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "next_attempt_at": self.next_attempt_at,
            "attempt_count": self.attempt_count,
            "workflow_id": self.workflow_id,
            "lease_owner": self.lease_owner,
            "lease_expires_at": self.lease_expires_at,
            "last_error": self.last_error,
        }


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """[SES-2] Structured error envelope for degraded/unavailable upstream calls."""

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
class OtelSpan:
    """Single non-blocking OTel telemetry span stored in the ring buffer."""

    span_id: str
    trace_id: str
    name: str
    status: str
    start_time: str
    duration_ms: float
    attributes: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "span_id": self.span_id,
            "trace_id": self.trace_id,
            "name": self.name,
            "status": self.status,
            "start_time": self.start_time,
            "duration_ms": self.duration_ms,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class DispatchResult:
    """Outcome of dispatching a single claimed outbox record."""

    record_id: str
    workflow_id: str
    status: str
    delivered: bool
    http_status: int | None
    attempts: int
    degraded_fallback_used: bool
    correlation_id: str
    error_envelope: ErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "workflow_id": self.workflow_id,
            "status": self.status,
            "delivered": self.delivered,
            "http_status": self.http_status,
            "attempts": self.attempts,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "error": self.error_envelope.to_dict() if self.error_envelope else None,
        }


# ---------------------------------------------------------------------------
# Crypto, Checksum & CloudEvents 1.0 Validation
# ---------------------------------------------------------------------------


def compute_audit_checksum(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 audit checksum normalized via app.checksum."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    raw_hex = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return parseChecksum(raw_hex)


def sign_cloudevent_payload(body_bytes: bytes, secret: str, timestamp: str) -> str:
    """Generate HMAC-SHA256 webhook signature header value (`sha256=<hex>`)."""
    if not secret:
        raise ValueError("HMAC signing secret must not be empty")
    signing_input = f"{timestamp}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_signature(body_bytes: bytes, secret: str, timestamp: str, signature: str) -> bool:
    """Constant-time verification of an HMAC-SHA256 webhook signature."""
    if not signature or not signature.startswith("sha256="):
        return False
    expected = sign_cloudevent_payload(body_bytes, secret, timestamp)
    return hmac.compare_digest(expected, signature)


def validate_cloudevent_envelope(envelope: Mapping[str, Any]) -> None:
    """Validate an OWN-05 CloudEvents 1.0 envelope against the v1 schema contract."""
    required_top = (
        "specversion",
        "id",
        "source",
        "type",
        "time",
        "datacontenttype",
        "tenantid",
        "correlationid",
        "data",
    )
    allowed_top = frozenset((*required_top, "subject"))
    extra_top = set(envelope.keys()) - allowed_top
    if extra_top:
        raise SchemaValidationError(f"Unexpected CloudEvent fields: {sorted(extra_top)}")

    for key in required_top:
        if key not in envelope:
            raise SchemaValidationError(f"Missing required CloudEvent field: {key}")

    if envelope["specversion"] != CLOUDEVENT_SPECVERSION:
        raise SchemaValidationError(f"Unsupported specversion: {envelope['specversion']!r}")
    if envelope["type"] != CLOUDEVENT_TYPE:
        raise SchemaValidationError(f"Unsupported CloudEvent type: {envelope['type']!r}")
    if envelope["datacontenttype"] != CLOUDEVENT_DATACONTENTTYPE:
        raise SchemaValidationError(
            f"Unsupported datacontenttype: {envelope['datacontenttype']!r}"
        )

    for str_field in ("id", "source", "tenantid", "correlationid"):
        val = envelope[str_field]
        if not isinstance(val, str) or not val.strip():
            raise SchemaValidationError(f"CloudEvent field {str_field!r} must be a non-empty string")

    subject = envelope.get("subject")
    if subject is not None and not isinstance(subject, str):
        raise SchemaValidationError("CloudEvent field 'subject' must be a string or None")

    time_val = envelope["time"]
    if not isinstance(time_val, str):
        raise SchemaValidationError("CloudEvent field 'time' must be an ISO-8601 string")
    try:
        datetime.fromisoformat(time_val.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SchemaValidationError(f"Invalid ISO-8601 timestamp: {time_val!r}") from exc

    data = envelope["data"]
    if not isinstance(data, Mapping):
        raise SchemaValidationError("CloudEvent 'data' must be an object")

    required_data = (
        "feature_id",
        "owner",
        "contract",
        "workflow_id",
        "event_action",
        "target_url",
        "idempotency_key",
        "audit_checksum",
        "status",
        "attempt_count",
        "degraded_fallback_used",
        "payload",
    )
    extra_data = set(data.keys()) - frozenset(required_data)
    if extra_data:
        raise SchemaValidationError(f"Unexpected CloudEvent data fields: {sorted(extra_data)}")
    for key in required_data:
        if key not in data:
            raise SchemaValidationError(f"Missing required CloudEvent data field: {key}")

    if data["feature_id"] != FEATURE_ID:
        raise SchemaValidationError(f"Invalid feature_id: {data['feature_id']!r}")
    if data["owner"] != OWNER_ID:
        raise SchemaValidationError(f"Invalid owner: {data['owner']!r}")
    if data["contract"] != CONTRACT_ID:
        raise SchemaValidationError(f"Invalid contract: {data['contract']!r}")
    if not isinstance(data["workflow_id"], str) or not data["workflow_id"].strip():
        raise SchemaValidationError("data.workflow_id must be a non-empty string")
    if data["event_action"] not in VALID_EVENT_ACTIONS:
        raise SchemaValidationError(f"Invalid event_action: {data['event_action']!r}")
    if not isinstance(data["target_url"], str) or len(data["target_url"]) < 8:
        raise SchemaValidationError("data.target_url must be a valid URI string")
    if not isinstance(data["idempotency_key"], str) or not data["idempotency_key"].strip():
        raise SchemaValidationError("data.idempotency_key must be a non-empty string")
    if not isinstance(data["audit_checksum"], str) or not _SHA256_HEX_RE.match(
        data["audit_checksum"]
    ):
        raise SchemaValidationError("data.audit_checksum must be a 64-character lowercase SHA-256 hex")
    if data["status"] not in VALID_OUTBOX_STATUSES:
        raise SchemaValidationError(f"Invalid status: {data['status']!r}")
    if isinstance(data["attempt_count"], bool) or not isinstance(data["attempt_count"], int) or data["attempt_count"] < 0:
        raise SchemaValidationError("data.attempt_count must be a non-negative integer")
    if not isinstance(data["degraded_fallback_used"], bool):
        raise SchemaValidationError("data.degraded_fallback_used must be a boolean")
    if not isinstance(data["payload"], Mapping):
        raise SchemaValidationError("data.payload must be a JSON object")


# ---------------------------------------------------------------------------
# [SES-1] SSRF Protection
# ---------------------------------------------------------------------------

DNSResolver = Callable[[str], list[str]]


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal safely without propagating ValueError."""
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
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


def _default_dns_resolver(hostname: str) -> list[str]:
    """Resolve hostname to IP address strings via system resolver."""
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


def validate_upstream_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = (),
    resolver: DNSResolver | None = None,
) -> str:
    """Validate an upstream R03/n8n workflow URL against SSRF rules.

    Note: Intentionally avoids raising SSRFValidationError from inside any
    `except ValueError:` handler.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise SSRFValidationError("Upstream URL contains forbidden whitespace or control characters")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFValidationError(f"Disallowed URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in upstream URL are forbidden")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Upstream URL must include a valid hostname")

    if (
        hostname in _BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise SSRFValidationError(f"Blocked internal hostname: {hostname!r}")

    if allowed_hosts:
        normalized_allowed = {h.lower().rstrip(".") for h in allowed_hosts}
        if hostname not in normalized_allowed:
            raise SSRFValidationError(f"Host {hostname!r} is not in allowed_hosts")

    literal_ip = _try_parse_ip(hostname)
    if literal_ip is not None:
        if _is_blocked_ip(literal_ip):
            raise SSRFValidationError(f"Blocked IP address target: {hostname!r}")
        return url

    resolve_fn = resolver or _default_dns_resolver
    try:
        resolved_ips = resolve_fn(hostname)
    except OSError as exc:
        raise SSRFValidationError(f"Failed to resolve upstream host {hostname!r}") from exc

    if not resolved_ips:
        raise SSRFValidationError(f"Upstream host {hostname!r} resolved to no IP addresses")

    for ip_str in resolved_ips:
        ip_obj = _try_parse_ip(ip_str)
        if ip_obj is None:
            raise SSRFValidationError(f"Invalid resolved IP address: {ip_str!r}")
        if _is_blocked_ip(ip_obj):
            raise SSRFValidationError(
                f"Upstream host {hostname!r} resolved to blocked IP {ip_str!r}"
            )

    return url


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache (Fail-Closed Writes)
# ---------------------------------------------------------------------------

PolicyChecker = Callable[[str, str, str], bool]

DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"cloudevents:read"}),
    "operator": frozenset(
        {"cloudevents:read", "cloudevents:write", "cloudevents:poll", "cloudevents:replay"}
    ),
    "admin": frozenset(
        {"cloudevents:read", "cloudevents:write", "cloudevents:poll", "cloudevents:replay"}
    ),
}
READ_PERMISSIONS: frozenset[str] = frozenset({"cloudevents:read"})


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        subject_roles: Mapping[tuple[str, str], str] | None = None,
        role_permissions: Mapping[str, frozenset[str]] | None = None,
        policy_checker: PolicyChecker | None = None,
        ttl_seconds: float = ZEDTOKEN_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._subject_roles: dict[tuple[str, str], str] = dict(subject_roles or {})
        self._role_permissions: dict[str, frozenset[str]] = dict(
            role_permissions or DEFAULT_ROLE_PERMISSIONS
        )
        self._policy_checker = policy_checker
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}
        self._lock = threading.Lock()
        self.policy_evaluations = 0
        self.cache_hits = 0

    def assign_role(self, tenant_id: str, subject: str, role: str) -> None:
        with self._lock:
            self._subject_roles[(tenant_id, subject)] = role

    def _evaluate_policy(self, tenant_id: str, subject: str, permission: str) -> bool:
        self.policy_evaluations += 1
        if self._policy_checker is not None:
            return bool(self._policy_checker(tenant_id, subject, permission))
        role = self._subject_roles.get((tenant_id, subject))
        if role is None:
            return False
        return permission in self._role_permissions.get(role, frozenset())

    def authorize(
        self,
        tenant_id: str,
        subject: str | None,
        permission: str,
        *,
        zed_token: str | None = None,
    ) -> None:
        """Authorize a subject for a permission within a tenant.

        - Read permissions (`cloudevents:read`) with a non-empty `zed_token` use
          the 60s ZedToken read cache.
        - Write permissions NEVER use the cache and fail closed on any error or
          missing principal.
        """
        if not tenant_id or not tenant_id.strip():
            raise AuthorizationError("Missing tenant identifier")
        if not subject or not subject.strip():
            raise AuthorizationError("Missing authenticated subject")

        is_read = permission in READ_PERMISSIONS
        now = self._clock()

        if is_read and zed_token:
            cache_key = (tenant_id, subject, permission, zed_token)
            with self._lock:
                cached = self._read_cache.get(cache_key)
                if cached is not None:
                    allowed, expires_at = cached
                    if now < expires_at:
                        self.cache_hits += 1
                        if not allowed:
                            raise AuthorizationError(
                                f"Subject {subject!r} denied {permission!r} in tenant {tenant_id!r}"
                            )
                        return
                    self._read_cache.pop(cache_key, None)

        try:
            allowed = self._evaluate_policy(tenant_id, subject, permission)
        except Exception as exc:
            # Fail closed for writes and unreadable policy backends.
            raise AuthorizationError(f"Authorization backend failed closed: {exc}") from exc

        if is_read and zed_token:
            cache_key = (tenant_id, subject, permission, zed_token)
            with self._lock:
                self._read_cache[cache_key] = (allowed, now + self._ttl_seconds)

        if not allowed:
            raise AuthorizationError(
                f"Subject {subject!r} denied {permission!r} in tenant {tenant_id!r}"
            )


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Ring Buffer (1000 events)
# ---------------------------------------------------------------------------


class OtelSpanRingBuffer:
    """Fixed-capacity (1000-event) non-blocking OTel span ring buffer."""

    def __init__(self, *, maxlen: int = OTEL_RING_BUFFER_SIZE, enabled: bool = True) -> None:
        self._buffer: deque[OtelSpan] = deque(maxlen=maxlen)
        self._maxlen = maxlen
        self._enabled = enabled
        self._lock = threading.Lock()

    @property
    def maxlen(self) -> int:
        return self._maxlen

    def emit(
        self,
        name: str,
        *,
        status: str = "OK",
        duration_ms: float = 0.0,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OtelSpan | None:
        if not self._enabled:
            return None
        span = OtelSpan(
            span_id=uuid.uuid4().hex[:16],
            trace_id=trace_id or uuid.uuid4().hex,
            name=name,
            status=status,
            start_time=datetime.now(UTC).isoformat(),
            duration_ms=round(max(0.0, duration_ms), 3),
            attributes=dict(attributes or {}),
        )
        with self._lock:
            self._buffer.append(span)
        return span

    def snapshot(self) -> list[OtelSpan]:
        with self._lock:
            return list(self._buffer)

    def count(self) -> int:
        with self._lock:
            return len(self._buffer)


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 failures / 30s recovery)
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Thread-safe circuit breaker (5 consecutive failures -> 30s open window)."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_seconds = recovery_seconds
        self._clock = clock
        self._state = "closed"
        self._failure_count = 0
        self._opened_at: float | None = None
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            if (
                self._state == "open"
                and self._opened_at is not None
                and (self._clock() - self._opened_at) >= self._recovery_seconds
            ):
                return "half_open"
            return self._state

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    def allow_request(self) -> bool:
        with self._lock:
            if self._state == "closed":
                return True
            if self._state == "open":
                if (
                    self._opened_at is not None
                    and (self._clock() - self._opened_at) >= self._recovery_seconds
                ):
                    self._state = "half_open"
                    return True
                return False
            # half_open allows probe
            return True

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._state = "closed"
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            if self._state == "half_open" or self._failure_count >= self._failure_threshold:
                self._state = "open"
                self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# SQLite Transactional Outbox Store
# ---------------------------------------------------------------------------


class SQLiteOutboxStore:
    """Atomic SQLite outbox store for `supervideodownloader_cloudevents_outbox_f13`."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    next_attempt_at TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    workflow_id TEXT NOT NULL,
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    last_error TEXT,
                    UNIQUE(tenant_id, idempotency_key)
                );
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_f13_poll
                ON {TABLE_NAME} (status, next_attempt_at, lease_expires_at);
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_f13_tenant_workflow
                ON {TABLE_NAME} (tenant_id, workflow_id);
                """
            )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> OutboxRecord:
        return OutboxRecord(
            id=row["id"],
            tenant_id=row["tenant_id"],
            idempotency_key=row["idempotency_key"],
            status=row["status"],
            payload_json=row["payload_json"],
            audit_checksum=row["audit_checksum"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            next_attempt_at=row["next_attempt_at"],
            attempt_count=int(row["attempt_count"]),
            workflow_id=row["workflow_id"],
            lease_owner=row["lease_owner"],
            lease_expires_at=row["lease_expires_at"],
            last_error=row["last_error"],
        )

    def enqueue_atomic(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        workflow_id: str,
        payload_json: str,
        audit_checksum: str,
        status: str = "pending",
        now: datetime | None = None,
    ) -> tuple[OutboxRecord, int]:
        """Atomically enqueue a CloudEvent record with (tenant_id, idempotency_key) dedup.

        Returns `(record, 201)` for a new row or `(existing, 200)` for an identical
        idempotent replay. Raises `IdempotencyConflictError` (HTTP 409) when the
        same `(tenant_id, idempotency_key)` is submitted with a different checksum.
        """
        ts = (now or datetime.now(UTC)).isoformat()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    f"""
                    SELECT * FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND idempotency_key = ?;
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()

                if existing is not None:
                    self._conn.execute("COMMIT;")
                    record = self._row_to_record(existing)
                    if record.audit_checksum != audit_checksum:
                        raise IdempotencyConflictError(
                            f"Idempotency-Key {idempotency_key!r} already used with a different payload"
                        )
                    return record, 200

                self._conn.execute(
                    f"""
                    INSERT INTO {TABLE_NAME} (
                        id, tenant_id, idempotency_key, status, payload_json,
                        audit_checksum, created_at, updated_at, next_attempt_at,
                        attempt_count, workflow_id, lease_owner, lease_expires_at, last_error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL);
                    """,
                    (
                        record_id,
                        tenant_id,
                        idempotency_key,
                        status,
                        payload_json,
                        audit_checksum,
                        ts,
                        ts,
                        ts,
                        0,
                        workflow_id,
                    ),
                )
                created = self._conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE id = ?;",
                    (record_id,),
                ).fetchone()
                self._conn.execute("COMMIT;")
                assert created is not None
                return self._row_to_record(created), 201
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def get_by_id(self, tenant_id: str, record_id: str) -> OutboxRecord | None:
        """Fetch a single outbox record scoped strictly to `tenant_id`."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?;",
                (record_id, tenant_id),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_by_tenant(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        limit: int = 50,
    ) -> list[OutboxRecord]:
        """List outbox records for a tenant ordered deterministically by creation time."""
        safe_limit = max(1, min(limit, 200))
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at ASC, id ASC
                    LIMIT ?;
                    """,
                    (tenant_id, status, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {TABLE_NAME}
                    WHERE tenant_id = ?
                    ORDER BY created_at ASC, id ASC
                    LIMIT ?;
                    """,
                    (tenant_id, safe_limit),
                ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def claim_batch(
        self,
        worker_id: str,
        *,
        batch_size: int = 10,
        lease_seconds: float = 30.0,
        tenant_id: str | None = None,
        now: datetime | None = None,
    ) -> list[OutboxRecord]:
        """Atomically claim a deterministic batch of eligible outbox records with a lease."""
        current_dt = now or datetime.now(UTC)
        now_iso = current_dt.isoformat()
        lease_until_iso = (current_dt + timedelta(seconds=lease_seconds)).isoformat()
        safe_batch = max(1, min(batch_size, 100))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                if tenant_id is not None:
                    rows = self._conn.execute(
                        f"""
                        SELECT id FROM {TABLE_NAME}
                        WHERE tenant_id = ?
                          AND (
                            (status IN ('pending', 'retry_scheduled', 'degraded_queued') AND next_attempt_at <= ?)
                            OR (status = 'leased' AND lease_expires_at <= ?)
                          )
                        ORDER BY created_at ASC, id ASC
                        LIMIT ?;
                        """,
                        (tenant_id, now_iso, now_iso, safe_batch),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        f"""
                        SELECT id FROM {TABLE_NAME}
                        WHERE (status IN ('pending', 'retry_scheduled', 'degraded_queued') AND next_attempt_at <= ?)
                           OR (status = 'leased' AND lease_expires_at <= ?)
                        ORDER BY created_at ASC, id ASC
                        LIMIT ?;
                        """,
                        (now_iso, now_iso, safe_batch),
                    ).fetchall()

                ids = [r["id"] for r in rows]
                if not ids:
                    self._conn.execute("COMMIT;")
                    return []

                placeholders = ",".join("?" for _ in ids)
                self._conn.execute(
                    f"""
                    UPDATE {TABLE_NAME}
                    SET status = 'leased',
                        lease_owner = ?,
                        lease_expires_at = ?,
                        updated_at = ?
                    WHERE id IN ({placeholders});
                    """,
                    (worker_id, lease_until_iso, now_iso, *ids),
                )
                claimed_rows = self._conn.execute(
                    f"""
                    SELECT * FROM {TABLE_NAME}
                    WHERE id IN ({placeholders})
                    ORDER BY created_at ASC, id ASC;
                    """,
                    tuple(ids),
                ).fetchall()
                self._conn.execute("COMMIT;")
                return [self._row_to_record(r) for r in claimed_rows]
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def mark_dispatched(
        self,
        record_id: str,
        worker_id: str,
        *,
        attempt_count: int,
        now: datetime | None = None,
    ) -> OutboxRecord:
        now_iso = (now or datetime.now(UTC)).isoformat()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    f"""
                    UPDATE {TABLE_NAME}
                    SET status = 'dispatched',
                        attempt_count = ?,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        last_error = NULL,
                        updated_at = ?
                    WHERE id = ? AND (lease_owner = ? OR lease_owner IS NULL);
                    """,
                    (attempt_count, now_iso, record_id, worker_id),
                )
                row = self._conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE id = ?;",
                    (record_id,),
                ).fetchone()
                self._conn.execute("COMMIT;")
                if row is None:
                    raise RecordNotFoundError(f"Record {record_id!r} not found")
                return self._row_to_record(row)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def mark_retry_or_dead_letter(
        self,
        record_id: str,
        worker_id: str,
        *,
        attempt_count: int,
        max_attempts: int,
        next_attempt_at: datetime,
        error_message: str,
        degraded: bool = False,
        now: datetime | None = None,
    ) -> OutboxRecord:
        now_iso = (now or datetime.now(UTC)).isoformat()
        next_iso = next_attempt_at.isoformat()
        if degraded:
            new_status = "degraded_queued"
        elif attempt_count >= max_attempts:
            new_status = "dead_letter"
        else:
            new_status = "retry_scheduled"

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    f"""
                    UPDATE {TABLE_NAME}
                    SET status = ?,
                        attempt_count = ?,
                        next_attempt_at = ?,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        last_error = ?,
                        updated_at = ?
                    WHERE id = ? AND (lease_owner = ? OR lease_owner IS NULL);
                    """,
                    (
                        new_status,
                        attempt_count,
                        next_iso,
                        error_message[:512],
                        now_iso,
                        record_id,
                        worker_id,
                    ),
                )
                row = self._conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE id = ?;",
                    (record_id,),
                ).fetchone()
                self._conn.execute("COMMIT;")
                if row is None:
                    raise RecordNotFoundError(f"Record {record_id!r} not found")
                return self._row_to_record(row)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def replay_dead_letter(
        self,
        tenant_id: str,
        record_id: str,
        *,
        now: datetime | None = None,
    ) -> OutboxRecord:
        """Requeue a dead-lettered (or degraded) event strictly within its owning tenant."""
        now_iso = (now or datetime.now(UTC)).isoformat()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?;",
                    (record_id, tenant_id),
                ).fetchone()
                if existing is None:
                    self._conn.execute("COMMIT;")
                    raise RecordNotFoundError(f"Record {record_id!r} not found")

                self._conn.execute(
                    f"""
                    UPDATE {TABLE_NAME}
                    SET status = 'pending',
                        attempt_count = 0,
                        next_attempt_at = ?,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        last_error = NULL,
                        updated_at = ?
                    WHERE id = ? AND tenant_id = ?;
                    """,
                    (now_iso, now_iso, record_id, tenant_id),
                )
                updated = self._conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?;",
                    (record_id, tenant_id),
                ).fetchone()
                self._conn.execute("COMMIT;")
                assert updated is not None
                return self._row_to_record(updated)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# Upstream Delivery Transport Protocol & aiohttp Implementation
# ---------------------------------------------------------------------------


class DeliveryTransport(Protocol):
    """Protocol for delivering signed CloudEvents to R03/n8n HTTP endpoints."""

    async def post_cloudevent(
        self,
        url: str,
        body: bytes,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, str]: ...

    async def close(self) -> None: ...


class AiohttpDeliveryTransport:
    """Production aiohttp transport with clean session lifecycle management."""

    def __init__(self, session: aiohttp.ClientSession | None = None) -> None:
        self._session = session
        self._owns_session = session is None

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._owns_session = True
        return self._session

    async def post_cloudevent(
        self,
        url: str,
        body: bytes,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, str]:
        session = self._get_session()
        client_timeout = aiohttp.ClientTimeout(total=timeout)
        async with session.post(url, data=body, headers=headers, timeout=client_timeout) as resp:
            text = await resp.text()
            return resp.status, text

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()


# ---------------------------------------------------------------------------
# Core Service: R03 CloudEvents & Durable Workflow Bridge
# ---------------------------------------------------------------------------


class R03CloudEventsWorkflowBridgeService:
    """Core service orchestrating OWN-05 CloudEvents enqueue, polling, and delivery."""

    def __init__(
        self,
        config: BridgeConfig,
        *,
        store: SQLiteOutboxStore | None = None,
        transport: DeliveryTransport | None = None,
        authorizer: RBACAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel: OtelSpanRingBuffer | None = None,
        dns_resolver: DNSResolver | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self._config = config
        self._store = store or SQLiteOutboxStore(config.db_path)
        self._owns_store = store is None
        self._transport: DeliveryTransport = transport or AiohttpDeliveryTransport()
        self._owns_transport = transport is None
        self._authorizer = authorizer or RBACAuthorizer(
            ttl_seconds=config.zedtoken_ttl_seconds,
            clock=clock,
        )
        self._circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=config.circuit_failure_threshold,
            recovery_seconds=config.circuit_recovery_seconds,
            clock=clock,
        )
        self._otel = otel or OtelSpanRingBuffer(
            maxlen=OTEL_RING_BUFFER_SIZE,
            enabled=config.feature_flags.enable_otel_spans,
        )
        self._dns_resolver = dns_resolver
        self._clock = clock
        self._sleeper = sleeper
        self._rng = rng or random.Random()
        self._sse_subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = {}

    @property
    def config(self) -> BridgeConfig:
        return self._config

    @property
    def store(self) -> SQLiteOutboxStore:
        return self._store

    @property
    def authorizer(self) -> RBACAuthorizer:
        return self._authorizer

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def otel(self) -> OtelSpanRingBuffer:
        return self._otel

    def subscribe_sse(self, tenant_id: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._sse_subscribers.setdefault(tenant_id, set()).add(queue)
        return queue

    def unsubscribe_sse(self, tenant_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        subs = self._sse_subscribers.get(tenant_id)
        if subs is not None:
            subs.discard(queue)
            if not subs:
                self._sse_subscribers.pop(tenant_id, None)

    def _publish_sse(self, tenant_id: str, event_name: str, data: dict[str, Any]) -> None:
        if not self._config.feature_flags.enable_sse_streaming:
            return
        subs = self._sse_subscribers.get(tenant_id)
        if not subs:
            return
        message = {"event": event_name, "data": data}
        for queue in list(subs):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                pass

    def enqueue_event(
        self,
        *,
        tenant_id: str,
        subject: str | None,
        idempotency_key: str,
        workflow_id: str,
        payload: Mapping[str, Any],
        target_url: str | None = None,
        correlation_id: str | None = None,
        event_action: str = "enqueue",
    ) -> tuple[OutboxRecord, CloudEventEnvelope, int]:
        """Validate, authorize, and atomically enqueue a CloudEvent (<50ms SLA)."""
        start = self._clock()
        corr_id = correlation_id or str(uuid.uuid4())

        if not self._config.feature_flags.enable_cloudevents_bridge:
            raise ProviderUnavailableError("CloudEvents bridge feature flag is disabled")

        self._authorizer.authorize(tenant_id, subject, "cloudevents:write")

        if not idempotency_key or not idempotency_key.strip():
            raise SchemaValidationError("Idempotency-Key must be a non-empty string")
        if not workflow_id or not workflow_id.strip():
            raise SchemaValidationError("workflow_id must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise SchemaValidationError("payload must be a JSON object")

        resolved_url = validate_upstream_url(
            target_url or self._config.default_target_url,
            allowed_hosts=self._config.allowed_hosts,
            resolver=self._dns_resolver,
        )

        checksum_input = {
            "tenant_id": tenant_id,
            "workflow_id": workflow_id,
            "target_url": resolved_url,
            "event_action": event_action,
            "payload": dict(payload),
        }
        audit_checksum = compute_audit_checksum(checksum_input)
        event_id = str(uuid.uuid4())
        now_dt = datetime.now(UTC)

        envelope = CloudEventEnvelope(
            specversion=CLOUDEVENT_SPECVERSION,
            id=event_id,
            source=ENDPOINT_BASE,
            type=CLOUDEVENT_TYPE,
            time=now_dt.isoformat(),
            datacontenttype=CLOUDEVENT_DATACONTENTTYPE,
            tenantid=tenant_id,
            correlationid=corr_id,
            subject=workflow_id,
            data={
                "feature_id": FEATURE_ID,
                "owner": OWNER_ID,
                "contract": CONTRACT_ID,
                "workflow_id": workflow_id,
                "event_action": event_action,
                "target_url": resolved_url,
                "idempotency_key": idempotency_key,
                "audit_checksum": audit_checksum,
                "status": "pending",
                "attempt_count": 0,
                "degraded_fallback_used": False,
                "payload": dict(payload),
            },
        )
        envelope_dict = envelope.to_dict()
        validate_cloudevent_envelope(envelope_dict)

        payload_json = json.dumps(envelope_dict, separators=(",", ":"), sort_keys=True)
        record, http_status = self._store.enqueue_atomic(
            record_id=event_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            workflow_id=workflow_id,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            status="pending",
            now=now_dt,
        )

        # If idempotent replay, reconstruct stored envelope
        if http_status == 200:
            stored_dict = json.loads(record.payload_json)
            envelope = CloudEventEnvelope(
                specversion=stored_dict["specversion"],
                id=stored_dict["id"],
                source=stored_dict["source"],
                type=stored_dict["type"],
                time=stored_dict["time"],
                datacontenttype=stored_dict["datacontenttype"],
                tenantid=stored_dict["tenantid"],
                correlationid=stored_dict["correlationid"],
                subject=stored_dict.get("subject"),
                data=stored_dict["data"],
            )

        elapsed_ms = (self._clock() - start) * 1000.0
        self._otel.emit(
            "r03.cloudevents.enqueue",
            status="OK",
            duration_ms=elapsed_ms,
            trace_id=corr_id,
            attributes={
                "tenant_id": tenant_id,
                "workflow_id": workflow_id,
                "record_id": record.id,
                "http_status": http_status,
                "idempotent_replay": http_status == 200,
            },
        )
        self._publish_sse(
            tenant_id,
            "enqueued",
            {
                "record_id": record.id,
                "workflow_id": record.workflow_id,
                "status": record.status,
                "correlation_id": envelope.correlationid,
            },
        )
        return record, envelope, http_status

    async def dispatch_record(self, record: OutboxRecord, worker_id: str) -> DispatchResult:
        """Deliver a claimed outbox record with HMAC-SHA256 signing, retries, and fallback."""
        start = self._clock()
        envelope_dict: dict[str, Any] = json.loads(record.payload_json)
        corr_id = str(envelope_dict.get("correlationid", str(uuid.uuid4())))
        target_url = str(envelope_dict["data"]["target_url"])

        # Re-verify SSRF rules right before outbound dispatch
        validate_upstream_url(
            target_url,
            allowed_hosts=self._config.allowed_hosts,
            resolver=self._dns_resolver,
        )

        # [SES-2] Fast-path degraded local outbox fallback when circuit is OPEN
        if not self._circuit_breaker.allow_request():
            error_env = ErrorEnvelope(
                code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                retryable=True,
                degraded_fallback_used=self._config.feature_flags.enable_durable_outbox_fallback,
                correlation_id=corr_id,
                details={
                    "reason": "circuit_breaker_open",
                    "circuit_state": self._circuit_breaker.state,
                    "record_id": record.id,
                },
            )
            next_at = datetime.now(UTC) + timedelta(
                seconds=self._config.circuit_recovery_seconds
            )
            updated = self._store.mark_retry_or_dead_letter(
                record.id,
                worker_id,
                attempt_count=record.attempt_count,
                max_attempts=self._config.max_attempts,
                next_attempt_at=next_at,
                error_message="circuit_breaker_open",
                degraded=self._config.feature_flags.enable_durable_outbox_fallback,
            )
            elapsed_ms = (self._clock() - start) * 1000.0
            self._otel.emit(
                "r03.cloudevents.dispatch.degraded_fallback",
                status="DEGRADED",
                duration_ms=elapsed_ms,
                trace_id=corr_id,
                attributes={
                    "tenant_id": record.tenant_id,
                    "record_id": record.id,
                    "circuit_state": self._circuit_breaker.state,
                },
            )
            self._publish_sse(
                record.tenant_id,
                "degraded_fallback",
                {
                    "record_id": updated.id,
                    "workflow_id": updated.workflow_id,
                    "status": updated.status,
                    "error": error_env.to_dict(),
                },
            )
            return DispatchResult(
                record_id=updated.id,
                workflow_id=updated.workflow_id,
                status=updated.status,
                delivered=False,
                http_status=None,
                attempts=0,
                degraded_fallback_used=True,
                correlation_id=corr_id,
                error_envelope=error_env,
            )

        body_bytes = record.payload_json.encode("utf-8")
        timestamp = str(int(datetime.now(UTC).timestamp()))
        headers: dict[str, str] = {
            "Content-Type": "application/cloudevents+json; charset=utf-8",
            "X-Tenant-Id": record.tenant_id,
            "X-Correlation-Id": corr_id,
            "X-Idempotency-Key": record.idempotency_key,
            "X-R03-Timestamp": timestamp,
            "X-R03-Audit-Checksum": record.audit_checksum,
        }
        if self._config.feature_flags.enable_hmac_signing:
            headers["X-R03-Signature"] = sign_cloudevent_payload(
                body_bytes,
                self._config.hmac_secret,
                timestamp,
            )

        max_http_calls = 1 + max(0, self._config.http_retries)
        last_http_status: int | None = None
        last_error = "upstream delivery failed"
        attempts_made = 0

        for call_idx in range(max_http_calls):
            if call_idx > 0 and not self._circuit_breaker.allow_request():
                last_error = "circuit_breaker_tripped_during_retry"
                break

            attempts_made += 1
            try:
                status_code, resp_text = await self._transport.post_cloudevent(
                    target_url,
                    body_bytes,
                    headers,
                    self._config.http_timeout_seconds,
                )
                last_http_status = status_code
                if 200 <= status_code < 300:
                    self._circuit_breaker.record_success()
                    updated = self._store.mark_dispatched(
                        record.id,
                        worker_id,
                        attempt_count=record.attempt_count + 1,
                    )
                    elapsed_ms = (self._clock() - start) * 1000.0
                    self._otel.emit(
                        "r03.cloudevents.dispatch",
                        status="OK",
                        duration_ms=elapsed_ms,
                        trace_id=corr_id,
                        attributes={
                            "tenant_id": record.tenant_id,
                            "record_id": record.id,
                            "http_status": status_code,
                            "attempts": attempts_made,
                        },
                    )
                    self._publish_sse(
                        record.tenant_id,
                        "dispatched",
                        {
                            "record_id": updated.id,
                            "workflow_id": updated.workflow_id,
                            "status": updated.status,
                            "http_status": status_code,
                        },
                    )
                    return DispatchResult(
                        record_id=updated.id,
                        workflow_id=updated.workflow_id,
                        status=updated.status,
                        delivered=True,
                        http_status=status_code,
                        attempts=attempts_made,
                        degraded_fallback_used=False,
                        correlation_id=corr_id,
                        error_envelope=None,
                    )

                is_retryable_status = status_code == 429 or 500 <= status_code < 600
                last_error = f"HTTP {status_code}: {resp_text[:160]}"
                if is_retryable_status:
                    self._circuit_breaker.record_failure()
                else:
                    # Non-retryable 4xx -> do not retry
                    break
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                self._circuit_breaker.record_failure()
                last_error = f"{type(exc).__name__}: {exc}"

            if call_idx < max_http_calls - 1 and self._circuit_breaker.allow_request():
                base = min(
                    self._config.retry_max_delay_seconds,
                    self._config.retry_base_delay_seconds * (2**call_idx),
                )
                jitter = self._rng.uniform(0.0, base * 0.5)
                await self._sleeper(base + jitter)

        new_attempt_count = record.attempt_count + 1
        backoff_sec = min(
            self._config.outbox_backoff_max_seconds,
            self._config.outbox_backoff_base_seconds * (2 ** max(0, new_attempt_count - 1)),
        )
        jitter_sec = self._rng.uniform(0.0, min(1.0, backoff_sec * 0.25))
        next_attempt_at = datetime.now(UTC) + timedelta(seconds=backoff_sec + jitter_sec)

        updated = self._store.mark_retry_or_dead_letter(
            record.id,
            worker_id,
            attempt_count=new_attempt_count,
            max_attempts=self._config.max_attempts,
            next_attempt_at=next_attempt_at,
            error_message=last_error,
            degraded=False,
        )

        is_dead_letter = updated.status == "dead_letter"
        degraded_used = (
            self._config.feature_flags.enable_durable_outbox_fallback and not is_dead_letter
        )
        error_env = ErrorEnvelope(
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            retryable=not is_dead_letter,
            degraded_fallback_used=degraded_used,
            correlation_id=corr_id,
            details={
                "last_error": last_error,
                "http_status": last_http_status,
                "attempt_count": updated.attempt_count,
                "max_attempts": self._config.max_attempts,
                "outbox_status": updated.status,
            },
        )
        elapsed_ms = (self._clock() - start) * 1000.0
        self._otel.emit(
            "r03.cloudevents.dispatch",
            status="ERROR",
            duration_ms=elapsed_ms,
            trace_id=corr_id,
            attributes={
                "tenant_id": record.tenant_id,
                "record_id": record.id,
                "http_status": last_http_status,
                "outbox_status": updated.status,
                "attempts": attempts_made,
            },
        )
        self._publish_sse(
            record.tenant_id,
            "dead_lettered" if is_dead_letter else "retry_scheduled",
            {
                "record_id": updated.id,
                "workflow_id": updated.workflow_id,
                "status": updated.status,
                "attempt_count": updated.attempt_count,
                "error": error_env.to_dict(),
            },
        )
        return DispatchResult(
            record_id=updated.id,
            workflow_id=updated.workflow_id,
            status=updated.status,
            delivered=False,
            http_status=last_http_status,
            attempts=attempts_made,
            degraded_fallback_used=degraded_used,
            correlation_id=corr_id,
            error_envelope=error_env,
        )

    async def poll_and_dispatch(
        self,
        worker_id: str,
        *,
        batch_size: int = 10,
        tenant_id: str | None = None,
        subject: str | None = None,
        now: datetime | None = None,
    ) -> list[DispatchResult]:
        """Claim a batch of due outbox records under lease locking and dispatch them."""
        if tenant_id is not None and subject is not None:
            self._authorizer.authorize(tenant_id, subject, "cloudevents:poll")

        claimed = self._store.claim_batch(
            worker_id,
            batch_size=batch_size,
            lease_seconds=self._config.lease_duration_seconds,
            tenant_id=tenant_id,
            now=now,
        )
        results: list[DispatchResult] = []
        for record in claimed:
            res = await self.dispatch_record(record, worker_id)
            results.append(res)
        return results

    def get_event(
        self,
        tenant_id: str,
        record_id: str,
        *,
        subject: str | None,
        zed_token: str | None = None,
    ) -> OutboxRecord:
        """Retrieve a single outbox record with ZedToken-cached RBAC and tenant isolation."""
        self._authorizer.authorize(tenant_id, subject, "cloudevents:read", zed_token=zed_token)
        record = self._store.get_by_id(tenant_id, record_id)
        if record is None:
            raise RecordNotFoundError(f"Record {record_id!r} not found")
        return record

    def list_events(
        self,
        tenant_id: str,
        *,
        subject: str | None,
        zed_token: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[OutboxRecord]:
        """List outbox records for a tenant using ZedToken-cached RBAC."""
        self._authorizer.authorize(tenant_id, subject, "cloudevents:read", zed_token=zed_token)
        return self._store.list_by_tenant(tenant_id, status=status, limit=limit)

    def replay_event(
        self,
        tenant_id: str,
        record_id: str,
        *,
        subject: str | None,
    ) -> OutboxRecord:
        """Replay a dead-lettered event back to pending state (fail-closed write)."""
        start = self._clock()
        self._authorizer.authorize(tenant_id, subject, "cloudevents:replay")
        updated = self._store.replay_dead_letter(tenant_id, record_id)
        elapsed_ms = (self._clock() - start) * 1000.0
        self._otel.emit(
            "r03.cloudevents.replay",
            status="OK",
            duration_ms=elapsed_ms,
            attributes={"tenant_id": tenant_id, "record_id": record_id},
        )
        self._publish_sse(
            tenant_id,
            "replayed",
            {
                "record_id": updated.id,
                "workflow_id": updated.workflow_id,
                "status": updated.status,
            },
        )
        return updated

    async def close(self) -> None:
        if self._owns_transport:
            await self._transport.close()
        if self._owns_store:
            self._store.close()


# ---------------------------------------------------------------------------
# aiohttp REST & SSE Handlers (web.AppKey, zero string keys)
# ---------------------------------------------------------------------------

BRIDGE_SERVICE_APP_KEY: web.AppKey[R03CloudEventsWorkflowBridgeService] = web.AppKey(
    "r03_cloudevents_bridge_service",
    R03CloudEventsWorkflowBridgeService,
)


def _extract_auth_headers(request: web.Request) -> tuple[str, str | None, str | None]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "").strip() or None
    zed_token = request.headers.get("X-Zed-Token", "").strip() or None
    return tenant_id, subject, zed_token


async def _handle_enqueue(request: web.Request) -> web.Response:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    tenant_id, subject, _ = _extract_auth_headers(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or None

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response({"error": "Invalid JSON request body"}, status=400)

    if not isinstance(body, dict):
        return web.json_response({"error": "Request body must be a JSON object"}, status=400)

    workflow_id = body.get("workflow_id", "")
    payload = body.get("payload", {})
    target_url = body.get("target_url")
    event_action = body.get("event_action", "enqueue")
    immediate_dispatch = bool(body.get("immediate_dispatch", False))

    try:
        record, envelope, status_code = service.enqueue_event(
            tenant_id=tenant_id,
            subject=subject,
            idempotency_key=idempotency_key,
            workflow_id=workflow_id,
            payload=payload,
            target_url=target_url,
            correlation_id=correlation_id,
            event_action=event_action,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    except (SchemaValidationError, SSRFValidationError) as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except ProviderUnavailableError as exc:
        err = ErrorEnvelope(
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            retryable=True,
            degraded_fallback_used=False,
            correlation_id=correlation_id or str(uuid.uuid4()),
            details={"reason": str(exc)},
        )
        return web.json_response(err.to_dict(), status=503)

    response_payload: dict[str, Any] = {
        "record": record.to_public_dict(),
        "cloudevent": envelope.to_dict(),
    }

    if immediate_dispatch and status_code == 201:
        dispatch_res = await service.dispatch_record(record, worker_id="inline-dispatcher")
        response_payload["dispatch"] = dispatch_res.to_dict()
        if not dispatch_res.delivered and dispatch_res.error_envelope is not None:
            response_payload["error"] = dispatch_res.error_envelope.to_dict()
            return web.json_response(response_payload, status=202)

    return web.json_response(response_payload, status=status_code)


async def _handle_list_events(request: web.Request) -> web.Response:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    tenant_id, subject, zed_token = _extract_auth_headers(request)
    status_filter = request.query.get("status")
    limit_raw = request.query.get("limit", "50")
    try:
        limit = int(limit_raw)
    except ValueError:
        return web.json_response({"error": "Invalid limit parameter"}, status=400)

    try:
        records = service.list_events(
            tenant_id,
            subject=subject,
            zed_token=zed_token,
            status=status_filter,
            limit=limit,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)

    return web.json_response({"items": [r.to_public_dict() for r in records]}, status=200)


async def _handle_get_event(request: web.Request) -> web.Response:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    tenant_id, subject, zed_token = _extract_auth_headers(request)
    record_id = request.match_info["record_id"]

    try:
        record = service.get_event(tenant_id, record_id, subject=subject, zed_token=zed_token)
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except RecordNotFoundError as exc:
        return web.json_response({"error": str(exc)}, status=404)

    return web.json_response({"record": record.to_public_dict()}, status=200)


async def _handle_poll(request: web.Request) -> web.Response:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    tenant_id, subject, _ = _extract_auth_headers(request)

    try:
        body = await request.json() if request.can_read_body else {}
    except (json.JSONDecodeError, ValueError):
        return web.json_response({"error": "Invalid JSON request body"}, status=400)

    if not isinstance(body, dict):
        return web.json_response({"error": "Request body must be a JSON object"}, status=400)

    worker_id = str(body.get("worker_id") or f"worker-{uuid.uuid4().hex[:8]}")
    batch_size = int(body.get("batch_size", 10))

    try:
        results = await service.poll_and_dispatch(
            worker_id,
            batch_size=batch_size,
            tenant_id=tenant_id,
            subject=subject,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except SSRFValidationError as exc:
        return web.json_response({"error": str(exc)}, status=400)

    return web.json_response(
        {"worker_id": worker_id, "dispatched_count": len(results), "results": [r.to_dict() for r in results]},
        status=200,
    )


async def _handle_replay(request: web.Request) -> web.Response:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    tenant_id, subject, _ = _extract_auth_headers(request)
    record_id = request.match_info["record_id"]

    try:
        record = service.replay_event(tenant_id, record_id, subject=subject)
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except RecordNotFoundError as exc:
        return web.json_response({"error": str(exc)}, status=404)

    return web.json_response({"record": record.to_public_dict()}, status=200)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    tenant_id, subject, zed_token = _extract_auth_headers(request)

    try:
        service.authorizer.authorize(
            tenant_id, subject, "cloudevents:read", zed_token=zed_token
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)

    if not service.config.feature_flags.enable_sse_streaming:
        return web.json_response({"error": "SSE streaming disabled"}, status=503)

    max_events_raw = request.query.get("max_events")
    max_events = int(max_events_raw) if max_events_raw is not None else 0
    timeout_sec = float(request.query.get("timeout", "2.0"))

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await response.prepare(request)

    queue = service.subscribe_sse(tenant_id)
    sent = 0
    try:
        connected_frame = (
            f"event: connected\ndata: {json.dumps({'tenant_id': tenant_id, 'feature_id': FEATURE_ID})}\n\n"
        )
        await response.write(connected_frame.encode("utf-8"))
        sent += 1

        while max_events == 0 or sent < max_events:
            try:
                item = await asyncio.wait_for(queue.get(), timeout=timeout_sec)
            except TimeoutError:
                break
            frame = f"event: {item['event']}\ndata: {json.dumps(item['data'])}\n\n"
            await response.write(frame.encode("utf-8"))
            sent += 1
    finally:
        service.unsubscribe_sse(tenant_id, queue)
        await response.write_eof()

    return response


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[BRIDGE_SERVICE_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract": CONTRACT_ID,
            "circuit_state": service.circuit_breaker.state,
            "otel_buffered_spans": service.otel.count(),
            "feature_flags": service.config.feature_flags.to_dict(),
        },
        status=200,
    )


def register_bridge_routes(
    app: web.Application,
    service: R03CloudEventsWorkflowBridgeService,
    *,
    manage_lifecycle: bool = True,
) -> web.Application:
    """Register R13-F13 REST + SSE routes onto an existing aiohttp Application."""
    app[BRIDGE_SERVICE_APP_KEY] = service

    app.router.add_post(ENDPOINT_BASE, _handle_enqueue)
    app.router.add_get(ENDPOINT_BASE, _handle_list_events)
    app.router.add_post(f"{ENDPOINT_BASE}/poll", _handle_poll)
    app.router.add_get(f"{ENDPOINT_BASE}/stream", _handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_BASE}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_BASE}/{{record_id}}", _handle_get_event)
    app.router.add_post(f"{ENDPOINT_BASE}/{{record_id}}/replay", _handle_replay)

    if manage_lifecycle:
        async def _cleanup(target_app: web.Application) -> None:
            await target_app[BRIDGE_SERVICE_APP_KEY].close()

        app.on_cleanup.append(_cleanup)

    return app


def create_bridge_app(
    service: R03CloudEventsWorkflowBridgeService,
    *,
    manage_lifecycle: bool = True,
) -> web.Application:
    """Create a standalone aiohttp Application wired with R13-F13 bridge routes."""
    app = web.Application()
    return register_bridge_routes(app, service, manage_lifecycle=manage_lifecycle)
