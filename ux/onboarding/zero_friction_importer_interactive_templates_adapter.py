"""Feature R13-F19: Zero-Friction Importer & Interactive Templates Adapter.

Canonical Owner: R13 (CANONICAL-OWNER, Core-Unique internal.core.v1, [SES-5])
Endpoint: /api/v2/supervideodownloader/zero-friction-importer-interactive-templates
CloudEvent: com.aether.r13.zero_friction_importer_interactive_templates.v1
SQLite Entity: supervideodownloader_onboarding_progress_f19
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import ipaddress
import json
import random
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from aiohttp import web

from app.checksum import COMMON_ALGORITHMS, parseChecksum

# ---------------------------------------------------------------------------
# Canonical Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F19"
OWNER_ID = "R13"
OWNERSHIP_ROLE = "CANONICAL-OWNER"
CONTRACT_TIER = "Core-Unique"
CONTRACT_VERSION = "internal.core.v1"
ENDPOINT_PATH = "/api/v2/supervideodownloader/zero-friction-importer-interactive-templates"
CLOUDEVENT_TYPE = "com.aether.r13.zero_friction_importer_interactive_templates.v1"
SQLITE_TABLE = "supervideodownloader_onboarding_progress_f19"

LCP_BUDGET_MS = 1200
SERVER_RESPONSE_TARGET_MS = 50
FALLBACK_BUDGET_MS = 500
OTEL_RING_BUFFER_SIZE = 1000
ZEDTOKEN_CACHE_TTL_SECONDS = 60.0
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
MAX_RETRY_ATTEMPTS = 3
GENESIS_CHECKSUM = "0" * 64

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOSTNAMES = frozenset(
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
_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".home.arpa",
    ".localdomain",
)
_ALLOWED_SCHEMES = frozenset({"http", "https"})


# ---------------------------------------------------------------------------
# Enums & Structured Exceptions
# ---------------------------------------------------------------------------


class OnboardingState(StrEnum):
    WELCOME = "WELCOME"
    IMPORT_SOURCE = "IMPORT_SOURCE"
    TEMPLATE_SELECTED = "TEMPLATE_SELECTED"
    PREFLIGHT_VERIFIED = "PREFLIGHT_VERIFIED"
    COMPLETED = "COMPLETED"


class OnboardingAction(StrEnum):
    INIT = "init"
    ADVANCE = "advance"
    SKIP = "skip"
    BACK = "back"
    RESUME = "resume"
    IMPORT = "import"
    INSTANTIATE_TEMPLATE = "instantiate_template"


class ImportFormat(StrEnum):
    IDM_EF2 = "idm_ef2"
    ARIA2_INPUT = "aria2_input"
    BOOKMARK_HTML = "bookmark_html"
    JSON = "json"
    CSV = "csv"


class Permission(StrEnum):
    ONBOARDING_READ = "onboarding:read"
    ONBOARDING_WRITE = "onboarding:write"
    TEMPLATES_READ = "templates:read"
    TEMPLATES_INSTANTIATE = "templates:instantiate"
    IMPORTER_EXECUTE = "importer:execute"


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class OnboardingError(Exception):
    """Base domain error for R13-F19."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "ONBOARDING_ERROR",
        http_status: int = 400,
        retryable: bool = False,
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status
        self.retryable = retryable
        self.degraded_fallback_used = degraded_fallback_used
        self.details: dict[str, Any] = details if details is not None else {}


class SSRFValidationError(OnboardingError):
    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SSRF_VALIDATION_FAILED",
            http_status=400,
            retryable=False,
            details=details,
        )


class ValidationError(OnboardingError):
    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="VALIDATION_ERROR",
            http_status=400,
            retryable=False,
            details=details,
        )


class InvalidTransitionError(OnboardingError):
    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="INVALID_STATE_TRANSITION",
            http_status=409,
            retryable=False,
            details=details,
        )


class IdempotencyConflictError(OnboardingError):
    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="IDEMPOTENCY_CONFLICT",
            http_status=409,
            retryable=False,
            details=details,
        )


class SessionNotFoundError(OnboardingError):
    def __init__(self, message: str = "Onboarding session not found") -> None:
        super().__init__(
            message,
            code="SESSION_NOT_FOUND",
            http_status=404,
            retryable=False,
        )


class AuthorizationError(OnboardingError):
    def __init__(self, message: str = "Permission denied") -> None:
        super().__init__(
            message,
            code="FORBIDDEN",
            http_status=403,
            retryable=False,
        )


class AuthzBackendUnavailableError(OnboardingError):
    def __init__(self, message: str = "Authorization backend unavailable (fail-closed)") -> None:
        super().__init__(
            message,
            code="AUTHZ_BACKEND_UNAVAILABLE",
            http_status=503,
            retryable=True,
        )


class ProviderUnavailableError(OnboardingError):
    def __init__(
        self,
        message: str = "Core template provider unavailable",
        *,
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="CORE_PROVIDER_UNAVAILABLE",
            http_status=503,
            retryable=True,
            degraded_fallback_used=degraded_fallback_used,
            details=details,
        )


# ---------------------------------------------------------------------------
# Frozen Dataclasses (slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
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
class FeatureFlags:
    enable_remote_template_registry: bool = True
    enable_sse_streaming: bool = True
    enable_idm_ef2_importer: bool = True
    enable_aria2_importer: bool = True
    enable_bookmark_html_importer: bool = True
    enable_lcp_prerender_metadata: bool = True
    strict_ssrf_blocking: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_remote_template_registry": self.enable_remote_template_registry,
            "enable_sse_streaming": self.enable_sse_streaming,
            "enable_idm_ef2_importer": self.enable_idm_ef2_importer,
            "enable_aria2_importer": self.enable_aria2_importer,
            "enable_bookmark_html_importer": self.enable_bookmark_html_importer,
            "enable_lcp_prerender_metadata": self.enable_lcp_prerender_metadata,
            "strict_ssrf_blocking": self.strict_ssrf_blocking,
        }


@dataclass(frozen=True, slots=True)
class TelemetrySpan:
    trace_id: str
    span_id: str
    name: str
    start_time_utc: str
    duration_ms: float
    status: str
    correlation_id: str
    attributes: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_time_utc": self.start_time_utc,
            "duration_ms": round(self.duration_ms, 3),
            "status": self.status,
            "correlation_id": self.correlation_id,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class AuthContext:
    tenant_id: str
    principal_id: str
    role: str
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class ImportedDownloadItem:
    url: str
    filename: str | None = None
    folder: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    checksum: str | None = None
    checksum_algorithm: str | None = None
    options: tuple[tuple[str, str], ...] = ()
    source_format: ImportFormat = ImportFormat.JSON

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "filename": self.filename,
            "folder": self.folder,
            "headers": dict(self.headers),
            "checksum": self.checksum,
            "checksum_algorithm": self.checksum_algorithm,
            "options": dict(self.options),
            "source_format": self.source_format.value,
        }


@dataclass(frozen=True, slots=True)
class RejectedImportItem:
    raw_url: str
    reason: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "raw_url": self.raw_url,
            "reason": self.reason,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ImportResult:
    source_format: ImportFormat
    accepted_items: tuple[ImportedDownloadItem, ...]
    rejected_items: tuple[RejectedImportItem, ...]
    duplicate_count: int
    settings: dict[str, Any]
    import_digest: str

    def summary_dict(self) -> dict[str, Any]:
        return {
            "source_format": self.source_format.value,
            "accepted_count": len(self.accepted_items),
            "rejected_count": len(self.rejected_items),
            "duplicate_count": self.duplicate_count,
            "import_digest": self.import_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_format": self.source_format.value,
            "accepted_items": [item.to_dict() for item in self.accepted_items],
            "rejected_items": [item.to_dict() for item in self.rejected_items],
            "duplicate_count": self.duplicate_count,
            "settings": dict(self.settings),
            "import_digest": self.import_digest,
            "summary": self.summary_dict(),
        }


@dataclass(frozen=True, slots=True)
class TemplateField:
    name: str
    label: str
    field_type: str  # "integer" | "boolean" | "string" | "enum" | "url"
    default: Any
    options: tuple[str, ...] = ()
    min_value: int | float | None = None
    max_value: int | float | None = None
    required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "field_type": self.field_type,
            "default": self.default,
            "options": list(self.options),
            "min_value": self.min_value,
            "max_value": self.max_value,
            "required": self.required,
        }


@dataclass(frozen=True, slots=True)
class InteractiveTemplate:
    template_id: str
    name: str
    category: str
    description: str
    version: str
    default_settings: dict[str, Any]
    interactive_fields: tuple[TemplateField, ...]
    estimated_lcp_ms: int
    source: str = "offline_catalog"

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "version": self.version,
            "default_settings": dict(self.default_settings),
            "interactive_fields": [f.to_dict() for f in self.interactive_fields],
            "estimated_lcp_ms": self.estimated_lcp_ms,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class TemplateInstance:
    template_id: str
    version: str
    resolved_settings: dict[str, Any]
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "version": self.version,
            "resolved_settings": dict(self.resolved_settings),
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class LcpPrerenderMetadata:
    lcp_budget_ms: int
    estimated_lcp_ms: int
    progressive_stage: int
    critical_payload_bytes: int
    next_recommended_action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "lcp_budget_ms": self.lcp_budget_ms,
            "estimated_lcp_ms": self.estimated_lcp_ms,
            "progressive_stage": self.progressive_stage,
            "critical_payload_bytes": self.critical_payload_bytes,
            "next_recommended_action": self.next_recommended_action,
        }


@dataclass(frozen=True, slots=True)
class AuditTransitionEntry:
    step_index: int
    from_state: str | None
    to_state: str
    action: str
    payload_digest: str
    prev_checksum: str
    audit_checksum: str
    timestamp_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "action": self.action,
            "payload_digest": self.payload_digest,
            "prev_checksum": self.prev_checksum,
            "audit_checksum": self.audit_checksum,
            "timestamp_utc": self.timestamp_utc,
        }


@dataclass(frozen=True, slots=True)
class OnboardingSessionRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: OnboardingState
    payload: dict[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "payload": dict(self.payload),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


# ---------------------------------------------------------------------------
# Deterministic Helpers & Checksum Chain
# ---------------------------------------------------------------------------


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def compute_audit_checksum(
    *,
    prev_checksum: str,
    session_id: str,
    tenant_id: str,
    from_state: str | None,
    to_state: str,
    action: str,
    step_index: int,
    payload_digest: str,
) -> str:
    """Compute a deterministic SHA-256 link in the onboarding audit chain."""
    envelope = {
        "prev": prev_checksum,
        "session_id": session_id,
        "tenant_id": tenant_id,
        "from_state": from_state,
        "to_state": to_state,
        "action": action,
        "step_index": step_index,
        "payload_digest": payload_digest,
    }
    return _sha256_hex(_canonical_json(envelope))


def verify_audit_chain(
    history: list[dict[str, Any]],
    *,
    session_id: str,
    tenant_id: str,
) -> bool:
    """Verify every link in an onboarding session's SHA-256 audit chain."""
    if not history:
        return False
    expected_prev = GENESIS_CHECKSUM
    for idx, entry in enumerate(history):
        if entry.get("step_index") != idx:
            return False
        if entry.get("prev_checksum") != expected_prev:
            return False
        recomputed = compute_audit_checksum(
            prev_checksum=expected_prev,
            session_id=session_id,
            tenant_id=tenant_id,
            from_state=entry.get("from_state"),
            to_state=str(entry.get("to_state", "")),
            action=str(entry.get("action", "")),
            step_index=idx,
            payload_digest=str(entry.get("payload_digest", "")),
        )
        if entry.get("audit_checksum") != recomputed:
            return False
        expected_prev = recomputed
    return True


def build_lcp_metadata(
    state: OnboardingState,
    payload: Mapping[str, Any],
) -> LcpPrerenderMetadata:
    """Build lightweight pre-rendered metadata supporting LCP < 1.2s."""
    stage_map: dict[OnboardingState, tuple[int, int, str]] = {
        OnboardingState.WELCOME: (0, 140, "import_or_choose_template"),
        OnboardingState.IMPORT_SOURCE: (1, 210, "select_interactive_template"),
        OnboardingState.TEMPLATE_SELECTED: (2, 240, "run_preflight_verification"),
        OnboardingState.PREFLIGHT_VERIFIED: (3, 180, "complete_onboarding"),
        OnboardingState.COMPLETED: (4, 120, "open_download_queue"),
    }
    stage, est_ms, next_action = stage_map[state]
    critical_bytes = len(_canonical_json(dict(payload)).encode("utf-8"))
    return LcpPrerenderMetadata(
        lcp_budget_ms=LCP_BUDGET_MS,
        estimated_lcp_ms=min(est_ms, LCP_BUDGET_MS),
        progressive_stage=stage,
        critical_payload_bytes=critical_bytes,
        next_recommended_action=next_action,
    )


def build_cloudevent(
    *,
    record: OnboardingSessionRecord,
    action: str,
    previous_status: OnboardingState | None,
    correlation_id: str,
    degraded_fallback_used: bool = False,
    error_envelope: StructuredErrorEnvelope | None = None,
) -> dict[str, Any]:
    """Construct a Core-Unique CloudEvent (com.aether.r13.zero_friction_importer_interactive_templates.v1)."""
    lcp = build_lcp_metadata(record.status, record.payload)
    import_summary = record.payload.get("import_summary")
    selected_template = record.payload.get("selected_template")
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": ENDPOINT_PATH,
        "type": CLOUDEVENT_TYPE,
        "time": _utc_now_iso(),
        "datacontenttype": "application/json",
        "subject": record.id,
        "tenantid": record.tenant_id,
        "correlationid": correlation_id,
        "contractversion": CONTRACT_VERSION,
        "data": {
            "session_id": record.id,
            "tenant_id": record.tenant_id,
            "idempotency_key": record.idempotency_key,
            "status": record.status.value,
            "previous_status": previous_status.value if previous_status is not None else None,
            "action": action,
            "audit_checksum": record.audit_checksum,
            "import_summary": import_summary,
            "selected_template": selected_template,
            "degraded_fallback_used": degraded_fallback_used,
            "lcp_metadata": lcp.to_dict(),
            "error": error_envelope.to_dict() if error_envelope is not None else None,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
        },
    }


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-event ring buffer)
# ---------------------------------------------------------------------------


class OTelSpanEmitter:
    """Non-blocking OpenTelemetry-compatible span ring buffer."""

    def __init__(
        self,
        *,
        max_events: int = OTEL_RING_BUFFER_SIZE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_events = max_events
        self._buffer: deque[TelemetrySpan] = deque(maxlen=max_events)
        self._clock = clock

    @property
    def max_events(self) -> int:
        return self._max_events

    def emit(self, span: TelemetrySpan) -> None:
        """Append span to ring buffer without blocking or raising."""
        self._buffer.append(span)

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        correlation_id: str,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[dict[str, str]]:
        start_mono = self._clock()
        start_utc = _utc_now_iso()
        trace_id = uuid.uuid4().hex
        span_id = uuid.uuid4().hex[:16]
        attr_bag: dict[str, str] = (
            {str(k): str(v) for k, v in attributes.items()} if attributes else {}
        )
        status = "OK"
        try:
            yield attr_bag
        except Exception as exc:
            status = "ERROR"
            attr_bag["error.type"] = type(exc).__name__
            raise
        finally:
            duration_ms = max(0.0, (self._clock() - start_mono) * 1000.0)
            span = TelemetrySpan(
                trace_id=trace_id,
                span_id=span_id,
                name=name,
                start_time_utc=start_utc,
                duration_ms=duration_ms,
                status=status,
                correlation_id=correlation_id,
                attributes=tuple(sorted(attr_bag.items())),
            )
            self.emit(span)

    def snapshot(self) -> list[TelemetrySpan]:
        return list(self._buffer)

    def count(self) -> int:
        return len(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()


# ---------------------------------------------------------------------------
# [SES-1] URL Sanitization & SSRF Protection
# ---------------------------------------------------------------------------


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_blocked_ip(ip_obj.ipv4_mapped)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return False


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _try_extract_port(parsed: Any) -> tuple[int | None, bool]:
    try:
        return parsed.port, True
    except ValueError:
        return None, False


def sanitize_and_validate_url(
    raw_url: str,
    *,
    dns_resolver: Callable[[str], list[str]] | None = None,
    strict_ssrf: bool = True,
) -> str:
    """Sanitize and validate a URL against SSRF and unsafe scheme vectors."""
    if not isinstance(raw_url, str):
        raise SSRFValidationError("URL must be a string")

    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFValidationError("URL must not be empty")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SSRFValidationError("URL contains control characters")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFValidationError(
            f"Unsupported URL scheme: {scheme or 'missing'}",
            details={"scheme": scheme},
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in URL are not permitted")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFValidationError("URL is missing a valid hostname")

    host_lower = hostname.lower().rstrip(".")
    if not host_lower:
        raise SSRFValidationError("URL hostname is empty after normalization")

    port, port_ok = _try_extract_port(parsed)
    if not port_ok:
        raise SSRFValidationError("URL contains an invalid port")

    if strict_ssrf:
        if host_lower in _BLOCKED_HOSTNAMES or any(
            host_lower.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
        ):
            raise SSRFValidationError(
                f"Blocked internal or metadata hostname: {host_lower}",
                details={"hostname": host_lower},
            )

        ip_obj = _try_parse_ip(host_lower)
        if ip_obj is not None:
            if _is_blocked_ip(ip_obj):
                raise SSRFValidationError(
                    f"Blocked non-public IP address: {host_lower}",
                    details={"ip": host_lower},
                )
        elif dns_resolver is not None:
            resolved_ips = dns_resolver(host_lower)
            for resolved in resolved_ips:
                resolved_ip = _try_parse_ip(resolved)
                if resolved_ip is None:
                    raise SSRFValidationError(
                        f"DNS resolver returned invalid IP: {resolved}",
                        details={"hostname": host_lower, "resolved": resolved},
                    )
                if _is_blocked_ip(resolved_ip):
                    raise SSRFValidationError(
                        f"Hostname {host_lower} resolved to blocked IP: {resolved}",
                        details={"hostname": host_lower, "ip": resolved},
                    )

    # Reconstruct normalized URL (strip fragment)
    host_display = f"[{host_lower}]" if ":" in host_lower else host_lower
    default_port = 80 if scheme == "http" else 443
    netloc = (
        f"{host_display}:{port}"
        if port is not None and port != default_port
        else host_display
    )
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


# ---------------------------------------------------------------------------
# Zero-Friction Importer (IDM .ef2, aria2 .input, Bookmark HTML, JSON, CSV)
# ---------------------------------------------------------------------------


class _NetscapeBookmarkParser(HTMLParser):
    """Deterministic parser for browser bookmark HTML exports."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[dict[str, Any]] = []
        self._current_folder: str | None = None
        self._in_h3 = False
        self._h3_chunks: list[str] = []
        self._in_a = False
        self._a_href: str | None = None
        self._a_attrs: dict[str, str] = {}
        self._a_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_lower == "h3":
            self._in_h3 = True
            self._h3_chunks = []
        elif tag_lower == "a":
            self._in_a = True
            self._a_href = attr_map.get("href")
            self._a_attrs = attr_map
            self._a_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_h3:
            self._h3_chunks.append(data)
        elif self._in_a:
            self._a_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "h3" and self._in_h3:
            self._in_h3 = False
            folder = "".join(self._h3_chunks).strip()
            if folder:
                self._current_folder = folder
        elif tag_lower == "a" and self._in_a:
            self._in_a = False
            if self._a_href:
                title = "".join(self._a_chunks).strip()
                options: dict[str, str] = {}
                if title:
                    options["title"] = title
                if "add_date" in self._a_attrs:
                    options["add_date"] = self._a_attrs["add_date"]
                self.items.append(
                    {
                        "url": self._a_href,
                        "filename": title or None,
                        "folder": self._current_folder,
                        "options": options,
                    }
                )
            self._a_href = None
            self._a_attrs = {}
            self._a_chunks = []


def _extract_checksum(raw_checksum: str | None) -> tuple[str | None, str | None]:
    """Normalize checksum string using app.checksum.parseChecksum."""
    if not raw_checksum or not isinstance(raw_checksum, str):
        return None, None
    text = raw_checksum.strip()
    if not text:
        return None, None
    algo: str | None = None
    digest_part = text
    if "=" in text:
        prefix, value = text.split("=", 1)
        normalized_algo = prefix.strip().lower().replace("-", "")
        if normalized_algo in COMMON_ALGORITHMS:
            algo = normalized_algo
            digest_part = value
    elif ":" in text:
        prefix, value = text.split(":", 1)
        normalized_algo = prefix.strip().lower().replace("-", "")
        if normalized_algo in COMMON_ALGORITHMS:
            algo = normalized_algo
            digest_part = value
    parsed_digest = parseChecksum(digest_part)
    if not parsed_digest:
        return None, None
    if algo is None:
        length_map = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
        algo = length_map.get(len(parsed_digest), "sha256")
    return parsed_digest, algo


class ZeroFrictionImporter:
    """Deterministic multi-format queue & settings importer with SSRF filtering."""

    def __init__(
        self,
        *,
        feature_flags: FeatureFlags | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._flags = feature_flags or FeatureFlags()
        self._dns_resolver = dns_resolver

    def detect_format(self, raw_content: str) -> ImportFormat:
        stripped = raw_content.lstrip()
        if not stripped:
            raise ValidationError("Import content must not be empty")
        if stripped.startswith(("{", "[")):
            return ImportFormat.JSON
        lower_head = stripped[:512].lower()
        if "<!doctype netscape-bookmark-file" in lower_head or "<a href=" in lower_head:
            return ImportFormat.BOOKMARK_HTML
        if stripped.startswith("<") and "\n>" in stripped:
            return ImportFormat.IDM_EF2
        first_line = stripped.splitlines()[0].lower()
        if "," in first_line and ("url" in first_line or first_line.startswith(("http://", "https://"))):
            return ImportFormat.CSV
        return ImportFormat.ARIA2_INPUT

    def parse(
        self,
        raw_content: str,
        source_format: ImportFormat | str | None = None,
        *,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> ImportResult:
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise ValidationError("Import content must be a non-empty string")

        if source_format is None:
            fmt = self.detect_format(raw_content)
        elif isinstance(source_format, ImportFormat):
            fmt = source_format
        else:
            try:
                fmt = ImportFormat(source_format.strip().lower())
            except ValueError:
                raise ValidationError(f"Unsupported import format: {source_format}") from None

        if fmt == ImportFormat.IDM_EF2 and not self._flags.enable_idm_ef2_importer:
            raise ValidationError("IDM .ef2 importer is disabled by feature flag")
        if fmt == ImportFormat.ARIA2_INPUT and not self._flags.enable_aria2_importer:
            raise ValidationError("aria2 .input importer is disabled by feature flag")
        if fmt == ImportFormat.BOOKMARK_HTML and not self._flags.enable_bookmark_html_importer:
            raise ValidationError("Bookmark HTML importer is disabled by feature flag")

        if fmt == ImportFormat.IDM_EF2:
            raw_entries, settings = self._parse_idm_ef2(raw_content)
        elif fmt == ImportFormat.ARIA2_INPUT:
            raw_entries, settings = self._parse_aria2_input(raw_content)
        elif fmt == ImportFormat.BOOKMARK_HTML:
            raw_entries, settings = self._parse_bookmark_html(raw_content)
        elif fmt == ImportFormat.JSON:
            raw_entries, settings = self._parse_json(raw_content)
        else:
            raw_entries, settings = self._parse_csv(raw_content)

        resolver = dns_resolver if dns_resolver is not None else self._dns_resolver
        accepted: list[ImportedDownloadItem] = []
        rejected: list[RejectedImportItem] = []
        seen_urls: set[str] = set()
        duplicate_count = 0

        for entry in raw_entries:
            raw_url = str(entry.get("url", ""))
            try:
                sanitized_url = sanitize_and_validate_url(
                    raw_url,
                    dns_resolver=resolver,
                    strict_ssrf=self._flags.strict_ssrf_blocking,
                )
            except SSRFValidationError as exc:
                rejected.append(
                    RejectedImportItem(
                        raw_url=raw_url,
                        reason="SSRF_BLOCKED",
                        detail=exc.message,
                    )
                )
                continue

            if sanitized_url in seen_urls:
                duplicate_count += 1
                continue
            seen_urls.add(sanitized_url)

            raw_headers = entry.get("headers") or {}
            headers_tuple = tuple(
                sorted((str(k).strip(), str(v).strip()) for k, v in raw_headers.items())
            )
            raw_options = entry.get("options") or {}
            options_tuple = tuple(
                sorted((str(k).strip(), str(v).strip()) for k, v in raw_options.items())
            )
            checksum, algo = _extract_checksum(entry.get("checksum"))
            filename = entry.get("filename")
            folder = entry.get("folder")

            accepted.append(
                ImportedDownloadItem(
                    url=sanitized_url,
                    filename=str(filename).strip() if filename else None,
                    folder=str(folder).strip() if folder else None,
                    headers=headers_tuple,
                    checksum=checksum,
                    checksum_algorithm=algo,
                    options=options_tuple,
                    source_format=fmt,
                )
            )

        digest_payload = {
            "source_format": fmt.value,
            "accepted": [item.to_dict() for item in accepted],
            "rejected": [item.to_dict() for item in rejected],
            "duplicate_count": duplicate_count,
            "settings": settings,
        }
        import_digest = _sha256_hex(_canonical_json(digest_payload))

        return ImportResult(
            source_format=fmt,
            accepted_items=tuple(accepted),
            rejected_items=tuple(rejected),
            duplicate_count=duplicate_count,
            settings=settings,
            import_digest=import_digest,
        )

    def _parse_idm_ef2(self, raw_content: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        settings: dict[str, Any] = {"importer": "idm_ef2"}
        in_block = False
        block_lines: list[str] = []

        for raw_line in raw_content.splitlines():
            line = raw_line.strip()
            if line == "<":
                in_block = True
                block_lines = []
                continue
            if line == ">" and in_block:
                in_block = False
                if block_lines:
                    entries.append(self._idm_block_to_entry(block_lines))
                block_lines = []
                continue
            if in_block and line:
                block_lines.append(line)

        return entries, settings

    def _idm_block_to_entry(self, block_lines: list[str]) -> dict[str, Any]:
        url = block_lines[0]
        headers: dict[str, str] = {}
        options: dict[str, str] = {}
        filename: str | None = None
        folder: str | None = None
        checksum: str | None = None

        for line in block_lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key_lower = key.strip().lower()
            val = value.strip()
            if key_lower in ("referer", "cookie", "user-agent"):
                headers[key.strip()] = val
            elif key_lower in ("out", "filename"):
                filename = val
            elif key_lower in ("dir", "folder"):
                folder = val
            elif key_lower == "checksum":
                checksum = val
            else:
                options[key_lower] = val

        return {
            "url": url,
            "filename": filename,
            "folder": folder,
            "headers": headers,
            "checksum": checksum,
            "options": options,
        }

    def _parse_aria2_input(self, raw_content: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        settings: dict[str, Any] = {"importer": "aria2_input"}
        current: dict[str, Any] | None = None

        for raw_line in raw_content.splitlines():
            if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                continue
            if raw_line[0] in (" ", "\t"):
                if current is None:
                    continue
                opt_line = raw_line.strip()
                if "=" not in opt_line:
                    continue
                k, v = opt_line.split("=", 1)
                key = k.strip().lower()
                val = v.strip()
                if key == "out":
                    current["filename"] = val
                elif key == "dir":
                    current["folder"] = val
                elif key == "checksum":
                    current["checksum"] = val
                elif key == "header" and ":" in val:
                    hk, hv = val.split(":", 1)
                    current["headers"][hk.strip()] = hv.strip()
                else:
                    current["options"][key] = val
                    if key in ("split", "max-connection-per-server", "max-overall-download-limit"):
                        settings[key] = val
            else:
                # Tab-separated mirrors on the same line: take primary URL
                primary_url = raw_line.split("\t")[0].strip()
                current = {
                    "url": primary_url,
                    "filename": None,
                    "folder": None,
                    "headers": {},
                    "checksum": None,
                    "options": {},
                }
                entries.append(current)

        return entries, settings

    def _parse_bookmark_html(self, raw_content: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        parser = _NetscapeBookmarkParser()
        parser.feed(raw_content)
        parser.close()
        return parser.items, {"importer": "bookmark_html"}

    def _parse_json(self, raw_content: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        try:
            data = json.loads(raw_content)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid JSON import payload: {exc.msg}") from None

        settings: dict[str, Any] = {"importer": "json"}
        raw_list: list[Any]
        if isinstance(data, list):
            raw_list = data
        elif isinstance(data, dict):
            if isinstance(data.get("settings"), dict):
                settings.update(data["settings"])
            candidate = data.get("items") or data.get("downloads") or data.get("urls") or []
            if not isinstance(candidate, list):
                raise ValidationError("JSON manifest items/downloads/urls must be a list")
            raw_list = candidate
        else:
            raise ValidationError("JSON manifest must be an object or array")

        entries: list[dict[str, Any]] = []
        for elem in raw_list:
            if isinstance(elem, str):
                entries.append({"url": elem})
            elif isinstance(elem, dict):
                entries.append(
                    {
                        "url": elem.get("url", ""),
                        "filename": elem.get("filename") or elem.get("out"),
                        "folder": elem.get("folder") or elem.get("dir") or elem.get("category"),
                        "headers": elem.get("headers") if isinstance(elem.get("headers"), dict) else {},
                        "checksum": elem.get("checksum"),
                        "options": elem.get("options") if isinstance(elem.get("options"), dict) else {},
                    }
                )
        return entries, settings

    def _parse_csv(self, raw_content: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        settings: dict[str, Any] = {"importer": "csv"}
        entries: list[dict[str, Any]] = []
        lines = [line for line in raw_content.splitlines() if line.strip()]
        if not lines:
            return entries, settings

        first_cols = [c.strip().lower() for c in lines[0].split(",")]
        if "url" in first_cols:
            reader = csv.DictReader(io.StringIO(raw_content))
            for row in reader:
                norm_row = {
                    (k.strip().lower() if k else ""): (v.strip() if v else "")
                    for k, v in row.items()
                }
                url = norm_row.get("url", "")
                if not url:
                    continue
                options = {
                    k: v
                    for k, v in norm_row.items()
                    if k not in ("url", "filename", "out", "folder", "dir", "category", "checksum") and v
                }
                entries.append(
                    {
                        "url": url,
                        "filename": norm_row.get("filename") or norm_row.get("out") or None,
                        "folder": norm_row.get("folder") or norm_row.get("dir") or norm_row.get("category") or None,
                        "checksum": norm_row.get("checksum") or None,
                        "headers": {},
                        "options": options,
                    }
                )
        else:
            reader_plain = csv.reader(io.StringIO(raw_content))
            for row in reader_plain:
                if not row:
                    continue
                entries.append(
                    {
                        "url": row[0].strip(),
                        "filename": row[1].strip() if len(row) > 1 and row[1].strip() else None,
                        "folder": row[2].strip() if len(row) > 2 and row[2].strip() else None,
                        "checksum": row[3].strip() if len(row) > 3 and row[3].strip() else None,
                        "headers": {},
                        "options": {},
                    }
                )
        return entries, settings


# ---------------------------------------------------------------------------
# Curated Interactive Preset Templates (Offline Built-In Catalog)
# ---------------------------------------------------------------------------


OFFLINE_TEMPLATE_CATALOG: tuple[InteractiveTemplate, ...] = (
    InteractiveTemplate(
        template_id="ai-dataset-mirror",
        name="AI Dataset Mirror",
        category="data-engineering",
        description="High-throughput shard mirroring with SHA-256 verification and automatic resume.",
        version="1.0.0",
        default_settings={
            "max_concurrent_downloads": 16,
            "verify_checksum_algorithm": "sha256",
            "auto_resume": True,
            "rate_limit_mbps": 0,
            "output_layout": "mirror-tree",
        },
        interactive_fields=(
            TemplateField(
                name="max_concurrent_downloads",
                label="Concurrent Streams",
                field_type="integer",
                default=16,
                min_value=1,
                max_value=64,
            ),
            TemplateField(
                name="verify_checksum_algorithm",
                label="Checksum Algorithm",
                field_type="enum",
                default="sha256",
                options=("md5", "sha1", "sha256", "sha512"),
            ),
            TemplateField(
                name="auto_resume",
                label="Auto Resume Interrupted Shards",
                field_type="boolean",
                default=True,
            ),
            TemplateField(
                name="mirror_url",
                label="Optional Remote Manifest URL",
                field_type="url",
                default="",
            ),
        ),
        estimated_lcp_ms=160,
        source="offline_catalog",
    ),
    InteractiveTemplate(
        template_id="4k-hls-archiver",
        name="4K HLS Archiver",
        category="media-archival",
        description="Adaptive 4K HLS/DASH stream archiver with lossless remuxing and subtitle capture.",
        version="1.0.0",
        default_settings={
            "target_resolution": "2160p",
            "remux_container": "mkv",
            "download_subtitles": True,
            "segment_concurrency": 8,
            "verify_segment_hashes": True,
        },
        interactive_fields=(
            TemplateField(
                name="target_resolution",
                label="Target Resolution",
                field_type="enum",
                default="2160p",
                options=("1080p", "1440p", "2160p"),
            ),
            TemplateField(
                name="remux_container",
                label="Output Container",
                field_type="enum",
                default="mkv",
                options=("mp4", "mkv", "ts"),
            ),
            TemplateField(
                name="download_subtitles",
                label="Include Subtitles",
                field_type="boolean",
                default=True,
            ),
            TemplateField(
                name="segment_concurrency",
                label="Segment Workers",
                field_type="integer",
                default=8,
                min_value=1,
                max_value=32,
            ),
        ),
        estimated_lcp_ms=180,
        source="offline_catalog",
    ),
    InteractiveTemplate(
        template_id="batch-playlist-sync",
        name="Batch Playlist Sync",
        category="automation",
        description="Incremental multi-source playlist synchronizer with deduplication and folder templating.",
        version="1.0.0",
        default_settings={
            "sync_interval_minutes": 60,
            "deduplicate_by_url": True,
            "folder_template": "{category}/{date}",
            "max_items_per_run": 200,
        },
        interactive_fields=(
            TemplateField(
                name="sync_interval_minutes",
                label="Sync Interval (Minutes)",
                field_type="integer",
                default=60,
                min_value=5,
                max_value=1440,
            ),
            TemplateField(
                name="deduplicate_by_url",
                label="Deduplicate URLs",
                field_type="boolean",
                default=True,
            ),
            TemplateField(
                name="folder_template",
                label="Folder Template",
                field_type="string",
                default="{category}/{date}",
            ),
            TemplateField(
                name="max_items_per_run",
                label="Max Items Per Run",
                field_type="integer",
                default=200,
                min_value=1,
                max_value=5000,
            ),
        ),
        estimated_lcp_ms=170,
        source="offline_catalog",
    ),
    InteractiveTemplate(
        template_id="podcast-lecture-offline",
        name="Podcast & Lecture Offline Pack",
        category="education",
        description="Bandwidth-friendly audio & lecture downloader with chapter indexing.",
        version="1.0.0",
        default_settings={
            "audio_only": True,
            "rate_limit_kbps": 2048,
            "embed_chapters": True,
        },
        interactive_fields=(
            TemplateField(
                name="audio_only",
                label="Audio Only",
                field_type="boolean",
                default=True,
            ),
            TemplateField(
                name="rate_limit_kbps",
                label="Rate Limit (KB/s)",
                field_type="integer",
                default=2048,
                min_value=64,
                max_value=102400,
            ),
            TemplateField(
                name="embed_chapters",
                label="Embed Chapter Metadata",
                field_type="boolean",
                default=True,
            ),
        ),
        estimated_lcp_ms=150,
        source="offline_catalog",
    ),
)


def instantiate_template(
    template: InteractiveTemplate,
    overrides: Mapping[str, Any] | None = None,
    *,
    dns_resolver: Callable[[str], list[str]] | None = None,
    strict_ssrf: bool = True,
) -> TemplateInstance:
    """Validate overrides against template interactive fields and produce a TemplateInstance."""
    resolved = dict(template.default_settings)
    if not overrides:
        return TemplateInstance(
            template_id=template.template_id,
            version=template.version,
            resolved_settings=resolved,
            source=template.source,
        )

    fields_by_name = {f.name: f for f in template.interactive_fields}
    for key, value in overrides.items():
        if key not in fields_by_name:
            raise ValidationError(
                f"Unknown template parameter '{key}' for template '{template.template_id}'"
            )
        spec = fields_by_name[key]
        if spec.field_type == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"Parameter '{key}' must be an integer")
            if spec.min_value is not None and value < spec.min_value:
                raise ValidationError(f"Parameter '{key}' must be >= {spec.min_value}")
            if spec.max_value is not None and value > spec.max_value:
                raise ValidationError(f"Parameter '{key}' must be <= {spec.max_value}")
            resolved[key] = value
        elif spec.field_type == "boolean":
            if not isinstance(value, bool):
                raise ValidationError(f"Parameter '{key}' must be a boolean")
            resolved[key] = value
        elif spec.field_type == "enum":
            if not isinstance(value, str) or value not in spec.options:
                raise ValidationError(
                    f"Parameter '{key}' must be one of {list(spec.options)}"
                )
            resolved[key] = value
        elif spec.field_type == "url":
            if not isinstance(value, str):
                raise ValidationError(f"Parameter '{key}' must be a URL string")
            if value.strip():
                resolved[key] = sanitize_and_validate_url(
                    value,
                    dns_resolver=dns_resolver,
                    strict_ssrf=strict_ssrf,
                )
            else:
                resolved[key] = ""
        else:
            if not isinstance(value, str):
                raise ValidationError(f"Parameter '{key}' must be a string")
            resolved[key] = value.strip()

    return TemplateInstance(
        template_id=template.template_id,
        version=template.version,
        resolved_settings=resolved,
        source=template.source,
    )


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker + Jittered Retries + Offline Template Fallback
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Deterministic circuit breaker (5 failures / 30s recovery window)."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        return current in (CircuitState.CLOSED, CircuitState.HALF_OPEN)

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == CircuitState.HALF_OPEN or self._failure_count >= self._failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "failure_count": self._failure_count,
            "failure_threshold": self._failure_threshold,
            "recovery_timeout_seconds": self._recovery_timeout,
        }


RemoteTemplateFetcher = Callable[[str], Awaitable[tuple[int, list[dict[str, Any]]]]]


@dataclass(frozen=True, slots=True)
class TemplateCatalogResponse:
    templates: tuple[InteractiveTemplate, ...]
    source: str
    degraded_fallback_used: bool
    elapsed_ms: float
    error_envelope: StructuredErrorEnvelope | None = None


class TemplateRegistryClient:
    """Fetches interactive templates with retries, circuit breaker, SSRF check, and <500ms fallback."""

    def __init__(
        self,
        *,
        registry_url: str | None = None,
        remote_fetcher: RemoteTemplateFetcher | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        feature_flags: FeatureFlags | None = None,
        max_retries: int = MAX_RETRY_ATTEMPTS,
        base_backoff_seconds: float = 0.02,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._registry_url = registry_url
        self._remote_fetcher = remote_fetcher
        self._circuit_breaker = circuit_breaker or CircuitBreaker(clock=clock)
        self._flags = feature_flags or FeatureFlags()
        self._max_retries = max_retries
        self._base_backoff = base_backoff_seconds
        self._clock = clock
        self._sleeper = sleeper
        self._jitter_fn = jitter_fn
        self._dns_resolver = dns_resolver

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    async def list_templates(
        self,
        *,
        correlation_id: str,
        allow_fallback: bool = True,
    ) -> TemplateCatalogResponse:
        start = self._clock()

        if (
            not self._flags.enable_remote_template_registry
            or self._remote_fetcher is None
            or not self._registry_url
        ):
            return TemplateCatalogResponse(
                templates=OFFLINE_TEMPLATE_CATALOG,
                source="offline_catalog",
                degraded_fallback_used=False,
                elapsed_ms=max(0.0, (self._clock() - start) * 1000.0),
            )

        # Validate remote template registry URL against SSRF before any network attempt
        validated_url = sanitize_and_validate_url(
            self._registry_url,
            dns_resolver=self._dns_resolver,
            strict_ssrf=self._flags.strict_ssrf_blocking,
        )

        if not self._circuit_breaker.allow_request():
            return self._handle_provider_failure(
                reason="circuit_breaker_open",
                correlation_id=correlation_id,
                start_mono=start,
                allow_fallback=allow_fallback,
                attempts=0,
            )

        last_reason = "provider_error"
        attempts = 0
        for attempt in range(self._max_retries + 1):
            attempts = attempt + 1
            try:
                status_code, payload = await self._remote_fetcher(validated_url)
            except Exception as exc:
                last_reason = f"exception:{type(exc).__name__}"
                self._circuit_breaker.record_failure()
                if attempt < self._max_retries and self._circuit_breaker.allow_request():
                    delay = self._base_backoff * (2**attempt) + self._jitter_fn(0.0, 0.01)
                    await self._sleeper(delay)
                    continue
                break

            if status_code == 200:
                self._circuit_breaker.record_success()
                parsed_templates = self._parse_remote_templates(payload)
                return TemplateCatalogResponse(
                    templates=parsed_templates,
                    source="remote_registry",
                    degraded_fallback_used=False,
                    elapsed_ms=max(0.0, (self._clock() - start) * 1000.0),
                )

            if status_code == 429 or 500 <= status_code <= 599:
                last_reason = f"http_{status_code}"
                self._circuit_breaker.record_failure()
                if attempt < self._max_retries and self._circuit_breaker.allow_request():
                    delay = self._base_backoff * (2**attempt) + self._jitter_fn(0.0, 0.01)
                    await self._sleeper(delay)
                    continue
                break

            # Non-retryable 4xx from remote registry
            last_reason = f"http_{status_code}"
            self._circuit_breaker.record_failure()
            break

        return self._handle_provider_failure(
            reason=last_reason,
            correlation_id=correlation_id,
            start_mono=start,
            allow_fallback=allow_fallback,
            attempts=attempts,
        )

    def _handle_provider_failure(
        self,
        *,
        reason: str,
        correlation_id: str,
        start_mono: float,
        allow_fallback: bool,
        attempts: int,
    ) -> TemplateCatalogResponse:
        envelope = StructuredErrorEnvelope(
            code="CORE_PROVIDER_UNAVAILABLE",
            retryable=True,
            degraded_fallback_used=allow_fallback,
            correlation_id=correlation_id,
            details={
                "reason": reason,
                "attempts": attempts,
                "circuit_state": self._circuit_breaker.state.value,
                "fallback_budget_ms": FALLBACK_BUDGET_MS,
            },
        )
        if not allow_fallback:
            raise ProviderUnavailableError(
                f"Remote template registry unavailable ({reason})",
                degraded_fallback_used=False,
                details=envelope.details,
            )
        return TemplateCatalogResponse(
            templates=OFFLINE_TEMPLATE_CATALOG,
            source="offline_catalog",
            degraded_fallback_used=True,
            elapsed_ms=max(0.0, (self._clock() - start_mono) * 1000.0),
            error_envelope=envelope,
        )

    def _parse_remote_templates(
        self, payload: list[dict[str, Any]]
    ) -> tuple[InteractiveTemplate, ...]:
        parsed: list[InteractiveTemplate] = []
        for raw in payload:
            fields_list: list[TemplateField] = []
            for f in raw.get("interactive_fields", []):
                fields_list.append(
                    TemplateField(
                        name=str(f["name"]),
                        label=str(f.get("label", f["name"])),
                        field_type=str(f.get("field_type", "string")),
                        default=f.get("default"),
                        options=tuple(f.get("options", ())),
                        min_value=f.get("min_value"),
                        max_value=f.get("max_value"),
                        required=bool(f.get("required", False)),
                    )
                )
            parsed.append(
                InteractiveTemplate(
                    template_id=str(raw["template_id"]),
                    name=str(raw["name"]),
                    category=str(raw.get("category", "custom")),
                    description=str(raw.get("description", "")),
                    version=str(raw.get("version", "1.0.0")),
                    default_settings=dict(raw.get("default_settings", {})),
                    interactive_fields=tuple(fields_list),
                    estimated_lcp_ms=min(int(raw.get("estimated_lcp_ms", 200)), LCP_BUDGET_MS),
                    source="remote_registry",
                )
            )
        return tuple(parsed) if parsed else OFFLINE_TEMPLATE_CATALOG


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


_DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "viewer": frozenset({Permission.ONBOARDING_READ, Permission.TEMPLATES_READ}),
    "operator": frozenset(Permission),
    "admin": frozenset(Permission),
}


AuthzBackendChecker = Callable[[AuthContext, Permission], bool]


class RBACAuthorizer:
    """Standalone RBAC with 60s ZedToken read cache and strict fail-closed writes."""

    def __init__(
        self,
        *,
        backend_checker: AuthzBackendChecker | None = None,
        cache_ttl_seconds: float = ZEDTOKEN_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._backend_checker = backend_checker or self._default_policy_check
        self._cache_ttl = cache_ttl_seconds
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}

    @staticmethod
    def _default_policy_check(ctx: AuthContext, permission: Permission) -> bool:
        allowed_perms = _DEFAULT_ROLE_PERMISSIONS.get(ctx.role.lower(), frozenset())
        return permission in allowed_perms

    def authorize(
        self,
        ctx: AuthContext,
        permission: Permission,
        *,
        is_write: bool,
    ) -> bool:
        if not ctx.tenant_id or not ctx.principal_id:
            raise AuthorizationError("Missing tenant or principal identity")

        now = self._clock()
        cache_key = (ctx.tenant_id, ctx.principal_id, permission.value, ctx.zed_token or "")

        if not is_write and ctx.zed_token:
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if now < expires_at:
                    if not allowed:
                        raise AuthorizationError(
                            f"Principal '{ctx.principal_id}' denied '{permission.value}'"
                        )
                    return True
                del self._read_cache[cache_key]

        try:
            allowed = self._backend_checker(ctx, permission)
        except Exception:
            # Fail-closed for writes; reads without a valid cached ZedToken also fail-closed
            raise AuthzBackendUnavailableError(
                "Authorization backend error; write/uncached read denied fail-closed"
            ) from None

        if not is_write and ctx.zed_token:
            self._read_cache[cache_key] = (allowed, now + self._cache_ttl)

        if not allowed:
            raise AuthorizationError(
                f"Principal '{ctx.principal_id}' with role '{ctx.role}' denied '{permission.value}'"
            )
        return True

    def clear_cache(self) -> None:
        self._read_cache.clear()


# ---------------------------------------------------------------------------
# Progressive Disclosure State Machine
# ---------------------------------------------------------------------------


_ADVANCE_MAP: dict[OnboardingState, OnboardingState] = {
    OnboardingState.WELCOME: OnboardingState.IMPORT_SOURCE,
    OnboardingState.IMPORT_SOURCE: OnboardingState.TEMPLATE_SELECTED,
    OnboardingState.TEMPLATE_SELECTED: OnboardingState.PREFLIGHT_VERIFIED,
    OnboardingState.PREFLIGHT_VERIFIED: OnboardingState.COMPLETED,
}

_BACK_MAP: dict[OnboardingState, OnboardingState] = {
    OnboardingState.IMPORT_SOURCE: OnboardingState.WELCOME,
    OnboardingState.TEMPLATE_SELECTED: OnboardingState.IMPORT_SOURCE,
    OnboardingState.PREFLIGHT_VERIFIED: OnboardingState.TEMPLATE_SELECTED,
}

_SKIP_MAP: dict[OnboardingState, tuple[OnboardingState, ...]] = {
    OnboardingState.WELCOME: (
        OnboardingState.TEMPLATE_SELECTED,
        OnboardingState.COMPLETED,
    ),
    OnboardingState.IMPORT_SOURCE: (OnboardingState.TEMPLATE_SELECTED,),
    OnboardingState.TEMPLATE_SELECTED: (OnboardingState.PREFLIGHT_VERIFIED,),
}


def resolve_fsm_transition(
    current: OnboardingState,
    action: OnboardingAction,
    target_state: OnboardingState | None = None,
) -> OnboardingState:
    """Deterministically resolve the next onboarding FSM state or raise InvalidTransitionError."""
    if current == OnboardingState.COMPLETED:
        raise InvalidTransitionError(
            f"Cannot perform action '{action.value}' from terminal state COMPLETED"
        )

    if action == OnboardingAction.ADVANCE:
        next_state = _ADVANCE_MAP.get(current)
        if next_state is None:
            raise InvalidTransitionError(f"Cannot advance from {current.value}")
        if target_state is not None and target_state != next_state:
            raise InvalidTransitionError(
                f"Advance from {current.value} must transition to {next_state.value}, not {target_state.value}"
            )
        return next_state

    if action == OnboardingAction.BACK:
        prev_state = _BACK_MAP.get(current)
        if prev_state is None:
            raise InvalidTransitionError(f"Cannot go back from {current.value}")
        if target_state is not None and target_state != prev_state:
            raise InvalidTransitionError(
                f"Back from {current.value} must transition to {prev_state.value}, not {target_state.value}"
            )
        return prev_state

    if action == OnboardingAction.SKIP:
        allowed_targets = _SKIP_MAP.get(current, ())
        if not allowed_targets:
            raise InvalidTransitionError(f"Cannot skip from {current.value}")
        if target_state is None:
            return allowed_targets[0]
        if target_state not in allowed_targets:
            raise InvalidTransitionError(
                f"Invalid skip target {target_state.value} from {current.value}"
            )
        return target_state

    if action == OnboardingAction.RESUME:
        if target_state is not None and target_state != current:
            raise InvalidTransitionError(
                f"Resume must remain in current state {current.value}, not {target_state.value}"
            )
        return current

    raise InvalidTransitionError(f"Unsupported FSM transition action: {action.value}")


# ---------------------------------------------------------------------------
# SQLite Repository (supervideodownloader_onboarding_progress_f19)
# ---------------------------------------------------------------------------


class OnboardingProgressStore:
    """Tenant-isolated SQLite persistence for R13-F19 onboarding progress."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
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
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_updated
                ON {SQLITE_TABLE}(tenant_id, updated_at DESC)
                """
            )

    def create_idempotent(
        self,
        record: OnboardingSessionRecord,
        *,
        request_hash: str,
    ) -> tuple[OnboardingSessionRecord, bool]:
        """Insert a new session or return existing on matching (tenant_id, idempotency_key).

        Returns (record, created_bool). Raises IdempotencyConflictError if the same
        (tenant_id, idempotency_key) was previously used with a different request_hash.
        """
        existing_row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (record.tenant_id, record.idempotency_key),
        ).fetchone()

        if existing_row is not None:
            existing = self._row_to_record(existing_row)
            existing_hash = existing.payload.get("request_hash")
            if existing_hash != request_hash:
                raise IdempotencyConflictError(
                    "Idempotency-Key already used with a different request payload",
                    details={"idempotency_key": record.idempotency_key},
                )
            return existing, False

        payload_to_store = dict(record.payload)
        payload_to_store["request_hash"] = request_hash
        stored_record = OnboardingSessionRecord(
            id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            payload=payload_to_store,
            audit_checksum=record.audit_checksum,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )
        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stored_record.id,
                    stored_record.tenant_id,
                    stored_record.idempotency_key,
                    stored_record.status.value,
                    _canonical_json(stored_record.payload),
                    stored_record.audit_checksum,
                    stored_record.created_at,
                    stored_record.updated_at,
                ),
            )
        return stored_record, True

    def get_by_id(self, tenant_id: str, session_id: str) -> OnboardingSessionRecord | None:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (session_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, *, limit: int = 50) -> list[OnboardingSessionRecord]:
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ?
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, min(limit, 500))),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def update_session(self, record: OnboardingSessionRecord) -> OnboardingSessionRecord:
        with self._conn:
            cursor = self._conn.execute(
                f"""
                UPDATE {SQLITE_TABLE}
                SET status = ?, payload_json = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (
                    record.status.value,
                    _canonical_json(record.payload),
                    record.audit_checksum,
                    record.updated_at,
                    record.id,
                    record.tenant_id,
                ),
            )
        if cursor.rowcount == 0:
            raise SessionNotFoundError()
        return record

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> OnboardingProgressStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> OnboardingSessionRecord:
        return OnboardingSessionRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=OnboardingState(str(row["status"])),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )


# ---------------------------------------------------------------------------
# Service Facade (Dependency-Injected Orchestrator)
# ---------------------------------------------------------------------------


class ZeroFrictionOnboardingService:
    """Core orchestrator for R13-F19 Zero-Friction Importer & Interactive Templates."""

    def __init__(
        self,
        *,
        store: OnboardingProgressStore,
        importer: ZeroFrictionImporter | None = None,
        template_client: TemplateRegistryClient | None = None,
        authorizer: RBACAuthorizer | None = None,
        telemetry: OTelSpanEmitter | None = None,
        feature_flags: FeatureFlags | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._flags = feature_flags or FeatureFlags()
        self._store = store
        self._dns_resolver = dns_resolver
        self._importer = importer or ZeroFrictionImporter(
            feature_flags=self._flags,
            dns_resolver=dns_resolver,
        )
        self._template_client = template_client or TemplateRegistryClient(
            feature_flags=self._flags,
            dns_resolver=dns_resolver,
        )
        self._authorizer = authorizer or RBACAuthorizer()
        self._telemetry = telemetry or OTelSpanEmitter()

    @property
    def store(self) -> OnboardingProgressStore:
        return self._store

    @property
    def telemetry(self) -> OTelSpanEmitter:
        return self._telemetry

    @property
    def feature_flags(self) -> FeatureFlags:
        return self._flags

    @property
    def template_client(self) -> TemplateRegistryClient:
        return self._template_client

    @property
    def authorizer(self) -> RBACAuthorizer:
        return self._authorizer

    def create_session(
        self,
        *,
        ctx: AuthContext,
        idempotency_key: str,
        correlation_id: str,
        metadata: Mapping[str, Any] | None = None,
        import_content: str | None = None,
        import_format: str | None = None,
    ) -> tuple[OnboardingSessionRecord, dict[str, Any], bool]:
        with self._telemetry.start_span(
            "onboarding.create_session",
            correlation_id=correlation_id,
            attributes={"tenant_id": ctx.tenant_id},
        ) as span_attrs:
            self._authorizer.authorize(ctx, Permission.ONBOARDING_WRITE, is_write=True)
            if not idempotency_key or not idempotency_key.strip():
                raise ValidationError("Idempotency-Key header is required")

            clean_key = idempotency_key.strip()
            request_fingerprint = _sha256_hex(
                _canonical_json(
                    {
                        "metadata": dict(metadata) if metadata else {},
                        "import_content": import_content,
                        "import_format": import_format,
                    }
                )
            )

            import_result: ImportResult | None = None
            initial_state = OnboardingState.WELCOME
            if import_content is not None:
                import_result = self._importer.parse(import_content, import_format)
                initial_state = OnboardingState.IMPORT_SOURCE

            now_iso = _utc_now_iso()
            session_id = f"onb_{uuid.uuid4().hex[:16]}"
            payload_core: dict[str, Any] = {
                "metadata": dict(metadata) if metadata else {},
                "import_summary": import_result.summary_dict() if import_result else None,
                "imported_items": (
                    [item.to_dict() for item in import_result.accepted_items]
                    if import_result
                    else []
                ),
                "rejected_items": (
                    [item.to_dict() for item in import_result.rejected_items]
                    if import_result
                    else []
                ),
                "selected_template": None,
            }
            payload_digest = _sha256_hex(_canonical_json(payload_core))
            checksum = compute_audit_checksum(
                prev_checksum=GENESIS_CHECKSUM,
                session_id=session_id,
                tenant_id=ctx.tenant_id,
                from_state=None,
                to_state=initial_state.value,
                action=OnboardingAction.INIT.value,
                step_index=0,
                payload_digest=payload_digest,
            )
            history_entry = AuditTransitionEntry(
                step_index=0,
                from_state=None,
                to_state=initial_state.value,
                action=OnboardingAction.INIT.value,
                payload_digest=payload_digest,
                prev_checksum=GENESIS_CHECKSUM,
                audit_checksum=checksum,
                timestamp_utc=now_iso,
            )
            payload_core["audit_history"] = [history_entry.to_dict()]

            candidate = OnboardingSessionRecord(
                id=session_id,
                tenant_id=ctx.tenant_id,
                idempotency_key=clean_key,
                status=initial_state,
                payload=payload_core,
                audit_checksum=checksum,
                created_at=now_iso,
                updated_at=now_iso,
            )
            stored, created = self._store.create_idempotent(
                candidate, request_hash=request_fingerprint
            )
            span_attrs["created"] = str(created)
            span_attrs["session_id"] = stored.id

            event = build_cloudevent(
                record=stored,
                action=OnboardingAction.INIT.value,
                previous_status=None,
                correlation_id=correlation_id,
            )
            return stored, event, created

    def get_session(
        self,
        *,
        ctx: AuthContext,
        session_id: str,
        correlation_id: str,
    ) -> OnboardingSessionRecord:
        with self._telemetry.start_span(
            "onboarding.get_session",
            correlation_id=correlation_id,
            attributes={"tenant_id": ctx.tenant_id, "session_id": session_id},
        ):
            self._authorizer.authorize(ctx, Permission.ONBOARDING_READ, is_write=False)
            record = self._store.get_by_id(ctx.tenant_id, session_id)
            if record is None:
                raise SessionNotFoundError()
            return record

    def list_sessions(
        self,
        *,
        ctx: AuthContext,
        correlation_id: str,
        limit: int = 50,
    ) -> list[OnboardingSessionRecord]:
        with self._telemetry.start_span(
            "onboarding.list_sessions",
            correlation_id=correlation_id,
            attributes={"tenant_id": ctx.tenant_id},
        ):
            self._authorizer.authorize(ctx, Permission.ONBOARDING_READ, is_write=False)
            return self._store.list_by_tenant(ctx.tenant_id, limit=limit)

    def transition_session(
        self,
        *,
        ctx: AuthContext,
        session_id: str,
        action: str,
        correlation_id: str,
        target_state: str | None = None,
        step_data: Mapping[str, Any] | None = None,
    ) -> tuple[OnboardingSessionRecord, dict[str, Any]]:
        with self._telemetry.start_span(
            "onboarding.transition_session",
            correlation_id=correlation_id,
            attributes={"tenant_id": ctx.tenant_id, "session_id": session_id, "action": action},
        ):
            self._authorizer.authorize(ctx, Permission.ONBOARDING_WRITE, is_write=True)
            record = self._store.get_by_id(ctx.tenant_id, session_id)
            if record is None:
                raise SessionNotFoundError()

            try:
                action_enum = OnboardingAction(action.strip().lower())
            except ValueError:
                raise InvalidTransitionError(f"Unknown transition action: {action}") from None

            target_enum: OnboardingState | None = None
            if target_state is not None:
                try:
                    target_enum = OnboardingState(target_state.strip().upper())
                except ValueError:
                    raise InvalidTransitionError(
                        f"Unknown target state: {target_state}"
                    ) from None

            next_state = resolve_fsm_transition(record.status, action_enum, target_enum)
            now_iso = _utc_now_iso()
            updated_payload = dict(record.payload)
            if step_data:
                step_bag = dict(updated_payload.get("step_data", {}))
                step_bag[next_state.value] = dict(step_data)
                updated_payload["step_data"] = step_bag

            history = list(updated_payload.get("audit_history", []))
            step_index = len(history)
            digest_input = {
                k: v for k, v in updated_payload.items() if k not in ("audit_history", "request_hash")
            }
            payload_digest = _sha256_hex(_canonical_json(digest_input))
            new_checksum = compute_audit_checksum(
                prev_checksum=record.audit_checksum,
                session_id=record.id,
                tenant_id=record.tenant_id,
                from_state=record.status.value,
                to_state=next_state.value,
                action=action_enum.value,
                step_index=step_index,
                payload_digest=payload_digest,
            )
            history.append(
                AuditTransitionEntry(
                    step_index=step_index,
                    from_state=record.status.value,
                    to_state=next_state.value,
                    action=action_enum.value,
                    payload_digest=payload_digest,
                    prev_checksum=record.audit_checksum,
                    audit_checksum=new_checksum,
                    timestamp_utc=now_iso,
                ).to_dict()
            )
            updated_payload["audit_history"] = history

            updated_record = OnboardingSessionRecord(
                id=record.id,
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=next_state,
                payload=updated_payload,
                audit_checksum=new_checksum,
                created_at=record.created_at,
                updated_at=now_iso,
            )
            self._store.update_session(updated_record)
            event = build_cloudevent(
                record=updated_record,
                action=action_enum.value,
                previous_status=record.status,
                correlation_id=correlation_id,
            )
            return updated_record, event

    def execute_import(
        self,
        *,
        ctx: AuthContext,
        raw_content: str,
        correlation_id: str,
        source_format: str | None = None,
        session_id: str | None = None,
    ) -> tuple[ImportResult, OnboardingSessionRecord | None]:
        with self._telemetry.start_span(
            "onboarding.execute_import",
            correlation_id=correlation_id,
            attributes={"tenant_id": ctx.tenant_id},
        ):
            self._authorizer.authorize(ctx, Permission.IMPORTER_EXECUTE, is_write=True)
            result = self._importer.parse(raw_content, source_format)

            updated_record: OnboardingSessionRecord | None = None
            if session_id is not None:
                record = self._store.get_by_id(ctx.tenant_id, session_id)
                if record is None:
                    raise SessionNotFoundError()
                if record.status == OnboardingState.COMPLETED:
                    raise InvalidTransitionError("Cannot import into a COMPLETED session")

                now_iso = _utc_now_iso()
                next_state = (
                    OnboardingState.IMPORT_SOURCE
                    if record.status == OnboardingState.WELCOME
                    else record.status
                )
                updated_payload = dict(record.payload)
                updated_payload["import_summary"] = result.summary_dict()
                updated_payload["imported_items"] = [i.to_dict() for i in result.accepted_items]
                updated_payload["rejected_items"] = [r.to_dict() for r in result.rejected_items]
                updated_payload["import_settings"] = dict(result.settings)

                history = list(updated_payload.get("audit_history", []))
                step_index = len(history)
                digest_input = {
                    k: v
                    for k, v in updated_payload.items()
                    if k not in ("audit_history", "request_hash")
                }
                payload_digest = _sha256_hex(_canonical_json(digest_input))
                new_checksum = compute_audit_checksum(
                    prev_checksum=record.audit_checksum,
                    session_id=record.id,
                    tenant_id=record.tenant_id,
                    from_state=record.status.value,
                    to_state=next_state.value,
                    action=OnboardingAction.IMPORT.value,
                    step_index=step_index,
                    payload_digest=payload_digest,
                )
                history.append(
                    AuditTransitionEntry(
                        step_index=step_index,
                        from_state=record.status.value,
                        to_state=next_state.value,
                        action=OnboardingAction.IMPORT.value,
                        payload_digest=payload_digest,
                        prev_checksum=record.audit_checksum,
                        audit_checksum=new_checksum,
                        timestamp_utc=now_iso,
                    ).to_dict()
                )
                updated_payload["audit_history"] = history
                updated_record = OnboardingSessionRecord(
                    id=record.id,
                    tenant_id=record.tenant_id,
                    idempotency_key=record.idempotency_key,
                    status=next_state,
                    payload=updated_payload,
                    audit_checksum=new_checksum,
                    created_at=record.created_at,
                    updated_at=now_iso,
                )
                self._store.update_session(updated_record)

            return result, updated_record

    async def list_templates(
        self,
        *,
        ctx: AuthContext,
        correlation_id: str,
        allow_fallback: bool = True,
    ) -> TemplateCatalogResponse:
        with self._telemetry.start_span(
            "onboarding.list_templates",
            correlation_id=correlation_id,
            attributes={"tenant_id": ctx.tenant_id},
        ) as span_attrs:
            self._authorizer.authorize(ctx, Permission.TEMPLATES_READ, is_write=False)
            response = await self._template_client.list_templates(
                correlation_id=correlation_id,
                allow_fallback=allow_fallback,
            )
            span_attrs["degraded_fallback_used"] = str(response.degraded_fallback_used)
            span_attrs["source"] = response.source
            return response

    async def instantiate_session_template(
        self,
        *,
        ctx: AuthContext,
        session_id: str,
        template_id: str,
        correlation_id: str,
        overrides: Mapping[str, Any] | None = None,
    ) -> tuple[OnboardingSessionRecord, TemplateInstance, dict[str, Any], bool]:
        with self._telemetry.start_span(
            "onboarding.instantiate_template",
            correlation_id=correlation_id,
            attributes={
                "tenant_id": ctx.tenant_id,
                "session_id": session_id,
                "template_id": template_id,
            },
        ):
            self._authorizer.authorize(ctx, Permission.TEMPLATES_INSTANTIATE, is_write=True)
            record = self._store.get_by_id(ctx.tenant_id, session_id)
            if record is None:
                raise SessionNotFoundError()
            if record.status == OnboardingState.COMPLETED:
                raise InvalidTransitionError("Cannot instantiate template on a COMPLETED session")

            catalog = await self._template_client.list_templates(
                correlation_id=correlation_id,
                allow_fallback=True,
            )
            template = next(
                (t for t in catalog.templates if t.template_id == template_id), None
            )
            if template is None:
                raise ValidationError(f"Unknown interactive template: {template_id}")

            instance = instantiate_template(
                template,
                overrides,
                dns_resolver=self._dns_resolver,
                strict_ssrf=self._flags.strict_ssrf_blocking,
            )
            now_iso = _utc_now_iso()
            next_state = (
                OnboardingState.TEMPLATE_SELECTED
                if record.status in (OnboardingState.WELCOME, OnboardingState.IMPORT_SOURCE)
                else record.status
            )

            updated_payload = dict(record.payload)
            updated_payload["selected_template"] = instance.to_dict()
            history = list(updated_payload.get("audit_history", []))
            step_index = len(history)
            digest_input = {
                k: v
                for k, v in updated_payload.items()
                if k not in ("audit_history", "request_hash")
            }
            payload_digest = _sha256_hex(_canonical_json(digest_input))
            new_checksum = compute_audit_checksum(
                prev_checksum=record.audit_checksum,
                session_id=record.id,
                tenant_id=record.tenant_id,
                from_state=record.status.value,
                to_state=next_state.value,
                action=OnboardingAction.INSTANTIATE_TEMPLATE.value,
                step_index=step_index,
                payload_digest=payload_digest,
            )
            history.append(
                AuditTransitionEntry(
                    step_index=step_index,
                    from_state=record.status.value,
                    to_state=next_state.value,
                    action=OnboardingAction.INSTANTIATE_TEMPLATE.value,
                    payload_digest=payload_digest,
                    prev_checksum=record.audit_checksum,
                    audit_checksum=new_checksum,
                    timestamp_utc=now_iso,
                ).to_dict()
            )
            updated_payload["audit_history"] = history

            updated_record = OnboardingSessionRecord(
                id=record.id,
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=next_state,
                payload=updated_payload,
                audit_checksum=new_checksum,
                created_at=record.created_at,
                updated_at=now_iso,
            )
            self._store.update_session(updated_record)
            event = build_cloudevent(
                record=updated_record,
                action=OnboardingAction.INSTANTIATE_TEMPLATE.value,
                previous_status=record.status,
                correlation_id=correlation_id,
                degraded_fallback_used=catalog.degraded_fallback_used,
                error_envelope=catalog.error_envelope,
            )
            return updated_record, instance, event, catalog.degraded_fallback_used


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Adapter (using web.AppKey — never string keys)
# ---------------------------------------------------------------------------


SERVICE_APP_KEY: web.AppKey[ZeroFrictionOnboardingService] = web.AppKey(
    "onboarding_service", ZeroFrictionOnboardingService
)
OWNED_STORE_APP_KEY: web.AppKey[OnboardingProgressStore | None] = web.AppKey(
    "owned_onboarding_store", OnboardingProgressStore | None
)


def _extract_auth_context(request: web.Request) -> AuthContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    principal_id = request.headers.get("X-Principal-Id", "").strip()
    role = request.headers.get("X-Role", "operator").strip() or "operator"
    zed_token = request.headers.get("X-Zed-Token")
    if not tenant_id or not principal_id:
        raise AuthorizationError("X-Tenant-Id and X-Principal-Id headers are required")
    return AuthContext(
        tenant_id=tenant_id,
        principal_id=principal_id,
        role=role,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())


def _error_response(exc: OnboardingError, correlation_id: str) -> web.Response:
    envelope = StructuredErrorEnvelope(
        code=exc.code,
        retryable=exc.retryable,
        degraded_fallback_used=exc.degraded_fallback_used,
        correlation_id=correlation_id,
        details={"message": exc.message, **exc.details},
    )
    return web.json_response(
        {"error": envelope.to_dict()},
        status=exc.http_status,
        headers={"X-Correlation-Id": correlation_id},
    )


async def _parse_json_body(request: web.Request) -> dict[str, Any]:
    try:
        raw = await request.text()
        if not raw.strip():
            return {}
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise ValidationError("Request body must be valid JSON") from None
    if not isinstance(parsed, dict):
        raise ValidationError("Request body must be a JSON object")
    return parsed


async def _handle_create_session(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        body = await _parse_json_body(request)
        idem_key = request.headers.get("Idempotency-Key", "")
        service = request.app[SERVICE_APP_KEY]
        record, event, created = service.create_session(
            ctx=ctx,
            idempotency_key=idem_key,
            correlation_id=corr_id,
            metadata=body.get("metadata"),
            import_content=body.get("import_content"),
            import_format=body.get("import_format"),
        )
        lcp = build_lcp_metadata(record.status, record.payload)
        headers = {
            "X-Correlation-Id": corr_id,
            "X-Idempotent-Replay": "false" if created else "true",
        }
        return web.json_response(
            {
                "session": record.to_dict(),
                "event": event,
                "lcp_metadata": lcp.to_dict(),
            },
            status=201 if created else 200,
            headers=headers,
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_list_sessions(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        service = request.app[SERVICE_APP_KEY]
        limit_raw = request.query.get("limit", "50")
        try:
            limit = int(limit_raw)
        except ValueError:
            raise ValidationError("limit query parameter must be an integer") from None
        records = service.list_sessions(ctx=ctx, correlation_id=corr_id, limit=limit)
        return web.json_response(
            {
                "sessions": [r.to_dict() for r in records],
                "count": len(records),
                "lcp_budget_ms": LCP_BUDGET_MS,
            },
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_get_session(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        session_id = request.match_info["session_id"]
        service = request.app[SERVICE_APP_KEY]
        record = service.get_session(ctx=ctx, session_id=session_id, correlation_id=corr_id)
        lcp = build_lcp_metadata(record.status, record.payload)
        return web.json_response(
            {"session": record.to_dict(), "lcp_metadata": lcp.to_dict()},
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_transition_session(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        session_id = request.match_info["session_id"]
        body = await _parse_json_body(request)
        action = str(body.get("action", ""))
        target_state = body.get("target_state")
        step_data = body.get("step_data")
        service = request.app[SERVICE_APP_KEY]
        record, event = service.transition_session(
            ctx=ctx,
            session_id=session_id,
            action=action,
            correlation_id=corr_id,
            target_state=str(target_state) if target_state is not None else None,
            step_data=step_data if isinstance(step_data, dict) else None,
        )
        lcp = build_lcp_metadata(record.status, record.payload)
        return web.json_response(
            {
                "session": record.to_dict(),
                "event": event,
                "lcp_metadata": lcp.to_dict(),
            },
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_import(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        body = await _parse_json_body(request)
        raw_content = body.get("content")
        if not isinstance(raw_content, str):
            raise ValidationError("Request body must include string field 'content'")
        source_format = body.get("format")
        session_id = body.get("session_id")
        service = request.app[SERVICE_APP_KEY]
        result, record = service.execute_import(
            ctx=ctx,
            raw_content=raw_content,
            correlation_id=corr_id,
            source_format=str(source_format) if source_format is not None else None,
            session_id=str(session_id) if session_id is not None else None,
        )
        payload: dict[str, Any] = {"import_result": result.to_dict()}
        if record is not None:
            payload["session"] = record.to_dict()
        return web.json_response(
            payload,
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_list_templates(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        allow_fallback = request.query.get("strict_remote", "false").lower() != "true"
        service = request.app[SERVICE_APP_KEY]
        catalog = await service.list_templates(
            ctx=ctx,
            correlation_id=corr_id,
            allow_fallback=allow_fallback,
        )
        return web.json_response(
            {
                "templates": [t.to_dict() for t in catalog.templates],
                "source": catalog.source,
                "degraded_fallback_used": catalog.degraded_fallback_used,
                "elapsed_ms": round(catalog.elapsed_ms, 3),
                "lcp_budget_ms": LCP_BUDGET_MS,
                "error": catalog.error_envelope.to_dict() if catalog.error_envelope else None,
            },
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_instantiate_template(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        session_id = request.match_info["session_id"]
        body = await _parse_json_body(request)
        template_id = body.get("template_id")
        if not isinstance(template_id, str) or not template_id.strip():
            raise ValidationError("Request body must include 'template_id'")
        overrides = body.get("overrides")
        if overrides is not None and not isinstance(overrides, dict):
            raise ValidationError("'overrides' must be an object")
        service = request.app[SERVICE_APP_KEY]
        record, instance, event, degraded = await service.instantiate_session_template(
            ctx=ctx,
            session_id=session_id,
            template_id=template_id.strip(),
            correlation_id=corr_id,
            overrides=overrides,
        )
        return web.json_response(
            {
                "session": record.to_dict(),
                "template_instance": instance.to_dict(),
                "event": event,
                "degraded_fallback_used": degraded,
            },
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except OnboardingError as exc:
        return _error_response(exc, corr_id)


async def _handle_sse_events(request: web.Request) -> web.StreamResponse:
    corr_id = _correlation_id(request)
    try:
        ctx = _extract_auth_context(request)
        service = request.app[SERVICE_APP_KEY]
        if not service.feature_flags.enable_sse_streaming:
            raise ValidationError("SSE streaming is disabled by feature flag")
        session_id = request.match_info["session_id"]
        record = service.get_session(ctx=ctx, session_id=session_id, correlation_id=corr_id)
    except OnboardingError as exc:
        return _error_response(exc, corr_id)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": corr_id,
        },
    )
    await response.prepare(request)

    history = record.payload.get("audit_history", [])
    for entry in history:
        state_val = OnboardingState(str(entry["to_state"]))
        prev_val = (
            OnboardingState(str(entry["from_state"])) if entry.get("from_state") else None
        )
        step_record = OnboardingSessionRecord(
            id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=state_val,
            payload=record.payload,
            audit_checksum=str(entry["audit_checksum"]),
            created_at=record.created_at,
            updated_at=str(entry["timestamp_utc"]),
        )
        ce = build_cloudevent(
            record=step_record,
            action=str(entry["action"]),
            previous_status=prev_val,
            correlation_id=corr_id,
        )
        frame = (
            f"id: {ce['id']}\n"
            f"event: {CLOUDEVENT_TYPE}\n"
            f"data: {_canonical_json(ce)}\n\n"
        )
        await response.write(frame.encode("utf-8"))

    await response.write_eof()
    return response


async def _handle_health(request: web.Request) -> web.Response:
    corr_id = _correlation_id(request)
    service = request.app[SERVICE_APP_KEY]
    return web.json_response(
        {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "ownership_role": OWNERSHIP_ROLE,
            "contract_tier": CONTRACT_TIER,
            "contract_version": CONTRACT_VERSION,
            "endpoint": ENDPOINT_PATH,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "sqlite_table": SQLITE_TABLE,
            "lcp_budget_ms": LCP_BUDGET_MS,
            "circuit_breaker": service.template_client.circuit_breaker.snapshot(),
            "feature_flags": service.feature_flags.to_dict(),
            "otel_buffered_spans": service.telemetry.count(),
            "otel_ring_capacity": service.telemetry.max_events,
        },
        status=200,
        headers={"X-Correlation-Id": corr_id},
    )


async def _cleanup_owned_store(app: web.Application) -> None:
    owned_store = app.get(OWNED_STORE_APP_KEY)
    if owned_store is not None:
        owned_store.close()


def create_onboarding_app(
    service: ZeroFrictionOnboardingService | None = None,
    *,
    db_path: str = ":memory:",
    feature_flags: FeatureFlags | None = None,
) -> web.Application:
    """Create and configure the aiohttp web.Application for R13-F19."""
    app = web.Application()
    owned_store: OnboardingProgressStore | None = None
    if service is None:
        owned_store = OnboardingProgressStore(db_path=db_path)
        service = ZeroFrictionOnboardingService(
            store=owned_store,
            feature_flags=feature_flags,
        )
    app[SERVICE_APP_KEY] = service
    app[OWNED_STORE_APP_KEY] = owned_store
    app.on_cleanup.append(_cleanup_owned_store)

    # Register static sub-routes before parameterized {session_id} routes
    app.router.add_get(f"{ENDPOINT_PATH}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_PATH}/templates", _handle_list_templates)
    app.router.add_post(f"{ENDPOINT_PATH}/import", _handle_import)
    app.router.add_post(ENDPOINT_PATH, _handle_create_session)
    app.router.add_get(ENDPOINT_PATH, _handle_list_sessions)
    app.router.add_get(f"{ENDPOINT_PATH}/{{session_id}}", _handle_get_session)
    app.router.add_post(f"{ENDPOINT_PATH}/{{session_id}}/transition", _handle_transition_session)
    app.router.add_post(
        f"{ENDPOINT_PATH}/{{session_id}}/instantiate-template",
        _handle_instantiate_template,
    )
    app.router.add_get(f"{ENDPOINT_PATH}/{{session_id}}/events", _handle_sse_events)

    return app


__all__ = [
    "AuthContext",
    "AuthorizationError",
    "AuthzBackendUnavailableError",
    "AuditTransitionEntry",
    "CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "CIRCUIT_BREAKER_RECOVERY_SECONDS",
    "CLOUDEVENT_TYPE",
    "CONTRACT_TIER",
    "CONTRACT_VERSION",
    "CircuitBreaker",
    "CircuitState",
    "ENDPOINT_PATH",
    "FALLBACK_BUDGET_MS",
    "FEATURE_ID",
    "FeatureFlags",
    "GENESIS_CHECKSUM",
    "IdempotencyConflictError",
    "ImportFormat",
    "ImportResult",
    "ImportedDownloadItem",
    "InteractiveTemplate",
    "InvalidTransitionError",
    "LCP_BUDGET_MS",
    "LcpPrerenderMetadata",
    "MAX_RETRY_ATTEMPTS",
    "OFFLINE_TEMPLATE_CATALOG",
    "OTEL_RING_BUFFER_SIZE",
    "OTelSpanEmitter",
    "OWNED_STORE_APP_KEY",
    "OWNER_ID",
    "OWNERSHIP_ROLE",
    "OnboardingAction",
    "OnboardingError",
    "OnboardingProgressStore",
    "OnboardingSessionRecord",
    "OnboardingState",
    "Permission",
    "ProviderUnavailableError",
    "RBACAuthorizer",
    "RejectedImportItem",
    "SERVER_RESPONSE_TARGET_MS",
    "SERVICE_APP_KEY",
    "SQLITE_TABLE",
    "SSRFValidationError",
    "SessionNotFoundError",
    "StructuredErrorEnvelope",
    "TelemetrySpan",
    "TemplateCatalogResponse",
    "TemplateField",
    "TemplateInstance",
    "TemplateRegistryClient",
    "ValidationError",
    "ZEDTOKEN_CACHE_TTL_SECONDS",
    "ZeroFrictionImporter",
    "ZeroFrictionOnboardingService",
    "build_cloudevent",
    "build_lcp_metadata",
    "compute_audit_checksum",
    "create_onboarding_app",
    "instantiate_template",
    "resolve_fsm_transition",
    "sanitize_and_validate_url",
    "verify_audit_chain",
]
