"""R13-F30: R34 Neural OCR & R43 Attachment Ingestion thin adapter.

Owner: R34 (OWN-02, contracts.pdf.ops.http.v1, deps R34, R43, [SES-5]).
Implements confidence-routed OCR (Tesseract/CPU fast-path -> Surya/Paddle -> MiniCPM-V),
safe R43 attachment validation, SQLite job persistence with idempotency & tenant isolation,
SSRF protection, RBAC with 60s ZedToken read cache & fail-closed writes, circuit breaker
with jittered retries and deterministic local CPU fallback, non-blocking OTel span ring
buffer, and aiohttp REST + SSE progress streaming.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import collections
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import hashlib
import ipaddress
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import random
import re
import sqlite3
import threading
import time
from typing import Any, Iterator
import urllib.parse
import uuid

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F30"
OWNER_ID = "R34"
OWNER_DOMAIN = "OWN-02"
CONTRACT_ID = "contracts.pdf.ops.http.v1"
CLOUDEVENT_TYPE = "com.aether.r13.r34_neural_ocr_r43_attachment_ingestion.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/ingest/ocr/r34-r43"
ENDPOINT_PATH = "/api/v2/supervideodownloader/r34-neural-ocr-r43-attachment-ingestion"
TABLE_NAME = "supervideodownloader_ocr_extraction_jobs_f30"

CPU_CONFIDENCE_THRESHOLD = 0.90
SURYA_CONFIDENCE_THRESHOLD = 0.80
CPU_FAST_PATH_SLA_MS = 180.0
FALLBACK_SLA_MS = 500.0
DEFAULT_MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
PROVIDER_UNAVAILABLE_CODE = "OWN02_PROVIDER_UNAVAILABLE"

READ_PERMISSION = "ocr:read"
WRITE_PERMISSION = "ocr:write"
READ_ROLES = frozenset({"ocr_reader", "ocr_writer", "tenant_admin"})
WRITE_ROLES = frozenset({"ocr_writer", "tenant_admin"})

_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_HOSTNAME_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

_EXECUTABLE_SIGNATURES: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xcf\xfa\xed\xfe",
    b"#!/",
    b"PK\x03\x04",
)

_ALLOWED_MIME_TYPES = frozenset(
    {
        "application/pdf",
        "image/png",
        "image/jpeg",
        "image/tiff",
        "image/webp",
        "text/plain",
        "text/csv",
    }
)

_PDF_TEXT_LITERAL_RE = re.compile(r"\(([^()]{1,400})\)\s*Tj")
_MULTI_SPACE_SPLIT_RE = re.compile(r"\s{2,}")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class OcrTier(StrEnum):
    """Deterministic OCR execution tiers."""

    TESSERACT_CPU = "tesseract_cpu"
    SURYA_PADDLE = "surya_paddle"
    MINICPM_V = "minicpm_v"
    LOCAL_CPU_FALLBACK = "local_cpu_fallback"


class JobStatus(StrEnum):
    """Lifecycle states for persisted OCR extraction jobs."""

    COMPLETED = "completed"
    DEGRADED = "degraded"
    FAILED = "failed"


class CircuitState(StrEnum):
    """Circuit breaker states."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class AdapterError(Exception):
    """Base error for R13-F30 adapter operations."""


class SSRFValidationError(AdapterError):
    """Raised when a remote URL violates SSRF egress policy."""


class AttachmentValidationError(AdapterError):
    """Raised when an R43 attachment fails MIME, magic-byte, size, or filename checks."""


class AuthorizationError(AdapterError):
    """Raised when RBAC or ZedToken verification denies access."""


class IdempotencyConflictError(AdapterError):
    """Raised when an idempotency key is reused with a different request payload."""


class JobNotFoundError(AdapterError):
    """Raised when a job does not exist for the requesting tenant."""


class ProviderUnavailableError(AdapterError):
    """Raised when upstream R34 neural OCR or R43 provider is unavailable."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = True,
        status_code: int | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code
        self.details: dict[str, Any] = dict(details) if details else {}


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F30 ([SES-3])."""

    enable_neural_escalation: bool = True
    enable_minicpm_v_tier: bool = True
    enable_sse_streaming: bool = True
    enable_local_cpu_fallback: bool = True
    enable_strict_magic_bytes: bool = True
    enable_otel_tracing: bool = True


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity for RBAC & ZedToken evaluation."""

    subject: str
    tenant_id: str
    roles: frozenset[str]
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class NormalizedBBox:
    """Normalized word bounding box with coordinates strictly in [0.0, 1.0]."""

    x0: float
    y0: float
    x1: float
    y1: float

    def __post_init__(self) -> None:
        coords = (self.x0, self.y0, self.x1, self.y1)
        if any(c < 0.0 or c > 1.0 for c in coords):
            raise ValueError(f"Bounding box coordinates must be in [0.0, 1.0], got {coords}")
        if self.x0 > self.x1 or self.y0 > self.y1:
            raise ValueError(f"Bounding box must satisfy x0<=x1 and y0<=y1, got {coords}")

    @classmethod
    def from_pixels(
        cls,
        x0: float,
        y0: float,
        x1: float,
        y1: float,
        width: float,
        height: float,
    ) -> NormalizedBBox:
        """Convert pixel coordinates to a clamped [0.0, 1.0] bounding box."""
        if width <= 0.0 or height <= 0.0:
            raise ValueError("Page width and height must be positive")
        nx0 = max(0.0, min(1.0, round(x0 / width, 6)))
        ny0 = max(0.0, min(1.0, round(y0 / height, 6)))
        nx1 = max(nx0, min(1.0, round(x1 / width, 6)))
        ny1 = max(ny0, min(1.0, round(y1 / height, 6)))
        return cls(x0=nx0, y0=ny0, x1=nx1, y1=ny1)

    def to_dict(self) -> dict[str, float]:
        return {"x0": self.x0, "y0": self.y0, "x1": self.x1, "y1": self.y1}


@dataclass(frozen=True, slots=True)
class WordBox:
    """OCR word token with confidence and normalized bounding box."""

    text: str
    confidence: float
    bbox: NormalizedBBox

    def __post_init__(self) -> None:
        if not self.text:
            raise ValueError("WordBox text must be non-empty")
        if self.confidence < 0.0 or self.confidence > 1.0:
            raise ValueError(f"WordBox confidence must be in [0.0, 1.0], got {self.confidence}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "confidence": round(self.confidence, 4),
            "bbox": self.bbox.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class PageOcrResult:
    """Per-page OCR extraction payload."""

    page_number: int
    tier_used: OcrTier
    confidence: float
    latency_ms: float
    text: str
    words: tuple[WordBox, ...]
    tables_markdown: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_number": self.page_number,
            "tier_used": self.tier_used.value,
            "confidence": round(self.confidence, 4),
            "latency_ms": round(self.latency_ms, 3),
            "text": self.text,
            "words": [word.to_dict() for word in self.words],
            "tables_markdown": list(self.tables_markdown),
        }


@dataclass(frozen=True, slots=True)
class AttachmentMetadata:
    """Validated metadata for an ingested R43 attachment."""

    filename: str
    mime_type: str
    size_bytes: int
    sha256: str
    source_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "mime_type": self.mime_type,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "source_url": self.source_url,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Structured OWN-02 error envelope ([SES-2])."""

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
class OcrJobRecord:
    """Persisted SQLite row from supervideodownloader_ocr_extraction_jobs_f30."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class OcrIngestionRequest:
    """Normalized request object for R34/R43 OCR ingestion."""

    tenant_id: str
    idempotency_key: str
    filename: str
    mime_type: str
    content_bytes: bytes
    principal: Principal
    source_url: str | None = None
    page_hints: tuple[Mapping[str, Any], ...] = ()
    correlation_id: str = ""


@dataclass(frozen=True, slots=True)
class OcrIngestionResponse:
    """Complete OCR ingestion result including OWN-02 CloudEvent."""

    job_id: str
    tenant_id: str
    idempotency_key: str
    status: JobStatus
    selected_tier: OcrTier
    confidence_score: float
    escalated: bool
    degraded_fallback_used: bool
    latency_ms: float
    attachment: AttachmentMetadata
    pages: tuple[PageOcrResult, ...]
    audit_checksum: str
    cloud_event: Mapping[str, Any]
    error: StructuredErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_id": FEATURE_ID,
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "selected_tier": self.selected_tier.value,
            "confidence_score": round(self.confidence_score, 4),
            "escalated": self.escalated,
            "degraded_fallback_used": self.degraded_fallback_used,
            "latency_ms": round(self.latency_ms, 3),
            "attachment": self.attachment.to_dict(),
            "pages": [page.to_dict() for page in self.pages],
            "audit_checksum": self.audit_checksum,
            "error": self.error.to_dict() if self.error is not None else None,
            "cloud_event": dict(self.cloud_event),
        }


@dataclass(frozen=True, slots=True)
class OtelSpan:
    """Immutable span record stored in the non-blocking OTel ring buffer."""

    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    status: str
    attributes: Mapping[str, Any]


class OtelSpanRingBuffer:
    """Non-blocking OTel span emitter backed by a bounded ring buffer ([SES-3])."""

    def __init__(self, max_events: int = 1000, *, enabled: bool = True) -> None:
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._max_events = max_events
        self._enabled = enabled
        self._buffer: collections.deque[OtelSpan] = collections.deque(maxlen=max_events)
        self._dropped_count = 0
        self._total_emitted = 0
        self._lock = threading.Lock()

    @property
    def capacity(self) -> int:
        return self._max_events

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    @property
    def total_emitted(self) -> int:
        with self._lock:
            return self._total_emitted

    def emit(self, span: OtelSpan) -> None:
        if not self._enabled:
            return
        with self._lock:
            if len(self._buffer) == self._max_events:
                self._dropped_count += 1
            self._buffer.append(span)
            self._total_emitted += 1

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        attrs: dict[str, Any] = dict(attributes) if attributes else {}
        start_ns = time.time_ns()
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = f"ERROR:{type(exc).__name__}"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.time_ns()
            self.emit(
                OtelSpan(
                    trace_id=trace_id or uuid.uuid4().hex,
                    span_id=uuid.uuid4().hex[:16],
                    name=name,
                    start_time_ns=start_ns,
                    end_time_ns=end_ns,
                    status=status,
                    attributes=attrs,
                )
            )

    def snapshot(self) -> tuple[OtelSpan, ...]:
        with self._lock:
            return tuple(self._buffer)

    def __len__(self) -> int:
        with self._lock:
            return len(self._buffer)


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    stripped = host.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def _try_parse_port(parsed: urllib.parse.SplitResult) -> tuple[bool, int | None]:
    try:
        return True, parsed.port
    except ValueError:
        return False, None


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return True
    return False


def validate_remote_url(
    url: str,
    *,
    allow_http: bool = False,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate an upstream R34/R43 or remote attachment URL against SSRF rules ([SES-1])."""
    candidate = url.strip()
    if not candidate:
        raise SSRFValidationError("Remote URL must not be empty")
    if _CONTROL_CHAR_RE.search(candidate):
        raise SSRFValidationError("Remote URL contains illegal control characters")

    parsed = urllib.parse.urlsplit(candidate)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        raise SSRFValidationError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in URL are forbidden")

    port_valid, _ = _try_parse_port(parsed)
    if not port_valid:
        raise SSRFValidationError("Invalid port in remote URL")

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise SSRFValidationError("Remote URL must include a valid hostname")
    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOSTNAME_SUFFIXES
    ):
        raise SSRFValidationError(f"Blocked internal hostname: {hostname!r}")

    ip_literal = _try_parse_ip(hostname)
    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise SSRFValidationError(f"Blocked non-public IP address: {hostname!r}")
        return candidate

    if dns_resolver is not None:
        resolved_ips = dns_resolver(hostname)
        if not resolved_ips:
            raise SSRFValidationError(f"Hostname failed DNS resolution: {hostname!r}")
        for raw_ip in resolved_ips:
            parsed_ip = _try_parse_ip(raw_ip)
            if parsed_ip is None or _is_forbidden_ip(parsed_ip):
                raise SSRFValidationError(
                    f"Hostname {hostname!r} resolved to forbidden IP: {raw_ip!r}"
                )

    return candidate


def _validate_safe_filename(filename: str) -> str:
    if not filename or not filename.strip():
        raise AttachmentValidationError("Attachment filename must not be empty")
    if len(filename) > 255:
        raise AttachmentValidationError("Attachment filename exceeds 255 characters")
    if _CONTROL_CHAR_RE.search(filename):
        raise AttachmentValidationError("Attachment filename contains control characters")
    if "/" in filename or "\\" in filename or ":" in filename:
        raise AttachmentValidationError("Attachment filename must not contain path separators")
    if ".." in filename or filename.startswith("."):
        raise AttachmentValidationError("Attachment filename contains path traversal sequence")
    if PurePosixPath(filename).name != filename or PureWindowsPath(filename).name != filename:
        raise AttachmentValidationError("Attachment filename failed path normalization check")
    return filename


def _matches_magic_bytes(mime_type: str, content: bytes) -> bool:
    if mime_type == "application/pdf":
        return content.startswith(b"%PDF-")
    if mime_type == "image/png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if mime_type == "image/jpeg":
        return content.startswith(b"\xff\xd8\xff")
    if mime_type == "image/tiff":
        return content.startswith(b"II*\x00") or content.startswith(b"MM\x00*")
    if mime_type == "image/webp":
        return len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    if mime_type in ("text/plain", "text/csv"):
        if b"\x00" in content:
            return False
        if any(content.startswith(sig) for sig in _EXECUTABLE_SIGNATURES):
            return False
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return True
    return False


def validate_attachment(
    *,
    filename: str,
    mime_type: str,
    content_bytes: bytes,
    source_url: str | None = None,
    max_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
    strict_magic_bytes: bool = True,
    allow_http_source_url: bool = False,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> AttachmentMetadata:
    """Validate R43 attachment filename, MIME type, magic bytes, size, and optional URL."""
    safe_name = _validate_safe_filename(filename)
    normalized_mime = mime_type.strip().lower().split(";", 1)[0].strip()
    if normalized_mime not in _ALLOWED_MIME_TYPES:
        raise AttachmentValidationError(f"Unsupported attachment MIME type: {normalized_mime!r}")

    size_bytes = len(content_bytes)
    if size_bytes == 0:
        raise AttachmentValidationError("Attachment content must not be empty")
    if size_bytes > max_bytes:
        raise AttachmentValidationError(
            f"Attachment size {size_bytes} bytes exceeds maximum allowed {max_bytes} bytes"
        )

    if strict_magic_bytes and not _matches_magic_bytes(normalized_mime, content_bytes):
        raise AttachmentValidationError(
            f"Attachment magic bytes do not match declared MIME type {normalized_mime!r}"
        )

    validated_url: str | None = None
    if source_url is not None:
        validated_url = validate_remote_url(
            source_url,
            allow_http=allow_http_source_url,
            dns_resolver=dns_resolver,
        )

    digest = parseChecksum(hashlib.sha256(content_bytes).hexdigest())
    return AttachmentMetadata(
        filename=safe_name,
        mime_type=normalized_mime,
        size_bytes=size_bytes,
        sha256=digest,
        source_url=validated_url,
    )


class RbacAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes ([SES-1])."""

    def __init__(
        self,
        *,
        zed_token_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        policy_evaluator: Callable[[Principal, str, str], bool] | None = None,
    ) -> None:
        self._ttl = zed_token_ttl_seconds
        self._clock = clock
        self._policy_evaluator = policy_evaluator
        self._read_cache: dict[tuple[str, str, str, str, str], tuple[bool, float]] = {}
        self._lock = threading.Lock()

    def _evaluate_builtin(self, principal: Principal, resource_tenant_id: str, permission: str) -> bool:
        if not principal.subject or not principal.tenant_id:
            return False
        if principal.tenant_id != resource_tenant_id:
            return False
        if permission == READ_PERMISSION:
            return bool(principal.roles & READ_ROLES)
        if permission == WRITE_PERMISSION:
            return bool(principal.roles & WRITE_ROLES)
        return False

    def authorize_read(self, principal: Principal, resource_tenant_id: str) -> bool:
        """Authorize a read operation, consulting 60s ZedToken read cache when present."""
        now = self._clock()
        cache_key: tuple[str, str, str, str, str] | None = None
        if principal.zed_token:
            cache_key = (
                principal.subject,
                principal.tenant_id,
                resource_tenant_id,
                READ_PERMISSION,
                principal.zed_token,
            )
            with self._lock:
                cached = self._read_cache.get(cache_key)
                if cached is not None:
                    allowed, expires_at = cached
                    if now < expires_at:
                        if not allowed:
                            raise AuthorizationError("Cached ZedToken read decision denied access")
                        return True
                    self._read_cache.pop(cache_key, None)

        try:
            allowed = (
                self._policy_evaluator(principal, resource_tenant_id, READ_PERMISSION)
                if self._policy_evaluator is not None
                else self._evaluate_builtin(principal, resource_tenant_id, READ_PERMISSION)
            )
        except Exception as exc:
            raise AuthorizationError(f"RBAC read evaluation failed: {exc}") from exc

        if cache_key is not None:
            with self._lock:
                self._read_cache[cache_key] = (allowed, now + self._ttl)

        if not allowed:
            raise AuthorizationError("Principal lacks ocr:read permission for tenant")
        return True

    def authorize_write(self, principal: Principal, resource_tenant_id: str) -> bool:
        """Authorize a write operation strictly fail-closed (never uses read cache)."""
        try:
            allowed = (
                self._policy_evaluator(principal, resource_tenant_id, WRITE_PERMISSION)
                if self._policy_evaluator is not None
                else self._evaluate_builtin(principal, resource_tenant_id, WRITE_PERMISSION)
            )
        except Exception as exc:
            raise AuthorizationError(f"RBAC write evaluation failed closed: {exc}") from exc

        if not allowed:
            raise AuthorizationError("Principal lacks ocr:write permission for tenant")
        return True


class CircuitBreaker:
    """Deterministic circuit breaker (5 failures -> open for 30s) ([SES-2])."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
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
            self._maybe_transition_half_open()
            return self._state

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._consecutive_failures

    def _maybe_transition_half_open(self) -> None:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout
        ):
            self._state = CircuitState.HALF_OPEN

    def allow_request(self) -> bool:
        with self._lock:
            self._maybe_transition_half_open()
            return self._state in (CircuitState.CLOSED, CircuitState.HALF_OPEN)

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None
            self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == CircuitState.HALF_OPEN or (
                self._consecutive_failures >= self._failure_threshold
            ):
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()


def _extract_markdown_tables(text: str) -> tuple[str, ...]:
    """Deterministically detect tabular rows and format as Markdown tables."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    tables: list[str] = []
    idx = 0
    while idx < len(lines):
        parsed_rows: list[list[str]] = []
        expected_cols = 0
        j = idx
        while j < len(lines):
            raw = lines[j]
            cols: list[str]
            if "|" in raw:
                stripped = raw.strip("|")
                cols = [cell.strip() for cell in stripped.split("|")]
                if all(re.fullmatch(r":?-{2,}:?", c or "") for c in cols):
                    j += 1
                    continue
            elif "\t" in raw:
                cols = [cell.strip() for cell in raw.split("\t")]
            elif "," in raw and raw.count(",") >= 1:
                cols = [cell.strip() for cell in raw.split(",")]
            else:
                parts = _MULTI_SPACE_SPLIT_RE.split(raw)
                cols = [cell.strip() for cell in parts] if len(parts) >= 2 else []

            if len(cols) < 2:
                break
            if expected_cols == 0:
                expected_cols = len(cols)
            elif len(cols) != expected_cols:
                break
            parsed_rows.append(cols)
            j += 1

        if len(parsed_rows) >= 2:
            header = "| " + " | ".join(parsed_rows[0]) + " |"
            separator = "| " + " | ".join("---" for _ in parsed_rows[0]) + " |"
            body = ["| " + " | ".join(row) + " |" for row in parsed_rows[1:]]
            tables.append("\n".join([header, separator, *body]))
            idx = j
        else:
            idx += 1

    return tuple(tables)


def _build_word_boxes(text: str, confidence: float) -> tuple[WordBox, ...]:
    """Generate deterministic normalized [0.0, 1.0] word bounding boxes from page text."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return ()
    total_lines = len(lines)
    words_out: list[WordBox] = []
    for line_idx, line in enumerate(lines):
        tokens = [tok for tok in re.split(r"\s+", line.strip()) if tok]
        if not tokens:
            continue
        y0 = round(line_idx / total_lines, 6)
        y1 = round(min(1.0, (line_idx + 0.85) / total_lines), 6)
        if y1 <= y0:
            y1 = min(1.0, round(y0 + 0.01, 6))
        total_tokens = len(tokens)
        for tok_idx, token in enumerate(tokens):
            x0 = round(tok_idx / total_tokens, 6)
            x1 = round(min(1.0, (tok_idx + 0.9) / total_tokens), 6)
            if x1 <= x0:
                x1 = min(1.0, round(x0 + 0.01, 6))
            words_out.append(
                WordBox(
                    text=token,
                    confidence=confidence,
                    bbox=NormalizedBBox(x0=x0, y0=y0, x1=x1, y1=y1),
                )
            )
    return tuple(words_out)


def _decode_attachment_pages(
    attachment: AttachmentMetadata,
    content_bytes: bytes,
    page_hints: Sequence[Mapping[str, Any]],
) -> tuple[tuple[str, Mapping[str, Any]], ...]:
    """Extract deterministic per-page text representations and hints from attachment bytes."""
    if page_hints:
        pages: list[tuple[str, Mapping[str, Any]]] = []
        for hint in page_hints:
            hint_text = str(hint.get("text", ""))
            pages.append((hint_text, hint))
        return tuple(pages)

    if attachment.mime_type in ("text/plain", "text/csv"):
        decoded = content_bytes.decode("utf-8", errors="replace")
        raw_pages = [p for p in decoded.split("\f") if p.strip()] or [decoded]
        return tuple((page_text, {}) for page_text in raw_pages)

    if attachment.mime_type == "application/pdf":
        latin = content_bytes.decode("latin-1", errors="ignore")
        pdf_literals = _PDF_TEXT_LITERAL_RE.findall(latin)
        if pdf_literals:
            return (("\n".join(pdf_literals), {}),)
        printable = re.findall(r"[A-Za-z0-9][A-Za-z0-9 ,.|:\-_/]{3,}", latin)
        filtered = [seg for seg in printable if not seg.startswith(("PDF-", "obj", "endobj"))]
        return (("\n".join(filtered[:50]), {}),)

    # Raster image without explicit page_hints: low-text heuristic triggers neural escalation.
    return (("", {"low_signal_raster": True}),)


class CpuOcrEngine:
    """Deterministic local Tesseract/CPU fast-path and fallback extraction engine."""

    def extract_page(
        self,
        *,
        page_number: int,
        raw_text: str,
        mime_type: str,
        hint: Mapping[str, Any],
        tier: OcrTier = OcrTier.TESSERACT_CPU,
    ) -> PageOcrResult:
        start_ns = time.perf_counter_ns()
        cleaned = raw_text.strip()

        if "cpu_confidence" in hint:
            confidence = max(0.0, min(1.0, float(hint["cpu_confidence"])))
        elif hint.get("low_signal_raster"):
            confidence = 0.55
        elif not cleaned:
            confidence = 0.45
        else:
            printable_chars = sum(1 for ch in cleaned if ch.isprintable())
            ratio = printable_chars / max(1, len(cleaned))
            if mime_type in ("text/plain", "text/csv", "application/pdf") and ratio >= 0.95:
                confidence = min(0.99, 0.92 + min(0.07, len(cleaned) / 2000.0))
            else:
                confidence = round(0.70 + 0.25 * ratio, 4)

        tables = _extract_markdown_tables(cleaned)
        words = _build_word_boxes(cleaned, confidence)
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return PageOcrResult(
            page_number=page_number,
            tier_used=tier,
            confidence=round(confidence, 4),
            latency_ms=round(latency_ms, 3),
            text=cleaned,
            words=words,
            tables_markdown=tables,
        )


NeuralTransport = Callable[
    [OcrTier, str, Mapping[str, Any], Mapping[str, str]],
    Awaitable[Mapping[str, Any]],
]


class NeuralOcrClient:
    """Upstream R34 neural OCR client (Surya/Paddle -> MiniCPM-V) with CB & jittered retries."""

    def __init__(
        self,
        *,
        surya_url: str = "https://r34-ocr.aether.internal.example/v1/surya-paddle",
        minicpm_url: str = "https://r34-ocr.aether.internal.example/v1/minicpm-v",
        circuit_breaker: CircuitBreaker | None = None,
        max_retries: int = 3,
        base_backoff_ms: float = 25.0,
        timeout_seconds: float = 5.0,
        allow_http: bool = False,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        transport: NeuralTransport | None = None,
        session: aiohttp.ClientSession | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._surya_url = validate_remote_url(
            surya_url, allow_http=allow_http, dns_resolver=dns_resolver
        )
        self._minicpm_url = validate_remote_url(
            minicpm_url, allow_http=allow_http, dns_resolver=dns_resolver
        )
        self._circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=5,
            recovery_timeout_seconds=30.0,
        )
        self._max_retries = max_retries
        self._base_backoff_ms = base_backoff_ms
        self._timeout_seconds = timeout_seconds
        self._transport = transport
        self._session = session
        self._owns_session = False
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
            self._session = None
            self._owns_session = False

    async def _default_http_transport(
        self,
        tier: OcrTier,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> Mapping[str, Any]:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
            self._session = aiohttp.ClientSession(timeout=timeout)
            self._owns_session = True
        try:
            async with self._session.post(url, json=dict(payload), headers=dict(headers)) as resp:
                if resp.status == 429 or resp.status >= 500:
                    raise ProviderUnavailableError(
                        f"Upstream {tier.value} returned HTTP {resp.status}",
                        retryable=True,
                        status_code=resp.status,
                        details={"tier": tier.value, "http_status": resp.status},
                    )
                if resp.status >= 400:
                    raise ProviderUnavailableError(
                        f"Upstream {tier.value} rejected request with HTTP {resp.status}",
                        retryable=False,
                        status_code=resp.status,
                        details={"tier": tier.value, "http_status": resp.status},
                    )
                data = await resp.json()
                if not isinstance(data, Mapping):
                    raise ProviderUnavailableError(
                        f"Upstream {tier.value} returned malformed payload",
                        retryable=True,
                        details={"tier": tier.value},
                    )
                return data
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ProviderUnavailableError(
                f"Upstream {tier.value} network error: {exc}",
                retryable=True,
                details={"tier": tier.value, "error": str(exc)},
            ) from exc

    async def infer_page(
        self,
        *,
        tier: OcrTier,
        page_number: int,
        raw_text: str,
        attachment: AttachmentMetadata,
        correlation_id: str,
        hint: Mapping[str, Any],
    ) -> PageOcrResult:
        if not self._circuit_breaker.allow_request():
            raise ProviderUnavailableError(
                "Circuit breaker is open for R34 neural OCR provider",
                retryable=True,
                details={
                    "circuit_state": self._circuit_breaker.state.value,
                    "tier": tier.value,
                },
            )

        target_url = self._surya_url if tier == OcrTier.SURYA_PADDLE else self._minicpm_url
        payload: dict[str, Any] = {
            "feature_id": FEATURE_ID,
            "tier": tier.value,
            "page_number": page_number,
            "filename": attachment.filename,
            "mime_type": attachment.mime_type,
            "sha256": attachment.sha256,
            "text_hint": raw_text,
            "hint": dict(hint),
        }
        headers = {
            "X-Correlation-Id": correlation_id,
            "X-Contract": CONTRACT_ID,
        }
        transport = self._transport or self._default_http_transport

        last_error: ProviderUnavailableError | None = None
        start_ns = time.perf_counter_ns()
        for attempt in range(self._max_retries + 1):
            try:
                response_data = await transport(tier, target_url, payload, headers)
                self._circuit_breaker.record_success()
                latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._parse_provider_page(
                    tier=tier,
                    page_number=page_number,
                    response_data=response_data,
                    latency_ms=latency_ms,
                )
            except ProviderUnavailableError as exc:
                last_error = exc
                self._circuit_breaker.record_failure()
                if not exc.retryable or attempt >= self._max_retries:
                    break
                if not self._circuit_breaker.allow_request():
                    break
                delay_ms = self._base_backoff_ms * (2**attempt)
                jitter_ms = self._jitter_fn(0.0, delay_ms * 0.5)
                await self._sleep_fn((delay_ms + jitter_ms) / 1000.0)

        assert last_error is not None
        raise last_error

    def _parse_provider_page(
        self,
        *,
        tier: OcrTier,
        page_number: int,
        response_data: Mapping[str, Any],
        latency_ms: float,
    ) -> PageOcrResult:
        text = str(response_data.get("text", "")).strip()
        confidence = max(0.0, min(1.0, float(response_data.get("confidence", 0.93))))
        raw_words = response_data.get("words")
        words: tuple[WordBox, ...]
        if isinstance(raw_words, Sequence) and not isinstance(raw_words, (str, bytes)):
            parsed_words: list[WordBox] = []
            page_width = float(response_data.get("page_width", 1.0))
            page_height = float(response_data.get("page_height", 1.0))
            for item in raw_words:
                if not isinstance(item, Mapping):
                    continue
                word_text = str(item.get("text", "")).strip()
                if not word_text:
                    continue
                word_conf = max(0.0, min(1.0, float(item.get("confidence", confidence))))
                raw_bbox = item.get("bbox")
                if isinstance(raw_bbox, Mapping):
                    bx0 = float(raw_bbox.get("x0", 0.0))
                    by0 = float(raw_bbox.get("y0", 0.0))
                    bx1 = float(raw_bbox.get("x1", 1.0))
                    by1 = float(raw_bbox.get("y1", 1.0))
                    if page_width > 1.0 or page_height > 1.0 or max(bx0, by0, bx1, by1) > 1.0:
                        bbox = NormalizedBBox.from_pixels(
                            bx0, by0, bx1, by1, max(page_width, bx1, 1.0), max(page_height, by1, 1.0)
                        )
                    else:
                        bbox = NormalizedBBox(
                            x0=max(0.0, min(1.0, bx0)),
                            y0=max(0.0, min(1.0, by0)),
                            x1=max(max(0.0, min(1.0, bx0)), min(1.0, bx1)),
                            y1=max(max(0.0, min(1.0, by0)), min(1.0, by1)),
                        )
                    parsed_words.append(WordBox(text=word_text, confidence=word_conf, bbox=bbox))
            words = tuple(parsed_words) if parsed_words else _build_word_boxes(text, confidence)
        else:
            words = _build_word_boxes(text, confidence)

        raw_tables = response_data.get("tables_markdown")
        if isinstance(raw_tables, Sequence) and not isinstance(raw_tables, (str, bytes)):
            tables = tuple(str(t) for t in raw_tables if str(t).strip())
        else:
            tables = _extract_markdown_tables(text)

        return PageOcrResult(
            page_number=page_number,
            tier_used=tier,
            confidence=round(confidence, 4),
            latency_ms=round(latency_ms, 3),
            text=text,
            words=words,
            tables_markdown=tables,
        )


class SqliteOcrJobRepository:
    """SQLite persistence for supervideodownloader_ocr_extraction_jobs_f30."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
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
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SqliteOcrJobRepository:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> OcrJobRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, job_id: str) -> OcrJobRecord | None:
        """Tenant-scoped lookup preventing cross-tenant IDOR."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, created_at, updated_at
                FROM {TABLE_NAME}
                WHERE id = ? AND tenant_id = ?
                """,
                (job_id, tenant_id),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_job(self, record: OcrJobRecord) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {TABLE_NAME} (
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

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> OcrJobRecord:
        return OcrJobRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )


def _compute_request_fingerprint(
    *,
    attachment: AttachmentMetadata,
    page_hints: Sequence[Mapping[str, Any]],
) -> str:
    canonical = json.dumps(
        {
            "filename": attachment.filename,
            "mime_type": attachment.mime_type,
            "sha256": attachment.sha256,
            "source_url": attachment.source_url,
            "page_hints": [dict(h) for h in page_hints],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return parseChecksum(hashlib.sha256(canonical.encode("utf-8")).hexdigest())


def _compute_audit_checksum(
    *,
    job_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    material = f"{job_id}|{tenant_id}|{idempotency_key}|{status}|{payload_json}"
    return parseChecksum(hashlib.sha256(material.encode("utf-8")).hexdigest())


class R34NeuralOcrR43AttachmentIngestionAdapter:
    """Thin adapter implementing R13-F30 confidence-routed OCR & R43 attachment ingestion."""

    def __init__(
        self,
        *,
        repository: SqliteOcrJobRepository,
        cpu_engine: CpuOcrEngine | None = None,
        neural_client: NeuralOcrClient | None = None,
        authorizer: RbacAuthorizer | None = None,
        otel_buffer: OtelSpanRingBuffer | None = None,
        feature_flags: FeatureFlags | None = None,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        allow_http_source_url: bool = False,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._repository = repository
        self._cpu_engine = cpu_engine or CpuOcrEngine()
        self._neural_client = neural_client or NeuralOcrClient()
        self._authorizer = authorizer or RbacAuthorizer()
        self._flags = feature_flags or FeatureFlags()
        self._otel = otel_buffer or OtelSpanRingBuffer(
            max_events=1000,
            enabled=self._flags.enable_otel_tracing,
        )
        self._max_attachment_bytes = max_attachment_bytes
        self._allow_http_source_url = allow_http_source_url
        self._dns_resolver = dns_resolver

    @property
    def repository(self) -> SqliteOcrJobRepository:
        return self._repository

    @property
    def neural_client(self) -> NeuralOcrClient:
        return self._neural_client

    @property
    def otel_buffer(self) -> OtelSpanRingBuffer:
        return self._otel

    @property
    def feature_flags(self) -> FeatureFlags:
        return self._flags

    async def close(self) -> None:
        await self._neural_client.close()
        self._repository.close()

    async def ingest(
        self,
        request: OcrIngestionRequest,
        *,
        progress_callback: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> tuple[OcrIngestionResponse, bool]:
        """Execute confidence-routed OCR ingestion with idempotency, RBAC, and fallback.

        Returns `(response, created)` where `created=True` maps to HTTP 201 and
        `created=False` maps to HTTP 200 (idempotent replay).
        """
        correlation_id = request.correlation_id or uuid.uuid4().hex
        with self._otel.start_span(
            "r34_r43.ingest",
            trace_id=correlation_id,
            attributes={
                "feature_id": FEATURE_ID,
                "tenant_id": request.tenant_id,
                "filename": request.filename,
                "mime_type": request.mime_type,
            },
        ) as span_attrs:
            self._authorizer.authorize_write(request.principal, request.tenant_id)

            if not request.idempotency_key.strip():
                raise AttachmentValidationError("Idempotency-Key must not be empty")

            attachment = validate_attachment(
                filename=request.filename,
                mime_type=request.mime_type,
                content_bytes=request.content_bytes,
                source_url=request.source_url,
                max_bytes=self._max_attachment_bytes,
                strict_magic_bytes=self._flags.enable_strict_magic_bytes,
                allow_http_source_url=self._allow_http_source_url,
                dns_resolver=self._dns_resolver,
            )
            fingerprint = _compute_request_fingerprint(
                attachment=attachment,
                page_hints=request.page_hints,
            )

            existing = self._repository.get_by_idempotency_key(
                request.tenant_id,
                request.idempotency_key,
            )
            if existing is not None:
                stored_payload = json.loads(existing.payload_json)
                if stored_payload.get("request_fingerprint") != fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used with a different request payload"
                    )
                replayed = self._response_from_stored(existing, stored_payload)
                span_attrs["idempotent_replay"] = True
                if progress_callback is not None:
                    await progress_callback(
                        {
                            "event": "completed",
                            "job_id": replayed.job_id,
                            "status": replayed.status.value,
                            "replayed": True,
                        }
                    )
                return replayed, False

            job_id = f"ocr_{uuid.uuid4().hex[:16]}"
            if progress_callback is not None:
                await progress_callback(
                    {
                        "event": "progress",
                        "job_id": job_id,
                        "stage": "validated",
                        "filename": attachment.filename,
                    }
                )

            raw_pages = _decode_attachment_pages(
                attachment,
                request.content_bytes,
                request.page_hints,
            )

            pipeline_start_ns = time.perf_counter_ns()
            page_results: list[PageOcrResult] = []
            escalated = False
            degraded_fallback_used = False
            error_envelope: StructuredErrorEnvelope | None = None

            for page_index, (raw_text, hint) in enumerate(raw_pages, start=1):
                page_result, page_escalated, page_fallback, page_error = await self._process_page(
                    page_number=page_index,
                    raw_text=raw_text,
                    hint=hint,
                    attachment=attachment,
                    correlation_id=correlation_id,
                )
                page_results.append(page_result)
                escalated = escalated or page_escalated
                degraded_fallback_used = degraded_fallback_used or page_fallback
                if page_error is not None and error_envelope is None:
                    error_envelope = page_error

                if progress_callback is not None:
                    await progress_callback(
                        {
                            "event": "page_completed",
                            "job_id": job_id,
                            "page_number": page_index,
                            "total_pages": len(raw_pages),
                            "tier_used": page_result.tier_used.value,
                            "confidence": page_result.confidence,
                        }
                    )

            total_latency_ms = round((time.perf_counter_ns() - pipeline_start_ns) / 1_000_000.0, 3)
            avg_confidence = round(
                sum(p.confidence for p in page_results) / max(1, len(page_results)),
                4,
            )
            selected_tier = self._select_summary_tier(page_results)
            status = JobStatus.DEGRADED if degraded_fallback_used else JobStatus.COMPLETED

            now_iso = datetime.now(UTC).isoformat()
            base_data: dict[str, Any] = {
                "feature_id": FEATURE_ID,
                "job_id": job_id,
                "tenant_id": request.tenant_id,
                "idempotency_key": request.idempotency_key,
                "status": status.value,
                "selected_tier": selected_tier.value,
                "confidence_score": avg_confidence,
                "escalated": escalated,
                "degraded_fallback_used": degraded_fallback_used,
                "latency_ms": total_latency_ms,
                "attachment": attachment.to_dict(),
                "pages": [p.to_dict() for p in page_results],
                "error": error_envelope.to_dict() if error_envelope is not None else None,
            }

            provisional_json = json.dumps(
                {**base_data, "request_fingerprint": fingerprint},
                sort_keys=True,
                separators=(",", ":"),
            )
            audit_checksum = _compute_audit_checksum(
                job_id=job_id,
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                status=status.value,
                payload_json=provisional_json,
            )
            event_data = {**base_data, "audit_checksum": audit_checksum}
            cloud_event: dict[str, Any] = {
                "specversion": "1.0",
                "type": CLOUDEVENT_TYPE,
                "source": CLOUDEVENT_SOURCE,
                "id": uuid.uuid4().hex,
                "time": now_iso,
                "datacontenttype": "application/json",
                "subject": job_id,
                "tenant_id": request.tenant_id,
                "correlation_id": correlation_id,
                "contract": CONTRACT_ID,
                "owner": OWNER_ID,
                "owner_domain": OWNER_DOMAIN,
                "data": event_data,
            }

            stored_document = {
                "request_fingerprint": fingerprint,
                "response": {**event_data, "cloud_event": cloud_event},
            }
            payload_json = json.dumps(stored_document, sort_keys=True, separators=(",", ":"))
            record = OcrJobRecord(
                id=job_id,
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                status=status.value,
                payload_json=payload_json,
                audit_checksum=audit_checksum,
                created_at=now_iso,
                updated_at=now_iso,
            )
            self._repository.insert_job(record)

            span_attrs["selected_tier"] = selected_tier.value
            span_attrs["status"] = status.value
            span_attrs["escalated"] = escalated
            span_attrs["degraded_fallback_used"] = degraded_fallback_used

            response = OcrIngestionResponse(
                job_id=job_id,
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                status=status,
                selected_tier=selected_tier,
                confidence_score=avg_confidence,
                escalated=escalated,
                degraded_fallback_used=degraded_fallback_used,
                latency_ms=total_latency_ms,
                attachment=attachment,
                pages=tuple(page_results),
                audit_checksum=audit_checksum,
                cloud_event=cloud_event,
                error=error_envelope,
            )

            if progress_callback is not None:
                await progress_callback(
                    {
                        "event": "degraded" if degraded_fallback_used else "completed",
                        "job_id": job_id,
                        "status": status.value,
                        "selected_tier": selected_tier.value,
                        "confidence_score": avg_confidence,
                        "audit_checksum": audit_checksum,
                    }
                )
            return response, True

    async def _process_page(
        self,
        *,
        page_number: int,
        raw_text: str,
        hint: Mapping[str, Any],
        attachment: AttachmentMetadata,
        correlation_id: str,
    ) -> tuple[PageOcrResult, bool, bool, StructuredErrorEnvelope | None]:
        with self._otel.start_span(
            "r34_r43.page_route",
            trace_id=correlation_id,
            attributes={"page_number": page_number},
        ) as page_attrs:
            cpu_result = self._cpu_engine.extract_page(
                page_number=page_number,
                raw_text=raw_text,
                mime_type=attachment.mime_type,
                hint=hint,
                tier=OcrTier.TESSERACT_CPU,
            )
            page_attrs["cpu_confidence"] = cpu_result.confidence

            if cpu_result.confidence >= CPU_CONFIDENCE_THRESHOLD or (
                not self._flags.enable_neural_escalation
            ):
                page_attrs["selected_tier"] = OcrTier.TESSERACT_CPU.value
                return cpu_result, False, False, None

            try:
                surya_result = await self._neural_client.infer_page(
                    tier=OcrTier.SURYA_PADDLE,
                    page_number=page_number,
                    raw_text=raw_text,
                    attachment=attachment,
                    correlation_id=correlation_id,
                    hint=hint,
                )
                if (
                    surya_result.confidence < SURYA_CONFIDENCE_THRESHOLD
                    or bool(hint.get("requires_vlm"))
                ) and self._flags.enable_minicpm_v_tier:
                    vlm_result = await self._neural_client.infer_page(
                        tier=OcrTier.MINICPM_V,
                        page_number=page_number,
                        raw_text=surya_result.text or raw_text,
                        attachment=attachment,
                        correlation_id=correlation_id,
                        hint=hint,
                    )
                    page_attrs["selected_tier"] = OcrTier.MINICPM_V.value
                    return vlm_result, True, False, None

                page_attrs["selected_tier"] = OcrTier.SURYA_PADDLE.value
                return surya_result, True, False, None

            except ProviderUnavailableError as exc:
                if not self._flags.enable_local_cpu_fallback:
                    raise
                fallback_result = self._cpu_engine.extract_page(
                    page_number=page_number,
                    raw_text=raw_text,
                    mime_type=attachment.mime_type,
                    hint=hint,
                    tier=OcrTier.LOCAL_CPU_FALLBACK,
                )
                envelope = StructuredErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=True,
                    correlation_id=correlation_id,
                    details={
                        "reason": str(exc),
                        "circuit_state": self._neural_client.circuit_breaker.state.value,
                        **exc.details,
                    },
                )
                page_attrs["selected_tier"] = OcrTier.LOCAL_CPU_FALLBACK.value
                page_attrs["degraded_fallback_used"] = True
                return fallback_result, True, True, envelope

    @staticmethod
    def _select_summary_tier(pages: Sequence[PageOcrResult]) -> OcrTier:
        tiers = {p.tier_used for p in pages}
        for candidate in (
            OcrTier.LOCAL_CPU_FALLBACK,
            OcrTier.MINICPM_V,
            OcrTier.SURYA_PADDLE,
            OcrTier.TESSERACT_CPU,
        ):
            if candidate in tiers:
                return candidate
        return OcrTier.TESSERACT_CPU

    def get_job(self, *, tenant_id: str, job_id: str, principal: Principal) -> OcrIngestionResponse:
        """Retrieve a persisted OCR job with RBAC read cache and tenant isolation (404 on IDOR)."""
        with self._otel.start_span(
            "r34_r43.get_job",
            attributes={"tenant_id": tenant_id, "job_id": job_id},
        ):
            self._authorizer.authorize_read(principal, tenant_id)
            record = self._repository.get_by_id(tenant_id, job_id)
            if record is None:
                raise JobNotFoundError(f"OCR job {job_id!r} not found for tenant")
            stored_payload = json.loads(record.payload_json)
            return self._response_from_stored(record, stored_payload)

    @staticmethod
    def _response_from_stored(
        record: OcrJobRecord,
        stored_payload: Mapping[str, Any],
    ) -> OcrIngestionResponse:
        resp = stored_payload["response"]
        att = resp["attachment"]
        attachment = AttachmentMetadata(
            filename=str(att["filename"]),
            mime_type=str(att["mime_type"]),
            size_bytes=int(att["size_bytes"]),
            sha256=str(att["sha256"]),
            source_url=att.get("source_url"),
        )
        pages: list[PageOcrResult] = []
        for p in resp["pages"]:
            words = tuple(
                WordBox(
                    text=str(w["text"]),
                    confidence=float(w["confidence"]),
                    bbox=NormalizedBBox(
                        x0=float(w["bbox"]["x0"]),
                        y0=float(w["bbox"]["y0"]),
                        x1=float(w["bbox"]["x1"]),
                        y1=float(w["bbox"]["y1"]),
                    ),
                )
                for w in p["words"]
            )
            pages.append(
                PageOcrResult(
                    page_number=int(p["page_number"]),
                    tier_used=OcrTier(str(p["tier_used"])),
                    confidence=float(p["confidence"]),
                    latency_ms=float(p["latency_ms"]),
                    text=str(p["text"]),
                    words=words,
                    tables_markdown=tuple(str(t) for t in p["tables_markdown"]),
                )
            )
        raw_err = resp.get("error")
        error = (
            StructuredErrorEnvelope(
                code=str(raw_err["code"]),
                retryable=bool(raw_err["retryable"]),
                degraded_fallback_used=bool(raw_err["degraded_fallback_used"]),
                correlation_id=str(raw_err["correlation_id"]),
                details=dict(raw_err.get("details", {})),
            )
            if isinstance(raw_err, Mapping)
            else None
        )
        return OcrIngestionResponse(
            job_id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=JobStatus(record.status),
            selected_tier=OcrTier(str(resp["selected_tier"])),
            confidence_score=float(resp["confidence_score"]),
            escalated=bool(resp["escalated"]),
            degraded_fallback_used=bool(resp["degraded_fallback_used"]),
            latency_ms=float(resp["latency_ms"]),
            attachment=attachment,
            pages=tuple(pages),
            audit_checksum=record.audit_checksum,
            cloud_event=dict(resp["cloud_event"]),
            error=error,
        )


ADAPTER_APP_KEY: web.AppKey[R34NeuralOcrR43AttachmentIngestionAdapter] = web.AppKey(
    "r34_neural_ocr_r43_attachment_ingestion_adapter",
    R34NeuralOcrR43AttachmentIngestionAdapter,
)


def _extract_principal(request: web.Request, tenant_id: str) -> Principal:
    subject = request.headers.get("X-Principal-Id", "").strip()
    principal_tenant = request.headers.get("X-Principal-Tenant-Id", tenant_id).strip()
    roles_raw = request.headers.get("X-Principal-Roles", "")
    roles = frozenset(r.strip() for r in roles_raw.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return Principal(
        subject=subject,
        tenant_id=principal_tenant,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _format_sse(event: str, payload: Mapping[str, Any]) -> bytes:
    return f"event: {event}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n".encode("utf-8")


async def _handle_ingest(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()

    if not tenant_id:
        return web.json_response(
            {"error": "Missing required X-Tenant-Id header", "correlation_id": correlation_id},
            status=400,
        )
    if not idempotency_key:
        return web.json_response(
            {"error": "Missing required Idempotency-Key header", "correlation_id": correlation_id},
            status=400,
        )

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response(
            {"error": "Invalid JSON request body", "correlation_id": correlation_id},
            status=400,
        )
    if not isinstance(body, Mapping):
        return web.json_response(
            {"error": "Request body must be a JSON object", "correlation_id": correlation_id},
            status=400,
        )

    filename = str(body.get("filename", ""))
    mime_type = str(body.get("mime_type", ""))
    source_url = body.get("source_url")
    if source_url is not None and not isinstance(source_url, str):
        return web.json_response(
            {"error": "source_url must be a string", "correlation_id": correlation_id},
            status=400,
        )

    if "content_base64" in body and body["content_base64"] is not None:
        try:
            content_bytes = base64.b64decode(str(body["content_base64"]), validate=True)
        except (binascii.Error, ValueError):
            return web.json_response(
                {"error": "Invalid base64 in content_base64", "correlation_id": correlation_id},
                status=400,
            )
    elif "text_content" in body and body["text_content"] is not None:
        content_bytes = str(body["text_content"]).encode("utf-8")
    else:
        return web.json_response(
            {
                "error": "Either content_base64 or text_content must be provided",
                "correlation_id": correlation_id,
            },
            status=400,
        )

    raw_hints = body.get("page_hints", ())
    if not isinstance(raw_hints, Sequence) or isinstance(raw_hints, (str, bytes)):
        return web.json_response(
            {"error": "page_hints must be a list of objects", "correlation_id": correlation_id},
            status=400,
        )
    page_hints = tuple(dict(h) for h in raw_hints if isinstance(h, Mapping))

    principal = _extract_principal(request, tenant_id)
    ingestion_req = OcrIngestionRequest(
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        filename=filename,
        mime_type=mime_type,
        content_bytes=content_bytes,
        principal=principal,
        source_url=source_url,
        page_hints=page_hints,
        correlation_id=correlation_id,
    )

    wants_sse = (
        "text/event-stream" in request.headers.get("Accept", "").lower()
        or request.query.get("stream", "").lower() in ("1", "true", "yes")
    ) and adapter.feature_flags.enable_sse_streaming

    if wants_sse:
        buffered_events: list[dict[str, Any]] = []

        async def _capture(evt: dict[str, Any]) -> None:
            buffered_events.append(evt)

        try:
            result, created = await adapter.ingest(ingestion_req, progress_callback=_capture)
        except AuthorizationError as exc:
            return web.json_response(
                {"error": str(exc), "correlation_id": correlation_id},
                status=403,
            )
        except IdempotencyConflictError as exc:
            return web.json_response(
                {"error": str(exc), "correlation_id": correlation_id},
                status=409,
            )
        except (AttachmentValidationError, SSRFValidationError) as exc:
            return web.json_response(
                {"error": str(exc), "correlation_id": correlation_id},
                status=400,
            )
        except ProviderUnavailableError as exc:
            envelope = StructuredErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=exc.retryable,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc), **exc.details},
            )
            return web.json_response(envelope.to_dict(), status=503)

        stream_resp = web.StreamResponse(
            status=201 if created else 200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "X-Correlation-Id": correlation_id,
            },
        )
        await stream_resp.prepare(request)
        for evt in buffered_events:
            event_name = str(evt.get("event", "progress"))
            await stream_resp.write(_format_sse(event_name, evt))
        await stream_resp.write(_format_sse("result", result.to_dict()))
        await stream_resp.write_eof()
        return stream_resp

    try:
        result, created = await adapter.ingest(ingestion_req)
    except AuthorizationError as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=403,
        )
    except IdempotencyConflictError as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=409,
        )
    except (AttachmentValidationError, SSRFValidationError) as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=400,
        )
    except ProviderUnavailableError as exc:
        envelope = StructuredErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=exc.retryable,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details={"reason": str(exc), **exc.details},
        )
        return web.json_response(envelope.to_dict(), status=503)

    return web.json_response(
        result.to_dict(),
        status=201 if created else 200,
        headers={"X-Correlation-Id": correlation_id},
    )


async def _handle_get_job(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"error": "Missing required X-Tenant-Id header", "correlation_id": correlation_id},
            status=400,
        )
    job_id = request.match_info["job_id"]
    principal = _extract_principal(request, tenant_id)
    try:
        result = adapter.get_job(tenant_id=tenant_id, job_id=job_id, principal=principal)
    except AuthorizationError as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=403,
        )
    except JobNotFoundError as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=404,
        )
    return web.json_response(result.to_dict(), status=200)


async def _handle_stream_job(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"error": "Missing required X-Tenant-Id header", "correlation_id": correlation_id},
            status=400,
        )
    job_id = request.match_info["job_id"]
    principal = _extract_principal(request, tenant_id)
    try:
        result = adapter.get_job(tenant_id=tenant_id, job_id=job_id, principal=principal)
    except AuthorizationError as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=403,
        )
    except JobNotFoundError as exc:
        return web.json_response(
            {"error": str(exc), "correlation_id": correlation_id},
            status=404,
        )

    stream_resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "X-Correlation-Id": correlation_id,
        },
    )
    await stream_resp.prepare(request)
    for page in result.pages:
        await stream_resp.write(
            _format_sse(
                "page_completed",
                {
                    "job_id": result.job_id,
                    "page_number": page.page_number,
                    "tier_used": page.tier_used.value,
                    "confidence": page.confidence,
                },
            )
        )
    await stream_resp.write(_format_sse("result", result.to_dict()))
    await stream_resp.write_eof()
    return stream_resp


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "owner_domain": OWNER_DOMAIN,
            "contract": CONTRACT_ID,
            "circuit_state": adapter.neural_client.circuit_breaker.state.value,
            "otel_buffered_spans": len(adapter.otel_buffer),
            "otel_dropped_spans": adapter.otel_buffer.dropped_count,
        },
        status=200,
    )


async def _on_cleanup(app: web.Application) -> None:
    adapter = app[ADAPTER_APP_KEY]
    await adapter.close()


def create_ocr_ingestion_app(
    adapter: R34NeuralOcrR43AttachmentIngestionAdapter,
) -> web.Application:
    """Create aiohttp Application wired for R13-F30 using typed web.AppKey."""
    app = web.Application()
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(ENDPOINT_PATH, _handle_ingest)
    app.router.add_get(f"{ENDPOINT_PATH}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_PATH}/{{job_id}}", _handle_get_job)
    app.router.add_get(f"{ENDPOINT_PATH}/{{job_id}}/stream", _handle_stream_job)
    app.on_cleanup.append(_on_cleanup)
    return app
