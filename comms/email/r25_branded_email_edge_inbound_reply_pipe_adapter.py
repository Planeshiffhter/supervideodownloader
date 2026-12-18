"""Feature R13-F26: R25 Branded Email Edge & Inbound Reply Pipe (THIN-ADAPTER).

Owner: R25 | Ownership Group: OWN-18 | Contract: contracts.download.rpc.v1
Endpoint: /api/v2/supervideodownloader/r25-branded-email-edge-inbound-reply-pipe
CloudEvent: com.aether.r13.r25_branded_email_edge_inbound_reply_pipe.v1
SQLite Entity: supervideodownloader_comms_delivery_log_f26
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import random
import re
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import format_datetime, parseaddr
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F26"
ADAPTER_KIND = "THIN-ADAPTER"
OWNER_ID = "R25"
OWNERSHIP_GROUP = "OWN-18"
CONTRACT_NAME = "contracts.download.rpc.v1"
ENDPOINT_PATH = "/api/v2/supervideodownloader/r25-branded-email-edge-inbound-reply-pipe"
CLOUDEVENT_TYPE = "com.aether.r13.r25_branded_email_edge_inbound_reply_pipe.v1"
SQLITE_TABLE_NAME = "supervideodownloader_comms_delivery_log_f26"
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN18_PROVIDER_UNAVAILABLE"

DEFAULT_CIRCUIT_BREAKER_THRESHOLD = 5
DEFAULT_CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_ZEDTOKEN_TTL_SECONDS = 60.0
DEFAULT_OTEL_RING_BUFFER_SIZE = 1000
ENQUEUE_SLA_MS = 120.0
FALLBACK_SLA_MS = 500.0

VALID_MTA_STS_MODES = frozenset({"enforce", "testing"})
RETRYABLE_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})

DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "own-18"
    / "com.aether.r13.r25_branded_email_edge_inbound_reply_pipe.v1.schema.json"
)

_CRLF_RE = re.compile(r"[\r\n\x00\u2028\u2029]")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_WHITESPACE_RUN_RE = re.compile(r"[ \t]+")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "comms:admin": frozenset({"comms:read", "comms:write", "comms:inbound"}),
    "comms:writer": frozenset({"comms:read", "comms:write"}),
    "comms:inbound_webhook": frozenset({"comms:inbound"}),
    "comms:reader": frozenset({"comms:read"}),
}

_SENSITIVE_OTEL_KEYS = frozenset(
    {"recipient", "to", "to_addr", "from", "from_addr", "sender", "email", "reply_to"}
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class R25EmailEdgeError(Exception):
    """Base exception for Feature R13-F26."""


class CRLFHeaderInjectionError(ValueError):
    """Raised when CR, LF, NUL, or line separator characters appear in email headers."""


class MTASTSPolicyError(ValueError):
    """Raised when MTA-STS policy mode or TLS strictness requirements are violated."""


class DKIMVerificationError(ValueError):
    """Raised when a DKIM-Signature header is malformed or fails HMAC verification."""


class ReplyTokenVerificationError(ValueError):
    """Raised when an inbound Reply-To token is malformed, expired, or tampered."""


class SSRFValidationError(R25EmailEdgeError):
    """Raised when an upstream R25 relay URL fails SSRF validation."""


class RBACAuthorizationError(R25EmailEdgeError):
    """Raised when a caller is not authorized or policy verification fails closed."""


class IdempotencyConflictError(R25EmailEdgeError):
    """Raised when an Idempotency-Key is reused with a different request payload."""


class TenantNotFoundError(R25EmailEdgeError):
    """Raised when a resource is not found for the requesting tenant (IDOR -> 404)."""


class UpstreamProviderUnavailableError(R25EmailEdgeError):
    """Raised when the upstream R25 relay is unavailable and fallback is disabled."""

    def __init__(self, envelope: ProviderErrorEnvelope) -> None:
        super().__init__(f"{envelope.code}: upstream R25 relay unavailable")
        self.envelope = envelope


# ---------------------------------------------------------------------------
# Immutable Data Models (frozen dataclasses with slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F26."""

    dkim_signing_enabled: bool = True
    mta_sts_strict_enabled: bool = True
    inbound_reply_pipe_enabled: bool = True
    local_spool_fallback_enabled: bool = True
    sse_streaming_enabled: bool = True
    otel_tracing_enabled: bool = True


@dataclass(frozen=True, slots=True)
class MTASTSPolicy:
    """MTA-STS TLS-strict transport policy."""

    mode: str = "enforce"
    mx_hosts: tuple[str, ...] = ("mx.r25.aether.example",)
    max_age_seconds: int = 86400
    require_tls: bool = True

    def validate(self) -> None:
        if self.mode not in VALID_MTA_STS_MODES:
            raise MTASTSPolicyError(
                f"Invalid MTA-STS mode {self.mode!r}; expected one of {sorted(VALID_MTA_STS_MODES)}"
            )
        if not self.require_tls:
            raise MTASTSPolicyError("MTA-STS policy requires TLS (require_tls must be True)")
        if self.max_age_seconds <= 0:
            raise MTASTSPolicyError("MTA-STS max_age_seconds must be positive")
        if not self.mx_hosts:
            raise MTASTSPolicyError("MTA-STS policy must define at least one MX host")
        for host in self.mx_hosts:
            _assert_no_crlf("mta_sts_mx_host", host)
            if not host.strip():
                raise MTASTSPolicyError("MTA-STS MX host must not be empty")


@dataclass(frozen=True, slots=True)
class OutboundEmailRequest:
    """Outbound branded email dispatch request."""

    from_addr: str
    to_addr: str
    subject: str
    body: str
    date: str | None = None
    message_id: str | None = None
    thread_id: str | None = None
    reply_to_domain: str | None = None
    mta_sts_mode: str = "enforce"
    upstream_relay_url: str | None = None


@dataclass(frozen=True, slots=True)
class CanonicalizedEmail:
    """RFC-5322 canonicalized email with deterministic DKIM-Signature envelope."""

    headers: tuple[tuple[str, str], ...]
    body_canonical: str
    dkim_signature: str
    body_hash_b64: str
    signature_b64: str
    domain: str
    selector: str
    mta_sts_mode: str
    message_id: str


@dataclass(frozen=True, slots=True)
class ParsedReplyToken:
    """Verified inbound Reply-To routing token."""

    tenant_id: str
    thread_id: str
    signature: str
    domain: str
    raw_address: str


@dataclass(frozen=True, slots=True)
class InboundReplyRequest:
    """Inbound reply-pipe webhook payload."""

    recipient: str
    sender: str
    subject: str
    body: str
    message_id: str
    dkim_signature: str | None = None
    in_reply_to: str | None = None
    date: str | None = None


@dataclass(frozen=True, slots=True)
class ProviderErrorEnvelope:
    """[SES-2] Structured error envelope for upstream provider unavailability."""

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
class DeliveryLogRecord:
    """Row representation of supervideodownloader_comms_delivery_log_f26."""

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


@dataclass(frozen=True, slots=True)
class DispatchResult:
    """Outcome of outbound dispatch or inbound reply ingestion."""

    record: DeliveryLogRecord
    http_status: int
    cloudevent: dict[str, Any]
    degraded_fallback_used: bool
    enqueue_latency_ms: float
    error_envelope: ProviderErrorEnvelope | None = None


@dataclass(frozen=True, slots=True)
class OTelSpanEvent:
    """Single immutable OTel span entry stored in the ring buffer."""

    trace_id: str
    span_id: str
    name: str
    timestamp: str
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class UpstreamResponse:
    """Response returned by an UpstreamRelayTransport implementation."""

    status: int
    body: str = ""
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class R25AdapterConfig:
    """Configuration for R25BrandedEmailEdgeService."""

    dkim_domain: str = "mail.supervideodownloader.example"
    dkim_selector: str = "r25s1"
    dkim_secret: str = "r25-dkim-hmac-key-v1"
    reply_token_secret: str = "r25-reply-token-hmac-key-v1"
    reply_domain: str = "reply.supervideodownloader.example"
    default_upstream_relay_url: str = "https://relay.r25.aether.example/v1/dispatch"
    allowed_relay_hosts: tuple[str, ...] = ()
    mta_sts_policy: MTASTSPolicy = field(default_factory=MTASTSPolicy)
    circuit_breaker_threshold: int = DEFAULT_CIRCUIT_BREAKER_THRESHOLD
    circuit_breaker_recovery_seconds: float = DEFAULT_CIRCUIT_BREAKER_RECOVERY_SECONDS
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_base_delay_seconds: float = 0.005
    zedtoken_ttl_seconds: float = DEFAULT_ZEDTOKEN_TTL_SECONDS
    otel_ring_buffer_size: int = DEFAULT_OTEL_RING_BUFFER_SIZE
    feature_flags: FeatureFlags = field(default_factory=FeatureFlags)


# ---------------------------------------------------------------------------
# Pure Helpers: CRLF Prevention, Canonicalization, DKIM, MTA-STS, Reply Token
# ---------------------------------------------------------------------------


def _assert_no_crlf(field_name: str, value: str) -> None:
    if not isinstance(value, str):
        raise CRLFHeaderInjectionError(f"Header {field_name!r} must be a string")
    if _CRLF_RE.search(value):
        raise CRLFHeaderInjectionError(
            f"CRLF or control line separator injection detected in header {field_name!r}"
        )


def _assert_valid_header_name(name: str) -> None:
    if not name or _CRLF_RE.search(name) or not _HEADER_NAME_RE.match(name):
        raise CRLFHeaderInjectionError(f"Invalid RFC-5322 header name: {name!r}")


def _validate_email_address(field_name: str, address: str) -> str:
    _assert_no_crlf(field_name, address)
    cleaned = _WHITESPACE_RUN_RE.sub(" ", address.strip())
    _, parsed_addr = parseaddr(cleaned)
    if not parsed_addr or "@" not in parsed_addr:
        raise ValueError(f"Invalid email address in {field_name!r}: {address!r}")
    local, _, domain = parsed_addr.partition("@")
    if not local or not domain or "." not in domain:
        raise ValueError(f"Invalid email address in {field_name!r}: {address!r}")
    return cleaned


def canonicalize_rfc5322_headers(
    *,
    from_addr: str,
    to_addr: str,
    subject: str,
    date: str | None = None,
    message_id: str | None = None,
    reply_to: str | None = None,
    domain: str = "mail.supervideodownloader.example",
) -> tuple[tuple[str, str], ...]:
    """Canonicalize outbound RFC-5322 headers while blocking CRLF injection."""
    canon_from = _validate_email_address("From", from_addr)
    canon_to = _validate_email_address("To", to_addr)
    _assert_no_crlf("Subject", subject)
    canon_subject = _WHITESPACE_RUN_RE.sub(" ", subject.strip())
    if not canon_subject:
        raise ValueError("Header 'Subject' must not be empty")

    if date is None:
        canon_date = format_datetime(datetime.now(UTC))
    else:
        _assert_no_crlf("Date", date)
        canon_date = _WHITESPACE_RUN_RE.sub(" ", date.strip())
        if not canon_date:
            raise ValueError("Header 'Date' must not be empty")

    if message_id is None:
        canon_msg_id = f"<{uuid.uuid4().hex}@{domain}>"
    else:
        _assert_no_crlf("Message-ID", message_id)
        canon_msg_id = _WHITESPACE_RUN_RE.sub(" ", message_id.strip())
        if not (canon_msg_id.startswith("<") and canon_msg_id.endswith(">") and "@" in canon_msg_id):
            raise ValueError("Header 'Message-ID' must be enclosed in angle brackets with '@'")

    headers: list[tuple[str, str]] = [
        ("From", canon_from),
        ("To", canon_to),
        ("Subject", canon_subject),
        ("Date", canon_date),
        ("Message-ID", canon_msg_id),
    ]
    if reply_to is not None:
        canon_reply_to = _validate_email_address("Reply-To", reply_to)
        headers.append(("Reply-To", canon_reply_to))

    for header_name, header_val in headers:
        _assert_valid_header_name(header_name)
        _assert_no_crlf(header_name, header_val)
    return tuple(headers)


def canonicalize_body(body: str) -> str:
    """Canonicalize email body using deterministic CRLF line endings."""
    normalized = body.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip(" \t") for line in normalized.split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return "\r\n"
    return "\r\n".join(lines) + "\r\n"


def _build_dkim_signing_input(
    headers: Sequence[tuple[str, str]],
    *,
    domain: str,
    selector: str,
    body_hash_b64: str,
) -> bytes:
    header_lines = [
        f"{name.strip().lower()}:{_WHITESPACE_RUN_RE.sub(' ', val.strip())}"
        for name, val in headers
    ]
    dkim_prefix = (
        f"dkim-signature:v=1; a=hmac-sha256; d={domain}; s={selector}; bh={body_hash_b64}; b="
    )
    header_lines.append(dkim_prefix)
    return "\r\n".join(header_lines).encode("utf-8")


def compute_dkim_signature(
    headers: Sequence[tuple[str, str]],
    body: str,
    *,
    domain: str,
    selector: str,
    secret: str,
    mta_sts_mode: str = "enforce",
) -> CanonicalizedEmail:
    """Compute deterministic DKIM-Signature envelope over canonicalized headers & body."""
    _assert_no_crlf("dkim_domain", domain)
    _assert_no_crlf("dkim_selector", selector)
    if not domain.strip() or not selector.strip() or not secret:
        raise DKIMVerificationError("DKIM domain, selector, and secret must be non-empty")

    header_tuple = tuple(headers)
    for name, val in header_tuple:
        _assert_valid_header_name(name)
        _assert_no_crlf(name, val)

    body_canonical = canonicalize_body(body)
    body_digest = hashlib.sha256(body_canonical.encode("utf-8")).digest()
    bh_b64 = base64.b64encode(body_digest).decode("ascii")

    signing_input = _build_dkim_signing_input(
        header_tuple, domain=domain, selector=selector, body_hash_b64=bh_b64
    )
    sig_digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = base64.b64encode(sig_digest).decode("ascii")

    dkim_header = f"v=1; a=hmac-sha256; d={domain}; s={selector}; bh={bh_b64}; b={sig_b64}"
    message_id = next((v for k, v in header_tuple if k.lower() == "message-id"), "")
    return CanonicalizedEmail(
        headers=header_tuple,
        body_canonical=body_canonical,
        dkim_signature=dkim_header,
        body_hash_b64=bh_b64,
        signature_b64=sig_b64,
        domain=domain,
        selector=selector,
        mta_sts_mode=mta_sts_mode,
        message_id=message_id,
    )


def verify_dkim_signature(
    headers: Sequence[tuple[str, str]],
    body: str,
    dkim_signature: str,
    *,
    secret: str,
) -> bool:
    """Verify a DKIM-Signature header against headers, body, and HMAC secret."""
    _assert_no_crlf("DKIM-Signature", dkim_signature)
    tags: dict[str, str] = {}
    for part in dkim_signature.split(";"):
        stripped = part.strip()
        if not stripped:
            continue
        if "=" not in stripped:
            return False
        k, v = stripped.split("=", 1)
        tags[k.strip()] = v.strip()

    required = ("v", "a", "d", "s", "bh", "b")
    if any(k not in tags or not tags[k] for k in required):
        return False
    if tags["v"] != "1" or tags["a"] != "hmac-sha256":
        return False

    recomputed = compute_dkim_signature(
        headers,
        body,
        domain=tags["d"],
        selector=tags["s"],
        secret=secret,
    )
    return hmac.compare_digest(tags["bh"], recomputed.body_hash_b64) and hmac.compare_digest(
        tags["b"], recomputed.signature_b64
    )


def enforce_mta_sts_policy(policy: MTASTSPolicy, requested_mode: str | None = None) -> str:
    """Enforce MTA-STS TLS-strict policy and block policy downgrades."""
    policy.validate()
    effective_mode = policy.mode if requested_mode is None else requested_mode
    if effective_mode not in VALID_MTA_STS_MODES:
        raise MTASTSPolicyError(
            f"Unsupported MTA-STS mode {effective_mode!r}; allowed: {sorted(VALID_MTA_STS_MODES)}"
        )
    if policy.mode == "enforce" and effective_mode != "enforce":
        raise MTASTSPolicyError(
            "MTA-STS downgrade rejected: tenant policy is 'enforce' and cannot drop to 'testing'"
        )
    return effective_mode


def generate_reply_to_token(
    *,
    tenant_id: str,
    thread_id: str,
    domain: str,
    secret: str,
) -> str:
    """Generate signed inbound Reply-To address: reply+<tenant_id>+<thread_id>+<hmac>@<domain>."""
    _assert_no_crlf("tenant_id", tenant_id)
    _assert_no_crlf("thread_id", thread_id)
    _assert_no_crlf("domain", domain)
    if not _SAFE_TOKEN_RE.match(tenant_id):
        raise ReplyTokenVerificationError(f"Invalid tenant_id for reply token: {tenant_id!r}")
    if not _SAFE_TOKEN_RE.match(thread_id):
        raise ReplyTokenVerificationError(f"Invalid thread_id for reply token: {thread_id!r}")
    norm_domain = domain.strip().lower()
    if not norm_domain or "." not in norm_domain:
        raise ReplyTokenVerificationError(f"Invalid reply domain: {domain!r}")
    payload = f"{tenant_id}:{thread_id}:{norm_domain}".encode("utf-8")
    mac = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()[:32]
    return f"reply+{tenant_id}+{thread_id}+{mac}@{norm_domain}"


def verify_reply_to_token(
    address: str,
    *,
    secret: str,
    expected_tenant_id: str | None = None,
    expected_domain: str | None = None,
) -> ParsedReplyToken:
    """Parse and cryptographically verify a signed Reply-To token."""
    _assert_no_crlf("Reply-To", address)
    _, extracted = parseaddr(address.strip())
    if not extracted or "@" not in extracted:
        raise ReplyTokenVerificationError("Malformed Reply-To address")
    local_part, _, domain = extracted.partition("@")
    norm_domain = domain.lower()
    if expected_domain is not None and norm_domain != expected_domain.strip().lower():
        raise ReplyTokenVerificationError(
            f"Reply-To domain mismatch: got {norm_domain!r}, expected {expected_domain!r}"
        )

    parts = local_part.split("+")
    if len(parts) != 4 or parts[0] != "reply":
        raise ReplyTokenVerificationError(
            "Reply-To local-part must follow 'reply+<tenant_id>+<thread_id>+<hmac>'"
        )
    _, tenant_id, thread_id, provided_mac = parts
    if not _SAFE_TOKEN_RE.match(tenant_id) or not _SAFE_TOKEN_RE.match(thread_id):
        raise ReplyTokenVerificationError("Invalid characters in Reply-To token components")

    expected_payload = f"{tenant_id}:{thread_id}:{norm_domain}".encode("utf-8")
    expected_mac = hmac.new(secret.encode("utf-8"), expected_payload, hashlib.sha256).hexdigest()[
        :32
    ]
    if not hmac.compare_digest(provided_mac, expected_mac):
        raise ReplyTokenVerificationError("Reply-To token HMAC verification failed")

    if expected_tenant_id is not None and tenant_id != expected_tenant_id:
        raise ReplyTokenVerificationError("Reply-To token tenant does not match request tenant")

    return ParsedReplyToken(
        tenant_id=tenant_id,
        thread_id=thread_id,
        signature=provided_mac,
        domain=norm_domain,
        raw_address=extracted,
    )


# ---------------------------------------------------------------------------
# [SES-1] SSRF Validation on Upstream R25 Relay URL
# ---------------------------------------------------------------------------


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.strip("[]")
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        if _is_blocked_ip(mapped):
            return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_relay_url_ssrf(
    url: str,
    *,
    allowed_hosts: Sequence[str] = (),
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate upstream R25 relay URL against SSRF and enforce HTTPS TLS-strict scheme."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Relay URL must be a non-empty string")
    if _CRLF_RE.search(url) or any(ch.isspace() for ch in url):
        raise SSRFValidationError("Relay URL must not contain whitespace or control characters")

    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Relay URL scheme {parsed.scheme!r} is forbidden; only 'https' is permitted"
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Relay URL must not embed credentials")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFValidationError("Relay URL must specify a hostname")
    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
    ):
        raise SSRFValidationError(f"Relay host {hostname!r} is blocked by SSRF policy")

    ip_literal = _parse_ip_literal(hostname)
    if ip_literal is not None and _is_blocked_ip(ip_literal):
        raise SSRFValidationError(f"Relay IP literal {hostname!r} is non-public and blocked")

    if allowed_hosts:
        allowed_set = {h.strip().lower() for h in allowed_hosts}
        if hostname not in allowed_set:
            raise SSRFValidationError(f"Relay host {hostname!r} is not in allowed_relay_hosts")

    if resolver is not None and ip_literal is None:
        resolved_ips = list(resolver(hostname))
        if not resolved_ips:
            raise SSRFValidationError(f"Relay host {hostname!r} resolved to no IP addresses")
        for ip_text in resolved_ips:
            resolved_ip = _parse_ip_literal(ip_text)
            if resolved_ip is None or _is_blocked_ip(resolved_ip):
                raise SSRFValidationError(
                    f"Relay host {hostname!r} resolved to blocked IP {ip_text!r}"
                )

    return url


# ---------------------------------------------------------------------------
# [SES-3] OTel Non-Blocking Ring Buffer Emitter (with PII Redaction)
# ---------------------------------------------------------------------------


def redact_email_pii(value: str) -> str:
    """Redact email addresses deterministically so raw recipient PII never enters OTel logs."""

    def _replace(match: re.Match[str]) -> str:
        digest = hashlib.sha256(match.group(0).lower().encode("utf-8")).hexdigest()[:8]
        return f"[REDACTED_EMAIL:{digest}]"

    return _EMAIL_PII_RE.sub(_replace, value)


class OTelRingBufferEmitter:
    """Non-blocking OTel span emitter backed by a bounded ring buffer."""

    def __init__(
        self,
        *,
        max_events: int = DEFAULT_OTEL_RING_BUFFER_SIZE,
        enabled: bool = True,
    ) -> None:
        if max_events <= 0:
            raise ValueError("max_events must be positive")
        self._buffer: deque[OTelSpanEvent] = deque(maxlen=max_events)
        self._max_events = max_events
        self._enabled = enabled

    @property
    def max_events(self) -> int:
        return self._max_events

    def emit(
        self,
        name: str,
        *,
        duration_ms: float,
        status: str = "OK",
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpanEvent | None:
        if not self._enabled:
            return None
        sanitized: list[tuple[str, str]] = []
        if attributes:
            for key, raw_val in attributes.items():
                text = str(raw_val)
                if key.lower() in _SENSITIVE_OTEL_KEYS:
                    digest = hashlib.sha256(text.lower().encode("utf-8")).hexdigest()[:8]
                    text = f"[REDACTED_PII:{digest}]"
                else:
                    text = redact_email_pii(text)
                sanitized.append((key, text))

        event = OTelSpanEvent(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            timestamp=datetime.now(UTC).isoformat(),
            duration_ms=round(max(0.0, duration_ms), 3),
            status=status,
            attributes=tuple(sanitized),
        )
        self._buffer.append(event)
        return event

    def snapshot(self) -> tuple[OTelSpanEvent, ...]:
        return tuple(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        zedtoken_ttl_seconds: float = DEFAULT_ZEDTOKEN_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        policy_evaluator: Callable[[str, frozenset[str], str], bool] | None = None,
    ) -> None:
        self._ttl = zedtoken_ttl_seconds
        self._clock = clock
        self._policy_evaluator = policy_evaluator or self._default_policy_evaluator
        self._read_cache: dict[tuple[str, frozenset[str], str, str], tuple[bool, float]] = {}
        self.cache_hits = 0
        self.cache_misses = 0

    @staticmethod
    def _default_policy_evaluator(tenant_id: str, roles: frozenset[str], permission: str) -> bool:
        if not tenant_id or not roles:
            return False
        for role in roles:
            if permission in _ROLE_PERMISSIONS.get(role, frozenset()):
                return True
        return False

    def authorize(
        self,
        *,
        tenant_id: str,
        roles: Sequence[str],
        permission: str,
        zedtoken: str | None = None,
    ) -> bool:
        """Authorize a tenant/role set. Reads may use 60s ZedToken cache; writes always fail closed."""
        if not tenant_id or not tenant_id.strip():
            raise RBACAuthorizationError("Missing tenant_id for RBAC authorization")
        role_set = frozenset(r.strip() for r in roles if r.strip())
        if not role_set:
            raise RBACAuthorizationError("Missing RBAC roles")

        is_read = permission == "comms:read"
        now = self._clock()
        if is_read and zedtoken:
            cache_key = (tenant_id, role_set, permission, zedtoken)
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if now < expires_at:
                    self.cache_hits += 1
                    if not allowed:
                        raise RBACAuthorizationError(
                            f"RBAC denied cached permission {permission!r} for tenant {tenant_id!r}"
                        )
                    return True
                self._read_cache.pop(cache_key, None)

        self.cache_misses += 1
        try:
            allowed = bool(self._policy_evaluator(tenant_id, role_set, permission))
        except Exception as exc:
            raise RBACAuthorizationError(
                f"RBAC policy evaluator unavailable (fail-closed): {exc}"
            ) from exc

        if is_read and zedtoken:
            cache_key = (tenant_id, role_set, permission, zedtoken)
            self._read_cache[cache_key] = (allowed, now + self._ttl)

        if not allowed:
            raise RBACAuthorizationError(
                f"RBAC denied permission {permission!r} for tenant {tenant_id!r}"
            )
        return True


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 fails / 30s) & Relay Transport Protocol
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Deterministic circuit breaker (default: 5 failures / 30s recovery window)."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
        recovery_timeout_seconds: float = DEFAULT_CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._state = "closed"
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if (
            self._state == "open"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout
        ):
            return "half_open"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        if current == "closed":
            return True
        if current == "half_open":
            self._state = "half_open"
            return True
        return False

    def record_success(self) -> None:
        self._failure_count = 0
        self._state = "closed"
        self._opened_at = None

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "half_open" or self._failure_count >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


class UpstreamRelayTransport(Protocol):
    """Protocol for outbound R25 relay HTTP transport."""

    async def send(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> UpstreamResponse: ...

    async def aclose(self) -> None: ...


class AiohttpRelayTransport:
    """Production aiohttp-backed upstream R25 relay transport."""

    def __init__(
        self,
        *,
        session: aiohttp.ClientSession | None = None,
        timeout_seconds: float = 0.4,
    ) -> None:
        self._external_session = session is not None
        self._session = session
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
            self._external_session = False
        return self._session

    async def send(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> UpstreamResponse:
        session = await self._get_session()
        async with session.post(url, json=payload, headers=headers) as resp:
            text = await resp.text()
            return UpstreamResponse(
                status=resp.status,
                body=text,
                headers=tuple(resp.headers.items()),
            )

    async def aclose(self) -> None:
        if not self._external_session and self._session is not None and not self._session.closed:
            await self._session.close()


# ---------------------------------------------------------------------------
# OWN-18 CloudEvent Schema Loader & Pure-Stdlib Validator
# ---------------------------------------------------------------------------


def load_cloudevent_schema(schema_path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    """Load the OWN-18 CloudEvent JSON schema from disk."""
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _validate_value_against_prop(key: str, value: Any, prop_schema: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    expected_type = prop_schema.get("type")
    if isinstance(expected_type, list):
        type_ok = False
        for t in expected_type:
            if t == "null" and value is None:
                type_ok = True
            elif t == "string" and isinstance(value, str):
                type_ok = True
            elif t == "boolean" and isinstance(value, bool):
                type_ok = True
            elif t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
                type_ok = True
            elif t == "object" and isinstance(value, dict):
                type_ok = True
        if not type_ok:
            errors.append(f"Field '{key}' type mismatch; expected one of {expected_type}")
            return errors
    elif expected_type == "string":
        if not isinstance(value, str):
            errors.append(f"Field '{key}' must be a string")
            return errors
    elif expected_type == "boolean":
        if not isinstance(value, bool):
            errors.append(f"Field '{key}' must be a boolean")
            return errors
    elif expected_type == "number":
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            errors.append(f"Field '{key}' must be a number")
            return errors
    elif expected_type == "object":
        if not isinstance(value, dict):
            errors.append(f"Field '{key}' must be an object")
            return errors

    if "const" in prop_schema and value != prop_schema["const"]:
        errors.append(f"Field '{key}' must equal {prop_schema['const']!r}, got {value!r}")
    if "enum" in prop_schema and value not in prop_schema["enum"]:
        errors.append(f"Field '{key}' must be in {prop_schema['enum']!r}, got {value!r}")
    if isinstance(value, str):
        min_len = prop_schema.get("minLength")
        if isinstance(min_len, int) and len(value) < min_len:
            errors.append(f"Field '{key}' length must be >= {min_len}")
        pattern = prop_schema.get("pattern")
        if isinstance(pattern, str) and not re.match(pattern, value):
            errors.append(f"Field '{key}' does not match pattern {pattern!r}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = prop_schema.get("minimum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append(f"Field '{key}' must be >= {minimum}")
    return errors


def validate_cloudevent_schema(
    event: Mapping[str, Any],
    schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate a CloudEvent dict against the OWN-18 JSON schema; returns list of errors."""
    resolved_schema = schema if schema is not None else load_cloudevent_schema()
    errors: list[str] = []

    if not isinstance(event, Mapping):
        return ["CloudEvent must be a JSON object"]

    req_root = resolved_schema.get("required", [])
    props_root = resolved_schema.get("properties", {})
    for field_name in req_root:
        if field_name not in event:
            errors.append(f"Missing required root field '{field_name}'")

    if resolved_schema.get("additionalProperties") is False:
        for field_name in event:
            if field_name not in props_root:
                errors.append(f"Unexpected root field '{field_name}'")

    for field_name, prop_schema in props_root.items():
        if field_name not in event:
            continue
        if field_name == "data":
            data_val = event["data"]
            if not isinstance(data_val, Mapping):
                errors.append("Field 'data' must be an object")
                continue
            data_props = prop_schema.get("properties", {})
            for d_req in prop_schema.get("required", []):
                if d_req not in data_val:
                    errors.append(f"Missing required data field '{d_req}'")
            if prop_schema.get("additionalProperties") is False:
                for d_key in data_val:
                    if d_key not in data_props:
                        errors.append(f"Unexpected data field '{d_key}'")
            for d_key, d_schema in data_props.items():
                if d_key in data_val:
                    errors.extend(_validate_value_against_prop(f"data.{d_key}", data_val[d_key], d_schema))
        else:
            errors.extend(_validate_value_against_prop(field_name, event[field_name], prop_schema))

    return errors


# ---------------------------------------------------------------------------
# SQLite Delivery Log & Durable Local Mail-Spool Store
# ---------------------------------------------------------------------------


def _compute_audit_checksum(
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    canonical = json.dumps(
        {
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


class DeliveryLogStore:
    """SQLite store for supervideodownloader_comms_delivery_log_f26."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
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
        self._conn.commit()

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> DeliveryLogRecord | None:
        cur = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id_for_tenant(self, tenant_id: str, delivery_id: str) -> DeliveryLogRecord | None:
        cur = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE id = ? AND tenant_id = ?
            """,
            (delivery_id, tenant_id),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_spooled_for_tenant(self, tenant_id: str) -> tuple[DeliveryLogRecord, ...]:
        cur = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ? AND status = 'spooled_fallback'
            ORDER BY created_at ASC
            """,
            (tenant_id,),
        )
        return tuple(self._row_to_record(r) for r in cur.fetchall())

    def insert_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
    ) -> DeliveryLogRecord:
        now_iso = datetime.now(UTC).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        audit_checksum = _compute_audit_checksum(tenant_id, idempotency_key, status, payload_json)
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE_NAME} (
                id, tenant_id, idempotency_key, status,
                payload_json, audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
        return DeliveryLogRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> DeliveryLogRecord:
        return DeliveryLogRecord(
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

    def __enter__(self) -> DeliveryLogStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Main Thin-Adapter Service
# ---------------------------------------------------------------------------


def _request_fingerprint(data: Mapping[str, Any]) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class R25BrandedEmailEdgeService:
    """Thin-adapter service for R13-F26 R25 Branded Email Edge & Inbound Reply Pipe."""

    def __init__(
        self,
        *,
        config: R25AdapterConfig | None = None,
        store: DeliveryLogStore | None = None,
        transport: UpstreamRelayTransport | None = None,
        rbac: RBACAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel: OTelRingBufferEmitter | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        rng: random.Random | None = None,
        sleep_fn: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self._config = config or R25AdapterConfig()
        self._store = store or DeliveryLogStore(":memory:")
        self._owns_store = store is None
        self._transport = transport or AiohttpRelayTransport()
        self._rbac = rbac or RBACAuthorizer(
            zedtoken_ttl_seconds=self._config.zedtoken_ttl_seconds
        )
        self._breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=self._config.circuit_breaker_threshold,
            recovery_timeout_seconds=self._config.circuit_breaker_recovery_seconds,
        )
        self._otel = otel or OTelRingBufferEmitter(
            max_events=self._config.otel_ring_buffer_size,
            enabled=self._config.feature_flags.otel_tracing_enabled,
        )
        self._dns_resolver = dns_resolver
        self._rng = rng or random.Random()
        self._sleep = sleep_fn

    @property
    def config(self) -> R25AdapterConfig:
        return self._config

    @property
    def store(self) -> DeliveryLogStore:
        return self._store

    @property
    def rbac(self) -> RBACAuthorizer:
        return self._rbac

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._breaker

    @property
    def otel(self) -> OTelRingBufferEmitter:
        return self._otel

    def _build_cloudevent(
        self,
        *,
        delivery_id: str,
        tenant_id: str,
        correlation_id: str,
        direction: str,
        status: str,
        domain: str,
        selector: str,
        mta_sts_mode: str,
        dkim_signature: str,
        message_id: str,
        thread_id: str | None,
        audit_checksum: str,
        degraded_fallback_used: bool,
        enqueue_latency_ms: float,
    ) -> dict[str, Any]:
        return {
            "specversion": "1.0",
            "type": CLOUDEVENT_TYPE,
            "source": ENDPOINT_PATH,
            "id": delivery_id,
            "time": datetime.now(UTC).isoformat(),
            "datacontenttype": "application/json",
            "subject": f"{direction}:{delivery_id}",
            "tenant_id": tenant_id,
            "correlation_id": correlation_id,
            "contract": CONTRACT_NAME,
            "owner": OWNER_ID,
            "ownership_group": OWNERSHIP_GROUP,
            "feature_id": FEATURE_ID,
            "data": {
                "delivery_id": delivery_id,
                "direction": direction,
                "status": status,
                "domain": domain,
                "selector": selector,
                "mta_sts_mode": mta_sts_mode,
                "dkim_signature": dkim_signature,
                "message_id": message_id,
                "thread_id": thread_id,
                "audit_checksum": audit_checksum,
                "degraded_fallback_used": degraded_fallback_used,
                "enqueue_latency_ms": round(max(0.0, enqueue_latency_ms), 3),
            },
        }

    async def dispatch_outbound(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        roles: Sequence[str],
        request: OutboundEmailRequest,
        correlation_id: str | None = None,
    ) -> DispatchResult:
        """Canonicalize, DKIM-sign, enforce MTA-STS & SSRF, and dispatch outbound email."""
        started = time.perf_counter()
        corr_id = correlation_id or uuid.uuid4().hex

        if not idempotency_key or not idempotency_key.strip():
            raise ValueError("Idempotency-Key must be non-empty")

        # [SES-1] Fail-closed RBAC write check
        self._rbac.authorize(tenant_id=tenant_id, roles=roles, permission="comms:write")

        # [SES-1] Idempotency deduplication (201/200/409)
        fingerprint = _request_fingerprint(
            {
                "direction": "outbound",
                "from_addr": request.from_addr,
                "to_addr": request.to_addr,
                "subject": request.subject,
                "body": request.body,
                "thread_id": request.thread_id,
                "mta_sts_mode": request.mta_sts_mode,
                "upstream_relay_url": request.upstream_relay_url
                or self._config.default_upstream_relay_url,
            }
        )
        existing = self._store.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            existing_payload = json.loads(existing.payload_json)
            if existing_payload.get("request_fingerprint") != fingerprint:
                raise IdempotencyConflictError(
                    f"Idempotency-Key {idempotency_key!r} already used with a different payload"
                )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._otel.emit(
                "r25.outbound.idempotent_replay",
                duration_ms=elapsed_ms,
                status="OK",
                attributes={
                    "tenant_id": tenant_id,
                    "delivery_id": existing.id,
                    "recipient": request.to_addr,
                    "correlation_id": corr_id,
                },
                trace_id=corr_id,
            )
            return DispatchResult(
                record=existing,
                http_status=200,
                cloudevent=existing_payload["cloudevent"],
                degraded_fallback_used=bool(existing_payload.get("degraded_fallback_used", False)),
                enqueue_latency_ms=elapsed_ms,
                error_envelope=(
                    ProviderErrorEnvelope(**existing_payload["error_envelope"])
                    if existing_payload.get("error_envelope")
                    else None
                ),
            )

        # MTA-STS TLS-strict enforcement
        effective_mta_sts = enforce_mta_sts_policy(
            self._config.mta_sts_policy,
            request.mta_sts_mode if self._config.feature_flags.mta_sts_strict_enabled else None,
        )

        # [SES-1] SSRF validation on upstream R25 relay URL
        relay_url = validate_relay_url_ssrf(
            request.upstream_relay_url or self._config.default_upstream_relay_url,
            allowed_hosts=self._config.allowed_relay_hosts,
            resolver=self._dns_resolver,
        )

        # Optional signed Reply-To token for thread continuity
        reply_to_addr: str | None = None
        if request.thread_id:
            reply_to_addr = generate_reply_to_token(
                tenant_id=tenant_id,
                thread_id=request.thread_id,
                domain=request.reply_to_domain or self._config.reply_domain,
                secret=self._config.reply_token_secret,
            )

        # RFC-5322 canonicalization + CRLF header injection guard
        headers = canonicalize_rfc5322_headers(
            from_addr=request.from_addr,
            to_addr=request.to_addr,
            subject=request.subject,
            date=request.date,
            message_id=request.message_id,
            reply_to=reply_to_addr,
            domain=self._config.dkim_domain,
        )

        # Deterministic DKIM-Signature generation
        canonical_email = compute_dkim_signature(
            headers,
            request.body,
            domain=self._config.dkim_domain,
            selector=self._config.dkim_selector,
            secret=self._config.dkim_secret,
            mta_sts_mode=effective_mta_sts,
        )

        # [SES-2] Upstream dispatch with circuit breaker + 3 jittered retries on 429/5xx
        delivery_id = f"dlv_{uuid.uuid4().hex}"
        upstream_payload = {
            "delivery_id": delivery_id,
            "tenant_id": tenant_id,
            "mta_sts_mode": effective_mta_sts,
            "headers": [[k, v] for k, v in canonical_email.headers],
            "dkim_signature": canonical_email.dkim_signature,
            "body_canonical": canonical_email.body_canonical,
        }
        upstream_headers = {
            "X-Tenant-ID": tenant_id,
            "X-Correlation-ID": corr_id,
            "Idempotency-Key": idempotency_key,
            "X-MTA-STS-Mode": effective_mta_sts,
            "DKIM-Signature": canonical_email.dkim_signature,
        }

        dispatched, failure_details = await self._send_with_resilience(
            relay_url=relay_url,
            payload=upstream_payload,
            headers=upstream_headers,
        )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        error_envelope: ProviderErrorEnvelope | None = None
        degraded_fallback_used = False

        if dispatched:
            status = "dispatched"
        else:
            degraded_fallback_used = self._config.feature_flags.local_spool_fallback_enabled
            error_envelope = ProviderErrorEnvelope(
                code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                retryable=True,
                degraded_fallback_used=degraded_fallback_used,
                correlation_id=corr_id,
                details=failure_details,
            )
            if not degraded_fallback_used:
                self._otel.emit(
                    "r25.outbound.provider_unavailable",
                    duration_ms=elapsed_ms,
                    status="ERROR",
                    attributes={
                        "tenant_id": tenant_id,
                        "recipient": request.to_addr,
                        "error_code": ERROR_CODE_PROVIDER_UNAVAILABLE,
                        "correlation_id": corr_id,
                    },
                    trace_id=corr_id,
                )
                raise UpstreamProviderUnavailableError(error_envelope)
            status = "spooled_fallback"

        # Precompute placeholder checksum then build final persisted record & CloudEvent
        prelim_payload: dict[str, Any] = {
            "direction": "outbound",
            "request_fingerprint": fingerprint,
            "correlation_id": corr_id,
            "mta_sts_mode": effective_mta_sts,
            "dkim_signature": canonical_email.dkim_signature,
            "message_id": canonical_email.message_id,
            "thread_id": request.thread_id,
            "reply_to": reply_to_addr,
            "headers": [[k, v] for k, v in canonical_email.headers],
            "degraded_fallback_used": degraded_fallback_used,
            "error_envelope": error_envelope.to_dict() if error_envelope else None,
        }
        # Compute deterministic audit checksum over the core payload, then attach CloudEvent
        prelim_json = json.dumps(prelim_payload, sort_keys=True, separators=(",", ":"))
        prelim_checksum = _compute_audit_checksum(tenant_id, idempotency_key, status, prelim_json)

        cloudevent = self._build_cloudevent(
            delivery_id=delivery_id,
            tenant_id=tenant_id,
            correlation_id=corr_id,
            direction="outbound",
            status=status,
            domain=canonical_email.domain,
            selector=canonical_email.selector,
            mta_sts_mode=effective_mta_sts,
            dkim_signature=canonical_email.dkim_signature,
            message_id=canonical_email.message_id,
            thread_id=request.thread_id,
            audit_checksum=prelim_checksum,
            degraded_fallback_used=degraded_fallback_used,
            enqueue_latency_ms=elapsed_ms,
        )
        prelim_payload["cloudevent"] = cloudevent

        record = self._store.insert_record(
            record_id=delivery_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=prelim_payload,
        )

        # Ensure CloudEvent audit_checksum matches stored record checksum
        cloudevent["data"]["audit_checksum"] = record.audit_checksum

        self._otel.emit(
            "r25.outbound.dispatch" if dispatched else "r25.outbound.spooled_fallback",
            duration_ms=elapsed_ms,
            status="OK" if dispatched else "DEGRADED",
            attributes={
                "tenant_id": tenant_id,
                "delivery_id": delivery_id,
                "recipient": request.to_addr,
                "from": request.from_addr,
                "mta_sts_mode": effective_mta_sts,
                "degraded_fallback_used": str(degraded_fallback_used).lower(),
                "correlation_id": corr_id,
            },
            trace_id=corr_id,
        )

        return DispatchResult(
            record=record,
            http_status=201,
            cloudevent=cloudevent,
            degraded_fallback_used=degraded_fallback_used,
            enqueue_latency_ms=elapsed_ms,
            error_envelope=error_envelope,
        )

    async def _send_with_resilience(
        self,
        *,
        relay_url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> tuple[bool, dict[str, Any]]:
        if not self._breaker.allow_request():
            return False, {
                "reason": "circuit_breaker_open",
                "circuit_state": self._breaker.state,
                "attempts": 0,
            }

        attempts = 0
        last_error = "unknown"
        last_status: int | None = None
        max_attempts = 1 + max(0, self._config.max_retries)

        for attempt in range(max_attempts):
            attempts = attempt + 1
            try:
                resp = await self._transport.send(relay_url, payload, headers)
                last_status = resp.status
                if 200 <= resp.status < 300:
                    self._breaker.record_success()
                    return True, {}
                if resp.status in RETRYABLE_HTTP_STATUSES:
                    last_error = f"http_{resp.status}"
                    self._breaker.record_failure()
                else:
                    last_error = f"http_{resp.status}"
                    self._breaker.record_failure()
                    break
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                self._breaker.record_failure()

            if attempt < max_attempts - 1 and self._breaker.allow_request():
                base = self._config.retry_base_delay_seconds * (2**attempt)
                jitter = self._rng.uniform(0.0, self._config.retry_base_delay_seconds)
                await self._sleep(min(base + jitter, 0.08))
            elif not self._breaker.allow_request():
                break

        return False, {
            "reason": last_error,
            "last_status": last_status,
            "attempts": attempts,
            "circuit_state": self._breaker.state,
        }

    async def process_inbound_reply(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        roles: Sequence[str],
        request: InboundReplyRequest,
        correlation_id: str | None = None,
    ) -> DispatchResult:
        """Verify signed inbound Reply-To token & optional DKIM, persist and emit CloudEvent."""
        started = time.perf_counter()
        corr_id = correlation_id or uuid.uuid4().hex

        if not self._config.feature_flags.inbound_reply_pipe_enabled:
            raise R25EmailEdgeError("Inbound reply pipe is disabled by feature flag")
        if not idempotency_key or not idempotency_key.strip():
            raise ValueError("Idempotency-Key must be non-empty")

        # [SES-1] Fail-closed RBAC check for inbound webhook
        self._rbac.authorize(tenant_id=tenant_id, roles=roles, permission="comms:inbound")

        # Validate headers against CRLF injection
        headers = canonicalize_rfc5322_headers(
            from_addr=request.sender,
            to_addr=request.recipient,
            subject=request.subject,
            date=request.date,
            message_id=request.message_id,
            domain=self._config.reply_domain,
        )

        # Verify signed Reply-To token and tenant match
        parsed_token = verify_reply_to_token(
            request.recipient,
            secret=self._config.reply_token_secret,
            expected_tenant_id=tenant_id,
            expected_domain=self._config.reply_domain,
        )

        # Verify optional DKIM signature if supplied
        if request.dkim_signature is not None:
            if not verify_dkim_signature(
                headers,
                request.body,
                request.dkim_signature,
                secret=self._config.dkim_secret,
            ):
                raise DKIMVerificationError("Inbound DKIM-Signature verification failed")

        # [SES-1] Idempotency deduplication (201/200/409)
        fingerprint = _request_fingerprint(
            {
                "direction": "inbound",
                "recipient": request.recipient,
                "sender": request.sender,
                "subject": request.subject,
                "body": request.body,
                "message_id": request.message_id,
                "in_reply_to": request.in_reply_to,
            }
        )
        existing = self._store.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            existing_payload = json.loads(existing.payload_json)
            if existing_payload.get("request_fingerprint") != fingerprint:
                raise IdempotencyConflictError(
                    f"Idempotency-Key {idempotency_key!r} already used with a different inbound payload"
                )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return DispatchResult(
                record=existing,
                http_status=200,
                cloudevent=existing_payload["cloudevent"],
                degraded_fallback_used=False,
                enqueue_latency_ms=elapsed_ms,
            )

        delivery_id = f"inb_{uuid.uuid4().hex}"
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        status = "inbound_verified"

        payload: dict[str, Any] = {
            "direction": "inbound",
            "request_fingerprint": fingerprint,
            "correlation_id": corr_id,
            "thread_id": parsed_token.thread_id,
            "recipient": parsed_token.raw_address,
            "sender": request.sender,
            "subject": request.subject,
            "message_id": request.message_id,
            "in_reply_to": request.in_reply_to,
            "dkim_signature": request.dkim_signature or "",
            "degraded_fallback_used": False,
        }
        prelim_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        prelim_checksum = _compute_audit_checksum(tenant_id, idempotency_key, status, prelim_json)

        cloudevent = self._build_cloudevent(
            delivery_id=delivery_id,
            tenant_id=tenant_id,
            correlation_id=corr_id,
            direction="inbound",
            status=status,
            domain=parsed_token.domain,
            selector=self._config.dkim_selector,
            mta_sts_mode=self._config.mta_sts_policy.mode,
            dkim_signature=request.dkim_signature or "",
            message_id=request.message_id,
            thread_id=parsed_token.thread_id,
            audit_checksum=prelim_checksum,
            degraded_fallback_used=False,
            enqueue_latency_ms=elapsed_ms,
        )
        payload["cloudevent"] = cloudevent

        record = self._store.insert_record(
            record_id=delivery_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=payload,
        )
        cloudevent["data"]["audit_checksum"] = record.audit_checksum

        self._otel.emit(
            "r25.inbound.reply_verified",
            duration_ms=elapsed_ms,
            status="OK",
            attributes={
                "tenant_id": tenant_id,
                "delivery_id": delivery_id,
                "thread_id": parsed_token.thread_id,
                "sender": request.sender,
                "recipient": parsed_token.raw_address,
                "correlation_id": corr_id,
            },
            trace_id=corr_id,
        )

        return DispatchResult(
            record=record,
            http_status=201,
            cloudevent=cloudevent,
            degraded_fallback_used=False,
            enqueue_latency_ms=elapsed_ms,
        )

    def get_delivery(
        self,
        *,
        tenant_id: str,
        delivery_id: str,
        roles: Sequence[str],
        zedtoken: str | None = None,
    ) -> DeliveryLogRecord:
        """Fetch a delivery record with tenant isolation (cross-tenant IDOR -> 404)."""
        self._rbac.authorize(
            tenant_id=tenant_id,
            roles=roles,
            permission="comms:read",
            zedtoken=zedtoken,
        )
        record = self._store.get_by_id_for_tenant(tenant_id, delivery_id)
        if record is None:
            raise TenantNotFoundError(f"Delivery {delivery_id!r} not found")
        return record

    async def aclose(self) -> None:
        """Close owned SQLite store and upstream aiohttp transport cleanly."""
        await self._transport.aclose()
        if self._owns_store:
            self._store.close()


SERVICE_APP_KEY: web.AppKey[R25BrandedEmailEdgeService] = web.AppKey(
    "r25_branded_email_edge_service",
    R25BrandedEmailEdgeService,
)


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Progress Streaming Endpoints
# ---------------------------------------------------------------------------


def _extract_tenant_and_roles(request: web.Request) -> tuple[str, tuple[str, ...], str | None, str]:
    tenant_id = request.headers.get("X-Tenant-ID", "").strip()
    if not tenant_id:
        raise web.HTTPBadRequest(
            text=json.dumps({"error": "Missing required header X-Tenant-ID"}),
            content_type="application/json",
        )
    raw_roles = request.headers.get("X-RBAC-Roles", "")
    roles = tuple(r.strip() for r in raw_roles.split(",") if r.strip())
    zedtoken = request.headers.get("X-Zed-Token")
    correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
    return tenant_id, roles, zedtoken, correlation_id


async def _handle_outbound_dispatch(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    tenant_id, roles, _, correlation_id = _extract_tenant_and_roles(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key:
        return web.json_response(
            {"error": "Missing required header Idempotency-Key"},
            status=400,
        )

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)
    if not isinstance(body, dict):
        return web.json_response({"error": "Request body must be a JSON object"}, status=400)

    required_fields = ("from_addr", "to_addr", "subject", "body")
    missing = [f for f in required_fields if f not in body]
    if missing:
        return web.json_response(
            {"error": f"Missing required fields: {', '.join(missing)}"},
            status=400,
        )

    outbound_req = OutboundEmailRequest(
        from_addr=str(body["from_addr"]),
        to_addr=str(body["to_addr"]),
        subject=str(body["subject"]),
        body=str(body["body"]),
        date=body.get("date"),
        message_id=body.get("message_id"),
        thread_id=body.get("thread_id"),
        reply_to_domain=body.get("reply_to_domain"),
        mta_sts_mode=str(body.get("mta_sts_mode", service.config.mta_sts_policy.mode)),
        upstream_relay_url=body.get("upstream_relay_url"),
    )

    try:
        result = await service.dispatch_outbound(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            roles=roles,
            request=outbound_req,
            correlation_id=correlation_id,
        )
    except RBACAuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    except (CRLFHeaderInjectionError, MTASTSPolicyError, SSRFValidationError, ValueError) as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except UpstreamProviderUnavailableError as exc:
        return web.json_response(exc.envelope.to_dict(), status=503)

    response_body: dict[str, Any] = {
        "delivery_id": result.record.id,
        "tenant_id": result.record.tenant_id,
        "status": result.record.status,
        "audit_checksum": result.record.audit_checksum,
        "degraded_fallback_used": result.degraded_fallback_used,
        "enqueue_latency_ms": round(result.enqueue_latency_ms, 3),
        "cloudevent": result.cloudevent,
    }
    if result.error_envelope is not None:
        response_body["error"] = result.error_envelope.to_dict()

    return web.json_response(
        response_body,
        status=result.http_status,
        headers={"X-Correlation-ID": correlation_id},
    )


async def _handle_inbound_reply(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    tenant_id, roles, _, correlation_id = _extract_tenant_and_roles(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key:
        return web.json_response(
            {"error": "Missing required header Idempotency-Key"},
            status=400,
        )

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)
    if not isinstance(body, dict):
        return web.json_response({"error": "Request body must be a JSON object"}, status=400)

    required_fields = ("recipient", "sender", "subject", "body", "message_id")
    missing = [f for f in required_fields if f not in body]
    if missing:
        return web.json_response(
            {"error": f"Missing required fields: {', '.join(missing)}"},
            status=400,
        )

    inbound_req = InboundReplyRequest(
        recipient=str(body["recipient"]),
        sender=str(body["sender"]),
        subject=str(body["subject"]),
        body=str(body["body"]),
        message_id=str(body["message_id"]),
        dkim_signature=body.get("dkim_signature"),
        in_reply_to=body.get("in_reply_to"),
        date=body.get("date"),
    )

    try:
        result = await service.process_inbound_reply(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            roles=roles,
            request=inbound_req,
            correlation_id=correlation_id,
        )
    except RBACAuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    except (
        CRLFHeaderInjectionError,
        ReplyTokenVerificationError,
        DKIMVerificationError,
        ValueError,
    ) as exc:
        return web.json_response({"error": str(exc)}, status=400)

    return web.json_response(
        {
            "delivery_id": result.record.id,
            "tenant_id": result.record.tenant_id,
            "status": result.record.status,
            "audit_checksum": result.record.audit_checksum,
            "cloudevent": result.cloudevent,
        },
        status=result.http_status,
        headers={"X-Correlation-ID": correlation_id},
    )


async def _handle_get_delivery(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    tenant_id, roles, zedtoken, correlation_id = _extract_tenant_and_roles(request)
    delivery_id = request.match_info["delivery_id"]

    try:
        record = service.get_delivery(
            tenant_id=tenant_id,
            delivery_id=delivery_id,
            roles=roles,
            zedtoken=zedtoken,
        )
    except RBACAuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except TenantNotFoundError as exc:
        return web.json_response({"error": str(exc)}, status=404)

    return web.json_response(
        record.to_dict(),
        status=200,
        headers={"X-Correlation-ID": correlation_id},
    )


async def _handle_sse_events(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    tenant_id, roles, zedtoken, correlation_id = _extract_tenant_and_roles(request)
    delivery_id = request.match_info["delivery_id"]

    try:
        record = service.get_delivery(
            tenant_id=tenant_id,
            delivery_id=delivery_id,
            roles=roles,
            zedtoken=zedtoken,
        )
    except RBACAuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except TenantNotFoundError as exc:
        return web.json_response({"error": str(exc)}, status=404)

    if not service.config.feature_flags.sse_streaming_enabled:
        return web.json_response({"error": "SSE streaming disabled"}, status=503)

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

    payload = json.loads(record.payload_json)
    progress_frame = {
        "delivery_id": record.id,
        "tenant_id": record.tenant_id,
        "status": record.status,
        "audit_checksum": record.audit_checksum,
        "degraded_fallback_used": bool(payload.get("degraded_fallback_used", False)),
    }
    await response.write(f"event: progress\ndata: {json.dumps(progress_frame)}\n\n".encode("utf-8"))

    cloudevent = payload.get("cloudevent")
    if cloudevent is not None:
        await response.write(
            f"event: cloudevent\ndata: {json.dumps(cloudevent)}\n\n".encode("utf-8")
        )

    await response.write_eof()
    return response


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "adapter_kind": ADAPTER_KIND,
            "owner": OWNER_ID,
            "ownership_group": OWNERSHIP_GROUP,
            "contract": CONTRACT_NAME,
            "circuit_state": service.circuit_breaker.state,
            "otel_buffered_events": len(service.otel.snapshot()),
        },
        status=200,
    )


def register_r25_email_edge_routes(
    app: web.Application,
    service: R25BrandedEmailEdgeService,
) -> None:
    """Mount R13-F26 REST + SSE routes on an existing aiohttp Application using web.AppKey."""
    app[SERVICE_APP_KEY] = service
    app.router.add_post(ENDPOINT_PATH, _handle_outbound_dispatch)
    app.router.add_post(f"{ENDPOINT_PATH}/inbound", _handle_inbound_reply)
    app.router.add_get(f"{ENDPOINT_PATH}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_PATH}/{{delivery_id}}", _handle_get_delivery)
    app.router.add_get(f"{ENDPOINT_PATH}/{{delivery_id}}/events", _handle_sse_events)

    async def _on_cleanup(application: web.Application) -> None:
        await application[SERVICE_APP_KEY].aclose()

    app.on_cleanup.append(_on_cleanup)


def create_r25_email_edge_app(
    service: R25BrandedEmailEdgeService | None = None,
) -> web.Application:
    """Create a standalone aiohttp Application wired with R13-F26 routes."""
    app = web.Application()
    register_r25_email_edge_routes(app, service or R25BrandedEmailEdgeService())
    return app
