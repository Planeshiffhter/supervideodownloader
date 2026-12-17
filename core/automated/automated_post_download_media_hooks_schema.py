"""Schema, validation, SSRF guard, CloudEvents 1.0 envelope, and audit hashing for R13-F07."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from app.checksum import COMMON_ALGORITHMS

CANONICAL_OWNER = "R13"
CONTRACT_OWNER = "OWN-18"
CONTRACTS: tuple[str, str] = ("contracts.download.rpc.v1", "contracts.email.extract.v1")
FROZEN_QUARTER = "Q2-27"
LEGAL_ENTITY_PARTITION = "P8"

ENDPOINT_PATH = "/api/v2/supervideodownloader/automated-post-download-media-hooks"
CLOUDEVENT_TYPE = "com.aether.r13.automated_post_download_media_hooks.v1"
CLOUDEVENT_SPECVERSION = "1.0"
CLOUDEVENT_DATASCHEMA = (
    "https://schemas.aether.internal/own-18/"
    "com.aether.r13.automated_post_download_media_hooks.v1.schema.json"
)
SCHEMA_VERSION = "1.0"
PROVIDER_UNAVAILABLE_CODE = "OWN18_PROVIDER_UNAVAILABLE"
GENESIS_CHECKSUM = "0" * 64

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_ALIBABA_METADATA_IP = ipaddress.ip_address("100.100.100.200")
_ORACLE_METADATA_IP = ipaddress.ip_address("192.0.0.192")
_AWS_IPV6_METADATA = ipaddress.ip_address("fd00:ec2::254")
_OCTAL_OR_HEX_PART = re.compile(r"^(0x[0-9a-fA-F]+|0[0-7]+)$")
_SIGNATURE_RE = re.compile(r"^sha256=[0-9a-f]{64}$")


class HookAction(StrEnum):
    """Allowlisted automated post-download media hook actions."""

    TRANSCODE_TRIGGER = "transcode_trigger"
    METADATA_TAGGER = "metadata_tagger"
    WEBHOOK_NOTIFY = "webhook_notify"
    CHECKSUM_VERIFY = "checksum_verify"


ALLOWED_HOOK_ACTIONS: frozenset[str] = frozenset(action.value for action in HookAction)


class HookStatus(StrEnum):
    """Lifecycle states for a post-download media hook execution."""

    SCHEDULED = "scheduled"
    QUEUED = "queued"
    DISPATCHING = "dispatching"
    DELIVERED = "delivered"
    DEGRADED_DLQ = "degraded_dlq"
    FAILED = "failed"


class DeliveryStatus(StrEnum):
    """Lifecycle states for durable delivery queue rows."""

    PENDING = "pending"
    RETRYING = "retrying"
    DELIVERED = "delivered"
    DEAD_LETTER = "dead_letter"


class MediaHookError(Exception):
    """Base structured domain exception for R13-F07."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int = 400,
        code: str = "OWN18_INVALID_REQUEST",
        retryable: bool = False,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.http_status = http_status
        self.code = code
        self.retryable = retryable
        self.details: dict[str, Any] = dict(details) if details else {}


class SchemaValidationError(MediaHookError):
    """Raised when request payload violates versioned schema rules."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=400,
            code="OWN18_SCHEMA_VALIDATION_FAILED",
            retryable=False,
            details=details,
        )


class SSRFBlockedError(MediaHookError):
    """Raised when a webhook target URL violates SSRF safety rules."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=400,
            code="OWN18_SSRF_TARGET_BLOCKED",
            retryable=False,
            details=details,
        )


class IdempotencyConflictError(MediaHookError):
    """Raised when the same (tenant_id, idempotency_key) is reused with a different payload."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=409,
            code="OWN18_IDEMPOTENCY_CONFLICT",
            retryable=False,
            details=details,
        )


class TenantNotFoundError(MediaHookError):
    """Raised when a resource does not exist for the requesting tenant (404 IDOR defense)."""

    def __init__(self, message: str = "Hook resource not found", *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=404,
            code="OWN18_NOT_FOUND",
            retryable=False,
            details=details,
        )


class AuthorizationError(MediaHookError):
    """Raised when local RBAC/ReBAC denies access (fail-closed writes / unauthorized reads)."""

    def __init__(self, message: str = "Access denied", *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=403,
            code="OWN18_FORBIDDEN",
            retryable=False,
            details=details,
        )


class AuditTamperError(MediaHookError):
    """Raised when SHA-256 audit checksum verification detects tampering."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=409,
            code="OWN18_AUDIT_CHECKSUM_MISMATCH",
            retryable=False,
            details=details,
        )


class PoolDegradedError(MediaHookError):
    """Raised when an internal Ghost Downloader 3 media pool is degraded or unavailable."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=503,
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            details=details,
        )


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """FR03 / SES-2 structured error envelope for degraded or failed deliveries."""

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
class HookExecutionRequest:
    """Validated request to trigger or schedule a post-download media hook."""

    schema_version: str
    tenant_id: str
    idempotency_key: str
    download_id: str
    action: HookAction
    media_path: str
    target_url: str | None
    parameters: dict[str, Any]
    correlation_id: str
    scheduled_for: str | None = None

    def canonical_payload_dict(self) -> dict[str, Any]:
        """Return deterministic payload dictionary used for idempotency conflict comparison."""
        return {
            "schema_version": self.schema_version,
            "download_id": self.download_id,
            "action": self.action.value,
            "media_path": self.media_path,
            "target_url": self.target_url,
            "parameters": self.parameters,
            "scheduled_for": self.scheduled_for,
        }

    def canonical_payload_json(self) -> str:
        """Return canonical JSON representation of the request payload."""
        return canonical_json(self.canonical_payload_dict())


@dataclass(frozen=True, slots=True)
class HookStateRecord:
    """Row representation of `supervideodownloader_core_f07_state_f07`."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: HookStatus
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "payload": json.loads(self.payload_json),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class DeliveryQueueRecord:
    """Row representation of `supervideodownloader_core_f07_deliveries`."""

    delivery_id: str
    hook_id: str
    tenant_id: str
    target_key: str
    target_url: str | None
    status: DeliveryStatus
    attempts: int
    max_retries: int
    next_attempt_at: str
    last_error_json: str | None
    envelope_json: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "delivery_id": self.delivery_id,
            "hook_id": self.hook_id,
            "tenant_id": self.tenant_id,
            "target_key": self.target_key,
            "target_url": self.target_url,
            "status": self.status.value,
            "attempts": self.attempts,
            "max_retries": self.max_retries,
            "next_attempt_at": self.next_attempt_at,
            "last_error": json.loads(self.last_error_json) if self.last_error_json else None,
            "envelope": json.loads(self.envelope_json),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class HookExecutionResult:
    """Result returned by hook execution or scheduling."""

    hook_id: str
    tenant_id: str
    idempotency_key: str
    status: HookStatus
    http_status: int
    idempotent_replay: bool
    audit_checksum: str
    degraded_fallback_used: bool
    correlation_id: str
    cloudevent: dict[str, Any]
    error: StructuredErrorEnvelope | None = None
    delivery_attempts: int = 0
    side_effect_result: dict[str, Any] | None = None
    dispatch_lag_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "hook_id": self.hook_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "http_status": self.http_status,
            "idempotent_replay": self.idempotent_replay,
            "audit_checksum": self.audit_checksum,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "delivery_attempts": self.delivery_attempts,
            "dispatch_lag_ms": round(self.dispatch_lag_ms, 3),
            "result": self.side_effect_result,
            "error": self.error.to_dict() if self.error is not None else None,
            "cloudevent": self.cloudevent,
        }


def utc_now_iso() -> str:
    """Return current UTC timestamp in RFC 3339 format."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, metadata, or non-global."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(ip.ipv4_mapped)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NETWORK or ip == _ALIBABA_METADATA_IP or ip == _ORACLE_METADATA_IP:
            return True
    elif ip == _AWS_IPV6_METADATA:
        return True
    return False


def _try_parse_obfuscated_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, integer, or octal/hex IPv4 representations to prevent SSRF bypasses."""
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        pass

    # Pure integer IPv4 (e.g. 2130706433 -> 127.0.0.1) or hex integer (0x7f000001)
    if hostname.isdigit():
        value = int(hostname, 10)
        if 0 <= value <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(value)
        return None
    if hostname.lower().startswith("0x"):
        try:
            value = int(hostname, 16)
            if 0 <= value <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(value)
        except ValueError:
            return None

    # Dotted quad with octal/hex octets (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = hostname.split(".")
    if len(parts) == 4 and any(_OCTAL_OR_HEX_PART.match(part) for part in parts):
        octets: list[int] = []
        try:
            for part in parts:
                if part.lower().startswith("0x"):
                    octet = int(part, 16)
                elif part.startswith("0") and len(part) > 1:
                    octet = int(part, 8)
                else:
                    octet = int(part, 10)
                if not 0 <= octet <= 255:
                    return None
                octets.append(octet)
            return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            return None
    return None


def validate_webhook_target_url(url: str) -> str:
    """Validate an outbound webhook target URL against SSRF rules."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("Webhook target_url must be a non-empty string")
    candidate = url.strip()
    if len(candidate) > 2048 or any(ord(ch) < 32 for ch in candidate):
        raise SSRFBlockedError("Webhook target_url contains invalid characters or exceeds max length")

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(
            f"Unsupported webhook URL scheme '{scheme}'; only http and https are allowed",
            details={"scheme": scheme},
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Webhook target_url must not contain embedded credentials")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("Webhook target_url must include a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(
            f"Webhook target hostname '{hostname}' is blocked by SSRF policy",
            details={"hostname": hostname},
        )

    parsed_ip = _try_parse_obfuscated_ip(hostname)
    if parsed_ip is not None:
        if _is_forbidden_ip(parsed_ip):
            raise SSRFBlockedError(
                f"Webhook target IP '{parsed_ip}' is blocked by SSRF policy",
                details={"ip": str(parsed_ip)},
            )
    return candidate


def extract_target_key(action: HookAction, target_url: str | None) -> str:
    """Compute circuit-breaker isolation key for a hook target or internal pool."""
    if target_url:
        parsed = urlparse(target_url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        return f"webhook:{scheme}://{host}:{port}"
    return f"pool:{action.value}"


def parse_and_validate_hook_request(
    raw: Mapping[str, Any],
    *,
    tenant_id: str,
    idempotency_key: str,
    correlation_id: str,
) -> HookExecutionRequest:
    """Validate raw request payload and headers into a frozen `HookExecutionRequest`."""
    if not isinstance(raw, Mapping):
        raise SchemaValidationError("Request body must be a JSON object")

    clean_tenant = tenant_id.strip() if isinstance(tenant_id, str) else ""
    if not clean_tenant or len(clean_tenant) > 128:
        raise SchemaValidationError("Header X-Tenant-Id must be a non-empty string (<= 128 chars)")

    clean_idem = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
    if not clean_idem or len(clean_idem) > 256:
        raise SchemaValidationError("Header Idempotency-Key must be a non-empty string (<= 256 chars)")

    clean_corr = correlation_id.strip() if isinstance(correlation_id, str) else ""
    if not clean_corr or len(clean_corr) > 128:
        raise SchemaValidationError("Correlation ID must be a non-empty string (<= 128 chars)")

    schema_version = raw.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported schema_version '{schema_version}'; expected '{SCHEMA_VERSION}'",
            details={"expected": SCHEMA_VERSION, "received": schema_version},
        )

    action_raw = raw.get("action")
    if not isinstance(action_raw, str) or action_raw not in ALLOWED_HOOK_ACTIONS:
        raise SchemaValidationError(
            f"Unsupported hook action '{action_raw}'",
            details={"allowed_actions": sorted(ALLOWED_HOOK_ACTIONS)},
        )
    action = HookAction(action_raw)

    download_id = raw.get("download_id")
    if not isinstance(download_id, str) or not download_id.strip() or len(download_id) > 256:
        raise SchemaValidationError("Field 'download_id' must be a non-empty string (<= 256 chars)")

    media_path = raw.get("media_path")
    if (
        not isinstance(media_path, str)
        or not media_path.strip()
        or len(media_path) > 2048
        or "\x00" in media_path
    ):
        raise SchemaValidationError("Field 'media_path' must be a valid non-empty path string")

    target_url_raw = raw.get("target_url")
    validated_target_url: str | None = None
    if target_url_raw is not None:
        if not isinstance(target_url_raw, str):
            raise SchemaValidationError("Field 'target_url' must be a string or null")
        validated_target_url = validate_webhook_target_url(target_url_raw)
    elif action is HookAction.WEBHOOK_NOTIFY:
        raise SchemaValidationError("Field 'target_url' is required for action 'webhook_notify'")

    parameters_raw = raw.get("parameters", {})
    if not isinstance(parameters_raw, Mapping):
        raise SchemaValidationError("Field 'parameters' must be a JSON object")
    parameters = dict(parameters_raw)

    if action is HookAction.CHECKSUM_VERIFY:
        algorithm = parameters.get("algorithm", "sha256")
        if not isinstance(algorithm, str) or algorithm.lower() not in COMMON_ALGORITHMS:
            raise SchemaValidationError(
                f"Unsupported checksum algorithm '{algorithm}'",
                details={"allowed_algorithms": list(COMMON_ALGORITHMS)},
            )
        parameters["algorithm"] = algorithm.lower()

    scheduled_for_raw = raw.get("scheduled_for")
    scheduled_for: str | None = None
    if scheduled_for_raw is not None:
        if not isinstance(scheduled_for_raw, str) or not scheduled_for_raw.strip():
            raise SchemaValidationError("Field 'scheduled_for' must be an ISO-8601 string or null")
        try:
            datetime.fromisoformat(scheduled_for_raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise SchemaValidationError("Field 'scheduled_for' must be a valid ISO-8601 timestamp") from exc
        scheduled_for = scheduled_for_raw.strip()

    return HookExecutionRequest(
        schema_version=SCHEMA_VERSION,
        tenant_id=clean_tenant,
        idempotency_key=clean_idem,
        download_id=download_id.strip(),
        action=action,
        media_path=media_path.strip(),
        target_url=validated_target_url,
        parameters=parameters,
        correlation_id=clean_corr,
        scheduled_for=scheduled_for,
    )


def compute_audit_checksum(
    prev_checksum: str,
    *,
    hook_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
    updated_at: str,
) -> str:
    """Compute tamper-evident SHA-256 checksum chained from the previous state checksum."""
    material = canonical_json(
        {
            "prev_checksum": prev_checksum,
            "hook_id": hook_id,
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "status": status,
            "payload_json": payload_json,
            "updated_at": updated_at,
        }
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def sign_cloudevent_hmac_sha256(envelope: Mapping[str, Any], secret: str | bytes) -> str:
    """Compute HMAC-SHA256 signature over a CloudEvents 1.0 envelope (excluding `signature`)."""
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest = hmac.new(key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_cloudevent_hmac_sha256(
    envelope: Mapping[str, Any],
    secret: str | bytes,
    signature: str | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature of a CloudEvents 1.0 envelope in constant time."""
    sig = signature if signature is not None else envelope.get("signature")
    if not isinstance(sig, str) or not _SIGNATURE_RE.match(sig):
        return False
    expected = sign_cloudevent_hmac_sha256(envelope, secret)
    return hmac.compare_digest(expected, sig)


def build_cloudevent_envelope(
    *,
    event_id: str,
    hook_id: str,
    tenant_id: str,
    idempotency_key: str,
    correlation_id: str,
    download_id: str,
    action: HookAction,
    status: HookStatus,
    media_path: str,
    target_url: str | None,
    attempt: int,
    audit_checksum: str,
    degraded_fallback_used: bool,
    parameters: Mapping[str, Any],
    result: Mapping[str, Any] | None,
    error: StructuredErrorEnvelope | None,
    created_at: str,
    updated_at: str,
    signing_secret: str | bytes | None = None,
) -> dict[str, Any]:
    """Build a CloudEvents 1.0 envelope conforming to OWN-18 schema."""
    envelope: dict[str, Any] = {
        "specversion": CLOUDEVENT_SPECVERSION,
        "id": event_id,
        "source": ENDPOINT_PATH,
        "type": CLOUDEVENT_TYPE,
        "subject": hook_id,
        "time": updated_at,
        "datacontenttype": "application/json",
        "dataschema": CLOUDEVENT_DATASCHEMA,
        "tenantid": tenant_id,
        "idempotencykey": idempotency_key,
        "correlationid": correlation_id,
        "data": {
            "schema_version": SCHEMA_VERSION,
            "hook_id": hook_id,
            "tenant_id": tenant_id,
            "download_id": download_id,
            "action": action.value,
            "status": status.value,
            "media_path": media_path,
            "target_url": target_url,
            "attempt": attempt,
            "audit_checksum": audit_checksum,
            "degraded_fallback_used": degraded_fallback_used,
            "parameters": dict(parameters),
            "result": dict(result) if result is not None else None,
            "error": error.to_dict() if error is not None else None,
            "created_at": created_at,
            "updated_at": updated_at,
        },
    }
    if signing_secret is not None:
        envelope["signature"] = sign_cloudevent_hmac_sha256(envelope, signing_secret)
    return envelope


def format_sse_event(
    event: str,
    data: Mapping[str, Any],
    *,
    event_id: str | None = None,
) -> str:
    """Format a Server-Sent Events (SSE) frame."""
    lines: list[str] = []
    if event_id:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append(f"data: {canonical_json(data)}")
    return "\n".join(lines) + "\n\n"
