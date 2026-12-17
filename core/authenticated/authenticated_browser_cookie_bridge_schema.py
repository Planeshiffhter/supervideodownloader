from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "1.0"
CANONICAL_OWNER = "R13"
OWNER_ID = "OWN-18"
FROZEN_CONTRACTS: tuple[str, ...] = (
    "contracts.download.rpc.v1",
    "contracts.email.extract.v1",
)
FROZEN_RELEASE = "Q2-27"
ENDPOINT_PATH = "/api/v2/supervideodownloader/authenticated-browser-cookie-bridge"
CLOUDEVENT_TYPE = "com.aether.r13.authenticated_browser_cookie_bridge.v1"
CLOUDEVENT_DATASCHEMA = (
    "https://contracts.aether.local/own-18/"
    "com.aether.r13.authenticated_browser_cookie_bridge.v1.schema.json"
)
SQLITE_TABLE = "supervideodownloader_core_f04_state_f04"
MAX_COOKIE_PAYLOAD_BYTES = 2 * 1024 * 1024
MAX_METADATA_ITEMS = 20

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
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
_BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
)
_COOKIE_HEADER_SECRET_RE = re.compile(
    r"(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n]+)"
)
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "cookie",
    "secret",
    "token",
    "password",
    "authorization",
    "raw_value",
)


class BridgeStatus(StrEnum):
    PENDING = "PENDING"
    VALIDATING = "VALIDATING"
    COMPLETED = "COMPLETED"
    DEGRADED_COMPLETED = "DEGRADED_COMPLETED"
    FAILED = "FAILED"


class CookieSourceFormat(StrEnum):
    AUTO = "auto"
    NETSCAPE = "netscape"
    JSON = "json"


class SameSitePolicy(StrEnum):
    STRICT = "Strict"
    LAX = "Lax"
    NONE = "None"
    UNSPECIFIED = "Unspecified"


class BridgeError(Exception):
    """Base domain error for R13-F04 Authenticated Browser Cookie Bridge."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        http_status: int = 400,
        retryable: bool = False,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status
        self.retryable = retryable
        self.details: dict[str, Any] = dict(details) if details else {}


class BridgeValidationError(BridgeError):
    def __init__(
        self,
        message: str,
        *,
        field: str | None = None,
        code: str = "VALIDATION_ERROR",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        merged = dict(details) if details else {}
        if field is not None:
            merged["field"] = field
        super().__init__(message, code=code, http_status=400, retryable=False, details=merged)
        self.field = field


class SSRFBlockedError(BridgeValidationError):
    def __init__(self, message: str, *, field: str, reason: str) -> None:
        super().__init__(
            message,
            field=field,
            code="SSRF_BLOCKED",
            details={"reason": reason},
        )


class AuthorizationError(BridgeError):
    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="FORBIDDEN",
            http_status=403,
            retryable=False,
            details=details,
        )


class BridgeNotFoundError(BridgeError):
    def __init__(self, message: str = "Cookie bridge resource not found") -> None:
        super().__init__(message, code="NOT_FOUND", http_status=404, retryable=False)


class IdempotencyConflictError(BridgeError):
    def __init__(self, message: str, *, idempotency_key: str) -> None:
        super().__init__(
            message,
            code="IDEMPOTENCY_CONFLICT",
            http_status=409,
            retryable=False,
            details={"idempotency_key": idempotency_key},
        )


class AuditTamperError(BridgeError):
    def __init__(self, message: str, *, bridge_id: str) -> None:
        super().__init__(
            message,
            code="AUDIT_TAMPER_DETECTED",
            http_status=500,
            retryable=False,
            details={"bridge_id": bridge_id},
        )


@dataclass(frozen=True, slots=True)
class SourceSpan:
    line_start: int
    line_end: int
    byte_start: int
    byte_end: int
    source_format: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_start": self.line_start,
            "line_end": self.line_end,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "source_format": self.source_format,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourceSpan:
        return cls(
            line_start=int(data["line_start"]),
            line_end=int(data["line_end"]),
            byte_start=int(data["byte_start"]),
            byte_end=int(data["byte_end"]),
            source_format=str(data["source_format"]),
        )


@dataclass(frozen=True, slots=True)
class RedactedCookieRecord:
    name: str
    domain: str
    path: str
    secure: bool
    http_only: bool
    same_site: SameSitePolicy
    expires_at: int | None
    is_expired: bool
    is_domain_match: bool
    is_valid: bool
    value_hmac_sha256: str
    redacted_preview: str
    calibrated_confidence: float
    validation_issues: tuple[str, ...]
    source_span: SourceSpan

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "path": self.path,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site.value,
            "expires_at": self.expires_at,
            "is_expired": self.is_expired,
            "is_domain_match": self.is_domain_match,
            "is_valid": self.is_valid,
            "value_hmac_sha256": self.value_hmac_sha256,
            "redacted_preview": self.redacted_preview,
            "calibrated_confidence": self.calibrated_confidence,
            "validation_issues": list(self.validation_issues),
            "source_span": self.source_span.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RedactedCookieRecord:
        return cls(
            name=str(data["name"]),
            domain=str(data["domain"]),
            path=str(data["path"]),
            secure=bool(data["secure"]),
            http_only=bool(data["http_only"]),
            same_site=SameSitePolicy(str(data["same_site"])),
            expires_at=int(data["expires_at"]) if data["expires_at"] is not None else None,
            is_expired=bool(data["is_expired"]),
            is_domain_match=bool(data["is_domain_match"]),
            is_valid=bool(data["is_valid"]),
            value_hmac_sha256=str(data["value_hmac_sha256"]),
            redacted_preview=str(data["redacted_preview"]),
            calibrated_confidence=float(data["calibrated_confidence"]),
            validation_issues=tuple(str(item) for item in data["validation_issues"]),
            source_span=SourceSpan.from_dict(data["source_span"]),
        )


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: tuple[tuple[str, Any], ...] = ()

    @classmethod
    def create(
        cls,
        *,
        code: str,
        retryable: bool,
        degraded_fallback_used: bool,
        correlation_id: str,
        details: Mapping[str, Any] | None = None,
    ) -> StructuredErrorEnvelope:
        items = tuple(sorted((str(k), v) for k, v in (details or {}).items()))
        return cls(
            code=code,
            retryable=retryable,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=items,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StructuredErrorEnvelope:
        return cls.create(
            code=str(data["code"]),
            retryable=bool(data["retryable"]),
            degraded_fallback_used=bool(data["degraded_fallback_used"]),
            correlation_id=str(data["correlation_id"]),
            details=data.get("details") or {},
        )


@dataclass(frozen=True, slots=True)
class WebhookDeliveryResult:
    delivered: bool
    status_code: int | None
    attempts: int
    signature_header: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "delivered": self.delivered,
            "status_code": self.status_code,
            "attempts": self.attempts,
            "signature_header": self.signature_header,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WebhookDeliveryResult:
        return cls(
            delivered=bool(data["delivered"]),
            status_code=int(data["status_code"]) if data.get("status_code") is not None else None,
            attempts=int(data["attempts"]),
            signature_header=str(data["signature_header"]),
            error=str(data["error"]) if data.get("error") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class CookieBridgeRequest:
    schema_version: str
    target_url: str
    cookie_payload: str
    source_format: CookieSourceFormat = CookieSourceFormat.AUTO
    webhook_url: str | None = None
    include_expired: bool = False
    correlation_id: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def fingerprint_sha256(self) -> str:
        """Compute deterministic SHA-256 fingerprint without storing raw cookies."""
        payload_hash = hashlib.sha256(self.cookie_payload.encode("utf-8")).hexdigest()
        parts = [
            f"schema_version={self.schema_version}",
            f"target_url={self.target_url}",
            f"source_format={self.source_format.value}",
            f"webhook_url={self.webhook_url or ''}",
            f"include_expired={int(self.include_expired)}",
            f"cookie_payload_sha256={payload_hash}",
            "metadata=" + ",".join(f"{k}={v}" for k, v in sorted(self.metadata)),
        ]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class BridgeRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: BridgeStatus
    schema_version: str
    target_url: str
    source_format: str
    extraction_mode: str
    degraded_fallback_used: bool
    calibrated_confidence: float
    cookies: tuple[RedactedCookieRecord, ...]
    valid_cookie_count: int
    rejected_cookie_count: int
    request_fingerprint: str
    correlation_id: str
    audit_checksum: str
    previous_audit_checksum: str | None
    webhook_url: str | None
    webhook_delivery: WebhookDeliveryResult | None
    error_envelope: StructuredErrorEnvelope | None
    created_at: str
    updated_at: str

    def to_payload_dict(self) -> dict[str, Any]:
        """Serializable redacted state payload persisted in SQLite."""
        return {
            "schema_version": self.schema_version,
            "bridge_id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "target_url": self.target_url,
            "source_format": self.source_format,
            "extraction_mode": self.extraction_mode,
            "degraded_fallback_used": self.degraded_fallback_used,
            "calibrated_confidence": self.calibrated_confidence,
            "cookie_count": len(self.cookies),
            "valid_cookie_count": self.valid_cookie_count,
            "rejected_cookie_count": self.rejected_cookie_count,
            "cookies": [cookie.to_dict() for cookie in self.cookies],
            "request_fingerprint": self.request_fingerprint,
            "correlation_id": self.correlation_id,
            "previous_audit_checksum": self.previous_audit_checksum,
            "webhook_url": self.webhook_url,
            "webhook_delivery": (
                self.webhook_delivery.to_dict() if self.webhook_delivery is not None else None
            ),
            "error_envelope": (
                self.error_envelope.to_dict() if self.error_envelope is not None else None
            ),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def to_cloudevent(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "bridge_id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "target_url": self.target_url,
            "source_format": self.source_format,
            "extraction_mode": self.extraction_mode,
            "degraded_fallback_used": self.degraded_fallback_used,
            "calibrated_confidence": self.calibrated_confidence,
            "cookie_count": len(self.cookies),
            "valid_cookie_count": self.valid_cookie_count,
            "rejected_cookie_count": self.rejected_cookie_count,
            "cookies": [cookie.to_dict() for cookie in self.cookies],
            "audit_checksum": self.audit_checksum,
            "previous_audit_checksum": self.previous_audit_checksum,
            "correlation_id": self.correlation_id,
            "webhook_delivery": (
                self.webhook_delivery.to_dict() if self.webhook_delivery is not None else None
            ),
            "error_envelope": (
                self.error_envelope.to_dict() if self.error_envelope is not None else None
            ),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        return {
            "specversion": "1.0",
            "id": f"evt-{self.id}-{self.audit_checksum[:12]}",
            "source": ENDPOINT_PATH,
            "type": CLOUDEVENT_TYPE,
            "subject": self.id,
            "time": self.updated_at,
            "datacontenttype": "application/json",
            "dataschema": CLOUDEVENT_DATASCHEMA,
            "tenantid": self.tenant_id,
            "correlationid": self.correlation_id,
            "auditchecksum": self.audit_checksum,
            "owner": OWNER_ID,
            "canonicalowner": CANONICAL_OWNER,
            "data": data,
        }

    def to_response_dict(self) -> dict[str, Any]:
        payload = self.to_payload_dict()
        payload["audit_checksum"] = self.audit_checksum
        payload["cloudevent"] = self.to_cloudevent()
        return payload

    @classmethod
    def from_storage(
        cls,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
        audit_checksum: str,
        created_at: str,
        updated_at: str,
    ) -> BridgeRecord:
        cookies = tuple(RedactedCookieRecord.from_dict(c) for c in payload.get("cookies", ()))
        webhook_raw = payload.get("webhook_delivery")
        error_raw = payload.get("error_envelope")
        return cls(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=BridgeStatus(status),
            schema_version=str(payload["schema_version"]),
            target_url=str(payload["target_url"]),
            source_format=str(payload["source_format"]),
            extraction_mode=str(payload["extraction_mode"]),
            degraded_fallback_used=bool(payload["degraded_fallback_used"]),
            calibrated_confidence=float(payload["calibrated_confidence"]),
            cookies=cookies,
            valid_cookie_count=int(payload["valid_cookie_count"]),
            rejected_cookie_count=int(payload["rejected_cookie_count"]),
            request_fingerprint=str(payload["request_fingerprint"]),
            correlation_id=str(payload["correlation_id"]),
            audit_checksum=audit_checksum,
            previous_audit_checksum=payload.get("previous_audit_checksum"),
            webhook_url=payload.get("webhook_url"),
            webhook_delivery=(
                WebhookDeliveryResult.from_dict(webhook_raw) if webhook_raw is not None else None
            ),
            error_envelope=(
                StructuredErrorEnvelope.from_dict(error_raw) if error_raw is not None else None
            ),
            created_at=created_at,
            updated_at=updated_at,
        )


def redact_cookie_value(raw_value: str, hmac_key: bytes) -> tuple[str, str]:
    """Return (hmac_sha256_hex, redacted_preview) with zero raw secret bytes exposed."""
    raw_bytes = raw_value.encode("utf-8")
    digest = hmac.new(hmac_key, raw_bytes, hashlib.sha256).hexdigest()
    preview = f"[REDACTED:{len(raw_bytes)}B:{digest[:8]}]"
    return digest, preview


def sanitize_text_for_telemetry(text: str, secret_values: Iterable[str] = ()) -> str:
    """Scrub raw cookie values and Cookie/Set-Cookie headers from telemetry/errors."""
    sanitized = _COOKIE_HEADER_SECRET_RE.sub(r"\1[REDACTED]", text)
    for secret in secret_values:
        if secret and len(secret) >= 3:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def sanitize_attributes(attributes: Mapping[str, Any]) -> tuple[tuple[str, Any], ...]:
    """Scrub sensitive attribute keys before emitting telemetry spans."""
    cleaned: list[tuple[str, Any]] = []
    for key, value in sorted(attributes.items()):
        lower_key = str(key).lower()
        if any(token in lower_key for token in _SENSITIVE_KEY_TOKENS):
            cleaned.append((str(key), "[REDACTED]"))
        elif isinstance(value, str):
            cleaned.append((str(key), sanitize_text_for_telemetry(value)))
        else:
            cleaned.append((str(key), value))
    return tuple(cleaned)


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, hex, octal, or decimal integer IP representations."""
    stripped = host.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        pass

    # Integer IPv4 form (e.g. 2130706433 -> 127.0.0.1) or hex (0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]+|[0-9]+", stripped):
        try:
            int_val = int(stripped, 0)
            if 0 <= int_val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(int_val)
        except ValueError:
            pass

    # Dotted octal/hex octets (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = stripped.split(".")
    if len(parts) == 4 and all(
        re.fullmatch(r"0x[0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*", part) for part in parts
    ):
        octets: list[int] = []
        for part in parts:
            try:
                if part.startswith(("0x", "0X")):
                    val = int(part, 16)
                elif len(part) > 1 and part.startswith("0"):
                    val = int(part, 8)
                else:
                    val = int(part, 10)
            except ValueError:
                return None
            if not (0 <= val <= 255):
                return None
            octets.append(val)
        return ipaddress.IPv4Address(bytes(octets))

    return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped_reason = _is_blocked_ip(ip.ipv4_mapped)
        if mapped_reason is not None:
            return f"ipv4_mapped_{mapped_reason}"
    if ip.is_loopback:
        return "loopback_address"
    if ip.is_link_local:
        return "link_local_or_metadata_address"
    if ip.is_private:
        return "rfc1918_or_private_address"
    if ip.is_multicast:
        return "multicast_address"
    if ip.is_reserved:
        return "reserved_address"
    if ip.is_unspecified:
        return "unspecified_address"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return "cgnat_shared_address"
    return None


def validate_safe_url(
    url: str,
    *,
    field_name: str,
    dns_resolver: Callable[[str], Iterable[str]] | None = None,
) -> str:
    """Validate URL against strict SSRF policy (http/https only; no loopback/RFC1918/metadata)."""
    if not isinstance(url, str) or not url.strip():
        raise BridgeValidationError(f"{field_name} must be a non-empty URL", field=field_name)

    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise BridgeValidationError(
            f"{field_name} contains illegal whitespace or control characters",
            field=field_name,
        )

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(
            f"{field_name} uses disallowed scheme '{scheme or 'empty'}'",
            field=field_name,
            reason="disallowed_scheme",
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(
            f"{field_name} must not contain embedded userinfo credentials",
            field=field_name,
            reason="embedded_credentials",
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise BridgeValidationError(f"{field_name} must include a valid hostname", field=field_name)

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(_BLOCKED_HOSTNAME_SUFFIXES):
        raise SSRFBlockedError(
            f"{field_name} targets blocked internal or metadata hostname '{hostname}'",
            field=field_name,
            reason="blocked_hostname",
        )

    parsed_ip = _parse_obfuscated_ip(hostname)
    if parsed_ip is not None:
        reason = _is_blocked_ip(parsed_ip)
        if reason is not None:
            raise SSRFBlockedError(
                f"{field_name} targets blocked IP address",
                field=field_name,
                reason=reason,
            )
    elif "." not in hostname:
        raise SSRFBlockedError(
            f"{field_name} targets single-label internal hostname '{hostname}'",
            field=field_name,
            reason="single_label_hostname",
        )

    if dns_resolver is not None and parsed_ip is None:
        resolved_ips = list(dns_resolver(hostname))
        for raw_ip in resolved_ips:
            resolved_ip = _parse_obfuscated_ip(raw_ip)
            if resolved_ip is None:
                continue
            reason = _is_blocked_ip(resolved_ip)
            if reason is not None:
                raise SSRFBlockedError(
                    f"{field_name} resolved to blocked IP address",
                    field=field_name,
                    reason=f"dns_resolved_{reason}",
                )

    return cleaned


def parse_and_validate_request(
    payload: Mapping[str, Any],
    *,
    dns_resolver: Callable[[str], Iterable[str]] | None = None,
) -> CookieBridgeRequest:
    """Validate incoming R13-F04 request payload strictly against schema_version 1.0."""
    if not isinstance(payload, Mapping):
        raise BridgeValidationError("Request body must be a JSON object")

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise BridgeValidationError(
            f"Unsupported schema_version '{schema_version}'; expected '{SCHEMA_VERSION}'",
            field="schema_version",
        )

    target_url = validate_safe_url(
        payload.get("target_url", ""),
        field_name="target_url",
        dns_resolver=dns_resolver,
    )

    webhook_url_raw = payload.get("webhook_url")
    webhook_url: str | None = None
    if webhook_url_raw is not None:
        if not isinstance(webhook_url_raw, str):
            raise BridgeValidationError("webhook_url must be a string or null", field="webhook_url")
        if webhook_url_raw.strip():
            webhook_url = validate_safe_url(
                webhook_url_raw,
                field_name="webhook_url",
                dns_resolver=dns_resolver,
            )

    cookie_payload = payload.get("cookie_payload")
    if not isinstance(cookie_payload, str) or not cookie_payload.strip():
        raise BridgeValidationError(
            "cookie_payload must be a non-empty Netscape or JSON string",
            field="cookie_payload",
        )
    if len(cookie_payload.encode("utf-8")) > MAX_COOKIE_PAYLOAD_BYTES:
        raise BridgeValidationError(
            f"cookie_payload exceeds maximum size of {MAX_COOKIE_PAYLOAD_BYTES} bytes",
            field="cookie_payload",
        )

    source_format_raw = payload.get("source_format", CookieSourceFormat.AUTO.value)
    if not isinstance(source_format_raw, str):
        raise BridgeValidationError("source_format must be a string", field="source_format")
    try:
        source_format = CookieSourceFormat(source_format_raw.lower())
    except ValueError as exc:
        raise BridgeValidationError(
            f"Invalid source_format '{source_format_raw}'; expected one of auto, netscape, json",
            field="source_format",
        ) from exc

    include_expired = payload.get("include_expired", False)
    if not isinstance(include_expired, bool):
        raise BridgeValidationError("include_expired must be a boolean", field="include_expired")

    correlation_id_raw = payload.get("correlation_id")
    correlation_id: str | None = None
    if correlation_id_raw is not None:
        if not isinstance(correlation_id_raw, str) or not correlation_id_raw.strip():
            raise BridgeValidationError(
                "correlation_id must be a non-empty string when provided",
                field="correlation_id",
            )
        correlation_id = correlation_id_raw.strip()[:128]

    metadata_raw = payload.get("metadata", {})
    if metadata_raw is None:
        metadata_raw = {}
    if not isinstance(metadata_raw, Mapping):
        raise BridgeValidationError("metadata must be an object of string pairs", field="metadata")
    if len(metadata_raw) > MAX_METADATA_ITEMS:
        raise BridgeValidationError(
            f"metadata cannot exceed {MAX_METADATA_ITEMS} entries",
            field="metadata",
        )
    metadata_pairs: list[tuple[str, str]] = []
    for k, v in sorted(metadata_raw.items()):
        if not isinstance(k, str) or not isinstance(v, str):
            raise BridgeValidationError(
                "metadata keys and values must be strings",
                field="metadata",
            )
        metadata_pairs.append((k, v))

    return CookieBridgeRequest(
        schema_version=SCHEMA_VERSION,
        target_url=target_url,
        cookie_payload=cookie_payload,
        source_format=source_format,
        webhook_url=webhook_url,
        include_expired=include_expired,
        correlation_id=correlation_id,
        metadata=tuple(metadata_pairs),
    )
