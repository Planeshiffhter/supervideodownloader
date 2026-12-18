from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from app.checksum import COMMON_ALGORITHMS, parseChecksum

SCHEMA_VERSION = "1.0"
CLOUDEVENT_TYPE = "com.aether.r13.headless_json_rpc_daemon_sdk.v1"
ENDPOINT_PREFIX = "/api/v2/supervideodownloader/headless-json-rpc-daemon-sdk"
CANONICAL_OWNER = "R13"
CONTRACT_OWNER = "OWN-18"
CONTRACT_REFS: tuple[str, str] = (
    "contracts.download.rpc.v1",
    "contracts.email.extract.v1",
)
CONTRACT_FROZEN_QUARTER = "Q2-27"
LEGAL_ENTITY_ISOLATION = "P8"
SQLITE_TABLE_NAME = "supervideodownloader_core_f05_state_f05"
GENESIS_CHECKSUM = "0" * 64
PROVIDER_UNAVAILABLE_CODE = "OWN18_PROVIDER_UNAVAILABLE"

SUPPORTED_RPC_METHODS: frozenset[str] = frozenset(
    {
        "aria2.addUri",
        "gd3.submitJob",
        "gd3.getStatus",
        "gd3.pauseJob",
        "gd3.verifyAuditChain",
    }
)
WRITE_RPC_METHODS: frozenset[str] = frozenset(
    {
        "aria2.addUri",
        "gd3.submitJob",
        "gd3.pauseJob",
    }
)
READ_RPC_METHODS: frozenset[str] = frozenset(
    {
        "gd3.getStatus",
        "gd3.verifyAuditChain",
    }
)
SUPPORTED_SIGNATURE_ALGORITHMS: frozenset[str] = frozenset(
    {
        "hmac-sha256",
        "ed25519-hmac-sha256",
    }
)
ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https"})

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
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
    }
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)
_METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)


class HeadlessSDKError(Exception):
    """Base exception for R13-F05 Headless JSON-RPC Daemon SDK."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int = 400,
        rpc_code: int = -32603,
        error_code: str = "HEADLESS_SDK_ERROR",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.http_status = http_status
        self.rpc_code = rpc_code
        self.error_code = error_code
        self.details = details or {}


class SchemaValidationError(HeadlessSDKError):
    """Raised when schema_version, JSON-RPC 2.0 envelope, or params fail validation."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=400,
            rpc_code=-32602,
            error_code="SCHEMA_VALIDATION_ERROR",
            details=details,
        )


class SSRFBlockedError(HeadlessSDKError):
    """Raised when a URL targets a blocked scheme, loopback, private, link-local, or metadata host."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=400,
            rpc_code=-32602,
            error_code="SSRF_BLOCKED",
            details=details,
        )


class IdempotencyConflictError(HeadlessSDKError):
    """Raised when an Idempotency-Key is reused for the same tenant with a different payload."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=409,
            rpc_code=-32009,
            error_code="IDEMPOTENCY_CONFLICT",
            details=details,
        )


class TenantNotFoundError(HeadlessSDKError):
    """Raised when a record does not exist or belongs to another tenant (IDOR protection)."""

    def __init__(self, message: str = "Resource not found", *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=404,
            rpc_code=-32004,
            error_code="NOT_FOUND",
            details=details,
        )


class AuthorizationDeniedError(HeadlessSDKError):
    """Raised when local RBAC/ReBAC denies access."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=403,
            rpc_code=-32003,
            error_code="AUTHORIZATION_DENIED",
            details=details,
        )


class PolicyDeniedError(HeadlessSDKError):
    """Raised when PolicyDAG fails closed on a request."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=403,
            rpc_code=-32005,
            error_code="POLICY_DENIED",
            details=details,
        )


class PolicyCycleError(HeadlessSDKError):
    """Raised when a PolicyDAG definition contains a cycle or unresolved dependency."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=400,
            rpc_code=-32602,
            error_code="POLICY_CYCLE_ERROR",
            details=details,
        )


class CryptographicVerificationError(HeadlessSDKError):
    """Raised when digest or signature verification fails."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=401,
            rpc_code=-32001,
            error_code="CRYPTO_VERIFICATION_FAILED",
            details=details,
        )


class AuditTamperDetectedError(HeadlessSDKError):
    """Raised when the tamper-evident SHA-256 audit chain detects a mismatch."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            http_status=409,
            rpc_code=-32010,
            error_code="AUDIT_TAMPER_DETECTED",
            details=details,
        )


class ProviderUnavailableError(HeadlessSDKError):
    """Raised when the Ghost Downloader 3 daemon pool is unavailable and fallback is disabled."""

    def __init__(
        self,
        message: str,
        *,
        envelope: ProviderErrorEnvelope,
    ) -> None:
        super().__init__(
            message,
            http_status=503,
            rpc_code=-32053,
            error_code=PROVIDER_UNAVAILABLE_CODE,
            details=envelope.to_dict(),
        )
        self.envelope = envelope


@dataclass(frozen=True, slots=True)
class SignatureEnvelope:
    """Cryptographic digest and signature envelope for JSON-RPC daemon calls."""

    algorithm: str
    key_id: str
    digest_sha256: str
    signature: str
    issued_at: str

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "digest_sha256": self.digest_sha256,
            "signature": self.signature,
            "issued_at": self.issued_at,
        }


@dataclass(frozen=True, slots=True)
class JsonRpcRequest:
    """Validated JSON-RPC 2.0 request targeting the headless daemon SDK."""

    jsonrpc: str
    method: str
    params: dict[str, Any]
    request_id: str | int
    schema_version: str = SCHEMA_VERSION
    signature_envelope: SignatureEnvelope | None = None

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "jsonrpc": self.jsonrpc,
            "method": self.method,
            "params": self.params,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True, slots=True)
class JsonRpcError:
    """JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            out["data"] = self.data
        return out


@dataclass(frozen=True, slots=True)
class JsonRpcResponse:
    """JSON-RPC 2.0 response envelope."""

    jsonrpc: str
    request_id: str | int | None
    result: dict[str, Any] | None = None
    error: JsonRpcError | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "jsonrpc": self.jsonrpc,
            "id": self.request_id,
        }
        if self.error is not None:
            out["error"] = self.error.to_dict()
        else:
            out["result"] = self.result if self.result is not None else {}
        return out


@dataclass(frozen=True, slots=True)
class PolicyRuleNode:
    """Single node in a PolicyDAG rule evaluation graph."""

    node_id: str
    rule_type: str
    depends_on: tuple[str, ...] = ()
    config: dict[str, Any] = field(default_factory=dict)
    fail_closed: bool = True


@dataclass(frozen=True, slots=True)
class PolicyEvaluationResult:
    """Result of evaluating a PolicyDAG against a daemon RPC request."""

    allowed: bool
    evaluated_nodes: tuple[str, ...]
    denied_reasons: tuple[str, ...]
    latency_ms: float
    cache_hit: bool
    policy_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "evaluated_nodes": list(self.evaluated_nodes),
            "denied_reasons": list(self.denied_reasons),
            "latency_ms": round(self.latency_ms, 4),
            "cache_hit": self.cache_hit,
            "policy_digest": self.policy_digest,
        }


@dataclass(frozen=True, slots=True)
class VerificationCheckRequest:
    """Low-latency verification check input."""

    tenant_id: str
    method: str
    params: dict[str, Any]
    signature_envelope: SignatureEnvelope | None = None
    schema_version: str = SCHEMA_VERSION
    correlation_id: str = ""


@dataclass(frozen=True, slots=True)
class VerificationCheckResult:
    """Low-latency verification check output."""

    verified: bool
    digest_sha256: str
    signature_verified: bool
    policy_result: PolicyEvaluationResult
    latency_ms: float
    cache_hit: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "digest_sha256": self.digest_sha256,
            "signature_verified": self.signature_verified,
            "policy_decision": self.policy_result.to_dict(),
            "latency_ms": round(self.latency_ms, 4),
            "cache_hit": self.cache_hit,
        }


@dataclass(frozen=True, slots=True)
class ProviderErrorEnvelope:
    """Structured [SES-2] provider degradation envelope."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": self.details,
        }


@dataclass(frozen=True, slots=True)
class DaemonJobRecord:
    """Row representation for supervideodownloader_core_f05_state_f05."""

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
class CloudEventEnvelope:
    """OWN-18 CloudEvent v1.0 envelope for com.aether.r13.headless_json_rpc_daemon_sdk.v1."""

    specversion: str
    id: str
    source: str
    type: str
    subject: str
    time: str
    datacontenttype: str
    tenantid: str
    correlationid: str
    schemaversion: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "subject": self.subject,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "tenantid": self.tenantid,
            "correlationid": self.correlationid,
            "schemaversion": self.schemaversion,
            "data": self.data,
        }


@dataclass(frozen=True, slots=True)
class SSEProgressEvent:
    """Server-Sent Event frame for async job progress streaming."""

    event: str
    event_id: str
    data: dict[str, Any]

    def format_sse(self) -> str:
        payload = json.dumps(self.data, sort_keys=True, separators=(",", ":"))
        return f"id: {self.event_id}\nevent: {self.event}\ndata: {payload}\n\n"


@dataclass(frozen=True, slots=True)
class SpanRecord:
    """Non-blocking OTel span stored in the [SES-3] 1000-event ring buffer."""

    trace_id: str
    span_id: str
    name: str
    tenant_id: str
    correlation_id: str
    status: str
    duration_ms: float
    attributes: dict[str, Any]
    timestamp: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "tenant_id": self.tenant_id,
            "correlation_id": self.correlation_id,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 4),
            "attributes": self.attributes,
            "timestamp": self.timestamp,
        }


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def validate_schema_version(version: Any) -> str:
    """Strictly validate that schema_version equals '1.0'."""
    if not isinstance(version, str) or version != SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported or missing schema_version: expected '{SCHEMA_VERSION}'",
            details={"received": version, "expected": SCHEMA_VERSION},
        )
    return version


def validate_tenant_id(tenant_id: Any) -> str:
    """Validate a tenant identifier."""
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.match(tenant_id):
        raise SchemaValidationError(
            "Invalid or missing tenant_id",
            details={"field": "tenant_id"},
        )
    return tenant_id


def validate_idempotency_key(key: Any) -> str:
    """Validate an Idempotency-Key header value."""
    if not isinstance(key, str) or not _IDEMPOTENCY_KEY_RE.match(key):
        raise SchemaValidationError(
            "Invalid or missing Idempotency-Key",
            details={"field": "Idempotency-Key"},
        )
    return key


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, integer, hex, or octal IPv4/IPv6 host representations."""
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Pure integer IPv4 (e.g., 2130706433 -> 127.0.0.1) or hex (0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", cleaned):
        try:
            int_val = int(cleaned, 0)
            if 0 <= int_val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(int_val)
        except ValueError:
            pass

    # Dotted octal/hex IPv4 (e.g., 0177.0.0.1 or 0x7f.0.0.1)
    parts = cleaned.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)", p) for p in parts):
        try:
            octets: list[int] = []
            for p in parts:
                if p.startswith(("0x", "0X")):
                    val = int(p, 16)
                elif len(p) > 1 and p.startswith("0"):
                    val = int(p, 8)
                else:
                    val = int(p, 10)
                if not 0 <= val <= 255:
                    return None
                octets.append(val)
            return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            return None

    return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if str(ip) in _METADATA_IPS:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_blocked_ip(ip.ipv4_mapped):
            return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url_ssrf(url: Any) -> str:
    """Validate a URL against SSRF rules (strict http/https, no private/loopback/link-local/metadata)."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("URL must be a non-empty string")
    if len(url) > 2048:
        raise SSRFBlockedError("URL exceeds maximum allowed length (2048)")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise SSRFBlockedError("URL contains illegal whitespace or control characters")

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise SSRFBlockedError(
            f"Blocked URL scheme '{scheme}': only http and https are allowed",
            details={"scheme": scheme},
        )
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not allowed")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL must include a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(
            f"Blocked internal/local hostname '{hostname}'",
            details={"hostname": hostname},
        )

    ip = _parse_obfuscated_ip(hostname)
    if ip is not None and _is_blocked_ip(ip):
        raise SSRFBlockedError(
            f"Blocked private, loopback, link-local, or metadata IP '{ip}'",
            details={"ip": str(ip)},
        )

    return url


def parse_signature_envelope(raw: Any) -> SignatureEnvelope | None:
    """Parse and structurally validate an optional signature_envelope dict."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SchemaValidationError("signature_envelope must be an object")

    algorithm = raw.get("algorithm")
    key_id = raw.get("key_id")
    digest_sha256 = raw.get("digest_sha256")
    signature = raw.get("signature")
    issued_at = raw.get("issued_at")

    if not isinstance(algorithm, str) or algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS:
        raise SchemaValidationError(
            "Unsupported signature algorithm",
            details={"algorithm": algorithm},
        )
    if not isinstance(key_id, str) or not key_id.strip():
        raise SchemaValidationError("signature_envelope.key_id must be a non-empty string")
    if not isinstance(digest_sha256, str) or not _HEX_SHA256_RE.match(parseChecksum(digest_sha256)):
        raise SchemaValidationError("signature_envelope.digest_sha256 must be a valid 64-char hex SHA-256")
    if not isinstance(signature, str) or len(signature) < 64:
        raise SchemaValidationError("signature_envelope.signature must be a valid hex signature")
    if not isinstance(issued_at, str) or not issued_at.strip():
        raise SchemaValidationError("signature_envelope.issued_at must be a non-empty ISO-8601 timestamp")

    return SignatureEnvelope(
        algorithm=algorithm,
        key_id=key_id,
        digest_sha256=parseChecksum(digest_sha256),
        signature=signature.lower(),
        issued_at=issued_at,
    )


def extract_urls_from_params(method: str, params: dict[str, Any]) -> list[str]:
    """Extract all URLs from a validated method's params dict."""
    urls: list[str] = []
    if method == "aria2.addUri":
        raw_uris = params.get("uris")
        if isinstance(raw_uris, list):
            urls.extend(u for u in raw_uris if isinstance(u, str))
    elif method == "gd3.submitJob":
        raw_url = params.get("url")
        if isinstance(raw_url, str):
            urls.append(raw_url)
        raw_urls = params.get("urls")
        if isinstance(raw_urls, list):
            urls.extend(u for u in raw_urls if isinstance(u, str))
    return urls


def parse_json_rpc_request(raw: Any) -> JsonRpcRequest:
    """Validate and parse an incoming JSON-RPC 2.0 request payload."""
    if not isinstance(raw, dict):
        raise SchemaValidationError("Request body must be a JSON object")

    jsonrpc = raw.get("jsonrpc")
    if jsonrpc != "2.0":
        raise SchemaValidationError(
            "Invalid JSON-RPC version: must be '2.0'",
            details={"jsonrpc": jsonrpc},
        )

    schema_version = validate_schema_version(raw.get("schema_version"))

    req_id = raw.get("id")
    if isinstance(req_id, bool) or not isinstance(req_id, (str, int)) or (isinstance(req_id, str) and not req_id.strip()):
        raise SchemaValidationError(
            "JSON-RPC 'id' must be a non-empty string or integer",
            details={"id": req_id},
        )

    method = raw.get("method")
    if not isinstance(method, str) or method not in SUPPORTED_RPC_METHODS:
        raise SchemaValidationError(
            f"Unsupported JSON-RPC method: '{method}'",
            details={"method": method, "supported": sorted(SUPPORTED_RPC_METHODS)},
        )

    params = raw.get("params")
    if not isinstance(params, dict):
        raise SchemaValidationError("JSON-RPC 'params' must be an object")

    # Method-specific parameter and SSRF validation
    if method == "aria2.addUri":
        uris = params.get("uris")
        if not isinstance(uris, list) or not uris:
            raise SchemaValidationError("aria2.addUri requires a non-empty 'uris' list")
        for uri in uris:
            validate_url_ssrf(uri)
    elif method == "gd3.submitJob":
        if "url" not in params:
            raise SchemaValidationError("gd3.submitJob requires 'url'")
        validate_url_ssrf(params["url"])
        extra_urls = params.get("urls")
        if extra_urls is not None:
            if not isinstance(extra_urls, list):
                raise SchemaValidationError("gd3.submitJob 'urls' must be a list")
            for u in extra_urls:
                validate_url_ssrf(u)
        checksum_algo = params.get("checksum_algorithm")
        if checksum_algo is not None and checksum_algo not in COMMON_ALGORITHMS:
            raise SchemaValidationError(
                f"Unsupported checksum_algorithm '{checksum_algo}'",
                details={"allowed": list(COMMON_ALGORITHMS)},
            )
        expected_checksum = params.get("expected_checksum")
        if expected_checksum is not None:
            if not isinstance(expected_checksum, str) or not parseChecksum(expected_checksum):
                raise SchemaValidationError("expected_checksum must be a non-empty checksum string")
    elif method in ("gd3.getStatus", "gd3.pauseJob"):
        job_id = params.get("job_id")
        if not isinstance(job_id, str) or not job_id.strip():
            raise SchemaValidationError(f"{method} requires a non-empty 'job_id'")
    elif method == "gd3.verifyAuditChain":
        limit = params.get("limit")
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
            raise SchemaValidationError("gd3.verifyAuditChain 'limit' must be a positive integer")

    signature_envelope = parse_signature_envelope(raw.get("signature_envelope"))

    return JsonRpcRequest(
        jsonrpc="2.0",
        method=method,
        params=params,
        request_id=req_id,
        schema_version=schema_version,
        signature_envelope=signature_envelope,
    )
