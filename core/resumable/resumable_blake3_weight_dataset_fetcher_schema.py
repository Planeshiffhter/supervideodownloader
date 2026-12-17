"""Schema, contracts, validation, SSRF protection, and stream frame types for R13-F02.

Canonical Owner: R13 | Contract Owner: OWN-18 (contracts.download.rpc.v1 +
contracts.email.extract.v1, frozen Q2-27), P8 isolated legal/payment entity.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import struct
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

FEATURE_ID = "R13-F02"
CANONICAL_OWNER = "R13"
CONTRACT_OWNER = "OWN-18"
CONTRACT_FROZEN_WINDOW = "Q2-27"
CONTRACT_IDS = ("contracts.download.rpc.v1", "contracts.email.extract.v1")
ENTITY_ISOLATION = "P8"

SCHEMA_VERSION = "1.0"
CLOUDEVENT_TYPE = "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1"
ENDPOINT_PATH = "/api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher"
SQLITE_TABLE = "supervideodownloader_core_f02_state_f02"

MIN_CHUNK_SIZE = 1024  # 1 KiB
MAX_CHUNK_SIZE = 64 * 1024 * 1024  # 64 MiB
DEFAULT_CHUNK_SIZE = 256 * 1024  # 256 KiB
MAX_CONCURRENCY = 32
MAX_URL_LENGTH = 2048
MAX_ID_LENGTH = 128

_ALLOWED_SCHEMES = frozenset({"http", "https"})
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
_METADATA_NETWORK = ipaddress.ip_network("169.254.0.0/16")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HEX_CHECKSUM_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_GRPC_HEADER_STRUCT = struct.Struct(">BI")


class JobStatus(StrEnum):
    """Lifecycle states of a resumable BLAKE3 fetch job."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"
    DEGRADED_COMPLETED = "DEGRADED_COMPLETED"
    FAILED = "FAILED"
    TAMPERED = "TAMPERED"


class HashAlgorithm(StrEnum):
    """Supported chunked Merkle-tree checksum algorithms."""

    BLAKE3 = "blake3"
    BLAKE2B = "blake2b"
    SHA256 = "sha256"


class StreamFrameType(StrEnum):
    """Async SSE and gRPC-style bidirectional frame types."""

    START = "start"
    PROGRESS = "progress"
    CHECKPOINT = "checkpoint"
    MERKLE_VERIFIED = "merkle_verified"
    DEGRADED_FALLBACK = "degraded_fallback"
    COMPLETED = "completed"
    ERROR = "error"


class PermissionAction(StrEnum):
    """RBAC/ReBAC permission actions for R13-F02."""

    READ = "resumable:read"
    WRITE = "resumable:write"
    STREAM = "resumable:stream"
    ADMIN = "resumable:admin"


class FetcherError(Exception):
    """Base structured error for R13-F02."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "OWN18_INTERNAL_ERROR",
        status_code: int = 500,
        retryable: bool = False,
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.retryable = retryable
        self.degraded_fallback_used = degraded_fallback_used
        self.details = dict(details) if details else {}

    def to_envelope(self, correlation_id: str) -> StructuredErrorEnvelope:
        return StructuredErrorEnvelope(
            code=self.code,
            retryable=self.retryable,
            degraded_fallback_used=self.degraded_fallback_used,
            correlation_id=correlation_id or str(uuid.uuid4()),
            details={"message": self.message, **self.details},
        )


class ValidationError(FetcherError):
    """Raised when request payload or schema validation fails."""

    def __init__(self, message: str, *, code: str = "OWN18_VALIDATION_ERROR", details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code=code, status_code=400, retryable=False, details=details)


class SSRFBlockedError(ValidationError):
    """Raised when a URL targets a blocked scheme, loopback, private, link-local, or metadata host."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="OWN18_SSRF_BLOCKED", details=details)


class AuthorizationError(FetcherError):
    """Raised when RBAC/ReBAC denies access (fail-closed)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="OWN18_FORBIDDEN", status_code=403, retryable=False, details=details)


class NotFoundError(FetcherError):
    """Raised when a job does not exist within the caller's tenant scope."""

    def __init__(self, message: str = "Resource not found", *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="OWN18_NOT_FOUND", status_code=404, retryable=False, details=details)


class IdempotencyConflictError(FetcherError):
    """Raised when an Idempotency-Key is reused with a different payload within the same tenant."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="OWN18_IDEMPOTENCY_CONFLICT", status_code=409, retryable=False, details=details)


class AuditTamperError(FetcherError):
    """Raised when the SHA-256 audit checksum chain detects state tampering."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="OWN18_AUDIT_TAMPER_DETECTED", status_code=409, retryable=False, details=details)


class ProviderUnavailableError(FetcherError):
    """Raised when internal Ghost Downloader 3 pools degrade or circuit breaker is open."""

    def __init__(
        self,
        message: str,
        *,
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN18_PROVIDER_UNAVAILABLE",
            status_code=503,
            retryable=True,
            degraded_fallback_used=degraded_fallback_used,
            details=details,
        )


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal, hex, or octal-encoded IPv4 addresses used in SSRF bypasses."""
    stripped = host.strip()
    if not stripped:
        return None
    # Pure integer or 0x-prefixed hex IPv4 (e.g., 2130706433 or 0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]+", stripped) or stripped.isdigit():
        try:
            val = int(stripped, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    # Dotted octets with octal or hex components (e.g., 0177.0.0.1 or 0x7f.0.0.1)
    parts = stripped.split(".")
    if 2 <= len(parts) <= 4 and all(re.fullmatch(r"(0x[0-9a-fA-F]+|[0-9]+)", p) for p in parts):
        octets: list[int] = []
        try:
            for p in parts:
                if p.lower().startswith("0x"):
                    octets.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0"):
                    octets.append(int(p, 8))
                else:
                    octets.append(int(p, 10))
        except ValueError:
            return None
        if len(octets) == 4 and all(0 <= o <= 255 for o in octets):
            return ipaddress.IPv4Address(bytes(octets))
        if len(octets) == 2 and 0 <= octets[0] <= 255 and 0 <= octets[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((octets[0] << 24) | octets[1])
        if len(octets) == 3 and 0 <= octets[0] <= 255 and 0 <= octets[1] <= 255 and 0 <= octets[2] <= 0xFFFF:
            return ipaddress.IPv4Address((octets[0] << 24) | (octets[1] << 16) | octets[2])
    return None


def _check_ip_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """Reject loopback, RFC1918/private, link-local, metadata, CGNAT, multicast, reserved, or unspecified IPs."""
    target: ipaddress.IPv4Address | ipaddress.IPv6Address = ip
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        target = ip.ipv4_mapped
    if (
        target.is_loopback
        or target.is_private
        or target.is_link_local
        or target.is_multicast
        or target.is_reserved
        or target.is_unspecified
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address: {ip}", details={"ip": str(ip)})
    if isinstance(target, ipaddress.IPv4Address):
        if target in _CGNAT_NETWORK or target in _METADATA_NETWORK:
            raise SSRFBlockedError(f"Blocked restricted IPv4 range: {ip}", details={"ip": str(ip)})


def validate_safe_url(url: str) -> str:
    """Validate URL format and enforce strict SSRF protection."""
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("source_url must be a non-empty string")
    cleaned = url.strip()
    if len(cleaned) > MAX_URL_LENGTH:
        raise ValidationError(f"source_url exceeds maximum length of {MAX_URL_LENGTH}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SSRFBlockedError("source_url contains disallowed control characters")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFBlockedError(
            f"Disallowed URL scheme '{scheme or '<empty>'}'; only http and https are permitted",
            details={"scheme": scheme},
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("URLs containing embedded credentials are forbidden")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("source_url must include a valid hostname")

    host_lower = hostname.lower().rstrip(".")
    if host_lower in _BLOCKED_HOSTNAMES or any(host_lower.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Blocked host '{hostname}'", details={"host": hostname})

    # Validate port if specified
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError(f"Invalid port in source_url: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValidationError(f"Port {port} out of valid range 1..65535")

    # Check standard IP literal
    try:
        ip_obj = ipaddress.ip_address(host_lower)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _check_ip_blocked(ip_obj)
        return cleaned

    # Check obfuscated IPv4 literal
    obf_ip = _parse_obfuscated_ipv4(host_lower)
    if obf_ip is not None:
        _check_ip_blocked(obf_ip)
        return cleaned

    # Require at least one dot for public DNS hostnames
    if "." not in host_lower:
        raise SSRFBlockedError(f"Single-label internal hostname '{hostname}' is forbidden", details={"host": hostname})

    return cleaned


def utc_now_iso() -> str:
    """Return an RFC3339 UTC timestamp string without using deprecated utcnow()."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class ByteRange:
    """Inclusive byte range for resumable HTTP Range fetching."""

    start: int
    end: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.start, int) or isinstance(self.start, bool) or self.start < 0:
            raise ValidationError("byte_range.start must be a non-negative integer")
        if self.end is not None:
            if not isinstance(self.end, int) or isinstance(self.end, bool) or self.end < self.start:
                raise ValidationError("byte_range.end must be an integer >= byte_range.start")

    def to_http_range_header(self) -> str:
        if self.end is None:
            return f"bytes={self.start}-"
        return f"bytes={self.start}-{self.end}"

    def to_dict(self) -> dict[str, int | None]:
        return {"start": self.start, "end": self.end}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ByteRange:
        if not isinstance(raw, dict):
            raise ValidationError("byte_range must be an object with 'start' and optional 'end'")
        if "start" not in raw:
            raise ValidationError("byte_range.start is required")
        return cls(start=raw["start"], end=raw.get("end"))


@dataclass(frozen=True, slots=True)
class FetchRequest:
    """Validated versioned request for R13-F02 resumable BLAKE3 weight/dataset fetching."""

    tenant_id: str
    idempotency_key: str
    source_url: str
    destination_name: str
    schema_version: str = SCHEMA_VERSION
    hash_algorithm: HashAlgorithm = HashAlgorithm.BLAKE3
    expected_checksum: str | None = None
    chunk_size: int = DEFAULT_CHUNK_SIZE
    byte_range: ByteRange | None = None
    resume_offset: int = 0
    max_concurrency: int = 4
    correlation_id: str = ""
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValidationError(
                f"Unsupported schema_version '{self.schema_version}'; expected '{SCHEMA_VERSION}'",
                details={"schema_version": self.schema_version, "expected": SCHEMA_VERSION},
            )
        if not isinstance(self.tenant_id, str) or not _SAFE_ID_RE.fullmatch(self.tenant_id):
            raise ValidationError("tenant_id must be a valid identifier (1..128 alphanumeric/._:- chars)")
        if not isinstance(self.idempotency_key, str) or not _SAFE_ID_RE.fullmatch(self.idempotency_key):
            raise ValidationError("idempotency_key must be a valid identifier (1..128 alphanumeric/._:- chars)")
        validate_safe_url(self.source_url)
        if not isinstance(self.destination_name, str) or not _SAFE_FILENAME_RE.fullmatch(self.destination_name):
            raise ValidationError("destination_name must be a safe filename without path separators")
        if not isinstance(self.hash_algorithm, HashAlgorithm):
            raise ValidationError(f"Unsupported hash_algorithm: {self.hash_algorithm}")
        if self.expected_checksum is not None:
            cleaned_chk = self.expected_checksum.strip().lower()
            if not _HEX_CHECKSUM_RE.fullmatch(cleaned_chk):
                raise ValidationError("expected_checksum must be a valid hexadecimal digest (32..128 hex chars)")
        if (
            not isinstance(self.chunk_size, int)
            or isinstance(self.chunk_size, bool)
            or not (MIN_CHUNK_SIZE <= self.chunk_size <= MAX_CHUNK_SIZE)
        ):
            raise ValidationError(f"chunk_size must be an integer between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}")
        if (
            not isinstance(self.resume_offset, int)
            or isinstance(self.resume_offset, bool)
            or self.resume_offset < 0
        ):
            raise ValidationError("resume_offset must be a non-negative integer")
        if self.byte_range is not None and self.byte_range.end is not None:
            range_len = self.byte_range.end - self.byte_range.start + 1
            if self.resume_offset > range_len:
                raise ValidationError("resume_offset cannot exceed requested byte_range length")
        if (
            not isinstance(self.max_concurrency, int)
            or isinstance(self.max_concurrency, bool)
            or not (1 <= self.max_concurrency <= MAX_CONCURRENCY)
        ):
            raise ValidationError(f"max_concurrency must be an integer between 1 and {MAX_CONCURRENCY}")

    def canonical_payload_dict(self) -> dict[str, Any]:
        """Return canonical dict used for deterministic idempotency hashing."""
        return {
            "schema_version": self.schema_version,
            "source_url": self.source_url.strip(),
            "destination_name": self.destination_name,
            "hash_algorithm": self.hash_algorithm.value,
            "expected_checksum": self.expected_checksum.strip().lower() if self.expected_checksum else None,
            "chunk_size": self.chunk_size,
            "byte_range": self.byte_range.to_dict() if self.byte_range else None,
            "resume_offset": self.resume_offset,
            "max_concurrency": self.max_concurrency,
            "metadata": dict(sorted(self.metadata)),
        }

    def canonical_payload_hash(self) -> str:
        """Compute deterministic SHA-256 fingerprint of the canonical request payload."""
        encoded = json.dumps(self.canonical_payload_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str = "",
    ) -> FetchRequest:
        if not isinstance(data, dict):
            raise ValidationError("Request body must be a JSON object")
        raw_algo = data.get("hash_algorithm", HashAlgorithm.BLAKE3.value)
        try:
            algo = HashAlgorithm(str(raw_algo).lower())
        except ValueError as exc:
            raise ValidationError(
                f"Unsupported hash_algorithm '{raw_algo}'; expected one of {[a.value for a in HashAlgorithm]}"
            ) from exc
        raw_range = data.get("byte_range")
        byte_range = ByteRange.from_dict(raw_range) if raw_range is not None else None
        raw_meta = data.get("metadata", {})
        if not isinstance(raw_meta, dict):
            raise ValidationError("metadata must be a JSON object of string key-value pairs")
        meta_items: list[tuple[str, str]] = []
        for k, v in raw_meta.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValidationError("metadata keys and values must be strings")
            meta_items.append((k, v))
        return cls(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            source_url=data.get("source_url", ""),
            destination_name=data.get("destination_name", ""),
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            hash_algorithm=algo,
            expected_checksum=data.get("expected_checksum"),
            chunk_size=data.get("chunk_size", DEFAULT_CHUNK_SIZE),
            byte_range=byte_range,
            resume_offset=data.get("resume_offset", 0),
            max_concurrency=data.get("max_concurrency", 4),
            correlation_id=correlation_id or str(uuid.uuid4()),
            metadata=tuple(sorted(meta_items)),
        )


@dataclass(frozen=True, slots=True)
class ChunkCheckpoint:
    """Verified resumable byte-range chunk checkpoint."""

    index: int
    offset: int
    length: int
    digest_hex: str
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "offset": self.offset,
            "length": self.length,
            "digest_hex": self.digest_hex,
            "verified": self.verified,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Structured error envelope required by OWN-18 / [SES-2]."""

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
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class JobRecord:
    """SQLite entity row for supervideodownloader_core_f02_state_f02."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: JobStatus
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def payload_dict(self) -> dict[str, Any]:
        return json.loads(self.payload_json)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status.value,
            "payload": self.payload_dict(),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class StreamFrame:
    """Progress/checkpoint frame supporting both async SSE and gRPC-style bidirectional framing."""

    frame_type: StreamFrameType
    sequence: int
    job_id: str
    tenant_id: str
    status: JobStatus
    bytes_downloaded: int
    total_bytes: int
    chunks_completed: int
    total_chunks: int
    concurrency_window: int
    timestamp: str
    audit_checksum: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "frame_type": self.frame_type.value,
            "sequence": self.sequence,
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "status": self.status.value,
            "bytes_downloaded": self.bytes_downloaded,
            "total_bytes": self.total_bytes,
            "chunks_completed": self.chunks_completed,
            "total_chunks": self.total_chunks,
            "concurrency_window": self.concurrency_window,
            "timestamp": self.timestamp,
            "audit_checksum": self.audit_checksum,
            "detail": self.detail,
        }

    def to_sse(self) -> str:
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return f"id: {self.sequence}\nevent: {self.frame_type.value}\ndata: {payload}\n\n"

    def to_grpc_frame(self) -> bytes:
        """Encode as a 5-byte length-prefixed gRPC frame (1-byte compressed flag + 4-byte uint32 length)."""
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return _GRPC_HEADER_STRUCT.pack(0, len(payload)) + payload

    @classmethod
    def from_grpc_frame(cls, raw: bytes) -> StreamFrame:
        if len(raw) < _GRPC_HEADER_STRUCT.size:
            raise ValidationError("Truncated gRPC frame header")
        compressed, length = _GRPC_HEADER_STRUCT.unpack_from(raw, 0)
        if compressed != 0:
            raise ValidationError("Compressed gRPC frames are not supported")
        body = raw[_GRPC_HEADER_STRUCT.size : _GRPC_HEADER_STRUCT.size + length]
        if len(body) != length:
            raise ValidationError("Truncated gRPC frame payload")
        obj = json.loads(body.decode("utf-8"))
        return cls(
            frame_type=StreamFrameType(obj["frame_type"]),
            sequence=int(obj["sequence"]),
            job_id=str(obj["job_id"]),
            tenant_id=str(obj["tenant_id"]),
            status=JobStatus(obj["status"]),
            bytes_downloaded=int(obj["bytes_downloaded"]),
            total_bytes=int(obj["total_bytes"]),
            chunks_completed=int(obj["chunks_completed"]),
            total_chunks=int(obj["total_chunks"]),
            concurrency_window=int(obj["concurrency_window"]),
            timestamp=str(obj["timestamp"]),
            audit_checksum=str(obj["audit_checksum"]),
            detail=str(obj.get("detail", "")),
        )


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    """OWN-18 CloudEvents v1.0 envelope for com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1."""

    id: str
    subject: str
    time: str
    aethertenantid: str
    aethercorrelationid: str
    aetherauditchecksum: str
    data: dict[str, Any]
    specversion: str = "1.0"
    source: str = ENDPOINT_PATH
    type: str = CLOUDEVENT_TYPE
    datacontenttype: str = "application/json"
    aetherowner: str = CONTRACT_OWNER
    aetherfeature: str = FEATURE_ID
    aethercontractversion: str = CONTRACT_FROZEN_WINDOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "subject": self.subject,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "aethertenantid": self.aethertenantid,
            "aetherowner": self.aetherowner,
            "aetherfeature": self.aetherfeature,
            "aethercontractversion": self.aethercontractversion,
            "aethercorrelationid": self.aethercorrelationid,
            "aetherauditchecksum": self.aetherauditchecksum,
            "data": dict(self.data),
        }
