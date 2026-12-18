"""Schema, clock primitives, binary framing, and SSRF validation for R13-F03.

Owner: R13 | Contract: OWN-18 (contracts.download.rpc.v1, contracts.email.extract.v1, Q2-27)
Legal/Payment Entity Isolation: P8
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({SCHEMA_VERSION})

CONTRACT_OWNER = "R13"
OWN_ID = "OWN-18"
CONTRACT_REFS: tuple[str, ...] = (
    "contracts.download.rpc.v1",
    "contracts.email.extract.v1",
)
CONTRACT_FROZEN_RELEASE = "Q2-27"
LEGAL_ENTITY_ISOLATION = "P8"

CLOUDEVENT_SPECVERSION = "1.0"
CLOUDEVENT_TYPE = "com.aether.r13.hls_dash_encrypted_stream_assembler.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r13-f03/hls-dash-encrypted-stream-assembler"

REST_ENDPOINT = "/api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler"
WS_ENDPOINT_TEMPLATE = (
    "/api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/ws/{job_id}"
)
SQLITE_TABLE = "supervideodownloader_core_f03_state_f03"

BINARY_FRAME_MAGIC = b"SVDF"
BINARY_FRAME_VERSION = 1
_BINARY_HEADER_STRUCT = struct.Struct("!4sBBHQI")
_BINARY_TRAILER_LEN = 32

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_EXACT_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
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


class ManifestFormat(StrEnum):
    HLS = "hls"
    DASH = "dash"


class EncryptionMethod(StrEnum):
    NONE = "NONE"
    AES_128 = "AES-128"
    SAMPLE_AES = "SAMPLE-AES"
    CENC = "CENC"


class JobStatus(StrEnum):
    PENDING = "pending"
    ASSEMBLING = "assembling"
    COMPACTED = "compacted"
    COMPLETED = "completed"
    DEGRADED_FALLBACK = "degraded_fallback"
    FAILED = "failed"


class ErrorCode(StrEnum):
    VALIDATION_ERROR = "VALIDATION_ERROR"
    SSRF_BLOCKED = "SSRF_BLOCKED"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    NOT_FOUND = "NOT_FOUND"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    TAMPER_DETECTED = "TAMPER_DETECTED"
    OWN18_PROVIDER_UNAVAILABLE = "OWN18_PROVIDER_UNAVAILABLE"


class BinaryFrameType(StrEnum):
    DELTA = "delta"
    SNAPSHOT = "snapshot"
    HEARTBEAT = "heartbeat"
    ERROR = "error"


_FRAME_TYPE_TO_BYTE: dict[BinaryFrameType, int] = {
    BinaryFrameType.DELTA: 1,
    BinaryFrameType.SNAPSHOT: 2,
    BinaryFrameType.HEARTBEAT: 3,
    BinaryFrameType.ERROR: 4,
}
_BYTE_TO_FRAME_TYPE: dict[int, BinaryFrameType] = {
    code: frame_type for frame_type, code in _FRAME_TYPE_TO_BYTE.items()
}


class AssemblerError(Exception):
    """Base structured exception for R13-F03 stream assembler."""

    def __init__(
        self,
        message: str,
        *,
        code: ErrorCode | str = ErrorCode.VALIDATION_ERROR,
        status_code: int = 400,
        retryable: bool = False,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = str(code)
        self.message = message
        self.status_code = status_code
        self.retryable = retryable
        self.degraded_fallback_used = degraded_fallback_used
        self.correlation_id = correlation_id
        self.details: dict[str, Any] = dict(details or {})

    def to_envelope(self, *, correlation_id: str | None = None) -> StructuredErrorEnvelope:
        return StructuredErrorEnvelope(
            code=self.code,
            message=self.message,
            retryable=self.retryable,
            degraded_fallback_used=self.degraded_fallback_used,
            correlation_id=correlation_id or self.correlation_id,
            details=dict(self.details),
        )


class ValidationError(AssemblerError):
    def __init__(
        self,
        message: str,
        *,
        code: ErrorCode | str = ErrorCode.VALIDATION_ERROR,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code=code,
            status_code=400,
            retryable=False,
            correlation_id=correlation_id,
            details=details,
        )


class SSRFBlockedError(ValidationError):
    def __init__(
        self,
        message: str,
        *,
        url: str,
        reason: str,
        correlation_id: str = "",
    ) -> None:
        super().__init__(
            message,
            code=ErrorCode.SSRF_BLOCKED,
            correlation_id=correlation_id,
            details={"url": url, "reason": reason},
        )


class IdempotencyConflictError(AssemblerError):
    def __init__(
        self,
        message: str,
        *,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str = "",
    ) -> None:
        super().__init__(
            message,
            code=ErrorCode.IDEMPOTENCY_CONFLICT,
            status_code=409,
            retryable=False,
            correlation_id=correlation_id,
            details={"tenant_id": tenant_id, "idempotency_key": idempotency_key},
        )


class NotFoundError(AssemblerError):
    def __init__(
        self,
        message: str = "Stream assembly job not found",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code=ErrorCode.NOT_FOUND,
            status_code=404,
            retryable=False,
            correlation_id=correlation_id,
            details=details,
        )


class UnauthorizedError(AssemblerError):
    def __init__(self, message: str = "Authentication required", *, correlation_id: str = "") -> None:
        super().__init__(
            message,
            code=ErrorCode.UNAUTHORIZED,
            status_code=401,
            retryable=False,
            correlation_id=correlation_id,
        )


class ForbiddenError(AssemblerError):
    def __init__(
        self,
        message: str = "Access denied",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code=ErrorCode.FORBIDDEN,
            status_code=403,
            retryable=False,
            correlation_id=correlation_id,
            details=details,
        )


class AuditTamperError(AssemblerError):
    def __init__(
        self,
        message: str,
        *,
        job_id: str,
        expected_checksum: str,
        actual_checksum: str,
        correlation_id: str = "",
    ) -> None:
        super().__init__(
            message,
            code=ErrorCode.TAMPER_DETECTED,
            status_code=500,
            retryable=False,
            correlation_id=correlation_id,
            details={
                "job_id": job_id,
                "expected_checksum": expected_checksum,
                "actual_checksum": actual_checksum,
            },
        )


class ProviderUnavailableError(AssemblerError):
    def __init__(
        self,
        message: str,
        *,
        retryable: bool = True,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code=ErrorCode.OWN18_PROVIDER_UNAVAILABLE,
            status_code=503,
            retryable=retryable,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp using timezone-aware datetime."""
    return datetime.now(UTC).isoformat()


def validate_safe_url(url: str, *, correlation_id: str = "") -> str:
    """Validate an external HTTP(S) URL against SSRF targets.

    Blocks non-http(s) schemes, embedded credentials, loopback, private,
    link-local, CGNAT, multicast, reserved, unspecified, and cloud metadata endpoints.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("URL must be a non-empty string", correlation_id=correlation_id)

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(
            f"Disallowed URL scheme: {scheme or '<empty>'}",
            url=cleaned,
            reason="non_http_scheme",
            correlation_id=correlation_id,
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(
            "Credentials in URL are not permitted",
            url=cleaned,
            reason="embedded_credentials",
            correlation_id=correlation_id,
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(
            "URL must contain a valid hostname",
            url=cleaned,
            reason="missing_hostname",
            correlation_id=correlation_id,
        )

    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOSTNAME_SUFFIXES
    ):
        raise SSRFBlockedError(
            f"Blocked internal or metadata hostname: {hostname}",
            url=cleaned,
            reason="blocked_hostname",
            correlation_id=correlation_id,
        )

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if (
            str(ip_obj) in _BLOCKED_EXACT_IPS
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK)
        ):
            raise SSRFBlockedError(
                f"Blocked non-public IP address: {ip_obj}",
                url=cleaned,
                reason="non_public_ip",
                correlation_id=correlation_id,
            )

    return cleaned


@dataclass(frozen=True, slots=True)
class LamportClock:
    """Immutable Lamport logical clock for causal ordering."""

    counter: int = 0
    node_id: str = "node-primary"

    def tick(self) -> LamportClock:
        return LamportClock(counter=self.counter + 1, node_id=self.node_id)

    def merge(self, remote_counter: int) -> LamportClock:
        if remote_counter < 0:
            raise ValidationError("Lamport clock counter cannot be negative")
        return LamportClock(counter=max(self.counter, remote_counter) + 1, node_id=self.node_id)

    def to_dict(self) -> dict[str, Any]:
        return {"counter": self.counter, "node_id": self.node_id}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LamportClock:
        return cls(
            counter=int(data.get("counter", 0)),
            node_id=str(data.get("node_id", "node-primary")),
        )


@dataclass(frozen=True, slots=True)
class VectorClock:
    """Immutable vector clock stored as a sorted tuple of (node_id, counter) pairs."""

    clocks: tuple[tuple[str, int], ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, int]) -> VectorClock:
        items = tuple(sorted((str(k), int(v)) for k, v in data.items() if int(v) >= 0))
        return cls(clocks=items)

    def to_dict(self) -> dict[str, int]:
        return dict(self.clocks)

    def get(self, node_id: str) -> int:
        for key, value in self.clocks:
            if key == node_id:
                return value
        return 0

    def increment(self, node_id: str) -> VectorClock:
        updated = dict(self.clocks)
        updated[node_id] = updated.get(node_id, 0) + 1
        return VectorClock.from_dict(updated)

    def merge(self, other: VectorClock) -> VectorClock:
        merged = dict(self.clocks)
        for node_id, count in other.clocks:
            existing = merged.get(node_id, 0)
            if count > existing:
                merged[node_id] = count
        return VectorClock.from_dict(merged)

    def happens_before(self, other: VectorClock) -> bool:
        """Return True iff self < other in strict partial causal order."""
        all_nodes = {k for k, _ in self.clocks} | {k for k, _ in other.clocks}
        strictly_less = False
        for node in all_nodes:
            left = self.get(node)
            right = other.get(node)
            if left > right:
                return False
            if left < right:
                strictly_less = True
        return strictly_less

    def concurrent_with(self, other: VectorClock) -> bool:
        if self == other:
            return False
        return not self.happens_before(other) and not other.happens_before(self)


@dataclass(frozen=True, slots=True)
class EncryptionKeyMetadata:
    method: EncryptionMethod
    key_uri: str | None = None
    iv_hex: str | None = None
    key_format: str | None = None
    key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": str(self.method),
            "key_uri": self.key_uri,
            "iv_hex": self.iv_hex,
            "key_format": self.key_format,
            "key_id": self.key_id,
        }


@dataclass(frozen=True, slots=True)
class StreamSegment:
    sequence: int
    uri: str
    duration_seconds: float
    byte_range: str | None = None
    encryption: EncryptionKeyMetadata | None = None
    payload_digest: str = ""
    decrypted_bytes_len: int = 0
    lamport_ts: int = 0
    node_id: str = "node-primary"

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "uri": self.uri,
            "duration_seconds": self.duration_seconds,
            "byte_range": self.byte_range,
            "encryption": self.encryption.to_dict() if self.encryption else None,
            "payload_digest": self.payload_digest,
            "decrypted_bytes_len": self.decrypted_bytes_len,
            "lamport_ts": self.lamport_ts,
            "node_id": self.node_id,
        }


@dataclass(frozen=True, slots=True)
class ParsedManifest:
    manifest_format: ManifestFormat
    manifest_url: str
    target_duration: float
    media_sequence: int
    is_encrypted: bool
    encryption_methods: tuple[EncryptionMethod, ...]
    segments: tuple[StreamSegment, ...]
    raw_checksum: str


@dataclass(frozen=True, slots=True)
class StreamDelta:
    job_id: str
    tenant_id: str
    sequence: int
    lamport_ts: int
    vector_clock: VectorClock
    node_id: str
    segment_uri: str
    status: str
    decrypted_digest: str
    byte_length: int
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "sequence": self.sequence,
            "lamport_ts": self.lamport_ts,
            "vector_clock": self.vector_clock.to_dict(),
            "node_id": self.node_id,
            "segment_uri": self.segment_uri,
            "status": self.status,
            "decrypted_digest": self.decrypted_digest,
            "byte_length": self.byte_length,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StreamDelta:
        return cls(
            job_id=str(data["job_id"]),
            tenant_id=str(data["tenant_id"]),
            sequence=int(data["sequence"]),
            lamport_ts=int(data["lamport_ts"]),
            vector_clock=VectorClock.from_dict(data.get("vector_clock", {})),
            node_id=str(data.get("node_id", "node-primary")),
            segment_uri=str(data["segment_uri"]),
            status=str(data.get("status", "assembled")),
            decrypted_digest=str(data["decrypted_digest"]),
            byte_length=int(data.get("byte_length", 0)),
            recorded_at=str(data.get("recorded_at", utc_now_iso())),
        )


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    code: str
    message: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class CompactedSnapshot:
    job_id: str
    tenant_id: str
    idempotency_key: str
    manifest_format: ManifestFormat
    manifest_url: str
    status: JobStatus
    lamport_ts: int
    vector_clock: VectorClock
    total_segments: int
    assembled_segments: int
    total_bytes: int
    assembled_digest: str
    degraded_fallback_used: bool
    audit_checksum: str
    compacted_at: str
    segment_digests: tuple[tuple[int, str], ...] = ()
    error_envelope: StructuredErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "manifest_format": str(self.manifest_format),
            "manifest_url": self.manifest_url,
            "status": str(self.status),
            "lamport_ts": self.lamport_ts,
            "vector_clock": self.vector_clock.to_dict(),
            "total_segments": self.total_segments,
            "assembled_segments": self.assembled_segments,
            "total_bytes": self.total_bytes,
            "assembled_digest": self.assembled_digest,
            "degraded_fallback_used": self.degraded_fallback_used,
            "audit_checksum": self.audit_checksum,
            "compacted_at": self.compacted_at,
            "segment_digests": [
                {"sequence": seq, "digest": digest} for seq, digest in self.segment_digests
            ],
        }
        if self.error_envelope is not None:
            payload["error_envelope"] = self.error_envelope.to_dict()
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CompactedSnapshot:
        raw_env = data.get("error_envelope")
        error_envelope = (
            StructuredErrorEnvelope(
                code=str(raw_env["code"]),
                message=str(raw_env.get("message", "")),
                retryable=bool(raw_env.get("retryable", False)),
                degraded_fallback_used=bool(raw_env.get("degraded_fallback_used", False)),
                correlation_id=str(raw_env.get("correlation_id", "")),
                details=dict(raw_env.get("details", {})),
            )
            if isinstance(raw_env, Mapping)
            else None
        )
        seg_digests = tuple(
            (int(item["sequence"]), str(item["digest"]))
            for item in data.get("segment_digests", ())
        )
        return cls(
            job_id=str(data["job_id"]),
            tenant_id=str(data["tenant_id"]),
            idempotency_key=str(data["idempotency_key"]),
            manifest_format=ManifestFormat(str(data["manifest_format"])),
            manifest_url=str(data["manifest_url"]),
            status=JobStatus(str(data["status"])),
            lamport_ts=int(data["lamport_ts"]),
            vector_clock=VectorClock.from_dict(data.get("vector_clock", {})),
            total_segments=int(data["total_segments"]),
            assembled_segments=int(data["assembled_segments"]),
            total_bytes=int(data["total_bytes"]),
            assembled_digest=str(data["assembled_digest"]),
            degraded_fallback_used=bool(data.get("degraded_fallback_used", False)),
            audit_checksum=str(data["audit_checksum"]),
            compacted_at=str(data["compacted_at"]),
            segment_digests=seg_digests,
            error_envelope=error_envelope,
        )


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    specversion: str
    id: str
    source: str
    type: str
    time: str
    datacontenttype: str
    subject: str
    tenantid: str
    correlationid: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "subject": self.subject,
            "tenantid": self.tenantid,
            "correlationid": self.correlationid,
            "data": dict(self.data),
        }


@dataclass(frozen=True, slots=True)
class AssembleStreamRequest:
    tenant_id: str
    idempotency_key: str
    manifest_url: str
    manifest_format: ManifestFormat
    schema_version: str = SCHEMA_VERSION
    manifest_content: str | None = None
    decryption_key_hex: str | None = None
    correlation_id: str = ""
    node_id: str = "node-primary"
    metadata: tuple[tuple[str, str], ...] = ()

    def validate(self) -> None:
        if self.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValidationError(
                f"Unsupported schema_version '{self.schema_version}'; expected '{SCHEMA_VERSION}'",
                correlation_id=self.correlation_id,
                details={"schema_version": self.schema_version},
            )
        if not self.tenant_id or not self.tenant_id.strip():
            raise ValidationError("tenant_id is required", correlation_id=self.correlation_id)
        if not self.idempotency_key or not self.idempotency_key.strip():
            raise ValidationError("idempotency_key is required", correlation_id=self.correlation_id)
        if len(self.idempotency_key) > 256:
            raise ValidationError(
                "idempotency_key exceeds maximum length of 256",
                correlation_id=self.correlation_id,
            )
        validate_safe_url(self.manifest_url, correlation_id=self.correlation_id)
        if self.decryption_key_hex is not None:
            cleaned_key = self.decryption_key_hex.removeprefix("0x").removeprefix("0X")
            try:
                raw_key = bytes.fromhex(cleaned_key)
            except ValueError as exc:
                raise ValidationError(
                    "decryption_key_hex must be valid hexadecimal",
                    correlation_id=self.correlation_id,
                ) from exc
            if len(raw_key) not in {16, 24, 32}:
                raise ValidationError(
                    "decryption_key_hex must decode to 16, 24, or 32 bytes",
                    correlation_id=self.correlation_id,
                )

    def canonical_fingerprint(self) -> str:
        """Return a deterministic SHA-256 hash of the business payload for idempotency checks."""
        canonical = {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "manifest_url": self.manifest_url,
            "manifest_format": str(self.manifest_format),
            "manifest_content": self.manifest_content,
            "decryption_key_hex": self.decryption_key_hex,
            "node_id": self.node_id,
            "metadata": dict(self.metadata),
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, Any],
        *,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str = "",
    ) -> AssembleStreamRequest:
        raw_format = payload.get("manifest_format")
        try:
            manifest_format = ManifestFormat(str(raw_format).lower())
        except ValueError as exc:
            raise ValidationError(
                f"Invalid manifest_format '{raw_format}'; expected 'hls' or 'dash'",
                correlation_id=correlation_id,
                details={"manifest_format": raw_format},
            ) from exc

        raw_metadata = payload.get("metadata") or {}
        if not isinstance(raw_metadata, Mapping):
            raise ValidationError("metadata must be an object", correlation_id=correlation_id)

        req = cls(
            tenant_id=tenant_id.strip(),
            idempotency_key=idempotency_key.strip(),
            manifest_url=str(payload.get("manifest_url", "")),
            manifest_format=manifest_format,
            schema_version=str(payload.get("schema_version", "")),
            manifest_content=(
                str(payload["manifest_content"])
                if payload.get("manifest_content") is not None
                else None
            ),
            decryption_key_hex=(
                str(payload["decryption_key_hex"])
                if payload.get("decryption_key_hex") is not None
                else None
            ),
            correlation_id=correlation_id or str(payload.get("correlation_id", "")),
            node_id=str(payload.get("node_id", "node-primary")),
            metadata=tuple(sorted((str(k), str(v)) for k, v in raw_metadata.items())),
        )
        req.validate()
        return req


@dataclass(frozen=True, slots=True)
class BinaryFrame:
    """Integrity-protected binary frame for WebSocket delta/snapshot streaming."""

    frame_type: BinaryFrameType
    lamport_ts: int
    payload: bytes
    flags: int = 0

    def encode(self) -> bytes:
        type_byte = _FRAME_TYPE_TO_BYTE[self.frame_type]
        header = _BINARY_HEADER_STRUCT.pack(
            BINARY_FRAME_MAGIC,
            BINARY_FRAME_VERSION,
            type_byte,
            self.flags,
            self.lamport_ts,
            len(self.payload),
        )
        body = header + self.payload
        digest = hashlib.sha256(body).digest()
        return body + digest

    @classmethod
    def decode(cls, raw: bytes) -> BinaryFrame:
        min_len = _BINARY_HEADER_STRUCT.size + _BINARY_TRAILER_LEN
        if len(raw) < min_len:
            raise ValidationError("Binary frame too short")

        header_bytes = raw[: _BINARY_HEADER_STRUCT.size]
        magic, version, type_byte, flags, lamport_ts, payload_len = _BINARY_HEADER_STRUCT.unpack(
            header_bytes
        )
        if magic != BINARY_FRAME_MAGIC:
            raise ValidationError("Invalid binary frame magic header")
        if version != BINARY_FRAME_VERSION:
            raise ValidationError(f"Unsupported binary frame version: {version}")
        if type_byte not in _BYTE_TO_FRAME_TYPE:
            raise ValidationError(f"Unknown binary frame type: {type_byte}")

        expected_total = _BINARY_HEADER_STRUCT.size + payload_len + _BINARY_TRAILER_LEN
        if len(raw) != expected_total:
            raise ValidationError(
                f"Binary frame length mismatch: expected {expected_total}, got {len(raw)}"
            )

        body = raw[:-_BINARY_TRAILER_LEN]
        received_digest = raw[-_BINARY_TRAILER_LEN:]
        computed_digest = hashlib.sha256(body).digest()
        if received_digest != computed_digest:
            raise ValidationError("Binary frame SHA-256 integrity check failed")

        payload = raw[_BINARY_HEADER_STRUCT.size : -_BINARY_TRAILER_LEN]
        return cls(
            frame_type=_BYTE_TO_FRAME_TYPE[type_byte],
            lamport_ts=lamport_ts,
            payload=payload,
            flags=flags,
        )

    @classmethod
    def from_json_payload(
        cls,
        frame_type: BinaryFrameType,
        lamport_ts: int,
        data: Mapping[str, Any],
        *,
        flags: int = 0,
    ) -> BinaryFrame:
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return cls(frame_type=frame_type, lamport_ts=lamport_ts, payload=encoded, flags=flags)

    def decode_json_payload(self) -> dict[str, Any]:
        return json.loads(self.payload.decode("utf-8"))
