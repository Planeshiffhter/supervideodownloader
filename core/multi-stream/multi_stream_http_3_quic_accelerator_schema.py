from __future__ import annotations

import hashlib
import heapq
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from app.checksum import (
    ALGORITHMS,
    COMMON_ALGORITHMS,
    SHAKE_LENGTHS,
    matchChecksum,
    parseChecksum,
    toChecksum,
)

SCHEMA_VERSION = "2026-q2-v1"
SUPPORTED_SCHEMA_VERSIONS = frozenset({"2026-q2-v1"})
EVENT_TYPE = "com.aether.r13.multi_stream_http_3_quic_accelerator.v1"
CONTRACT_DOWNLOAD_RPC = "contracts.download.rpc.v1"
CONTRACT_EMAIL_EXTRACT = "contracts.email.extract.v1"
MAX_DAG_NODES = 64
MAX_DAG_DEPTH = 16
MIN_STREAM_COUNT = 1
MAX_STREAM_COUNT = 32
GENESIS_CHECKSUM = "0" * 64

DEFAULT_TOTAL_BYTES = 1024 * 1024
SMALL_FALLBACK_BYTES = 64 * 1024
TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
NODE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
COMMON_ALGORITHMS_SET = frozenset(COMMON_ALGORITHMS)
ALL_ALGORITHMS_SET = frozenset(ALGORITHMS)


class JobStatus(StrEnum):
    PENDING = "PENDING"
    VALIDATED = "VALIDATED"
    COMPILED = "COMPILED"
    RUNNING = "RUNNING"
    CHECKPOINTED = "CHECKPOINTED"
    DEGRADED_FALLBACK = "DEGRADED_FALLBACK"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class TransportProtocol(StrEnum):
    HTTP3_QUIC = "HTTP3_QUIC"
    HTTP2_FALLBACK = "HTTP2_FALLBACK"
    HTTP1_OFFLINE_FALLBACK = "HTTP1_OFFLINE_FALLBACK"


VALID_TRANSITIONS: dict[JobStatus | None, frozenset[JobStatus]] = {
    None: frozenset({JobStatus.PENDING}),
    JobStatus.PENDING: frozenset({JobStatus.VALIDATED, JobStatus.FAILED, JobStatus.CANCELLED}),
    JobStatus.VALIDATED: frozenset({JobStatus.COMPILED, JobStatus.FAILED, JobStatus.CANCELLED}),
    JobStatus.COMPILED: frozenset(
        {
            JobStatus.RUNNING,
            JobStatus.DEGRADED_FALLBACK,
            JobStatus.FAILED,
            JobStatus.CANCELLED,
        }
    ),
    JobStatus.RUNNING: frozenset(
        {
            JobStatus.CHECKPOINTED,
            JobStatus.DEGRADED_FALLBACK,
            JobStatus.COMPLETED,
            JobStatus.FAILED,
            JobStatus.CANCELLED,
        }
    ),
    JobStatus.CHECKPOINTED: frozenset(
        {
            JobStatus.RUNNING,
            JobStatus.CHECKPOINTED,
            JobStatus.DEGRADED_FALLBACK,
            JobStatus.COMPLETED,
            JobStatus.FAILED,
            JobStatus.CANCELLED,
        }
    ),
    JobStatus.DEGRADED_FALLBACK: frozenset(
        {
            JobStatus.CHECKPOINTED,
            JobStatus.COMPLETED,
            JobStatus.FAILED,
            JobStatus.CANCELLED,
        }
    ),
    JobStatus.COMPLETED: frozenset(),
    JobStatus.FAILED: frozenset(),
    JobStatus.CANCELLED: frozenset(),
}


class SchemaValidationError(ValueError):
    def __init__(
        self,
        message: str,
        code: str = "OWN18_SCHEMA_INVALID",
        field: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.field = field


class DagComplexityError(SchemaValidationError):
    def __init__(
        self,
        message: str,
        code: str = "OWN18_DAG_COMPLEXITY_EXCEEDED",
        field: str | None = None,
    ) -> None:
        super().__init__(message, code=code, field=field)


class StateTransitionError(ValueError):
    def __init__(
        self,
        message: str,
        code: str = "OWN18_INVALID_STATE_TRANSITION",
    ) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    code: str = "OWN18_PROVIDER_UNAVAILABLE"
    message: str = ""
    retryable: bool = True
    degraded_fallback_used: bool = False
    correlation_id: str = ""
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details) if self.details is not None else {},
        }


@dataclass(frozen=True, slots=True)
class DagNode:
    node_id: str
    url: str
    byte_start: int
    byte_end: int
    depends_on: tuple[str, ...] = ()
    priority: int = 0
    expected_checksum: str | None = None
    checksum_algorithm: str = "sha256"

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "url": self.url,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "depends_on": list(self.depends_on),
            "priority": self.priority,
            "expected_checksum": self.expected_checksum,
            "checksum_algorithm": self.checksum_algorithm,
        }


@dataclass(frozen=True, slots=True)
class AcceleratorRequest:
    schema_version: str
    tenant_id: str
    idempotency_key: str
    source_url: str
    target_filename: str
    stream_count: int = 4
    protocol: TransportProtocol = TransportProtocol.HTTP3_QUIC
    nodes: tuple[DagNode, ...] = ()
    total_bytes: int | None = None
    expected_checksum: str | None = None
    checksum_algorithm: str = "sha256"
    metadata: dict[str, Any] = field(default_factory=dict)
    email_extract_ref: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "source_url": self.source_url,
            "target_filename": self.target_filename,
            "stream_count": self.stream_count,
            "protocol": str(self.protocol),
            "nodes": [node.to_dict() for node in self.nodes],
            "total_bytes": self.total_bytes,
            "expected_checksum": self.expected_checksum,
            "checksum_algorithm": self.checksum_algorithm,
            "metadata": dict(self.metadata),
            "email_extract_ref": (
                dict(self.email_extract_ref) if self.email_extract_ref is not None else None
            ),
        }


@dataclass(frozen=True, slots=True)
class CompiledSegment:
    segment_id: str
    node_id: str
    url: str
    stream_index: int
    byte_start: int
    byte_end: int
    topo_rank: int
    depth: int
    depends_on: tuple[str, ...]
    protocol: TransportProtocol
    expected_checksum: str | None = None
    checksum_algorithm: str = "sha256"

    def to_dict(self) -> dict[str, Any]:
        return {
            "segment_id": self.segment_id,
            "node_id": self.node_id,
            "url": self.url,
            "stream_index": self.stream_index,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "topo_rank": self.topo_rank,
            "depth": self.depth,
            "depends_on": list(self.depends_on),
            "protocol": str(self.protocol),
            "expected_checksum": self.expected_checksum,
            "checksum_algorithm": self.checksum_algorithm,
        }


@dataclass(frozen=True, slots=True)
class CompiledPlan:
    plan_id: str
    tenant_id: str
    idempotency_key: str
    protocol: TransportProtocol
    stream_count: int
    max_depth: int
    node_count: int
    topological_order: tuple[str, ...]
    segments: tuple[CompiledSegment, ...]
    plan_checksum: str
    degraded_fallback_used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "protocol": str(self.protocol),
            "stream_count": self.stream_count,
            "max_depth": self.max_depth,
            "node_count": self.node_count,
            "topological_order": list(self.topological_order),
            "segments": [segment.to_dict() for segment in self.segments],
            "plan_checksum": self.plan_checksum,
            "degraded_fallback_used": self.degraded_fallback_used,
        }


@dataclass(frozen=True, slots=True)
class StateTransition:
    job_id: str
    tenant_id: str
    from_status: JobStatus | None
    to_status: JobStatus
    sequence: int
    timestamp_utc: str
    payload_digest: str
    prev_checksum: str
    audit_checksum: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "from_status": str(self.from_status) if self.from_status is not None else None,
            "to_status": str(self.to_status),
            "sequence": self.sequence,
            "timestamp_utc": self.timestamp_utc,
            "payload_digest": self.payload_digest,
            "prev_checksum": self.prev_checksum,
            "audit_checksum": self.audit_checksum,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class CheckpointRecord:
    job_id: str
    tenant_id: str
    segment_id: str
    bytes_verified: int
    segment_checksum: str
    state_checksum: str
    timestamp_utc: str
    algorithm: str = "sha256"

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "segment_id": self.segment_id,
            "bytes_verified": self.bytes_verified,
            "segment_checksum": self.segment_checksum,
            "state_checksum": self.state_checksum,
            "timestamp_utc": self.timestamp_utc,
            "algorithm": self.algorithm,
        }


@dataclass(frozen=True, slots=True)
class JobRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: JobStatus
    payload_json: str
    audit_checksum: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": str(self.status),
            "payload_json": self.payload_json,
            "audit_checksum": self.audit_checksum,
        }


@dataclass(frozen=True, slots=True)
class AcceleratorEvent:
    event_id: str
    event_type: str
    schema_version: str
    job_id: str
    tenant_id: str
    status: JobStatus
    sequence: int
    audit_checksum: str
    progress_pct: float
    degraded_fallback_used: bool
    correlation_id: str
    timestamp_utc: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "schema_version": self.schema_version,
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "status": str(self.status),
            "sequence": self.sequence,
            "audit_checksum": self.audit_checksum,
            "progress_pct": self.progress_pct,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "timestamp_utc": self.timestamp_utc,
            "data": dict(self.data),
        }

    def to_sse_frame(self) -> str:
        event_name = self.event_type or EVENT_TYPE
        payload = canonical_json(self.to_dict())
        return f"id: {self.event_id}\nevent: {event_name}\ndata: {payload}\n\n"


def jsonDefault(value: Any) -> Any:
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=jsonDefault,
    )


def normalizeAlgorithm(algorithm: str, *, common_only: bool = False) -> str:
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise SchemaValidationError(
            "Checksum algorithm must be a non-empty string",
            field="checksum_algorithm",
        )
    normalized = algorithm.strip().lower()
    allowed = COMMON_ALGORITHMS_SET if common_only else ALL_ALGORITHMS_SET
    if normalized not in allowed:
        raise SchemaValidationError(
            f"Unsupported checksum algorithm: {algorithm}",
            field="checksum_algorithm",
        )
    return normalized


def compute_canonical_checksum(
    payload: dict[str, Any] | str | bytes,
    algorithm: str = "sha256",
) -> str:
    algo = normalizeAlgorithm(algorithm, common_only=False)
    if isinstance(payload, bytes):
        raw_bytes = payload
    elif isinstance(payload, str):
        raw_bytes = payload.encode("utf-8")
    else:
        raw_bytes = canonical_json(payload).encode("utf-8")

    hasher = hashlib.new(algo, raw_bytes)
    shake_length = SHAKE_LENGTHS.get(algo)
    digest = hasher.hexdigest(shake_length) if shake_length else hasher.hexdigest()
    return digest.lower()


async def verify_file_checksum(
    path: Path,
    expected: str,
    algorithm: str = "sha256",
) -> tuple[bool, str]:
    algo = normalizeAlgorithm(algorithm, common_only=False)
    file_path = Path(path)
    actual = (await toChecksum(file_path, algo, lambda _progress: None)).lower()
    normalized_expected = parseChecksum(expected)
    matched = matchChecksum({algo: actual}, normalized_expected)
    return (matched == algo and bool(normalized_expected), actual)


def computeTransitionChecksumFromDigest(
    job_id: str,
    tenant_id: str,
    from_status: JobStatus | None,
    to_status: JobStatus,
    sequence: int,
    payload_digest: str,
    prev_checksum: str,
) -> str:
    envelope = {
        "from_status": str(from_status) if from_status is not None else None,
        "job_id": job_id,
        "payload_digest": payload_digest,
        "prev_checksum": prev_checksum,
        "sequence": sequence,
        "tenant_id": tenant_id,
        "to_status": str(to_status),
    }
    return compute_canonical_checksum(envelope, "sha256")


def compute_transition_checksum(
    job_id: str,
    tenant_id: str,
    from_status: JobStatus | None,
    to_status: JobStatus,
    sequence: int,
    payload_json: str,
    prev_checksum: str,
) -> str:
    payload_digest = compute_canonical_checksum(payload_json, "sha256")
    return computeTransitionChecksumFromDigest(
        job_id=job_id,
        tenant_id=tenant_id,
        from_status=from_status,
        to_status=to_status,
        sequence=sequence,
        payload_digest=payload_digest,
        prev_checksum=prev_checksum,
    )


def verify_transition_chain(
    transitions: Sequence[StateTransition],
    payload_jsons: Sequence[str] | None = None,
) -> bool:
    if payload_jsons is not None and len(payload_jsons) != len(transitions):
        return False
    if not transitions:
        return True

    expected_prev_checksum = GENESIS_CHECKSUM
    expected_from_status: JobStatus | None = None
    expected_job_id = transitions[0].job_id
    expected_tenant_id = transitions[0].tenant_id

    for idx, transition in enumerate(transitions):
        if transition.sequence != idx:
            return False
        if transition.job_id != expected_job_id or transition.tenant_id != expected_tenant_id:
            return False
        if transition.from_status != expected_from_status:
            return False
        allowed_targets = VALID_TRANSITIONS.get(transition.from_status, frozenset())
        if transition.to_status not in allowed_targets:
            return False
        if transition.prev_checksum != expected_prev_checksum:
            return False

        if payload_jsons is not None:
            expected_digest = compute_canonical_checksum(payload_jsons[idx], "sha256")
            if transition.payload_digest != expected_digest:
                return False

        expected_checksum = computeTransitionChecksumFromDigest(
            job_id=transition.job_id,
            tenant_id=transition.tenant_id,
            from_status=transition.from_status,
            to_status=transition.to_status,
            sequence=transition.sequence,
            payload_digest=transition.payload_digest,
            prev_checksum=transition.prev_checksum,
        )
        if transition.audit_checksum != expected_checksum:
            return False

        expected_prev_checksum = transition.audit_checksum
        expected_from_status = transition.to_status

    return True


def isStrictInt(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parseProtocol(raw_protocol: Any) -> TransportProtocol:
    if raw_protocol is None:
        return TransportProtocol.HTTP3_QUIC
    if isinstance(raw_protocol, TransportProtocol):
        return raw_protocol
    if isinstance(raw_protocol, str):
        candidate = raw_protocol.strip()
        for member in TransportProtocol:
            if candidate == member.value or candidate.upper() == member.name:
                return member
    raise SchemaValidationError(
        f"Invalid transport protocol: {raw_protocol!r}",
        field="protocol",
    )


def parseDagNode(raw_node: Any, index: int, default_algorithm: str) -> DagNode:
    field_prefix = f"nodes[{index}]"
    if isinstance(raw_node, DagNode):
        node_dict = raw_node.to_dict()
    elif isinstance(raw_node, dict):
        node_dict = raw_node
    else:
        raise SchemaValidationError(
            f"Node at index {index} must be an object",
            field=field_prefix,
        )

    node_id = node_dict.get("node_id")
    if not isinstance(node_id, str) or not NODE_ID_PATTERN.fullmatch(node_id):
        raise SchemaValidationError(
            f"Invalid node_id at index {index}",
            field=f"{field_prefix}.node_id",
        )

    url = node_dict.get("url")
    if not isinstance(url, str) or not url.strip():
        raise SchemaValidationError(
            f"Node {node_id} requires a non-empty url",
            field=f"{field_prefix}.url",
        )

    byte_start = node_dict.get("byte_start")
    byte_end = node_dict.get("byte_end")
    if not isStrictInt(byte_start) or byte_start < 0:
        raise SchemaValidationError(
            f"Node {node_id} byte_start must be an integer >= 0",
            field=f"{field_prefix}.byte_start",
        )
    if not isStrictInt(byte_end) or byte_end < byte_start:
        raise SchemaValidationError(
            f"Node {node_id} byte_end must be an integer >= byte_start",
            field=f"{field_prefix}.byte_end",
        )

    raw_depends = node_dict.get("depends_on", ())
    if raw_depends is None:
        raw_depends = ()
    if not isinstance(raw_depends, (list, tuple)):
        raise SchemaValidationError(
            f"Node {node_id} depends_on must be a list of node IDs",
            field=f"{field_prefix}.depends_on",
        )
    depends_list: list[str] = []
    for dep in raw_depends:
        if not isinstance(dep, str) or not NODE_ID_PATTERN.fullmatch(dep):
            raise SchemaValidationError(
                f"Node {node_id} has invalid dependency ID: {dep!r}",
                field=f"{field_prefix}.depends_on",
            )
        depends_list.append(dep)

    priority = node_dict.get("priority", 0)
    if priority is None:
        priority = 0
    if not isStrictInt(priority):
        raise SchemaValidationError(
            f"Node {node_id} priority must be an integer",
            field=f"{field_prefix}.priority",
        )

    expected_checksum = node_dict.get("expected_checksum")
    if expected_checksum is not None:
        if not isinstance(expected_checksum, str) or not expected_checksum.strip():
            raise SchemaValidationError(
                f"Node {node_id} expected_checksum must be a non-empty string",
                field=f"{field_prefix}.expected_checksum",
            )
        expected_checksum = parseChecksum(expected_checksum)

    raw_algo = node_dict.get("checksum_algorithm")
    node_algo = (
        default_algorithm
        if raw_algo is None
        else normalizeAlgorithm(raw_algo, common_only=True)
    )

    return DagNode(
        node_id=node_id,
        url=url.strip(),
        byte_start=byte_start,
        byte_end=byte_end,
        depends_on=tuple(depends_list),
        priority=priority,
        expected_checksum=expected_checksum,
        checksum_algorithm=node_algo,
    )


def validateEmailExtractRef(ref: Any, tenant_id: str | None = None) -> dict[str, Any]:
    if not isinstance(ref, dict):
        raise SchemaValidationError(
            "email_extract_ref must be an object",
            field="email_extract_ref",
        )
    if ref.get("schema_version") != CONTRACT_EMAIL_EXTRACT:
        raise SchemaValidationError(
            f"email_extract_ref.schema_version must be {CONTRACT_EMAIL_EXTRACT!r}",
            field="email_extract_ref.schema_version",
        )
    message_id = ref.get("message_id")
    if not isinstance(message_id, str) or not message_id.strip():
        raise SchemaValidationError(
            "email_extract_ref.message_id must be a non-empty string",
            field="email_extract_ref.message_id",
        )
    ref_tenant = ref.get("tenant_id")
    if tenant_id is not None and ref_tenant is not None and ref_tenant != tenant_id:
        raise SchemaValidationError(
            "email_extract_ref.tenant_id must match request tenant_id",
            field="email_extract_ref.tenant_id",
        )
    attachments = ref.get("attachments")
    if not isinstance(attachments, list) or len(attachments) == 0:
        raise SchemaValidationError(
            "email_extract_ref.attachments must be a non-empty list",
            field="email_extract_ref.attachments",
        )
    for idx, att in enumerate(attachments):
        if not isinstance(att, dict):
            raise SchemaValidationError(
                f"email_extract_ref.attachments[{idx}] must be an object",
                field=f"email_extract_ref.attachments[{idx}]",
            )
        if not isinstance(att.get("source_url"), str) or not att["source_url"].strip():
            raise SchemaValidationError(
                f"email_extract_ref.attachments[{idx}].source_url must be a non-empty string",
                field=f"email_extract_ref.attachments[{idx}].source_url",
            )
        if not isinstance(att.get("filename"), str) or not att["filename"].strip():
            raise SchemaValidationError(
                f"email_extract_ref.attachments[{idx}].filename must be a non-empty string",
                field=f"email_extract_ref.attachments[{idx}].filename",
            )
    return dict(ref)


def validate_request_payload(
    raw: dict[str, Any],
    tenant_id: str,
    idempotency_key: str,
) -> AcceleratorRequest:
    if not isinstance(raw, dict):
        raise SchemaValidationError("Request payload must be a JSON object", field="payload")

    if not isinstance(tenant_id, str) or not TENANT_ID_PATTERN.fullmatch(tenant_id):
        raise SchemaValidationError(
            "tenant_id must be 1-128 characters matching [A-Za-z0-9._:-]+",
            field="tenant_id",
        )
    if "tenant_id" in raw and raw["tenant_id"] is not None and raw["tenant_id"] != tenant_id:
        raise SchemaValidationError(
            "Payload tenant_id does not match request tenant_id",
            field="tenant_id",
        )

    if (
        not isinstance(idempotency_key, str)
        or not idempotency_key.strip()
        or len(idempotency_key) > 256
    ):
        raise SchemaValidationError(
            "idempotency_key must be a non-empty string of at most 256 characters",
            field="idempotency_key",
        )
    if (
        "idempotency_key" in raw
        and raw["idempotency_key"] is not None
        and raw["idempotency_key"] != idempotency_key
    ):
        raise SchemaValidationError(
            "Payload idempotency_key does not match request idempotency_key",
            field="idempotency_key",
        )

    schema_version = raw.get("schema_version")
    if not isinstance(schema_version, str) or schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise SchemaValidationError(
            f"Unsupported schema_version: {schema_version!r}",
            field="schema_version",
        )

    source_url = raw.get("source_url")
    if not isinstance(source_url, str) or not source_url.strip():
        raise SchemaValidationError(
            "source_url must be a non-empty string",
            field="source_url",
        )
    source_url = source_url.strip()

    target_filename = raw.get("target_filename")
    if not isinstance(target_filename, str) or not target_filename.strip():
        raise SchemaValidationError(
            "target_filename must be a non-empty string",
            field="target_filename",
        )
    target_filename = target_filename.strip()
    if (
        target_filename in {".", ".."}
        or ".." in target_filename
        or "/" in target_filename
        or "\\" in target_filename
        or "\x00" in target_filename
    ):
        raise SchemaValidationError(
            "target_filename must not contain path traversal or path separators",
            field="target_filename",
        )

    stream_count = raw.get("stream_count", 4)
    if stream_count is None:
        stream_count = 4
    if (
        not isStrictInt(stream_count)
        or stream_count < MIN_STREAM_COUNT
        or stream_count > MAX_STREAM_COUNT
    ):
        raise SchemaValidationError(
            f"stream_count must be an integer between {MIN_STREAM_COUNT} and {MAX_STREAM_COUNT}",
            field="stream_count",
        )

    protocol = parseProtocol(raw.get("protocol"))

    total_bytes = raw.get("total_bytes")
    if total_bytes is not None:
        if not isStrictInt(total_bytes) or total_bytes <= 0:
            raise SchemaValidationError(
                "total_bytes must be a positive integer",
                field="total_bytes",
            )

    raw_checksum_algo = raw.get("checksum_algorithm", "sha256")
    checksum_algorithm = normalizeAlgorithm(
        "sha256" if raw_checksum_algo is None else raw_checksum_algo,
        common_only=True,
    )

    expected_checksum = raw.get("expected_checksum")
    if expected_checksum is not None:
        if not isinstance(expected_checksum, str) or not expected_checksum.strip():
            raise SchemaValidationError(
                "expected_checksum must be a non-empty string",
                field="expected_checksum",
            )
        expected_checksum = parseChecksum(expected_checksum)

    raw_metadata = raw.get("metadata")
    if raw_metadata is None:
        metadata: dict[str, Any] = {}
    elif isinstance(raw_metadata, dict):
        metadata = dict(raw_metadata)
    else:
        raise SchemaValidationError("metadata must be an object", field="metadata")

    raw_nodes = raw.get("nodes")
    if raw_nodes is None:
        nodes: tuple[DagNode, ...] = ()
    elif isinstance(raw_nodes, (list, tuple)):
        nodes = tuple(
            parseDagNode(item, idx, checksum_algorithm) for idx, item in enumerate(raw_nodes)
        )
    else:
        raise SchemaValidationError("nodes must be a list", field="nodes")

    raw_email_ref = raw.get("email_extract_ref")
    email_extract_ref = (
        None if raw_email_ref is None else validateEmailExtractRef(raw_email_ref, tenant_id=tenant_id)
    )

    return AcceleratorRequest(
        schema_version=schema_version,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        source_url=source_url,
        target_filename=target_filename,
        stream_count=stream_count,
        protocol=protocol,
        nodes=nodes,
        total_bytes=total_bytes,
        expected_checksum=expected_checksum,
        checksum_algorithm=checksum_algorithm,
        metadata=metadata,
        email_extract_ref=email_extract_ref,
    )


class DeterministicDagCompiler:
    def __init__(
        self,
        max_nodes: int = MAX_DAG_NODES,
        max_depth: int = MAX_DAG_DEPTH,
    ) -> None:
        if not isStrictInt(max_nodes) or max_nodes < 1:
            raise ValueError("max_nodes must be a positive integer")
        if not isStrictInt(max_depth) or max_depth < 1:
            raise ValueError("max_depth must be a positive integer")
        self.max_nodes = max_nodes
        self.max_depth = max_depth

    def validate_and_compile(
        self,
        request: AcceleratorRequest,
        degraded_fallback: bool = False,
    ) -> CompiledPlan:
        effective_streams = 1 if degraded_fallback else request.stream_count
        effective_protocol = (
            TransportProtocol.HTTP1_OFFLINE_FALLBACK
            if degraded_fallback
            else request.protocol
        )

        nodes = (
            request.nodes
            if request.nodes
            else self._buildDefaultNodes(request, degraded_fallback=degraded_fallback)
        )

        if len(nodes) > self.max_nodes:
            raise DagComplexityError(
                f"DAG node count {len(nodes)} exceeds limit {self.max_nodes}",
                field="nodes",
            )

        node_map: dict[str, DagNode] = {}
        for node in nodes:
            if node.node_id in node_map:
                raise DagComplexityError(
                    f"Duplicate node_id in DAG: {node.node_id}",
                    field="nodes",
                )
            node_map[node.node_id] = node

        dependents: dict[str, list[str]] = {node.node_id: [] for node in nodes}
        in_degree: dict[str, int] = {}
        unique_deps_map: dict[str, tuple[str, ...]] = {}

        for node in nodes:
            unique_deps = tuple(dict.fromkeys(node.depends_on))
            unique_deps_map[node.node_id] = unique_deps
            for dep in unique_deps:
                if dep == node.node_id:
                    raise DagComplexityError(
                        f"Self-dependency detected on node: {node.node_id}",
                        field="nodes",
                    )
                if dep not in node_map:
                    raise DagComplexityError(
                        f"Node {node.node_id} depends on missing node: {dep}",
                        field="nodes",
                    )
                dependents[dep].append(node.node_id)
            in_degree[node.node_id] = len(unique_deps)

        ready_heap: list[tuple[int, str]] = []
        for node in nodes:
            if in_degree[node.node_id] == 0:
                heapq.heappush(ready_heap, (-node.priority, node.node_id))

        topological_order: list[str] = []
        while ready_heap:
            _neg_priority, node_id = heapq.heappop(ready_heap)
            topological_order.append(node_id)
            for child_id in dependents[node_id]:
                in_degree[child_id] -= 1
                if in_degree[child_id] == 0:
                    child_node = node_map[child_id]
                    heapq.heappush(ready_heap, (-child_node.priority, child_id))

        if len(topological_order) != len(nodes):
            raise DagComplexityError("Cycle detected in DAG", field="nodes")

        depths: dict[str, int] = {}
        for node_id in topological_order:
            deps = unique_deps_map[node_id]
            depths[node_id] = 1 if not deps else 1 + max(depths[dep] for dep in deps)

        max_depth = max(depths.values()) if depths else 0
        if max_depth > self.max_depth:
            raise DagComplexityError(
                f"DAG depth {max_depth} exceeds limit {self.max_depth}",
                field="nodes",
            )

        segments: list[CompiledSegment] = []
        for rank, node_id in enumerate(topological_order):
            node = node_map[node_id]
            segments.append(
                CompiledSegment(
                    segment_id=f"seg-{rank:03d}-{node_id}",
                    node_id=node_id,
                    url=node.url,
                    stream_index=rank % effective_streams,
                    byte_start=node.byte_start,
                    byte_end=node.byte_end,
                    topo_rank=rank,
                    depth=depths[node_id],
                    depends_on=unique_deps_map[node_id],
                    protocol=effective_protocol,
                    expected_checksum=node.expected_checksum,
                    checksum_algorithm=node.checksum_algorithm,
                )
            )

        topo_tuple = tuple(topological_order)
        segments_tuple = tuple(segments)

        plan_material = {
            "degraded_fallback_used": degraded_fallback,
            "idempotency_key": request.idempotency_key,
            "max_depth": max_depth,
            "node_count": len(segments_tuple),
            "protocol": str(effective_protocol),
            "segments": [segment.to_dict() for segment in segments_tuple],
            "stream_count": effective_streams,
            "tenant_id": request.tenant_id,
            "topological_order": list(topo_tuple),
        }
        plan_checksum = compute_canonical_checksum(plan_material, "sha256")
        plan_id = f"plan-{plan_checksum[:16]}"

        return CompiledPlan(
            plan_id=plan_id,
            tenant_id=request.tenant_id,
            idempotency_key=request.idempotency_key,
            protocol=effective_protocol,
            stream_count=effective_streams,
            max_depth=max_depth,
            node_count=len(segments_tuple),
            topological_order=topo_tuple,
            segments=segments_tuple,
            plan_checksum=plan_checksum,
            degraded_fallback_used=degraded_fallback,
        )

    def _buildDefaultNodes(
        self,
        request: AcceleratorRequest,
        *,
        degraded_fallback: bool,
    ) -> tuple[DagNode, ...]:
        total_bytes = (
            request.total_bytes if request.total_bytes is not None else DEFAULT_TOTAL_BYTES
        )
        if degraded_fallback and total_bytes <= SMALL_FALLBACK_BYTES:
            node_count = 1
        else:
            node_count = max(1, min(request.stream_count, total_bytes))

        base_size, remainder = divmod(total_bytes, node_count)
        generated: list[DagNode] = []
        cursor = 0
        for idx in range(node_count):
            chunk_size = base_size + (1 if idx < remainder else 0)
            byte_start = cursor
            byte_end = cursor + chunk_size - 1
            cursor += chunk_size
            generated.append(
                DagNode(
                    node_id=f"chunk-{idx:03d}",
                    url=request.source_url,
                    byte_start=byte_start,
                    byte_end=byte_end,
                    depends_on=(),
                    priority=0,
                    expected_checksum=None,
                    checksum_algorithm=request.checksum_algorithm,
                )
            )
        return tuple(generated)


class StateMachine:
    def transition(
        self,
        job_id: str,
        tenant_id: str,
        from_status: JobStatus | None,
        to_status: JobStatus,
        sequence: int,
        payload_json: str,
        prev_checksum: str = GENESIS_CHECKSUM,
        note: str = "",
    ) -> StateTransition:
        allowed_targets = VALID_TRANSITIONS.get(from_status, frozenset())
        if to_status not in allowed_targets:
            raise StateTransitionError(
                f"Invalid state transition from {from_status!r} to {to_status!r}"
            )
        if not isStrictInt(sequence) or sequence < 0:
            raise StateTransitionError(
                f"Transition sequence must be a non-negative integer, got {sequence!r}"
            )

        payload_digest = compute_canonical_checksum(payload_json, "sha256")
        audit_checksum = computeTransitionChecksumFromDigest(
            job_id=job_id,
            tenant_id=tenant_id,
            from_status=from_status,
            to_status=to_status,
            sequence=sequence,
            payload_digest=payload_digest,
            prev_checksum=prev_checksum,
        )
        timestamp_utc = datetime.now(UTC).isoformat()

        return StateTransition(
            job_id=job_id,
            tenant_id=tenant_id,
            from_status=from_status,
            to_status=to_status,
            sequence=sequence,
            timestamp_utc=timestamp_utc,
            payload_digest=payload_digest,
            prev_checksum=prev_checksum,
            audit_checksum=audit_checksum,
            note=note,
        )


__all__ = [
    "SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "EVENT_TYPE",
    "CONTRACT_DOWNLOAD_RPC",
    "CONTRACT_EMAIL_EXTRACT",
    "MAX_DAG_NODES",
    "MAX_DAG_DEPTH",
    "MIN_STREAM_COUNT",
    "MAX_STREAM_COUNT",
    "GENESIS_CHECKSUM",
    "JobStatus",
    "TransportProtocol",
    "VALID_TRANSITIONS",
    "SchemaValidationError",
    "DagComplexityError",
    "StateTransitionError",
    "ErrorEnvelope",
    "DagNode",
    "AcceleratorRequest",
    "CompiledSegment",
    "CompiledPlan",
    "StateTransition",
    "CheckpointRecord",
    "JobRecord",
    "AcceleratorEvent",
    "canonical_json",
    "compute_canonical_checksum",
    "verify_file_checksum",
    "compute_transition_checksum",
    "verify_transition_chain",
    "validate_request_payload",
    "DeterministicDagCompiler",
    "StateMachine",
]
