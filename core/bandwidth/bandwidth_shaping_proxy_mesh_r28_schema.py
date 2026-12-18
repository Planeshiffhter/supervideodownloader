from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from app.checksum import matchChecksum, parseChecksum

CANONICAL_OWNER = "R13"
FEATURE_ID = "R13-F06"
CONTRACT_OWNER = "OWN-18"
CONTRACT_REFS = ("contracts.download.rpc.v1", "contracts.email.extract.v1")
CONTRACT_FROZEN_CYCLE = "Q2-27"
ENTITY_ISOLATION = "P8"

SCHEMA_VERSION = "1.0"
ENDPOINT_PATH = "/api/v2/supervideodownloader/bandwidth-shaping-proxy-mesh-r28"
CLOUDEVENT_TYPE = "com.aether.r13.bandwidth_shaping_proxy_mesh_r28.v1"
CLOUDEVENT_DATASCHEMA = (
    "https://aether.local/contracts/own-18/"
    "com.aether.r13.bandwidth_shaping_proxy_mesh_r28.v1.schema.json"
)
SQLITE_TABLE = "supervideodownloader_core_f06_state_f06"
DEFAULT_MEMORY_CEILING_BYTES = 512 * 1024 * 1024  # 512 MB hard per-query ceiling
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN18_PROVIDER_UNAVAILABLE"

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
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_BLOCKED_SUFFIXES = (".internal", ".local", ".localhost", ".localdomain")
_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)$")
_OCTAL_OR_HEX_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)){1,3}$"
)


class JobStatus(StrEnum):
    PENDING = "PENDING"
    SHAPING = "SHAPING"
    COMPLETED = "COMPLETED"
    DEGRADED_FALLBACK = "DEGRADED_FALLBACK"
    FAILED = "FAILED"


class QueryPlanStrategy(StrEnum):
    BITMAP_PREFILTER_INDEX_SCAN = "BITMAP_PREFILTER_INDEX_SCAN"
    PREDICATE_PUSHDOWN_SCAN = "PREDICATE_PUSHDOWN_SCAN"
    SPILL_PAGED_SCAN = "SPILL_PAGED_SCAN"


class BandwidthMeshError(Exception):
    """Base domain exception with HTTP status and machine-readable code."""

    def __init__(self, message: str, *, status_code: int = 400, code: str = "R13_F06_ERROR") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class SchemaValidationError(BandwidthMeshError):
    def __init__(self, message: str, *, code: str = "SCHEMA_VALIDATION_ERROR") -> None:
        super().__init__(message, status_code=400, code=code)


class SSRFViolationError(SchemaValidationError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="SSRF_BLOCKED")


class IdempotencyConflictError(BandwidthMeshError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409, code="IDEMPOTENCY_CONFLICT")


class TenantNotFoundError(BandwidthMeshError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(message, status_code=404, code="NOT_FOUND")


class AuthorizationError(BandwidthMeshError):
    def __init__(self, message: str = "Access denied") -> None:
        super().__init__(message, status_code=403, code="FORBIDDEN")


class AuditTamperError(BandwidthMeshError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409, code="AUDIT_CHECKSUM_MISMATCH")


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_c_int(part: str) -> int:
    lower = part.lower()
    if lower.startswith("0x"):
        return int(lower, 16)
    if len(lower) > 1 and lower.startswith("0"):
        return int(lower, 8)
    return int(lower, 10)


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal, hex, or C-style octal IPv4 representations used in SSRF bypasses."""
    if _NUMERIC_HOST_RE.match(host):
        try:
            value = _parse_c_int(host)
            if 0 <= value <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(value)
        except ValueError:
            return None
    if _OCTAL_OR_HEX_IPV4_RE.match(host):
        parts = host.split(".")
        try:
            nums = [_parse_c_int(p) for p in parts]
        except ValueError:
            return None
        if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
            return ipaddress.IPv4Address(".".join(str(n) for n in nums))
        if len(nums) in (2, 3):
            if any(n < 0 for n in nums):
                return None
            if len(nums) == 2 and nums[0] <= 255 and nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
    return None


def _check_ip_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, field_name: str) -> None:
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
        raise SSRFViolationError(f"{field_name} targets a blocked non-public IP address: {ip}")


def validate_public_http_url(url: str, *, field_name: str = "url") -> str:
    """Strict SSRF validator allowing only public http(s) URLs."""
    if not isinstance(url, str) or not url.strip():
        raise SchemaValidationError(f"{field_name} must be a non-empty URL string")
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise SSRFViolationError(f"{field_name} contains illegal control or whitespace characters")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFViolationError(
            f"{field_name} scheme '{parsed.scheme}' is not allowed; only http and https are permitted"
        )
    if not parsed.netloc or not parsed.hostname:
        raise SchemaValidationError(f"{field_name} must include a valid hostname")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFViolationError(f"{field_name} must not embed credentials in URL")

    host = parsed.hostname.lower().rstrip(".")
    if not host:
        raise SchemaValidationError(f"{field_name} hostname is empty")
    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        raise SSRFViolationError(f"{field_name} targets a blocked internal or metadata host: {host}")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = _parse_obfuscated_ipv4(host)

    if ip_obj is not None:
        _check_ip_public(ip_obj, field_name=field_name)
    elif "." not in host:
        raise SSRFViolationError(f"{field_name} targets an unqualified internal hostname: {host}")

    return cleaned


@dataclass(frozen=True, slots=True)
class ProxyNode:
    node_id: str
    proxy_url: str
    region: str
    tenant_mask: int
    region_mask: int
    permission_mask: int
    latency_ms: float
    bandwidth_bps: int
    reliability_score: float
    healthy: bool = True
    pool_name: str = "r28-primary"
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.node_id.strip():
            raise SchemaValidationError("ProxyNode.node_id must be non-empty")
        validate_public_http_url(self.proxy_url, field_name="proxy_url")
        if self.latency_ms < 0:
            raise SchemaValidationError("ProxyNode.latency_ms must be >= 0")
        if self.bandwidth_bps <= 0:
            raise SchemaValidationError("ProxyNode.bandwidth_bps must be > 0")
        if not (0.0 <= self.reliability_score <= 1.0):
            raise SchemaValidationError("ProxyNode.reliability_score must be in [0.0, 1.0]")


@dataclass(frozen=True, slots=True)
class BandwidthShapePolicy:
    bytes_per_sec: int
    burst_bytes: int
    max_latency_ms: float | None = None
    min_bandwidth_bps: int | None = None
    min_reliability: float | None = None
    required_region: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.bytes_per_sec, bool) or self.bytes_per_sec <= 0:
            raise SchemaValidationError("policy.bytes_per_sec must be a positive integer")
        if isinstance(self.burst_bytes, bool) or self.burst_bytes <= 0:
            raise SchemaValidationError("policy.burst_bytes must be a positive integer")
        if self.burst_bytes < self.bytes_per_sec:
            raise SchemaValidationError("policy.burst_bytes must be >= policy.bytes_per_sec")
        if self.max_latency_ms is not None and self.max_latency_ms <= 0:
            raise SchemaValidationError("policy.max_latency_ms must be > 0")
        if self.min_bandwidth_bps is not None and self.min_bandwidth_bps <= 0:
            raise SchemaValidationError("policy.min_bandwidth_bps must be > 0")
        if self.min_reliability is not None and not (0.0 <= self.min_reliability <= 1.0):
            raise SchemaValidationError("policy.min_reliability must be in [0.0, 1.0]")

    def to_dict(self) -> dict[str, Any]:
        return {
            "bytes_per_sec": self.bytes_per_sec,
            "burst_bytes": self.burst_bytes,
            "max_latency_ms": self.max_latency_ms,
            "min_bandwidth_bps": self.min_bandwidth_bps,
            "min_reliability": self.min_reliability,
            "required_region": self.required_region,
        }


@dataclass(frozen=True, slots=True)
class ProxyMeshQueryRequest:
    tenant_id: str
    target_url: str
    policy: BandwidthShapePolicy
    schema_version: str = SCHEMA_VERSION
    required_permissions: tuple[str, ...] = ("proxy:read",)
    limit: int = 20
    cursor: str | None = None
    rrf_k: int = 60
    correlation_id: str = ""
    simulate_memory_bytes: int = 0

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise SchemaValidationError(
                f"Unsupported schema_version '{self.schema_version}'; expected '{SCHEMA_VERSION}'",
                code="UNSUPPORTED_SCHEMA_VERSION",
            )
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise SchemaValidationError("tenant_id must be a non-empty string")
        validate_public_http_url(self.target_url, field_name="target_url")
        if isinstance(self.limit, bool) or not (1 <= self.limit <= 200):
            raise SchemaValidationError("limit must be an integer between 1 and 200")
        if isinstance(self.rrf_k, bool) or self.rrf_k < 1:
            raise SchemaValidationError("rrf_k must be an integer >= 1")
        if isinstance(self.simulate_memory_bytes, bool) or self.simulate_memory_bytes < 0:
            raise SchemaValidationError("simulate_memory_bytes must be >= 0")

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, Any],
        *,
        tenant_id: str | None = None,
        correlation_id: str | None = None,
    ) -> ProxyMeshQueryRequest:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError("Request payload must be a JSON object")

        schema_version = raw.get("schema_version")
        if schema_version != SCHEMA_VERSION:
            raise SchemaValidationError(
                f"Unsupported or missing schema_version '{schema_version}'; expected '{SCHEMA_VERSION}'",
                code="UNSUPPORTED_SCHEMA_VERSION",
            )

        resolved_tenant = tenant_id if tenant_id is not None else raw.get("tenant_id")
        if not isinstance(resolved_tenant, str) or not resolved_tenant.strip():
            raise SchemaValidationError("tenant_id is required")

        target_url = raw.get("target_url")
        if not isinstance(target_url, str):
            raise SchemaValidationError("target_url must be a string")

        raw_policy = raw.get("policy")
        if not isinstance(raw_policy, Mapping):
            raise SchemaValidationError("policy object is required")

        bytes_per_sec = raw_policy.get("bytes_per_sec")
        burst_bytes = raw_policy.get("burst_bytes", bytes_per_sec)
        if not isinstance(bytes_per_sec, int) or isinstance(bytes_per_sec, bool):
            raise SchemaValidationError("policy.bytes_per_sec must be an integer")
        if not isinstance(burst_bytes, int) or isinstance(burst_bytes, bool):
            raise SchemaValidationError("policy.burst_bytes must be an integer")

        max_latency_raw = raw_policy.get("max_latency_ms")
        min_bw_raw = raw_policy.get("min_bandwidth_bps")
        min_rel_raw = raw_policy.get("min_reliability")
        req_region_raw = raw_policy.get("required_region")

        policy = BandwidthShapePolicy(
            bytes_per_sec=bytes_per_sec,
            burst_bytes=burst_bytes,
            max_latency_ms=float(max_latency_raw) if max_latency_raw is not None else None,
            min_bandwidth_bps=int(min_bw_raw) if min_bw_raw is not None else None,
            min_reliability=float(min_rel_raw) if min_rel_raw is not None else None,
            required_region=str(req_region_raw).strip() if req_region_raw else None,
        )

        raw_perms = raw.get("required_permissions", ("proxy:read",))
        if not isinstance(raw_perms, (list, tuple)) or not all(
            isinstance(p, str) and p.strip() for p in raw_perms
        ):
            raise SchemaValidationError("required_permissions must be a list of non-empty strings")

        limit = raw.get("limit", 20)
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise SchemaValidationError("limit must be an integer")

        rrf_k = raw.get("rrf_k", 60)
        if not isinstance(rrf_k, int) or isinstance(rrf_k, bool):
            raise SchemaValidationError("rrf_k must be an integer")

        cursor = raw.get("cursor")
        if cursor is not None and not isinstance(cursor, str):
            raise SchemaValidationError("cursor must be a string or null")

        sim_mem = raw.get("simulate_memory_bytes", 0)
        if not isinstance(sim_mem, int) or isinstance(sim_mem, bool):
            raise SchemaValidationError("simulate_memory_bytes must be an integer")

        corr = correlation_id or str(raw.get("correlation_id") or uuid.uuid4().hex)

        return cls(
            schema_version=schema_version,
            tenant_id=resolved_tenant.strip(),
            target_url=target_url,
            policy=policy,
            required_permissions=tuple(p.strip() for p in raw_perms),
            limit=limit,
            cursor=cursor,
            rrf_k=rrf_k,
            correlation_id=corr,
            simulate_memory_bytes=sim_mem,
        )

    def canonical_payload_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "target_url": self.target_url,
            "policy": self.policy.to_dict(),
            "required_permissions": list(self.required_permissions),
            "limit": self.limit,
            "cursor": self.cursor,
            "rrf_k": self.rrf_k,
        }

    def canonical_payload_json(self) -> str:
        return json.dumps(self.canonical_payload_dict(), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class RankedProxyNode:
    node_id: str
    proxy_url: str
    region: str
    pool_name: str
    latency_ms: float
    bandwidth_bps: int
    reliability_score: float
    rrf_score: float
    latency_rank: int
    bandwidth_rank: int
    reliability_rank: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "proxy_url": self.proxy_url,
            "region": self.region,
            "pool_name": self.pool_name,
            "latency_ms": self.latency_ms,
            "bandwidth_bps": self.bandwidth_bps,
            "reliability_score": self.reliability_score,
            "rrf_score": round(self.rrf_score, 8),
            "latency_rank": self.latency_rank,
            "bandwidth_rank": self.bandwidth_rank,
            "reliability_rank": self.reliability_rank,
        }


@dataclass(frozen=True, slots=True)
class QueryPlan:
    strategy: QueryPlanStrategy
    estimated_cost: float
    pushed_predicates: tuple[str, ...]
    bitmap_candidates: int
    total_nodes: int
    estimated_memory_bytes: int
    memory_ceiling_bytes: int
    spill_to_disk: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy.value,
            "estimated_cost": round(self.estimated_cost, 4),
            "pushed_predicates": list(self.pushed_predicates),
            "bitmap_candidates": self.bitmap_candidates,
            "total_nodes": self.total_nodes,
            "estimated_memory_bytes": self.estimated_memory_bytes,
            "memory_ceiling_bytes": self.memory_ceiling_bytes,
            "spill_to_disk": self.spill_to_disk,
        }


@dataclass(frozen=True, slots=True)
class BandwidthShapingRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: JobStatus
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
class StructuredErrorEnvelope:
    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: tuple[tuple[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class ProxyMeshQueryResult:
    record: BandwidthShapingRecord
    items: tuple[RankedProxyNode, ...]
    next_cursor: str | None
    has_more: bool
    total_matched: int
    plan: QueryPlan
    token_bucket_granted_bytes: int
    token_bucket_wait_ms: float
    degraded_fallback_used: bool
    error_envelope: StructuredErrorEnvelope | None
    cloudevent: dict[str, Any]
    http_status: int
    idempotent_replay: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "record": self.record.to_dict(),
            "items": [item.to_dict() for item in self.items],
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
            "total_matched": self.total_matched,
            "plan": self.plan.to_dict(),
            "bandwidth_shaping": {
                "granted_bytes": self.token_bucket_granted_bytes,
                "wait_ms": round(self.token_bucket_wait_ms, 3),
            },
            "degraded_fallback_used": self.degraded_fallback_used,
            "error_envelope": self.error_envelope.to_dict() if self.error_envelope else None,
            "cloudevent": self.cloudevent,
            "idempotent_replay": self.idempotent_replay,
        }


@dataclass(frozen=True, slots=True)
class SSEProgressEvent:
    event: str
    id: str
    data: dict[str, Any]

    def format_sse(self) -> str:
        payload = json.dumps(self.data, sort_keys=True, separators=(",", ":"))
        return f"id: {self.id}\nevent: {self.event}\ndata: {payload}\n\n"


def encode_cursor(offset: int, *, tenant_id: str, snapshot_hash: str) -> str:
    if offset < 0:
        raise SchemaValidationError("Cursor offset must be >= 0")
    raw = json.dumps(
        {"v": 1, "o": offset, "t": tenant_id, "s": snapshot_hash},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(cursor: str, *, expected_tenant_id: str) -> tuple[int, str]:
    try:
        decoded = base64.urlsafe_b64decode(cursor.encode("ascii"))
        obj = json.loads(decoded.decode("utf-8"))
    except Exception as exc:
        raise SchemaValidationError("Invalid pagination cursor") from exc

    if not isinstance(obj, dict) or obj.get("v") != 1:
        raise SchemaValidationError("Unsupported cursor version")
    offset = obj.get("o")
    cursor_tenant = obj.get("t")
    snapshot_hash = obj.get("s")
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise SchemaValidationError("Invalid cursor offset")
    if not isinstance(cursor_tenant, str) or cursor_tenant != expected_tenant_id:
        raise TenantNotFoundError("Cursor does not belong to this tenant")
    if not isinstance(snapshot_hash, str) or not snapshot_hash:
        raise SchemaValidationError("Invalid cursor snapshot hash")
    return offset, snapshot_hash


def compute_audit_checksum(
    *,
    record_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
    previous_checksum: str = "GENESIS",
) -> str:
    """Compute a deterministic SHA-256 audit checksum chained to previous_checksum."""
    canonical = json.dumps(
        {
            "prev": parseChecksum(previous_checksum),
            "id": record_id,
            "tenant_id": tenant_id,
            "idempotency_key": idempotency_key,
            "status": status,
            "payload_json": payload_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_checksum(
    record: BandwidthShapingRecord,
    *,
    previous_checksum: str = "GENESIS",
) -> bool:
    expected = compute_audit_checksum(
        record_id=record.id,
        tenant_id=record.tenant_id,
        idempotency_key=record.idempotency_key,
        status=record.status.value,
        payload_json=record.payload_json,
        previous_checksum=previous_checksum,
    )
    return matchChecksum({"sha256": expected}, record.audit_checksum) == "sha256"


def build_cloudevent(
    *,
    record: BandwidthShapingRecord,
    target_url: str,
    selected_proxy: RankedProxyNode | None,
    allocated_bytes_per_sec: int,
    burst_bytes: int,
    spilled_to_disk: bool,
    degraded_fallback_used: bool,
    correlation_id: str,
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": f"ce-{record.id}-{uuid.uuid4().hex[:8]}",
        "source": ENDPOINT_PATH,
        "type": CLOUDEVENT_TYPE,
        "subject": f"tenant/{record.tenant_id}/record/{record.id}",
        "time": record.updated_at,
        "datacontenttype": "application/json",
        "dataschema": CLOUDEVENT_DATASCHEMA,
        "data": {
            "schema_version": SCHEMA_VERSION,
            "record_id": record.id,
            "tenant_id": record.tenant_id,
            "idempotency_key": record.idempotency_key,
            "status": record.status.value,
            "target_url": target_url,
            "selected_proxy_id": selected_proxy.node_id if selected_proxy else None,
            "selected_proxy_url": selected_proxy.proxy_url if selected_proxy else None,
            "allocated_bytes_per_sec": allocated_bytes_per_sec,
            "burst_bytes": burst_bytes,
            "rrf_score": round(selected_proxy.rrf_score, 8) if selected_proxy else 0.0,
            "spilled_to_disk": spilled_to_disk,
            "degraded_fallback_used": degraded_fallback_used,
            "audit_checksum": record.audit_checksum,
            "correlation_id": correlation_id,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
        },
    }
