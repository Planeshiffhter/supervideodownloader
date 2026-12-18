"""Postgres/Object-Store Partitioning & Backup Adapter (R13-F17).

CANONICAL-OWNER (Owner: R13, Contract Tier: internal.core.v1, CloudEvent:
com.aether.r13.postgres_object_store_partitioning_backup.v1).

Implements:
- Tenant-Hash + Time-Range composite partition router with partition pruning,
  Postgres declarative partitioning DDL generation, and deterministic S3 object-store
  key prefixing (`s3://<bucket>/p{bucket:02d}/{time_slice}/{tenant_hash}/`).
- Checksummed backup & point-in-time restore engine with SHA-256 chunk manifests,
  incremental delta detection, and tamper/corruption rejection via `app.checksum`.
- `[SES-1]` Tenant isolation, `Idempotency-Key` deduplication (201/200/409),
  cross-tenant IDOR protection (404), SSRF validation on remote endpoints,
  standalone RBAC + 60s `ZedToken` read cache, and fail-closed writes.
- `[SES-2]` Circuit breaker (5 failures / 30s recovery), 3 jittered retries on
  429/5xx, structured `CORE_PROVIDER_UNAVAILABLE` error envelope, and deterministic
  local SQLite/filesystem backup fallback (<500ms).
- `[SES-3]` Non-blocking OTel span emitter (1000-event ring buffer) and static
  feature flags.
- aiohttp REST + SSE progress streaming API under
  `/api/v2/supervideodownloader/postgres-object-store-partitioning-backup`.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import random
import re
import sqlite3
import threading
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Constants & Canonical Metadata
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F17"
OWNER_REPO = "R13"
OWNERSHIP_MODE = "CANONICAL-OWNER"
CONTRACT_TIER = "internal.core.v1"
CLOUD_EVENT_TYPE = "com.aether.r13.postgres_object_store_partitioning_backup.v1"
API_BASE_PATH = "/api/v2/supervideodownloader/postgres-object-store-partitioning-backup"
CATALOG_TABLE = "supervideodownloader_storage_partition_catalog_f17"

DEFAULT_HASH_BUCKETS = 16
MAX_HASH_BUCKETS = 256
DEFAULT_CHUNK_SIZE_BYTES = 64 * 1024
DEFAULT_OTEL_BUFFER_SIZE = 1000
DEFAULT_ZEDTOKEN_TTL_SECONDS = 60.0
DEFAULT_CB_FAILURE_THRESHOLD = 5
DEFAULT_CB_RECOVERY_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY_SECONDS = 0.05

_SQL_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_TIME_SLICE_RE = re.compile(r"^([0-9]{4})-(0[1-9]|1[0-2])$")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "0.0.0.0",
        "::1",
    }
)
_BLOCKED_HOST_SUFFIXES = (".internal", ".local", ".localhost", ".localdomain")

# Standalone RBAC role -> permissions mapping
_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"partition:read"}),
    "operator": frozenset({"partition:read", "partition:write", "backup:create"}),
    "admin": frozenset({"partition:read", "partition:write", "backup:create", "backup:restore"}),
    "backup_admin": frozenset(
        {"partition:read", "partition:write", "backup:create", "backup:restore"}
    ),
}
_READ_PERMISSIONS = frozenset({"partition:read"})


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PartitionBackupError(Exception):
    """Base exception for R13-F17 partitioning and backup operations."""


class SSRFValidationError(PartitionBackupError):
    """Raised when a remote object-store or backup endpoint fails SSRF validation."""


class IdempotencyConflictError(PartitionBackupError):
    """Raised when an Idempotency-Key is reused with a different request payload."""


class AuthorizationError(PartitionBackupError):
    """Raised when RBAC or tenant isolation denies an operation."""


class RecordNotFoundError(PartitionBackupError):
    """Raised when a catalog record or snapshot does not exist in the caller's tenant."""


class SnapshotIntegrityError(PartitionBackupError):
    """Raised when a snapshot manifest or chunk fails SHA-256 verification."""


class ProviderUnavailableError(PartitionBackupError):
    """Raised when a remote object-store provider is unavailable or circuit-broken."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = True,
        envelope: ErrorEnvelope | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.envelope = envelope


# ---------------------------------------------------------------------------
# Static Feature Flags & Immutable Data Models (frozen, slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F17 `[SES-3]`."""

    enable_partition_pruning: bool = True
    enable_incremental_delta_backup: bool = True
    enable_remote_object_store_sync: bool = True
    enable_local_fallback: bool = True
    enable_sse_progress: bool = True
    enable_otel_tracing: bool = True
    enable_zedtoken_read_cache: bool = True
    strict_restore_checksum_verification: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_partition_pruning": self.enable_partition_pruning,
            "enable_incremental_delta_backup": self.enable_incremental_delta_backup,
            "enable_remote_object_store_sync": self.enable_remote_object_store_sync,
            "enable_local_fallback": self.enable_local_fallback,
            "enable_sse_progress": self.enable_sse_progress,
            "enable_otel_tracing": self.enable_otel_tracing,
            "enable_zedtoken_read_cache": self.enable_zedtoken_read_cache,
            "strict_restore_checksum_verification": self.strict_restore_checksum_verification,
        }


@dataclass(frozen=True, slots=True)
class PartitionRoute:
    """Deterministic tenant-hash + time-range partition placement."""

    tenant_id: str
    tenant_hash: str
    hash_bucket: int
    num_hash_buckets: int
    time_slice: str
    partition_name: str
    parent_hash_partition: str
    object_store_prefix: str
    range_start_iso: str
    range_end_iso: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "tenant_hash": self.tenant_hash,
            "hash_bucket": self.hash_bucket,
            "num_hash_buckets": self.num_hash_buckets,
            "time_slice": self.time_slice,
            "partition_name": self.partition_name,
            "parent_hash_partition": self.parent_hash_partition,
            "object_store_prefix": self.object_store_prefix,
            "range_start_iso": self.range_start_iso,
            "range_end_iso": self.range_end_iso,
        }


@dataclass(frozen=True, slots=True)
class PartitionPruneResult:
    """Result of pruning composite partitions for a tenant range query."""

    tenant_id: str
    hash_bucket: int
    start_time_slice: str
    end_time_slice: str
    pruned_partitions: tuple[PartitionRoute, ...]
    total_slices_scanned: int
    skipped_buckets: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "hash_bucket": self.hash_bucket,
            "start_time_slice": self.start_time_slice,
            "end_time_slice": self.end_time_slice,
            "pruned_partitions": [p.to_dict() for p in self.pruned_partitions],
            "total_slices_scanned": self.total_slices_scanned,
            "skipped_buckets": self.skipped_buckets,
        }


@dataclass(frozen=True, slots=True)
class BackupChunk:
    """Single deterministic SHA-256 checksummed chunk within a snapshot."""

    chunk_index: int
    chunk_id: str
    size_bytes: int
    sha256: str
    is_delta: bool
    object_key: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_index": self.chunk_index,
            "chunk_id": self.chunk_id,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "is_delta": self.is_delta,
            "object_key": self.object_key,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BackupChunk:
        return cls(
            chunk_index=int(raw["chunk_index"]),
            chunk_id=str(raw["chunk_id"]),
            size_bytes=int(raw["size_bytes"]),
            sha256=parseChecksum(str(raw["sha256"])),
            is_delta=bool(raw["is_delta"]),
            object_key=str(raw["object_key"]),
        )


@dataclass(frozen=True, slots=True)
class SnapshotManifest:
    """Deterministic checksummed backup snapshot manifest."""

    snapshot_id: str
    tenant_id: str
    parent_snapshot_id: str | None
    partition_route: PartitionRoute
    created_at: str
    total_bytes: int
    delta_bytes: int
    chunks: tuple[BackupChunk, ...]
    manifest_checksum: str
    storage_backend: str
    degraded_fallback_used: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "tenant_id": self.tenant_id,
            "parent_snapshot_id": self.parent_snapshot_id,
            "partition_route": self.partition_route.to_dict(),
            "created_at": self.created_at,
            "total_bytes": self.total_bytes,
            "delta_bytes": self.delta_bytes,
            "chunks": [c.to_dict() for c in self.chunks],
            "manifest_checksum": self.manifest_checksum,
            "storage_backend": self.storage_backend,
            "degraded_fallback_used": self.degraded_fallback_used,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SnapshotManifest:
        route_raw = raw["partition_route"]
        route = PartitionRoute(
            tenant_id=str(route_raw["tenant_id"]),
            tenant_hash=str(route_raw["tenant_hash"]),
            hash_bucket=int(route_raw["hash_bucket"]),
            num_hash_buckets=int(route_raw["num_hash_buckets"]),
            time_slice=str(route_raw["time_slice"]),
            partition_name=str(route_raw["partition_name"]),
            parent_hash_partition=str(route_raw["parent_hash_partition"]),
            object_store_prefix=str(route_raw["object_store_prefix"]),
            range_start_iso=str(route_raw["range_start_iso"]),
            range_end_iso=str(route_raw["range_end_iso"]),
        )
        return cls(
            snapshot_id=str(raw["snapshot_id"]),
            tenant_id=str(raw["tenant_id"]),
            parent_snapshot_id=raw.get("parent_snapshot_id"),
            partition_route=route,
            created_at=str(raw["created_at"]),
            total_bytes=int(raw["total_bytes"]),
            delta_bytes=int(raw["delta_bytes"]),
            chunks=tuple(BackupChunk.from_dict(c) for c in raw["chunks"]),
            manifest_checksum=parseChecksum(str(raw["manifest_checksum"])),
            storage_backend=str(raw["storage_backend"]),
            degraded_fallback_used=bool(raw["degraded_fallback_used"]),
        )


@dataclass(frozen=True, slots=True)
class RestoreVerificationResult:
    """Verified point-in-time restore result."""

    snapshot_id: str
    tenant_id: str
    verified: bool
    restored_bytes: int
    verified_chunks: int
    manifest_checksum: str
    computed_manifest_checksum: str
    restored_payload: bytes
    point_in_time: str

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "tenant_id": self.tenant_id,
            "verified": self.verified,
            "restored_bytes": self.restored_bytes,
            "verified_chunks": self.verified_chunks,
            "manifest_checksum": self.manifest_checksum,
            "computed_manifest_checksum": self.computed_manifest_checksum,
            "point_in_time": self.point_in_time,
        }


@dataclass(frozen=True, slots=True)
class CatalogRecord:
    """Row from `supervideodownloader_storage_partition_catalog_f17`."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload: dict[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": self.payload,
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Caller identity and authorization context."""

    principal_id: str
    tenant_id: str
    roles: frozenset[str]
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """Structured error envelope `[SES-2]`."""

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
class OtelSpan:
    """Recorded OpenTelemetry span stored in the non-blocking ring buffer."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_iso: str
    duration_ms: float
    attributes: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "status": self.status,
            "start_time_iso": self.start_time_iso,
            "duration_ms": self.duration_ms,
            "attributes": self.attributes,
        }


@dataclass(frozen=True, slots=True)
class CloudEvent:
    """Core-Unique CloudEvents v1.0 envelope for R13-F17."""

    specversion: str
    id: str
    source: str
    type: str
    subject: str
    time: str
    datacontenttype: str
    tenantid: str
    correlationid: str
    contract_tier: str
    ownership: str
    owner_repo: str
    feature_id: str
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
            "contract_tier": self.contract_tier,
            "ownership": self.ownership,
            "owner_repo": self.owner_repo,
            "feature_id": self.feature_id,
            "data": self.data,
        }


# ---------------------------------------------------------------------------
# Deterministic Serialization & Checksum Helpers
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_manifest_checksum(
    *,
    snapshot_id: str,
    tenant_id: str,
    parent_snapshot_id: str | None,
    partition_route: PartitionRoute,
    created_at: str,
    total_bytes: int,
    delta_bytes: int,
    chunks: Sequence[BackupChunk],
) -> str:
    body = {
        "snapshot_id": snapshot_id,
        "tenant_id": tenant_id,
        "parent_snapshot_id": parent_snapshot_id,
        "partition_route": partition_route.to_dict(),
        "created_at": created_at,
        "total_bytes": total_bytes,
        "delta_bytes": delta_bytes,
        "chunks": [c.to_dict() for c in chunks],
    }
    return _sha256_bytes(_canonical_json_bytes(body))


def _compute_audit_checksum(
    record_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    body = f"{record_id}|{tenant_id}|{idempotency_key}|{status}|{payload_json}".encode("utf-8")
    return _sha256_bytes(body)


# ---------------------------------------------------------------------------
# SSRF Validation [SES-1]
# ---------------------------------------------------------------------------


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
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


def validate_remote_endpoint(
    url: str,
    *,
    allow_http: bool = False,
    allowed_hosts: frozenset[str] | None = None,
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate a remote object-store or backup endpoint against SSRF attacks."""
    cleaned = url.strip()
    if not cleaned:
        raise SSRFValidationError("Remote endpoint URL must not be empty.")

    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if scheme not in allowed_schemes:
        raise SSRFValidationError(f"Disallowed URL scheme: {scheme!r}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("URL userinfo credentials are not permitted.")

    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFValidationError("Remote endpoint URL is missing a valid hostname.")

    hostname = raw_host.lower().rstrip(".")
    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
    ):
        raise SSRFValidationError(f"Blocked internal or metadata hostname: {hostname!r}")

    ip_literal = _try_parse_ip(hostname)
    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            raise SSRFValidationError(f"Blocked non-public IP literal: {hostname!r}")
    else:
        if allowed_hosts is not None and hostname not in allowed_hosts:
            raise SSRFValidationError(f"Hostname {hostname!r} is not in the allowlist.")
        if resolver is not None:
            resolved_ips = list(resolver(hostname))
            if not resolved_ips:
                raise SSRFValidationError(f"Hostname {hostname!r} resolved to no IP addresses.")
            for ip_text in resolved_ips:
                resolved_ip = _try_parse_ip(ip_text)
                if resolved_ip is None or _is_blocked_ip(resolved_ip):
                    raise SSRFValidationError(
                        f"Hostname {hostname!r} resolved to blocked IP: {ip_text!r}"
                    )

    return cleaned


# ---------------------------------------------------------------------------
# OTel Non-Blocking Ring Buffer [SES-3]
# ---------------------------------------------------------------------------


class OtelSpanRingBuffer:
    """Non-blocking fixed-capacity ring buffer for OpenTelemetry spans."""

    def __init__(self, *, max_size: int = DEFAULT_OTEL_BUFFER_SIZE, enabled: bool = True) -> None:
        if max_size < 1:
            raise ValueError("max_size must be >= 1")
        self._buffer: deque[OtelSpan] = deque(maxlen=max_size)
        self._lock = threading.Lock()
        self._max_size = max_size
        self._enabled = enabled

    @property
    def max_size(self) -> int:
        return self._max_size

    def __len__(self) -> int:
        with self._lock:
            return len(self._buffer)

    def emit(self, span: OtelSpan) -> None:
        if not self._enabled:
            return
        with self._lock:
            self._buffer.append(span)

    @contextlib.contextmanager
    def trace_span(
        self,
        name: str,
        *,
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        span_attrs: dict[str, Any] = dict(attributes) if attributes else {}
        if not self._enabled:
            yield span_attrs
            return

        start_iso = _utc_now_iso()
        start_ns = time.perf_counter_ns()
        status = "OK"
        try:
            yield span_attrs
        except Exception as exc:
            status = "ERROR"
            span_attrs["error.type"] = type(exc).__name__
            raise
        finally:
            duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            span = OtelSpan(
                trace_id=trace_id or uuid.uuid4().hex,
                span_id=uuid.uuid4().hex[:16],
                name=name,
                status=status,
                start_time_iso=start_iso,
                duration_ms=round(duration_ms, 4),
                attributes=span_attrs,
            )
            self.emit(span)

    def snapshot(self) -> tuple[OtelSpan, ...]:
        with self._lock:
            return tuple(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


class AuthorizationEngine:
    """Standalone RBAC engine with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        zedtoken_ttl_seconds: float = DEFAULT_ZEDTOKEN_TTL_SECONDS,
        enable_zedtoken_read_cache: bool = True,
        policy_backend: Callable[[AuthContext, str], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = zedtoken_ttl_seconds
        self._enable_cache = enable_zedtoken_read_cache
        self._policy_backend = policy_backend or self._default_policy
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}
        self._lock = threading.Lock()
        self.cache_hits = 0
        self.policy_evaluations = 0

    @staticmethod
    def _default_policy(auth: AuthContext, permission: str) -> bool:
        if not auth.principal_id or not auth.tenant_id or not auth.roles:
            return False
        for role in auth.roles:
            perms = _ROLE_PERMISSIONS.get(role)
            if perms is not None and permission in perms:
                return True
        return False

    def authorize(
        self,
        auth: AuthContext,
        permission: str,
        *,
        target_tenant_id: str | None = None,
    ) -> None:
        if not auth.principal_id or not auth.tenant_id:
            raise AuthorizationError("Missing principal_id or tenant_id.")
        if target_tenant_id is not None and auth.tenant_id != target_tenant_id:
            raise AuthorizationError("Cross-tenant authorization denied.")

        is_read = permission in _READ_PERMISSIONS
        if is_read and self._enable_cache and auth.zed_token:
            cache_key = (auth.tenant_id, auth.principal_id, permission, auth.zed_token)
            now = self._clock()
            with self._lock:
                cached = self._read_cache.get(cache_key)
                if cached is not None:
                    allowed_cached, expires_at = cached
                    if now < expires_at:
                        self.cache_hits += 1
                        if not allowed_cached:
                            raise AuthorizationError(
                                f"Permission {permission!r} denied (cached ZedToken)."
                            )
                        return
                    del self._read_cache[cache_key]

        # Fail-closed live evaluation (always executed for writes and cache misses)
        try:
            self.policy_evaluations += 1
            allowed = bool(self._policy_backend(auth, permission))
        except Exception as exc:
            raise AuthorizationError(
                f"Authorization policy evaluation failed closed for {permission!r}."
            ) from exc

        if is_read and self._enable_cache and auth.zed_token:
            cache_key = (auth.tenant_id, auth.principal_id, permission, auth.zed_token)
            expires_at = self._clock() + self._ttl
            with self._lock:
                self._read_cache[cache_key] = (allowed, expires_at)

        if not allowed:
            raise AuthorizationError(
                f"Principal {auth.principal_id!r} lacks permission {permission!r}."
            )


# ---------------------------------------------------------------------------
# Circuit Breaker [SES-2]
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Deterministic circuit breaker (5 failures / 30s recovery timeout)."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_CB_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = DEFAULT_CB_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be > 0")
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                return "half_open"
            return "open"

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._consecutive_failures

    def allow_request(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._failure_threshold:
                self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Tenant-Hash + Time-Range Partition Router
# ---------------------------------------------------------------------------


class TenantHashTimeRangePartitionRouter:
    """Composite Tenant-Hash + Time-Range partition router, pruner & DDL generator."""

    def __init__(
        self,
        *,
        num_hash_buckets: int = DEFAULT_HASH_BUCKETS,
        base_table: str = "media_downloads",
        object_store_bucket: str = "svd-backups",
    ) -> None:
        if not (1 <= num_hash_buckets <= MAX_HASH_BUCKETS):
            raise ValueError(f"num_hash_buckets must be between 1 and {MAX_HASH_BUCKETS}.")
        if not _SQL_IDENT_RE.match(base_table):
            raise ValueError(f"Invalid SQL base_table identifier: {base_table!r}")
        if not _S3_BUCKET_RE.match(object_store_bucket):
            raise ValueError(f"Invalid object_store_bucket name: {object_store_bucket!r}")
        self._num_hash_buckets = num_hash_buckets
        self._base_table = base_table
        self._object_store_bucket = object_store_bucket

    @property
    def num_hash_buckets(self) -> int:
        return self._num_hash_buckets

    @property
    def base_table(self) -> str:
        return self._base_table

    @property
    def object_store_bucket(self) -> str:
        return self._object_store_bucket

    @staticmethod
    def compute_tenant_hash(tenant_id: str) -> str:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must not be empty.")
        return hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:16]

    def compute_hash_bucket(self, tenant_id: str) -> int:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must not be empty.")
        digest = hashlib.sha256(tenant_id.encode("utf-8")).digest()
        return int.from_bytes(digest[:8], "big") % self._num_hash_buckets

    @staticmethod
    def normalize_time_slice(timestamp: datetime | str) -> str:
        if isinstance(timestamp, datetime):
            dt = timestamp.astimezone(UTC) if timestamp.tzinfo else timestamp.replace(tzinfo=UTC)
            return f"{dt.year:04d}-{dt.month:02d}"

        raw = timestamp.strip()
        match = _TIME_SLICE_RE.match(raw)
        if match:
            year = int(match.group(1))
            month = int(match.group(2))
            if not (1970 <= year <= 2100):
                raise ValueError(f"Year out of supported range: {year}")
            return f"{year:04d}-{month:02d}"

        iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        parsed = datetime.fromisoformat(iso_candidate)
        dt = parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        return f"{dt.year:04d}-{dt.month:02d}"

    @staticmethod
    def _month_bounds(time_slice: str) -> tuple[str, str]:
        year_s, month_s = time_slice.split("-")
        year = int(year_s)
        month = int(month_s)
        start_iso = f"{year:04d}-{month:02d}-01T00:00:00Z"
        if month == 12:
            end_iso = f"{year + 1:04d}-01-01T00:00:00Z"
        else:
            end_iso = f"{year:04d}-{month + 1:02d}-01T00:00:00Z"
        return start_iso, end_iso

    def route(self, tenant_id: str, timestamp: datetime | str) -> PartitionRoute:
        tenant_hash = self.compute_tenant_hash(tenant_id)
        bucket = self.compute_hash_bucket(tenant_id)
        time_slice = self.normalize_time_slice(timestamp)
        year_s, month_s = time_slice.split("-")
        range_start_iso, range_end_iso = self._month_bounds(time_slice)
        parent_hash_partition = f"{self._base_table}_p{bucket:02d}"
        partition_name = f"{parent_hash_partition}_{year_s}_{month_s}"
        object_store_prefix = (
            f"s3://{self._object_store_bucket}/p{bucket:02d}/{time_slice}/{tenant_hash}/"
        )
        return PartitionRoute(
            tenant_id=tenant_id,
            tenant_hash=tenant_hash,
            hash_bucket=bucket,
            num_hash_buckets=self._num_hash_buckets,
            time_slice=time_slice,
            partition_name=partition_name,
            parent_hash_partition=parent_hash_partition,
            object_store_prefix=object_store_prefix,
            range_start_iso=range_start_iso,
            range_end_iso=range_end_iso,
        )

    def prune_range(
        self,
        tenant_id: str,
        start_time: datetime | str,
        end_time: datetime | str,
    ) -> PartitionPruneResult:
        start_slice = self.normalize_time_slice(start_time)
        end_slice = self.normalize_time_slice(end_time)
        if end_slice < start_slice:
            raise ValueError("end_time must be >= start_time for partition pruning.")

        start_year, start_month = (int(x) for x in start_slice.split("-"))
        end_year, end_month = (int(x) for x in end_slice.split("-"))

        routes: list[PartitionRoute] = []
        year, month = start_year, start_month
        while (year, month) <= (end_year, end_month):
            routes.append(self.route(tenant_id, f"{year:04d}-{month:02d}"))
            if month == 12:
                year += 1
                month = 1
            else:
                month += 1

        bucket = self.compute_hash_bucket(tenant_id)
        return PartitionPruneResult(
            tenant_id=tenant_id,
            hash_bucket=bucket,
            start_time_slice=start_slice,
            end_time_slice=end_slice,
            pruned_partitions=tuple(routes),
            total_slices_scanned=len(routes),
            skipped_buckets=self._num_hash_buckets - 1,
        )

    def generate_postgres_ddl(self, routes: Sequence[PartitionRoute]) -> str:
        """Generate deterministic, idempotent Postgres declarative partition DDL."""
        statements: list[str] = [
            (
                f"CREATE TABLE IF NOT EXISTS {self._base_table} (\n"
                "    id TEXT NOT NULL,\n"
                "    tenant_id TEXT NOT NULL,\n"
                "    tenant_hash_bucket SMALLINT NOT NULL,\n"
                "    created_at TIMESTAMPTZ NOT NULL,\n"
                "    payload_json JSONB NOT NULL,\n"
                "    audit_checksum CHAR(64) NOT NULL,\n"
                "    PRIMARY KEY (tenant_hash_bucket, created_at, id)\n"
                ") PARTITION BY HASH (tenant_hash_bucket);"
            )
        ]

        seen_buckets: set[int] = set()
        seen_partitions: set[str] = set()
        for route in sorted(routes, key=lambda r: (r.hash_bucket, r.time_slice)):
            if route.hash_bucket not in seen_buckets:
                seen_buckets.add(route.hash_bucket)
                statements.append(
                    f"CREATE TABLE IF NOT EXISTS {route.parent_hash_partition}\n"
                    f"    PARTITION OF {self._base_table}\n"
                    f"    FOR VALUES WITH (MODULUS {route.num_hash_buckets}, "
                    f"REMAINDER {route.hash_bucket})\n"
                    "    PARTITION BY RANGE (created_at);"
                )
            if route.partition_name not in seen_partitions:
                seen_partitions.add(route.partition_name)
                statements.append(
                    f"CREATE TABLE IF NOT EXISTS {route.partition_name}\n"
                    f"    PARTITION OF {route.parent_hash_partition}\n"
                    f"    FOR VALUES FROM ('{route.range_start_iso}') "
                    f"TO ('{route.range_end_iso}');"
                )
                statements.append(
                    f"CREATE INDEX IF NOT EXISTS idx_{route.partition_name}_tenant_created\n"
                    f"    ON {route.partition_name} (tenant_id, created_at DESC);"
                )

        return "\n\n".join(statements) + "\n"


# ---------------------------------------------------------------------------
# Local Filesystem Backup Store (Deterministic <500ms Fallback)
# ---------------------------------------------------------------------------


class LocalBackupStore:
    """Atomic local filesystem chunk & manifest store for backups and fast fallback."""

    def __init__(self, base_dir: Path) -> None:
        self._base_dir = Path(base_dir)
        self._base_dir.mkdir(parents=True, exist_ok=True)

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def _safe_rel_path(self, object_key: str) -> Path:
        normalized = object_key.replace("s3://", "").lstrip("/")
        parts = [p for p in Path(normalized).parts if p not in ("", ".", "..")]
        target = self._base_dir.joinpath(*parts).resolve()
        root = self._base_dir.resolve()
        if root not in target.parents and target != root:
            raise ValueError(f"Object key escapes local backup directory: {object_key!r}")
        return target

    def write_bytes(self, object_key: str, data: bytes) -> Path:
        target = self._safe_rel_path(object_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_suffix(f"{target.suffix}.{uuid.uuid4().hex[:8]}.tmp")
        tmp_path.write_bytes(data)
        os.replace(tmp_path, target)
        return target

    def read_bytes(self, object_key: str) -> bytes:
        target = self._safe_rel_path(object_key)
        if not target.exists():
            raise SnapshotIntegrityError(f"Missing backup object: {object_key}")
        return target.read_bytes()

    def exists(self, object_key: str) -> bool:
        return self._safe_rel_path(object_key).exists()


# ---------------------------------------------------------------------------
# Remote Object-Store Client Protocol & aiohttp Implementation
# ---------------------------------------------------------------------------


class RemoteObjectStoreClient(Protocol):
    """Protocol for remote object-store backup uploads and fetches."""

    async def put_chunk(
        self, endpoint: str, object_key: str, data: bytes, sha256_hex: str
    ) -> None: ...

    async def put_manifest(
        self, endpoint: str, object_key: str, manifest_bytes: bytes, sha256_hex: str
    ) -> None: ...

    async def get_chunk(self, endpoint: str, object_key: str) -> bytes: ...

    async def close(self) -> None: ...


class HttpObjectStoreClient:
    """aiohttp-based remote object-store client with SSRF protection."""

    def __init__(
        self,
        *,
        session: aiohttp.ClientSession | None = None,
        timeout_seconds: float = 5.0,
        allow_http: bool = False,
        allowed_hosts: frozenset[str] | None = None,
        resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._external_session = session
        self._owned_session: aiohttp.ClientSession | None = None
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self._allow_http = allow_http
        self._allowed_hosts = allowed_hosts
        self._resolver = resolver

    def _get_session(self) -> aiohttp.ClientSession:
        if self._external_session is not None:
            return self._external_session
        if self._owned_session is None or self._owned_session.closed:
            self._owned_session = aiohttp.ClientSession(timeout=self._timeout)
        return self._owned_session

    def _build_object_url(self, endpoint: str, object_key: str) -> str:
        validated = validate_remote_endpoint(
            endpoint,
            allow_http=self._allow_http,
            allowed_hosts=self._allowed_hosts,
            resolver=self._resolver,
        )
        encoded_key = urllib.parse.quote(object_key.replace("s3://", ""), safe="/")
        return f"{validated.rstrip('/')}/{encoded_key.lstrip('/')}"

    async def _put(self, endpoint: str, object_key: str, data: bytes, sha256_hex: str) -> None:
        url = self._build_object_url(endpoint, object_key)
        session = self._get_session()
        try:
            async with session.put(
                url,
                data=data,
                headers={"X-Content-SHA256": sha256_hex},
            ) as resp:
                if resp.status in (429, 500, 502, 503, 504):
                    raise ProviderUnavailableError(
                        f"Remote object-store transient HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=True,
                    )
                if resp.status >= 400:
                    raise ProviderUnavailableError(
                        f"Remote object-store HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=False,
                    )
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ProviderUnavailableError(
                f"Remote object-store transport error: {exc}",
                retryable=True,
            ) from exc

    async def put_chunk(
        self, endpoint: str, object_key: str, data: bytes, sha256_hex: str
    ) -> None:
        await self._put(endpoint, object_key, data, sha256_hex)

    async def put_manifest(
        self, endpoint: str, object_key: str, manifest_bytes: bytes, sha256_hex: str
    ) -> None:
        await self._put(endpoint, object_key, manifest_bytes, sha256_hex)

    async def get_chunk(self, endpoint: str, object_key: str) -> bytes:
        url = self._build_object_url(endpoint, object_key)
        session = self._get_session()
        try:
            async with session.get(url) as resp:
                if resp.status in (429, 500, 502, 503, 504):
                    raise ProviderUnavailableError(
                        f"Remote object-store transient HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=True,
                    )
                if resp.status >= 400:
                    raise ProviderUnavailableError(
                        f"Remote object-store HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=False,
                    )
                return await resp.read()
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ProviderUnavailableError(
                f"Remote object-store transport error: {exc}",
                retryable=True,
            ) from exc

    async def close(self) -> None:
        if self._owned_session is not None and not self._owned_session.closed:
            await self._owned_session.close()
            self._owned_session = None


# ---------------------------------------------------------------------------
# SQLite Partition & Backup Catalog Store
# ---------------------------------------------------------------------------


class PartitionCatalogStore:
    """Tenant-isolated SQLite catalog (`supervideodownloader_storage_partition_catalog_f17`)."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {CATALOG_TABLE} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                );
                """
            )
            self._conn.execute(
                f"CREATE INDEX IF NOT EXISTS idx_f17_tenant_created "
                f"ON {CATALOG_TABLE} (tenant_id, created_at DESC);"
            )
            self._conn.execute(
                f"CREATE INDEX IF NOT EXISTS idx_f17_tenant_status "
                f"ON {CATALOG_TABLE} (tenant_id, status);"
            )
            self._conn.execute(
                f"CREATE INDEX IF NOT EXISTS idx_f17_tenant_id "
                f"ON {CATALOG_TABLE} (tenant_id, id);"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> PartitionCatalogStore:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> CatalogRecord:
        return CatalogRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> CatalogRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {CATALOG_TABLE} WHERE tenant_id = ? AND idempotency_key = ?;",
                (tenant_id, idempotency_key),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def insert_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: dict[str, Any],
        created_at: str | None = None,
    ) -> CatalogRecord:
        now_iso = created_at or _utc_now_iso()
        payload_json = _canonical_json_bytes(payload).decode("utf-8")
        audit_checksum = _compute_audit_checksum(
            record_id, tenant_id, idempotency_key, status, payload_json
        )
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {CATALOG_TABLE} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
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
        return CatalogRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=payload,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )

    def get_by_id(self, tenant_id: str, record_id: str) -> CatalogRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {CATALOG_TABLE} WHERE tenant_id = ? AND id = ?;",
                (tenant_id, record_id),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_records(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CatalogRecord]:
        clamped_limit = max(1, min(limit, 500))
        clamped_offset = max(0, offset)
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {CATALOG_TABLE}
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?;
                    """,
                    (tenant_id, status, clamped_limit, clamped_offset),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {CATALOG_TABLE}
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?;
                    """,
                    (tenant_id, clamped_limit, clamped_offset),
                ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def find_snapshot_record(
        self,
        tenant_id: str,
        *,
        snapshot_id: str | None = None,
        point_in_time: str | None = None,
    ) -> CatalogRecord | None:
        """Find a tenant-scoped snapshot by ID or latest snapshot at/before point_in_time."""
        if snapshot_id is not None:
            direct = self.get_by_id(tenant_id, snapshot_id)
            if direct is not None and "manifest" in direct.payload:
                return direct

        with self._lock:
            if point_in_time is not None:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {CATALOG_TABLE}
                    WHERE tenant_id = ? AND created_at <= ?
                    ORDER BY created_at DESC
                    LIMIT 100;
                    """,
                    (tenant_id, point_in_time),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {CATALOG_TABLE}
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    LIMIT 100;
                    """,
                    (tenant_id,),
                ).fetchall()

        for row in rows:
            rec = self._row_to_record(row)
            manifest = rec.payload.get("manifest")
            if not isinstance(manifest, dict):
                continue
            if snapshot_id is None or manifest.get("snapshot_id") == snapshot_id:
                return rec
        return None


# ---------------------------------------------------------------------------
# Core Service Orchestrator
# ---------------------------------------------------------------------------


class PostgresObjectStorePartitioningBackupService:
    """Core service for R13-F17 Postgres/Object-Store Partitioning & Backup."""

    def __init__(
        self,
        *,
        catalog_store: PartitionCatalogStore,
        local_store: LocalBackupStore,
        router: TenantHashTimeRangePartitionRouter | None = None,
        auth_engine: AuthorizationEngine | None = None,
        remote_client: RemoteObjectStoreClient | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel_buffer: OtelSpanRingBuffer | None = None,
        feature_flags: FeatureFlags | None = None,
        chunk_size_bytes: int = DEFAULT_CHUNK_SIZE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base_delay_seconds: float = DEFAULT_RETRY_BASE_DELAY_SECONDS,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        allow_http_endpoints: bool = False,
        allowed_hosts: frozenset[str] | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        if chunk_size_bytes < 1:
            raise ValueError("chunk_size_bytes must be >= 1")
        self.flags = feature_flags or FeatureFlags()
        self.catalog_store = catalog_store
        self.local_store = local_store
        self.router = router or TenantHashTimeRangePartitionRouter()
        self.auth_engine = auth_engine or AuthorizationEngine(
            enable_zedtoken_read_cache=self.flags.enable_zedtoken_read_cache,
        )
        self.remote_client = remote_client or HttpObjectStoreClient(
            allow_http=allow_http_endpoints,
            allowed_hosts=allowed_hosts,
            resolver=dns_resolver,
        )
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.otel_buffer = otel_buffer or OtelSpanRingBuffer(
            enabled=self.flags.enable_otel_tracing
        )
        self._chunk_size = chunk_size_bytes
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay_seconds
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn
        self._allow_http = allow_http_endpoints
        self._allowed_hosts = allowed_hosts
        self._dns_resolver = dns_resolver

    async def close(self) -> None:
        await self.remote_client.close()
        self.catalog_store.close()

    def _build_cloud_event(
        self,
        *,
        operation: str,
        record: CatalogRecord,
        manifest: SnapshotManifest,
        correlation_id: str,
        restored_verified: bool | None = None,
    ) -> CloudEvent:
        delta_chunks = sum(1 for c in manifest.chunks if c.is_delta)
        return CloudEvent(
            specversion="1.0",
            id=f"evt-{uuid.uuid4().hex}",
            source=API_BASE_PATH,
            type=CLOUD_EVENT_TYPE,
            subject=f"tenant/{record.tenant_id}/snapshot/{manifest.snapshot_id}",
            time=_utc_now_iso(),
            datacontenttype="application/json",
            tenantid=record.tenant_id,
            correlationid=correlation_id,
            contract_tier=CONTRACT_TIER,
            ownership=OWNERSHIP_MODE,
            owner_repo=OWNER_REPO,
            feature_id=FEATURE_ID,
            data={
                "operation": operation,
                "record_id": record.id,
                "tenant_id": record.tenant_id,
                "status": record.status,
                "partition_name": manifest.partition_route.partition_name,
                "hash_bucket": manifest.partition_route.hash_bucket,
                "time_slice": manifest.partition_route.time_slice,
                "object_store_prefix": manifest.partition_route.object_store_prefix,
                "snapshot_id": manifest.snapshot_id,
                "parent_snapshot_id": manifest.parent_snapshot_id,
                "manifest_checksum": manifest.manifest_checksum,
                "chunk_count": len(manifest.chunks),
                "delta_chunk_count": delta_chunks,
                "total_bytes": manifest.total_bytes,
                "delta_bytes": manifest.delta_bytes,
                "restored_verified": restored_verified,
                "degraded_fallback_used": manifest.degraded_fallback_used,
                "audit_checksum": record.audit_checksum,
                "created_at": record.created_at,
            },
        )

    def route_partition(
        self,
        auth: AuthContext,
        *,
        timestamp: datetime | str | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        include_ddl: bool = False,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel_buffer.trace_span(
            "r13_f17.partition.route",
            attributes={"tenant_id": auth.tenant_id, "correlation_id": corr_id},
        ) as attrs:
            self.auth_engine.authorize(auth, "partition:read", target_tenant_id=auth.tenant_id)
            if start_time is not None and end_time is not None and self.flags.enable_partition_pruning:
                pruned = self.router.prune_range(auth.tenant_id, start_time, end_time)
                attrs["pruned_count"] = pruned.total_slices_scanned
                result: dict[str, Any] = {
                    "mode": "range_prune",
                    "prune_result": pruned.to_dict(),
                    "correlation_id": corr_id,
                }
                if include_ddl:
                    result["postgres_ddl"] = self.router.generate_postgres_ddl(
                        pruned.pruned_partitions
                    )
                return result

            ts = timestamp if timestamp is not None else datetime.now(UTC)
            route = self.router.route(auth.tenant_id, ts)
            attrs["hash_bucket"] = route.hash_bucket
            attrs["time_slice"] = route.time_slice
            result = {
                "mode": "single_route",
                "route": route.to_dict(),
                "correlation_id": corr_id,
            }
            if include_ddl:
                result["postgres_ddl"] = self.router.generate_postgres_ddl([route])
            return result

    def list_catalog(
        self,
        auth: AuthContext,
        *,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        correlation_id: str | None = None,
    ) -> list[CatalogRecord]:
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel_buffer.trace_span(
            "r13_f17.catalog.list",
            attributes={"tenant_id": auth.tenant_id, "correlation_id": corr_id},
        ) as attrs:
            self.auth_engine.authorize(auth, "partition:read", target_tenant_id=auth.tenant_id)
            records = self.catalog_store.list_records(
                auth.tenant_id, status=status, limit=limit, offset=offset
            )
            attrs["result_count"] = len(records)
            return records

    def get_catalog_record(
        self,
        auth: AuthContext,
        record_id: str,
        *,
        correlation_id: str | None = None,
    ) -> CatalogRecord:
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel_buffer.trace_span(
            "r13_f17.catalog.get",
            attributes={
                "tenant_id": auth.tenant_id,
                "record_id": record_id,
                "correlation_id": corr_id,
            },
        ):
            self.auth_engine.authorize(auth, "partition:read", target_tenant_id=auth.tenant_id)
            record = self.catalog_store.get_by_id(auth.tenant_id, record_id)
            if record is None:
                raise RecordNotFoundError(f"Catalog record {record_id!r} not found.")
            return record

    async def _upload_with_resilience(
        self,
        *,
        endpoint: str,
        chunks_to_upload: Sequence[tuple[BackupChunk, bytes]],
        manifest_key: str,
        manifest_bytes: bytes,
        manifest_checksum: str,
        correlation_id: str,
    ) -> ErrorEnvelope | None:
        if not self.circuit_breaker.allow_request():
            envelope = ErrorEnvelope(
                code="CORE_PROVIDER_UNAVAILABLE",
                retryable=True,
                degraded_fallback_used=self.flags.enable_local_fallback,
                correlation_id=correlation_id,
                details={
                    "reason": "circuit_breaker_open",
                    "circuit_state": self.circuit_breaker.state,
                    "endpoint": endpoint,
                },
            )
            if not self.flags.enable_local_fallback:
                raise ProviderUnavailableError(
                    "Remote object-store circuit breaker is open.",
                    retryable=True,
                    envelope=envelope,
                )
            return envelope

        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                for chunk, data in chunks_to_upload:
                    await self.remote_client.put_chunk(
                        endpoint, chunk.object_key, data, chunk.sha256
                    )
                await self.remote_client.put_manifest(
                    endpoint, manifest_key, manifest_bytes, manifest_checksum
                )
                self.circuit_breaker.record_success()
                return None
            except ProviderUnavailableError as exc:
                last_exc = exc
                self.circuit_breaker.record_failure()
                if not exc.retryable or attempt >= self._max_retries:
                    break
                if not self.circuit_breaker.allow_request():
                    break
                base_delay = self._retry_base_delay * (2**attempt)
                jitter = self._jitter_fn(0.0, base_delay * 0.5)
                await self._sleep_fn(base_delay + jitter)

        envelope = ErrorEnvelope(
            code="CORE_PROVIDER_UNAVAILABLE",
            retryable=True,
            degraded_fallback_used=self.flags.enable_local_fallback,
            correlation_id=correlation_id,
            details={
                "reason": str(last_exc) if last_exc is not None else "remote_upload_failed",
                "attempts": self._max_retries + 1,
                "circuit_state": self.circuit_breaker.state,
                "endpoint": endpoint,
            },
        )
        if not self.flags.enable_local_fallback:
            raise ProviderUnavailableError(
                "Remote object-store unavailable after retries.",
                retryable=True,
                envelope=envelope,
            )
        return envelope

    async def create_backup(
        self,
        auth: AuthContext,
        *,
        idempotency_key: str,
        payload_bytes: bytes,
        timestamp: datetime | str | None = None,
        parent_snapshot_id: str | None = None,
        remote_endpoint: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[CatalogRecord, SnapshotManifest, CloudEvent, int]:
        """Create a checksummed backup snapshot with delta detection, idempotency & fallback."""
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel_buffer.trace_span(
            "r13_f17.backup.create",
            attributes={"tenant_id": auth.tenant_id, "correlation_id": corr_id},
        ) as attrs:
            # Fail-closed write authorization (never cached via ZedToken)
            self.auth_engine.authorize(auth, "backup:create", target_tenant_id=auth.tenant_id)

            if not idempotency_key or not idempotency_key.strip():
                raise ValueError("Idempotency-Key header is required.")

            validated_endpoint: str | None = None
            if remote_endpoint is not None:
                validated_endpoint = validate_remote_endpoint(
                    remote_endpoint,
                    allow_http=self._allow_http,
                    allowed_hosts=self._allowed_hosts,
                    resolver=self._dns_resolver,
                )

            ts = timestamp if timestamp is not None else datetime.now(UTC)
            route = self.router.route(auth.tenant_id, ts)
            payload_digest = _sha256_bytes(payload_bytes)
            request_fingerprint = _sha256_bytes(
                _canonical_json_bytes(
                    {
                        "tenant_id": auth.tenant_id,
                        "time_slice": route.time_slice,
                        "parent_snapshot_id": parent_snapshot_id,
                        "payload_sha256": payload_digest,
                        "remote_endpoint": validated_endpoint,
                    }
                )
            )

            existing = self.catalog_store.get_by_idempotency_key(auth.tenant_id, idempotency_key)
            if existing is not None:
                existing_fp = existing.payload.get("request_fingerprint")
                if existing_fp != request_fingerprint:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key {idempotency_key!r} already used with a different payload."
                    )
                existing_manifest = SnapshotManifest.from_dict(existing.payload["manifest"])
                existing_event = self._build_cloud_event(
                    operation=(
                        "backup.fallback_created"
                        if existing_manifest.degraded_fallback_used
                        else "backup.created"
                    ),
                    record=existing,
                    manifest=existing_manifest,
                    correlation_id=corr_id,
                )
                attrs["idempotent_replay"] = True
                return existing, existing_manifest, existing_event, 200

            parent_chunks_by_hash: dict[str, BackupChunk] = {}
            if parent_snapshot_id is not None and self.flags.enable_incremental_delta_backup:
                parent_record = self.catalog_store.find_snapshot_record(
                    auth.tenant_id, snapshot_id=parent_snapshot_id
                )
                if parent_record is None:
                    raise RecordNotFoundError(
                        f"Parent snapshot {parent_snapshot_id!r} not found."
                    )
                parent_manifest = SnapshotManifest.from_dict(parent_record.payload["manifest"])
                for pchunk in parent_manifest.chunks:
                    parent_chunks_by_hash[pchunk.sha256] = pchunk

            snapshot_id = f"snap-{uuid.uuid4().hex[:16]}"
            created_at = _utc_now_iso()

            chunks: list[BackupChunk] = []
            delta_uploads: list[tuple[BackupChunk, bytes]] = []
            delta_bytes = 0
            total_len = len(payload_bytes)
            if total_len == 0:
                chunk_slices: list[bytes] = [b""]
            else:
                chunk_slices = [
                    payload_bytes[i : i + self._chunk_size]
                    for i in range(0, total_len, self._chunk_size)
                ]

            for idx, raw_chunk in enumerate(chunk_slices):
                chunk_sha = _sha256_bytes(raw_chunk)
                reused = parent_chunks_by_hash.get(chunk_sha)
                if reused is not None and self.flags.enable_incremental_delta_backup:
                    chunk = BackupChunk(
                        chunk_index=idx,
                        chunk_id=reused.chunk_id,
                        size_bytes=len(raw_chunk),
                        sha256=chunk_sha,
                        is_delta=False,
                        object_key=reused.object_key,
                    )
                else:
                    chunk_id = f"{snapshot_id}-c{idx:04d}"
                    object_key = f"{route.object_store_prefix}{snapshot_id}/chunks/{chunk_id}.bin"
                    chunk = BackupChunk(
                        chunk_index=idx,
                        chunk_id=chunk_id,
                        size_bytes=len(raw_chunk),
                        sha256=chunk_sha,
                        is_delta=True,
                        object_key=object_key,
                    )
                    delta_bytes += len(raw_chunk)
                    delta_uploads.append((chunk, raw_chunk))
                chunks.append(chunk)

            manifest_checksum = _compute_manifest_checksum(
                snapshot_id=snapshot_id,
                tenant_id=auth.tenant_id,
                parent_snapshot_id=parent_snapshot_id,
                partition_route=route,
                created_at=created_at,
                total_bytes=total_len,
                delta_bytes=delta_bytes,
                chunks=chunks,
            )
            manifest_key = f"{route.object_store_prefix}{snapshot_id}/manifest.json"

            fallback_envelope: ErrorEnvelope | None = None
            storage_backend = "local_sqlite_filesystem_fallback"
            degraded_fallback_used = False

            # Always persist delta chunks locally so point-in-time restore & fallback are instant
            for chunk, raw_chunk in delta_uploads:
                self.local_store.write_bytes(chunk.object_key, raw_chunk)

            if validated_endpoint is not None and self.flags.enable_remote_object_store_sync:
                provisional_manifest = SnapshotManifest(
                    snapshot_id=snapshot_id,
                    tenant_id=auth.tenant_id,
                    parent_snapshot_id=parent_snapshot_id,
                    partition_route=route,
                    created_at=created_at,
                    total_bytes=total_len,
                    delta_bytes=delta_bytes,
                    chunks=tuple(chunks),
                    manifest_checksum=manifest_checksum,
                    storage_backend="remote_object_store",
                    degraded_fallback_used=False,
                )
                fallback_envelope = await self._upload_with_resilience(
                    endpoint=validated_endpoint,
                    chunks_to_upload=delta_uploads,
                    manifest_key=manifest_key,
                    manifest_bytes=_canonical_json_bytes(provisional_manifest.to_dict()),
                    manifest_checksum=manifest_checksum,
                    correlation_id=corr_id,
                )
                if fallback_envelope is None:
                    storage_backend = "remote_object_store"
                    degraded_fallback_used = False
                else:
                    storage_backend = "local_sqlite_filesystem_fallback"
                    degraded_fallback_used = True
            else:
                storage_backend = "local_sqlite_filesystem"
                degraded_fallback_used = False

            final_manifest = SnapshotManifest(
                snapshot_id=snapshot_id,
                tenant_id=auth.tenant_id,
                parent_snapshot_id=parent_snapshot_id,
                partition_route=route,
                created_at=created_at,
                total_bytes=total_len,
                delta_bytes=delta_bytes,
                chunks=tuple(chunks),
                manifest_checksum=manifest_checksum,
                storage_backend=storage_backend,
                degraded_fallback_used=degraded_fallback_used,
            )
            self.local_store.write_bytes(
                manifest_key, _canonical_json_bytes(final_manifest.to_dict())
            )

            status = "DEGRADED_FALLBACK" if degraded_fallback_used else "COMPLETED"
            catalog_payload: dict[str, Any] = {
                "request_fingerprint": request_fingerprint,
                "manifest_key": manifest_key,
                "manifest": final_manifest.to_dict(),
                "remote_endpoint": validated_endpoint,
                "error_envelope": fallback_envelope.to_dict() if fallback_envelope else None,
            }
            record = self.catalog_store.insert_record(
                record_id=snapshot_id,
                tenant_id=auth.tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload=catalog_payload,
                created_at=created_at,
            )
            cloud_event = self._build_cloud_event(
                operation=(
                    "backup.fallback_created" if degraded_fallback_used else "backup.created"
                ),
                record=record,
                manifest=final_manifest,
                correlation_id=corr_id,
            )
            attrs["snapshot_id"] = snapshot_id
            attrs["chunk_count"] = len(chunks)
            attrs["delta_chunks"] = len(delta_uploads)
            attrs["degraded_fallback_used"] = degraded_fallback_used
            return record, final_manifest, cloud_event, 201

    def restore_backup(
        self,
        auth: AuthContext,
        *,
        snapshot_id: str | None = None,
        point_in_time: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[RestoreVerificationResult, CloudEvent]:
        """Verify SHA-256 manifest and chunk checksums and perform point-in-time restore."""
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel_buffer.trace_span(
            "r13_f17.backup.restore",
            attributes={
                "tenant_id": auth.tenant_id,
                "snapshot_id": snapshot_id or "",
                "point_in_time": point_in_time or "",
                "correlation_id": corr_id,
            },
        ) as attrs:
            # Fail-closed write/restore authorization
            self.auth_engine.authorize(auth, "backup:restore", target_tenant_id=auth.tenant_id)

            record = self.catalog_store.find_snapshot_record(
                auth.tenant_id,
                snapshot_id=snapshot_id,
                point_in_time=point_in_time,
            )
            if record is None:
                raise RecordNotFoundError("Requested backup snapshot not found.")

            manifest_key = str(record.payload["manifest_key"])
            manifest_raw_bytes = self.local_store.read_bytes(manifest_key)
            try:
                manifest_dict = json.loads(manifest_raw_bytes.decode("utf-8"))
                manifest = SnapshotManifest.from_dict(manifest_dict)
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
                raise SnapshotIntegrityError(
                    f"Corrupted snapshot manifest JSON for {record.id!r}."
                ) from exc

            if manifest.tenant_id != auth.tenant_id:
                raise RecordNotFoundError("Requested backup snapshot not found.")

            computed_manifest_checksum = _compute_manifest_checksum(
                snapshot_id=manifest.snapshot_id,
                tenant_id=manifest.tenant_id,
                parent_snapshot_id=manifest.parent_snapshot_id,
                partition_route=manifest.partition_route,
                created_at=manifest.created_at,
                total_bytes=manifest.total_bytes,
                delta_bytes=manifest.delta_bytes,
                chunks=manifest.chunks,
            )

            stored_catalog_checksum = parseChecksum(
                str(record.payload["manifest"]["manifest_checksum"])
            )
            if self.flags.strict_restore_checksum_verification:
                matched_disk = matchChecksum(
                    {"sha256": computed_manifest_checksum}, manifest.manifest_checksum
                )
                matched_catalog = matchChecksum(
                    {"sha256": computed_manifest_checksum}, stored_catalog_checksum
                )
                if matched_disk is None or matched_catalog is None:
                    raise SnapshotIntegrityError(
                        f"Manifest checksum mismatch for snapshot {manifest.snapshot_id!r}."
                    )

            assembled = bytearray()
            for chunk in sorted(manifest.chunks, key=lambda c: c.chunk_index):
                chunk_bytes = self.local_store.read_bytes(chunk.object_key)
                chunk_sha = _sha256_bytes(chunk_bytes)
                if self.flags.strict_restore_checksum_verification:
                    if matchChecksum({"sha256": chunk_sha}, chunk.sha256) is None:
                        raise SnapshotIntegrityError(
                            f"Chunk {chunk.chunk_id!r} SHA-256 mismatch in snapshot "
                            f"{manifest.snapshot_id!r}."
                        )
                assembled.extend(chunk_bytes)

            restored_bytes = bytes(assembled)
            if len(restored_bytes) != manifest.total_bytes:
                raise SnapshotIntegrityError(
                    f"Restored size {len(restored_bytes)} does not match manifest "
                    f"total_bytes {manifest.total_bytes}."
                )

            result = RestoreVerificationResult(
                snapshot_id=manifest.snapshot_id,
                tenant_id=manifest.tenant_id,
                verified=True,
                restored_bytes=len(restored_bytes),
                verified_chunks=len(manifest.chunks),
                manifest_checksum=manifest.manifest_checksum,
                computed_manifest_checksum=computed_manifest_checksum,
                restored_payload=restored_bytes,
                point_in_time=point_in_time or manifest.created_at,
            )
            cloud_event = self._build_cloud_event(
                operation="restore.verified",
                record=record,
                manifest=manifest,
                correlation_id=corr_id,
                restored_verified=True,
            )
            attrs["verified"] = True
            attrs["restored_bytes"] = len(restored_bytes)
            return result, cloud_event


# ---------------------------------------------------------------------------
# aiohttp Web Application & Routes (web.AppKey ONLY — never string keys)
# ---------------------------------------------------------------------------

APP_SERVICE_KEY: web.AppKey[PostgresObjectStorePartitioningBackupService] = web.AppKey(
    "postgres_object_store_partitioning_backup_service",
    PostgresObjectStorePartitioningBackupService,
)


def _extract_auth_context(request: web.Request) -> AuthContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    principal_id = request.headers.get("X-Principal-Id", "").strip()
    roles_raw = request.headers.get("X-Roles", "")
    roles = frozenset(r.strip().lower() for r in roles_raw.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return AuthContext(
        principal_id=principal_id,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex


def _error_response(
    status: int,
    *,
    code: str,
    message: str,
    correlation_id: str,
    retryable: bool = False,
    degraded_fallback_used: bool = False,
    details: dict[str, Any] | None = None,
) -> web.Response:
    envelope = ErrorEnvelope(
        code=code,
        retryable=retryable,
        degraded_fallback_used=degraded_fallback_used,
        correlation_id=correlation_id,
        details={"message": message, **(details or {})},
    )
    return web.json_response(envelope.to_dict(), status=status)


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[APP_SERVICE_KEY]
    return web.json_response(
        {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "owner_repo": OWNER_REPO,
            "ownership": OWNERSHIP_MODE,
            "contract_tier": CONTRACT_TIER,
            "cloud_event_type": CLOUD_EVENT_TYPE,
            "circuit_breaker_state": service.circuit_breaker.state,
            "otel_buffered_spans": len(service.otel_buffer),
            "feature_flags": service.flags.to_dict(),
        }
    )


async def _handle_partition_route(request: web.Request) -> web.Response:
    service = request.app[APP_SERVICE_KEY]
    corr_id = _correlation_id(request)
    auth = _extract_auth_context(request)
    try:
        body = await request.json()
        result = service.route_partition(
            auth,
            timestamp=body.get("timestamp"),
            start_time=body.get("start_time"),
            end_time=body.get("end_time"),
            include_ddl=bool(body.get("include_ddl", False)),
            correlation_id=corr_id,
        )
        return web.json_response(result, status=200)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except (ValueError, json.JSONDecodeError) as exc:
        return _error_response(400, code="BAD_REQUEST", message=str(exc), correlation_id=corr_id)


async def _handle_catalog_list(request: web.Request) -> web.Response:
    service = request.app[APP_SERVICE_KEY]
    corr_id = _correlation_id(request)
    auth = _extract_auth_context(request)
    try:
        status_filter = request.query.get("status")
        limit = int(request.query.get("limit", "50"))
        offset = int(request.query.get("offset", "0"))
        records = service.list_catalog(
            auth,
            status=status_filter,
            limit=limit,
            offset=offset,
            correlation_id=corr_id,
        )
        return web.json_response(
            {
                "items": [r.to_dict() for r in records],
                "count": len(records),
                "correlation_id": corr_id,
            },
            status=200,
        )
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except ValueError as exc:
        return _error_response(400, code="BAD_REQUEST", message=str(exc), correlation_id=corr_id)


async def _handle_catalog_get(request: web.Request) -> web.Response:
    service = request.app[APP_SERVICE_KEY]
    corr_id = _correlation_id(request)
    auth = _extract_auth_context(request)
    record_id = request.match_info["record_id"]
    try:
        record = service.get_catalog_record(auth, record_id, correlation_id=corr_id)
        return web.json_response(record.to_dict(), status=200)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except RecordNotFoundError as exc:
        return _error_response(404, code="NOT_FOUND", message=str(exc), correlation_id=corr_id)


async def _handle_create_backup(request: web.Request) -> web.Response:
    service = request.app[APP_SERVICE_KEY]
    corr_id = _correlation_id(request)
    auth = _extract_auth_context(request)
    idem_key = request.headers.get("Idempotency-Key", "").strip()
    try:
        body = await request.json()
        if "payload_base64" in body:
            payload_bytes = base64.b64decode(body["payload_base64"], validate=True)
        elif "payload_text" in body:
            payload_bytes = str(body["payload_text"]).encode("utf-8")
        else:
            raise ValueError("Request body must include 'payload_base64' or 'payload_text'.")

        record, manifest, cloud_event, http_status = await service.create_backup(
            auth,
            idempotency_key=idem_key,
            payload_bytes=payload_bytes,
            timestamp=body.get("timestamp"),
            parent_snapshot_id=body.get("parent_snapshot_id"),
            remote_endpoint=body.get("remote_endpoint"),
            correlation_id=corr_id,
        )
        return web.json_response(
            {
                "record": record.to_dict(),
                "manifest": manifest.to_dict(),
                "cloudevent": cloud_event.to_dict(),
                "error_envelope": record.payload.get("error_envelope"),
                "correlation_id": corr_id,
            },
            status=http_status,
        )
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except SSRFValidationError as exc:
        return _error_response(
            400, code="SSRF_BLOCKED", message=str(exc), correlation_id=corr_id
        )
    except IdempotencyConflictError as exc:
        return _error_response(
            409, code="IDEMPOTENCY_CONFLICT", message=str(exc), correlation_id=corr_id
        )
    except RecordNotFoundError as exc:
        return _error_response(404, code="NOT_FOUND", message=str(exc), correlation_id=corr_id)
    except ProviderUnavailableError as exc:
        if exc.envelope is not None:
            return web.json_response(exc.envelope.to_dict(), status=503)
        return _error_response(
            503,
            code="CORE_PROVIDER_UNAVAILABLE",
            message=str(exc),
            correlation_id=corr_id,
            retryable=True,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        return _error_response(400, code="BAD_REQUEST", message=str(exc), correlation_id=corr_id)


async def _handle_restore_backup(request: web.Request) -> web.Response:
    service = request.app[APP_SERVICE_KEY]
    corr_id = _correlation_id(request)
    auth = _extract_auth_context(request)
    snapshot_id = request.match_info.get("snapshot_id")
    point_in_time: str | None = None
    if request.can_read_body:
        raw_body = await request.text()
        if raw_body.strip():
            try:
                parsed = json.loads(raw_body)
                point_in_time = parsed.get("point_in_time")
                if snapshot_id is None:
                    snapshot_id = parsed.get("snapshot_id")
            except json.JSONDecodeError as exc:
                return _error_response(
                    400, code="BAD_REQUEST", message=str(exc), correlation_id=corr_id
                )

    try:
        result, cloud_event = service.restore_backup(
            auth,
            snapshot_id=snapshot_id,
            point_in_time=point_in_time,
            correlation_id=corr_id,
        )
        return web.json_response(
            {
                "restore": result.to_metadata_dict(),
                "payload_base64": base64.b64encode(result.restored_payload).decode("ascii"),
                "cloudevent": cloud_event.to_dict(),
                "correlation_id": corr_id,
            },
            status=200,
        )
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except RecordNotFoundError as exc:
        return _error_response(404, code="NOT_FOUND", message=str(exc), correlation_id=corr_id)
    except SnapshotIntegrityError as exc:
        return _error_response(
            422, code="SNAPSHOT_INTEGRITY_FAILED", message=str(exc), correlation_id=corr_id
        )


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    service = request.app[APP_SERVICE_KEY]
    corr_id = _correlation_id(request)
    auth = _extract_auth_context(request)
    snapshot_id = request.query.get("snapshot_id")

    try:
        service.auth_engine.authorize(auth, "partition:read", target_tenant_id=auth.tenant_id)
        record: CatalogRecord | None = None
        if snapshot_id:
            record = service.get_catalog_record(auth, snapshot_id, correlation_id=corr_id)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except RecordNotFoundError as exc:
        return _error_response(404, code="NOT_FOUND", message=str(exc), correlation_id=corr_id)

    response = web.StreamResponse(
        status=200,
        reason="OK",
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": corr_id,
        },
    )
    await response.prepare(request)

    async def _send_sse(event_name: str, data_obj: dict[str, Any]) -> None:
        frame = f"event: {event_name}\ndata: {json.dumps(data_obj, separators=(',', ':'))}\n\n"
        await response.write(frame.encode("utf-8"))

    if record is not None and "manifest" in record.payload:
        manifest = SnapshotManifest.from_dict(record.payload["manifest"])
        await _send_sse(
            "progress",
            {
                "stage": "partition_routed",
                "percent": 25,
                "partition_name": manifest.partition_route.partition_name,
                "object_store_prefix": manifest.partition_route.object_store_prefix,
            },
        )
        await _send_sse(
            "progress",
            {
                "stage": "chunks_checksummed",
                "percent": 75,
                "snapshot_id": manifest.snapshot_id,
                "chunk_count": len(manifest.chunks),
                "manifest_checksum": manifest.manifest_checksum,
            },
        )
        event = service._build_cloud_event(
            operation=(
                "backup.fallback_created" if manifest.degraded_fallback_used else "backup.created"
            ),
            record=record,
            manifest=manifest,
            correlation_id=corr_id,
        )
        await _send_sse("cloudevent", event.to_dict())
        await _send_sse(
            "complete",
            {
                "stage": "completed",
                "percent": 100,
                "snapshot_id": manifest.snapshot_id,
                "status": record.status,
            },
        )
    else:
        records = service.list_catalog(auth, limit=10, correlation_id=corr_id)
        await _send_sse(
            "progress",
            {"stage": "catalog_synced", "percent": 50, "record_count": len(records)},
        )
        await _send_sse(
            "complete",
            {"stage": "completed", "percent": 100, "record_count": len(records)},
        )

    await response.write_eof()
    return response


async def _on_app_cleanup(app: web.Application) -> None:
    service = app[APP_SERVICE_KEY]
    await service.close()


def create_app(service: PostgresObjectStorePartitioningBackupService) -> web.Application:
    """Create the aiohttp application for R13-F17 using typed `web.AppKey`."""
    app = web.Application()
    app[APP_SERVICE_KEY] = service
    app.on_cleanup.append(_on_app_cleanup)

    app.router.add_get(f"{API_BASE_PATH}/health", _handle_health)
    app.router.add_post(f"{API_BASE_PATH}/partitions/route", _handle_partition_route)
    app.router.add_get(f"{API_BASE_PATH}/catalog", _handle_catalog_list)
    app.router.add_get(f"{API_BASE_PATH}/catalog/{{record_id}}", _handle_catalog_get)
    app.router.add_post(f"{API_BASE_PATH}/backups", _handle_create_backup)
    app.router.add_post(
        f"{API_BASE_PATH}/backups/{{snapshot_id}}/restore", _handle_restore_backup
    )
    app.router.add_post(f"{API_BASE_PATH}/restore", _handle_restore_backup)
    app.router.add_get(f"{API_BASE_PATH}/events/stream", _handle_sse_stream)
    return app
