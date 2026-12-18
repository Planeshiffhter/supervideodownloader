from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import random
import sqlite3
import time
import urllib.parse
import uuid
import zlib
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

import aiohttp
from aiohttp import WSMsgType, web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F22"
CONTRACT_ID = "OWN-06"
CONTRACT_NAME = "contracts.collab.yjs.ws.v1"
OWNER_ID = "R11"
CLOUDEVENT_TYPE = "com.aether.r13.r11_crdt_multiplayer_co_editing_presence.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/collab/crdt/r11-adapter"
ENDPOINT_BASE = "/api/v2/supervideodownloader/r11-crdt-multiplayer-co-editing-presence"
SQLITE_TABLE = "supervideodownloader_collab_crdt_snapshots_f22"
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN06_PROVIDER_UNAVAILABLE"

BINARY_FRAME_MAGIC = b"YJS1"
MSG_SYNC_STEP_1 = 0x00
MSG_SYNC_STEP_2 = 0x01
MSG_AWARENESS = 0x02

PERM_CRDT_READ = "collab:crdt:read"
PERM_CRDT_WRITE = "collab:crdt:write"
PERM_PRESENCE_WRITE = "collab:presence:write"
PERM_CRDT_ADMIN = "collab:crdt:admin"

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({PERM_CRDT_READ}),
    "editor": frozenset({PERM_CRDT_READ, PERM_CRDT_WRITE, PERM_PRESENCE_WRITE}),
    "admin": frozenset({PERM_CRDT_READ, PERM_CRDT_WRITE, PERM_PRESENCE_WRITE, PERM_CRDT_ADMIN}),
    "owner": frozenset({PERM_CRDT_READ, PERM_CRDT_WRITE, PERM_PRESENCE_WRITE, PERM_CRDT_ADMIN}),
}

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
        "100.100.100.200",
    }
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal", ".home.arpa")
_ALLOWED_UPSTREAM_SCHEMES: frozenset[str] = frozenset({"https", "wss"})


class SSRFValidationError(Exception):
    """Raised when an upstream R11 sync URL fails SSRF validation."""


class AuthorizationError(Exception):
    """Raised when an RBAC authorization check denies access."""


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload."""


class ProviderUnavailableError(Exception):
    """Raised when the upstream R11 sync provider cannot serve the request."""

    def __init__(
        self,
        reason: str,
        *,
        retryable: bool = True,
        status_code: int | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retryable = retryable
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    enable_crdt_delta_sync: bool = True
    enable_presence_awareness: bool = True
    enable_websocket_binary_frames: bool = True
    enable_sse_streaming: bool = True
    enable_offline_sqlite_fallback: bool = True
    enable_zed_token_read_cache: bool = True
    max_concurrent_editors: int = 25


@dataclass(frozen=True, slots=True)
class AdapterConfig:
    upstream_sync_url: str = "https://r11-sync.aether.example.com/v1/crdt/sync"
    db_path: str = ":memory:"
    circuit_failure_threshold: int = 5
    circuit_recovery_seconds: float = 30.0
    max_retries: int = 3
    base_backoff_seconds: float = 0.015
    max_backoff_seconds: float = 0.08
    upstream_timeout_seconds: float = 0.15
    presence_default_ttl_seconds: float = 30.0
    zed_token_cache_ttl_seconds: float = 60.0
    otel_ring_buffer_size: int = 1000
    flags: FeatureFlags = field(default_factory=FeatureFlags)


@dataclass(frozen=True, slots=True)
class CRDTOperation:
    client_id: str
    clock: int
    key: str
    value: Any
    deleted: bool = False
    timestamp_ms: int = 0

    def __post_init__(self) -> None:
        if not self.client_id:
            raise ValueError("client_id must be non-empty")
        if self.clock < 1:
            raise ValueError("clock must be >= 1")
        if not self.key:
            raise ValueError("key must be non-empty")
        if self.timestamp_ms < 0:
            raise ValueError("timestamp_ms must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "clock": self.clock,
            "key": self.key,
            "value": self.value,
            "deleted": self.deleted,
            "timestamp_ms": self.timestamp_ms,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CRDTOperation:
        return cls(
            client_id=str(raw["client_id"]),
            clock=int(raw["clock"]),
            key=str(raw["key"]),
            value=raw.get("value"),
            deleted=bool(raw.get("deleted", False)),
            timestamp_ms=int(raw.get("timestamp_ms", 0)),
        )


@dataclass(frozen=True, slots=True)
class PresenceEntry:
    tenant_id: str
    doc_id: str
    client_id: str
    user_id: str
    cursor: dict[str, Any]
    selection: dict[str, Any] | None
    status: str
    updated_at_monotonic: float
    updated_at_iso: str
    ttl_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "user_id": self.user_id,
            "cursor": dict(self.cursor),
            "selection": dict(self.selection) if self.selection is not None else None,
            "status": self.status,
            "updated_at": self.updated_at_iso,
            "ttl_seconds": self.ttl_seconds,
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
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
class OTelSpan:
    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status: str
    attributes: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class AuthContext:
    tenant_id: str
    actor_id: str
    roles: tuple[str, ...]
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class SnapshotRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class SyncResult:
    http_status: int
    snapshot_id: str
    doc_id: str
    tenant_id: str
    status: str
    state_vector: dict[str, int]
    applied_operations: tuple[CRDTOperation, ...]
    delta_for_remote: tuple[CRDTOperation, ...]
    merged_state: dict[str, Any]
    presence: tuple[PresenceEntry, ...]
    audit_checksum: str
    degraded_fallback_used: bool
    correlation_id: str
    cloud_event: dict[str, Any]
    error: StructuredErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "doc_id": self.doc_id,
            "tenant_id": self.tenant_id,
            "status": self.status,
            "contract": CONTRACT_NAME,
            "owner": OWNER_ID,
            "state_vector": dict(self.state_vector),
            "applied_operations": [op.to_dict() for op in self.applied_operations],
            "delta_for_remote": [op.to_dict() for op in self.delta_for_remote],
            "merged_state": dict(self.merged_state),
            "presence": [p.to_dict() for p in self.presence],
            "audit_checksum": self.audit_checksum,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "cloud_event": dict(self.cloud_event),
            "error": self.error.to_dict() if self.error is not None else None,
        }


def compute_canonical_checksum(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return parseChecksum(digest)


def _is_disallowed_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_disallowed_ip(ip.ipv4_mapped)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def validate_upstream_url(
    url: str,
    *,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate an upstream R11 sync URL against SSRF vectors."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise SSRFValidationError("Upstream URL contains control characters or whitespace")

    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_UPSTREAM_SCHEMES:
        raise SSRFValidationError(f"Disallowed upstream URL scheme: {scheme!r}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in upstream URL are forbidden")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFValidationError("Upstream URL must include a valid hostname")

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        raise SSRFValidationError(f"Blocked internal or metadata hostname: {host!r}")

    ip_obj = _try_parse_ip(host)
    if ip_obj is not None:
        if _is_disallowed_ip(ip_obj):
            raise SSRFValidationError(f"Blocked non-public IP address: {host!r}")
        return url

    if dns_resolver is not None:
        resolved_ips = dns_resolver(host)
        if not resolved_ips:
            raise SSRFValidationError(f"DNS resolution returned no addresses for {host!r}")
        for raw_ip in resolved_ips:
            resolved_obj = _try_parse_ip(raw_ip)
            if resolved_obj is None or _is_disallowed_ip(resolved_obj):
                raise SSRFValidationError(f"Hostname {host!r} resolved to disallowed IP {raw_ip!r}")

    return url


def encode_binary_crdt_frame(msg_type: int, payload: Mapping[str, Any]) -> bytes:
    """Encode a Yjs-compatible binary CRDT/awareness frame."""
    if msg_type not in (MSG_SYNC_STEP_1, MSG_SYNC_STEP_2, MSG_AWARENESS):
        raise ValueError(f"Unsupported binary CRDT frame type: {msg_type}")
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw, level=6)
    return BINARY_FRAME_MAGIC + bytes([msg_type]) + compressed


def decode_binary_crdt_frame(frame: bytes) -> tuple[int, dict[str, Any]]:
    """Decode a Yjs-compatible binary CRDT/awareness frame."""
    if len(frame) < 6 or frame[:4] != BINARY_FRAME_MAGIC:
        raise ValueError("Invalid binary CRDT frame header")
    msg_type = frame[4]
    if msg_type not in (MSG_SYNC_STEP_1, MSG_SYNC_STEP_2, MSG_AWARENESS):
        raise ValueError(f"Unsupported binary CRDT frame type: {msg_type}")
    data = json.loads(zlib.decompress(frame[5:]).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Decoded binary CRDT payload must be a JSON object")
    return msg_type, data


class YjsCompatibleCRDTDocument:
    """Deterministic LWW-Element-Map + Operation-Log CRDT with per-client state vectors."""

    def __init__(self, doc_id: str) -> None:
        self.doc_id = doc_id
        self._ops: dict[tuple[str, int], CRDTOperation] = {}
        self._state_vector: dict[str, int] = {}
        self._lamport_clock: int = 0

    def apply_local(
        self,
        client_id: str,
        key: str,
        value: Any,
        *,
        deleted: bool = False,
        timestamp_ms: int = 0,
    ) -> CRDTOperation:
        next_clock = max(self._lamport_clock, self._state_vector.get(client_id, 0)) + 1
        op = CRDTOperation(
            client_id=client_id,
            clock=next_clock,
            key=key,
            value=None if deleted else value,
            deleted=deleted,
            timestamp_ms=timestamp_ms,
        )
        self.merge((op,))
        return op

    def merge(self, operations: Iterable[CRDTOperation]) -> list[CRDTOperation]:
        newly_applied: list[CRDTOperation] = []
        for op in operations:
            op_id = (op.client_id, op.clock)
            if op_id in self._ops:
                continue
            self._ops[op_id] = op
            prev_clock = self._state_vector.get(op.client_id, 0)
            if op.clock > prev_clock:
                self._state_vector[op.client_id] = op.clock
            if op.clock > self._lamport_clock:
                self._lamport_clock = op.clock
            newly_applied.append(op)
        newly_applied.sort(key=lambda item: (item.clock, item.client_id))
        return newly_applied

    def state_vector(self) -> dict[str, int]:
        return {cid: self._state_vector[cid] for cid in sorted(self._state_vector)}

    def diff_since(self, remote_state_vector: Mapping[str, int]) -> list[CRDTOperation]:
        delta = [
            op
            for op in self._ops.values()
            if op.clock > int(remote_state_vector.get(op.client_id, 0))
        ]
        delta.sort(key=lambda item: (item.clock, item.client_id))
        return delta

    def all_operations(self) -> list[CRDTOperation]:
        ops = list(self._ops.values())
        ops.sort(key=lambda item: (item.clock, item.client_id))
        return ops

    def materialized_state(self) -> dict[str, Any]:
        winners: dict[str, CRDTOperation] = {}
        for op in self._ops.values():
            existing = winners.get(op.key)
            if existing is None or self._order_key(op) > self._order_key(existing):
                winners[op.key] = op
        return {
            key: winners[key].value
            for key in sorted(winners)
            if not winners[key].deleted
        }

    def clone(self) -> YjsCompatibleCRDTDocument:
        copy = YjsCompatibleCRDTDocument(self.doc_id)
        copy.merge(self._ops.values())
        return copy

    @staticmethod
    def _order_key(op: CRDTOperation) -> tuple[int, str, int]:
        return (op.clock, op.client_id, 1 if op.deleted else 0)


class PresenceRegistry:
    """Ephemeral awareness/presence heartbeat state with per-entry TTL expiry."""

    def __init__(
        self,
        *,
        default_ttl_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._default_ttl_seconds = default_ttl_seconds
        self._clock = clock
        self._entries: dict[tuple[str, str, str], PresenceEntry] = {}

    def heartbeat(
        self,
        *,
        tenant_id: str,
        doc_id: str,
        client_id: str,
        user_id: str,
        cursor: Mapping[str, Any],
        selection: Mapping[str, Any] | None = None,
        status: str = "online",
        ttl_seconds: float | None = None,
    ) -> PresenceEntry:
        if status not in ("online", "idle", "away"):
            raise ValueError(f"Unsupported presence status: {status!r}")
        effective_ttl = self._default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if effective_ttl <= 0:
            raise ValueError("ttl_seconds must be > 0")
        now_mono = self._clock()
        entry = PresenceEntry(
            tenant_id=tenant_id,
            doc_id=doc_id,
            client_id=client_id,
            user_id=user_id,
            cursor=dict(cursor),
            selection=dict(selection) if selection is not None else None,
            status=status,
            updated_at_monotonic=now_mono,
            updated_at_iso=datetime.now(UTC).isoformat(),
            ttl_seconds=effective_ttl,
        )
        self._entries[(tenant_id, doc_id, client_id)] = entry
        return entry

    def remove(self, tenant_id: str, doc_id: str, client_id: str) -> bool:
        return self._entries.pop((tenant_id, doc_id, client_id), None) is not None

    def active_peers(self, tenant_id: str, doc_id: str) -> list[PresenceEntry]:
        now_mono = self._clock()
        expired_keys: list[tuple[str, str, str]] = []
        active: list[PresenceEntry] = []
        for key, entry in self._entries.items():
            if now_mono - entry.updated_at_monotonic >= entry.ttl_seconds:
                expired_keys.append(key)
                continue
            if entry.tenant_id == tenant_id and entry.doc_id == doc_id:
                active.append(entry)
        for key in expired_keys:
            self._entries.pop(key, None)
        active.sort(key=lambda item: item.client_id)
        return active


class CRDTBroadcastHub:
    """Non-blocking async pub-sub fan-out hub for concurrent CRDT editors and SSE listeners."""

    def __init__(self) -> None:
        self._rooms: dict[tuple[str, str], dict[str, asyncio.Queue[dict[str, Any]]]] = {}

    def subscribe(
        self,
        tenant_id: str,
        doc_id: str,
        client_id: str,
        *,
        max_queue_size: int = 256,
    ) -> asyncio.Queue[dict[str, Any]]:
        room_key = (tenant_id, doc_id)
        room = self._rooms.setdefault(room_key, {})
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max_queue_size)
        room[client_id] = queue
        return queue

    def unsubscribe(
        self,
        tenant_id: str,
        doc_id: str,
        client_id: str,
    ) -> None:
        room_key = (tenant_id, doc_id)
        room = self._rooms.get(room_key)
        if room is None:
            return
        room.pop(client_id, None)
        if not room:
            self._rooms.pop(room_key, None)

    def publish(
        self,
        tenant_id: str,
        doc_id: str,
        event: dict[str, Any],
        *,
        exclude_client_id: str | None = None,
    ) -> int:
        room = self._rooms.get((tenant_id, doc_id))
        if not room:
            return 0
        delivered = 0
        for cid, queue in room.items():
            if exclude_client_id is not None and cid == exclude_client_id:
                continue
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
                delivered += 1
            except asyncio.QueueFull:
                pass
        return delivered

    def subscriber_count(self, tenant_id: str, doc_id: str) -> int:
        room = self._rooms.get((tenant_id, doc_id))
        return len(room) if room else 0


class RBACAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = 60.0,
        enable_read_cache: bool = True,
        policy_evaluator: Callable[[AuthContext, str], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cache_ttl_seconds = cache_ttl_seconds
        self._enable_read_cache = enable_read_cache
        self._policy_evaluator = policy_evaluator or self._default_policy_evaluator
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}
        self.cache_hits: int = 0
        self.cache_misses: int = 0
        self.evaluations: int = 0

    @staticmethod
    def _default_policy_evaluator(auth: AuthContext, permission: str) -> bool:
        if not auth.tenant_id or not auth.actor_id or not auth.roles:
            return False
        for role in auth.roles:
            perms = _ROLE_PERMISSIONS.get(role.strip().lower())
            if perms is not None and permission in perms:
                return True
        return False

    def authorize(self, auth: AuthContext, permission: str, *, is_write: bool) -> bool:
        if not auth.tenant_id or not auth.actor_id:
            return False

        if not is_write and self._enable_read_cache and auth.zed_token:
            cache_key = (auth.tenant_id, auth.actor_id, permission, auth.zed_token)
            cached = self._read_cache.get(cache_key)
            now_mono = self._clock()
            if cached is not None:
                allowed, expires_at = cached
                if now_mono < expires_at:
                    self.cache_hits += 1
                    return allowed
                self._read_cache.pop(cache_key, None)
            self.cache_misses += 1
            decision = self._evaluate_fail_closed(auth, permission)
            self._read_cache[cache_key] = (decision, now_mono + self._cache_ttl_seconds)
            return decision

        # Writes ALWAYS bypass read cache and fail closed on any evaluator error.
        return self._evaluate_fail_closed(auth, permission)

    def _evaluate_fail_closed(self, auth: AuthContext, permission: str) -> bool:
        self.evaluations += 1
        try:
            result = self._policy_evaluator(auth, permission)
        except Exception:
            return False
        return result is True


class CircuitBreaker:
    """5-failure / 30s recovery circuit breaker for upstream R11 calls."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._state: str = "closed"
        self._consecutive_failures: int = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if (
            self._state == "open"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout_seconds
        ):
            self._state = "half_open"
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        current = self.state
        return current in ("closed", "half_open")

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = "closed"

    def record_failure(self) -> None:
        if self._state == "half_open":
            self._state = "open"
            self._opened_at = self._clock()
            self._consecutive_failures = self._failure_threshold
            return
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


class OTelRingBufferEmitter:
    """Non-blocking OpenTelemetry-compatible span emitter with 1000-event ring buffer."""

    def __init__(self, *, max_events: int = 1000) -> None:
        self._buffer: deque[OTelSpan] = deque(maxlen=max_events)
        self._max_events = max_events

    @property
    def max_events(self) -> int:
        return self._max_events

    def emit(
        self,
        name: str,
        *,
        start_time_ns: int,
        end_time_ns: int,
        status: str = "OK",
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpan:
        span = OTelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_ns=start_time_ns,
            end_time_ns=end_time_ns,
            duration_ms=max(0.0, (end_time_ns - start_time_ns) / 1_000_000.0),
            status=status,
            attributes=dict(attributes) if attributes else {},
        )
        self._buffer.append(span)
        return span

    @contextmanager
    def span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Any:
        start_ns = time.time_ns()
        attrs = dict(attributes) if attributes else {}
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.time_ns()
            self.emit(
                name,
                start_time_ns=start_ns,
                end_time_ns=end_ns,
                status=status,
                attributes=attrs,
                trace_id=trace_id,
            )

    def snapshot(self) -> list[OTelSpan]:
        return list(self._buffer)

    def count(self) -> int:
        return len(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()


class UpstreamSyncTransport(Protocol):
    async def push_delta(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float,
    ) -> dict[str, Any]: ...

    async def close(self) -> None: ...


class AiohttpR11SyncClient:
    """Real aiohttp-backed upstream transport for R11 CRDT delta sync."""

    def __init__(
        self,
        *,
        session: aiohttp.ClientSession | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
    ) -> None:
        self._session = session
        self._owns_session = session is None
        self._dns_resolver = dns_resolver

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._owns_session = True
        return self._session

    async def push_delta(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        safe_url = validate_upstream_url(url, dns_resolver=self._dns_resolver)
        session = await self._ensure_session()
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        try:
            async with session.post(safe_url, json=payload, headers=headers, timeout=timeout) as resp:
                status = resp.status
                if status == 429 or status >= 500:
                    raise ProviderUnavailableError(
                        f"Upstream R11 returned transient HTTP {status}",
                        retryable=True,
                        status_code=status,
                    )
                if status >= 400:
                    raise ProviderUnavailableError(
                        f"Upstream R11 rejected request with HTTP {status}",
                        retryable=False,
                        status_code=status,
                    )
                data = await resp.json()
                return data if isinstance(data, dict) else {}
        except ProviderUnavailableError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ProviderUnavailableError(
                f"Upstream R11 transport failure: {type(exc).__name__}",
                retryable=True,
                status_code=None,
            ) from exc

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()


class SQLiteCRDTSnapshotRepository:
    """SQLite persistence layer for supervideodownloader_collab_crdt_snapshots_f22."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            db_path,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("SQLiteCRDTSnapshotRepository connection is closed")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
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
        conn.commit()

    def insert_snapshot(self, record: SnapshotRecord) -> None:
        conn = self._require_conn()
        conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE} (
                id, tenant_id, idempotency_key, status,
                payload_json, audit_checksum, created_at, updated_at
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
        conn.commit()

    def get_by_id(self, tenant_id: str, snapshot_id: str) -> SnapshotRecord | None:
        conn = self._require_conn()
        row = conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status,
                   payload_json, audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (snapshot_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> SnapshotRecord | None:
        conn = self._require_conn()
        row = conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status,
                   payload_json, audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, *, limit: int = 50) -> list[SnapshotRecord]:
        conn = self._require_conn()
        rows = conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status,
                   payload_json, audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, min(limit, 500))),
        ).fetchall()
        return [self._row_to_record(row) for row in rows]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> SnapshotRecord:
        return SnapshotRecord(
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
        if self._conn is not None:
            self._conn.close()
            self._conn = None


class R11CRDTAdapterService:
    """Feature R13-F22 thin adapter for R11 CRDT Multiplayer Co-Editing & Presence."""

    def __init__(
        self,
        *,
        config: AdapterConfig | None = None,
        repository: SQLiteCRDTSnapshotRepository | None = None,
        upstream_transport: UpstreamSyncTransport | None = None,
        authorizer: RBACAuthorizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        presence_registry: PresenceRegistry | None = None,
        broadcast_hub: CRDTBroadcastHub | None = None,
        otel_emitter: OTelRingBufferEmitter | None = None,
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config or AdapterConfig()
        self.repository = repository or SQLiteCRDTSnapshotRepository(self.config.db_path)
        self.upstream_transport = upstream_transport or AiohttpR11SyncClient(
            dns_resolver=dns_resolver
        )
        self.authorizer = authorizer or RBACAuthorizer(
            cache_ttl_seconds=self.config.zed_token_cache_ttl_seconds,
            enable_read_cache=self.config.flags.enable_zed_token_read_cache,
            clock=clock,
        )
        self.circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=self.config.circuit_failure_threshold,
            recovery_timeout_seconds=self.config.circuit_recovery_seconds,
            clock=clock,
        )
        self.presence_registry = presence_registry or PresenceRegistry(
            default_ttl_seconds=self.config.presence_default_ttl_seconds,
            clock=clock,
        )
        self.broadcast_hub = broadcast_hub or CRDTBroadcastHub()
        self.otel_emitter = otel_emitter or OTelRingBufferEmitter(
            max_events=self.config.otel_ring_buffer_size
        )
        self._dns_resolver = dns_resolver
        self._sleep_fn = sleep_fn
        self._rng = rng or random.Random()
        self._clock = clock
        self._documents: dict[tuple[str, str], YjsCompatibleCRDTDocument] = {}

    def get_or_create_document(self, tenant_id: str, doc_id: str) -> YjsCompatibleCRDTDocument:
        key = (tenant_id, doc_id)
        doc = self._documents.get(key)
        if doc is None:
            doc = YjsCompatibleCRDTDocument(doc_id)
            self._documents[key] = doc
        return doc

    def build_cloud_event(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        snapshot_id: str,
        doc_id: str,
        status: str,
        state_vector: Mapping[str, int],
        operations: Sequence[CRDTOperation],
        merged_state: Mapping[str, Any],
        presence: Sequence[PresenceEntry],
        audit_checksum: str,
        degraded_fallback_used: bool,
        error: StructuredErrorEnvelope | None = None,
    ) -> dict[str, Any]:
        return {
            "specversion": "1.0",
            "id": str(uuid.uuid4()),
            "source": CLOUDEVENT_SOURCE,
            "type": CLOUDEVENT_TYPE,
            "time": datetime.now(UTC).isoformat(),
            "datacontenttype": "application/json",
            "subject": f"{tenant_id}/{doc_id}/{snapshot_id}",
            "tenantid": tenant_id,
            "correlationid": correlation_id,
            "data": {
                "contract": CONTRACT_NAME,
                "owner": OWNER_ID,
                "snapshot_id": snapshot_id,
                "doc_id": doc_id,
                "status": status,
                "state_vector": dict(state_vector),
                "operations": [op.to_dict() for op in operations],
                "merged_state": dict(merged_state),
                "presence": [p.to_dict() for p in presence],
                "audit_checksum": audit_checksum,
                "degraded_fallback_used": degraded_fallback_used,
                "error": error.to_dict() if error is not None else None,
            },
        }

    async def sync_delta(
        self,
        *,
        auth: AuthContext,
        doc_id: str,
        idempotency_key: str,
        operations: Sequence[CRDTOperation],
        remote_state_vector: Mapping[str, int] | None = None,
        upstream_url_override: str | None = None,
        origin_client_id: str | None = None,
        correlation_id: str | None = None,
    ) -> SyncResult:
        corr_id = correlation_id or str(uuid.uuid4())
        with self.otel_emitter.span(
            "r11.crdt.sync_delta",
            attributes={
                "feature_id": FEATURE_ID,
                "contract": CONTRACT_ID,
                "tenant_id": auth.tenant_id,
                "doc_id": doc_id,
                "correlation_id": corr_id,
            },
        ) as span_attrs:
            if not self.authorizer.authorize(auth, PERM_CRDT_WRITE, is_write=True):
                raise AuthorizationError("Write access denied for collab:crdt:write")

            if not doc_id.strip():
                raise ValueError("doc_id must be non-empty")
            if not idempotency_key.strip():
                raise ValueError("Idempotency-Key must be non-empty")

            target_url = upstream_url_override or self.config.upstream_sync_url
            validate_upstream_url(target_url, dns_resolver=self._dns_resolver)

            remote_sv = {str(k): int(v) for k, v in (remote_state_vector or {}).items()}
            request_fingerprint = compute_canonical_checksum(
                {
                    "doc_id": doc_id,
                    "operations": [op.to_dict() for op in operations],
                    "remote_state_vector": remote_sv,
                    "upstream_url": target_url,
                }
            )

            existing = self.repository.get_by_idempotency_key(auth.tenant_id, idempotency_key)
            if existing is not None:
                stored = json.loads(existing.payload_json)
                if stored.get("request_fingerprint") != request_fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used with a different request payload"
                    )
                span_attrs["idempotent_replay"] = True
                return self._sync_result_from_stored(
                    existing,
                    stored,
                    http_status=200,
                    correlation_id=corr_id,
                )

            doc = self.get_or_create_document(auth.tenant_id, doc_id)
            applied_ops = doc.merge(operations)

            upstream_payload = {
                "tenant_id": auth.tenant_id,
                "doc_id": doc_id,
                "state_vector": doc.state_vector(),
                "operations": [op.to_dict() for op in applied_ops],
            }
            upstream_headers = {
                "X-Tenant-Id": auth.tenant_id,
                "X-Correlation-Id": corr_id,
                "Idempotency-Key": idempotency_key,
            }

            fallback_start = self._clock()
            degraded_fallback_used = False
            error_envelope: StructuredErrorEnvelope | None = None
            status = "synced"

            try:
                upstream_resp = await self._call_upstream_with_resilience(
                    target_url,
                    upstream_payload,
                    upstream_headers,
                )
                remote_ops_raw = upstream_resp.get("operations", [])
                if isinstance(remote_ops_raw, list) and remote_ops_raw:
                    remote_ops = [CRDTOperation.from_dict(item) for item in remote_ops_raw]
                    extra_applied = doc.merge(remote_ops)
                    applied_ops.extend(extra_applied)
            except ProviderUnavailableError as exc:
                fallback_ms = (self._clock() - fallback_start) * 1000.0
                span_attrs["provider_unavailable"] = True
                span_attrs["circuit_state"] = self.circuit_breaker.state
                if not self.config.flags.enable_offline_sqlite_fallback:
                    raise
                degraded_fallback_used = True
                status = "degraded_local_fallback"
                error_envelope = StructuredErrorEnvelope(
                    code=ERROR_CODE_PROVIDER_UNAVAILABLE,
                    retryable=exc.retryable,
                    degraded_fallback_used=True,
                    correlation_id=corr_id,
                    details={
                        "reason": exc.reason,
                        "status_code": exc.status_code,
                        "circuit_state": self.circuit_breaker.state,
                        "fallback_latency_ms": round(fallback_ms, 3),
                    },
                )

            delta_for_remote = doc.diff_since(remote_sv)
            merged_state = doc.materialized_state()
            state_vector = doc.state_vector()
            active_presence = self.presence_registry.active_peers(auth.tenant_id, doc_id)

            snapshot_id = f"snap_{uuid.uuid4().hex[:16]}"
            now_iso = datetime.now(UTC).isoformat()
            audit_checksum = compute_canonical_checksum(
                {
                    "snapshot_id": snapshot_id,
                    "tenant_id": auth.tenant_id,
                    "doc_id": doc_id,
                    "state_vector": state_vector,
                    "merged_state": merged_state,
                    "status": status,
                }
            )
            cloud_event = self.build_cloud_event(
                tenant_id=auth.tenant_id,
                correlation_id=corr_id,
                snapshot_id=snapshot_id,
                doc_id=doc_id,
                status=status,
                state_vector=state_vector,
                operations=applied_ops,
                merged_state=merged_state,
                presence=active_presence,
                audit_checksum=audit_checksum,
                degraded_fallback_used=degraded_fallback_used,
                error=error_envelope,
            )

            stored_payload = {
                "request_fingerprint": request_fingerprint,
                "doc_id": doc_id,
                "state_vector": state_vector,
                "applied_operations": [op.to_dict() for op in applied_ops],
                "delta_for_remote": [op.to_dict() for op in delta_for_remote],
                "merged_state": merged_state,
                "presence": [p.to_dict() for p in active_presence],
                "degraded_fallback_used": degraded_fallback_used,
                "correlation_id": corr_id,
                "cloud_event": cloud_event,
                "error": error_envelope.to_dict() if error_envelope is not None else None,
            }
            record = SnapshotRecord(
                id=snapshot_id,
                tenant_id=auth.tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload_json=json.dumps(stored_payload, sort_keys=True, separators=(",", ":")),
                audit_checksum=audit_checksum,
                created_at=now_iso,
                updated_at=now_iso,
            )
            self.repository.insert_snapshot(record)

            self.broadcast_hub.publish(
                auth.tenant_id,
                doc_id,
                {
                    "type": "sync_step_2",
                    "snapshot_id": snapshot_id,
                    "doc_id": doc_id,
                    "state_vector": state_vector,
                    "operations": [op.to_dict() for op in applied_ops],
                    "merged_state": merged_state,
                    "degraded_fallback_used": degraded_fallback_used,
                    "correlation_id": corr_id,
                },
                exclude_client_id=origin_client_id,
            )

            return SyncResult(
                http_status=201,
                snapshot_id=snapshot_id,
                doc_id=doc_id,
                tenant_id=auth.tenant_id,
                status=status,
                state_vector=state_vector,
                applied_operations=tuple(applied_ops),
                delta_for_remote=tuple(delta_for_remote),
                merged_state=merged_state,
                presence=tuple(active_presence),
                audit_checksum=audit_checksum,
                degraded_fallback_used=degraded_fallback_used,
                correlation_id=corr_id,
                cloud_event=cloud_event,
                error=error_envelope,
            )

    async def _call_upstream_with_resilience(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        if not self.circuit_breaker.allow_request():
            raise ProviderUnavailableError(
                "Upstream R11 circuit breaker is open",
                retryable=True,
                status_code=503,
            )

        last_exc: ProviderUnavailableError | None = None
        total_attempts = self.config.max_retries + 1
        for attempt in range(total_attempts):
            try:
                result = await self.upstream_transport.push_delta(
                    url,
                    payload,
                    headers,
                    self.config.upstream_timeout_seconds,
                )
                self.circuit_breaker.record_success()
                return result
            except ProviderUnavailableError as exc:
                last_exc = exc
                self.circuit_breaker.record_failure()
                if not exc.retryable or attempt >= self.config.max_retries:
                    break
                if not self.circuit_breaker.allow_request():
                    break
                raw_delay = min(
                    self.config.max_backoff_seconds,
                    self.config.base_backoff_seconds * (2**attempt),
                )
                jittered_delay = raw_delay * (0.5 + 0.5 * self._rng.random())
                await self._sleep_fn(jittered_delay)

        assert last_exc is not None
        raise last_exc

    def _sync_result_from_stored(
        self,
        record: SnapshotRecord,
        stored: Mapping[str, Any],
        *,
        http_status: int,
        correlation_id: str,
    ) -> SyncResult:
        error_raw = stored.get("error")
        error_env = (
            StructuredErrorEnvelope(
                code=str(error_raw["code"]),
                retryable=bool(error_raw["retryable"]),
                degraded_fallback_used=bool(error_raw["degraded_fallback_used"]),
                correlation_id=str(error_raw["correlation_id"]),
                details=dict(error_raw["details"]),
            )
            if isinstance(error_raw, dict)
            else None
        )
        return SyncResult(
            http_status=http_status,
            snapshot_id=record.id,
            doc_id=str(stored["doc_id"]),
            tenant_id=record.tenant_id,
            status=record.status,
            state_vector={str(k): int(v) for k, v in stored["state_vector"].items()},
            applied_operations=tuple(
                CRDTOperation.from_dict(op) for op in stored.get("applied_operations", [])
            ),
            delta_for_remote=tuple(
                CRDTOperation.from_dict(op) for op in stored.get("delta_for_remote", [])
            ),
            merged_state=dict(stored.get("merged_state", {})),
            presence=tuple(
                PresenceEntry(
                    tenant_id=record.tenant_id,
                    doc_id=str(stored["doc_id"]),
                    client_id=str(p["client_id"]),
                    user_id=str(p["user_id"]),
                    cursor=dict(p["cursor"]),
                    selection=dict(p["selection"]) if p.get("selection") is not None else None,
                    status=str(p["status"]),
                    updated_at_monotonic=0.0,
                    updated_at_iso=str(p["updated_at"]),
                    ttl_seconds=float(p["ttl_seconds"]),
                )
                for p in stored.get("presence", [])
            ),
            audit_checksum=record.audit_checksum,
            degraded_fallback_used=bool(stored.get("degraded_fallback_used", False)),
            correlation_id=correlation_id,
            cloud_event=dict(stored.get("cloud_event", {})),
            error=error_env,
        )

    def get_snapshot(self, auth: AuthContext, snapshot_id: str) -> dict[str, Any] | None:
        with self.otel_emitter.span(
            "r11.crdt.get_snapshot",
            attributes={"tenant_id": auth.tenant_id, "snapshot_id": snapshot_id},
        ):
            if not self.authorizer.authorize(auth, PERM_CRDT_READ, is_write=False):
                raise AuthorizationError("Read access denied for collab:crdt:read")
            record = self.repository.get_by_id(auth.tenant_id, snapshot_id)
            if record is None:
                return None
            payload = json.loads(record.payload_json)
            return {
                "snapshot_id": record.id,
                "tenant_id": record.tenant_id,
                "idempotency_key": record.idempotency_key,
                "status": record.status,
                "audit_checksum": record.audit_checksum,
                "created_at": record.created_at,
                "updated_at": record.updated_at,
                "doc_id": payload["doc_id"],
                "state_vector": payload["state_vector"],
                "merged_state": payload["merged_state"],
                "degraded_fallback_used": payload["degraded_fallback_used"],
                "cloud_event": payload["cloud_event"],
                "error": payload.get("error"),
            }

    def list_snapshots(self, auth: AuthContext, *, limit: int = 50) -> list[dict[str, Any]]:
        with self.otel_emitter.span(
            "r11.crdt.list_snapshots",
            attributes={"tenant_id": auth.tenant_id, "limit": limit},
        ):
            if not self.authorizer.authorize(auth, PERM_CRDT_READ, is_write=False):
                raise AuthorizationError("Read access denied for collab:crdt:read")
            records = self.repository.list_by_tenant(auth.tenant_id, limit=limit)
            items: list[dict[str, Any]] = []
            for record in records:
                payload = json.loads(record.payload_json)
                items.append(
                    {
                        "snapshot_id": record.id,
                        "tenant_id": record.tenant_id,
                        "doc_id": payload["doc_id"],
                        "status": record.status,
                        "audit_checksum": record.audit_checksum,
                        "created_at": record.created_at,
                        "degraded_fallback_used": payload["degraded_fallback_used"],
                    }
                )
            return items

    def update_presence(
        self,
        *,
        auth: AuthContext,
        doc_id: str,
        client_id: str,
        cursor: Mapping[str, Any],
        selection: Mapping[str, Any] | None = None,
        status: str = "online",
        ttl_seconds: float | None = None,
    ) -> PresenceEntry:
        with self.otel_emitter.span(
            "r11.crdt.update_presence",
            attributes={"tenant_id": auth.tenant_id, "doc_id": doc_id, "client_id": client_id},
        ):
            if not self.authorizer.authorize(auth, PERM_PRESENCE_WRITE, is_write=True):
                raise AuthorizationError("Write access denied for collab:presence:write")
            entry = self.presence_registry.heartbeat(
                tenant_id=auth.tenant_id,
                doc_id=doc_id,
                client_id=client_id,
                user_id=auth.actor_id,
                cursor=cursor,
                selection=selection,
                status=status,
                ttl_seconds=ttl_seconds,
            )
            self.broadcast_hub.publish(
                auth.tenant_id,
                doc_id,
                {
                    "type": "presence",
                    "doc_id": doc_id,
                    "presence": entry.to_dict(),
                },
                exclude_client_id=client_id,
            )
            return entry

    def get_presence(self, auth: AuthContext, doc_id: str) -> list[PresenceEntry]:
        with self.otel_emitter.span(
            "r11.crdt.get_presence",
            attributes={"tenant_id": auth.tenant_id, "doc_id": doc_id},
        ):
            if not self.authorizer.authorize(auth, PERM_CRDT_READ, is_write=False):
                raise AuthorizationError("Read access denied for collab:crdt:read")
            return self.presence_registry.active_peers(auth.tenant_id, doc_id)

    async def close(self) -> None:
        self.repository.close()
        await self.upstream_transport.close()


ADAPTER_APP_KEY: web.AppKey[R11CRDTAdapterService] = web.AppKey(
    "r11_crdt_adapter_service",
    R11CRDTAdapterService,
)


def _extract_auth_context(request: web.Request) -> AuthContext:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    actor_id = request.headers.get("X-Actor-Id", "").strip()
    roles_raw = request.headers.get("X-Roles", "").strip()
    roles = tuple(r.strip() for r in roles_raw.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return AuthContext(
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


async def _handle_post_sync(request: web.Request) -> web.Response:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)

    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key:
        return web.json_response({"error": "Missing Idempotency-Key header"}, status=400)

    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    if not isinstance(body, dict) or not body.get("doc_id"):
        return web.json_response({"error": "Body must include non-empty doc_id"}, status=400)

    try:
        ops = [CRDTOperation.from_dict(item) for item in body.get("operations", [])]
    except (KeyError, TypeError, ValueError) as exc:
        return web.json_response({"error": f"Invalid CRDT operation: {exc}"}, status=400)

    try:
        result = await service.sync_delta(
            auth=auth,
            doc_id=str(body["doc_id"]),
            idempotency_key=idempotency_key,
            operations=ops,
            remote_state_vector=body.get("remote_state_vector"),
            upstream_url_override=body.get("upstream_sync_url"),
            origin_client_id=body.get("client_id"),
            correlation_id=correlation_id,
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    except SSRFValidationError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except ProviderUnavailableError as exc:
        envelope = StructuredErrorEnvelope(
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            retryable=exc.retryable,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details={
                "reason": exc.reason,
                "status_code": exc.status_code,
                "circuit_state": service.circuit_breaker.state,
            },
        )
        return web.json_response({"error": envelope.to_dict()}, status=503)

    headers = {"X-Correlation-Id": result.correlation_id}
    if result.degraded_fallback_used:
        headers["X-Degraded-Fallback"] = "true"
    return web.json_response(result.to_dict(), status=result.http_status, headers=headers)


async def _handle_list_snapshots(request: web.Request) -> web.Response:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)
    limit = int(request.query.get("limit", "50"))
    try:
        items = service.list_snapshots(auth, limit=limit)
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    return web.json_response(
        {"tenant_id": auth.tenant_id, "snapshots": items, "count": len(items)},
        status=200,
    )


async def _handle_get_snapshot(request: web.Request) -> web.Response:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)
    snapshot_id = request.match_info["snapshot_id"]
    try:
        snapshot = service.get_snapshot(auth, snapshot_id)
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    if snapshot is None:
        return web.json_response({"error": "Snapshot not found"}, status=404)
    return web.json_response(snapshot, status=200)


async def _handle_post_presence(request: web.Request) -> web.Response:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"error": "Invalid JSON body"}, status=400)
    if not isinstance(body, dict) or not body.get("doc_id") or not body.get("client_id"):
        return web.json_response({"error": "Body must include doc_id and client_id"}, status=400)
    try:
        entry = service.update_presence(
            auth=auth,
            doc_id=str(body["doc_id"]),
            client_id=str(body["client_id"]),
            cursor=body.get("cursor") or {},
            selection=body.get("selection"),
            status=str(body.get("status", "online")),
            ttl_seconds=body.get("ttl_seconds"),
        )
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"presence": entry.to_dict()}, status=200)


async def _handle_get_presence(request: web.Request) -> web.Response:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)
    doc_id = request.match_info["doc_id"]
    try:
        peers = service.get_presence(auth, doc_id)
    except AuthorizationError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    return web.json_response(
        {"doc_id": doc_id, "peers": [p.to_dict() for p in peers], "count": len(peers)},
        status=200,
    )


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)
    if not service.authorizer.authorize(auth, PERM_CRDT_READ, is_write=False):
        return web.json_response({"error": "Read access denied for collab:crdt:read"}, status=403)

    doc_id = request.query.get("doc_id", "default-doc")
    max_events = max(1, int(request.query.get("max_events", "1")))
    timeout_s = float(request.query.get("timeout", "0.5"))
    client_id = request.query.get("client_id", f"sse-{uuid.uuid4().hex[:8]}")

    resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await resp.prepare(request)

    doc = service.get_or_create_document(auth.tenant_id, doc_id)
    peers = service.presence_registry.active_peers(auth.tenant_id, doc_id)
    initial_payload = {
        "doc_id": doc_id,
        "state_vector": doc.state_vector(),
        "merged_state": doc.materialized_state(),
        "presence": [p.to_dict() for p in peers],
        "progress": 100,
    }
    await resp.write(
        f"event: snapshot\ndata: {json.dumps(initial_payload, sort_keys=True)}\n\n".encode("utf-8")
    )

    emitted = 1
    if emitted < max_events:
        queue = service.broadcast_hub.subscribe(auth.tenant_id, doc_id, client_id)
        try:
            while emitted < max_events:
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=timeout_s)
                except TimeoutError:
                    break
                evt_name = str(evt.get("type", "update"))
                await resp.write(
                    f"event: {evt_name}\ndata: {json.dumps(evt, sort_keys=True)}\n\n".encode(
                        "utf-8"
                    )
                )
                emitted += 1
        finally:
            service.broadcast_hub.unsubscribe(auth.tenant_id, doc_id, client_id)

    await resp.write_eof()
    return resp


async def _handle_websocket(request: web.Request) -> web.StreamResponse:
    service = request.app[ADAPTER_APP_KEY]
    auth = _extract_auth_context(request)
    if not auth.tenant_id:
        return web.json_response({"error": "Missing X-Tenant-Id header"}, status=400)
    if not service.authorizer.authorize(auth, PERM_CRDT_READ, is_write=False):
        return web.json_response({"error": "Read access denied for collab:crdt:read"}, status=403)

    doc_id = request.query.get("doc_id", "default-doc")
    client_id = request.query.get("client_id", f"ws-{uuid.uuid4().hex[:8]}")
    binary_mode = request.query.get("format", "json").lower() == "binary"

    ws = web.WebSocketResponse(heartbeat=30.0)
    await ws.prepare(request)

    queue = service.broadcast_hub.subscribe(auth.tenant_id, doc_id, client_id)

    async def _forward_hub_events() -> None:
        try:
            while not ws.closed:
                evt = await queue.get()
                if ws.closed:
                    break
                if binary_mode and service.config.flags.enable_websocket_binary_frames:
                    mtype = MSG_AWARENESS if evt.get("type") == "presence" else MSG_SYNC_STEP_2
                    await ws.send_bytes(encode_binary_crdt_frame(mtype, evt))
                else:
                    await ws.send_json(evt)
        except asyncio.CancelledError:
            return

    sender_task = asyncio.create_task(_forward_hub_events())
    doc = service.get_or_create_document(auth.tenant_id, doc_id)

    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                payload = json.loads(msg.data)
                msg_type = payload.get("type")
                if msg_type == "sync_step_1":
                    remote_sv = payload.get("state_vector") or {}
                    delta = doc.diff_since(remote_sv)
                    await ws.send_json(
                        {
                            "type": "sync_step_2",
                            "doc_id": doc_id,
                            "state_vector": doc.state_vector(),
                            "operations": [op.to_dict() for op in delta],
                            "merged_state": doc.materialized_state(),
                        }
                    )
                elif msg_type in ("sync_step_2", "update"):
                    if not service.authorizer.authorize(auth, PERM_CRDT_WRITE, is_write=True):
                        await ws.send_json({"type": "error", "code": "FORBIDDEN"})
                        continue
                    ops = [CRDTOperation.from_dict(item) for item in payload.get("operations", [])]
                    applied = doc.merge(ops)
                    broadcast_evt = {
                        "type": "sync_step_2",
                        "doc_id": doc_id,
                        "origin_client_id": client_id,
                        "state_vector": doc.state_vector(),
                        "operations": [op.to_dict() for op in applied],
                        "merged_state": doc.materialized_state(),
                    }
                    service.broadcast_hub.publish(
                        auth.tenant_id,
                        doc_id,
                        broadcast_evt,
                        exclude_client_id=client_id,
                    )
                    await ws.send_json(
                        {
                            "type": "ack",
                            "doc_id": doc_id,
                            "state_vector": doc.state_vector(),
                            "applied_count": len(applied),
                            "merged_state": doc.materialized_state(),
                        }
                    )
                elif msg_type == "presence":
                    if not service.authorizer.authorize(auth, PERM_PRESENCE_WRITE, is_write=True):
                        await ws.send_json({"type": "error", "code": "FORBIDDEN"})
                        continue
                    entry = service.update_presence(
                        auth=auth,
                        doc_id=doc_id,
                        client_id=client_id,
                        cursor=payload.get("cursor") or {},
                        selection=payload.get("selection"),
                        status=str(payload.get("status", "online")),
                        ttl_seconds=payload.get("ttl_seconds"),
                    )
                    await ws.send_json({"type": "presence_ack", "presence": entry.to_dict()})
            elif msg.type == WSMsgType.BINARY:
                mtype, payload = decode_binary_crdt_frame(msg.data)
                if mtype == MSG_SYNC_STEP_1:
                    remote_sv = payload.get("state_vector") or {}
                    delta = doc.diff_since(remote_sv)
                    reply = encode_binary_crdt_frame(
                        MSG_SYNC_STEP_2,
                        {
                            "type": "sync_step_2",
                            "doc_id": doc_id,
                            "state_vector": doc.state_vector(),
                            "operations": [op.to_dict() for op in delta],
                            "merged_state": doc.materialized_state(),
                        },
                    )
                    await ws.send_bytes(reply)
                elif mtype == MSG_SYNC_STEP_2:
                    if not service.authorizer.authorize(auth, PERM_CRDT_WRITE, is_write=True):
                        await ws.send_json({"type": "error", "code": "FORBIDDEN"})
                        continue
                    ops = [CRDTOperation.from_dict(item) for item in payload.get("operations", [])]
                    applied = doc.merge(ops)
                    broadcast_evt = {
                        "type": "sync_step_2",
                        "doc_id": doc_id,
                        "origin_client_id": client_id,
                        "state_vector": doc.state_vector(),
                        "operations": [op.to_dict() for op in applied],
                        "merged_state": doc.materialized_state(),
                    }
                    service.broadcast_hub.publish(
                        auth.tenant_id,
                        doc_id,
                        broadcast_evt,
                        exclude_client_id=client_id,
                    )
                    await ws.send_bytes(
                        encode_binary_crdt_frame(
                            MSG_SYNC_STEP_2,
                            {
                                "type": "ack",
                                "doc_id": doc_id,
                                "state_vector": doc.state_vector(),
                                "applied_count": len(applied),
                            },
                        )
                    )
                elif mtype == MSG_AWARENESS:
                    if not service.authorizer.authorize(auth, PERM_PRESENCE_WRITE, is_write=True):
                        await ws.send_json({"type": "error", "code": "FORBIDDEN"})
                        continue
                    entry = service.update_presence(
                        auth=auth,
                        doc_id=doc_id,
                        client_id=client_id,
                        cursor=payload.get("cursor") or {},
                        selection=payload.get("selection"),
                        status=str(payload.get("status", "online")),
                        ttl_seconds=payload.get("ttl_seconds"),
                    )
                    await ws.send_bytes(
                        encode_binary_crdt_frame(
                            MSG_AWARENESS,
                            {"type": "presence_ack", "presence": entry.to_dict()},
                        )
                    )
            elif msg.type == WSMsgType.ERROR:
                break
    finally:
        sender_task.cancel()
        try:
            await sender_task
        except asyncio.CancelledError:
            pass
        service.broadcast_hub.unsubscribe(auth.tenant_id, doc_id, client_id)
        service.presence_registry.remove(auth.tenant_id, doc_id, client_id)
        if not ws.closed:
            await ws.close()

    return ws


def create_r11_crdt_app(
    service: R11CRDTAdapterService | None = None,
) -> web.Application:
    """Create the aiohttp application for Feature R13-F22 with typed AppKey and clean shutdown."""
    app = web.Application()
    adapter_service = service or R11CRDTAdapterService()
    app[ADAPTER_APP_KEY] = adapter_service

    async def _on_cleanup(application: web.Application) -> None:
        await application[ADAPTER_APP_KEY].close()

    app.on_cleanup.append(_on_cleanup)

    app.router.add_post(ENDPOINT_BASE, _handle_post_sync)
    app.router.add_get(ENDPOINT_BASE, _handle_list_snapshots)
    app.router.add_get(f"{ENDPOINT_BASE}/stream", _handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_BASE}/ws", _handle_websocket)
    app.router.add_post(f"{ENDPOINT_BASE}/presence", _handle_post_presence)
    app.router.add_get(f"{ENDPOINT_BASE}/presence/{{doc_id}}", _handle_get_presence)
    app.router.add_get(f"{ENDPOINT_BASE}/{{snapshot_id}}", _handle_get_snapshot)
    return app
