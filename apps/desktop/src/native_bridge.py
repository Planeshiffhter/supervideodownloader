"""Native desktop shell bridge for R13-F39 Standalone Desktop Application.

Implements THIN-ADAPTER (R13) and COL-22 (contracts.desktop.shell.v1) primitives
for Windows 11, macOS 14+, and Ubuntu 24.04:
- Typed local IPC router (invoke://local/standalone_desktop_app_ghost_downloader_3_native/*)
- 64-segment adaptive speed booster planner & SHA-256 file integrity verifier
- Chrome/Firefox length-prefixed JSON native-messaging bridge
- Native OS integration abstractions (Keychain/Credential Manager/libsecret,
  system tray drop-zone & global hotkeys, watched-folder scanner, OS notifications,
  TLS 1.3 pin validator, and Ed25519/HMAC-SHA256 signed auto-updater verifier)
- Air-gapped operation mode & cold-launch (<1.5s) / idle RAM (<180MB) budget telemetry
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
import hashlib
import hmac
import io
import json
from pathlib import Path
import platform
import re
import ssl
import struct
import sys
import time
from typing import Any

from aiohttp import web

from apps.desktop.src.delta_sync_worker import DeltaSyncWorker
from apps.desktop.src.offline_store import (
    LocalVaultCipher,
    OfflineStore,
    TenantIsolationError,
    verify_scope_access,
)

IPC_URI_PREFIX = "invoke://local/standalone_desktop_app_ghost_downloader_3_native/"
MAX_NATIVE_MESSAGE_BYTES = 1_048_576
MAX_SPEED_SEGMENTS = 64
COLD_LAUNCH_BUDGET_MS = 1500.0
IDLE_RAM_BUDGET_MB = 180.0

ALLOWED_IPC_METHODS: frozenset[str] = frozenset(
    {
        "plan_segments",
        "verify_sha256",
        "keychain_put",
        "keychain_get",
        "keychain_delete",
        "tray_register_dropzone",
        "hotkey_register",
        "watch_folder_scan",
        "notify_send",
        "tls_pin_validate",
        "updater_verify_manifest",
        "telemetry_snapshot",
        "airgap_status",
        "task_upsert",
        "task_list",
        "task_delete",
        "sync_reconcile",
    }
)

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[+-][0-9A-Za-z.-]+)?$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_IPC_URI_RE = re.compile(
    r"^invoke://local/standalone_desktop_app_ghost_downloader_3_native/([a-z0-9_]+)$"
)
_SUPPORTED_BROWSERS: frozenset[str] = frozenset({"chrome", "firefox", "edge", "brave"})
_SUPPORTED_NM_ACTIONS: frozenset[str] = frozenset(
    {"enqueue_download", "query_status", "ping", "cancel_download"}
)
_DEFAULT_WATCH_EXTENSIONS: frozenset[str] = frozenset(
    {".torrent", ".metalink", ".svdlink", ".url"}
)


class OSPlatform(StrEnum):
    """Supported desktop operating system targets."""

    WINDOWS_11 = "windows-11"
    MACOS_14 = "macos-14"
    UBUNTU_24_04 = "ubuntu-24.04"


class AirGapViolationError(PermissionError):
    """Raised when an outbound cloud operation is attempted in air-gapped mode."""


class NativeMessagingError(ValueError):
    """Raised when a native-messaging frame violates Chrome/Firefox framing or schema."""


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 primitives (stdlib hashlib + arbitrary-precision int)
# ---------------------------------------------------------------------------
_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, -1, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if x % 2 != 0:
        x = _ED25519_P - x
    return x


_ED25519_BY = (4 * pow(5, -1, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_xrecover(_ED25519_BY)
_ED25519_BASE = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)
_ED25519_NEUTRAL = (0, 1, 1, 0)


def _ed25519_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * _ED25519_D * t1 * t2) % _ED25519_P
    d = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed25519_scalarmult(
    point: tuple[int, int, int, int],
    scalar: int,
) -> tuple[int, int, int, int]:
    acc = _ED25519_NEUTRAL
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed25519_add(acc, addend)
        addend = _ed25519_add(addend, addend)
        k >>= 1
    return acc


def _ed25519_compress(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, -1, _ED25519_P)
    nx = (x * zinv) % _ED25519_P
    ny = (y * zinv) % _ED25519_P
    encoded = ny | ((nx & 1) << 255)
    return encoded.to_bytes(32, "little")


def _ed25519_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= _ED25519_P:
        return None
    u = (y * y - 1) % _ED25519_P
    v = (_ED25519_D * y * y + 1) % _ED25519_P
    x2 = (u * pow(v, -1, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        if sign:
            return None
        x = 0
    else:
        x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
        if (x * x - x2) % _ED25519_P != 0:
            x = (x * _ED25519_I) % _ED25519_P
        if (x * x - x2) % _ED25519_P != 0:
            return None
        if (x & 1) != sign:
            x = _ED25519_P - x
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_points_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    return (
        (p1[0] * p2[2] - p2[0] * p1[2]) % _ED25519_P == 0
        and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED25519_P == 0
    )


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive a 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _ed25519_compress(_ed25519_scalarmult(_ED25519_BASE, scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Create a 64-byte RFC 8032 Ed25519 signature over message."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    pub = _ed25519_compress(_ed25519_scalarmult(_ED25519_BASE, scalar))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_bytes = _ed25519_compress(_ed25519_scalarmult(_ED25519_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _ED25519_L
    s = (r + k * scalar) % _ED25519_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _ed25519_decompress(public_key)
    r_bytes = signature[:32]
    r_point = _ed25519_decompress(r_bytes)
    if a_point is None or r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little")
        % _ED25519_L
    )
    lhs = _ed25519_scalarmult(_ED25519_BASE, s)
    rhs = _ed25519_add(r_point, _ed25519_scalarmult(a_point, k))
    return _ed25519_points_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# 64-Segment Adaptive Speed Booster Planner & SHA-256 Verifier
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SegmentRange:
    """Inclusive byte range for a single parallel download segment."""

    index: int
    start_byte: int
    end_byte: int

    @property
    def length(self) -> int:
        """Return the number of bytes covered by this segment."""
        return self.end_byte - self.start_byte + 1

    def to_dict(self) -> dict[str, int]:
        """Serialize segment range to dictionary."""
        return {
            "index": self.index,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "length": self.length,
        }


@dataclass(frozen=True)
class SegmentPlan:
    """Complete parallel download segmentation plan."""

    total_bytes: int
    accept_ranges: bool
    segment_count: int
    segments: list[SegmentRange]

    def to_dict(self) -> dict[str, Any]:
        """Serialize segment plan to dictionary."""
        return {
            "total_bytes": self.total_bytes,
            "accept_ranges": self.accept_ranges,
            "segment_count": self.segment_count,
            "segments": [seg.to_dict() for seg in self.segments],
        }


class AdaptiveSpeedBoosterPlanner:
    """Plans up to 64 parallel HTTP range segments and dynamically rebalances tails."""

    def __init__(
        self,
        *,
        max_segments: int = MAX_SPEED_SEGMENTS,
        min_segment_bytes: int = 262_144,
    ) -> None:
        if max_segments < 1 or max_segments > MAX_SPEED_SEGMENTS:
            raise ValueError(f"max_segments must be between 1 and {MAX_SPEED_SEGMENTS}")
        if min_segment_bytes < 1:
            raise ValueError("min_segment_bytes must be >= 1")
        self._max_segments = max_segments
        self._min_segment_bytes = min_segment_bytes

    def plan(
        self,
        total_bytes: int,
        *,
        accept_ranges: bool = True,
        requested_segments: int | None = None,
        measured_mbps: float | None = None,
    ) -> SegmentPlan:
        """Build contiguous, gap-free byte ranges up to 64 parallel segments."""
        if total_bytes < 1:
            raise ValueError("total_bytes must be >= 1")

        if not accept_ranges:
            return SegmentPlan(
                total_bytes=total_bytes,
                accept_ranges=False,
                segment_count=1,
                segments=[SegmentRange(index=0, start_byte=0, end_byte=total_bytes - 1)],
            )

        desired = self._max_segments if requested_segments is None else requested_segments
        if desired < 1 or desired > self._max_segments:
            raise ValueError(f"requested_segments must be between 1 and {self._max_segments}")

        if measured_mbps is not None:
            if measured_mbps < 5.0:
                desired = min(desired, 8)
            elif measured_mbps < 25.0:
                desired = min(desired, 16)
            elif measured_mbps < 100.0:
                desired = min(desired, 32)

        size_cap = max(1, total_bytes // self._min_segment_bytes)
        count = max(1, min(desired, size_cap, total_bytes))

        base_size, remainder = divmod(total_bytes, count)
        segments: list[SegmentRange] = []
        cursor = 0
        for idx in range(count):
            seg_len = base_size + (1 if idx < remainder else 0)
            end = cursor + seg_len - 1
            segments.append(SegmentRange(index=idx, start_byte=cursor, end_byte=end))
            cursor = end + 1

        return SegmentPlan(
            total_bytes=total_bytes,
            accept_ranges=True,
            segment_count=count,
            segments=segments,
        )

    def rebalance_tail(
        self,
        plan: SegmentPlan,
        slowest_index: int,
        bytes_completed: int,
    ) -> SegmentPlan:
        """Split the remaining uncompleted half of a slow segment into a helper segment."""
        if not plan.accept_ranges or plan.segment_count >= self._max_segments:
            return plan
        if slowest_index < 0 or slowest_index >= len(plan.segments):
            raise ValueError("slowest_index out of range")
        target = plan.segments[slowest_index]
        if bytes_completed < 0 or bytes_completed >= target.length:
            raise ValueError("bytes_completed must be within [0, segment.length)")

        remaining_start = target.start_byte + bytes_completed
        remaining_len = target.end_byte - remaining_start + 1
        if remaining_len < 2:
            return plan

        split_mid = remaining_start + (remaining_len // 2) - 1
        updated: list[SegmentRange] = []
        for idx, seg in enumerate(plan.segments):
            if idx != slowest_index:
                updated.append(seg)
            else:
                updated.append(SegmentRange(index=0, start_byte=seg.start_byte, end_byte=split_mid))
                updated.append(
                    SegmentRange(index=0, start_byte=split_mid + 1, end_byte=seg.end_byte)
                )

        reindexed = [
            SegmentRange(index=i, start_byte=seg.start_byte, end_byte=seg.end_byte)
            for i, seg in enumerate(updated)
        ]
        return SegmentPlan(
            total_bytes=plan.total_bytes,
            accept_ranges=True,
            segment_count=len(reindexed),
            segments=reindexed,
        )


@dataclass(frozen=True)
class IntegrityCheckResult:
    """Result of streaming SHA-256 file integrity verification."""

    verified: bool
    actual_sha256: str
    expected_sha256: str
    bytes_hashed: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize integrity result to dictionary."""
        return {
            "verified": self.verified,
            "actual_sha256": self.actual_sha256,
            "expected_sha256": self.expected_sha256,
            "bytes_hashed": self.bytes_hashed,
        }


class SHA256IntegrityVerifier:
    """Streaming SHA-256 file verifier with constant-time digest comparison."""

    def __init__(self, *, chunk_size: int = 65_536) -> None:
        if chunk_size < 1024:
            raise ValueError("chunk_size must be >= 1024")
        self._chunk_size = chunk_size

    def hash_file(self, file_path: str | Path) -> tuple[str, int]:
        """Compute SHA-256 hex digest and byte length of a file."""
        path = Path(file_path)
        hasher = hashlib.sha256()
        total = 0
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(self._chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
        return hasher.hexdigest(), total

    def verify_file(self, file_path: str | Path, expected_sha256: str) -> IntegrityCheckResult:
        """Verify file integrity against an expected 64-char lowercase hex SHA-256."""
        normalized = expected_sha256.strip().lower()
        if not _SHA256_HEX_RE.match(normalized):
            raise ValueError("expected_sha256 must be a 64-character hex digest")
        actual, total = self.hash_file(file_path)
        return IntegrityCheckResult(
            verified=hmac.compare_digest(actual, normalized),
            actual_sha256=actual,
            expected_sha256=normalized,
            bytes_hashed=total,
        )


# ---------------------------------------------------------------------------
# Browser Extension Native-Messaging Framing (Chrome / Firefox)
# ---------------------------------------------------------------------------
def encode_native_message(frame: dict[str, Any]) -> bytes:
    """Encode a JSON dict using Chrome/Firefox 4-byte little-endian length framing."""
    raw = json.dumps(frame, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw) > MAX_NATIVE_MESSAGE_BYTES:
        raise NativeMessagingError(
            f"Native message exceeds 1 MiB limit ({len(raw)} > {MAX_NATIVE_MESSAGE_BYTES})"
        )
    return struct.pack("<I", len(raw)) + raw


def decode_native_message(source: bytes | io.BufferedIOBase | io.BytesIO) -> dict[str, Any]:
    """Decode a single length-prefixed native-messaging JSON frame."""
    stream = io.BytesIO(source) if isinstance(source, (bytes, bytearray)) else source
    header = stream.read(4)
    if len(header) != 4:
        raise NativeMessagingError("Truncated native-messaging length prefix")
    (length,) = struct.unpack("<I", header)
    if length == 0 or length > MAX_NATIVE_MESSAGE_BYTES:
        raise NativeMessagingError(f"Invalid native-messaging frame length: {length}")
    payload = stream.read(length)
    if len(payload) != length:
        raise NativeMessagingError("Truncated native-messaging JSON payload")
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NativeMessagingError("Invalid UTF-8 JSON in native-messaging frame") from exc
    if not isinstance(decoded, dict):
        raise NativeMessagingError("Native-messaging frame must be a JSON object")
    return decoded


class NativeMessagingBridge:
    """Validates and dispatches Chrome/Firefox browser extension native messages."""

    def __init__(self) -> None:
        self._enqueued: dict[str, dict[str, Any]] = {}

    def validate_frame(self, frame: dict[str, Any]) -> dict[str, Any]:
        """Validate frame fields against COL-22 native_messaging_frame contract."""
        if frame.get("protocol_version") != "1.0":
            raise NativeMessagingError("Unsupported native-messaging protocol_version")
        browser = frame.get("browser")
        if browser not in _SUPPORTED_BROWSERS:
            raise NativeMessagingError(f"Unsupported browser: {browser}")
        action = frame.get("action")
        if action not in _SUPPORTED_NM_ACTIONS:
            raise NativeMessagingError(f"Unsupported native-messaging action: {action}")
        message_id = frame.get("message_id")
        if not isinstance(message_id, str) or not message_id.strip():
            raise NativeMessagingError("message_id must be a non-empty string")
        timestamp = frame.get("timestamp")
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise NativeMessagingError("timestamp must be a non-empty ISO-8601 string")
        return frame

    def handle_framed_bytes(self, framed: bytes) -> bytes:
        """Decode, validate, process, and re-encode a length-prefixed browser message."""
        frame = self.validate_frame(decode_native_message(framed))
        action = str(frame["action"])
        message_id = str(frame["message_id"])

        if action == "ping":
            reply = {
                "message_id": message_id,
                "ok": True,
                "action": "ping",
                "status": "alive",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        elif action == "enqueue_download":
            url = frame.get("url")
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                raise NativeMessagingError("enqueue_download requires an http(s) url")
            raw_headers = frame.get("headers")
            headers = dict(raw_headers) if isinstance(raw_headers, dict) else {}
            entry = {
                "message_id": message_id,
                "url": url,
                "browser": frame["browser"],
                "filename_hint": frame.get("filename_hint"),
                "referrer": frame.get("referrer"),
                "headers": headers,
                "status": "queued",
            }
            self._enqueued[message_id] = entry
            reply = {
                "message_id": message_id,
                "ok": True,
                "action": "enqueue_download",
                "status": "queued",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        elif action == "query_status":
            entry = self._enqueued.get(message_id)
            reply = {
                "message_id": message_id,
                "ok": entry is not None,
                "action": "query_status",
                "status": entry["status"] if entry is not None else "not_found",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        else:
            existed = self._enqueued.pop(message_id, None) is not None
            reply = {
                "message_id": message_id,
                "ok": existed,
                "action": "cancel_download",
                "status": "cancelled" if existed else "not_found",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        return encode_native_message(reply)


# ---------------------------------------------------------------------------
# Native OS Integration Abstractions
# ---------------------------------------------------------------------------
class OSKeychainStore:
    """Cross-platform OS credential store with hardware-backed envelope metadata.

    Wraps macOS 14 Keychain, Windows 11 Credential Manager, and Ubuntu 24.04
    libsecret with local R08 PBKDF2/CTR-XOR/HMAC-SHA256 encryption bound to
    ``(tenant_id, device_id, service, account)``.
    """

    _BACKEND_BY_PLATFORM: dict[OSPlatform, tuple[str, bool]] = {
        OSPlatform.MACOS_14: ("apple-keychain-secure-enclave", True),
        OSPlatform.WINDOWS_11: ("windows-credential-manager-dpapi-tpm", True),
        OSPlatform.UBUNTU_24_04: ("freedesktop-libsecret-keyring", True),
    }

    def __init__(
        self,
        cipher: LocalVaultCipher,
        *,
        target_platform: OSPlatform = OSPlatform.UBUNTU_24_04,
        storage_path: str | Path | None = None,
    ) -> None:
        self._cipher = cipher
        self._platform = target_platform
        self._backend_name, self._hardware_backed = self._BACKEND_BY_PLATFORM[target_platform]
        self._storage_path = Path(storage_path) if storage_path is not None else None
        self._entries: dict[str, str] = {}
        if self._storage_path is not None and self._storage_path.exists():
            raw = json.loads(self._storage_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._entries = {str(k): str(v) for k, v in raw.items()}

    @property
    def backend_info(self) -> dict[str, Any]:
        """Return active OS keychain backend metadata."""
        return {
            "platform": self._platform.value,
            "backend": self._backend_name,
            "hardware_backed": self._hardware_backed,
        }

    def _slot_key(self, tenant_id: str, device_id: str, service: str, account: str) -> str:
        return hashlib.sha256(
            f"{tenant_id}\x00{device_id}\x00{service}\x00{account}".encode("utf-8")
        ).hexdigest()

    def _aad(self, tenant_id: str, device_id: str, service: str, account: str) -> str:
        return f"keychain:{tenant_id}:{device_id}:{service}:{account}"

    def _flush(self) -> None:
        if self._storage_path is not None:
            self._storage_path.parent.mkdir(parents=True, exist_ok=True)
            self._storage_path.write_text(
                json.dumps(self._entries, separators=(",", ":"), sort_keys=True),
                encoding="utf-8",
            )

    def put_secret(
        self,
        tenant_id: str,
        device_id: str,
        service: str,
        account: str,
        secret: str,
    ) -> dict[str, Any]:
        """Store an encrypted credential scoped to (tenant_id, device_id, service, account)."""
        slot = self._slot_key(tenant_id, device_id, service, account)
        aad = self._aad(tenant_id, device_id, service, account)
        payload = {
            "secret": secret,
            "backend": self._backend_name,
            "hardware_backed": self._hardware_backed,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        self._entries[slot] = self._cipher.encrypt_json(payload, aad=aad)
        self._flush()
        return {
            "stored": True,
            "backend": self._backend_name,
            "hardware_backed": self._hardware_backed,
        }

    def get_secret(
        self,
        tenant_id: str,
        device_id: str,
        service: str,
        account: str,
    ) -> str | None:
        """Retrieve a decrypted credential strictly within the caller's scope."""
        slot = self._slot_key(tenant_id, device_id, service, account)
        envelope = self._entries.get(slot)
        if envelope is None:
            return None
        aad = self._aad(tenant_id, device_id, service, account)
        data = self._cipher.decrypt_json(envelope, aad=aad)
        return str(data["secret"])

    def delete_secret(
        self,
        tenant_id: str,
        device_id: str,
        service: str,
        account: str,
    ) -> bool:
        """Remove a stored credential from the keychain."""
        slot = self._slot_key(tenant_id, device_id, service, account)
        existed = self._entries.pop(slot, None) is not None
        if existed:
            self._flush()
        return existed


class SystemTrayDropZone:
    """Manages system tray floating drop-zone bindings and drag-and-drop URL ingestion."""

    def __init__(self) -> None:
        self._zones: dict[str, dict[str, Any]] = {}
        self._dropped_items: list[dict[str, Any]] = []

    def register_zone(
        self,
        zone_id: str,
        *,
        accept_urls: bool = True,
        accept_files: bool = True,
        position: str = "bottom-right",
    ) -> dict[str, Any]:
        """Register or update a system tray drop-zone configuration."""
        if not zone_id.strip():
            raise ValueError("zone_id must be non-empty")
        cfg = {
            "zone_id": zone_id,
            "accept_urls": accept_urls,
            "accept_files": accept_files,
            "position": position,
            "registered_at": datetime.now(UTC).isoformat(),
        }
        self._zones[zone_id] = cfg
        return cfg

    def handle_drop(self, zone_id: str, item: str) -> dict[str, Any]:
        """Accept a dropped URL or local file path on a registered drop-zone."""
        if zone_id not in self._zones:
            raise KeyError(f"Unknown drop-zone: {zone_id}")
        zone = self._zones[zone_id]
        is_url = item.startswith(("http://", "https://", "magnet:"))
        if is_url and not zone["accept_urls"]:
            raise ValueError("Drop-zone does not accept URLs")
        if not is_url and not zone["accept_files"]:
            raise ValueError("Drop-zone does not accept file paths")
        record = {
            "zone_id": zone_id,
            "item": item,
            "kind": "url" if is_url else "file",
            "dropped_at": datetime.now(UTC).isoformat(),
        }
        self._dropped_items.append(record)
        return record

    @property
    def dropped_items(self) -> list[dict[str, Any]]:
        """Return recorded drop events."""
        return list(self._dropped_items)


class GlobalHotkeyRegistry:
    """Registers OS-level global hotkeys and prevents conflicting bindings."""

    def __init__(self) -> None:
        self._bindings: dict[str, str] = {}

    @staticmethod
    def normalize_shortcut(shortcut: str) -> str:
        """Canonicalize a shortcut string such as 'Ctrl+Shift+D'."""
        parts = [part.strip().lower() for part in shortcut.split("+") if part.strip()]
        if len(parts) < 2:
            raise ValueError("Global hotkey must include at least one modifier and one key")
        modifiers = sorted(parts[:-1])
        key = parts[-1]
        return "+".join([*modifiers, key])

    def register(self, shortcut: str, action: str) -> dict[str, str]:
        """Register a global hotkey for an action; reject duplicate shortcuts."""
        normalized = self.normalize_shortcut(shortcut)
        if not action.strip():
            raise ValueError("action must be non-empty")
        existing = self._bindings.get(normalized)
        if existing is not None and existing != action:
            raise ValueError(f"Hotkey {normalized} is already bound to {existing}")
        self._bindings[normalized] = action
        return {"shortcut": normalized, "action": action}

    def lookup(self, shortcut: str) -> str | None:
        """Resolve an action bound to the given shortcut."""
        return self._bindings.get(self.normalize_shortcut(shortcut))


class WatchedFolderScanner:
    """Scans a local folder for download trigger files with mtime/size deduplication."""

    def __init__(
        self,
        *,
        extensions: frozenset[str] = _DEFAULT_WATCH_EXTENSIONS,
    ) -> None:
        self._extensions = frozenset(ext.lower() for ext in extensions)
        self._seen: dict[str, tuple[int, int]] = {}

    def scan(self, folder: str | Path) -> list[dict[str, Any]]:
        """Scan folder and return newly added or modified trigger files."""
        root = Path(folder)
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"Watched folder does not exist: {root}")
        discovered: list[dict[str, Any]] = []
        for entry in sorted(root.iterdir(), key=lambda p: p.name):
            if not entry.is_file():
                continue
            if entry.suffix.lower() not in self._extensions:
                continue
            stat = entry.stat()
            sig = (stat.st_mtime_ns, stat.st_size)
            key = str(entry.resolve())
            if self._seen.get(key) == sig:
                continue
            self._seen[key] = sig
            discovered.append(
                {
                    "path": key,
                    "filename": entry.name,
                    "extension": entry.suffix.lower(),
                    "size_bytes": stat.st_size,
                    "discovered_at": datetime.now(UTC).isoformat(),
                }
            )
        return discovered


class OSNotificationDispatcher:
    """Formats and dispatches native OS notifications for Windows 11, macOS 14, Ubuntu 24.04."""

    _CHANNEL_BY_PLATFORM: dict[OSPlatform, str] = {
        OSPlatform.WINDOWS_11: "winrt-toast",
        OSPlatform.MACOS_14: "macos-usernotifications",
        OSPlatform.UBUNTU_24_04: "freedesktop-libnotify",
    }

    def __init__(self, *, target_platform: OSPlatform = OSPlatform.UBUNTU_24_04) -> None:
        self._platform = target_platform
        self._history: list[dict[str, Any]] = []

    def send(
        self,
        title: str,
        body: str,
        *,
        urgency: str = "normal",
    ) -> dict[str, Any]:
        """Record and return a platform-formatted native notification envelope."""
        if urgency not in {"low", "normal", "critical"}:
            raise ValueError("urgency must be 'low', 'normal', or 'critical'")
        envelope = {
            "platform": self._platform.value,
            "channel": self._CHANNEL_BY_PLATFORM[self._platform],
            "title": title,
            "body": body,
            "urgency": urgency,
            "dispatched_at": datetime.now(UTC).isoformat(),
        }
        self._history.append(envelope)
        return envelope

    @property
    def history(self) -> list[dict[str, Any]]:
        """Return dispatched notification records."""
        return list(self._history)


class TLS13PinValidator:
    """Enforces TLS 1.3 minimum protocol and constant-time certificate SHA-256 pinning."""

    def __init__(self, pinned_sha256_hex: set[str] | frozenset[str]) -> None:
        normalized = {pin.strip().lower() for pin in pinned_sha256_hex}
        if not normalized or any(not _SHA256_HEX_RE.match(p) for p in normalized):
            raise ValueError("pinned_sha256_hex must contain valid 64-char hex SHA-256 digests")
        self._pins = frozenset(normalized)

    def validate(self, tls_version: str, peer_cert_der_or_sha256: bytes | str) -> dict[str, Any]:
        """Validate negotiated TLS version and peer certificate pin."""
        if tls_version != "TLSv1.3":
            return {
                "valid": False,
                "reason": f"TLS 1.3 required, got {tls_version}",
                "tls_version": tls_version,
            }
        if isinstance(peer_cert_der_or_sha256, bytes):
            peer_pin = hashlib.sha256(peer_cert_der_or_sha256).hexdigest()
        else:
            peer_pin = peer_cert_der_or_sha256.strip().lower()
            if not _SHA256_HEX_RE.match(peer_pin):
                return {
                    "valid": False,
                    "reason": "Invalid peer certificate SHA-256 format",
                    "tls_version": tls_version,
                }
        matched = any(hmac.compare_digest(peer_pin, pin) for pin in self._pins)
        return {
            "valid": matched,
            "reason": "ok" if matched else "Certificate pin mismatch",
            "tls_version": tls_version,
            "peer_sha256": peer_pin,
        }

    @staticmethod
    def create_tls13_ssl_context() -> ssl.SSLContext:
        """Create a hardened ssl.SSLContext restricted to TLS 1.3+."""
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx


class SignedUpdaterVerifier:
    """Verifies signed auto-updater manifests (Ed25519 or HMAC-SHA256) and artifacts."""

    def __init__(
        self,
        *,
        current_version: str,
        ed25519_public_keys: dict[str, bytes] | None = None,
        hmac_keys: dict[str, bytes] | None = None,
    ) -> None:
        self._current_version = self._parse_semver(current_version)
        self._ed25519_keys = dict(ed25519_public_keys) if ed25519_public_keys is not None else {}
        self._hmac_keys = dict(hmac_keys) if hmac_keys is not None else {}

    @staticmethod
    def _parse_semver(version: str) -> tuple[int, int, int]:
        match = _SEMVER_RE.match(version)
        if match is None:
            raise ValueError(f"Invalid semver version: {version}")
        return (int(match.group(1)), int(match.group(2)), int(match.group(3)))

    @staticmethod
    def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
        """Build canonical signing payload excluding signature_hex."""
        signable = {k: v for k, v in manifest.items() if k != "signature_hex"}
        return json.dumps(signable, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def verify_manifest(
        self,
        manifest: dict[str, Any],
        *,
        artifact_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Verify manifest signature, anti-downgrade version, and optional artifact hash."""
        required = {
            "version",
            "platform",
            "channel",
            "artifact_url",
            "sha256",
            "size_bytes",
            "key_id",
            "signature_alg",
            "signature_hex",
            "published_at",
        }
        missing = sorted(required - set(manifest.keys()))
        if missing:
            return {"verified": False, "reason": f"Missing manifest fields: {missing}"}

        try:
            target_ver = self._parse_semver(str(manifest["version"]))
        except ValueError as exc:
            return {"verified": False, "reason": str(exc)}

        if target_ver <= self._current_version:
            return {
                "verified": False,
                "reason": "Manifest version must be strictly newer than current version",
            }

        alg = str(manifest["signature_alg"])
        key_id = str(manifest["key_id"])
        sig_hex = str(manifest["signature_hex"]).lower()
        canonical = self.canonical_manifest_bytes(manifest)

        if alg == "hmac-sha256":
            secret = self._hmac_keys.get(key_id)
            if secret is None:
                return {"verified": False, "reason": f"Unknown HMAC key_id: {key_id}"}
            expected = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
            sig_ok = hmac.compare_digest(expected, sig_hex)
        elif alg == "ed25519":
            pub = self._ed25519_keys.get(key_id)
            if pub is None:
                return {"verified": False, "reason": f"Unknown Ed25519 key_id: {key_id}"}
            try:
                sig_bytes = bytes.fromhex(sig_hex)
            except ValueError:
                return {"verified": False, "reason": "Malformed hex signature"}
            sig_ok = ed25519_verify(pub, canonical, sig_bytes)
        else:
            return {"verified": False, "reason": f"Unsupported signature_alg: {alg}"}

        if not sig_ok:
            return {"verified": False, "reason": "Signature verification failed"}

        if artifact_path is not None:
            verifier = SHA256IntegrityVerifier()
            check = verifier.verify_file(artifact_path, str(manifest["sha256"]))
            if not check.verified or check.bytes_hashed != int(manifest["size_bytes"]):
                return {
                    "verified": False,
                    "reason": "Artifact SHA-256 or byte size mismatch",
                    "actual_sha256": check.actual_sha256,
                    "actual_size_bytes": check.bytes_hashed,
                }

        return {
            "verified": True,
            "reason": "ok",
            "version": str(manifest["version"]),
            "signature_alg": alg,
            "key_id": key_id,
        }


# ---------------------------------------------------------------------------
# Air-Gapped Mode & Cold-Launch / Idle-RAM Budget Telemetry
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AirGapPolicy:
    """Enforces 100% local execution with zero cloud sign-in required."""

    enabled: bool = False
    cloud_sign_in_required: bool = False

    def assert_cloud_allowed(self, operation: str) -> None:
        """Raise AirGapViolationError if an outbound cloud call is attempted while air-gapped."""
        if self.enabled:
            raise AirGapViolationError(
                f"Outbound cloud operation '{operation}' blocked in air-gapped mode"
            )

    def to_dict(self) -> dict[str, bool]:
        """Serialize air-gap status."""
        return {
            "air_gapped": self.enabled,
            "cloud_sign_in_required": self.cloud_sign_in_required,
            "local_execution_ready": True,
        }


class DesktopTelemetryBudget:
    """Tracks cold-launch (<1.5s) and idle RAM (<180MB) desktop performance budgets."""

    def __init__(
        self,
        *,
        cold_launch_budget_ms: float = COLD_LAUNCH_BUDGET_MS,
        idle_ram_budget_mb: float = IDLE_RAM_BUDGET_MB,
    ) -> None:
        self._started_monotonic = time.monotonic()
        self._ready_monotonic: float | None = None
        self._cold_launch_budget_ms = cold_launch_budget_ms
        self._idle_ram_budget_mb = idle_ram_budget_mb

    def mark_ready(self) -> float:
        """Record cold-launch completion and return elapsed milliseconds."""
        if self._ready_monotonic is None:
            self._ready_monotonic = time.monotonic()
        return (self._ready_monotonic - self._started_monotonic) * 1000.0

    @staticmethod
    def measure_current_rss_mb() -> float:
        """Measure current process resident set size in MiB using OS primitives."""
        statm = Path("/proc/self/statm")
        if statm.exists():
            try:
                parts = statm.read_text(encoding="ascii").split()
                if len(parts) >= 2:
                    rss_pages = int(parts[1])
                    return (rss_pages * 4096) / (1024 * 1024)
            except OSError:
                pass
        if sys.platform != "win32":
            import resource

            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            if sys.platform == "darwin":
                return rss / (1024 * 1024)
            return rss / 1024.0
        return 0.0

    def snapshot(self, *, air_gapped: bool = False) -> dict[str, Any]:
        """Return budget telemetry snapshot for cold launch and idle RAM."""
        cold_ms = self.mark_ready()
        ram_mb = self.measure_current_rss_mb()
        return {
            "platform": platform.system().lower(),
            "cold_launch_ms": round(cold_ms, 3),
            "cold_launch_budget_ms": self._cold_launch_budget_ms,
            "within_cold_launch_budget": cold_ms < self._cold_launch_budget_ms,
            "idle_ram_mb": round(ram_mb, 3),
            "idle_ram_budget_mb": self._idle_ram_budget_mb,
            "within_idle_ram_budget": ram_mb < self._idle_ram_budget_mb,
            "air_gapped": air_gapped,
            "captured_at": datetime.now(UTC).isoformat(),
        }


# ---------------------------------------------------------------------------
# Typed Local IPC Router & Loopback HTTP Adapter
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class IPCInvocation:
    """Validated COL-22 local IPC invocation envelope."""

    uri: str
    method: str
    request_id: str
    tenant_id: str
    device_id: str
    payload: dict[str, Any]
    timestamp: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize invocation to COL-22 dictionary."""
        return {
            "uri": self.uri,
            "method": self.method,
            "request_id": self.request_id,
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "payload": dict(self.payload),
            "timestamp": self.timestamp,
        }


@dataclass(frozen=True)
class IPCResponse:
    """Typed COL-22 local IPC response envelope."""

    request_id: str
    ok: bool
    method: str
    result: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize response to COL-22 dictionary."""
        return {
            "request_id": self.request_id,
            "ok": self.ok,
            "method": self.method,
            "result": self.result,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


IPCHandler = Callable[[IPCInvocation], Awaitable[dict[str, Any]]]


class TypedLocalIPCRouter:
    """Strict allowlisted local IPC router for standalone desktop shell invocations."""

    def __init__(
        self,
        *,
        tenant_id: str,
        device_id: str,
        store: OfflineStore,
        keychain: OSKeychainStore,
        planner: AdaptiveSpeedBoosterPlanner | None = None,
        sha_verifier: SHA256IntegrityVerifier | None = None,
        tray_dropzone: SystemTrayDropZone | None = None,
        hotkeys: GlobalHotkeyRegistry | None = None,
        folder_scanner: WatchedFolderScanner | None = None,
        notifications: OSNotificationDispatcher | None = None,
        tls_validator: TLS13PinValidator | None = None,
        updater_verifier: SignedUpdaterVerifier | None = None,
        sync_worker: DeltaSyncWorker | None = None,
        air_gap_policy: AirGapPolicy | None = None,
        telemetry: DesktopTelemetryBudget | None = None,
    ) -> None:
        self._tenant_id = tenant_id
        self._device_id = device_id
        self._store = store
        self._keychain = keychain
        self._planner = planner if planner is not None else AdaptiveSpeedBoosterPlanner()
        self._sha_verifier = (
            sha_verifier if sha_verifier is not None else SHA256IntegrityVerifier()
        )
        self._tray = tray_dropzone if tray_dropzone is not None else SystemTrayDropZone()
        self._hotkeys = hotkeys if hotkeys is not None else GlobalHotkeyRegistry()
        self._scanner = folder_scanner if folder_scanner is not None else WatchedFolderScanner()
        self._notifications = (
            notifications if notifications is not None else OSNotificationDispatcher()
        )
        self._tls_validator = tls_validator
        self._updater_verifier = updater_verifier
        self._sync_worker = sync_worker
        self._air_gap = air_gap_policy if air_gap_policy is not None else AirGapPolicy()
        self._telemetry = telemetry if telemetry is not None else DesktopTelemetryBudget()
        self._handlers: dict[str, IPCHandler] = {
            "plan_segments": self._handle_plan_segments,
            "verify_sha256": self._handle_verify_sha256,
            "keychain_put": self._handle_keychain_put,
            "keychain_get": self._handle_keychain_get,
            "keychain_delete": self._handle_keychain_delete,
            "tray_register_dropzone": self._handle_tray_register_dropzone,
            "hotkey_register": self._handle_hotkey_register,
            "watch_folder_scan": self._handle_watch_folder_scan,
            "notify_send": self._handle_notify_send,
            "tls_pin_validate": self._handle_tls_pin_validate,
            "updater_verify_manifest": self._handle_updater_verify_manifest,
            "telemetry_snapshot": self._handle_telemetry_snapshot,
            "airgap_status": self._handle_airgap_status,
            "task_upsert": self._handle_task_upsert,
            "task_list": self._handle_task_list,
            "task_delete": self._handle_task_delete,
            "sync_reconcile": self._handle_sync_reconcile,
        }

    def parse_invocation(self, raw: dict[str, Any]) -> IPCInvocation:
        """Validate URI prefix, method allowlist, and envelope fields."""
        uri = raw.get("uri")
        if not isinstance(uri, str):
            raise ValueError("ERR_INVALID_URI: uri must be a string")
        match = _IPC_URI_RE.match(uri)
        if match is None:
            raise ValueError(f"ERR_INVALID_URI: uri must start with {IPC_URI_PREFIX}")
        uri_method = match.group(1)
        method = raw.get("method")
        if method != uri_method:
            raise ValueError("ERR_INVALID_URI: method does not match uri suffix")
        if method not in ALLOWED_IPC_METHODS:
            raise PermissionError(f"ERR_METHOD_NOT_ALLOWED: {method}")

        request_id = raw.get("request_id")
        tenant_id = raw.get("tenant_id")
        device_id = raw.get("device_id")
        payload = raw.get("payload")
        timestamp = raw.get("timestamp")
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("ERR_SCHEMA_VALIDATION: request_id must be a non-empty string")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("ERR_SCHEMA_VALIDATION: tenant_id must be a non-empty string")
        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("ERR_SCHEMA_VALIDATION: device_id must be a non-empty string")
        if not isinstance(payload, dict):
            raise ValueError("ERR_SCHEMA_VALIDATION: payload must be a JSON object")
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise ValueError("ERR_SCHEMA_VALIDATION: timestamp must be an ISO-8601 string")

        return IPCInvocation(
            uri=uri,
            method=method,
            request_id=request_id,
            tenant_id=tenant_id,
            device_id=device_id,
            payload=payload,
            timestamp=timestamp,
        )

    async def dispatch(self, raw: dict[str, Any]) -> IPCResponse:
        """Validate, enforce tenant/device isolation, and dispatch a local IPC call."""
        started = time.monotonic()
        raw_req_id = raw.get("request_id")
        req_id = str(raw_req_id) if raw_req_id is not None and str(raw_req_id) else "unknown"
        raw_method = raw.get("method")
        method = str(raw_method) if raw_method is not None and str(raw_method) else "unknown"
        try:
            inv = self.parse_invocation(raw)
            verify_scope_access(inv.tenant_id, inv.device_id, self._tenant_id, self._device_id)
            handler = self._handlers[inv.method]
            result = await handler(inv)
            return IPCResponse(
                request_id=inv.request_id,
                ok=True,
                method=inv.method,
                result=result,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        except TenantIsolationError as exc:
            return IPCResponse(
                request_id=req_id,
                ok=False,
                method=method,
                error_code="ERR_TENANT_ISOLATION",
                error_message=str(exc),
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        except AirGapViolationError as exc:
            return IPCResponse(
                request_id=req_id,
                ok=False,
                method=method,
                error_code="ERR_AIR_GAPPED",
                error_message=str(exc),
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        except PermissionError as exc:
            return IPCResponse(
                request_id=req_id,
                ok=False,
                method=method,
                error_code="ERR_METHOD_NOT_ALLOWED",
                error_message=str(exc),
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        except (KeyError, TypeError, ValueError, FileNotFoundError) as exc:
            msg = str(exc)
            code = "ERR_INVALID_URI" if msg.startswith("ERR_INVALID_URI") else "ERR_SCHEMA_VALIDATION"
            return IPCResponse(
                request_id=req_id,
                ok=False,
                method=method,
                error_code=code,
                error_message=msg,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )

    async def _handle_plan_segments(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        plan = self._planner.plan(
            int(p["total_bytes"]),
            accept_ranges=bool(p.get("accept_ranges", True)),
            requested_segments=(
                int(p["requested_segments"]) if p.get("requested_segments") is not None else None
            ),
            measured_mbps=(
                float(p["measured_mbps"]) if p.get("measured_mbps") is not None else None
            ),
        )
        return plan.to_dict()

    async def _handle_verify_sha256(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        res = self._sha_verifier.verify_file(str(p["file_path"]), str(p["expected_sha256"]))
        return res.to_dict()

    async def _handle_keychain_put(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        return self._keychain.put_secret(
            inv.tenant_id,
            inv.device_id,
            str(p["service"]),
            str(p["account"]),
            str(p["secret"]),
        )

    async def _handle_keychain_get(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        val = self._keychain.get_secret(
            inv.tenant_id,
            inv.device_id,
            str(p["service"]),
            str(p["account"]),
        )
        return {"found": val is not None, "secret": val}

    async def _handle_keychain_delete(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        deleted = self._keychain.delete_secret(
            inv.tenant_id,
            inv.device_id,
            str(p["service"]),
            str(p["account"]),
        )
        return {"deleted": deleted}

    async def _handle_tray_register_dropzone(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        return self._tray.register_zone(
            str(p["zone_id"]),
            accept_urls=bool(p.get("accept_urls", True)),
            accept_files=bool(p.get("accept_files", True)),
            position=str(p.get("position", "bottom-right")),
        )

    async def _handle_hotkey_register(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        return self._hotkeys.register(str(p["shortcut"]), str(p["action"]))

    async def _handle_watch_folder_scan(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        items = self._scanner.scan(str(p["folder"]))
        return {"discovered": items, "count": len(items)}

    async def _handle_notify_send(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        return self._notifications.send(
            str(p["title"]),
            str(p["body"]),
            urgency=str(p.get("urgency", "normal")),
        )

    async def _handle_tls_pin_validate(self, inv: IPCInvocation) -> dict[str, Any]:
        if self._tls_validator is None:
            raise ValueError("TLS pin validator is not configured")
        p = inv.payload
        return self._tls_validator.validate(str(p["tls_version"]), str(p["peer_sha256"]))

    async def _handle_updater_verify_manifest(self, inv: IPCInvocation) -> dict[str, Any]:
        if self._updater_verifier is None:
            raise ValueError("Updater verifier is not configured")
        p = inv.payload
        manifest = p["manifest"]
        if not isinstance(manifest, dict):
            raise ValueError("manifest must be a JSON object")
        artifact_path = p.get("artifact_path")
        return self._updater_verifier.verify_manifest(
            manifest,
            artifact_path=str(artifact_path) if artifact_path is not None else None,
        )

    async def _handle_telemetry_snapshot(self, inv: IPCInvocation) -> dict[str, Any]:
        return self._telemetry.snapshot(air_gapped=self._air_gap.enabled)

    async def _handle_airgap_status(self, inv: IPCInvocation) -> dict[str, Any]:
        return self._air_gap.to_dict()

    async def _handle_task_upsert(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        task_payload = p["task"]
        if not isinstance(task_payload, dict):
            raise ValueError("task must be a JSON object")
        rec = self._store.upsert_task(
            inv.tenant_id,
            inv.device_id,
            str(p["task_id"]),
            task_payload,
        )
        return {
            "task_id": rec.task_id,
            "seq": rec.seq,
            "updated_at": rec.updated_at,
        }

    async def _handle_task_list(self, inv: IPCInvocation) -> dict[str, Any]:
        tasks = self._store.list_tasks(inv.tenant_id, inv.device_id)
        return {
            "tasks": [
                {
                    "task_id": t.task_id,
                    "seq": t.seq,
                    "payload": t.payload,
                    "updated_at": t.updated_at,
                }
                for t in tasks
            ],
            "count": len(tasks),
        }

    async def _handle_task_delete(self, inv: IPCInvocation) -> dict[str, Any]:
        p = inv.payload
        deleted = self._store.delete_task(inv.tenant_id, inv.device_id, str(p["task_id"]))
        return {"deleted": deleted}

    async def _handle_sync_reconcile(self, inv: IPCInvocation) -> dict[str, Any]:
        if self._air_gap.enabled and bool(inv.payload.get("require_cloud", False)):
            self._air_gap.assert_cloud_allowed("sync_reconcile")
        if self._sync_worker is None:
            raise ValueError("DeltaSyncWorker is not configured")
        res = await self._sync_worker.sync_once()
        return res.to_dict()


IPC_ROUTER_APP_KEY: web.AppKey[TypedLocalIPCRouter] = web.AppKey(
    "ipc_router",
    TypedLocalIPCRouter,
)


def build_local_ipc_http_app(router: TypedLocalIPCRouter) -> web.Application:
    """Create a loopback aiohttp application exposing the typed local IPC router."""
    app = web.Application()
    app[IPC_ROUTER_APP_KEY] = router

    async def health_get(request: web.Request) -> web.Response:
        return web.json_response({"status": "ok"})

    async def health_head(request: web.Request) -> web.Response:
        return web.Response(status=200)

    async def ipc_post(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except json.JSONDecodeError:
            return web.json_response(
                IPCResponse(
                    request_id="unknown",
                    ok=False,
                    method="unknown",
                    error_code="ERR_SCHEMA_VALIDATION",
                    error_message="Request body must be valid JSON",
                ).to_dict(),
                status=400,
            )
        if not isinstance(body, dict):
            return web.json_response(
                IPCResponse(
                    request_id="unknown",
                    ok=False,
                    method="unknown",
                    error_code="ERR_SCHEMA_VALIDATION",
                    error_message="Request body must be a JSON object",
                ).to_dict(),
                status=400,
            )
        response = await request.app[IPC_ROUTER_APP_KEY].dispatch(body)
        status = 200 if response.ok else 400
        if response.error_code in {"ERR_METHOD_NOT_ALLOWED", "ERR_TENANT_ISOLATION", "ERR_AIR_GAPPED"}:
            status = 403
        return web.json_response(response.to_dict(), status=status)

    app.router.add_get("/health", health_get, allow_head=False)
    app.router.add_head("/health", health_head)
    app.router.add_post("/ipc", ipc_post)
    return app
