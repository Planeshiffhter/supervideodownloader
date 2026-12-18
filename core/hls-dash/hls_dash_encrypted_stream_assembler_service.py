"""Service layer for R13-F03 HLS/DASH Encrypted Stream Assembler.

Implements:
- HLS (.m3u8 / #EXT-X-KEY AES-128 & SAMPLE-AES) and DASH (.mpd) manifest parsing
- Deterministic stdlib HMAC-SHA256 CTR-XOR envelope decryption
- Conflict-free delta reconciliation (Lamport + VectorClock) & deterministic snapshot compaction
- Checksummed SQLite state transitions with tamper detection (app/checksum.py)
- [SES-1] Local RBAC/ReBAC evaluator with 60s ZedToken read cache & fail-closed writes
- [SES-2] Circuit breaker (5 failures / 30s), 3 jittered retries & <500ms deterministic offline fallback
- [SES-3] Non-blocking OTel 1000-event ring buffer & static local feature flag store
- Concurrent session fan-out hub & reconnect delta catch-up
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import random
import re
import sqlite3
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol
from urllib.parse import urljoin

from app.checksum import matchChecksum, parseChecksum


def _load_schema_module() -> ModuleType:
    for mod_name in (
        "core.hls_dash.hls_dash_encrypted_stream_assembler_schema",
        "hls_dash_encrypted_stream_assembler_schema",
    ):
        existing = sys.modules.get(mod_name)
        if existing is not None:
            return existing

    schema_path = Path(__file__).resolve().parent / "hls_dash_encrypted_stream_assembler_schema.py"
    spec = importlib.util.spec_from_file_location(
        "hls_dash_encrypted_stream_assembler_schema",
        schema_path,
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load schema module from {schema_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["hls_dash_encrypted_stream_assembler_schema"] = module
    spec.loader.exec_module(module)
    return module


_schema = _load_schema_module()

CLOUDEVENT_SOURCE = _schema.CLOUDEVENT_SOURCE
CLOUDEVENT_SPECVERSION = _schema.CLOUDEVENT_SPECVERSION
CLOUDEVENT_TYPE = _schema.CLOUDEVENT_TYPE
SCHEMA_VERSION = _schema.SCHEMA_VERSION
SQLITE_TABLE = _schema.SQLITE_TABLE

AssembleStreamRequest = _schema.AssembleStreamRequest
AuditTamperError = _schema.AuditTamperError
CloudEventEnvelope = _schema.CloudEventEnvelope
CompactedSnapshot = _schema.CompactedSnapshot
EncryptionKeyMetadata = _schema.EncryptionKeyMetadata
EncryptionMethod = _schema.EncryptionMethod
ErrorCode = _schema.ErrorCode
ForbiddenError = _schema.ForbiddenError
IdempotencyConflictError = _schema.IdempotencyConflictError
JobStatus = _schema.JobStatus
LamportClock = _schema.LamportClock
ManifestFormat = _schema.ManifestFormat
NotFoundError = _schema.NotFoundError
ParsedManifest = _schema.ParsedManifest
ProviderUnavailableError = _schema.ProviderUnavailableError
SSRFBlockedError = _schema.SSRFBlockedError
StreamDelta = _schema.StreamDelta
StreamSegment = _schema.StreamSegment
StructuredErrorEnvelope = _schema.StructuredErrorEnvelope
ValidationError = _schema.ValidationError
VectorClock = _schema.VectorClock
utc_now_iso = _schema.utc_now_iso
validate_safe_url = _schema.validate_safe_url

GENESIS_AUDIT_CHECKSUM = "0" * 64
_HLS_ATTR_RE = re.compile(r'([A-Z0-9-]+)=("[^"]*"|[^,]*)')
_ISO_DURATION_RE = re.compile(
    r"^PT(?:(?P<hours>\d+(?:\.\d+)?)H)?(?:(?P<minutes>\d+(?:\.\d+)?)M)?(?:(?P<seconds>\d+(?:\.\d+)?)S)?$"
)


# ---------------------------------------------------------------------------
# Deterministic Envelope Encryption / Decryption (stdlib-only)
# ---------------------------------------------------------------------------


def derive_keystream(key_bytes: bytes, iv_bytes: bytes, length: int) -> bytes:
    """Derive a deterministic CTR-mode keystream using HMAC-SHA256."""
    if length <= 0:
        return b""
    if not key_bytes:
        raise ValidationError("Decryption key must be non-empty")
    chunks: list[bytes] = []
    remaining = length
    counter = 0
    while remaining > 0:
        block_input = iv_bytes + counter.to_bytes(8, "big")
        digest = hmac.new(key_bytes, block_input, hashlib.sha256).digest()
        take = min(remaining, len(digest))
        chunks.append(digest[:take])
        remaining -= take
        counter += 1
    return b"".join(chunks)


def decrypt_segment_envelope(ciphertext: bytes, key_bytes: bytes, iv_bytes: bytes) -> bytes:
    """Deterministically decrypt a segment envelope via CTR-XOR stream."""
    if not ciphertext:
        return b""
    keystream = derive_keystream(key_bytes, iv_bytes, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, keystream, strict=True))


def encrypt_segment_envelope(plaintext: bytes, key_bytes: bytes, iv_bytes: bytes) -> bytes:
    """Symmetric CTR-XOR envelope encryption for deterministic stream assembly."""
    return decrypt_segment_envelope(plaintext, key_bytes, iv_bytes)


def _derive_iv_bytes(iv_hex: str | None, sequence: int) -> bytes:
    if iv_hex:
        cleaned = iv_hex.strip().removeprefix("0x").removeprefix("0X")
        if len(cleaned) % 2 == 1:
            cleaned = "0" + cleaned
        try:
            raw = bytes.fromhex(cleaned)
            return raw.rjust(16, b"\x00")[:16]
        except ValueError as exc:
            raise ValidationError(f"Invalid IV hex value: {iv_hex}") from exc
    return sequence.to_bytes(16, "big")


def _derive_key_bytes(decryption_key_hex: str | None, key_uri: str | None) -> bytes:
    if decryption_key_hex:
        cleaned = decryption_key_hex.removeprefix("0x").removeprefix("0X")
        return bytes.fromhex(cleaned)
    seed = (key_uri or "default-r13-f03-envelope-key").encode("utf-8")
    return hashlib.sha256(seed).digest()[:16]


# ---------------------------------------------------------------------------
# HLS (.m3u8) & DASH (.mpd) Manifest Parsers
# ---------------------------------------------------------------------------


def _parse_hls_attributes(attr_str: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for match in _HLS_ATTR_RE.finditer(attr_str):
        key = match.group(1).strip()
        val = match.group(2).strip()
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        attrs[key] = val
    return attrs


def parse_hls_manifest(
    manifest_url: str,
    content: str,
    *,
    correlation_id: str = "",
) -> ParsedManifest:
    """Parse an HLS .m3u8 media playlist with #EXT-X-KEY AES-128 / SAMPLE-AES metadata."""
    safe_manifest_url = validate_safe_url(manifest_url, correlation_id=correlation_id)
    if not content or not content.strip():
        raise ValidationError("HLS manifest content is empty", correlation_id=correlation_id)

    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not lines or lines[0] != "#EXTM3U":
        raise ValidationError(
            "Invalid HLS manifest: missing #EXTM3U header",
            correlation_id=correlation_id,
        )

    target_duration = 0.0
    media_sequence = 0
    current_key: EncryptionKeyMetadata | None = None
    pending_duration: float | None = None
    pending_byte_range: str | None = None
    segments: list[StreamSegment] = []
    encryption_methods: list[EncryptionMethod] = []

    for line in lines[1:]:
        if line.startswith("#EXT-X-TARGETDURATION:"):
            try:
                target_duration = float(line.split(":", 1)[1].strip())
            except ValueError as exc:
                raise ValidationError(
                    "Invalid #EXT-X-TARGETDURATION value",
                    correlation_id=correlation_id,
                ) from exc
        elif line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            try:
                media_sequence = int(line.split(":", 1)[1].strip())
            except ValueError as exc:
                raise ValidationError(
                    "Invalid #EXT-X-MEDIA-SEQUENCE value",
                    correlation_id=correlation_id,
                ) from exc
        elif line.startswith("#EXT-X-KEY:"):
            attrs = _parse_hls_attributes(line.split(":", 1)[1])
            raw_method = attrs.get("METHOD", "NONE").upper()
            try:
                method = EncryptionMethod(raw_method)
            except ValueError as exc:
                raise ValidationError(
                    f"Unsupported HLS encryption method: {raw_method}",
                    correlation_id=correlation_id,
                ) from exc

            if method == EncryptionMethod.NONE:
                current_key = None
            else:
                raw_key_uri = attrs.get("URI")
                resolved_key_uri = (
                    validate_safe_url(
                        urljoin(safe_manifest_url, raw_key_uri),
                        correlation_id=correlation_id,
                    )
                    if raw_key_uri
                    else None
                )
                current_key = EncryptionKeyMetadata(
                    method=method,
                    key_uri=resolved_key_uri,
                    iv_hex=attrs.get("IV"),
                    key_format=attrs.get("KEYFORMAT"),
                )
                if method not in encryption_methods:
                    encryption_methods.append(method)
        elif line.startswith("#EXT-X-BYTERANGE:"):
            pending_byte_range = line.split(":", 1)[1].strip()
        elif line.startswith("#EXTINF:"):
            raw_dur = line.split(":", 1)[1].split(",", 1)[0].strip()
            try:
                pending_duration = float(raw_dur)
            except ValueError as exc:
                raise ValidationError(
                    f"Invalid #EXTINF duration: {raw_dur}",
                    correlation_id=correlation_id,
                ) from exc
        elif line.startswith("#"):
            continue
        else:
            seg_url = validate_safe_url(
                urljoin(safe_manifest_url, line),
                correlation_id=correlation_id,
            )
            seq = media_sequence + len(segments)
            duration = pending_duration if pending_duration is not None else target_duration
            segments.append(
                StreamSegment(
                    sequence=seq,
                    uri=seg_url,
                    duration_seconds=max(0.0, duration),
                    byte_range=pending_byte_range,
                    encryption=current_key,
                )
            )
            pending_duration = None
            pending_byte_range = None

    if not segments:
        raise ValidationError(
            "HLS manifest contains no media segments",
            correlation_id=correlation_id,
        )

    raw_checksum = parseChecksum(hashlib.sha256(content.encode("utf-8")).hexdigest())
    return ParsedManifest(
        manifest_format=ManifestFormat.HLS,
        manifest_url=safe_manifest_url,
        target_duration=target_duration or max(s.duration_seconds for s in segments),
        media_sequence=media_sequence,
        is_encrypted=bool(encryption_methods),
        encryption_methods=tuple(encryption_methods),
        segments=tuple(segments),
        raw_checksum=raw_checksum,
    )


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _parse_iso_duration(value: str | None) -> float:
    if not value:
        return 0.0
    match = _ISO_DURATION_RE.match(value.strip())
    if not match:
        return 0.0
    hours = float(match.group("hours") or 0.0)
    minutes = float(match.group("minutes") or 0.0)
    seconds = float(match.group("seconds") or 0.0)
    return hours * 3600.0 + minutes * 60.0 + seconds


def parse_dash_manifest(
    manifest_url: str,
    content: str,
    *,
    correlation_id: str = "",
) -> ParsedManifest:
    """Parse a DASH .mpd manifest including SegmentTimeline, SegmentList, and ContentProtection."""
    safe_manifest_url = validate_safe_url(manifest_url, correlation_id=correlation_id)
    if not content or not content.strip():
        raise ValidationError("DASH manifest content is empty", correlation_id=correlation_id)

    upper_snippet = content.upper()
    if "<!DOCTYPE" in upper_snippet or "<!ENTITY" in upper_snippet:
        raise ValidationError(
            "XML DOCTYPE/ENTITY declarations are forbidden in DASH manifests",
            correlation_id=correlation_id,
        )

    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValidationError(
            f"Malformed DASH MPD XML: {exc}",
            correlation_id=correlation_id,
        ) from exc

    if _local_tag(root.tag) != "MPD":
        raise ValidationError(
            f"Expected <MPD> root element, got <{_local_tag(root.tag)}>",
            correlation_id=correlation_id,
        )

    base_url = safe_manifest_url
    for child in root:
        if _local_tag(child.tag) == "BaseURL" and child.text and child.text.strip():
            base_url = validate_safe_url(
                urljoin(safe_manifest_url, child.text.strip()),
                correlation_id=correlation_id,
            )
            break

    encryption: EncryptionKeyMetadata | None = None
    encryption_methods: list[EncryptionMethod] = []
    for elem in root.iter():
        if _local_tag(elem.tag) == "ContentProtection":
            scheme = elem.attrib.get("schemeIdUri", "")
            default_kid: str | None = None
            for attr_key, attr_val in elem.attrib.items():
                if _local_tag(attr_key).lower() == "default_kid":
                    default_kid = attr_val
                    break
            if scheme or default_kid:
                encryption = EncryptionKeyMetadata(
                    method=EncryptionMethod.CENC,
                    key_format=scheme or "urn:mpeg:dash:mp4protection:2011",
                    key_id=default_kid,
                )
                if EncryptionMethod.CENC not in encryption_methods:
                    encryption_methods.append(EncryptionMethod.CENC)
                break

    segments: list[StreamSegment] = []
    target_duration = _parse_iso_duration(root.attrib.get("maxSegmentDuration"))

    # Parse SegmentTemplate + SegmentTimeline
    for elem in root.iter():
        if _local_tag(elem.tag) == "SegmentTemplate":
            media_template = elem.attrib.get("media", "seg-$Number$.m4s")
            timescale = max(1, int(elem.attrib.get("timescale", "1")))
            start_number = int(elem.attrib.get("startNumber", "1"))
            default_dur = int(elem.attrib.get("duration", "0"))

            timeline = next(
                (c for c in elem if _local_tag(c.tag) == "SegmentTimeline"),
                None,
            )
            if timeline is not None:
                seq = start_number
                current_time = 0
                for s_node in timeline:
                    if _local_tag(s_node.tag) != "S":
                        continue
                    if "t" in s_node.attrib:
                        current_time = int(s_node.attrib["t"])
                    seg_d = int(s_node.attrib.get("d", str(default_dur or timescale)))
                    repeat = int(s_node.attrib.get("r", "0"))
                    if repeat < 0:
                        repeat = 0
                    for _ in range(repeat + 1):
                        rel_uri = (
                            media_template.replace("$Number$", str(seq))
                            .replace("$Time$", str(current_time))
                        )
                        seg_url = validate_safe_url(
                            urljoin(base_url, rel_uri),
                            correlation_id=correlation_id,
                        )
                        dur_sec = seg_d / float(timescale)
                        segments.append(
                            StreamSegment(
                                sequence=seq,
                                uri=seg_url,
                                duration_seconds=dur_sec,
                                encryption=encryption,
                            )
                        )
                        seq += 1
                        current_time += seg_d
            elif default_dur > 0:
                rel_uri = media_template.replace("$Number$", str(start_number)).replace(
                    "$Time$", "0"
                )
                seg_url = validate_safe_url(
                    urljoin(base_url, rel_uri),
                    correlation_id=correlation_id,
                )
                segments.append(
                    StreamSegment(
                        sequence=start_number,
                        uri=seg_url,
                        duration_seconds=default_dur / float(timescale),
                        encryption=encryption,
                    )
                )
            if segments:
                break

    # Fallback to SegmentList / SegmentURL if no SegmentTemplate segments found
    if not segments:
        for elem in root.iter():
            if _local_tag(elem.tag) == "SegmentList":
                timescale = max(1, int(elem.attrib.get("timescale", "1")))
                dur_ticks = int(elem.attrib.get("duration", str(timescale)))
                dur_sec = dur_ticks / float(timescale)
                seq = 0
                for child in elem:
                    if _local_tag(child.tag) == "SegmentURL":
                        media = child.attrib.get("media", "")
                        if media:
                            seg_url = validate_safe_url(
                                urljoin(base_url, media),
                                correlation_id=correlation_id,
                            )
                            segments.append(
                                StreamSegment(
                                    sequence=seq,
                                    uri=seg_url,
                                    duration_seconds=dur_sec,
                                    byte_range=child.attrib.get("mediaRange"),
                                    encryption=encryption,
                                )
                            )
                            seq += 1
                if segments:
                    break

    if not segments:
        raise ValidationError(
            "DASH manifest contains no media segments",
            correlation_id=correlation_id,
        )

    if target_duration <= 0.0:
        target_duration = max(seg.duration_seconds for seg in segments)

    raw_checksum = parseChecksum(hashlib.sha256(content.encode("utf-8")).hexdigest())
    return ParsedManifest(
        manifest_format=ManifestFormat.DASH,
        manifest_url=safe_manifest_url,
        target_duration=target_duration,
        media_sequence=segments[0].sequence,
        is_encrypted=bool(encryption_methods),
        encryption_methods=tuple(encryption_methods),
        segments=tuple(segments),
        raw_checksum=raw_checksum,
    )


def parse_manifest(
    manifest_url: str,
    manifest_format: ManifestFormat,
    content: str,
    *,
    correlation_id: str = "",
) -> ParsedManifest:
    if manifest_format == ManifestFormat.HLS:
        return parse_hls_manifest(manifest_url, content, correlation_id=correlation_id)
    if manifest_format == ManifestFormat.DASH:
        return parse_dash_manifest(manifest_url, content, correlation_id=correlation_id)
    raise ValidationError(
        f"Unsupported manifest_format: {manifest_format}",
        correlation_id=correlation_id,
    )


# ---------------------------------------------------------------------------
# Conflict-Free Delta Reconciliation & Deterministic Snapshot Compaction
# ---------------------------------------------------------------------------


def _delta_wins(candidate: StreamDelta, existing: StreamDelta) -> bool:
    """Determine if candidate supersedes existing under CRDT causal + deterministic order."""
    if existing.vector_clock.happens_before(candidate.vector_clock):
        return True
    if candidate.vector_clock.happens_before(existing.vector_clock):
        return False
    cand_key = (candidate.lamport_ts, candidate.node_id, candidate.decrypted_digest)
    exist_key = (existing.lamport_ts, existing.node_id, existing.decrypted_digest)
    return cand_key > exist_key


class DeltaReconciler:
    """Conflict-free delta reconciler with Lamport + VectorClock ordering."""

    def __init__(self, *, node_id: str = "node-primary") -> None:
        self._lamport = LamportClock(counter=0, node_id=node_id)
        self._vector_clock = VectorClock()
        self._segments: dict[int, StreamDelta] = {}
        self._log: list[StreamDelta] = []

    @property
    def lamport_ts(self) -> int:
        return self._lamport.counter

    @property
    def vector_clock(self) -> VectorClock:
        return self._vector_clock

    def next_local_clock(self, node_id: str | None = None) -> tuple[int, VectorClock]:
        effective_node = node_id or self._lamport.node_id
        self._lamport = self._lamport.tick()
        self._vector_clock = self._vector_clock.increment(effective_node)
        return self._lamport.counter, self._vector_clock

    def apply_delta(self, delta: StreamDelta) -> bool:
        """Apply a delta conflict-freely. Returns True if it updated canonical segment state."""
        if delta.lamport_ts > self._lamport.counter:
            self._lamport = LamportClock(counter=delta.lamport_ts, node_id=self._lamport.node_id)
        self._vector_clock = self._vector_clock.merge(delta.vector_clock)
        self._log.append(delta)

        existing = self._segments.get(delta.sequence)
        if existing is None or _delta_wins(delta, existing):
            self._segments[delta.sequence] = delta
            return True
        return False

    def deltas_since(self, since_lamport: int) -> list[StreamDelta]:
        """Return deltas strictly newer than since_lamport in deterministic causal order."""
        filtered = [d for d in self._log if d.lamport_ts > since_lamport]
        filtered.sort(key=lambda d: (d.lamport_ts, d.node_id, d.sequence))
        return filtered

    def all_deltas(self) -> list[StreamDelta]:
        ordered = list(self._log)
        ordered.sort(key=lambda d: (d.lamport_ts, d.node_id, d.sequence))
        return ordered

    def compact_snapshot(
        self,
        *,
        job_id: str,
        tenant_id: str,
        idempotency_key: str,
        manifest_format: ManifestFormat,
        manifest_url: str,
        status: JobStatus,
        total_segments: int,
        degraded_fallback_used: bool,
        audit_checksum: str,
        error_envelope: StructuredErrorEnvelope | None = None,
    ) -> CompactedSnapshot:
        ordered_seqs = sorted(self._segments.keys())
        segment_digests = tuple((seq, self._segments[seq].decrypted_digest) for seq in ordered_seqs)
        total_bytes = sum(self._segments[seq].byte_length for seq in ordered_seqs)

        hasher = hashlib.sha256()
        for seq, digest in segment_digests:
            hasher.update(f"{seq}:{digest};".encode("utf-8"))
        assembled_digest = parseChecksum(hasher.hexdigest())

        return CompactedSnapshot(
            job_id=job_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            manifest_format=manifest_format,
            manifest_url=manifest_url,
            status=status,
            lamport_ts=self._lamport.counter,
            vector_clock=self._vector_clock,
            total_segments=total_segments,
            assembled_segments=len(segment_digests),
            total_bytes=total_bytes,
            assembled_digest=assembled_digest,
            degraded_fallback_used=degraded_fallback_used,
            audit_checksum=audit_checksum,
            compacted_at=utc_now_iso(),
            segment_digests=segment_digests,
            error_envelope=error_envelope,
        )


# ---------------------------------------------------------------------------
# Audit Checksum & SQLite State Store
# ---------------------------------------------------------------------------


def compute_audit_checksum(
    previous_checksum: str,
    *,
    job_id: str,
    tenant_id: str,
    status: str,
    payload_json: str,
) -> str:
    """Compute a chained SHA-256 audit checksum for tamper-evident state transitions."""
    chain_input = f"{previous_checksum}|{job_id}|{tenant_id}|{status}|{payload_json}".encode(
        "utf-8"
    )
    return parseChecksum(hashlib.sha256(chain_input).hexdigest())


@dataclass(frozen=True, slots=True)
class StoredJobRecord:
    id: str
    tenant_id: str
    idempotency_key: str
    status: JobStatus
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def parsed_payload(self) -> dict[str, Any]:
        return json.loads(self.payload_json)


class SQLiteStreamStateStore:
    """Tenant-isolated SQLite state store with chained SHA-256 audit checksums."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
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
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_id
                ON {SQLITE_TABLE}(tenant_id, id)
                """
            )

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> SQLiteStreamStateStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _row_to_record(self, row: sqlite3.Row) -> StoredJobRecord:
        record = StoredJobRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=JobStatus(str(row["status"])),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )
        self.verify_record(record)
        return record

    def verify_record(self, record: StoredJobRecord) -> None:
        """Verify stored audit_checksum against payload_json and previous chain link."""
        try:
            payload = json.loads(record.payload_json)
        except json.JSONDecodeError as exc:
            raise AuditTamperError(
                "Corrupted payload_json detected in state store",
                job_id=record.id,
                expected_checksum=record.audit_checksum,
                actual_checksum="invalid-json",
            ) from exc

        prev = str(payload.get("previous_audit_checksum", GENESIS_AUDIT_CHECKSUM))
        expected = compute_audit_checksum(
            prev,
            job_id=record.id,
            tenant_id=record.tenant_id,
            status=str(record.status),
            payload_json=record.payload_json,
        )
        if matchChecksum({"sha256": expected}, record.audit_checksum) is None:
            raise AuditTamperError(
                f"Audit checksum mismatch for job {record.id}",
                job_id=record.id,
                expected_checksum=expected,
                actual_checksum=record.audit_checksum,
            )

    def insert_job(
        self,
        *,
        job_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: JobStatus,
        payload: dict[str, Any],
    ) -> StoredJobRecord:
        now = utc_now_iso()
        stored_payload = dict(payload)
        stored_payload["previous_audit_checksum"] = GENESIS_AUDIT_CHECKSUM
        payload_json = json.dumps(stored_payload, sort_keys=True, separators=(",", ":"))
        audit_checksum = compute_audit_checksum(
            GENESIS_AUDIT_CHECKSUM,
            job_id=job_id,
            tenant_id=tenant_id,
            status=str(status),
            payload_json=payload_json,
        )
        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    tenant_id,
                    idempotency_key,
                    str(status),
                    payload_json,
                    audit_checksum,
                    now,
                    now,
                ),
            )
        return StoredJobRecord(
            id=job_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            created_at=now,
            updated_at=now,
        )

    def update_job(
        self,
        *,
        job_id: str,
        tenant_id: str,
        status: JobStatus,
        payload: dict[str, Any],
        previous_checksum: str,
    ) -> StoredJobRecord:
        now = utc_now_iso()
        stored_payload = dict(payload)
        stored_payload["previous_audit_checksum"] = previous_checksum
        payload_json = json.dumps(stored_payload, sort_keys=True, separators=(",", ":"))
        audit_checksum = compute_audit_checksum(
            previous_checksum,
            job_id=job_id,
            tenant_id=tenant_id,
            status=str(status),
            payload_json=payload_json,
        )
        with self._conn:
            cur = self._conn.execute(
                f"""
                UPDATE {SQLITE_TABLE}
                SET status = ?, payload_json = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (str(status), payload_json, audit_checksum, now, job_id, tenant_id),
            )
            if cur.rowcount == 0:
                raise NotFoundError(f"Job {job_id} not found for tenant {tenant_id}")
        row = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
            (job_id, tenant_id),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"Job {job_id} not found for tenant {tenant_id}")
        return self._row_to_record(row)

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> StoredJobRecord | None:
        row = self._conn.execute(
            f"""
            SELECT * FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    def get_by_id(self, tenant_id: str, job_id: str) -> StoredJobRecord | None:
        row = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND id = ?",
            (tenant_id, job_id),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_record(row)


# ---------------------------------------------------------------------------
# [SES-1] Local RBAC / ReBAC Evaluator with 60s ZedToken Read Cache
# ---------------------------------------------------------------------------


_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"assemble:read"}),
    "operator": frozenset({"assemble:read", "assemble:write"}),
    "admin": frozenset({"assemble:read", "assemble:write", "assemble:admin"}),
}
_WRITE_ACTIONS: frozenset[str] = frozenset({"assemble:write", "assemble:admin"})


class LocalRbacEvaluator:
    """Standalone RBAC/ReBAC evaluator with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        role_bindings: Mapping[tuple[str, str], str] | None = None,
        rebac_tuples: set[tuple[str, str, str, str]] | None = None,
        cache_ttl_seconds: float = 60.0,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._role_bindings: dict[tuple[str, str], str] = dict(role_bindings or {})
        self._rebac_tuples: set[tuple[str, str, str, str]] = set(rebac_tuples or set())
        self._cache_ttl = cache_ttl_seconds
        self._clock = clock_fn
        self._read_cache: dict[tuple[str, str, str, str, str], tuple[bool, float]] = {}
        self._cache_hits = 0
        self._cache_misses = 0

    @property
    def cache_hits(self) -> int:
        return self._cache_hits

    @property
    def cache_misses(self) -> int:
        return self._cache_misses

    def grant_role(self, tenant_id: str, subject: str, role: str) -> None:
        self._role_bindings[(tenant_id, subject)] = role

    def revoke_role(self, tenant_id: str, subject: str) -> None:
        self._role_bindings.pop((tenant_id, subject), None)

    def add_relation(self, tenant_id: str, subject: str, relation: str, resource: str) -> None:
        self._rebac_tuples.add((tenant_id, subject, relation, resource))

    def _evaluate_live(self, tenant_id: str, subject: str, action: str, resource: str) -> bool:
        if not tenant_id or not subject or not action:
            return False
        role = self._role_bindings.get((tenant_id, subject))
        if role is not None and action in _ROLE_PERMISSIONS.get(role, frozenset()):
            return True
        if (tenant_id, subject, action, resource) in self._rebac_tuples:
            return True
        if (tenant_id, subject, action, "*") in self._rebac_tuples:
            return True
        return False

    def check(
        self,
        *,
        tenant_id: str,
        subject: str,
        action: str,
        resource: str = "*",
        zed_token: str | None = None,
    ) -> bool:
        """Evaluate access. Writes are strictly fail-closed; reads use 60s ZedToken cache."""
        is_write = action in _WRITE_ACTIONS
        if is_write:
            try:
                return self._evaluate_live(tenant_id, subject, action, resource)
            except Exception:
                return False

        now = self._clock()
        token_key = zed_token or "default-zed"
        cache_key = (tenant_id, subject, action, resource, token_key)
        cached = self._read_cache.get(cache_key)
        if cached is not None:
            allowed, expires_at = cached
            if now < expires_at:
                self._cache_hits += 1
                return allowed
            self._read_cache.pop(cache_key, None)

        self._cache_misses += 1
        allowed = self._evaluate_live(tenant_id, subject, action, resource)
        self._read_cache[cache_key] = (allowed, now + self._cache_ttl)
        return allowed

    def authorize(
        self,
        *,
        tenant_id: str,
        subject: str,
        action: str,
        resource: str = "*",
        zed_token: str | None = None,
        correlation_id: str = "",
    ) -> None:
        if not self.check(
            tenant_id=tenant_id,
            subject=subject,
            action=action,
            resource=resource,
            zed_token=zed_token,
        ):
            raise ForbiddenError(
                f"Subject '{subject}' is not authorized for '{action}' in tenant '{tenant_id}'",
                correlation_id=correlation_id,
                details={"tenant_id": tenant_id, "subject": subject, "action": action},
            )


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Ring Buffer & Static Local Feature Flag Store
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OTelSpan:
    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, Any], ...] = ()


class OTelRingBufferEmitter:
    """Non-blocking OTel span emitter backed by a bounded 1000-event ring buffer."""

    def __init__(self, *, max_events: int = 1000) -> None:
        self._buffer: deque[OTelSpan] = deque(maxlen=max_events)
        self._max_events = max_events

    @property
    def max_events(self) -> int:
        return self._max_events

    def emit(self, span: OTelSpan) -> None:
        self._buffer.append(span)

    def spans(self) -> list[OTelSpan]:
        return list(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Any:
        start_ns = time.perf_counter_ns()
        status = "OK"
        attrs = dict(attributes or {})
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            end_ns = time.perf_counter_ns()
            self._buffer.append(
                OTelSpan(
                    trace_id=trace_id or uuid.uuid4().hex,
                    span_id=uuid.uuid4().hex[:16],
                    name=name,
                    start_time_ns=start_ns,
                    end_time_ns=end_ns,
                    duration_ms=(end_ns - start_ns) / 1_000_000.0,
                    status=status,
                    attributes=tuple(sorted(attrs.items())),
                )
            )


class LocalFeatureFlagStore:
    """Immutable static local feature flag store."""

    DEFAULT_FLAGS: dict[str, bool] = {
        "r13_f03_hls_enabled": True,
        "r13_f03_dash_enabled": True,
        "r13_f03_ws_binary_frames": True,
        "r13_f03_sse_streaming": True,
        "r13_f03_offline_fallback": True,
    }

    def __init__(
        self,
        flags: Mapping[str, bool] | None = None,
        tenant_overrides: Mapping[tuple[str, str], bool] | None = None,
    ) -> None:
        merged = dict(self.DEFAULT_FLAGS)
        if flags:
            merged.update({str(k): bool(v) for k, v in flags.items()})
        self._flags: dict[str, bool] = merged
        self._tenant_overrides: dict[tuple[str, str], bool] = {
            (str(t), str(f)): bool(v) for (t, f), v in (tenant_overrides or {}).items()
        }

    def is_enabled(self, flag: str, *, tenant_id: str | None = None) -> bool:
        if tenant_id is not None and (tenant_id, flag) in self._tenant_overrides:
            return self._tenant_overrides[(tenant_id, flag)]
        return self._flags.get(flag, False)


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker & Ghost Downloader 3 Pool Client
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Circuit breaker: opens after 5 consecutive failures for 30s."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock_fn
        self._failure_count = 0
        self._opened_at: float | None = None
        self._state = "closed"

    @property
    def state(self) -> str:
        if self._state == "open" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                self._state = "half_open"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        return self.state in {"closed", "half_open"}

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = "closed"

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._failure_count >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


class GhostPoolClient(Protocol):
    """Protocol for internal Ghost Downloader 3 segment/manifest pool."""

    async def fetch_manifest(self, manifest_url: str, *, correlation_id: str) -> str: ...

    async def fetch_segment(
        self,
        segment: StreamSegment,
        *,
        key_bytes: bytes,
        iv_bytes: bytes,
        correlation_id: str,
    ) -> bytes: ...


class DeterministicGhostPool:
    """Default deterministic in-process Ghost Downloader 3 pool simulator."""

    async def fetch_manifest(self, manifest_url: str, *, correlation_id: str) -> str:
        raise ProviderUnavailableError(
            "Remote manifest fetch requires inline manifest_content or live pool",
            correlation_id=correlation_id,
            details={"manifest_url": manifest_url},
        )

    async def fetch_segment(
        self,
        segment: StreamSegment,
        *,
        key_bytes: bytes,
        iv_bytes: bytes,
        correlation_id: str,
    ) -> bytes:
        plaintext = (
            f"r13-f03|seg={segment.sequence}|uri={segment.uri}|dur={segment.duration_seconds:.3f}"
        ).encode("utf-8")
        if segment.encryption and segment.encryption.method != EncryptionMethod.NONE:
            return encrypt_segment_envelope(plaintext, key_bytes, iv_bytes)
        return plaintext


# ---------------------------------------------------------------------------
# Concurrent Session Fan-Out Hub
# ---------------------------------------------------------------------------


class SessionFanoutHub:
    """Tenant-isolated async pub/sub hub for concurrent SSE and WebSocket sessions."""

    def __init__(self, *, max_queue_size: int = 256) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: dict[tuple[str, str], set[asyncio.Queue[StreamDelta]]] = {}

    def subscribe(self, tenant_id: str, job_id: str) -> asyncio.Queue[StreamDelta]:
        queue: asyncio.Queue[StreamDelta] = asyncio.Queue(maxsize=self._max_queue_size)
        key = (tenant_id, job_id)
        self._subscribers.setdefault(key, set()).add(queue)
        return queue

    def unsubscribe(
        self,
        tenant_id: str,
        job_id: str,
        queue: asyncio.Queue[StreamDelta],
    ) -> None:
        key = (tenant_id, job_id)
        subs = self._subscribers.get(key)
        if subs is not None:
            subs.discard(queue)
            if not subs:
                self._subscribers.pop(key, None)

    def publish(self, tenant_id: str, job_id: str, delta: StreamDelta) -> int:
        """Non-blocking fan-out to all subscribers of (tenant_id, job_id)."""
        subs = self._subscribers.get((tenant_id, job_id))
        if not subs:
            return 0
        delivered = 0
        for queue in list(subs):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(delta)
                delivered += 1
            except asyncio.QueueFull:
                pass
        return delivered

    def subscriber_count(self, tenant_id: str, job_id: str) -> int:
        return len(self._subscribers.get((tenant_id, job_id), set()))

    def close(self) -> None:
        self._subscribers.clear()


# ---------------------------------------------------------------------------
# Main Orchestrator Service
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AssemblyResult:
    http_status: int
    idempotent_replay: bool
    snapshot: CompactedSnapshot
    deltas: tuple[StreamDelta, ...]
    cloud_event: CloudEventEnvelope
    error_envelope: StructuredErrorEnvelope | None = None


class HlsDashEncryptedStreamAssemblerService:
    """Explicitly DI-wired service for R13-F03 HLS/DASH Encrypted Stream Assembler."""

    def __init__(
        self,
        *,
        state_store: SQLiteStreamStateStore,
        rbac: LocalRbacEvaluator,
        otel: OTelRingBufferEmitter | None = None,
        feature_flags: LocalFeatureFlagStore | None = None,
        pool_client: GhostPoolClient | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        fanout_hub: SessionFanoutHub | None = None,
        retry_max_attempts: int = 3,
        retry_base_delay_seconds: float = 0.005,
        rng: random.Random | None = None,
    ) -> None:
        self._store = state_store
        self._rbac = rbac
        self._otel = otel or OTelRingBufferEmitter()
        self._flags = feature_flags or LocalFeatureFlagStore()
        self._pool = pool_client or DeterministicGhostPool()
        self._breaker = circuit_breaker or CircuitBreaker()
        self._fanout = fanout_hub or SessionFanoutHub()
        self._retry_max_attempts = max(1, retry_max_attempts)
        self._retry_base_delay = max(0.0, retry_base_delay_seconds)
        self._rng = rng or random.Random(1303)
        self._reconcilers: dict[tuple[str, str], DeltaReconciler] = {}
        self._cloud_events: list[CloudEventEnvelope] = []

    @property
    def otel(self) -> OTelRingBufferEmitter:
        return self._otel

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._breaker

    @property
    def fanout_hub(self) -> SessionFanoutHub:
        return self._fanout

    @property
    def feature_flags(self) -> LocalFeatureFlagStore:
        return self._flags

    def close(self) -> None:
        self._fanout.close()
        self._store.close()

    def _build_cloud_event(
        self,
        snapshot: CompactedSnapshot,
        *,
        correlation_id: str,
    ) -> CloudEventEnvelope:
        event = CloudEventEnvelope(
            specversion=CLOUDEVENT_SPECVERSION,
            id=str(uuid.uuid4()),
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            time=utc_now_iso(),
            datacontenttype="application/json",
            subject=f"job/{snapshot.job_id}",
            tenantid=snapshot.tenant_id,
            correlationid=correlation_id or str(uuid.uuid4()),
            data=snapshot.to_dict(),
        )
        self._cloud_events.append(event)
        return event

    async def _call_pool_with_resilience(
        self,
        coro_factory: Callable[[], Any],
        *,
        correlation_id: str,
    ) -> Any:
        if not self._breaker.allow_request():
            raise ProviderUnavailableError(
                "Ghost Downloader 3 pool circuit breaker is open",
                retryable=True,
                correlation_id=correlation_id,
                details={"circuit_state": self._breaker.state},
            )

        last_exc: Exception | None = None
        for attempt in range(self._retry_max_attempts):
            try:
                result = await coro_factory()
                self._breaker.record_success()
                return result
            except Exception as exc:
                last_exc = exc
                self._breaker.record_failure()
                if not self._breaker.allow_request():
                    break
                if attempt + 1 < self._retry_max_attempts:
                    jitter = self._rng.uniform(0.0, self._retry_base_delay)
                    delay = self._retry_base_delay * (2**attempt) + jitter
                    if delay > 0:
                        await asyncio.sleep(delay)

        raise ProviderUnavailableError(
            f"Ghost Downloader 3 pool degraded after {self._retry_max_attempts} attempts: {last_exc}",
            retryable=True,
            correlation_id=correlation_id,
            details={
                "attempts": self._retry_max_attempts,
                "circuit_state": self._breaker.state,
                "failure_count": self._breaker.failure_count,
                "cause": str(last_exc) if last_exc else "unknown",
            },
        )

    def _offline_fallback_segment(self, segment: StreamSegment) -> bytes:
        """Deterministic offline fallback segment synthesis (<500ms SLA)."""
        return (
            f"offline-fallback|seq={segment.sequence}|uri={segment.uri}|"
            f"dur={segment.duration_seconds:.3f}"
        ).encode("utf-8")

    def _load_or_rebuild_reconciler(
        self,
        tenant_id: str,
        job_id: str,
        record: StoredJobRecord,
    ) -> DeltaReconciler:
        key = (tenant_id, job_id)
        existing = self._reconcilers.get(key)
        if existing is not None:
            return existing
        payload = record.parsed_payload()
        reconciler = DeltaReconciler(node_id=str(payload.get("node_id", "node-primary")))
        for raw_delta in payload.get("deltas", ()):
            reconciler.apply_delta(StreamDelta.from_dict(raw_delta))
        self._reconcilers[key] = reconciler
        return reconciler

    async def assemble_stream(
        self,
        request: AssembleStreamRequest,
        *,
        subject: str,
        zed_token: str | None = None,
        allow_fallback: bool = True,
    ) -> AssemblyResult:
        correlation_id = request.correlation_id or str(uuid.uuid4())
        with self._otel.start_span(
            "r13_f03.assemble_stream",
            attributes={
                "tenant_id": request.tenant_id,
                "manifest_format": str(request.manifest_format),
                "correlation_id": correlation_id,
            },
        ):
            # [SES-1] Fail-closed write authorization
            self._rbac.authorize(
                tenant_id=request.tenant_id,
                subject=subject,
                action="assemble:write",
                resource="stream_assembler",
                zed_token=zed_token,
                correlation_id=correlation_id,
            )

            # [FR02] Schema & SSRF validation
            request.validate()

            # [SES-3] Feature flag check
            flag_name = (
                "r13_f03_hls_enabled"
                if request.manifest_format == ManifestFormat.HLS
                else "r13_f03_dash_enabled"
            )
            if not self._flags.is_enabled(flag_name, tenant_id=request.tenant_id):
                raise ValidationError(
                    f"Feature flag '{flag_name}' is disabled for tenant '{request.tenant_id}'",
                    correlation_id=correlation_id,
                )

            fingerprint = request.canonical_fingerprint()

            # [FR01] Tenant-scoped idempotency check
            existing = self._store.get_by_idempotency_key(
                request.tenant_id,
                request.idempotency_key,
            )
            if existing is not None:
                stored_payload = existing.parsed_payload()
                if stored_payload.get("request_fingerprint") != fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key already used with a different request payload",
                        tenant_id=request.tenant_id,
                        idempotency_key=request.idempotency_key,
                        correlation_id=correlation_id,
                    )
                snapshot = replace(
                    CompactedSnapshot.from_dict(stored_payload["snapshot"]),
                    audit_checksum=existing.audit_checksum,
                )
                deltas = tuple(
                    StreamDelta.from_dict(d) for d in stored_payload.get("deltas", ())
                )
                event = self._build_cloud_event(snapshot, correlation_id=correlation_id)
                return AssemblyResult(
                    http_status=200,
                    idempotent_replay=True,
                    snapshot=snapshot,
                    deltas=deltas,
                    cloud_event=event,
                    error_envelope=snapshot.error_envelope,
                )

            # Resolve manifest content (inline or via Ghost Downloader 3 pool)
            degraded_fallback_used = False
            fallback_envelope: StructuredErrorEnvelope | None = None
            manifest_content = request.manifest_content
            if manifest_content is None:
                try:
                    manifest_content = await self._call_pool_with_resilience(
                        lambda: self._pool.fetch_manifest(
                            request.manifest_url,
                            correlation_id=correlation_id,
                        ),
                        correlation_id=correlation_id,
                    )
                except ProviderUnavailableError as exc:
                    if not (
                        allow_fallback
                        and self._flags.is_enabled(
                            "r13_f03_offline_fallback", tenant_id=request.tenant_id
                        )
                    ):
                        raise
                    degraded_fallback_used = True
                    fallback_envelope = StructuredErrorEnvelope(
                        code=str(ErrorCode.OWN18_PROVIDER_UNAVAILABLE),
                        message=exc.message,
                        retryable=True,
                        degraded_fallback_used=True,
                        correlation_id=correlation_id,
                        details=dict(exc.details),
                    )
                    if request.manifest_format == ManifestFormat.HLS:
                        manifest_content = (
                            "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n"
                            "#EXTINF:4.0,\nfallback-seg-0.ts\n#EXT-X-ENDLIST\n"
                        )
                    else:
                        manifest_content = (
                            '<MPD maxSegmentDuration="PT4S"><Period><AdaptationSet>'
                            '<Representation><SegmentTemplate media="fallback-seg-$Number$.m4s" '
                            'timescale="1" duration="4" startNumber="0"/></Representation>'
                            "</AdaptationSet></Period></MPD>"
                        )

            parsed = parse_manifest(
                request.manifest_url,
                request.manifest_format,
                manifest_content,
                correlation_id=correlation_id,
            )

            job_id = f"r13f03-{uuid.uuid4().hex[:16]}"
            reconciler = DeltaReconciler(node_id=request.node_id)

            # Persist initial PENDING state with genesis audit checksum
            initial_payload: dict[str, Any] = {
                "request_fingerprint": fingerprint,
                "node_id": request.node_id,
                "manifest_checksum": parsed.raw_checksum,
                "deltas": [],
            }
            record = self._store.insert_job(
                job_id=job_id,
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                status=JobStatus.PENDING,
                payload=initial_payload,
            )

            # Assemble and decrypt each segment with [SES-2] circuit breaker & offline fallback
            for segment in parsed.segments:
                key_bytes = _derive_key_bytes(
                    request.decryption_key_hex,
                    segment.encryption.key_uri if segment.encryption else None,
                )
                iv_bytes = _derive_iv_bytes(
                    segment.encryption.iv_hex if segment.encryption else None,
                    segment.sequence,
                )
                try:
                    raw_segment = await self._call_pool_with_resilience(
                        lambda seg=segment, kb=key_bytes, iv=iv_bytes: self._pool.fetch_segment(
                            seg,
                            key_bytes=kb,
                            iv_bytes=iv,
                            correlation_id=correlation_id,
                        ),
                        correlation_id=correlation_id,
                    )
                    if segment.encryption and segment.encryption.method != EncryptionMethod.NONE:
                        decrypted = decrypt_segment_envelope(raw_segment, key_bytes, iv_bytes)
                    else:
                        decrypted = raw_segment
                    seg_status = "assembled"
                except ProviderUnavailableError as exc:
                    if not (
                        allow_fallback
                        and self._flags.is_enabled(
                            "r13_f03_offline_fallback", tenant_id=request.tenant_id
                        )
                    ):
                        raise
                    degraded_fallback_used = True
                    fallback_envelope = StructuredErrorEnvelope(
                        code=str(ErrorCode.OWN18_PROVIDER_UNAVAILABLE),
                        message=exc.message,
                        retryable=True,
                        degraded_fallback_used=True,
                        correlation_id=correlation_id,
                        details=dict(exc.details),
                    )
                    decrypted = self._offline_fallback_segment(segment)
                    seg_status = "degraded_fallback"

                lamport_ts, vclock = reconciler.next_local_clock(request.node_id)
                decrypted_digest = parseChecksum(hashlib.sha256(decrypted).hexdigest())
                delta = StreamDelta(
                    job_id=job_id,
                    tenant_id=request.tenant_id,
                    sequence=segment.sequence,
                    lamport_ts=lamport_ts,
                    vector_clock=vclock,
                    node_id=request.node_id,
                    segment_uri=segment.uri,
                    status=seg_status,
                    decrypted_digest=decrypted_digest,
                    byte_length=len(decrypted),
                    recorded_at=utc_now_iso(),
                )
                reconciler.apply_delta(delta)
                self._fanout.publish(request.tenant_id, job_id, delta)

            final_status = (
                JobStatus.DEGRADED_FALLBACK if degraded_fallback_used else JobStatus.COMPLETED
            )
            deltas_list = reconciler.all_deltas()
            draft_snapshot = reconciler.compact_snapshot(
                job_id=job_id,
                tenant_id=request.tenant_id,
                idempotency_key=request.idempotency_key,
                manifest_format=request.manifest_format,
                manifest_url=parsed.manifest_url,
                status=final_status,
                total_segments=len(parsed.segments),
                degraded_fallback_used=degraded_fallback_used,
                audit_checksum=record.audit_checksum,
                error_envelope=fallback_envelope,
            )

            # Chain update in SQLite to produce final tamper-evident audit_checksum
            final_payload = {
                "request_fingerprint": fingerprint,
                "node_id": request.node_id,
                "manifest_checksum": parsed.raw_checksum,
                "deltas": [d.to_dict() for d in deltas_list],
                "snapshot": draft_snapshot.to_dict(),
            }
            updated_record = self._store.update_job(
                job_id=job_id,
                tenant_id=request.tenant_id,
                status=final_status,
                payload=final_payload,
                previous_checksum=record.audit_checksum,
            )

            final_snapshot = replace(draft_snapshot, audit_checksum=updated_record.audit_checksum)
            self._reconcilers[(request.tenant_id, job_id)] = reconciler
            cloud_event = self._build_cloud_event(final_snapshot, correlation_id=correlation_id)

            return AssemblyResult(
                http_status=201,
                idempotent_replay=False,
                snapshot=final_snapshot,
                deltas=tuple(deltas_list),
                cloud_event=cloud_event,
                error_envelope=fallback_envelope,
            )

    def get_snapshot(
        self,
        tenant_id: str,
        job_id: str,
        *,
        subject: str,
        zed_token: str | None = None,
        correlation_id: str = "",
    ) -> CompactedSnapshot:
        with self._otel.start_span(
            "r13_f03.get_snapshot",
            attributes={"tenant_id": tenant_id, "job_id": job_id},
        ):
            self._rbac.authorize(
                tenant_id=tenant_id,
                subject=subject,
                action="assemble:read",
                resource=job_id,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
            record = self._store.get_by_id(tenant_id, job_id)
            if record is None:
                raise NotFoundError(
                    f"Job '{job_id}' not found",
                    correlation_id=correlation_id,
                )
            payload = record.parsed_payload()
            snap = CompactedSnapshot.from_dict(payload["snapshot"])
            return replace(snap, audit_checksum=record.audit_checksum)

    def get_deltas_since(
        self,
        tenant_id: str,
        job_id: str,
        *,
        since_lamport: int,
        subject: str,
        zed_token: str | None = None,
        correlation_id: str = "",
    ) -> list[StreamDelta]:
        with self._otel.start_span(
            "r13_f03.get_deltas_since",
            attributes={
                "tenant_id": tenant_id,
                "job_id": job_id,
                "since_lamport": since_lamport,
            },
        ):
            self._rbac.authorize(
                tenant_id=tenant_id,
                subject=subject,
                action="assemble:read",
                resource=job_id,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
            record = self._store.get_by_id(tenant_id, job_id)
            if record is None:
                raise NotFoundError(
                    f"Job '{job_id}' not found",
                    correlation_id=correlation_id,
                )
            reconciler = self._load_or_rebuild_reconciler(tenant_id, job_id, record)
            return reconciler.deltas_since(since_lamport)

    def apply_remote_delta(
        self,
        tenant_id: str,
        job_id: str,
        delta: StreamDelta,
        *,
        subject: str,
        zed_token: str | None = None,
        correlation_id: str = "",
    ) -> CompactedSnapshot:
        """Apply an out-of-order or concurrent delta conflict-freely and fan out to sessions."""
        with self._otel.start_span(
            "r13_f03.apply_remote_delta",
            attributes={"tenant_id": tenant_id, "job_id": job_id, "sequence": delta.sequence},
        ):
            self._rbac.authorize(
                tenant_id=tenant_id,
                subject=subject,
                action="assemble:write",
                resource=job_id,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
            if delta.tenant_id != tenant_id or delta.job_id != job_id:
                raise ValidationError(
                    "Delta tenant_id/job_id does not match target job",
                    correlation_id=correlation_id,
                )
            record = self._store.get_by_id(tenant_id, job_id)
            if record is None:
                raise NotFoundError(
                    f"Job '{job_id}' not found",
                    correlation_id=correlation_id,
                )
            reconciler = self._load_or_rebuild_reconciler(tenant_id, job_id, record)
            reconciler.apply_delta(delta)
            self._fanout.publish(tenant_id, job_id, delta)

            stored_payload = record.parsed_payload()
            old_snapshot = CompactedSnapshot.from_dict(stored_payload["snapshot"])
            compacted = reconciler.compact_snapshot(
                job_id=job_id,
                tenant_id=tenant_id,
                idempotency_key=old_snapshot.idempotency_key,
                manifest_format=old_snapshot.manifest_format,
                manifest_url=old_snapshot.manifest_url,
                status=JobStatus.COMPACTED,
                total_segments=max(old_snapshot.total_segments, len(reconciler.all_deltas())),
                degraded_fallback_used=old_snapshot.degraded_fallback_used,
                audit_checksum=record.audit_checksum,
                error_envelope=old_snapshot.error_envelope,
            )
            new_payload = dict(stored_payload)
            new_payload["deltas"] = [d.to_dict() for d in reconciler.all_deltas()]
            new_payload["snapshot"] = compacted.to_dict()
            updated_record = self._store.update_job(
                job_id=job_id,
                tenant_id=tenant_id,
                status=JobStatus.COMPACTED,
                payload=new_payload,
                previous_checksum=record.audit_checksum,
            )
            return replace(compacted, audit_checksum=updated_record.audit_checksum)

    async def subscribe_events(
        self,
        tenant_id: str,
        job_id: str,
        *,
        subject: str,
        since_lamport: int | None = None,
        zed_token: str | None = None,
        max_events: int | None = None,
        idle_timeout_seconds: float | None = None,
    ) -> AsyncIterator[StreamDelta]:
        """Yield reconnect catch-up deltas followed by live fan-out deltas."""
        self._rbac.authorize(
            tenant_id=tenant_id,
            subject=subject,
            action="assemble:read",
            resource=job_id,
            zed_token=zed_token,
        )
        record = self._store.get_by_id(tenant_id, job_id)
        if record is None:
            raise NotFoundError(f"Job '{job_id}' not found")

        queue = self._fanout.subscribe(tenant_id, job_id)
        emitted = 0
        try:
            if since_lamport is not None:
                reconciler = self._load_or_rebuild_reconciler(tenant_id, job_id, record)
                for delta in reconciler.deltas_since(since_lamport):
                    yield delta
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return

            while max_events is None or emitted < max_events:
                try:
                    if idle_timeout_seconds is not None:
                        delta = await asyncio.wait_for(
                            queue.get(),
                            timeout=idle_timeout_seconds,
                        )
                    else:
                        delta = await queue.get()
                except TimeoutError:
                    return
                yield delta
                emitted += 1
        finally:
            self._fanout.unsubscribe(tenant_id, job_id, queue)
