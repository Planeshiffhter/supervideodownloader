"""R13-F29: R02 Multilingual TTS & R10 Voice Command Mode Thin Adapter (OWN-09).

Implements:
- Silero-compatible pure-Python VAD endpointing (20ms PCM16 frames, RMS + ZCR + hangover)
- Deterministic streaming 16kHz PCM16/WAV chunk synthesizer (<220ms TTFA SLA)
- Multilingual voice command intent parser (en, hi, bn, es, fr, zh, ar)
- [SES-1] Tenant isolation, Idempotency-Key deduplication (201/200/409), cross-tenant IDOR (404),
  SSRF protection on upstream R02/R10 endpoints, standalone RBAC + 60s ZedToken read cache,
  fail-closed writes
- [SES-2] Circuit breaker (5 fails / 30s), 3 jittered retries on 429/5xx, structured error envelope
  (OWN09_PROVIDER_UNAVAILABLE), deterministic local fallback (<500ms)
- [SES-3] Non-blocking OTel span emitter (1000-event ring buffer) + static feature flags
- aiohttp REST + SSE audio-chunk/progress streaming API
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import math
import random
import re
import sqlite3
import struct
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F29"
OWNER = "R02"
OWNERSHIP_DOMAIN = "OWN-09"
CONTRACT_ID = "contracts.audio.tts.http.v1"
CLOUDEVENT_TYPE = "com.aether.r13.r02_multilingual_tts_r10_voice_command_mode.v1"
API_BASE_PATH = "/api/v2/supervideodownloader/r02-multilingual-tts-r10-voice-command-mode"
SQLITE_TABLE = "supervideodownloader_audio_media_sessions_f29"
PROVIDER_UNAVAILABLE_CODE = "OWN09_PROVIDER_UNAVAILABLE"

TTFA_SLA_MS = 220.0
FALLBACK_SLA_MS = 500.0
PCM_SAMPLE_RATE = 16000
PCM_CHANNELS = 1
PCM_SAMPLE_WIDTH_BYTES = 2
PCM_FRAME_MS = 20
PCM_FRAME_SAMPLES = PCM_SAMPLE_RATE * PCM_FRAME_MS // 1000  # 320 samples
PCM_FRAME_BYTES = PCM_FRAME_SAMPLES * PCM_SAMPLE_WIDTH_BYTES  # 640 bytes

SUPPORTED_LANGUAGES: frozenset[str] = frozenset({"en", "hi", "bn", "es", "fr", "zh", "ar"})
SUPPORTED_MODES: frozenset[str] = frozenset({"tts", "voice_command", "vad_endpoint", "hybrid"})

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".internal",
    ".localhost",
    ".home.arpa",
)
_URL_PATTERN = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
_TARGET_ID_PATTERN = re.compile(r"(?:#|id[:=\s]+|download\s+)([a-zA-Z0-9_-]{2,48})", re.IGNORECASE)

DEFAULT_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "viewer": frozenset({"audio:read"}),
    "operator": frozenset({"audio:read", "audio:write"}),
    "user": frozenset({"audio:read", "audio:write"}),
    "admin": frozenset({"audio:read", "audio:write", "audio:admin"}),
}


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SSRFValidationError(Exception):
    """Raised when an upstream URL fails SSRF validation."""


class RbacError(Exception):
    """Raised when authentication or authorization fails."""

    def __init__(self, message: str, *, status: int = 403, code: str = "OWN09_FORBIDDEN") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload."""


class UpstreamProviderError(Exception):
    """Raised when upstream R02/R10 audio provider fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        retryable: bool = True,
        provider: str = "r02_r10_upstream",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.provider = provider


class CircuitOpenError(UpstreamProviderError):
    """Raised when the circuit breaker is open."""

    def __init__(self, message: str = "Upstream audio circuit breaker is OPEN") -> None:
        super().__init__(message, status_code=503, retryable=True, provider="circuit_breaker")


# ---------------------------------------------------------------------------
# Frozen Dataclasses & Feature Flags
# ---------------------------------------------------------------------------


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F29 [SES-3]."""

    enable_streaming_tts: bool = True
    enable_voice_command_mode: bool = True
    enable_silero_compat_vad: bool = True
    enable_upstream_r02_r10: bool = True
    enable_local_pcm_fallback: bool = True
    enable_sse_streaming: bool = True
    enable_otel_tracing: bool = True
    enable_zedtoken_cache: bool = True
    fail_closed_writes: bool = True


@dataclass(frozen=True, slots=True)
class VadConfig:
    """Configuration for Silero-compatible RMS + ZCR VAD endpointing."""

    sample_rate: int = PCM_SAMPLE_RATE
    frame_ms: int = PCM_FRAME_MS
    rms_threshold: float = 0.02
    zcr_min: float = 0.005
    zcr_max: float = 0.45
    min_speech_ms: int = 60
    hangover_ms: int = 240


@dataclass(frozen=True, slots=True)
class VadFrameDecision:
    """Per-frame VAD classification output."""

    frame_index: int
    timestamp_ms: int
    rms: float
    zcr: float
    speech_probability: float
    is_speech: bool


@dataclass(frozen=True, slots=True)
class VadEndpointResult:
    """Aggregate Silero-compatible VAD endpointing result."""

    total_frames: int
    speech_frames: int
    silence_frames: int
    speech_ratio: float
    speech_start_ms: int | None
    speech_end_ms: int | None
    endpoint_detected: bool
    hangover_ms: int
    peak_rms: float
    mean_zcr: float
    frame_decisions: tuple[VadFrameDecision, ...] = field(default_factory=tuple)

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "total_frames": self.total_frames,
            "speech_frames": self.speech_frames,
            "silence_frames": self.silence_frames,
            "speech_ratio": round(self.speech_ratio, 6),
            "speech_start_ms": self.speech_start_ms,
            "speech_end_ms": self.speech_end_ms,
            "endpoint_detected": self.endpoint_detected,
            "hangover_ms": self.hangover_ms,
            "peak_rms": round(self.peak_rms, 6),
            "mean_zcr": round(self.mean_zcr, 6),
        }


@dataclass(frozen=True, slots=True)
class AudioChunk:
    """A single streaming PCM16/WAV audio chunk."""

    sequence: int
    sample_rate: int
    channels: int
    sample_width_bytes: int
    pcm_bytes: bytes
    duration_ms: float
    is_final: bool
    ttfa_ms: float
    encoding: str = "pcm16"

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "sample_rate": self.sample_rate,
            "channels": self.channels,
            "sample_width_bytes": self.sample_width_bytes,
            "encoding": self.encoding,
            "duration_ms": round(self.duration_ms, 3),
            "is_final": self.is_final,
            "ttfa_ms": round(self.ttfa_ms, 3),
            "audio_b64": base64.b64encode(self.pcm_bytes).decode("ascii"),
        }


@dataclass(frozen=True, slots=True)
class VoiceCommandIntent:
    """Structured multilingual download command intent."""

    action: str
    language: str
    confidence: float
    raw_text: str
    extracted_url: str | None = None
    target_id: str | None = None
    matched_keyword: str | None = None
    source: str = "local_rule_fallback"

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "language": self.language,
            "confidence": round(self.confidence, 4),
            "raw_text": self.raw_text,
            "extracted_url": self.extracted_url,
            "target_id": self.target_id,
            "matched_keyword": self.matched_keyword,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class ProviderErrorEnvelope:
    """Structured OWN-09 error envelope [SES-2]."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class OtelSpan:
    """Lightweight OpenTelemetry-compatible span record."""

    trace_id: str
    span_id: str
    name: str
    start_time_utc: str
    duration_ms: float
    status: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "start_time_utc": self.start_time_utc,
            "duration_ms": round(self.duration_ms, 3),
            "status": self.status,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class RbacPrincipal:
    """Authenticated caller identity and RBAC claims."""

    subject: str
    tenant_id: str
    roles: frozenset[str] = field(default_factory=frozenset)
    permissions: frozenset[str] = field(default_factory=frozenset)
    zed_token: str | None = None


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """Persisted SQLite session record for supervideodownloader_audio_media_sessions_f29."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    """Circuit breaker thresholds [SES-2]: 5 consecutive failures, 30s recovery."""

    failure_threshold: int = 5
    recovery_timeout_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class RetryConfig:
    """Jittered retry settings [SES-2]: 3 retries on 429/5xx."""

    max_retries: int = 3
    base_delay_ms: float = 25.0
    max_delay_ms: float = 120.0
    jitter_ratio: float = 0.25


@dataclass(frozen=True, slots=True)
class AdapterConfig:
    """Top-level configuration for R02MultilingualTtsR10VoiceCommandAdapter."""

    db_path: str = ":memory:"
    r02_tts_endpoint: str | None = None
    r10_command_endpoint: str | None = None
    upstream_timeout_seconds: float = 0.2
    zed_token_ttl_seconds: float = 60.0
    otel_ring_buffer_size: int = 1000
    vad: VadConfig = field(default_factory=VadConfig)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    retry: RetryConfig = field(default_factory=RetryConfig)
    feature_flags: FeatureFlags = field(default_factory=FeatureFlags)


# ---------------------------------------------------------------------------
# SSRF Protection [SES-1]
# ---------------------------------------------------------------------------


def validate_upstream_url(
    url: str,
    *,
    allowed_schemes: frozenset[str] = frozenset({"https", "http"}),
) -> str:
    """Validate an upstream R02/R10 URL against SSRF vectors.

    Blocks non-HTTP(S) schemes, credentials in URLs, localhost/internal hostnames,
    and private, loopback, link-local, multicast, reserved, or unspecified IP addresses.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream URL must be a non-empty string")

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in allowed_schemes:
        raise SSRFValidationError(f"Unsupported URL scheme: {parsed.scheme!r}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in upstream URL are forbidden")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFValidationError("Upstream URL must contain a valid hostname")

    port_invalid = False
    try:
        _ = parsed.port
    except ValueError:
        port_invalid = True
    if port_invalid:
        raise SSRFValidationError("Upstream URL contains an invalid port")

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        raise SSRFValidationError(f"Blocked internal or local hostname: {host}")

    ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if (
            ip_literal.is_private
            or ip_literal.is_loopback
            or ip_literal.is_link_local
            or ip_literal.is_multicast
            or ip_literal.is_reserved
            or ip_literal.is_unspecified
        ):
            raise SSRFValidationError(f"Blocked non-public IP address: {host}")

    return cleaned


# ---------------------------------------------------------------------------
# Audit Checksum Utilities (integrating app/checksum.py)
# ---------------------------------------------------------------------------


def compute_canonical_sha256(payload: Mapping[str, Any]) -> str:
    """Compute a normalized SHA-256 hex digest over canonical JSON."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return parseChecksum(hashlib.sha256(encoded).hexdigest())


def verify_audit_checksum(payload: Mapping[str, Any], expected_checksum: str) -> bool:
    """Verify a payload's SHA-256 audit checksum using app.checksum.matchChecksum."""
    actual = compute_canonical_sha256(payload)
    return matchChecksum({"sha256": actual}, expected_checksum) == "sha256"


# ---------------------------------------------------------------------------
# Silero-Compatible Pure-Python VAD Endpointing
# ---------------------------------------------------------------------------


def generate_pcm16_silence(duration_ms: int, sample_rate: int = PCM_SAMPLE_RATE) -> bytes:
    """Generate deterministic PCM16 silence bytes."""
    num_samples = max(0, int(sample_rate * duration_ms // 1000))
    return b"\x00\x00" * num_samples


def generate_pcm16_speech_like(
    duration_ms: int,
    *,
    sample_rate: int = PCM_SAMPLE_RATE,
    fundamental_hz: float = 210.0,
    amplitude: float = 0.45,
) -> bytes:
    """Generate deterministic speech-like multi-formant 16kHz PCM16 audio."""
    num_samples = max(0, int(sample_rate * duration_ms // 1000))
    clamped_amp = max(0.0, min(0.95, amplitude))
    scale = 32767.0 * clamped_amp
    two_pi = 2.0 * math.pi
    f1 = fundamental_hz
    f2 = fundamental_hz * 2.4
    f3 = fundamental_hz * 4.1
    samples: list[int] = []
    for i in range(num_samples):
        t = i / sample_rate
        envelope = 0.75 + 0.25 * math.sin(two_pi * 4.0 * t)
        val = (
            0.55 * math.sin(two_pi * f1 * t)
            + 0.30 * math.sin(two_pi * f2 * t)
            + 0.15 * math.sin(two_pi * f3 * t)
        ) * envelope
        sample_int = int(max(-32768, min(32767, round(val * scale))))
        samples.append(sample_int)
    return struct.pack(f"<{len(samples)}h", *samples) if samples else b""


class SileroCompatibleVAD:
    """Pure Python 3.13 RMS-energy + ZCR voice activity detector with hangover endpointing."""

    def __init__(self, config: VadConfig | None = None) -> None:
        self._config = config or VadConfig()
        self._frame_samples = self._config.sample_rate * self._config.frame_ms // 1000
        self._frame_bytes = self._frame_samples * PCM_SAMPLE_WIDTH_BYTES
        self._min_speech_frames = max(
            1, math.ceil(self._config.min_speech_ms / self._config.frame_ms)
        )
        self._hangover_frames = max(
            1, math.ceil(self._config.hangover_ms / self._config.frame_ms)
        )

    @property
    def config(self) -> VadConfig:
        return self._config

    def analyze_frame(self, frame_pcm16: bytes, frame_index: int = 0) -> VadFrameDecision:
        """Analyze a single 20ms PCM16 frame for RMS energy and Zero-Crossing Rate."""
        if len(frame_pcm16) < self._frame_bytes:
            padded = frame_pcm16 + (b"\x00" * (self._frame_bytes - len(frame_pcm16)))
        else:
            padded = frame_pcm16[: self._frame_bytes]

        samples = struct.unpack(f"<{self._frame_samples}h", padded)
        n = len(samples)
        if n == 0:
            return VadFrameDecision(
                frame_index=frame_index,
                timestamp_ms=frame_index * self._config.frame_ms,
                rms=0.0,
                zcr=0.0,
                speech_probability=0.0,
                is_speech=False,
            )

        inv_max = 1.0 / 32768.0
        sum_sq = 0.0
        crossings = 0
        prev_sign = 1 if samples[0] >= 0 else -1
        for idx, s in enumerate(samples):
            norm = s * inv_max
            sum_sq += norm * norm
            if idx > 0:
                curr_sign = 1 if s >= 0 else -1
                if curr_sign != prev_sign:
                    crossings += 1
                prev_sign = curr_sign

        rms = math.sqrt(sum_sq / n)
        zcr = crossings / max(1, n - 1)

        rms_ratio = rms / max(self._config.rms_threshold, 1e-6)
        zcr_in_band = self._config.zcr_min <= zcr <= self._config.zcr_max

        if rms < self._config.rms_threshold:
            speech_prob = min(0.45, 0.45 * rms_ratio)
            is_speech = False
        elif zcr_in_band:
            speech_prob = min(1.0, 0.55 + 0.45 * min(1.0, (rms_ratio - 1.0) / 3.0))
            is_speech = True
        else:
            if rms_ratio >= 3.5:
                speech_prob = 0.65
                is_speech = True
            else:
                speech_prob = 0.30
                is_speech = False

        return VadFrameDecision(
            frame_index=frame_index,
            timestamp_ms=frame_index * self._config.frame_ms,
            rms=rms,
            zcr=zcr,
            speech_probability=speech_prob,
            is_speech=is_speech,
        )

    def endpoint_pcm16(self, pcm16_audio: bytes) -> VadEndpointResult:
        """Run frame-by-frame VAD and hangover silence endpointing over PCM16 bytes."""
        if not pcm16_audio:
            return VadEndpointResult(
                total_frames=0,
                speech_frames=0,
                silence_frames=0,
                speech_ratio=0.0,
                speech_start_ms=None,
                speech_end_ms=None,
                endpoint_detected=False,
                hangover_ms=self._config.hangover_ms,
                peak_rms=0.0,
                mean_zcr=0.0,
                frame_decisions=(),
            )

        decisions: list[VadFrameDecision] = []
        total_bytes = len(pcm16_audio)
        frame_index = 0
        for offset in range(0, total_bytes, self._frame_bytes):
            chunk = pcm16_audio[offset : offset + self._frame_bytes]
            decisions.append(self.analyze_frame(chunk, frame_index=frame_index))
            frame_index += 1

        speech_frames = 0
        silence_frames = 0
        peak_rms = 0.0
        zcr_sum = 0.0

        consecutive_speech = 0
        consecutive_silence = 0
        in_utterance = False
        speech_start_ms: int | None = None
        last_speech_end_ms: int | None = None
        endpoint_detected = False

        for dec in decisions:
            peak_rms = max(peak_rms, dec.rms)
            zcr_sum += dec.zcr
            if dec.is_speech:
                speech_frames += 1
                consecutive_speech += 1
                consecutive_silence = 0
                if not in_utterance and consecutive_speech >= self._min_speech_frames:
                    in_utterance = True
                    start_frame = dec.frame_index - self._min_speech_frames + 1
                    speech_start_ms = start_frame * self._config.frame_ms
                if in_utterance:
                    last_speech_end_ms = (dec.frame_index + 1) * self._config.frame_ms
            else:
                silence_frames += 1
                consecutive_speech = 0
                if in_utterance:
                    consecutive_silence += 1
                    if consecutive_silence >= self._hangover_frames and not endpoint_detected:
                        endpoint_detected = True

        total_frames = len(decisions)
        return VadEndpointResult(
            total_frames=total_frames,
            speech_frames=speech_frames,
            silence_frames=silence_frames,
            speech_ratio=speech_frames / total_frames if total_frames else 0.0,
            speech_start_ms=speech_start_ms,
            speech_end_ms=last_speech_end_ms,
            endpoint_detected=endpoint_detected,
            hangover_ms=self._config.hangover_ms,
            peak_rms=peak_rms,
            mean_zcr=zcr_sum / total_frames if total_frames else 0.0,
            frame_decisions=tuple(decisions),
        )


# ---------------------------------------------------------------------------
# Deterministic Streaming PCM16 / WAV TTS Synthesizer (<220ms TTFA)
# ---------------------------------------------------------------------------


def build_wav_bytes(
    pcm16_bytes: bytes,
    *,
    sample_rate: int = PCM_SAMPLE_RATE,
    channels: int = PCM_CHANNELS,
    sample_width_bytes: int = PCM_SAMPLE_WIDTH_BYTES,
) -> bytes:
    """Wrap raw PCM16 bytes in a standard RIFF/WAVE header."""
    byte_rate = sample_rate * channels * sample_width_bytes
    block_align = channels * sample_width_bytes
    data_size = len(pcm16_bytes)
    riff_size = 36 + data_size
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        riff_size,
        b"WAVE",
        b"fmt ",
        16,
        1,
        channels,
        sample_rate,
        byte_rate,
        block_align,
        sample_width_bytes * 8,
        b"data",
        data_size,
    )
    return header + pcm16_bytes


class DeterministicPcmTtsSynthesizer:
    """Deterministic offline 16kHz PCM16 chunked TTS synthesizer with <220ms TTFA."""

    _LANGUAGE_BASE_PITCH_HZ: Mapping[str, float] = {
        "en": 195.0,
        "hi": 215.0,
        "bn": 205.0,
        "es": 200.0,
        "fr": 210.0,
        "zh": 225.0,
        "ar": 185.0,
    }

    def __init__(
        self,
        *,
        sample_rate: int = PCM_SAMPLE_RATE,
        frame_ms: int = PCM_FRAME_MS,
    ) -> None:
        self._sample_rate = sample_rate
        self._frame_ms = frame_ms
        self._frame_samples = sample_rate * frame_ms // 1000

    def _synthesize_frame(
        self,
        seed_bytes: bytes,
        chunk_index: int,
        total_chunks: int,
        base_hz: float,
    ) -> bytes:
        two_pi = 2.0 * math.pi
        pitch_offset = (seed_bytes[chunk_index % len(seed_bytes)] % 60) - 30
        f0 = max(120.0, base_hz + pitch_offset)
        f1 = f0 * 2.15
        scale = 32767.0 * 0.35
        samples: list[int] = []
        frame_n = self._frame_samples
        is_last = chunk_index == total_chunks - 1
        for i in range(frame_n):
            t = (chunk_index * frame_n + i) / self._sample_rate
            fade = 1.0
            if chunk_index == 0 and i < 32:
                fade = i / 32.0
            elif is_last and i > frame_n - 32:
                fade = max(0.0, (frame_n - i) / 32.0)
            wave = (0.65 * math.sin(two_pi * f0 * t) + 0.35 * math.sin(two_pi * f1 * t)) * fade
            samples.append(int(max(-32768, min(32767, round(wave * scale)))))
        return struct.pack(f"<{frame_n}h", *samples)

    async def stream_chunks(
        self,
        text: str,
        *,
        language: str = "en",
        voice_id: str = "r02-default",
        encoding: str = "pcm16",
        max_chunks: int = 16,
    ) -> AsyncIterator[AudioChunk]:
        """Yield deterministic 20ms PCM16 (or WAV-wrapped first chunk) audio frames."""
        start_perf = time.perf_counter()
        normalized_lang = language if language in SUPPORTED_LANGUAGES else "en"
        base_hz = self._LANGUAGE_BASE_PITCH_HZ.get(normalized_lang, 195.0)
        digest = hashlib.sha256(f"{normalized_lang}|{voice_id}|{text}".encode("utf-8")).digest()

        word_count = max(1, len(text.split()))
        total_chunks = max(3, min(max_chunks, word_count * 2))

        first_ttfa_ms: float | None = None
        for idx in range(total_chunks):
            pcm_frame = self._synthesize_frame(digest, idx, total_chunks, base_hz)
            if first_ttfa_ms is None:
                first_ttfa_ms = (time.perf_counter() - start_perf) * 1000.0
            payload = (
                build_wav_bytes(pcm_frame, sample_rate=self._sample_rate)
                if encoding == "wav" and idx == 0
                else pcm_frame
            )
            yield AudioChunk(
                sequence=idx,
                sample_rate=self._sample_rate,
                channels=PCM_CHANNELS,
                sample_width_bytes=PCM_SAMPLE_WIDTH_BYTES,
                pcm_bytes=payload,
                duration_ms=float(self._frame_ms),
                is_final=(idx == total_chunks - 1),
                ttfa_ms=first_ttfa_ms,
                encoding="wav" if encoding == "wav" else "pcm16",
            )
            await asyncio.sleep(0)

    async def synthesize_all(
        self,
        text: str,
        *,
        language: str = "en",
        voice_id: str = "r02-default",
        encoding: str = "pcm16",
        max_chunks: int = 16,
    ) -> list[AudioChunk]:
        """Collect all synthesized chunks for non-SSE REST responses."""
        chunks: list[AudioChunk] = []
        async for chunk in self.stream_chunks(
            text,
            language=language,
            voice_id=voice_id,
            encoding=encoding,
            max_chunks=max_chunks,
        ):
            chunks.append(chunk)
        return chunks


# ---------------------------------------------------------------------------
# Multilingual Voice Command Intent Parser (en, hi, bn, es, fr, zh, ar)
# ---------------------------------------------------------------------------


class MultilingualVoiceCommandParser:
    """Deterministic multilingual intent parser for download voice commands."""

    _COMMAND_LEXICON: Mapping[str, Mapping[str, tuple[str, ...]]] = {
        "pause": {
            "en": ("pause", "hold download", "stop download", "freeze"),
            "hi": ("रोको", "रोक", "पॉज", "पॉज़", "रुको", "roko"),
            "bn": ("থামাও", "বিরতি", "থাম", "পজ", "thamao"),
            "es": ("pausar", "pausa", "detener", "detén", "parar"),
            "fr": ("mettre en pause", "pause", "arrêter", "arrête", "suspendre"),
            "zh": ("暂停", "停止下载", "停一下"),
            "ar": ("إيقاف مؤقت", "ايقاف مؤقت", "أوقف", "اوقف", "توقف"),
        },
        "resume": {
            "en": ("resume", "continue", "unpause", "restart", "start again"),
            "hi": ("जारी", "फिर से शुरू", "शुरू करो", "रिज्यूम", "jaari", "chalu"),
            "bn": ("আবার শুরু", "চালিয়ে যাও", "চালু করো", "চালু"),
            "es": ("reanudar", "continuar", "seguir", "reiniciar"),
            "fr": ("reprendre", "continuer", "relancer"),
            "zh": ("继续", "恢复", "重新开始"),
            "ar": ("استئناف", "استمر", "متابعة", "أكمل", "اكمل"),
        },
        "status": {
            "en": ("status", "progress", "how much", "percentage", "check download"),
            "hi": ("स्थिति", "स्टेटस", "प्रगति", "कितना हुआ", "kitna"),
            "bn": ("অবস্থা", "স্ট্যাটাস", "অগ্রগতি", "কতটুকু"),
            "es": ("estado", "progreso", "cuánto falta", "cuanto falta"),
            "fr": ("statut", "état", "progrès", "avancement"),
            "zh": ("状态", "进度", "下载了多少"),
            "ar": ("الحالة", "حالة", "التقدم", "كم تبقى"),
        },
        "add_url": {
            "en": ("add url", "add link", "download", "fetch", "grab"),
            "hi": ("लिंक जोड़ो", "यूआरएल जोड़ो", "डाउनलोड", "download karo"),
            "bn": ("লিংক যোগ", "ইউআরএল যোগ", "ডাউনলোড"),
            "es": ("añadir enlace", "agregar url", "descargar", "bajar"),
            "fr": ("ajouter le lien", "ajouter url", "télécharger"),
            "zh": ("添加链接", "添加网址", "下载"),
            "ar": ("أضف رابط", "اضف رابط", "تحميل", "تنزيل"),
        },
        "cancel": {
            "en": ("cancel", "abort", "delete download", "remove download"),
            "hi": ("रद्द", "कैंसल"),
            "bn": ("বাতিল",),
            "es": ("cancelar",),
            "fr": ("annuler",),
            "zh": ("取消",),
            "ar": ("إلغاء", "الغاء"),
        },
    }

    _DISTINCTIVE_LATIN_MARKERS: Mapping[str, tuple[str, ...]] = {
        "es": (
            "pausar",
            "pausa",
            "detener",
            "detén",
            "parar",
            "reanudar",
            "continuar",
            "seguir",
            "reiniciar",
            "estado",
            "progreso",
            "cuánto falta",
            "cuanto falta",
            "añadir enlace",
            "agregar url",
            "descargar",
            "bajar",
            "cancelar",
        ),
        "fr": (
            "mettre en pause",
            "arrêter",
            "arrête",
            "suspendre",
            "reprendre",
            "continuer",
            "relancer",
            "statut",
            "état",
            "progrès",
            "avancement",
            "ajouter le lien",
            "ajouter url",
            "télécharger",
            "annuler",
        ),
    }

    def detect_language(self, text: str, hint: str | None = None) -> str:
        """Detect language from Unicode script, distinctive markers, or explicit hint."""
        if hint and hint in SUPPORTED_LANGUAGES:
            return hint
        for ch in text:
            code = ord(ch)
            if 0x0900 <= code <= 0x097F:
                return "hi"
            if 0x0980 <= code <= 0x09FF:
                return "bn"
            if 0x4E00 <= code <= 0x9FFF:
                return "zh"
            if 0x0600 <= code <= 0x06FF:
                return "ar"

        lowered = text.lower()
        for lang, markers in self._DISTINCTIVE_LATIN_MARKERS.items():
            for marker in markers:
                if marker in lowered:
                    return lang
        return "en"

    def parse(
        self,
        text: str,
        *,
        language: str | None = None,
        source: str = "local_rule_fallback",
    ) -> VoiceCommandIntent:
        """Parse a multilingual voice transcript into a structured download command."""
        raw = text.strip()
        detected_lang = self.detect_language(raw, hint=language)
        lowered = raw.lower()

        url_match = _URL_PATTERN.search(raw)
        extracted_url = url_match.group(0).rstrip(".,;!?") if url_match else None

        target_match = _TARGET_ID_PATTERN.search(raw)
        target_id = target_match.group(1) if target_match else None

        search_langs = [detected_lang] + [
            lang for lang in ("en", "hi", "bn", "es", "fr", "zh", "ar") if lang != detected_lang
        ]

        action_order = ("cancel", "pause", "resume", "status", "add_url")
        for action in action_order:
            lang_map = self._COMMAND_LEXICON[action]
            for lang in search_langs:
                for keyword in lang_map.get(lang, ()):
                    if keyword in lowered:
                        confidence = 0.94 if lang == detected_lang else 0.86
                        if action == "add_url" and extracted_url:
                            confidence = 0.97
                        return VoiceCommandIntent(
                            action=action,
                            language=detected_lang,
                            confidence=confidence,
                            raw_text=raw,
                            extracted_url=extracted_url,
                            target_id=target_id,
                            matched_keyword=keyword,
                            source=source,
                        )

        if extracted_url:
            return VoiceCommandIntent(
                action="add_url",
                language=detected_lang,
                confidence=0.90,
                raw_text=raw,
                extracted_url=extracted_url,
                target_id=target_id,
                matched_keyword="url_pattern",
                source=source,
            )

        return VoiceCommandIntent(
            action="unknown",
            language=detected_lang,
            confidence=0.25,
            raw_text=raw,
            extracted_url=None,
            target_id=target_id,
            matched_keyword=None,
            source=source,
        )


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-event ring buffer)
# ---------------------------------------------------------------------------


class OtelRingBufferEmitter:
    """Non-blocking OpenTelemetry span emitter backed by a fixed-size ring buffer."""

    def __init__(self, *, capacity: int = 1000, enabled: bool = True) -> None:
        self._capacity = max(1, capacity)
        self._enabled = enabled
        self._buffer: deque[OtelSpan] = deque(maxlen=self._capacity)

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def count(self) -> int:
        return len(self._buffer)

    def emit(self, span: OtelSpan) -> None:
        if not self._enabled:
            return
        self._buffer.append(span)

    def snapshot(self) -> list[dict[str, Any]]:
        return [s.to_dict() for s in self._buffer]

    def clear(self) -> None:
        self._buffer.clear()

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> Any:
        start_perf = time.perf_counter()
        start_utc = datetime.now(UTC).isoformat()
        attrs = dict(attributes or {})
        attrs.setdefault("feature.id", FEATURE_ID)
        attrs.setdefault("ownership.domain", OWNERSHIP_DOMAIN)
        attrs.setdefault("contract.id", CONTRACT_ID)
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            if self._enabled:
                duration_ms = (time.perf_counter() - start_perf) * 1000.0
                self._buffer.append(
                    OtelSpan(
                        trace_id=trace_id or uuid.uuid4().hex,
                        span_id=uuid.uuid4().hex[:16],
                        name=name,
                        start_time_utc=start_utc,
                        duration_ms=duration_ms,
                        status=status,
                        attributes=attrs,
                    )
                )


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


class RbacAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        zed_token_ttl_seconds: float = 60.0,
        enable_zedtoken_cache: bool = True,
        fail_closed_writes: bool = True,
        clock: Callable[[], float] | None = None,
        external_checker: Callable[[RbacPrincipal, str, str], bool] | None = None,
    ) -> None:
        self._ttl = zed_token_ttl_seconds
        self._enable_cache = enable_zedtoken_cache
        self._fail_closed_writes = fail_closed_writes
        self._clock = clock or time.monotonic
        self._external_checker = external_checker
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}
        self.cache_hits: int = 0
        self.cache_misses: int = 0

    def _evaluate_permission(
        self,
        principal: RbacPrincipal,
        permission: str,
        target_tenant_id: str,
    ) -> bool:
        if not principal.subject or not principal.tenant_id:
            return False
        if principal.tenant_id != target_tenant_id:
            return False
        if self._external_checker is not None:
            return bool(self._external_checker(principal, permission, target_tenant_id))
        if permission in principal.permissions:
            return True
        for role in principal.roles:
            if permission in DEFAULT_ROLE_PERMISSIONS.get(role, frozenset()):
                return True
        return False

    def authorize_read(self, principal: RbacPrincipal | None, target_tenant_id: str) -> None:
        """Authorize an audio:read operation, using the 60s ZedToken cache when available."""
        if principal is None or not principal.subject or not principal.tenant_id:
            raise RbacError("Authentication required", status=401, code="OWN09_UNAUTHENTICATED")

        permission = "audio:read"
        now = self._clock()

        if self._enable_cache and principal.zed_token:
            cache_key = (principal.tenant_id, principal.subject, permission, principal.zed_token)
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if now < expires_at and principal.tenant_id == target_tenant_id:
                    self.cache_hits += 1
                    if not allowed:
                        raise RbacError("Read permission denied (cached)", status=403)
                    return
                self._read_cache.pop(cache_key, None)

        self.cache_misses += 1
        try:
            allowed = self._evaluate_permission(principal, permission, target_tenant_id)
        except Exception as exc:
            raise RbacError("Authorization check failed", status=403) from exc

        if self._enable_cache and principal.zed_token and principal.tenant_id == target_tenant_id:
            cache_key = (principal.tenant_id, principal.subject, permission, principal.zed_token)
            self._read_cache[cache_key] = (allowed, now + self._ttl)

        if not allowed:
            raise RbacError("Insufficient permissions for audio:read", status=403)

    def authorize_write(self, principal: RbacPrincipal | None, target_tenant_id: str) -> None:
        """Authorize an audio:write operation; ALWAYS fail-closed and never reads from cache."""
        if principal is None or not principal.subject or not principal.tenant_id:
            raise RbacError("Authentication required", status=401, code="OWN09_UNAUTHENTICATED")

        try:
            allowed = self._evaluate_permission(principal, "audio:write", target_tenant_id)
        except Exception as exc:
            if self._fail_closed_writes:
                raise RbacError("Write authorization failed closed", status=403) from exc
            allowed = False

        if not allowed:
            raise RbacError("Insufficient permissions for audio:write", status=403)

    def clear_cache(self) -> None:
        self._read_cache.clear()


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 fails / 30s)
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Circuit breaker: opens after 5 consecutive failures for 30s."""

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config or CircuitBreakerConfig()
        self._clock = clock or time.monotonic
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._config.recovery_timeout_seconds:
                self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        current = self.state
        return current in (CircuitState.CLOSED, CircuitState.HALF_OPEN)

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if (
            self._state == CircuitState.HALF_OPEN
            or self._consecutive_failures >= self._config.failure_threshold
        ):
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Upstream R02/R10 Client Protocol & Default aiohttp Implementation
# ---------------------------------------------------------------------------


class UpstreamAudioClient(Protocol):
    """Protocol for upstream R02 TTS and R10 Voice Command HTTP providers."""

    async def synthesize_tts(
        self,
        endpoint: str,
        *,
        text: str,
        language: str,
        voice_id: str,
        tenant_id: str,
        correlation_id: str,
        timeout_seconds: float,
    ) -> list[AudioChunk]: ...

    async def parse_voice_command(
        self,
        endpoint: str,
        *,
        transcript: str,
        language: str | None,
        tenant_id: str,
        correlation_id: str,
        timeout_seconds: float,
    ) -> VoiceCommandIntent: ...

    async def close(self) -> None: ...


class AiohttpUpstreamAudioClient:
    """Production aiohttp client for upstream R02/R10 endpoints with SSRF enforcement."""

    def __init__(self, session: aiohttp.ClientSession | None = None) -> None:
        self._external_session = session is not None
        self._session = session

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._external_session = False
        return self._session

    async def synthesize_tts(
        self,
        endpoint: str,
        *,
        text: str,
        language: str,
        voice_id: str,
        tenant_id: str,
        correlation_id: str,
        timeout_seconds: float,
    ) -> list[AudioChunk]:
        safe_url = validate_upstream_url(endpoint)
        start_perf = time.perf_counter()
        session = self._get_session()
        headers = {
            "X-Tenant-Id": tenant_id,
            "X-Correlation-Id": correlation_id,
            "Content-Type": "application/json",
        }
        payload = {"text": text, "language": language, "voice_id": voice_id, "encoding": "pcm16"}
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        try:
            async with session.post(safe_url, json=payload, headers=headers, timeout=timeout) as resp:
                if resp.status == 429 or resp.status >= 500:
                    raise UpstreamProviderError(
                        f"Upstream R02 TTS returned HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=True,
                        provider="r02_tts",
                    )
                if resp.status >= 400:
                    raise UpstreamProviderError(
                        f"Upstream R02 TTS rejected request with HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=False,
                        provider="r02_tts",
                    )
                body = await resp.json()
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise UpstreamProviderError(
                f"Upstream R02 TTS transport failure: {exc}",
                status_code=503,
                retryable=True,
                provider="r02_tts",
            ) from exc

        ttfa_ms = (time.perf_counter() - start_perf) * 1000.0
        raw_chunks = body.get("chunks_b64") or []
        chunks: list[AudioChunk] = []
        for idx, b64_item in enumerate(raw_chunks):
            pcm_bytes = base64.b64decode(b64_item)
            chunks.append(
                AudioChunk(
                    sequence=idx,
                    sample_rate=int(body.get("sample_rate", PCM_SAMPLE_RATE)),
                    channels=PCM_CHANNELS,
                    sample_width_bytes=PCM_SAMPLE_WIDTH_BYTES,
                    pcm_bytes=pcm_bytes,
                    duration_ms=float(body.get("frame_ms", PCM_FRAME_MS)),
                    is_final=(idx == len(raw_chunks) - 1),
                    ttfa_ms=ttfa_ms,
                    encoding=str(body.get("encoding", "pcm16")),
                )
            )
        if not chunks:
            raise UpstreamProviderError(
                "Upstream R02 TTS returned empty audio chunks",
                status_code=502,
                retryable=True,
                provider="r02_tts",
            )
        return chunks

    async def parse_voice_command(
        self,
        endpoint: str,
        *,
        transcript: str,
        language: str | None,
        tenant_id: str,
        correlation_id: str,
        timeout_seconds: float,
    ) -> VoiceCommandIntent:
        safe_url = validate_upstream_url(endpoint)
        session = self._get_session()
        headers = {
            "X-Tenant-Id": tenant_id,
            "X-Correlation-Id": correlation_id,
            "Content-Type": "application/json",
        }
        payload = {"transcript": transcript, "language": language}
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        try:
            async with session.post(safe_url, json=payload, headers=headers, timeout=timeout) as resp:
                if resp.status == 429 or resp.status >= 500:
                    raise UpstreamProviderError(
                        f"Upstream R10 command parser returned HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=True,
                        provider="r10_voice_command",
                    )
                if resp.status >= 400:
                    raise UpstreamProviderError(
                        f"Upstream R10 command parser rejected request with HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=False,
                        provider="r10_voice_command",
                    )
                body = await resp.json()
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise UpstreamProviderError(
                f"Upstream R10 transport failure: {exc}",
                status_code=503,
                retryable=True,
                provider="r10_voice_command",
            ) from exc

        return VoiceCommandIntent(
            action=str(body.get("action", "unknown")),
            language=str(body.get("language", language or "en")),
            confidence=float(body.get("confidence", 0.9)),
            raw_text=transcript,
            extracted_url=body.get("extracted_url"),
            target_id=body.get("target_id"),
            matched_keyword=body.get("matched_keyword"),
            source="upstream_r10",
        )

    async def close(self) -> None:
        if self._session is not None and not self._external_session and not self._session.closed:
            await self._session.close()


# ---------------------------------------------------------------------------
# SQLite Session Store (supervideodownloader_audio_media_sessions_f29)
# ---------------------------------------------------------------------------


class SessionStore:
    """SQLite persistence layer with tenant isolation and UNIQUE(tenant_id, idempotency_key)."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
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
        self._conn.commit()

    def _row_to_record(self, row: sqlite3.Row) -> SessionRecord:
        return SessionRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_id(self, session_id: str, tenant_id: str) -> SessionRecord | None:
        cur = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
            (session_id, tenant_id),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> SessionRecord | None:
        cur = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_session(self, record: SessionRecord) -> SessionRecord:
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
        self._conn.commit()
        return record

    def close(self) -> None:
        self._conn.close()


# ---------------------------------------------------------------------------
# OWN-09 CloudEvent Schema Validator (stdlib-only)
# ---------------------------------------------------------------------------


def validate_cloudevent_against_own09_schema(
    event: Mapping[str, Any],
    schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate a CloudEvent dict against the OWN-09 JSON Schema without third-party deps.

    Returns a list of validation error strings (empty list means valid).
    """
    if schema is None:
        schema_path = (
            Path(__file__).resolve().parents[2]
            / "contracts"
            / "own-09"
            / "com.aether.r13.r02_multilingual_tts_r10_voice_command_mode.v1.schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))

    errors: list[str] = []

    def _matches_type(value: Any, expected: str) -> bool:
        if expected == "object":
            return isinstance(value, Mapping)
        if expected == "array":
            return isinstance(value, list)
        if expected == "string":
            return isinstance(value, str)
        if expected == "boolean":
            return isinstance(value, bool)
        if expected == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if expected == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if expected == "null":
            return value is None
        return True

    def _check_node(value: Any, node_schema: Mapping[str, Any], path: str) -> None:
        expected_type = node_schema.get("type")
        if isinstance(expected_type, str):
            if not _matches_type(value, expected_type):
                errors.append(f"{path}: expected type {expected_type}, got {type(value).__name__}")
                return
        elif isinstance(expected_type, list):
            if not any(_matches_type(value, t) for t in expected_type):
                errors.append(
                    f"{path}: expected one of {expected_type}, got {type(value).__name__}"
                )
                return

        if value is None:
            return

        if "const" in node_schema and value != node_schema["const"]:
            errors.append(f"{path}: expected const {node_schema['const']!r}, got {value!r}")

        if "enum" in node_schema and value not in node_schema["enum"]:
            errors.append(f"{path}: value {value!r} not in enum {node_schema['enum']!r}")

        if isinstance(value, str):
            min_len = node_schema.get("minLength")
            if min_len is not None and len(value) < min_len:
                errors.append(f"{path}: string shorter than minLength {min_len}")
            pattern = node_schema.get("pattern")
            if pattern is not None and not re.match(pattern, value):
                errors.append(f"{path}: string {value!r} does not match pattern {pattern!r}")

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = node_schema.get("minimum")
            if minimum is not None and value < minimum:
                errors.append(f"{path}: value {value} < minimum {minimum}")
            maximum = node_schema.get("maximum")
            if maximum is not None and value > maximum:
                errors.append(f"{path}: value {value} > maximum {maximum}")

        if isinstance(value, Mapping):
            props = node_schema.get("properties", {})
            for req_key in node_schema.get("required", ()):
                if req_key not in value:
                    errors.append(f"{path}.{req_key}: missing required property")
            if node_schema.get("additionalProperties") is False:
                for key in value:
                    if key not in props:
                        errors.append(f"{path}.{key}: unexpected additional property")
            for key, prop_schema in props.items():
                if key in value:
                    _check_node(value[key], prop_schema, f"{path}.{key}")

        if isinstance(value, list) and "items" in node_schema:
            for idx, item in enumerate(value):
                _check_node(item, node_schema["items"], f"{path}[{idx}]")

    _check_node(event, schema, "$")
    return errors


# ---------------------------------------------------------------------------
# Core Thin Adapter: R02MultilingualTtsR10VoiceCommandAdapter
# ---------------------------------------------------------------------------


class R02MultilingualTtsR10VoiceCommandAdapter:
    """Thin adapter unifying R02 Multilingual TTS, Silero-compat VAD, and R10 Voice Commands."""

    def __init__(
        self,
        config: AdapterConfig | None = None,
        *,
        store: SessionStore | None = None,
        vad: SileroCompatibleVAD | None = None,
        tts_synthesizer: DeterministicPcmTtsSynthesizer | None = None,
        command_parser: MultilingualVoiceCommandParser | None = None,
        upstream_client: UpstreamAudioClient | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        rbac: RbacAuthorizer | None = None,
        otel: OtelRingBufferEmitter | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config or AdapterConfig()
        if self.config.r02_tts_endpoint:
            validate_upstream_url(self.config.r02_tts_endpoint)
        if self.config.r10_command_endpoint:
            validate_upstream_url(self.config.r10_command_endpoint)

        self.store = store or SessionStore(self.config.db_path)
        self.vad = vad or SileroCompatibleVAD(self.config.vad)
        self.tts_synthesizer = tts_synthesizer or DeterministicPcmTtsSynthesizer()
        self.command_parser = command_parser or MultilingualVoiceCommandParser()
        self.upstream_client: UpstreamAudioClient = upstream_client or AiohttpUpstreamAudioClient()
        self.circuit_breaker = circuit_breaker or CircuitBreaker(self.config.circuit_breaker)
        self.rbac = rbac or RbacAuthorizer(
            zed_token_ttl_seconds=self.config.zed_token_ttl_seconds,
            enable_zedtoken_cache=self.config.feature_flags.enable_zedtoken_cache,
            fail_closed_writes=self.config.feature_flags.fail_closed_writes,
        )
        self.otel = otel or OtelRingBufferEmitter(
            capacity=self.config.otel_ring_buffer_size,
            enabled=self.config.feature_flags.enable_otel_tracing,
        )
        self._sleep = sleep_fn or asyncio.sleep
        self._rng = rng or random.Random(42)

    async def close(self) -> None:
        """Close SQLite connection and upstream HTTP session cleanly."""
        await self.upstream_client.close()
        self.store.close()

    async def _call_with_resilience(
        self,
        operation_name: str,
        coro_factory: Callable[[], Awaitable[Any]],
        *,
        correlation_id: str,
    ) -> Any:
        """Execute an upstream call guarded by circuit breaker + 3 jittered retries on 429/5xx."""
        if not self.circuit_breaker.allow_request():
            raise CircuitOpenError()

        retry_cfg = self.config.retry
        last_exc: UpstreamProviderError | None = None

        for attempt in range(retry_cfg.max_retries + 1):
            try:
                with self.otel.start_span(
                    f"r13_f29.upstream.{operation_name}",
                    trace_id=correlation_id,
                    attributes={"attempt": attempt + 1},
                ):
                    result = await coro_factory()
                self.circuit_breaker.record_success()
                return result
            except SSRFValidationError:
                raise
            except UpstreamProviderError as exc:
                last_exc = exc
                self.circuit_breaker.record_failure()
                should_retry = (
                    exc.retryable
                    and (exc.status_code == 429 or exc.status_code >= 500)
                    and attempt < retry_cfg.max_retries
                    and self.circuit_breaker.allow_request()
                )
                if not should_retry:
                    break
                base_ms = min(retry_cfg.max_delay_ms, retry_cfg.base_delay_ms * (2**attempt))
                jitter = base_ms * retry_cfg.jitter_ratio * self._rng.uniform(-1.0, 1.0)
                delay_sec = max(0.0, (base_ms + jitter) / 1000.0)
                await self._sleep(delay_sec)

        assert last_exc is not None
        raise last_exc

    async def execute_tts(
        self,
        *,
        text: str,
        language: str,
        voice_id: str,
        encoding: str,
        tenant_id: str,
        correlation_id: str,
        upstream_url_override: str | None = None,
    ) -> tuple[list[AudioChunk], str, ProviderErrorEnvelope | None]:
        """Run R02 TTS with resilient upstream call and <500ms deterministic PCM16 fallback."""
        endpoint = upstream_url_override or self.config.r02_tts_endpoint
        if endpoint is not None:
            validate_upstream_url(endpoint)

        if self.config.feature_flags.enable_upstream_r02_r10 and endpoint:
            try:
                chunks = await self._call_with_resilience(
                    "r02_tts",
                    lambda: self.upstream_client.synthesize_tts(
                        endpoint,
                        text=text,
                        language=language,
                        voice_id=voice_id,
                        tenant_id=tenant_id,
                        correlation_id=correlation_id,
                        timeout_seconds=self.config.upstream_timeout_seconds,
                    ),
                    correlation_id=correlation_id,
                )
                return chunks, "r02_upstream", None
            except UpstreamProviderError as exc:
                fallback_enabled = self.config.feature_flags.enable_local_pcm_fallback
                envelope = ProviderErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=fallback_enabled,
                    correlation_id=correlation_id,
                    details={
                        "provider": exc.provider,
                        "status_code": exc.status_code,
                        "circuit_state": str(self.circuit_breaker.state),
                        "reason": str(exc),
                    },
                )
                if not fallback_enabled:
                    return [], "none", envelope
                chunks = await self.tts_synthesizer.synthesize_all(
                    text,
                    language=language,
                    voice_id=voice_id,
                    encoding=encoding,
                )
                return chunks, "local_pcm16_fallback", envelope

        chunks = await self.tts_synthesizer.synthesize_all(
            text,
            language=language,
            voice_id=voice_id,
            encoding=encoding,
        )
        return chunks, "local_pcm16_synthesizer", None

    async def execute_voice_command(
        self,
        *,
        transcript: str,
        language: str | None,
        tenant_id: str,
        correlation_id: str,
        upstream_url_override: str | None = None,
    ) -> tuple[VoiceCommandIntent | None, ProviderErrorEnvelope | None]:
        """Run R10 multilingual voice command parsing with local rule-based fallback."""
        endpoint = upstream_url_override or self.config.r10_command_endpoint
        if endpoint is not None:
            validate_upstream_url(endpoint)

        if self.config.feature_flags.enable_upstream_r02_r10 and endpoint:
            try:
                intent = await self._call_with_resilience(
                    "r10_voice_command",
                    lambda: self.upstream_client.parse_voice_command(
                        endpoint,
                        transcript=transcript,
                        language=language,
                        tenant_id=tenant_id,
                        correlation_id=correlation_id,
                        timeout_seconds=self.config.upstream_timeout_seconds,
                    ),
                    correlation_id=correlation_id,
                )
                return intent, None
            except UpstreamProviderError as exc:
                fallback_enabled = self.config.feature_flags.enable_local_pcm_fallback
                envelope = ProviderErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=fallback_enabled,
                    correlation_id=correlation_id,
                    details={
                        "provider": exc.provider,
                        "status_code": exc.status_code,
                        "circuit_state": str(self.circuit_breaker.state),
                        "reason": str(exc),
                    },
                )
                if not fallback_enabled:
                    return None, envelope
                fallback_intent = self.command_parser.parse(
                    transcript,
                    language=language,
                    source="local_rule_fallback",
                )
                return fallback_intent, envelope

        intent = self.command_parser.parse(
            transcript,
            language=language,
            source="local_rule_fallback",
        )
        return intent, None

    def _build_cloudevent(
        self,
        *,
        session_id: str,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str,
        mode: str,
        language: str,
        status: str,
        ttfa_ms: float,
        degraded_fallback_used: bool,
        audit_checksum: str,
        tts_summary: dict[str, Any] | None,
        vad_result: dict[str, Any] | None,
        voice_command: dict[str, Any] | None,
        error_envelope: ProviderErrorEnvelope | None,
    ) -> dict[str, Any]:
        return {
            "specversion": "1.0",
            "type": CLOUDEVENT_TYPE,
            "source": API_BASE_PATH,
            "id": f"evt-{uuid.uuid4().hex}",
            "time": datetime.now(UTC).isoformat(),
            "datacontenttype": "application/json",
            "subject": session_id,
            "tenantid": tenant_id,
            "correlationid": correlation_id,
            "contract": CONTRACT_ID,
            "owner": OWNER,
            "ownership_domain": OWNERSHIP_DOMAIN,
            "feature_id": FEATURE_ID,
            "data": {
                "session_id": session_id,
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "mode": mode,
                "language": language,
                "status": status,
                "ttfa_ms": round(ttfa_ms, 3),
                "degraded_fallback_used": degraded_fallback_used,
                "audit_checksum": audit_checksum,
                "tts_summary": tts_summary,
                "vad_result": vad_result,
                "voice_command": voice_command,
                "error": error_envelope.to_dict() if error_envelope is not None else None,
            },
        }

    async def handle_session_request(
        self,
        *,
        principal: RbacPrincipal | None,
        tenant_id: str,
        idempotency_key: str,
        correlation_id: str,
        body: Mapping[str, Any],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Process a unified session POST with RBAC, idempotency (201/200/409), and persistence."""
        self.rbac.authorize_write(principal, tenant_id)

        mode = str(body.get("mode", "hybrid"))
        if mode not in SUPPORTED_MODES:
            raise ValueError(f"Unsupported mode: {mode}")

        raw_lang = body.get("language", "en")
        language = str(raw_lang) if raw_lang else "en"
        if language != "auto" and language not in SUPPORTED_LANGUAGES:
            raise ValueError(f"Unsupported language: {language}")

        r02_override = body.get("r02_endpoint")
        if r02_override is not None:
            validate_upstream_url(str(r02_override))
        r10_override = body.get("r10_endpoint")
        if r10_override is not None:
            validate_upstream_url(str(r10_override))

        request_fingerprint = compute_canonical_sha256(
            {
                "tenant_id": tenant_id,
                "mode": mode,
                "language": language,
                "text": body.get("text"),
                "transcript": body.get("transcript"),
                "voice_id": body.get("voice_id", "r02-default"),
                "encoding": body.get("encoding", "pcm16"),
                "audio_pcm16_b64": body.get("audio_pcm16_b64"),
            }
        )

        existing = self.store.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            stored = json.loads(existing.payload_json)
            if stored.get("request_fingerprint") != request_fingerprint:
                raise IdempotencyConflictError(
                    f"Idempotency-Key {idempotency_key!r} already used with different parameters"
                )
            return 200, stored["cloudevent"], {"X-Idempotent-Replay": "true"}

        with self.otel.start_span(
            "r13_f29.session.execute",
            trace_id=correlation_id,
            attributes={"tenant_id": tenant_id, "mode": mode, "language": language},
        ):
            start_perf = time.perf_counter()
            session_id = f"ses-{uuid.uuid4().hex[:16]}"
            vad_dict: dict[str, Any] | None = None
            tts_summary: dict[str, Any] | None = None
            cmd_dict: dict[str, Any] | None = None
            error_env: ProviderErrorEnvelope | None = None
            ttfa_ms = 0.0
            resolved_lang = "en" if language == "auto" else language

            if mode in ("vad_endpoint", "hybrid") and body.get("audio_pcm16_b64"):
                pcm_bytes = base64.b64decode(str(body["audio_pcm16_b64"]))
                vad_res = self.vad.endpoint_pcm16(pcm_bytes)
                vad_dict = vad_res.to_contract_dict()

            if mode in ("voice_command", "hybrid") and body.get("transcript"):
                intent, cmd_err = await self.execute_voice_command(
                    transcript=str(body["transcript"]),
                    language=None if language == "auto" else language,
                    tenant_id=tenant_id,
                    correlation_id=correlation_id,
                    upstream_url_override=str(r10_override) if r10_override else None,
                )
                if cmd_err is not None:
                    error_env = cmd_err
                if intent is not None:
                    resolved_lang = intent.language
                    cmd_dict = intent.to_contract_dict()

            if mode in ("tts", "hybrid") and body.get("text"):
                encoding = str(body.get("encoding", "pcm16"))
                voice_id = str(body.get("voice_id", "r02-default"))
                chunks, provider, tts_err = await self.execute_tts(
                    text=str(body["text"]),
                    language=resolved_lang,
                    voice_id=voice_id,
                    encoding=encoding,
                    tenant_id=tenant_id,
                    correlation_id=correlation_id,
                    upstream_url_override=str(r02_override) if r02_override else None,
                )
                if tts_err is not None:
                    error_env = tts_err
                if chunks:
                    ttfa_ms = chunks[0].ttfa_ms
                    total_bytes = sum(len(c.pcm_bytes) for c in chunks)
                    total_dur = sum(c.duration_ms for c in chunks)
                    tts_summary = {
                        "sample_rate": chunks[0].sample_rate,
                        "encoding": chunks[0].encoding,
                        "chunk_count": len(chunks),
                        "total_bytes": total_bytes,
                        "total_duration_ms": round(total_dur, 3),
                        "ttfa_ms": round(ttfa_ms, 3),
                        "provider": provider,
                        "chunks_b64": [
                            base64.b64encode(c.pcm_bytes).decode("ascii") for c in chunks
                        ],
                    }

            if ttfa_ms == 0.0:
                ttfa_ms = (time.perf_counter() - start_perf) * 1000.0

            degraded = bool(error_env and error_env.degraded_fallback_used)
            if error_env is not None and not degraded:
                status = "failed"
                http_status = 503
            elif degraded:
                status = "degraded_completed"
                http_status = 201
            else:
                status = "completed"
                http_status = 201

            audit_checksum = compute_canonical_sha256(
                {
                    "session_id": session_id,
                    "tenant_id": tenant_id,
                    "idempotency_key": idempotency_key,
                    "mode": mode,
                    "language": resolved_lang,
                    "status": status,
                    "degraded_fallback_used": degraded,
                }
            )

            cloudevent = self._build_cloudevent(
                session_id=session_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
                mode=mode,
                language=resolved_lang,
                status=status,
                ttfa_ms=ttfa_ms,
                degraded_fallback_used=degraded,
                audit_checksum=audit_checksum,
                tts_summary=tts_summary,
                vad_result=vad_dict,
                voice_command=cmd_dict,
                error_envelope=error_env,
            )

            if http_status == 201:
                now_iso = datetime.now(UTC).isoformat()
                record_payload = json.dumps(
                    {
                        "request_fingerprint": request_fingerprint,
                        "cloudevent": cloudevent,
                    },
                    sort_keys=True,
                )
                self.store.insert_session(
                    SessionRecord(
                        id=session_id,
                        tenant_id=tenant_id,
                        idempotency_key=idempotency_key,
                        status=status,
                        payload_json=record_payload,
                        audit_checksum=audit_checksum,
                        created_at=now_iso,
                        updated_at=now_iso,
                    )
                )

            return http_status, cloudevent, {"X-Idempotent-Replay": "false"}

    def get_session(
        self,
        *,
        principal: RbacPrincipal | None,
        tenant_id: str,
        session_id: str,
    ) -> dict[str, Any] | None:
        """Fetch a persisted session with RBAC read check and strict tenant isolation."""
        self.rbac.authorize_read(principal, tenant_id)
        record = self.store.get_by_id(session_id, tenant_id)
        if record is None:
            return None
        stored = json.loads(record.payload_json)
        return dict(stored["cloudevent"])


# ---------------------------------------------------------------------------
# aiohttp Web Layer (AppKey + REST + SSE Streaming)
# ---------------------------------------------------------------------------

ADAPTER_APP_KEY: web.AppKey[R02MultilingualTtsR10VoiceCommandAdapter] = web.AppKey(
    "r13_f29_adapter",
    R02MultilingualTtsR10VoiceCommandAdapter,
)


def _extract_principal(request: web.Request) -> RbacPrincipal | None:
    subject = request.headers.get("X-Subject", "").strip()
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not subject or not tenant_id:
        return None
    roles = frozenset(
        r.strip() for r in request.headers.get("X-Roles", "").split(",") if r.strip()
    )
    permissions = frozenset(
        p.strip() for p in request.headers.get("X-Permissions", "").split(",") if p.strip()
    )
    zed_token = request.headers.get("X-Zed-Token", "").strip() or None
    return RbacPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        permissions=permissions,
        zed_token=zed_token,
    )


def _correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-Id", "").strip() or f"corr-{uuid.uuid4().hex[:12]}"


async def _handle_post_session(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    corr_id = _correlation_id(request)
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not tenant_id:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing X-Tenant-Id header"},
            status=400,
        )
    if not idempotency_key:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing Idempotency-Key header"},
            status=400,
        )

    try:
        body = await request.json()
    except Exception:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Invalid JSON body"},
            status=400,
        )
    if not isinstance(body, Mapping):
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "JSON body must be an object"},
            status=400,
        )

    principal = _extract_principal(request)
    try:
        status_code, payload, extra_headers = await adapter.handle_session_request(
            principal=principal,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            correlation_id=corr_id,
            body=body,
        )
    except RbacError as exc:
        return web.json_response({"code": exc.code, "message": str(exc)}, status=exc.status)
    except IdempotencyConflictError as exc:
        return web.json_response(
            {"code": "OWN09_IDEMPOTENCY_CONFLICT", "message": str(exc)},
            status=409,
        )
    except SSRFValidationError as exc:
        return web.json_response(
            {"code": "OWN09_SSRF_BLOCKED", "message": str(exc)},
            status=400,
        )
    except ValueError as exc:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": str(exc)},
            status=400,
        )

    return web.json_response(payload, status=status_code, headers=extra_headers)


async def _handle_get_session(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing X-Tenant-Id header"},
            status=400,
        )
    session_id = request.match_info["session_id"]
    principal = _extract_principal(request)
    try:
        session = adapter.get_session(
            principal=principal,
            tenant_id=tenant_id,
            session_id=session_id,
        )
    except RbacError as exc:
        return web.json_response({"code": exc.code, "message": str(exc)}, status=exc.status)

    if session is None:
        return web.json_response(
            {"code": "OWN09_NOT_FOUND", "message": "Session not found"},
            status=404,
        )
    return web.json_response(session, status=200)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    corr_id = _correlation_id(request)
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing X-Tenant-Id header"},
            status=400,
        )

    principal = _extract_principal(request)
    try:
        adapter.rbac.authorize_write(principal, tenant_id)
    except RbacError as exc:
        return web.json_response({"code": exc.code, "message": str(exc)}, status=exc.status)

    if not adapter.config.feature_flags.enable_sse_streaming:
        return web.json_response(
            {"code": "OWN09_FEATURE_DISABLED", "message": "SSE streaming disabled"},
            status=503,
        )

    try:
        body = await request.json()
    except Exception:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Invalid JSON body"},
            status=400,
        )

    text = str(body.get("text", "")).strip()
    transcript = str(body.get("transcript", "")).strip()
    language = str(body.get("language", "en"))
    voice_id = str(body.get("voice_id", "r02-default"))
    encoding = str(body.get("encoding", "pcm16"))
    if language != "auto" and language not in SUPPORTED_LANGUAGES:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": f"Unsupported language: {language}"},
            status=400,
        )

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": corr_id,
        },
    )
    await response.prepare(request)

    async def _send_sse(event_name: str, data: Mapping[str, Any]) -> None:
        encoded = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        await response.write(encoded.encode("utf-8"))

    with adapter.otel.start_span(
        "r13_f29.sse.stream",
        trace_id=corr_id,
        attributes={"tenant_id": tenant_id, "language": language},
    ):
        await _send_sse("progress", {"stage": "started", "correlation_id": corr_id})

        resolved_lang = "en" if language == "auto" else language
        if transcript:
            intent = adapter.command_parser.parse(
                transcript,
                language=None if language == "auto" else language,
            )
            resolved_lang = intent.language
            await _send_sse("command_intent", intent.to_contract_dict())

        chunk_count = 0
        first_ttfa = 0.0
        if text:
            async for chunk in adapter.tts_synthesizer.stream_chunks(
                text,
                language=resolved_lang,
                voice_id=voice_id,
                encoding=encoding,
            ):
                if chunk_count == 0:
                    first_ttfa = chunk.ttfa_ms
                chunk_count += 1
                await _send_sse("audio_chunk", chunk.to_wire_dict())

        await _send_sse(
            "progress",
            {
                "stage": "completed",
                "chunk_count": chunk_count,
                "ttfa_ms": round(first_ttfa, 3),
                "correlation_id": corr_id,
            },
        )
        await _send_sse("done", {"status": "completed", "correlation_id": corr_id})

    await response.write_eof()
    return response


async def _handle_vad_endpoint(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing X-Tenant-Id header"},
            status=400,
        )
    principal = _extract_principal(request)
    try:
        adapter.rbac.authorize_read(principal, tenant_id)
    except RbacError as exc:
        return web.json_response({"code": exc.code, "message": str(exc)}, status=exc.status)

    try:
        body = await request.json()
        pcm_bytes = base64.b64decode(str(body.get("audio_pcm16_b64", "")))
    except Exception:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Invalid VAD request payload"},
            status=400,
        )

    result = adapter.vad.endpoint_pcm16(pcm_bytes)
    return web.json_response(result.to_contract_dict(), status=200)


async def _handle_command_parse(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    corr_id = _correlation_id(request)
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing X-Tenant-Id header"},
            status=400,
        )
    principal = _extract_principal(request)
    try:
        adapter.rbac.authorize_read(principal, tenant_id)
    except RbacError as exc:
        return web.json_response({"code": exc.code, "message": str(exc)}, status=exc.status)

    try:
        body = await request.json()
    except Exception:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Invalid JSON body"},
            status=400,
        )

    transcript = str(body.get("transcript", "")).strip()
    language = body.get("language")
    intent, err = await adapter.execute_voice_command(
        transcript=transcript,
        language=str(language) if language else None,
        tenant_id=tenant_id,
        correlation_id=corr_id,
    )
    if intent is None and err is not None:
        return web.json_response({"error": err.to_dict()}, status=503)
    assert intent is not None
    payload: dict[str, Any] = {"voice_command": intent.to_contract_dict()}
    if err is not None:
        payload["error"] = err.to_dict()
    return web.json_response(payload, status=200)


async def _handle_get_telemetry_spans(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    if not tenant_id:
        return web.json_response(
            {"code": "OWN09_BAD_REQUEST", "message": "Missing X-Tenant-Id header"},
            status=400,
        )
    principal = _extract_principal(request)
    try:
        adapter.rbac.authorize_read(principal, tenant_id)
    except RbacError as exc:
        return web.json_response({"code": exc.code, "message": str(exc)}, status=exc.status)

    return web.json_response(
        {
            "capacity": adapter.otel.capacity,
            "count": adapter.otel.count,
            "spans": adapter.otel.snapshot(),
        },
        status=200,
    )


def register_voice_routes(
    app: web.Application,
    adapter: R02MultilingualTtsR10VoiceCommandAdapter,
) -> None:
    """Register R13-F29 REST and SSE routes on an aiohttp Application using web.AppKey."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(API_BASE_PATH, _handle_post_session)
    app.router.add_post(f"{API_BASE_PATH}/stream", _handle_sse_stream)
    app.router.add_post(f"{API_BASE_PATH}/vad", _handle_vad_endpoint)
    app.router.add_post(f"{API_BASE_PATH}/commands/parse", _handle_command_parse)
    app.router.add_get(f"{API_BASE_PATH}/telemetry/spans", _handle_get_telemetry_spans)
    app.router.add_get(f"{API_BASE_PATH}/{{session_id}}", _handle_get_session)


def create_voice_web_app(
    adapter: R02MultilingualTtsR10VoiceCommandAdapter | None = None,
) -> web.Application:
    """Create a standalone aiohttp Application wired with R13-F29 routes and cleanup hooks."""
    app = web.Application()
    instance = adapter or R02MultilingualTtsR10VoiceCommandAdapter()
    register_voice_routes(app, instance)

    async def _on_cleanup(target_app: web.Application) -> None:
        await target_app[ADAPTER_APP_KEY].close()

    app.on_cleanup.append(_on_cleanup)
    return app
