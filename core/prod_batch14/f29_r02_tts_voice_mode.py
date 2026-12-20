"""R13-F29: R02 Multilingual TTS & R10 Voice Command Mode."""

from __future__ import annotations

import re
import secrets
from typing import Any

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

ALLOWED_CODECS: frozenset[str] = frozenset({"opus", "pcm16", "wav"})
ALLOWED_SAMPLE_RATES: frozenset[int] = frozenset({16000, 24000, 48000})
DEFAULT_CHUNK_CHARS = 64

_INTENT_RULES: tuple[tuple[str, float, tuple[str, ...]], ...] = (
    ("pause", 0.96, ("pause", "hold", "stop")),
    ("resume", 0.96, ("resume", "play", "continue")),
    ("cancel", 0.95, ("cancel", "abort", "discard")),
    ("download", 0.94, ("download", "save", "export")),
    ("status", 0.92, ("status", "progress", "check")),
)


def _chunk_text_to_frames(
    text: str, *, max_chars: int = DEFAULT_CHUNK_CHARS
) -> list[str]:
    """Split text into deterministic streaming TTS frames."""
    words = text.split()
    if not words:
        return []
    frames: list[str] = []
    current: list[str] = []
    current_len = 0
    for word in words:
        if len(word) > max_chars:
            if current:
                frames.append(" ".join(current))
                current = []
                current_len = 0
            for start in range(0, len(word), max_chars):
                frames.append(word[start : start + max_chars])
            continue
        projected = current_len + (1 if current else 0) + len(word)
        if projected > max_chars and current:
            frames.append(" ".join(current))
            current = [word]
            current_len = len(word)
        else:
            current.append(word)
            current_len = projected
    if current:
        frames.append(" ".join(current))
    return frames


def _parse_voice_intent(transcript: str) -> tuple[str, float]:
    """Deterministically parse a voice command intent and confidence score."""
    tokens = set(re.findall(r"[a-z]+", transcript.lower()))
    for intent, confidence, keywords in _INTENT_RULES:
        if tokens.intersection(keywords):
            return intent, confidence
    return "unknown", 0.35


class MultilingualTtsVoiceService:
    """Service layer for R13-F29: Multilingual TTS sessions & voice command mode."""

    FEATURE_CODE = "R13-F29"
    CLOUDEVENT_TYPE = "com.aether.r13.r02_multilingual_tts_r10_voice_command_mode.v1"

    def __init__(self, db: Batch14SqliteDatabase) -> None:
        self._db = db

    def list_sessions(self, tenant_id: str) -> list[dict[str, Any]]:
        self._db.enforce_guards(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_audio_media_sessions_f29
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_session(self, tenant_id: str, session_id: str) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_audio_media_sessions_f29
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Audio session '{session_id}' not found for tenant '{tenant_id}'."
                )
            cmd_rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_voice_commands_f29
                WHERE tenant_id = ? AND session_id = ?
                ORDER BY created_at ASC, rowid ASC
                """,
                (tenant_id, session_id),
            ).fetchall()
        session = dict(row)
        session["commands"] = [dict(cmd) for cmd in cmd_rows]
        return session

    def create_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        locale: str,
        voice_id: str,
        text_to_synthesize: str,
        codec: str = "opus",
        sample_rate_hz: int = 24000,
        vad_threshold: float = 0.5,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.enforce_guards(tenant_id)

        clean_locale = locale.strip()
        clean_voice_id = voice_id.strip()
        clean_text = text_to_synthesize.strip()
        clean_codec = codec.strip().lower()

        if not clean_locale:
            raise DomainValidationError("locale must not be empty.")
        if not clean_voice_id:
            raise DomainValidationError("voice_id must not be empty.")
        if not clean_text:
            raise DomainValidationError("text_to_synthesize must not be empty.")
        if clean_codec not in ALLOWED_CODECS:
            raise DomainValidationError(
                f"codec must be one of {sorted(ALLOWED_CODECS)}."
            )
        if sample_rate_hz not in ALLOWED_SAMPLE_RATES:
            raise DomainValidationError(
                f"sample_rate_hz must be one of {sorted(ALLOWED_SAMPLE_RATES)}."
            )
        threshold = float(vad_threshold)
        if not (0.0 < threshold < 1.0):
            raise DomainValidationError(
                "vad_threshold must be strictly between 0.0 and 1.0."
            )

        request_payload = {
            "locale": clean_locale,
            "voice_id": clean_voice_id,
            "text_to_synthesize": clean_text,
            "codec": clean_codec,
            "sample_rate_hz": sample_rate_hz,
            "vad_threshold": threshold,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=self.FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        frames = _chunk_text_to_frames(clean_text)
        chunk_count = len(frames)
        audio_sha256 = sha256_hex(
            canonical_json(
                {
                    "locale": clean_locale,
                    "voice_id": clean_voice_id,
                    "codec": clean_codec,
                    "sample_rate_hz": sample_rate_hz,
                    "frames": frames,
                }
            ).encode("utf-8")
        )

        session_id = f"aud_{secrets.token_hex(8)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_audio_media_sessions_f29 (
                    session_id, tenant_id, actor_id, locale, voice_id, codec,
                    sample_rate_hz, vad_threshold, chunk_count, audio_sha256,
                    status, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    session_id,
                    tenant_id,
                    actor_id,
                    clean_locale,
                    clean_voice_id,
                    clean_codec,
                    sample_rate_hz,
                    threshold,
                    chunk_count,
                    audio_sha256,
                    now,
                    now,
                ),
            )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="create_session",
            resource_id=session_id,
            units=float(chunk_count),
            unit_type="tts_chunk",
            metadata={
                "locale": clean_locale,
                "voice_id": clean_voice_id,
                "codec": clean_codec,
                "sample_rate_hz": sample_rate_hz,
                "audio_sha256": audio_sha256,
            },
        )
        event = self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"session/{session_id}",
            data={
                "action": "session_created",
                "session_id": session_id,
                "locale": clean_locale,
                "voice_id": clean_voice_id,
                "codec": clean_codec,
                "sample_rate_hz": sample_rate_hz,
                "vad_threshold": threshold,
                "chunk_count": chunk_count,
                "audio_sha256": audio_sha256,
                "version": 1,
            },
        )

        response: dict[str, Any] = {
            "session_id": session_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "locale": clean_locale,
            "voice_id": clean_voice_id,
            "codec": clean_codec,
            "sample_rate_hz": sample_rate_hz,
            "vad_threshold": threshold,
            "chunk_count": chunk_count,
            "streaming_frames": frames,
            "audio_sha256": audio_sha256,
            "status": "active",
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "cloudevent_id": event["id"],
        }
        self._db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=self.FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=response,
        )
        return 201, response

    def record_voice_command(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        transcript: str,
        vad_speech_ms: int,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)

        clean_transcript = transcript.strip()
        if not clean_transcript:
            raise DomainValidationError("transcript must not be empty.")
        if vad_speech_ms < 0:
            raise DomainValidationError("vad_speech_ms must be >= 0.")

        parsed_intent, confidence = _parse_voice_intent(clean_transcript)
        command_id = f"cmd_{secrets.token_hex(8)}"
        now = utc_now_iso()

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_audio_media_sessions_f29
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Audio session '{session_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on audio session '{session_id}': "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_audio_media_sessions_f29
                SET version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND session_id = ? AND version = ?
                """,
                (now, tenant_id, session_id, expected_version),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_audio_media_sessions_f29
                    WHERE tenant_id = ? AND session_id = ?
                    """,
                    (tenant_id, session_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version conflict on audio session '{session_id}'.",
                    current_version=int(refreshed["version"]) if refreshed else -1,
                )

            conn.execute(
                """
                INSERT INTO supervideodownloader_voice_commands_f29 (
                    command_id, session_id, tenant_id, actor_id, transcript,
                    parsed_intent, confidence, vad_speech_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    command_id,
                    session_id,
                    tenant_id,
                    actor_id,
                    clean_transcript,
                    parsed_intent,
                    confidence,
                    vad_speech_ms,
                    now,
                ),
            )

        new_version = expected_version + 1
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="record_voice_command",
            resource_id=command_id,
            units=1.0,
            unit_type="voice_command",
            metadata={
                "session_id": session_id,
                "parsed_intent": parsed_intent,
                "confidence": confidence,
                "vad_speech_ms": vad_speech_ms,
            },
        )
        event = self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"session/{session_id}/command/{command_id}",
            data={
                "action": "voice_command_recorded",
                "command_id": command_id,
                "session_id": session_id,
                "parsed_intent": parsed_intent,
                "confidence": confidence,
                "vad_speech_ms": vad_speech_ms,
                "session_version": new_version,
            },
        )

        return {
            "command_id": command_id,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "transcript": clean_transcript,
            "parsed_intent": parsed_intent,
            "confidence": confidence,
            "vad_speech_ms": vad_speech_ms,
            "session_version": new_version,
            "created_at": now,
            "cloudevent_id": event["id"],
        }

    def delete_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_audio_media_sessions_f29
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Audio session '{session_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on audio session '{session_id}': "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_audio_media_sessions_f29
                WHERE tenant_id = ? AND session_id = ? AND version = ?
                """,
                (tenant_id, session_id, expected_version),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_audio_media_sessions_f29
                    WHERE tenant_id = ? AND session_id = ?
                    """,
                    (tenant_id, session_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version conflict on audio session '{session_id}'.",
                    current_version=int(refreshed["version"]) if refreshed else -1,
                )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="delete_session",
            resource_id=session_id,
            units=1.0,
            unit_type="session",
            metadata={"deleted_version": expected_version},
        )
        event = self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"session/{session_id}",
            data={
                "action": "session_deleted",
                "session_id": session_id,
                "deleted_version": expected_version,
            },
        )

        return {
            "deleted": True,
            "session_id": session_id,
            "version": expected_version,
            "cloudevent_id": event["id"],
        }
