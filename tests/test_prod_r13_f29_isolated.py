"""F29 local voice planning and durable receipt regressions."""

from pathlib import Path

import pytest

from core.prod_batch14.f29_r02_tts_voice_mode import MultilingualTtsVoiceService
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def state(tmp_path: Path):
    db = Batch14SqliteDatabase(tmp_path / "voice.db", signing_secret="s" * 32)
    return db, MultilingualTtsVoiceService(db)


def create(svc, **kwargs):
    return svc.create_session(
        **(
            {
                "tenant_id": "tenant-a",
                "actor_id": "alice",
                "locale": "en-US",
                "voice_id": "builtin",
                "text_to_synthesize": "A local fixture.",
                "idempotency_key": "create-1",
            }
            | kwargs
        )
    )


def test_atomic_creation(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_sessions("tenant-a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, session = create(svc)
    assert create(svc)[1] == session
    assert len(svc.list_sessions("tenant-a")) == 1


def test_actor_bound_replay_and_deleted_session(state):
    _, svc = state
    _, session = create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="bob")
    svc.delete_session(
        tenant_id="tenant-a",
        actor_id="alice",
        session_id=session["session_id"],
        expected_version=1,
    )
    with pytest.raises(ResourceNotFoundError):
        create(svc)


def test_no_fake_audio_or_automatic_command(state):
    _, svc = state
    _, session = create(svc)
    assert session["audio_sha256"] is None
    assert session["audio_generated"] is False
    assert "streaming_frames" not in session
    command = svc.record_voice_command(
        tenant_id="tenant-a",
        actor_id="alice",
        session_id=session["session_id"],
        transcript="do not cancel",
        vad_speech_ms=100,
        expected_version=1,
    )
    assert command["parsed_intent"] == "unknown"
    assert command["executed"] is False
    assert command["confidence"] == 0
    assert len(svc.get_session("tenant-a", session["session_id"])["commands"]) == 1


def test_foreign_and_other_actor_cannot_mutate(state):
    _, svc = state
    _, session = create(svc)
    for tenant, actor in [("tenant-b", "alice"), ("tenant-a", "bob")]:
        with pytest.raises(ResourceNotFoundError):
            svc.record_voice_command(
                tenant_id=tenant,
                actor_id=actor,
                session_id=session["session_id"],
                transcript="status",
                vad_speech_ms=100,
                expected_version=1,
            )


def test_command_atomicity(state, monkeypatch):
    db, svc = state
    _, session = create(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.record_voice_command(
            tenant_id="tenant-a",
            actor_id="alice",
            session_id=session["session_id"],
            transcript="status",
            vad_speech_ms=100,
            expected_version=1,
        )
    result = svc.get_session("tenant-a", session["session_id"])
    assert result["version"] == 1 and result["commands"] == []


@pytest.mark.parametrize(
    "data",
    [
        {"sample_rate_hz": 24000.0},
        {"vad_threshold": True},
        {"text_to_synthesize": "x" * 4097},
        {"locale": ""},
    ],
)
def test_invalid_request(state, data):
    _, svc = state
    with pytest.raises(DomainValidationError):
        create(svc, **data)


def test_unavailable_voice_and_invalid_text():
    from core.prod_batch14.f29_local_tts import LocalVoiceUnavailable, local_preview

    with pytest.raises(LocalVoiceUnavailable):
        local_preview("Hello.", executable="/nonexistent/fixture-ffmpeg")
    for text in ("", "x" * 161, "こんにちは", "   "):
        with pytest.raises(DomainValidationError):
            local_preview(text)


def test_delete_atomic_and_plan_not_audio(state, monkeypatch):
    db, svc = state
    _, session = create(svc)
    with db.use_connection() as conn:
        row = conn.execute(
            "SELECT audio_sha256 FROM supervideodownloader_audio_media_sessions_f29"
        ).fetchone()
        assert row["audio_sha256"] == ""
        receipt = conn.execute(
            "SELECT response_json FROM svd_batch14_idempotency"
        ).fetchone()
        assert "A local fixture." not in receipt["response_json"]

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_session(
            tenant_id="tenant-a",
            actor_id="alice",
            session_id=session["session_id"],
            expected_version=1,
        )
    assert svc.get_session("tenant-a", session["session_id"])["version"] == 1
