"""Isolated 1-feature-per-PR regression tests for R13-F29."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f29_r02_tts_voice_mode import MultilingualTtsVoiceService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f29_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f29.db", signing_secret="s" * 32)
    svc = MultilingualTtsVoiceService(db)
    assert svc is not None
    assert svc.list_sessions("tenant-alpha") == []
    assert svc.list_sessions("tenant-beta") == []
