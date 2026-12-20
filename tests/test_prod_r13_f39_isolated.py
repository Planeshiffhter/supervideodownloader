"""Isolated 1-feature-per-PR regression tests for R13-F39."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch16.f39_standalone_desktop_app import StandaloneDesktopAppService
from core.prod_batch16.repositories import Batch16SqliteDatabase


def test_r13_f39_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch16SqliteDatabase(tmp_path / "r13_f39.db", signing_secret="s" * 32)
    svc = StandaloneDesktopAppService(db)
    assert svc is not None
    assert svc.list_builds("tenant-alpha") == []
    assert svc.list_builds("tenant-beta") == []
