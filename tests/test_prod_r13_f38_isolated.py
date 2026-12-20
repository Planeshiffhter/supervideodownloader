"""Isolated 1-feature-per-PR regression tests for R13-F38."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch16.f38_standalone_web_app import StandaloneWebAppService
from core.prod_batch16.repositories import Batch16SqliteDatabase


def test_r13_f38_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch16SqliteDatabase(tmp_path / "r13_f38.db", signing_secret="s" * 32)
    svc = StandaloneWebAppService(db)
    assert svc is not None
    assert svc.list_profiles("tenant-alpha") == []
    assert svc.list_profiles("tenant-beta") == []
