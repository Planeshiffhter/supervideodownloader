"""Isolated 1-feature-per-PR regression tests for R13-F71."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch7.f71_smart_archive import SmartArchiveService
from core.prod_batch7.repositories import Batch7SqliteDatabase


def test_r13_f71_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch7SqliteDatabase(
        tmp_path / "r13_f71.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = SmartArchiveService(db)
    assert svc is not None
