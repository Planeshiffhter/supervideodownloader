"""Isolated 1-feature-per-PR regression tests for R13-F57."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch4.f57_queue_hud import UnifiedQueueHudService
from core.prod_batch4.repositories import Batch4SqliteDatabase


def test_r13_f57_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch4SqliteDatabase(
        tmp_path / "r13_f57.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    svc = UnifiedQueueHudService(db)
    assert svc is not None
    assert svc.list_huds("tenant-alpha") == []
    assert svc.list_huds("tenant-beta") == []
