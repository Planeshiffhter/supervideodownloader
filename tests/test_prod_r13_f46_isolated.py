"""Isolated 1-feature-per-PR regression tests for R13-F46."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch2.f46_bt_webseed import BitTorrentWebSeedService
from core.prod_batch2.repositories import Batch2SqliteDatabase


def test_r13_f46_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch2SqliteDatabase(
        tmp_path / "r13_f46.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    svc = BitTorrentWebSeedService(db)
    assert svc is not None
    assert svc.list_swarms("tenant-alpha", actor_id="owner") == []
    assert svc.list_swarms("tenant-beta", actor_id="owner") == []
