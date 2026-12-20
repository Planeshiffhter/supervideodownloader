"""Isolated 1-feature-per-PR regression tests for R13-F52."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch3.f52_branded_portal import BrandedPortalWatchFolderService
from core.prod_batch3.repositories import Batch3SqliteDatabase


def test_r13_f52_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch3SqliteDatabase(
        tmp_path / "r13_f52.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    svc = BrandedPortalWatchFolderService(db)
    assert svc is not None
    assert svc.list_portals("tenant-alpha") == []
    assert svc.list_portals("tenant-beta") == []
