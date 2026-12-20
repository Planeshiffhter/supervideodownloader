"""Isolated 1-feature-per-PR regression tests for R13-F34."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch15.f34_offline_pwa_push import OfflinePwaPushService
from core.prod_batch15.repositories import Batch15SqliteDatabase


def test_r13_f34_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch15SqliteDatabase(tmp_path / "r13_f34.db", signing_secret="s" * 32)
    svc = OfflinePwaPushService(db)
    assert svc is not None
    assert svc.list_cursors("tenant-alpha") == []
    assert svc.list_cursors("tenant-beta") == []
