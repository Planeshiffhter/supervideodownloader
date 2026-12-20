"""Isolated 1-feature-per-PR regression tests for R13-F22."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f22_r11_crdt_coediting import CrdtCoEditingService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f22_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f22.db", signing_secret="s" * 32)
    svc = CrdtCoEditingService(db)
    assert svc is not None
    assert svc.list_docs("tenant-alpha") == []
    assert svc.list_docs("tenant-beta") == []
