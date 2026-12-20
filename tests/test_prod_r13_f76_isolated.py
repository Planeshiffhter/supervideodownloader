"""Isolated 1-feature-per-PR regression tests for R13-F76."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch8.f76_render_farm_prestager import RenderFarmPreStagerService
from core.prod_batch8.repositories import Batch8SqliteDatabase


def test_r13_f76_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch8SqliteDatabase(
        tmp_path / "r13_f76.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = RenderFarmPreStagerService(db)
    assert svc is not None
