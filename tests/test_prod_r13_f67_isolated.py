"""Isolated 1-feature-per-PR regression tests for R13-F67."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch6.f67_delta_sync import DeltaSyncFastCdcService
from core.prod_batch6.repositories import Batch6SqliteDatabase


def test_r13_f67_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch6SqliteDatabase(
        tmp_path / "r13_f67.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = DeltaSyncFastCdcService(db)
    assert svc is not None
