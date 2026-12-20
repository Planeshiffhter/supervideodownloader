"""Isolated 1-feature-per-PR regression tests for R13-F80."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch8.f80_nl_ai_execution import AutonomousNLExecutionService
from core.prod_batch8.repositories import Batch8SqliteDatabase


def test_r13_f80_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch8SqliteDatabase(
        tmp_path / "r13_f80.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = AutonomousNLExecutionService(db)
    assert svc is not None
