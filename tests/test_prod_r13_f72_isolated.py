"""Isolated 1-feature-per-PR regression tests for R13-F72."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch7.f72_cost_chargeback import CostChargebackService
from core.prod_batch7.repositories import Batch7SqliteDatabase


def test_r13_f72_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch7SqliteDatabase(
        tmp_path / "r13_f72.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = CostChargebackService(db)
    assert svc is not None
