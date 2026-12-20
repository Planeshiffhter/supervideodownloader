"""Isolated 1-feature-per-PR regression tests for R13-F66."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch6.f66_multi_wan_bonding import MultiWanBondingService
from core.prod_batch6.repositories import Batch6SqliteDatabase


def test_r13_f66_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch6SqliteDatabase(
        tmp_path / "r13_f66.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = MultiWanBondingService(db)
    assert svc is not None
