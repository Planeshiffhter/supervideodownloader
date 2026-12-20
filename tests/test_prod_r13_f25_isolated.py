"""Isolated 1-feature-per-PR regression tests for R13-F25."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f25_r16_feature_flags import FeatureFlagsRolloutService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f25_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f25.db", signing_secret="s" * 32)
    svc = FeatureFlagsRolloutService(db)
    assert svc is not None
    assert svc.list_flags("tenant-alpha") == []
    assert svc.list_flags("tenant-beta") == []
