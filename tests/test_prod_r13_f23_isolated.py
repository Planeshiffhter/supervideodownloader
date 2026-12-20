"""Isolated 1-feature-per-PR regression tests for R13-F23."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f23_r37_embedded_analytics import EmbeddedAnalyticsService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f23_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f23.db", signing_secret="s" * 32)
    svc = EmbeddedAnalyticsService(db)
    assert svc is not None
    assert svc.list_dashboards("tenant-alpha") == []
    assert svc.list_dashboards("tenant-beta") == []
