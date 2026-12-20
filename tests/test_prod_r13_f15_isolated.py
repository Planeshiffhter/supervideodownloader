"""Isolated 1-feature-per-PR regression tests for R13-F15."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch11.f15_ci_quality_suite import CiQualitySuiteService
from core.prod_batch11.repositories import Batch11SqliteDatabase


def test_r13_f15_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch11SqliteDatabase(tmp_path / "r13_f15.db")
    svc = CiQualitySuiteService(db)
    assert svc is not None
    assert svc.list_suites("tenant-alpha") == []
    assert svc.list_suites("tenant-beta") == []
