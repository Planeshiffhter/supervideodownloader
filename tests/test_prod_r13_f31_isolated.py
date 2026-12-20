"""Isolated 1-feature-per-PR regression tests for R13-F31."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch15.f31_sovereign_deploy import SovereignDeployBundleService
from core.prod_batch15.repositories import Batch15SqliteDatabase


def test_r13_f31_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch15SqliteDatabase(tmp_path / "r13_f31.db", signing_secret="s" * 32)
    svc = SovereignDeployBundleService(db)
    assert svc is not None
    assert svc.list_releases("tenant-alpha") == []
    assert svc.list_releases("tenant-beta") == []
