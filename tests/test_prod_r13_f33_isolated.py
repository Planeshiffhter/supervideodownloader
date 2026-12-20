"""Isolated 1-feature-per-PR regression tests for R13-F33."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch15.f33_i18n_rtl_compliance import I18nRtlComplianceService
from core.prod_batch15.repositories import Batch15SqliteDatabase


def test_r13_f33_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch15SqliteDatabase(tmp_path / "r13_f33.db", signing_secret="s" * 32)
    svc = I18nRtlComplianceService(db)
    assert svc is not None
    assert svc.list_bundles("tenant-alpha") == []
    assert svc.list_bundles("tenant-beta") == []
