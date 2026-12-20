"""Isolated 1-feature-per-PR regression tests for R13-F24."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f24_r01_pdf_report_export import DeterministicPdfExportService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f24_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f24.db", signing_secret="s" * 32)
    svc = DeterministicPdfExportService(db)
    assert svc is not None
    assert svc.list_templates("tenant-alpha") == []
    assert svc.list_templates("tenant-beta") == []
