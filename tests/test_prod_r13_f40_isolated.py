"""Isolated 1-feature-per-PR regression tests for R13-F40."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch16.f40_final_platform_integration import (
    FinalPlatformIntegrationService,
)
from core.prod_batch16.repositories import Batch16SqliteDatabase


def test_r13_f40_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch16SqliteDatabase(tmp_path / "r13_f40.db", signing_secret="s" * 32)
    svc = FinalPlatformIntegrationService(db)
    assert svc is not None
    assert svc.list_certifications("tenant-alpha") == []
    assert svc.list_certifications("tenant-beta") == []
