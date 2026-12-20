"""Isolated 1-feature-per-PR regression tests for R13-F20."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.repositories import Batch12SqliteDatabase


def test_r13_f20_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch12SqliteDatabase(tmp_path / "r13_f20.db")
    svc = BillingUsageMeteringService(db)
    assert svc is not None
    assert svc.list_entitlements("tenant-alpha") == []
    assert svc.list_entitlements("tenant-beta") == []
