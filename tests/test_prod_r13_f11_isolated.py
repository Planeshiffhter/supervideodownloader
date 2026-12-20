"""Isolated 1-feature-per-PR regression tests for R13-F11."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch11.f11_r07_telemetry_metering import TelemetryMeteringService
from core.prod_batch11.repositories import Batch11SqliteDatabase


def test_r13_f11_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch11SqliteDatabase(tmp_path / "r13_f11.db")
    svc = TelemetryMeteringService(db)
    assert svc is not None
    assert svc.list_slo_windows("tenant-alpha") == []
    assert svc.list_slo_windows("tenant-beta") == []
