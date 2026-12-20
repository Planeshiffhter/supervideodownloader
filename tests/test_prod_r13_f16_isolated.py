"""Isolated 1-feature-per-PR regression tests for R13-F16."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch12.f16_openapi_grpc_sdks import OpenApiGrpcSdkService
from core.prod_batch12.repositories import Batch12SqliteDatabase


def test_r13_f16_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch12SqliteDatabase(tmp_path / "r13_f16.db")
    svc = OpenApiGrpcSdkService(db)
    assert svc is not None
    assert svc.list_grants("tenant-alpha") == []
    assert svc.list_grants("tenant-beta") == []
