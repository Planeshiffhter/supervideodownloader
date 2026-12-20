"""Isolated 1-feature-per-PR regression tests for R13-F27."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f27_sso_scim_audit import SsoScimAuditService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f27_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f27.db", signing_secret="s" * 32)
    svc = SsoScimAuditService(db)
    assert svc is not None
    assert svc.list_providers("tenant-alpha") == []
    assert svc.list_providers("tenant-beta") == []
