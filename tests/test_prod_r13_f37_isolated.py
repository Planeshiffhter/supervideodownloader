"""Isolated 1-feature-per-PR regression tests for R13-F37."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch16.f37_federated_sharing import FederatedSharingMarketplaceService
from core.prod_batch16.repositories import Batch16SqliteDatabase


def test_r13_f37_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch16SqliteDatabase(tmp_path / "r13_f37.db", signing_secret="s" * 32)
    svc = FederatedSharingMarketplaceService(db)
    assert svc is not None
    assert svc.list_listings("tenant-alpha") == []
    assert svc.list_listings("tenant-beta") == []
