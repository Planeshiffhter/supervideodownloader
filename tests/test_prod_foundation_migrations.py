"""Foundation schema migration integrity tests for prod/foundation-80pr."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from core.prod_platform.migrations import apply_all_migrations


def test_all_17_prod_migrations_apply_cleanly_and_idempotently(tmp_path: Path) -> None:
    db_path = tmp_path / "foundation_schema.db"
    applied_first = apply_all_migrations(db_path)
    applied_second = apply_all_migrations(db_path)
    assert applied_first["migration_count"] == 17
    assert applied_second["migration_count"] == 17
    assert applied_first["table_count"] >= 200
    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "svd_auth_api_keys" in tables
        assert len(tables) >= 200
    finally:
        conn.close()
