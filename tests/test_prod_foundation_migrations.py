"""Foundation schema migration integrity tests for prod/foundation-80pr."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from core.prod_platform import migrations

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


def test_failed_migration_rolls_back_entire_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "migrations"
    source.mkdir()
    first = source / "001.sql"
    second = source / "002.sql"
    first.write_text("CREATE TABLE first_change(id INTEGER);", encoding="utf-8")
    second.write_text(
        "CREATE TABLE second_change(id INTEGER); INVALID STATEMENT;",
        encoding="utf-8",
    )
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", source)
    db_path = tmp_path / "existing.db"

    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE existing_data(value TEXT)")
        conn.execute("INSERT INTO existing_data VALUES ('preserved')")

    with pytest.raises(sqlite3.OperationalError, match="syntax error"):
        apply_all_migrations(db_path)

    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT value FROM existing_data").fetchall() == [
            ("preserved",)
        ]
        assert conn.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name"
        ).fetchall() == [("existing_data",)]

    second.write_text("CREATE TABLE second_change(id INTEGER);", encoding="utf-8")
    result = apply_all_migrations(db_path)
    assert result["tables"] == ["existing_data", "first_change", "second_change"]
