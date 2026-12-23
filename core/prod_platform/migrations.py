"""Deterministic SQLite WAL migration runner for all Production Batch migrations (Batches 1–12)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "db" / "migrations"


def list_migration_files() -> list[Path]:
    """Return all production SQL migration files sorted deterministically by filename."""
    return sorted(MIGRATIONS_DIR.glob("*.sql"))


def apply_all_migrations(db_path: str | Path) -> dict[str, Any]:
    """Apply all SQLite WAL migrations idempotently and return applied files + table count."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    files = list_migration_files()
    applied: list[str] = []

    with sqlite3.connect(str(target), timeout=30.0) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        for sql_file in files:
            ddl = sql_file.read_text(encoding="utf-8")
            conn.executescript(ddl)
            applied.append(sql_file.name)
        conn.commit()
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]

    return {
        "db_path": str(target),
        "migrations_applied": applied,
        "migration_count": len(applied),
        "table_count": len(tables),
        "tables": tables,
    }
