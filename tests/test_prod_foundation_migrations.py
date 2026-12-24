"""Foundation schema migration integrity tests for prod/foundation-80pr."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
import subprocess
import sys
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

    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("CREATE TABLE existing_data(value TEXT)")
        conn.execute("INSERT INTO existing_data VALUES ('preserved')")

    with pytest.raises(sqlite3.OperationalError, match="syntax error"):
        apply_all_migrations(db_path)

    with closing(sqlite3.connect(db_path)) as conn, conn:
        assert conn.execute("SELECT value FROM existing_data").fetchall() == [
            ("preserved",)
        ]
        assert conn.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name"
        ).fetchall() == [("existing_data",)]

    second.write_text("CREATE TABLE second_change(id INTEGER);", encoding="utf-8")
    result = apply_all_migrations(db_path)
    assert result["tables"] == ["existing_data", "first_change", "second_change"]


def test_migrate_command_creates_schema_and_retries(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "prod.db"
    command = [
        sys.executable,
        "-m",
        "core.prod_platform",
        "migrate",
        "--database",
        str(db_path),
    ]
    for _ in range(2):
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        assert not result.stderr
        report = json.loads(result.stdout)
        assert report["migration_count"] == 17
        assert "svd_auth_api_keys" in report["tables"]
    assert db_path.is_file()


def test_migrate_command_reports_failure_without_success_output(tmp_path: Path) -> None:
    invalid_target = tmp_path / "directory"
    invalid_target.mkdir()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "core.prod_platform",
            "migrate",
            "--database",
            str(invalid_target),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert not result.stdout
    assert "Production migration failed:" in result.stderr


def test_missing_migrations_do_not_create_empty_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", tmp_path / "missing")
    db_path = tmp_path / "unused.db"
    with pytest.raises(FileNotFoundError, match="No production migrations"):
        apply_all_migrations(db_path)
    assert not db_path.exists()


def test_batch12_review_and_billing_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    catalog = tmp_path / "legacy"
    shutil.copytree(migrations.MIGRATIONS_DIR, catalog)
    batch = catalog / "202612190012_prod_batch_12_r13_f16_f20.sql"
    batch.write_text(batch.read_text().split("-- F19 durable review queue")[0])
    original = migrations.MIGRATIONS_DIR
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", catalog)
    db = tmp_path / "upgrade.db"
    apply_all_migrations(db)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "INSERT INTO supervideodownloader_onboarding_progress_f19(id,tenant_id,actor_id,workspace_name,template_slug,stage,audit_checksum,created_at,updated_at) VALUES ('o','a','u','w','t','imported','c','now','now')"
        )
        conn.execute(
            "INSERT INTO svd_b12_f19_import_jobs VALUES ('j','o','a','idm_csv','local:provided-export',2,'imported','c','now')"
        )
        conn.execute(
            "INSERT INTO supervideodownloader_billing_entitlements_f20(id,tenant_id,actor_id,plan_tier,monthly_quota_gb,overage_rate_cents_per_gb,used_gb,billing_email,audit_checksum,created_at,updated_at) VALUES ('e','a','u','free',10,2,3,'fixture@example.invalid','c','now','now')"
        )
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", original)
    assert apply_all_migrations(db)["migration_count"] == 17
    assert apply_all_migrations(db)["migration_count"] == 17
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        assert conn.execute(
            "SELECT imported_count FROM svd_b12_f19_import_jobs"
        ).fetchall() == [(2,)]
        assert conn.execute(
            "SELECT used_gb FROM supervideodownloader_billing_entitlements_f20"
        ).fetchall() == [(3.0,)]
        assert conn.execute(
            "SELECT count(*) FROM svd_b12_f19_import_items"
        ).fetchone() == (0,)
        assert conn.execute(
            "SELECT count(*) FROM svd_b12_f20_billing_periods"
        ).fetchone() == (0,)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute(
                "INSERT INTO svd_b12_f19_import_items(job_id,tenant_id,item_index,asset_url) VALUES ('j','b',0,'https://example.invalid/fixture')"
            )
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute(
                "INSERT INTO svd_b12_f20_billing_periods VALUES ('e','b','2026-12',0,10,2,0,0)"
            )
        conn.execute(
            "INSERT INTO svd_b12_f19_import_items(job_id,tenant_id,item_index,asset_url) VALUES ('j','a',0,'https://example.invalid/fixture')"
        )
        conn.execute(
            "INSERT INTO svd_b12_f20_billing_periods VALUES ('e','a','2026-12',0,10,2,0,0)"
        )
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_f08_upgrade_preserves_held_verdicts_and_tenant_bound_retention(
    tmp_path, monkeypatch
):
    import shutil

    legacy = tmp_path / "legacy"
    shutil.copytree(migrations.MIGRATIONS_DIR, legacy)
    batch = legacy / "202612190010_prod_batch_10_r13_f06_f10.sql"
    batch.write_text(batch.read_text().split("-- F08: retain verdicts")[0])
    current = migrations.MIGRATIONS_DIR
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", legacy)
    path = tmp_path / "hold.db"
    apply_all_migrations(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(
            "INSERT INTO supervideodownloader_core_f08_state_f08(id,tenant_id,scanner_name,audit_checksum,created_at,updated_at) VALUES ('s','a','fixture','c','now','now')"
        )
        conn.execute(
            "INSERT INTO svd_b10_f08_quarantine_records(record_id,scanner_id,tenant_id,artifact_name,artifact_sha256,verdict,quarantined,receipt_hmac,created_at) VALUES ('r','s','a','fixture','d','quarantined',1,'c','now')"
        )
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", current)
    assert apply_all_migrations(path)["migration_count"] == 17
    assert apply_all_migrations(path)["migration_count"] == 17
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        assert conn.execute(
            "SELECT count(*) FROM svd_b10_f08_quarantine_records"
        ).fetchone() == (1,)
        with pytest.raises(sqlite3.IntegrityError, match="retention workflow"):
            conn.execute(
                "DELETE FROM supervideodownloader_core_f08_state_f08 WHERE id='s'"
            )
        with pytest.raises(sqlite3.IntegrityError, match="retention workflow"):
            conn.execute(
                "DELETE FROM svd_b10_f08_quarantine_records WHERE record_id='r'"
            )
        assert conn.execute(
            "SELECT count(*) FROM svd_b10_f08_retained_objects"
        ).fetchone() == (0,)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute(
                "INSERT INTO svd_b10_f08_retained_objects VALUES ('r','b','d',1,'dir','pending','now')"
            )
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
