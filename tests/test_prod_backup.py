"""Exercise the backup command against a live WAL database."""

import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path


def run_backup(source: Path, output: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "core.prod_platform",
            "backup",
            "--database",
            str(source),
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def test_backup_captures_committed_wal_and_can_be_opened_independently(tmp_path):
    source = tmp_path / "live.db"
    snapshot = tmp_path / "backup.db"
    with closing(sqlite3.connect(source)) as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("CREATE TABLE fixture (name TEXT)")
        db.execute("INSERT INTO fixture VALUES ('committed')")
        db.commit()
        db.execute("INSERT INTO fixture VALUES ('uncommitted')")
        result = run_backup(source, snapshot)
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["backup"] == str(snapshot)
        db.rollback()
    with closing(sqlite3.connect(snapshot)) as restored:
        assert restored.execute("SELECT name FROM fixture").fetchall() == [
            ("committed",)
        ]


def test_backup_fails_without_modifying_existing_files(tmp_path):
    source = tmp_path / "missing.db"
    output = tmp_path / "backup.db"
    missing = run_backup(source, output)
    assert missing.returncode != 0
    assert missing.stdout == ""
    assert not source.exists()
    assert not output.exists()
    assert list(tmp_path.iterdir()) == []

    output.write_bytes(b"prior snapshot")
    exists = run_backup(source, output)
    assert exists.returncode != 0
    assert "already exists" in exists.stderr
    assert output.read_bytes() == b"prior snapshot"
