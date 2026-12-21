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


async def test_recovery_starts_application_and_preserves_tenant_credentials(tmp_path):
    from aiohttp.test_utils import TestClient, TestServer

    from app.services.prod_auth_guard import SqliteAuthRepository
    from core.prod_platform.runtime import create_application

    source = tmp_path / "live.db"
    snapshot = tmp_path / "snapshot.db"
    recovered = tmp_path / "stage" / "restored.db"
    recovered.parent.mkdir()

    async with TestClient(TestServer(create_application(source))) as client:
        assert (await client.get("/healthz")).status == 200
        with closing(SqliteAuthRepository(source)) as auth:
            _, owner = auth.issue_api_key(
                tenant_id="team-a", actor_id="operator", roles=["operator"]
            )
            revoked_id, revoked = auth.issue_api_key(
                tenant_id="team-b", actor_id="viewer", roles=["viewer"]
            )
            auth.revoke_api_key(revoked_id)
        result = run_backup(source, snapshot)
        assert result.returncode == 0, result.stderr

    # Recover to a different location, never replace files used by the source.
    result = run_backup(snapshot, recovered)
    assert result.returncode == 0, result.stderr
    async with TestClient(TestServer(create_application(recovered))) as client:
        assert (await client.get("/healthz")).status == 200
        with closing(SqliteAuthRepository(recovered)) as auth:
            principal = auth.lookup_api_key(owner)
            assert principal is not None
            assert principal.tenant_id == "team-a"
            assert principal.actor_id == "operator"
            assert auth.lookup_api_key(revoked) is None
        with closing(sqlite3.connect(recovered)) as db:
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_backup_rejects_invalid_references_without_publishing(tmp_path):
    source = tmp_path / "source.db"
    output = tmp_path / "backup.db"
    with closing(sqlite3.connect(source)) as database, database:
        database.execute("CREATE TABLE parents (id INTEGER PRIMARY KEY)")
        database.execute(
            "CREATE TABLE children (parent_id INTEGER REFERENCES parents(id))"
        )
        # Model an existing database which was written without FK enforcement.
        database.execute("INSERT INTO children VALUES (7)")
    result = run_backup(source, output)
    assert result.returncode != 0
    assert "invalid references" in result.stderr
    assert not output.exists()
    with closing(sqlite3.connect(source)) as database:
        assert database.execute("SELECT parent_id FROM children").fetchone() == (7,)
