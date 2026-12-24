"""Consistent local snapshots of the production SQLite database."""

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


def backup_database(source: Path, destination: Path) -> None:
    """Publish a verified SQLite snapshot without replacing an existing file."""
    # Stage privately on the same volume so publication is atomic.
    if os.path.lexists(destination):
        raise FileExistsError(f"Backup destination already exists: {destination}")
    with TemporaryDirectory(prefix=".svd-backup-", dir=destination.parent) as stage:
        snapshot = Path(stage) / "snapshot.sqlite"
        snapshot.touch(mode=0o600)
        with (
            closing(
                sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
            ) as live,
            closing(sqlite3.connect(snapshot)) as copy,
        ):
            live.backup(copy)
            if copy.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise sqlite3.DatabaseError("Backup database integrity check failed.")
            if copy.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise sqlite3.DatabaseError(
                    "Backup database contains invalid references."
                )
        with snapshot.open("r+b") as file:
            os.fsync(file.fileno())
        # Unlike rename on POSIX, link atomically fails if a competing file appears.
        os.link(snapshot, destination)
