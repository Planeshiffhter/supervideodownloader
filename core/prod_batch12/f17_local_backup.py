"""Materialize a signed tenant partition snapshot in a private local object store.

The operator explicitly chooses local directories. No network, cloud credentials,
live database restore or overwrite of existing files occurs.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
from contextlib import closing, contextmanager
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch12.f17_storage_partitioning_backup import (
    F17_EVENT_TYPE,
    F17_EVENT_SOURCE,
    MAX_LOCAL_SNAPSHOT_BYTES,
)
from core.prod_batch12.repositories import (
    Batch12Error,
    Batch12SharedRepository,
    Batch12SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    sha256_hex,
    utc_now_iso,
    verify_hmac_sha256,
)


@contextmanager
def private_directory(path: Path):
    if os.name != "posix":
        raise DomainValidationError("A private POSIX directory is required.")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise DomainValidationError("Directory must be owner-only.")
        identity = sha256_hex(f"{info.st_dev}:{info.st_ino}".encode())
        yield fd, identity
    finally:
        os.close(fd)


def read_exact(directory: int, name: str, size: int, digest: str) -> bytes:
    if Path(name).name != name or name in {"", ".", ".."}:
        raise DomainValidationError("Expected a single filename.")
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
    )
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size != size
            or not 0 < size <= MAX_LOCAL_SNAPSHOT_BYTES
        ):
            raise DomainValidationError("File is not an exact owner-only regular file.")
        data = stream.read(size + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise DomainValidationError("Snapshot pathname changed during read.")
        if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise DomainValidationError("Snapshot file changed during read.")
        if len(data) != size or not hmac.compare_digest(
            hashlib.sha256(data).hexdigest(), digest
        ):
            raise DomainValidationError(
                "Snapshot checksum mismatch.", code="CHECKSUM_MISMATCH"
            )
        return data


def write_private(directory: int, name: str, data: bytes, digest: str):
    """Create without replacing unrelated bytes; exact crash replay is allowed."""
    try:
        read_exact(directory, name, len(data), digest)
    except FileNotFoundError:
        tmp = ".f17-" + secrets.token_hex(12)
        fd = os.open(
            tmp,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory,
        )
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(
                    tmp,
                    name,
                    src_dir_fd=directory,
                    dst_dir_fd=directory,
                    follow_symlinks=False,
                )
            except FileExistsError:
                pass
        finally:
            os.unlink(tmp, dir_fd=directory)
            os.fsync(directory)
        read_exact(directory, name, len(data), digest)
    os.fsync(directory)


def _snapshot(conn, tenant: str, snapshot_id: str, signing_secret: str):
    if not isinstance(snapshot_id, str) or not re.fullmatch(
        r"snp_[0-9a-f]{24}", snapshot_id
    ):
        raise DomainValidationError("Invalid snapshot identifier.")
    row = conn.execute(
        "SELECT * FROM svd_b12_f17_backup_snapshots WHERE tenant_id=? AND id=?",
        (tenant, snapshot_id),
    ).fetchone()
    if row is None:
        raise ResourceNotFoundError("Snapshot not found.")
    message = "|".join(
        str(row[k])
        for k in (
            "id",
            "catalog_id",
            "tenant_id",
            "partition_key",
            "shard_index",
            "size_bytes",
            "payload_sha256",
            "created_at",
        )
    )
    if not verify_hmac_sha256(signing_secret, message, row["snapshot_hmac"]):
        raise DomainValidationError(
            "Snapshot attestation does not verify.", code="CHECKSUM_MISMATCH"
        )
    if not 0 < row["size_bytes"] <= MAX_LOCAL_SNAPSHOT_BYTES:
        raise DomainValidationError("Snapshot size exceeds local adapter bounds.")
    return row


def _receipt(conn, tenant, snapshot_id):
    return conn.execute(
        "SELECT * FROM svd_b12_f17_local_objects WHERE tenant_id=? AND snapshot_id=?",
        (tenant, snapshot_id),
    ).fetchone()


def _record(conn, db, secret, tenant, snapshot_id, action):
    shared = Batch12SharedRepository(db, signing_secret=secret)
    shared.emit_cloudevent(
        connection=conn,
        tenant_id=tenant,
        event_type=F17_EVENT_TYPE,
        source=F17_EVENT_SOURCE,
        subject=snapshot_id,
        data={
            "action": action,
            "snapshot_id": snapshot_id,
            "storage_kind": "private_local",
        },
    )


def store_local(
    db: Batch12SqliteDatabase,
    *,
    signing_secret: str,
    tenant: str,
    snapshot_id: str,
    source: Path,
    object_dir: Path,
) -> dict:
    with (
        private_directory(source.parent) as (source_fd, source_identity),
        private_directory(object_dir) as (object_fd, object_identity),
    ):
        if source_identity == object_identity:
            raise DomainValidationError("Source and object directories must differ.")
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            snapshot = _snapshot(conn, tenant, snapshot_id, signing_secret)
            receipt = _receipt(conn, tenant, snapshot_id)
            if (
                receipt is not None
                and receipt["object_directory_id"] != object_identity
            ):
                raise DomainValidationError(
                    "Snapshot is bound to another object directory."
                )
            data = read_exact(
                source_fd,
                source.name,
                snapshot["size_bytes"],
                snapshot["payload_sha256"],
            )
            if receipt is None:
                # A pre-existing unclaimed filename is never proof of a backup.
                try:
                    os.stat(
                        snapshot_id + ".bin", dir_fd=object_fd, follow_symlinks=False
                    )
                except FileNotFoundError:
                    pass
                else:
                    raise DomainValidationError("Unclaimed object already exists.")
                conn.execute(
                    """INSERT INTO svd_b12_f17_local_objects
                       (snapshot_id, tenant_id, object_directory_id, storage_state)
                       VALUES (?, ?, ?, 'pending')""",
                    (snapshot_id, tenant, object_identity),
                )
            elif receipt["storage_state"] == "stored":
                read_exact(
                    object_fd,
                    snapshot_id + ".bin",
                    len(data),
                    snapshot["payload_sha256"],
                )
                return {
                    "snapshot_id": snapshot_id,
                    "storage_kind": "private_local",
                    "stored": True,
                }
        # Pending receipt is durable before the copy. Retention cannot delete its catalog.
        write_private(object_fd, snapshot_id + ".bin", data, snapshot["payload_sha256"])
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            _snapshot(conn, tenant, snapshot_id, signing_secret)
            changed = conn.execute(
                """UPDATE svd_b12_f17_local_objects SET storage_state='stored', stored_at=?
                   WHERE tenant_id=? AND snapshot_id=? AND object_directory_id=? AND storage_state='pending'""",
                (utc_now_iso(), tenant, snapshot_id, object_identity),
            ).rowcount
            if changed:
                _record(
                    conn, db, signing_secret, tenant, snapshot_id, "local_backup_stored"
                )
        return {
            "snapshot_id": snapshot_id,
            "storage_kind": "private_local",
            "stored": True,
        }


def restore_local(
    db: Batch12SqliteDatabase,
    *,
    signing_secret: str,
    tenant: str,
    snapshot_id: str,
    object_dir: Path,
    restore_dir: Path,
) -> dict:
    with (
        private_directory(object_dir) as (object_fd, object_identity),
        private_directory(restore_dir) as (restore_fd, restore_identity),
    ):
        if object_identity == restore_identity:
            raise DomainValidationError("Restore must use an independent directory.")
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            snapshot = _snapshot(conn, tenant, snapshot_id, signing_secret)
            receipt = _receipt(conn, tenant, snapshot_id)
            if (
                receipt is None
                or receipt["storage_state"] != "stored"
                or receipt["object_directory_id"] != object_identity
            ):
                raise DomainValidationError("Verified stored object receipt required.")
            data = read_exact(
                object_fd,
                snapshot_id + ".bin",
                snapshot["size_bytes"],
                snapshot["payload_sha256"],
            )
            if receipt["restore_directory_id"] is None:
                try:
                    os.stat(
                        snapshot_id + ".bin", dir_fd=restore_fd, follow_symlinks=False
                    )
                except FileNotFoundError:
                    pass
                else:
                    raise DomainValidationError("Unclaimed restore already exists.")
                conn.execute(
                    """UPDATE svd_b12_f17_local_objects SET restore_directory_id=?, restore_state='pending'
                       WHERE snapshot_id=? AND tenant_id=?""",
                    (restore_identity, snapshot_id, tenant),
                )
            elif receipt["restore_directory_id"] != restore_identity:
                raise DomainValidationError("Restore is bound to another directory.")
            elif receipt["restore_state"] == "verified":
                read_exact(
                    restore_fd,
                    snapshot_id + ".bin",
                    len(data),
                    snapshot["payload_sha256"],
                )
                return {
                    "snapshot_id": snapshot_id,
                    "storage_kind": "private_local",
                    "local_restore_verified": True,
                }
        write_private(
            restore_fd, snapshot_id + ".bin", data, snapshot["payload_sha256"]
        )
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            _snapshot(conn, tenant, snapshot_id, signing_secret)
            changed = conn.execute(
                """UPDATE svd_b12_f17_local_objects SET restore_state='verified', restored_at=?
                   WHERE tenant_id=? AND snapshot_id=? AND restore_directory_id=? AND restore_state='pending'""",
                (utc_now_iso(), tenant, snapshot_id, restore_identity),
            ).rowcount
            if changed:
                _record(
                    conn,
                    db,
                    signing_secret,
                    tenant,
                    snapshot_id,
                    "local_restore_verified",
                )
        return {
            "snapshot_id": snapshot_id,
            "storage_kind": "private_local",
            "local_restore_verified": True,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("store", "drill"):
        command = commands.add_parser(action)
        command.add_argument("--database", type=Path, required=True)
        command.add_argument("--tenant", required=True)
        command.add_argument("--snapshot", required=True)
        command.add_argument("--object-dir", type=Path, required=True)
        command.add_argument(
            "--source" if action == "store" else "--restore-dir",
            type=Path,
            required=True,
        )
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise OSError("Existing snapshot database required.")
        secret = load_validated_secrets()
        options = dict(
            signing_secret=secret.signing_secret,
            tenant=args.tenant,
            snapshot_id=args.snapshot,
            object_dir=args.object_dir,
        )
        db = Batch12SqliteDatabase(args.database)
        if args.command == "store":
            result = store_local(db, **options, source=args.source)
        else:
            result = restore_local(db, **options, restore_dir=args.restore_dir)
    except (AuthConfigurationError, Batch12Error, OSError, sqlite3.Error) as error:
        print(f"Local backup failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
