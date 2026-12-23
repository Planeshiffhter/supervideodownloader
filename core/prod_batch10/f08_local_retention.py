"""Retain a quarantined transfer in a separate private directory, never release it."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import sys
from contextlib import closing, contextmanager
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch10.f08_malware_quarantine import (
    CLOUD_EVENT_SOURCE,
    CLOUD_EVENT_TYPE,
    MAX_STREAM_SCAN_BYTES,
    RECORDS_TABLE,
    SCAN_SCOPE,
)
from core.prod_batch10.repositories import (
    Batch10Error,
    Batch10SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
)

RETAINED = "svd_b10_f08_retained_objects"


@contextmanager
def private_directory(path: Path):
    if os.name != "posix":
        raise DomainValidationError("Private local retention requires POSIX.")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise DomainValidationError("Retention requires owner-only directories.")
        yield fd
    finally:
        os.close(fd)


def _identity(fd):
    info = os.fstat(fd)
    return f"{info.st_dev}:{info.st_ino}"


def _exists(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


@contextmanager
def _private_file(directory, name, size, *, links=1):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != links
            or info.st_size != size
        ):
            raise DomainValidationError(
                "Held artifact is not a private regular file of the expected size."
            )
        yield stream


def _verify(stream, size, digest, destination=None):
    checksum = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            raise DomainValidationError("Held artifact length changed.")
        remaining -= len(chunk)
        checksum.update(chunk)
        if destination is not None:
            destination.write(chunk)
    if stream.read(1) or not hmac.compare_digest(checksum.hexdigest(), digest):
        raise DomainValidationError("Held artifact does not match the scan receipt.")


def _receipt(db, conn, tenant, record_id):
    row = conn.execute(
        f"SELECT * FROM {RECORDS_TABLE} WHERE tenant_id=? AND record_id=?",
        (tenant, record_id),
    ).fetchone()
    if row is None:
        raise ResourceNotFoundError("Scan record not found.")
    if row["verdict"] != "quarantined" or row["quarantined"] != 1:
        raise DomainValidationError("Only a quarantined verdict may be retained here.")
    if re.fullmatch(r"f01_tx_[0-9a-f]{16}", row["artifact_name"]):
        source_name = row["artifact_name"] + ".bin"
    elif re.fullmatch(r"f02_[0-9a-f]{24}", row["artifact_name"]):
        source_name = row["artifact_name"] + ".part"
    else:
        raise DomainValidationError("A bound transfer artifact name is required.")
    digest = row["artifact_sha256"]
    material = (
        f"{record_id}|{row['scanner_id']}|{tenant}|{row['artifact_name']}|"
        f"{digest}|{row['verdict']}|{row['matched_rule'] or ''}|{row['created_at']}"
    )
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or not hmac.compare_digest(
        hmac_sha256_hex(db.signing_secret, material), row["receipt_hmac"]
    ):
        raise DomainValidationError("Scan receipt does not verify.")
    responses = conn.execute(
        """SELECT response_json FROM svd_b10_idempotency_keys
           WHERE tenant_id=? AND scope=? AND CASE WHEN json_valid(response_json)
             THEN json_extract(response_json, '$.record_id') END=?""",
        (tenant, SCAN_SCOPE, record_id),
    ).fetchall()
    if len(responses) != 1:
        raise DomainValidationError("A verified transfer scan receipt is required.")
    receipt = json.loads(responses[0]["response_json"])
    if any(
        receipt.get(k) != row[k]
        for k in (
            "record_id",
            "tenant_id",
            "scanner_id",
            "artifact_name",
            "artifact_sha256",
            "verdict",
            "matched_rule",
            "quarantined",
            "receipt_hmac",
            "created_at",
        )
    ):
        raise DomainValidationError("Bound scan receipt does not match record.")
    size = receipt.get("artifact_size_bytes")
    if (
        type(size) is not int
        or not 1 <= size <= MAX_STREAM_SCAN_BYTES
        or type(receipt.get("policy_version")) is not int
        or receipt["policy_version"] < 1
    ):
        raise DomainValidationError("Invalid bound scan receipt.")
    return source_name, size, digest


def retain(
    db: Batch10SqliteDatabase,
    *,
    tenant: str,
    record_id: str,
    source_dir: Path,
    quarantine_dir: Path,
):
    """Copy a bound quarantined artifact durably; the original remains held."""
    if not tenant.strip() or not re.fullmatch(r"qr_[0-9a-f]{24}", record_id):
        raise DomainValidationError("Invalid tenant or scan record.")
    if os.name != "posix":
        raise DomainValidationError("Private local retention requires POSIX.")
    import fcntl

    with (
        private_directory(source_dir) as source,
        private_directory(quarantine_dir) as dest,
    ):
        if _identity(source) == _identity(dest):
            raise DomainValidationError("Choose a separate quarantine directory.")
        fcntl.flock(dest, fcntl.LOCK_EX | fcntl.LOCK_NB)
        dest_id = hashlib.sha256(_identity(dest).encode()).hexdigest()
        final = record_id + ".held"
        pending = "." + record_id + ".pending"
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            source_name, size, digest = _receipt(db, conn, tenant, record_id)
            old = conn.execute(
                f"SELECT * FROM {RETAINED} WHERE record_id=? AND tenant_id=?",
                (record_id, tenant),
            ).fetchone()
            if old is not None:
                if (
                    old["destination_id"],
                    old["size_bytes"],
                    old["artifact_sha256"],
                ) != (dest_id, size, digest):
                    raise DomainValidationError(
                        "Retention receipt is bound to a different destination or artifact."
                    )
            else:
                if _exists(dest, final) or _exists(dest, pending):
                    raise FileExistsError(
                        "Refusing to reuse an unrelated retention file."
                    )
                with _private_file(source, source_name, size) as stream:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                    _verify(stream, size, digest)
                conn.execute(
                    f"INSERT INTO {RETAINED} VALUES (?,?,?,?,?,'pending',?)",
                    (record_id, tenant, digest, size, dest_id, utc_now_iso()),
                )
            if old is not None and old["state"] == "stored":
                if _exists(dest, pending):
                    raise DomainValidationError("Unexpected pending retention file.")
                with _private_file(dest, final, size) as stream:
                    _verify(stream, size, digest)
                return {
                    "record_id": record_id,
                    "state": "stored",
                    "retained_bytes": size,
                    "release_status": "held",
                }

        if not _exists(dest, final):
            if not _exists(dest, pending):
                with _private_file(source, source_name, size) as stream:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                    fd = os.open(
                        pending,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        0o600,
                        dir_fd=dest,
                    )
                    try:
                        with os.fdopen(fd, "wb") as out:
                            _verify(stream, size, digest, out)
                            out.flush()
                            os.fsync(out.fileno())
                    except BaseException:
                        os.unlink(pending, dir_fd=dest)
                        raise
            with _private_file(dest, pending, size) as stream:
                _verify(stream, size, digest)
            os.link(
                pending, final, src_dir_fd=dest, dst_dir_fd=dest, follow_symlinks=False
            )
            os.fsync(dest)
        if _exists(dest, pending):
            with (
                _private_file(dest, pending, size, links=2) as staged,
                _private_file(dest, final, size, links=2) as stored,
            ):
                if _identity(staged.fileno()) != _identity(stored.fileno()):
                    raise DomainValidationError(
                        "Retention files do not refer to the same object."
                    )
                _verify(stored, size, digest)
            os.unlink(pending, dir_fd=dest)
        os.fsync(dest)
        with _private_file(dest, final, size) as stream:
            _verify(stream, size, digest)
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if _receipt(db, conn, tenant, record_id) != (source_name, size, digest):
                raise DomainValidationError("Scan receipt changed during retention.")
            updated = conn.execute(
                f"""UPDATE {RETAINED} SET state='stored',updated_at=?
                    WHERE tenant_id=? AND record_id=? AND state='pending'
                    AND destination_id=? AND size_bytes=? AND artifact_sha256=?""",
                (utc_now_iso(), tenant, record_id, dest_id, size, digest),
            )
            if updated.rowcount != 1:
                raise DomainValidationError("Retention claim changed.")
            db.emit_cloudevent(
                connection=conn,
                event_type=CLOUD_EVENT_TYPE,
                source=CLOUD_EVENT_SOURCE,
                subject=f"retention/{record_id}",
                tenant_id=tenant,
                actor_id="local-quarantine-operator",
                data={
                    "action": "artifact.retention_stored",
                    "record_id": record_id,
                    "retained_bytes": size,
                    "release_status": "held",
                },
            )
        return {
            "record_id": record_id,
            "state": "stored",
            "retained_bytes": size,
            "release_status": "held",
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--record", required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--quarantine-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise OSError("An existing database is required.")
        secrets = load_validated_secrets()
        db = Batch10SqliteDatabase(
            args.database,
            signing_secret=secrets.signing_secret,
            encryption_key=secrets.encryption_key,
        )
        result = retain(
            db,
            tenant=args.tenant,
            record_id=args.record,
            source_dir=args.source_dir,
            quarantine_dir=args.quarantine_dir,
        )
    except (AuthConfigurationError, Batch10Error, OSError, sqlite3.Error) as error:
        print(f"Retention failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
