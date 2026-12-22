"""Run one bounded F02 HTTPS job pass from a trusted local operator account."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sqlite3
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch9.f02_https_range import ApprovedHttpsRangeReader, MAX_RANGE_BYTES
from core.prod_batch9.f02_resumable_blake3 import (
    MAX_RANGES_PER_PASS,
    ResumableBlake3FetcherService,
)
from core.prod_batch9.repositories import (
    Batch9Error,
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    SSRFBlockedError,
)


@contextmanager
def _open_private_partial(output_dir: Path, name: str, *, create: bool = True):
    """Open and lock one private job file relative to a trusted directory FD."""
    if os.name != "posix":
        raise OSError("The local worker requires POSIX private storage and file locks.")
    import fcntl

    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW")):
        raise OSError("The local worker requires no-follow directory descriptors.")
    directory = os.open(output_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_info = os.fstat(directory)
        if directory_info.st_uid != os.getuid() or directory_info.st_mode & 0o077:
            raise PermissionError(
                "Private worker storage must be owned by its operator."
            )
        fd = os.open(
            name,
            (os.O_RDWR | os.O_CREAT if create else os.O_RDONLY)
            | os.O_NOFOLLOW
            | os.O_NONBLOCK,
            0o600,
            dir_fd=directory,
        )
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise PermissionError("The job file is not a private regular file.")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise OSError("Another worker owns the partial file.") from error
            # Persist the directory entry before the worker may commit checkpoints.
            if create:
                os.fsync(directory)
            with os.fdopen(fd, "r+b" if create else "rb", closefd=False) as artifact:
                yield artifact
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def run_one(
    service: ResumableBlake3FetcherService,
    *,
    tenant_id: str,
    fetch_id: str,
    expected_version: int,
    approved_url: str,
    etag: str,
    output_dir: Path,
    max_chunks: int = MAX_RANGES_PER_PASS,
) -> dict[str, Any]:
    """Only the trusted operator chooses the private directory and source."""
    if not re.fullmatch(r"f02_[0-9a-f]{24}", fetch_id):
        raise DomainValidationError("Invalid F02 job identifier.")
    if (
        type(expected_version) is not int
        or expected_version <= 0
        or type(max_chunks) is not int
        or not 1 <= max_chunks <= MAX_RANGES_PER_PASS
    ):
        raise DomainValidationError("Invalid job version or range count.")
    job = service.get_fetch(tenant_id=tenant_id, fetch_id=fetch_id)
    if job["version"] != expected_version:
        raise OptimisticLockError(
            "Fetch version has changed.", current_version=job["version"]
        )
    if job["source_url"] != approved_url:
        raise SSRFBlockedError("Fetch URL is not the approved source URL.")
    if job["status"] not in {"queued", "streaming", "verifying"}:
        raise DomainValidationError(
            "Fetch cannot currently be run.", code="FETCH_NOT_WRITABLE"
        )
    if job["chunk_size_bytes"] > MAX_RANGE_BYTES:
        raise DomainValidationError("Chunk exceeds the local worker byte limit.")
    # Validate explicit approval without contacting the origin or touching files.
    ApprovedHttpsRangeReader(approved_url, total_bytes=job["total_bytes"], etag=etag)
    name = f"{fetch_id}.part"
    with _open_private_partial(output_dir, name) as artifact:
        updated = service.run_https_resume(
            tenant_id=tenant_id,
            actor_id="f02-local-worker",
            fetch_id=fetch_id,
            expected_version=expected_version,
            approved_url=approved_url,
            etag=etag,
            artifact=artifact,
            max_chunks=max_chunks,
        )
    # Even a verified complete file is private and has not been released.
    return {
        key: updated[key]
        for key in ("id", "status", "version", "bytes_verified", "total_bytes")
    } | {"private_artifact": name}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--fetch", required=True)
    parser.add_argument("--expected-version", required=True, type=int)
    parser.add_argument("--approved-url", required=True)
    parser.add_argument("--etag", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--max-chunks", type=int, default=MAX_RANGES_PER_PASS)
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise OSError("An existing queue database is required.")
        secrets = load_validated_secrets()
        service = ResumableBlake3FetcherService(
            Batch9SqliteDatabase(
                args.database,
                signing_secret=secrets.signing_secret,
                encryption_key=secrets.encryption_key,
            )
        )
        result = run_one(
            service,
            tenant_id=args.tenant,
            fetch_id=args.fetch,
            expected_version=args.expected_version,
            approved_url=args.approved_url,
            etag=args.etag,
            output_dir=args.output_dir,
            max_chunks=args.max_chunks,
        )
    except (
        AuthConfigurationError,
        Batch9Error,
        OSError,
        sqlite3.Error,
        http.client.HTTPException,
    ) as error:
        code = error.code if isinstance(error, Batch9Error) else type(error).__name__
        print(f"F02 worker failed: {code}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
