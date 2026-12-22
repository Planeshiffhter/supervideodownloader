"""Trusted local F01-to-F08 handoff of the exact held private artifact."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    Batch9Error,
    Batch9SqliteDatabase,
    DomainValidationError,
    canonical_json,
    sha256_hex,
)


@contextmanager
def open_held_file(directory: Path, filename: str, size: int):
    """Read one exact private regular file, rejecting links and insecure modes."""
    if (
        not isinstance(filename, str)
        or Path(filename).name != filename
        or filename in {"", ".", ".."}
    ):
        raise DomainValidationError("Artifact filename must be a single local name.")
    if os.name != "posix":
        raise DomainValidationError("Private POSIX artifact access required.")
    import fcntl

    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dirfd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise DomainValidationError("Artifact directory is not private.")
        fd = os.open(
            filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
                or info.st_size != size
            ):
                raise DomainValidationError(
                    "Artifact file is not an exact private regular file."
                )
            fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield stream
            after = os.fstat(stream.fileno())
            current = os.stat(filename, dir_fd=dirfd, follow_symlinks=False)
            if (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
                after.st_nlink,
            ) != (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink) or (
                current.st_dev,
                current.st_ino,
            ) != (info.st_dev, info.st_ino):
                raise DomainValidationError(
                    "Private artifact changed during scan; remains held."
                )
    finally:
        os.close(dirfd)


def scan_verified(
    service,
    scanner,
    *,
    tenant_id: str,
    transfer_id: str,
    expected_version: int,
    scanner_id: str,
    policy_version: int,
    output_dir: Path,
):
    if not isinstance(transfer_id, str) or not re.fullmatch(
        r"f01_tx_[0-9a-f]{16}", transfer_id
    ):
        raise DomainValidationError("Invalid F01 transfer ID.")
    if not isinstance(scanner_id, str) or not scanner_id.strip():
        raise DomainValidationError("Scanner identifier required.")
    if any(type(v) is not int or v < 1 for v in (expected_version, policy_version)):
        raise DomainValidationError("Positive transfer and policy versions required.")
    identity = service.verified_artifact_identity(
        tenant_id=tenant_id, transfer_id=transfer_id, expected_version=expected_version
    )
    key = sha256_hex(
        canonical_json(
            {
                **identity,
                "scanner_id": scanner_id,
                "policy_version": policy_version,
            }
        ).encode()
    )
    with open_held_file(
        output_dir, transfer_id + ".bin", identity["size_bytes"]
    ) as stream:
        receipt = scanner.scan_stream(
            tenant_id=identity["tenant_id"],
            actor_id="f01-scan-operator",
            scanner_id=scanner_id,
            artifact_name=transfer_id,
            artifact=stream,
            size_bytes=identity["size_bytes"],
            expected_sha256=identity["sha256"],
            expected_policy_version=policy_version,
            idempotency_key=key,
        )
    # There is no release workflow. Check that retained job identity is still current.
    if (
        service.verified_artifact_identity(
            tenant_id=tenant_id,
            transfer_id=transfer_id,
            expected_version=expected_version,
        )
        != identity
    ):
        raise DomainValidationError("Artifact identity changed; remains held.")
    return {
        "transfer_id": transfer_id,
        "transfer_version": expected_version,
        "record_id": receipt["record_id"],
        "verdict": receipt["verdict"],
        "release_status": "held",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--transfer", required=True)
    parser.add_argument("--expected-version", type=int, required=True)
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--policy-version", type=int, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        from core.prod_batch10.f08_malware_quarantine import (
            MalwareQuarantineScannerService,
        )
        from core.prod_batch10.repositories import Batch10Error, Batch10SqliteDatabase
    except ImportError:
        print("A composed F01 and F08 build is required.", file=sys.stderr)
        return 1
    try:
        if not args.database.is_file():
            raise OSError("Existing queue database required.")
        secret = load_validated_secrets()
        kwargs = dict(
            signing_secret=secret.signing_secret, encryption_key=secret.encryption_key
        )
        result = scan_verified(
            MultiStreamQuicAcceleratorService(
                Batch9SqliteDatabase(args.database, **kwargs)
            ),
            MalwareQuarantineScannerService(
                Batch10SqliteDatabase(args.database, **kwargs)
            ),
            tenant_id=args.tenant,
            transfer_id=args.transfer,
            expected_version=args.expected_version,
            scanner_id=args.scanner,
            policy_version=args.policy_version,
            output_dir=args.output_dir,
        )
    except (
        AuthConfigurationError,
        Batch9Error,
        Batch10Error,
        OSError,
        sqlite3.Error,
    ) as error:
        print(f"Scan failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
