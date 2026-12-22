"""Trusted local F02-to-F08 scan handoff. No release or arbitrary input path."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.f02_worker import _open_private_partial
from core.prod_batch9.repositories import (
    Batch9Error,
    Batch9SqliteDatabase,
    DomainValidationError,
    canonical_json,
    sha256_hex,
)


def scan_verified(
    service,
    scanner,
    *,
    tenant_id: str,
    fetch_id: str,
    expected_version: int,
    scanner_id: str,
    policy_version: int,
    output_dir: Path,
):
    """Re-open the exact private job file, bind scan to verified bytes and policy."""
    if not re.fullmatch(r"f02_[0-9a-f]{24}", fetch_id):
        raise DomainValidationError("Invalid F02 job identifier.")
    if not isinstance(scanner_id, str) or not scanner_id.strip():
        raise DomainValidationError("Scanner identifier required.")
    if any(type(v) is not int or v < 1 for v in (expected_version, policy_version)):
        raise DomainValidationError("Positive fetch and policy versions required.")
    identity = service.verified_artifact_identity(
        tenant_id=tenant_id,
        fetch_id=fetch_id,
        expected_version=expected_version,
    )
    request_key = sha256_hex(
        canonical_json(
            {
                **identity,
                "scanner_id": scanner_id,
                "policy_version": policy_version,
            }
        ).encode()
    )
    with _open_private_partial(output_dir, f"{fetch_id}.part", create=False) as stream:
        receipt = scanner.scan_stream(
            tenant_id=identity["tenant_id"],
            actor_id="f02-scan-operator",
            scanner_id=scanner_id,
            artifact_name=fetch_id,
            artifact=stream,
            size_bytes=identity["size_bytes"],
            expected_sha256=identity["sha256"],
            expected_policy_version=policy_version,
            idempotency_key=request_key,
        )
    # The scanner receipt is only evidence. A separate release policy is required.
    return {
        "fetch_id": fetch_id,
        "fetch_version": expected_version,
        "record_id": receipt["record_id"],
        "verdict": receipt["verdict"],
        "release_status": "held",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--fetch", required=True)
    parser.add_argument("--expected-version", required=True, type=int)
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--policy-version", required=True, type=int)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        from core.prod_batch10.f08_malware_quarantine import (
            MalwareQuarantineScannerService,
        )
        from core.prod_batch10.repositories import Batch10Error, Batch10SqliteDatabase
    except ImportError:
        print("A composed build containing F02 and F08 is required.", file=sys.stderr)
        return 1
    try:
        if not args.database.is_file():
            raise OSError("Existing queue database required.")
        secrets = load_validated_secrets()
        kwargs = dict(
            signing_secret=secrets.signing_secret, encryption_key=secrets.encryption_key
        )
        service = ResumableBlake3FetcherService(
            Batch9SqliteDatabase(args.database, **kwargs)
        )
        scanner = MalwareQuarantineScannerService(
            Batch10SqliteDatabase(args.database, **kwargs)
        )
        result = scan_verified(
            service,
            scanner,
            tenant_id=args.tenant,
            fetch_id=args.fetch,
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
