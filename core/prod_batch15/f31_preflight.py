"""Operator CLI: verify a local OCI layout against a catalog draft."""

import argparse
import json
import sys
import sqlite3
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch15.f31_sovereign_deploy import SovereignDeployBundleService
from core.prod_batch15.repositories import Batch15SqliteDatabase, Batch15Error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--expected-version", type=int, required=True)
    parser.add_argument("--layout", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file() or args.database.is_symlink():
            raise ValueError("Existing database file required.")
        secrets = load_validated_secrets()
        svc = SovereignDeployBundleService(
            Batch15SqliteDatabase(args.database, signing_secret=secrets.signing_secret)
        )
        report = svc.verify_local_release(
            args.tenant,
            args.release,
            args.layout,
            expected_version=args.expected_version,
        )
    except (Batch15Error, AuthConfigurationError, OSError, ValueError, sqlite3.Error):
        print(
            "OCI preflight failed; no deployment authorization issued.", file=sys.stderr
        )
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
