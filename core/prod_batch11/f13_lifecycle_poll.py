"""Poll one authorized local F01/F02/F08 outbox into queued F13 workflow runs."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch11.f13_r03_cloudevents_bridge import (
    CloudEventsWorkflowBridgeService,
)
from core.prod_batch11.repositories import Batch11Error, Batch11SqliteDatabase


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--bridge", required=True)
    parser.add_argument("--expected-version", type=int, required=True)
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise OSError("An existing composed database is required.")
        secret = load_validated_secrets()
        service = CloudEventsWorkflowBridgeService(
            Batch11SqliteDatabase(args.database), signing_secret=secret.signing_secret
        )
        result = service.poll_lifecycle(
            args.tenant,
            args.bridge,
            expected_version=args.expected_version,
            limit=args.limit,
        )
    except (AuthConfigurationError, Batch11Error, OSError, sqlite3.Error) as error:
        print(f"Poll failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
