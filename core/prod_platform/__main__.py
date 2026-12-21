"""Production database maintenance commands."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from core.prod_platform.migrations import apply_all_migrations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    migrate = commands.add_parser("migrate", help="Apply the production SQLite schema")
    migrate.add_argument("--database", required=True, type=Path)
    args = parser.parse_args(argv)

    try:
        report = apply_all_migrations(args.database)
    except (OSError, sqlite3.Error) as error:
        print(f"Production migration failed: {error}", file=sys.stderr)
        return 1

    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
