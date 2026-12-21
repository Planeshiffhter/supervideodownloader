"""Production database maintenance and local HTTP commands."""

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
    backup = commands.add_parser("backup", help="Create a verified SQLite snapshot")
    backup.add_argument("--database", required=True, type=Path)
    backup.add_argument("--output", required=True, type=Path)
    serve = commands.add_parser(
        "serve", help="Start the loopback production health service"
    )
    serve.add_argument("--database", required=True, type=Path)
    serve.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)

    if args.command == "serve":
        if not 1 <= args.port <= 65535:
            serve.error("--port must be between 1 and 65535")
        from aiohttp import web

        from core.prod_platform.runtime import create_application

        web.run_app(create_application(args.database), host="127.0.0.1", port=args.port)
        return 0

    try:
        if args.command == "backup":
            from core.prod_platform.backup import backup_database

            backup_database(args.database, args.output)
            report = {"database": str(args.database), "backup": str(args.output)}
        else:
            report = apply_all_migrations(args.database)
    except (OSError, sqlite3.Error) as error:
        operation = "migration" if args.command == "migrate" else "backup"
        print(f"Production {operation} failed: {error}", file=sys.stderr)
        return 1

    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
