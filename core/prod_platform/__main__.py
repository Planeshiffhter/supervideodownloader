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
    serve = commands.add_parser("serve", help="Start the loopback production service")
    serve.add_argument("--database", required=True, type=Path)
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument(
        "--f01-console", action="store_true", help="Mount the F01 console and queue API"
    )
    serve.add_argument("--f02-api", action="store_true", help="Mount the F02 queue API")
    serve.add_argument(
        "--f14-search", action="store_true", help="Mount the F14 workspace search API"
    )
    serve.add_argument(
        "--f11-usage", action="store_true", help="Mount the F11 read-only usage API"
    )
    serve.add_argument(
        "--f20-billing",
        action="store_true",
        help="Mount the admin-only F20 advisory billing API",
    )
    serve.add_argument(
        "--f19-review",
        action="store_true",
        help="Mount the operator-only F19 local export review API",
    )
    serve.add_argument(
        "--f09-rebac", action="store_true", help="Mount local F09 relationship API"
    )
    serve.add_argument(
        "--f22-collab",
        action="store_true",
        help="Mount tenant-shared F22 collaboration API",
    )
    serve.add_argument(
        "--f05-rpc", action="store_true", help="Mount operator F05 JSON-RPC status API"
    )
    serve.add_argument(
        "--f23-analytics",
        action="store_true",
        help="Mount admin-only F23 analytics overview",
    )
    serve.add_argument(
        "--f24-pdf", action="store_true", help="Mount admin-only F24 report export"
    )
    serve.add_argument(
        "--f25-flags",
        action="store_true",
        help="Mount F25 self-evaluation and admin configuration",
    )
    serve.add_argument(
        "--f26-review",
        action="store_true",
        help="Mount read-only F26 comms review counters",
    )
    serve.add_argument(
        "--f27-audit",
        action="store_true",
        help="Mount read-only admin F27 local audit integrity",
    )
    serve.add_argument(
        "--f28-context",
        action="store_true",
        help="Mount admin F28 workspace context reads",
    )
    serve.add_argument(
        "--f29-preview",
        action="store_true",
        help="Mount the F29 stock-voice local preview",
    )
    serve.add_argument(
        "--f30-preview",
        action="store_true",
        help="Mount F30 local single-page OCR preview",
    )
    serve.add_argument(
        "--f31-integrity",
        action="store_true",
        help="Mount read-only F31 catalog integrity checks",
    )
    serve.add_argument(
        "--f32-preview",
        action="store_true",
        help="Mount F32 explicit declarative preview review",
    )
    serve.add_argument(
        "--f33-i18n",
        action="store_true",
        help="Mount F33 workspace localization preview",
    )
    serve.add_argument(
        "--f34-pwa",
        action="store_true",
        help="Mount local offline preference PWA preview",
    )
    serve.add_argument(
        "--f35-review",
        action="store_true",
        help="Mount explicit local product status review",
    )
    serve.add_argument(
        "--f36-routing", action="store_true", help="Mount local topology routing review"
    )
    serve.add_argument(
        "--f37-review",
        action="store_true",
        help="Mount private marketplace draft review",
    )
    serve.add_argument(
        "--f38-workspace",
        action="store_true",
        help="Mount local standalone workspace preview",
    )
    serve.add_argument(
        "--f40-review",
        action="store_true",
        help="Mount local integration evidence review",
    )
    serve.add_argument(
        "--f42-review",
        action="store_true",
        help="Mount local range receipt and synthetic diagnostic",
    )
    serve.add_argument(
        "--f44-review", action="store_true", help="Mount local shard integrity review"
    )
    serve.add_argument(
        "--f45-review",
        action="store_true",
        help="Mount authenticated local dual-hash review",
    )
    serve.add_argument(
        "--f46-review",
        action="store_true",
        help="Mount local swarm manifest and piece review",
    )
    serve.add_argument(
        "--f47-review", action="store_true", help="Mount local creator metadata review"
    )
    serve.add_argument(
        "--f48-review", action="store_true", help="Mount local private fragment review"
    )
    serve.add_argument(
        "--f49-review", action="store_true", help="Mount client ciphertext review"
    )
    serve.add_argument(
        "--f50-review",
        action="store_true",
        help="Mount local mirror fixture integrity review",
    )
    serve.add_argument(
        "--f51-review",
        action="store_true",
        help="Mount fixed region policy review (no network routing)",
    )
    serve.add_argument(
        "--f52-review",
        action="store_true",
        help="Mount private branded intake and watch-folder review",
    )
    serve.add_argument(
        "--f53-review",
        action="store_true",
        help="Mount local held-artifact defensive screening",
    )
    serve.add_argument(
        "--f54-review",
        action="store_true",
        help="Mount private local resumable uploads",
    )
    desktop = commands.add_parser(
        "desktop-review", help="Open native local F39 artifact digest review"
    )
    desktop.add_argument("--database", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "desktop-review":
        from app.services.prod_auth_guard import AuthConfigurationError

        try:
            from core.prod_batch16.f39_native_review import run
            from core.prod_batch16.repositories import DomainValidationError
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch16.f39_native_review":
                raise
            print("Desktop review requires a build containing F39.", file=sys.stderr)
            return 1
        try:
            return run(args.database)
        except (AuthConfigurationError, DomainValidationError, OSError, sqlite3.Error):
            print(
                "Desktop review could not open the configured local database.",
                file=sys.stderr,
            )
            return 1

    if args.command == "serve":
        if not 1 <= args.port <= 65535:
            serve.error("--port must be between 1 and 65535")
        from aiohttp import web

        from app.services.prod_auth_guard import AuthConfigurationError
        from core.prod_platform.runtime import (
            FeatureUnavailableError,
            create_application,
        )

        try:
            app = create_application(
                args.database,
                f01_console=args.f01_console,
                f02_api=args.f02_api,
                f14_search=args.f14_search,
                f11_usage=args.f11_usage,
                f20_billing=args.f20_billing,
                f19_review=args.f19_review,
                f09_rebac=args.f09_rebac,
                f22_collab=args.f22_collab,
                f05_rpc=args.f05_rpc,
                f23_analytics=args.f23_analytics,
                f24_pdf=args.f24_pdf,
                f25_flags=args.f25_flags,
                f26_review=args.f26_review,
                f27_audit=args.f27_audit,
                f28_context=args.f28_context,
                f29_preview=args.f29_preview,
                f30_preview=args.f30_preview,
                f31_integrity=args.f31_integrity,
                f32_preview=args.f32_preview,
                f33_i18n=args.f33_i18n,
                f34_pwa=args.f34_pwa,
                f35_review=args.f35_review,
                f36_routing=args.f36_routing,
                f37_review=args.f37_review,
                f38_workspace=args.f38_workspace,
                f40_review=args.f40_review,
                f42_review=args.f42_review,
                f44_review=args.f44_review,
                f45_review=args.f45_review,
                f46_review=args.f46_review,
                f47_review=args.f47_review,
                f48_review=args.f48_review,
                f49_review=args.f49_review,
                f50_review=args.f50_review,
                f51_review=args.f51_review,
                f52_review=args.f52_review,
                f53_review=args.f53_review,
                f54_review=args.f54_review,
            )
        except (AuthConfigurationError, FeatureUnavailableError) as error:
            print(f"Production serve failed: {error}", file=sys.stderr)
            return 1
        web.run_app(app, host="127.0.0.1", port=args.port)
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
