"""Authenticated read-only F11 source usage reporting for composed builds."""

import asyncio
from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch11.f11_r07_telemetry_metering import TelemetryMeteringService
from core.prod_batch11.repositories import (
    Batch11Error,
    CircuitOpenError,
    RateLimitExceededError,
)

USAGE_PATH = "/api/v2/supervideodownloader/r07-telemetry-error-usage-metering-hook/transfer-usage"


def mount_transfer_usage_routes(
    app: web.Application, guard: ProdAuthGuard, service: TelemetryMeteringService
):
    async def usage(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request)
            if set(request.query) != {"start_date", "end_date"} or any(
                len(request.query.getall(field)) != 1
                for field in ("start_date", "end_date")
            ):
                return no_store_json({"code": "INVALID_DATE_RANGE"}, status=400)
            result = await asyncio.to_thread(
                service.transfer_usage_snapshot,
                principal.tenant_id,
                start_date=request.query["start_date"],
                end_date=request.query["end_date"],
            )
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except (CircuitOpenError, RateLimitExceededError) as error:
            response = no_store_json(
                {"code": error.code},
                status=429 if isinstance(error, RateLimitExceededError) else 503,
            )
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        except Batch11Error as error:
            return no_store_json({"code": error.code}, status=400)
        return no_store_json(result)

    app.router.add_get(USAGE_PATH, usage)


def main(argv=None):
    import argparse
    import sqlite3
    import sys
    from contextlib import closing
    from pathlib import Path
    from app.services.prod_auth_guard import (
        AuthConfigurationError,
        SqliteAuthRepository,
        load_validated_secrets,
    )
    from core.prod_batch11.repositories import Batch11SqliteDatabase

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port.")
    try:
        if not args.database.is_file():
            raise OSError("Existing composed database required.")
        secrets = load_validated_secrets()
        db = Batch11SqliteDatabase(args.database)
        with closing(db.connect()) as conn:
            for table in ("svd_b9_usage_ledger", "svd_b10_usage_ledger"):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")
        with closing(SqliteAuthRepository(args.database)) as auth:
            app = web.Application()
            mount_transfer_usage_routes(
                app,
                ProdAuthGuard(auth, secrets),
                TelemetryMeteringService(db, signing_secret=secrets.signing_secret),
            )
            web.run_app(app, host="127.0.0.1", port=args.port)
    except (AuthConfigurationError, OSError, sqlite3.Error) as error:
        print(f"Usage listener failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
