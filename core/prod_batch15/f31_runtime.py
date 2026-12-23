"""Read-only admin catalog-integrity endpoint; no deployment or filesystem input."""

import asyncio
from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch15.f31_sovereign_deploy import SovereignDeployBundleService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    RateLimitExceededError,
    CircuitOpenError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/air-gapped-sovereign-docker-helm-bundle/releases"


def configure_f31(app: web.Application, database: Path):
    secrets = load_validated_secrets()
    svc = None

    async def start(_: web.Application):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: SovereignDeployBundleService(
                Batch15SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def read(request):
        with closing(SqliteAuthRepository(database)) as repo:
            key = request.headers.get("X-API-Key", "").strip()
            if (
                request.headers.get("Authorization")
                or not key
                or repo.lookup_api_key(key) is None
            ):
                raise AuthGuardError(
                    401, "UNAUTHENTICATED", "Explicit API key required."
                )
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )
        if request.query:
            raise AuthGuardError(400, "INVALID_QUERY", "No query parameters accepted.")
        assert svc is not None
        return svc.verify_attestation(
            principal.tenant_id, request.match_info["release_id"]
        )

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def integrity(request):
        try:
            result = await asyncio.to_thread(read, request)
        except AuthGuardError as exc:
            return exc.to_response()
        except ResourceNotFoundError:
            return error(404, "NOT_FOUND")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return error(503, "SERVICE_UNAVAILABLE")
        return web.json_response(result, headers={"Cache-Control": "no-store"})

    app.on_startup.append(start)
    app.router.add_get(BASE + "/{release_id}/integrity", integrity)
