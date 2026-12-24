"""Read-only local receipt status and synthetic diagnostic; no byte serving."""

import asyncio
from contextlib import closing

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch1.f42_nvme_prefetch import NvmeByteRangePrefetchService
from core.prod_batch1.f42_fixture_cache import diagnostic
from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/nvme-byte-range-prefetch-proxy"


def configure_f42(app, database):
    secrets = load_validated_secrets()

    db = None
    svc = None

    async def start(application):
        nonlocal db, svc
        db = await asyncio.to_thread(
            Batch1SqliteDatabase, database, signing_secret=secrets.signing_secret
        )
        svc = NvmeByteRangePrefetchService(db)

    async def stop(application):
        if db is not None:
            await asyncio.to_thread(db.close)

    def auth(request):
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
            return ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )

    def review(principal, ident):
        assert svc is not None
        return svc.get_range(principal.tenant_id, ident, principal.actor_id)

    def reply(doc, status=200):
        return web.json_response(
            doc,
            status=status,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    async def handle(request):
        try:
            p = await asyncio.to_thread(auth, request)
            if request.query:
                raise DomainValidationError("Unexpected query")
            if request.match_info.route.name == "f42_diagnostic":
                return reply(await asyncio.to_thread(diagnostic))
            return reply(
                await asyncio.to_thread(review, p, request.match_info["range_id"])
            )
        except AuthGuardError as exc:
            return exc.to_response()
        except DomainValidationError:
            return reply({"error": {"code": "INVALID_REVIEW"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
    app.router.add_get(BASE + "/ranges/{range_id}", handle)
    app.router.add_get(BASE + "/synthetic-diagnostic", handle, name="f42_diagnostic")
