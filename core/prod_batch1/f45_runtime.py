"""Authenticated local hash review, no storage access or payload retrieval."""

import asyncio
from contextlib import closing

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch1.f45_blake3_dedup import Blake3DeduplicatorService
from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/blake3-content-hash-deduplicator/receipts"


def configure_f45(app, database):
    secrets = load_validated_secrets()
    db = None
    svc = None

    async def start(_):
        nonlocal db, svc
        db = await asyncio.to_thread(
            Batch1SqliteDatabase, database, signing_secret=secrets.signing_secret
        )
        svc = Blake3DeduplicatorService(db)

    async def stop(_):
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

    def reply(doc, status=200):
        return web.json_response(
            doc,
            status=status,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    async def handle(request):
        try:
            p = await asyncio.to_thread(auth, request)
            assert svc is not None
            if request.query:
                raise ValueError("Unexpected query")
            if request.method == "GET":
                return reply(
                    await asyncio.to_thread(
                        svc.get_chunk,
                        p.tenant_id,
                        request.match_info["chunk_id"],
                        actor_id=p.actor_id,
                    )
                )
            key = request.headers.get("Idempotency-Key", "")
            if (
                not 1 <= len(key) <= 128
                or request.content_type != "application/octet-stream"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 1024 * 1024
            ):
                raise ValueError("Invalid body")
            raw = await asyncio.wait_for(request.read(), timeout=5)
            p = await asyncio.to_thread(auth, request)
            status, doc = await asyncio.to_thread(
                svc.ingest_chunk,
                p.tenant_id,
                p.actor_id,
                data_bytes=raw,
                storage_uri="https://local.invalid/hash-review",
                idempotency_key=key,
            )
            return reply(doc, status)
        except AuthGuardError as exc:
            return exc.to_response()
        except (ValueError, TimeoutError, DomainValidationError):
            return reply({"error": {"code": "INVALID_HASH_REVIEW"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{chunk_id}", handle)
