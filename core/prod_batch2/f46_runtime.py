"""Local authenticated manifest and piece review, without outbound connections."""

import asyncio
import json
from contextlib import closing

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch2.f46_bt_webseed import BitTorrentWebSeedService
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/bittorrent-webseed-hybrid-swarm/reviews"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def configure_f46(app, database):
    secrets = load_validated_secrets()
    db = None
    svc = None

    async def start(_):
        nonlocal db, svc
        db = await asyncio.to_thread(
            Batch2SqliteDatabase,
            database,
            signing_secret=secrets.signing_secret,
            encryption_key=secrets.encryption_key,
        )
        svc = BitTorrentWebSeedService(db)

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
            swarm = request.match_info.get("swarm")
            if request.method == "GET":
                return reply(
                    await asyncio.to_thread(
                        svc.get_swarm, p.tenant_id, swarm, actor_id=p.actor_id
                    )
                )
            if (
                request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 1024 * 1024
            ):
                raise ValueError("Invalid body")
            raw = await asyncio.wait_for(request.read(), timeout=5)
            p = await asyncio.to_thread(auth, request)
            if swarm is None:
                if request.content_type != "application/json" or len(raw) > 300000:
                    raise ValueError("Invalid manifest body")
                body = json.loads(raw, object_pairs_hook=unique)
                if not isinstance(body, dict) or set(body) != {
                    "info_hash_sha256",
                    "tracker_url",
                    "webseed_url",
                    "bytes_total",
                    "piece_size_bytes",
                    "piece_hashes_sha256",
                }:
                    raise ValueError("Invalid fields")
                key = request.headers.get("Idempotency-Key", "")
                if not 1 <= len(key) <= 128:
                    raise ValueError("Expected key")
                status, doc = await asyncio.to_thread(
                    svc.create_swarm,
                    p.tenant_id,
                    p.actor_id,
                    **body,
                    idempotency_key=key,
                )
                return reply(doc, status)
            if request.content_type != "application/octet-stream":
                raise ValueError("Expected octet-stream")
            version = request.headers.get("X-Expected-Version", "")
            index = request.match_info["index"]
            if (
                not index.isascii()
                or not index.isdecimal()
                or len(index) > 4
                or not version.isascii()
                or not version.isdecimal()
                or len(version) > 19
            ):
                raise ValueError("Invalid piece index/version")
            doc = await asyncio.to_thread(
                svc.ingest_verified_piece,
                p.tenant_id,
                p.actor_id,
                swarm,
                piece_index=int(index),
                expected_version=int(version),
                source=request.headers.get("X-Declared-Source", ""),
                piece_bytes=raw,
            )
            return reply(doc)
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return reply({"error": {"code": "INVALID_SWARM_REVIEW"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except OptimisticLockError:
            return reply({"error": {"code": "VERSION_CONFLICT"}}, 409)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{swarm}", handle)
    app.router.add_post(BASE + "/{swarm}/pieces/{index}", handle)
