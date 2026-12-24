"""Authenticated private fragment retention and integrity review; no playback endpoint."""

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
from core.prod_batch2.f48_live_ingest import LiveStreamIngestService
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/growing-file-live-stream-ingest/reviews"


def unique(pairs):
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("Duplicate field")
    return doc


def configure_f48(app, database):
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
        svc = LiveStreamIngestService(db)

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
            ingest = request.match_info.get("ingest")
            action = request.match_info.get("action")
            if request.query:
                raise ValueError("Unexpected query")
            if request.method == "GET":
                if action == "integrity":
                    return reply(
                        await asyncio.to_thread(
                            svc.inspect_retention, p.tenant_id, p.actor_id, ingest
                        )
                    )
                return reply(
                    await asyncio.to_thread(
                        svc.get_ingest, p.tenant_id, ingest, actor_id=p.actor_id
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
            if action == "fragment":
                version = request.headers.get("X-Expected-Version", "")
                sequence = request.headers.get("X-Moof-Sequence", "")
                if (
                    request.content_type != "application/octet-stream"
                    or not version.isascii()
                    or not version.isdecimal()
                    or len(version) > 19
                    or not sequence.isascii()
                    or not sequence.isdecimal()
                    or len(sequence) > 4
                ):
                    raise ValueError("Invalid fragment headers")
                doc = await asyncio.to_thread(
                    svc.append_moof_checkpoint,
                    p.tenant_id,
                    p.actor_id,
                    ingest,
                    payload_bytes=raw,
                    expected_version=int(version),
                    moof_sequence=int(sequence),
                )
                return reply(doc)
            if request.content_type != "application/json" or len(raw) > 8192:
                raise ValueError("Invalid metadata body")
            body = json.loads(raw, object_pairs_hook=unique)
            if not isinstance(body, dict):
                raise ValueError("Invalid fields")
            if (
                ingest is None
                and set(body) == {"stream_name", "source_url"}
                and request.headers.get("Idempotency-Key")
            ):
                status, doc = await asyncio.to_thread(
                    svc.create_ingest,
                    p.tenant_id,
                    p.actor_id,
                    **body,
                    idempotency_key=request.headers["Idempotency-Key"],
                )
                return reply(doc, status)
            if action == "retire" and set(body) == {"expected_version"}:
                return reply(
                    await asyncio.to_thread(
                        svc.delete_ingest, p.tenant_id, p.actor_id, ingest, **body
                    )
                )
            raise ValueError("Invalid fields")
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return reply({"error": {"code": "INVALID_FRAGMENT_REVIEW"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except OptimisticLockError:
            return reply({"error": {"code": "VERSION_CONFLICT"}}, 409)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{ingest}", handle)
    app.router.add_get(BASE + "/{ingest}/{action:integrity}", handle)
    app.router.add_post(BASE + "/{ingest}/{action:fragment|retire}", handle)
