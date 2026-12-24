"""Admin-authenticated local metadata import; never accepts provider credentials."""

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
from core.prod_batch2.f47_oauth_archive import CreatorOAuthArchiveService
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/creator-oauth-archive-importer/archives"


def unique(pairs):
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("Duplicate field")
    return doc


def configure_f47(app, database):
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
        svc = CreatorOAuthArchiveService(db)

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
            archive = request.match_info.get("archive")
            action = request.match_info.get("action")
            if request.method == "GET" and action == "items":
                if (
                    set(request.query) - {"after"}
                    or len(request.query.getall("after", [])) > 1
                ):
                    raise ValueError("Invalid query")
                items = await asyncio.to_thread(
                    svc.list_local_items,
                    p.tenant_id,
                    p.actor_id,
                    archive,
                    after=request.query.get("after", ""),
                )
                return reply(
                    {
                        "items": items,
                        "next_after": items[-1]["item_id"]
                        if len(items) == 100
                        else None,
                    }
                )
            if request.query:
                raise ValueError("Unexpected query")
            if request.method == "GET":
                return reply(
                    await asyncio.to_thread(
                        svc.get_archive, p.tenant_id, archive, actor_id=p.actor_id
                    )
                )
            if (
                request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 262144
            ):
                raise ValueError("Invalid body")
            body = json.loads(
                await asyncio.wait_for(request.read(), timeout=5),
                object_pairs_hook=unique,
            )
            if not isinstance(body, dict):
                raise ValueError("Invalid fields")
            p = await asyncio.to_thread(auth, request)
            key = request.headers.get("Idempotency-Key", "")
            if archive is None:
                if (
                    set(body)
                    != {
                        "platform",
                        "channel_id",
                        "requested_scope",
                        "local_permission",
                        "local_limit",
                    }
                    or not key
                ):
                    raise ValueError("Invalid fields")
                status, doc = await asyncio.to_thread(
                    svc.create_archive,
                    p.tenant_id,
                    p.actor_id,
                    platform=body["platform"],
                    channel_id=body["channel_id"],
                    consent_scope=body["requested_scope"],
                    consent_granted=body["local_permission"],
                    quota_remaining=body["local_limit"],
                    idempotency_key=key,
                )
                return reply(doc, status)
            if action == "items" and set(body) == {"items", "expected_version"} and key:
                return reply(
                    await asyncio.to_thread(
                        svc.import_local_metadata,
                        p.tenant_id,
                        p.actor_id,
                        archive,
                        **body,
                        idempotency_key=key,
                    )
                )
            if action in ("revoke", "retire") and set(body) == {"expected_version"}:
                method = (
                    svc.revoke_consent if action == "revoke" else svc.delete_archive
                )
                return reply(
                    await asyncio.to_thread(
                        method, p.tenant_id, p.actor_id, archive, **body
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
            return reply({"error": {"code": "INVALID_LOCAL_ARCHIVE"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except OptimisticLockError:
            return reply({"error": {"code": "VERSION_CONFLICT"}}, 409)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{archive}", handle)
    app.router.add_get(BASE + "/{archive}/{action:items}", handle)
    app.router.add_post(BASE + "/{archive}/{action:items|revoke|retire}", handle)
