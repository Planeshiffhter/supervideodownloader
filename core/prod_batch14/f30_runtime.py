"""Explicit authenticated local OCR preview for a caller-supplied PNG."""

from __future__ import annotations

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
from core.prod_batch14.f30_local_ocr import (
    MAX_UPLOAD,
    LocalOcrUnavailable,
    local_preview,
)
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    RateLimitExceededError,
    CircuitOpenError,
)

BASE = "/api/v2/supervideodownloader/r34-neural-ocr-r43-attachment-ingestion"


def configure_f30(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    db = None
    busy = asyncio.Lock()

    async def start(_: web.Application) -> None:
        nonlocal db
        db = await asyncio.to_thread(
            lambda: Batch14SqliteDatabase(
                database, signing_secret=secrets.signing_secret
            )
        )

    def authenticate(request):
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
                request, required_role="operator"
            )

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def preview(request: web.Request) -> web.Response:
        try:
            principal = await asyncio.to_thread(authenticate, request)
            if (
                request.query
                or request.content_type != "image/png"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
            ):
                return error(400, "INVALID_PREVIEW_REQUEST")
            length = request.content_length
            if length is None or not 1 <= length <= MAX_UPLOAD:
                return error(413, "PREVIEW_TOO_LARGE")
            if busy.locked():
                return error(429, "PREVIEW_BUSY")
            async with busy:
                assert db is not None
                await asyncio.to_thread(db.enforce_guards, principal.tenant_id)
                body = await asyncio.wait_for(
                    request.content.readexactly(length), timeout=5
                )
                task = asyncio.create_task(asyncio.to_thread(local_preview, body))
                try:
                    result = await asyncio.shield(task)
                except asyncio.CancelledError:
                    try:
                        await task
                    except Exception:
                        pass
                    raise
        except AuthGuardError as exc:
            return exc.to_response()
        except (DomainValidationError, asyncio.IncompleteReadError, TimeoutError):
            return error(400, "INVALID_PNG")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except (LocalOcrUnavailable, CircuitOpenError):
            return error(503, "LOCAL_OCR_UNAVAILABLE")
        return web.json_response(
            result,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    app.on_startup.append(start)
    app.router.add_post(BASE + "/preview", preview)
