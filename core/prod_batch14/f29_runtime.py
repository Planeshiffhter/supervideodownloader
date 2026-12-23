"""Explicit authenticated local stock-voice preview, with no command execution."""

from __future__ import annotations

import asyncio
import hashlib
from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch14.f29_local_tts import LocalVoiceUnavailable, local_preview
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    RateLimitExceededError,
    CircuitOpenError,
)

BASE = "/api/v2/supervideodownloader/r02-multilingual-tts-r10-voice-command-mode"


def configure_f29(app: web.Application, database: Path) -> None:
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
            if request.query or request.content_type != "application/json":
                return error(400, "INVALID_PREVIEW_REQUEST")
            if request.content_length is None or request.content_length > 2048:
                return error(413, "PREVIEW_TOO_LARGE")
            body = await request.json()
            if (
                not isinstance(body, dict)
                or set(body) != {"text", "locale", "voice_id"}
                or body["locale"] != "en-US"
                or body["voice_id"] != "stock-slt"
            ):
                return error(400, "UNSUPPORTED_PREVIEW")
            if busy.locked():
                return error(429, "PREVIEW_BUSY")
            async with busy:
                assert db is not None
                await asyncio.to_thread(db.enforce_guards, principal.tenant_id)
                # Shield and drain the process even when a local client disconnects.
                task = asyncio.create_task(
                    asyncio.to_thread(local_preview, body["text"])
                )
                try:
                    audio = await asyncio.shield(task)
                except asyncio.CancelledError:
                    try:
                        await task
                    except Exception:
                        pass
                    raise
        except AuthGuardError as exc:
            return exc.to_response()
        except (ValueError, UnicodeError, DomainValidationError):
            return error(400, "INVALID_PREVIEW_REQUEST")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except (LocalVoiceUnavailable, CircuitOpenError):
            return error(503, "LOCAL_VOICE_UNAVAILABLE")
        return web.Response(
            body=audio,
            content_type="audio/wav",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Audio-SHA256": hashlib.sha256(audio).hexdigest(),
            },
        )

    app.on_startup.append(start)
    app.router.add_post(BASE + "/preview", preview)
