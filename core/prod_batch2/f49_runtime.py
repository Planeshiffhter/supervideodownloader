"""Local admin-key-authenticated opaque client ciphertext API, never decrypts."""

import asyncio
import base64
import json
import re
from contextlib import closing

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch2.f49_e2ee_stream import E2eeStreamingService, MAX_CIPHERTEXT
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/client-side-e2ee-streaming/streams"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def configure_f49(app, database):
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
        svc = E2eeStreamingService(db)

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
            stream = request.match_info.get("stream")
            index = request.match_info.get("index")
            if request.query:
                raise ValueError("Unexpected query")
            if index is not None:
                if not re.fullmatch(r"[1-9][0-9]{0,3}", index):
                    raise ValueError("Invalid chunk index")
                index = int(index)
            if request.method == "GET":
                if index is not None:
                    return reply(
                        await asyncio.to_thread(
                            svc.get_ciphertext,
                            p.tenant_id,
                            p.actor_id,
                            stream,
                            chunk_index=index,
                        )
                    )
                return reply(
                    await asyncio.to_thread(
                        svc.get_stream, p.tenant_id, stream, actor_id=p.actor_id
                    )
                )
            if (
                request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 360000
            ):
                raise ValueError("Invalid body")
            body = json.loads(
                await asyncio.wait_for(request.read(), timeout=5),
                object_pairs_hook=unique,
            )
            if not isinstance(body, dict):
                raise ValueError("Invalid fields")
            p = await asyncio.to_thread(auth, request)
            if (
                stream is None
                and set(body) == {"client_key_id", "cipher_suite"}
                and request.headers.get("Idempotency-Key")
            ):
                status, doc = await asyncio.to_thread(
                    svc.create_stream,
                    p.tenant_id,
                    p.actor_id,
                    **body,
                    idempotency_key=request.headers["Idempotency-Key"],
                )
                return reply(doc, status)
            if index is not None and set(body) == {
                "nonce_hex",
                "ciphertext_base64",
                "expected_version",
            }:
                nonce = body["nonce_hex"]
                encoded = body["ciphertext_base64"]
                if (
                    not isinstance(nonce, str)
                    or not re.fullmatch(r"[0-9a-f]{24}", nonce)
                    or not isinstance(encoded, str)
                    or len(encoded) > 4 * ((MAX_CIPHERTEXT + 2) // 3)
                ):
                    raise ValueError("Invalid envelope")
                data = base64.b64decode(encoded, validate=True)
                if base64.b64encode(data).decode("ascii") != encoded:
                    raise ValueError("Noncanonical envelope")
                return reply(
                    await asyncio.to_thread(
                        svc.append_ciphertext,
                        p.tenant_id,
                        p.actor_id,
                        stream,
                        chunk_index=index,
                        expected_version=body["expected_version"],
                        nonce=bytes.fromhex(nonce),
                        ciphertext=data,
                    )
                )
            if request.match_info.get("action") == "retire" and set(body) == {
                "expected_version"
            }:
                return reply(
                    await asyncio.to_thread(
                        svc.delete_stream, p.tenant_id, p.actor_id, stream, **body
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
            return reply({"error": {"code": "INVALID_OPAQUE_STREAM"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except OptimisticLockError:
            return reply({"error": {"code": "VERSION_CONFLICT"}}, 409)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{stream}", handle)
    app.router.add_get(BASE + "/{stream}/chunks/{index}", handle)
    app.router.add_post(BASE + "/{stream}/chunks/{index}", handle)
    app.router.add_post(BASE + "/{stream}/{action:retire}", handle)
