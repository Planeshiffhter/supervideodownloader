"""Authenticated local TUS 1.0 subset. No S3 URL or payload release."""

import re
from contextlib import closing
from aiohttp import web
from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
    no_store_json,
)
from core.prod_batch3.f54_tus_presign import (
    TusPresignUploadService,
    TUS_RESUMABLE_VERSION,
    MAX_UPLOAD,
    MAX_CHUNK,
)
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/resumable-tus/uploads"


def _integer(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}", value):
        raise DomainValidationError(
            "Invalid numeric upload header.", code="INVALID_HEADER"
        )
    return int(value)


def configure_f54(app, database):
    secrets = load_validated_secrets()

    def principal(request):
        with closing(SqliteAuthRepository(database)) as auth:
            return ProdAuthGuard(auth, secrets).authenticate_request(
                request, required_role="admin"
            )

    def headers(record):
        return {
            "Tus-Resumable": TUS_RESUMABLE_VERSION,
            "Cache-Control": "no-store",
            "Upload-Length": str(record["upload_length"]),
            "Upload-Offset": str(record["upload_offset"]),
            "X-SVD-Upload-Status": record["status"],
            "X-SVD-Version": str(record["version"]),
        }

    async def options(_request):
        return web.Response(
            status=204,
            headers={
                "Tus-Version": TUS_RESUMABLE_VERSION,
                "Tus-Extension": "creation,termination",
                "Tus-Max-Size": str(MAX_UPLOAD),
                "Cache-Control": "no-store",
            },
        )

    async def handler(request):
        try:
            ident = principal(request)
            scope = (ident.tenant_id, ident.actor_id)
            uid = request.match_info.get("upload_id")
            action = request.match_info.get("action")
            method = request.method
            if (
                method in {"POST", "PATCH", "HEAD", "DELETE"}
                and request.headers.get("Tus-Resumable") != TUS_RESUMABLE_VERSION
            ):
                return web.Response(
                    status=412,
                    headers={
                        "Tus-Version": TUS_RESUMABLE_VERSION,
                        "Cache-Control": "no-store",
                    },
                )
            if method in {"POST", "PATCH", "DELETE"} and ident.auth_method != "api_key":
                return no_store_json({"error": "API key required."}, status=403)
            payload = None
            if method == "PATCH":
                if request.content_type != "application/offset+octet-stream":
                    return no_store_json(
                        {"error": "Wrong TUS content type."}, status=415
                    )
                data = bytearray()
                async for chunk in request.content.iter_chunked(65536):
                    data.extend(chunk)
                    if len(data) > MAX_CHUNK:
                        return no_store_json({"error": "Chunk too large."}, status=413)
                payload = bytes(data)
                if principal(request) != ident:
                    return no_store_json({"error": "Credential changed."}, status=403)
            with closing(
                Batch3SqliteDatabase(
                    database,
                    signing_secret=secrets.signing_secret,
                    encryption_key=secrets.encryption_key,
                )
            ) as db:
                svc = TusPresignUploadService(db)
                if method == "POST" and uid is None:
                    if (
                        request.can_read_body
                        or request.headers.get("Upload-Defer-Length")
                        or request.headers.get("Upload-Concat")
                        or request.headers.get("Upload-Metadata")
                    ):
                        return no_store_json(
                            {
                                "error": "Only fixed-length empty creation is implemented."
                            },
                            status=400,
                        )
                    idem = request.headers.get("Idempotency-Key")
                    expected = request.headers.get("X-Expected-SHA256")
                    if not idem or not expected:
                        return no_store_json(
                            {
                                "error": "Idempotency-Key and X-Expected-SHA256 required."
                            },
                            status=400,
                        )
                    _, record = svc.create_upload(
                        *scope,
                        object_key=request.headers.get("X-Object-Label"),
                        upload_length=_integer(request.headers.get("Upload-Length")),
                        expected_sha256=expected,
                        idempotency_key=idem,
                    )
                    actual = svc.get_upload(
                        scope[0], record["upload_id"], actor_id=scope[1]
                    )
                    return web.Response(
                        status=201,
                        headers={
                            **headers(actual),
                            "Location": BASE + "/" + record["upload_id"],
                        },
                    )
                if uid is None:
                    return no_store_json({"uploads": svc.list_uploads(*scope)})
                current = svc.get_upload(scope[0], uid, actor_id=scope[1])
                if method == "HEAD":
                    return web.Response(status=200, headers=headers(current))
                if method == "PATCH":
                    result = svc.append_chunk(
                        *scope,
                        uid,
                        upload_offset=_integer(request.headers.get("Upload-Offset")),
                        chunk_bytes=payload,
                        expected_version=current["version"],
                    )
                    return web.Response(status=204, headers=headers(result))
                if method == "DELETE":
                    svc.delete_upload(*scope, uid, expected_version=current["version"])
                    return web.Response(
                        status=204,
                        headers={
                            "Tus-Resumable": TUS_RESUMABLE_VERSION,
                            "Cache-Control": "no-store",
                        },
                    )
                if action == "integrity":
                    return no_store_json(svc.verify_upload(*scope, uid))
                if action == "presign":
                    # Never emit a fabricated provider URL or verify an internal MAC as S3.
                    return no_store_json(
                        {"error": "PRESIGN_UNAVAILABLE", "release_authorized": False},
                        status=503,
                    )
                return no_store_json(current)
        except AuthGuardError as error:
            return no_store_json({"error": error.code}, status=error.status)
        except ResourceNotFoundError:
            return no_store_json({"error": "NOT_FOUND"}, status=404)
        except OptimisticLockError as error:
            return no_store_json(
                {"error": error.code, "current_version": error.current_version},
                status=409,
            )
        except RateLimitExceededError as error:
            return no_store_json({"error": error.code}, status=429)
        except DomainValidationError as error:
            conflict = {
                "TUS_REPLAY_CONFLICT",
                "TUS_OFFSET_MISMATCH",
                "TUS_UPLOAD_COMPLETED",
                "UPLOAD_INTEGRITY",
                "UPLOAD_INCOMPLETE",
                "IDEMPOTENCY_CONFLICT",
            }
            return no_store_json(
                {"error": error.code}, status=409 if error.code in conflict else 400
            )
        except (ValueError, TypeError):
            return no_store_json({"error": "INVALID_REQUEST"}, status=400)

    async def tus_handler(request):
        result = await handler(request)
        result.headers.setdefault("Tus-Resumable", TUS_RESUMABLE_VERSION)
        result.headers.setdefault("Cache-Control", "no-store")
        return result

    app.router.add_options(BASE, options)
    app.router.add_options(BASE + "/{upload_id}", options)
    app.router.add_get(BASE, tus_handler, allow_head=False)
    app.router.add_post(BASE, tus_handler)
    app.router.add_get(BASE + "/{upload_id}", tus_handler, allow_head=False)
    app.router.add_head(BASE + "/{upload_id}", tus_handler)
    app.router.add_patch(BASE + "/{upload_id}", tus_handler)
    app.router.add_delete(BASE + "/{upload_id}", tus_handler)
    app.router.add_get(BASE + "/{upload_id}/{action:integrity}", tus_handler)
    app.router.add_post(BASE + "/{upload_id}/{action:presign}", tus_handler)
