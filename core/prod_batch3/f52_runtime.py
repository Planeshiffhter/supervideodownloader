"""Authenticated private intake; no public serving, download, or release."""

from contextlib import closing
from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
    no_store_json,
)
from core.prod_batch3.f52_branded_portal import (
    BrandedPortalWatchFolderService,
    MAX_FILE,
)
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    OptimisticLockError,
)

BASE = "/api/v2/supervideodownloader/branded-portal/portals"


def configure_f52(app, database):
    secrets = load_validated_secrets()

    def principal(request):
        with closing(SqliteAuthRepository(database)) as auth:
            return ProdAuthGuard(auth, secrets).authenticate_request(
                request, required_role="admin"
            )

    async def handler(request):
        try:
            identity = principal(request)
            tenant, actor = identity.tenant_id, identity.actor_id
            pid = request.match_info.get("portal_id")
            action = request.match_info.get("action")
            body = None
            payload = None
            if request.method == "POST":
                if identity.auth_method != "api_key":
                    return no_store_json({"error": "API key required."}, status=403)
                if action == "upload":
                    if request.content_type != "application/octet-stream":
                        return no_store_json(
                            {"error": "Expected raw bytes."}, status=415
                        )
                    data = bytearray()
                    async for chunk in request.content.iter_chunked(65536):
                        data.extend(chunk)
                        if len(data) > MAX_FILE:
                            return no_store_json(
                                {"error": "Fixture too large."}, status=413
                            )
                    payload = bytes(data)
                else:
                    if request.content_type != "application/json":
                        return no_store_json({"error": "Expected JSON."}, status=415)
                    body = await request.json()
                    if not isinstance(body, dict):
                        return no_store_json({"error": "Invalid fields."}, status=400)
                if principal(request) != identity:
                    return no_store_json({"error": "Credential changed."}, status=403)
            with closing(
                Batch3SqliteDatabase(
                    database,
                    signing_secret=secrets.signing_secret,
                    encryption_key=secrets.encryption_key,
                )
            ) as db:
                svc = BrandedPortalWatchFolderService(db)
                if request.method == "GET":
                    if pid is None:
                        return no_store_json(
                            {"portals": svc.list_portals(tenant, actor)}
                        )
                    if action == "uploads":
                        return no_store_json(
                            {"uploads": svc.list_uploads(tenant, pid, actor_id=actor)}
                        )
                    return no_store_json(svc.get_portal(tenant, pid, actor_id=actor))
                if pid is None:
                    if set(body) != {
                        "portal_slug",
                        "brand_name",
                        "watch_subdir",
                        "quota_bytes",
                    } or not request.headers.get("Idempotency-Key"):
                        return no_store_json(
                            {"error": "Invalid fields or missing idempotency key."},
                            status=400,
                        )
                    status, result = svc.create_portal(
                        tenant,
                        actor,
                        **body,
                        idempotency_key=request.headers.get("Idempotency-Key"),
                        rebac_policy="org_admin",
                    )
                    return no_store_json(result, status=status)
                if action == "upload":
                    return no_store_json(
                        svc.ingest_upload(
                            tenant,
                            actor,
                            pid,
                            filename=request.headers.get("X-Filename"),
                            payload_bytes=payload,
                            expected_version=int(
                                request.headers.get("X-Expected-Version", "0")
                            ),
                        )
                    )
                if set(body) != {"expected_version"}:
                    return no_store_json(
                        {"error": "Invalid expected version."}, status=400
                    )
                if action == "scan":
                    return no_store_json(
                        svc.scan_watch_folder(
                            tenant,
                            actor,
                            pid,
                            expected_version=body["expected_version"],
                        )
                    )
                if action == "retire":
                    return no_store_json(
                        svc.delete_portal(
                            tenant,
                            actor,
                            pid,
                            expected_version=body["expected_version"],
                        )
                    )
                return no_store_json({"error": "Unknown operation."}, status=404)
        except AuthGuardError as error:
            return no_store_json({"error": error.code}, status=error.status)
        except ResourceNotFoundError:
            return no_store_json({"error": "NOT_FOUND"}, status=404)
        except OptimisticLockError as error:
            return no_store_json(
                {"error": error.code, "current_version": error.current_version},
                status=409,
            )
        except DomainValidationError as error:
            return no_store_json(
                {"error": error.code},
                status=409
                if error.code
                in {"UPLOAD_CONFLICT", "PORTAL_CONFLICT", "IDEMPOTENCY_CONFLICT"}
                else 400,
            )
        except (ValueError, TypeError):
            return no_store_json({"error": "INVALID_REQUEST"}, status=400)
        except OSError:
            return no_store_json(
                {"error": "PRIVATE_WATCH_FOLDER_UNAVAILABLE"}, status=409
            )

    from core.prod_batch3.f52_ui import configure_f52_ui

    configure_f52_ui(app)
    app.router.add_get(BASE, handler)
    app.router.add_post(BASE, handler)
    app.router.add_get(BASE + "/{portal_id}", handler)
    app.router.add_get(BASE + "/{portal_id}/{action:uploads}", handler)
    app.router.add_post(BASE + "/{portal_id}/{action:upload|scan|retire}", handler)
