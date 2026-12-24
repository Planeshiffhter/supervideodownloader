"""Authenticated local fixture review. No remote fetching or release."""

from contextlib import closing
from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
    no_store_json,
)
from core.prod_batch2.f50_local_review import LocalMirrorReview, MAX_BYTES
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/adaptive-multi-mirror-failover/reviews"


def configure_f50(app, database):
    secrets = load_validated_secrets()

    def authenticate(request):
        with closing(SqliteAuthRepository(database)) as auth:
            return ProdAuthGuard(auth, secrets).authenticate_request(
                request, required_role="admin"
            )

    async def handler(request):
        try:
            principal = authenticate(request)
            scope = (principal.tenant_id, principal.actor_id)
            if request.method == "POST" and principal.auth_method != "api_key":
                return no_store_json(
                    {"error": "Explicit API key required."}, status=403
                )
            with closing(
                Batch2SqliteDatabase(
                    database,
                    signing_secret=secrets.signing_secret,
                    encryption_key=secrets.encryption_key,
                )
            ) as db:
                svc = LocalMirrorReview(db)
                rid = request.match_info.get("review_id")
                candidate = request.match_info.get("candidate")
                if request.method == "GET":
                    return no_store_json(svc.get(*scope, rid))
                if candidate is not None:
                    if request.content_type != "application/octet-stream":
                        return no_store_json(
                            {"error": "Expected raw fixture bytes."}, status=415
                        )
                    payload = bytearray()
                    async for chunk in request.content.iter_chunked(65536):
                        payload.extend(chunk)
                        if len(payload) > MAX_BYTES:
                            return no_store_json(
                                {"error": "Fixture too large."}, status=413
                            )
                    if authenticate(request) != principal:
                        return no_store_json(
                            {"error": "Credential changed."}, status=403
                        )
                    return no_store_json(
                        svc.check(*scope, rid, candidate, bytes(payload))
                    )
                if request.content_type != "application/json":
                    return no_store_json({"error": "Expected JSON."}, status=415)
                body = await request.json()
                if authenticate(request) != principal:
                    return no_store_json({"error": "Credential changed."}, status=403)
                if not isinstance(body, dict) or set(body) != {
                    "candidates",
                    "expected_sha256",
                    "expected_size",
                }:
                    return no_store_json(
                        {"error": "Invalid review fields."}, status=400
                    )
                return no_store_json(svc.create(*scope, **body), status=201)
        except AuthGuardError as error:
            return no_store_json({"error": error.code}, status=error.status)
        except ResourceNotFoundError:
            return no_store_json({"error": "NOT_FOUND"}, status=404)
        except DomainValidationError as error:
            return no_store_json(
                {"error": error.code},
                status=409 if error.code == "FIXTURE_CONFLICT" else 400,
            )
        except (ValueError, TypeError):
            return no_store_json({"error": "INVALID_REQUEST"}, status=400)

    app.router.add_post(BASE, handler)
    app.router.add_get(BASE + "/{review_id}", handler)
    app.router.add_post(BASE + "/{review_id}/checks/{candidate}", handler)
