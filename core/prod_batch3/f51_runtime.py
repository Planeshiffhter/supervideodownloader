"""Authenticated region policy review, without network operations."""

import os
from contextlib import closing
from app.services.prod_auth_guard import (
    AuthConfigurationError,
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
    no_store_json,
)
from core.prod_batch3.f51_policy_review import PolicyReview, RegionPolicy
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/geo-egress-policy/reviews"


def configure_f51(app, database):
    secrets = load_validated_secrets()
    try:
        policy = RegionPolicy(
            os.environ.get("SVD_F51_DEPLOYMENT_REGION"),
            os.environ.get("SVD_F51_ALLOWED_REGIONS", "").split(","),
        )
    except DomainValidationError as error:
        raise AuthConfigurationError(
            "F51 requires explicit deployment region and allowed regions."
        ) from error

    def principal(request):
        with closing(SqliteAuthRepository(database)) as auth:
            return ProdAuthGuard(auth, secrets).authenticate_request(
                request, required_role="admin"
            )

    async def handler(request):
        try:
            identity = principal(request)
            scope = (identity.tenant_id, identity.actor_id)
            body = None
            if request.method == "POST":
                if identity.auth_method != "api_key":
                    return no_store_json({"error": "API key required."}, status=403)
                if request.content_type != "application/json":
                    return no_store_json({"error": "Expected JSON."}, status=415)
                body = await request.json()
                if not isinstance(body, dict) or set(body) != {"declared_region"}:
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
                svc = PolicyReview(db, policy)
                if body is None:
                    return no_store_json(
                        svc.get(*scope, request.match_info["review_id"])
                    )
                status, result = svc.create(
                    *scope,
                    declared_region=body["declared_region"],
                    request_key=request.headers.get("Idempotency-Key"),
                )
                return no_store_json(result, status=status)
        except AuthGuardError as error:
            return no_store_json({"error": error.code}, status=error.status)
        except ResourceNotFoundError:
            return no_store_json({"error": "NOT_FOUND"}, status=404)
        except DomainValidationError as error:
            return no_store_json(
                {"error": error.code},
                status=409 if error.code == "REVIEW_CONFLICT" else 400,
            )
        except (ValueError, TypeError):
            return no_store_json({"error": "INVALID_REQUEST"}, status=400)

    app.router.add_post(BASE, handler)
    app.router.add_get(BASE + "/{review_id}", handler)
