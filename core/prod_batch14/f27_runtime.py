"""Read-only admin local audit integrity endpoint; no login or SCIM grant surface."""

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
from core.prod_batch14.f27_sso_scim_audit import SsoScimAuditService
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    CircuitOpenError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/sso-saml-oidc-scim-immutable-audit-log/providers"


def configure_f27(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    service: SsoScimAuditService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: SsoScimAuditService(
                Batch14SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def read(request):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )
        if request.query:
            raise AuthGuardError(
                400, "INVALID_QUERY", "Query parameters are not accepted."
            )
        assert service is not None
        result = service.verify_audit_chain(
            principal.tenant_id, request.match_info["provider_id"]
        )
        return result | {
            "provider_verified": False,
            "resource_access_authorized": False,
        }

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def audit(request: web.Request) -> web.Response:
        try:
            result = await asyncio.to_thread(read, request)
        except AuthGuardError as exc:
            return exc.to_response()
        except ResourceNotFoundError:
            return error(404, "NOT_FOUND")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return error(503, "SERVICE_UNAVAILABLE")
        return web.json_response(
            result,
            status=200 if result["valid"] else 409,
            headers={"Cache-Control": "no-store"},
        )

    app.on_startup.append(start)
    app.router.add_get(BASE + "/{provider_id}/audit-integrity", audit)
