"""Tenant-admin read-only advisory usage and draft period views."""

import asyncio
import sqlite3

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.repositories import (
    Batch12Error,
    CircuitOpenError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE_PATH = "/api/v2/supervideodownloader/stripe-usage-metering-self-serve-billing"
PREVIEW_PATH = BASE_PATH + "/usage-preview"
PERIOD_PATH = BASE_PATH + "/entitlements/{entitlement_id}/period"


def mount_billing_read_routes(
    app: web.Application, guard: ProdAuthGuard, service: BillingUsageMeteringService
) -> None:
    async def read(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request, required_role="admin")
            if (
                set(request.query) != {"period"}
                or len(request.query.getall("period")) != 1
            ):
                return no_store_json({"code": "INVALID_PERIOD"}, status=400)
            entitlement = request.match_info.get("entitlement_id")
            period = request.query["period"]
            if entitlement is None:
                result = await asyncio.to_thread(
                    service.preview_transfer_bytes, principal.tenant_id, period
                )
            else:
                result = await asyncio.to_thread(
                    service.period_summary, principal.tenant_id, entitlement, period
                )
        except AuthGuardError as error:
            return error.to_response()
        except (RateLimitExceededError, CircuitOpenError) as error:
            response = no_store_json(
                {"code": error.code},
                status=429 if isinstance(error, RateLimitExceededError) else 503,
            )
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        except ResourceNotFoundError as error:
            return no_store_json({"code": error.code}, status=404)
        except Batch12Error as error:
            return no_store_json({"code": error.code}, status=400)
        except sqlite3.Error:
            return no_store_json({"code": "USAGE_SOURCE_UNAVAILABLE"}, status=503)
        return no_store_json(result)

    app.router.add_get(PREVIEW_PATH, read, allow_head=False)
    app.router.add_get(PERIOD_PATH, read, allow_head=False)
