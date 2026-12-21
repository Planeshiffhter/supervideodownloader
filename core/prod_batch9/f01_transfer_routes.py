"""Authenticated HTTP status endpoint for R13-F01 transfers."""

import asyncio

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    CircuitOpenError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

TRANSFER_STATUS_PATH = (
    "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator/{transfer_id}"
)


def mount_transfer_status(
    app: web.Application,
    guard: ProdAuthGuard,
    service: MultiStreamQuicAcceleratorService,
) -> None:
    """Expose read-only status; tenant identity comes from the authenticated principal."""

    async def get_transfer(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request)
            transfer = await asyncio.to_thread(
                service.get_transfer,
                tenant_id=principal.tenant_id,
                transfer_id=request.match_info["transfer_id"],
            )
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except ResourceNotFoundError:
            return no_store_json({"code": "TRANSFER_NOT_FOUND"}, status=404)
        except (CircuitOpenError, RateLimitExceededError) as error:
            status = 503 if isinstance(error, CircuitOpenError) else 429
            response = no_store_json({"code": error.code}, status=status)
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response

        return no_store_json(
            {
                "id": transfer["id"],
                "status": transfer["status"],
                "version": transfer["version"],
                "protocol": transfer["protocol"],
                "degraded_fallback_used": transfer["degraded_fallback_used"],
            }
        )

    app.router.add_get(TRANSFER_STATUS_PATH, get_transfer)
