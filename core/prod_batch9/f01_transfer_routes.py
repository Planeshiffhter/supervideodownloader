"""Authenticated HTTP queue and status endpoints for R13-F01 transfers."""

import asyncio
import json
from urllib.parse import urlsplit

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    CircuitOpenError,
    DomainValidationError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

TRANSFER_COLLECTION_PATH = (
    "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator"
)
TRANSFER_STATUS_PATH = TRANSFER_COLLECTION_PATH + "/{transfer_id}"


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


def mount_transfer_routes(
    app: web.Application,
    guard: ProdAuthGuard,
    service: MultiStreamQuicAcceleratorService,
) -> None:
    """Mount job submission and tenant-scoped status without starting a worker."""

    async def queue_transfer(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request, required_role="operator")
            if request.content_type != "application/json":
                return no_store_json({"code": "JSON_REQUIRED"}, status=415)
            key = request.headers.get("Idempotency-Key", "").strip()
            if not key or len(key) > 128:
                return no_store_json({"code": "INVALID_IDEMPOTENCY_KEY"}, status=400)
            try:
                payload = await request.json()
            except (json.JSONDecodeError, UnicodeError, LookupError):
                return no_store_json({"code": "INVALID_JSON"}, status=400)
            if not isinstance(payload, dict) or payload.keys() - {
                "target_url",
                "total_bytes",
                "stream_count",
            }:
                return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
            url = payload.get("target_url")
            total = payload.get("total_bytes")
            streams = payload.get("stream_count", 8)
            if (
                not isinstance(url, str)
                or not url
                or len(url) > 4096
                or type(total) is not int
                or not 1 <= total <= 2**63 - 1
                or type(streams) is not int
                or not 1 <= streams <= 64
            ):
                return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
            try:
                parsed = urlsplit(url)
                parsed.port
            except ValueError:
                return no_store_json({"code": "INVALID_URL"}, status=400)
            if parsed.username is not None or parsed.password is not None:
                return no_store_json({"code": "INVALID_URL"}, status=400)
            status, transfer = await asyncio.to_thread(
                service.create_transfer,
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                target_url=url,
                total_bytes=total,
                stream_count=streams,
                idempotency_key=key,
            )
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except DomainValidationError as error:
            status = 409 if error.code == "IDEMPOTENCY_CONFLICT" else 400
            return no_store_json({"code": error.code}, status=status)
        except (CircuitOpenError, RateLimitExceededError) as error:
            status = 503 if isinstance(error, CircuitOpenError) else 429
            response = no_store_json({"code": error.code}, status=status)
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response

        result = no_store_json(
            {
                "id": transfer["id"],
                "status": transfer["status"],
                "version": transfer["version"],
            },
            status=status,
        )
        result.headers["Location"] = TRANSFER_STATUS_PATH.format(
            transfer_id=transfer["id"]
        )
        return result

    mount_transfer_status(app, guard, service)
    app.router.add_post(TRANSFER_COLLECTION_PATH, queue_transfer)
