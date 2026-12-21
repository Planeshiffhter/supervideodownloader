"""Authenticated HTTP queue and status endpoints for R13-F01 transfers."""

import asyncio
import json
from typing import Any
from urllib.parse import urlsplit

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch9.f01_https_transport import MAX_TRANSFER_BYTES
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

TRANSFER_COLLECTION_PATH = (
    "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator"
)
TRANSFER_LIST_PATH = TRANSFER_COLLECTION_PATH + "/transfers"
TRANSFER_STATUS_PATH = TRANSFER_COLLECTION_PATH + "/{transfer_id}"
TRANSFER_EVENTS_PATH = TRANSFER_STATUS_PATH + "/events"
TRANSFER_CANCEL_PATH = TRANSFER_STATUS_PATH + "/cancel"


def _public_status(transfer: dict[str, Any]) -> dict[str, Any]:
    return {
        key: transfer[key]
        for key in ("id", "status", "version", "protocol", "degraded_fallback_used")
    }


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

        return no_store_json(_public_status(transfer))

    async def stream_transfer(request: web.Request) -> web.StreamResponse:
        async def status() -> dict[str, Any]:
            principal = guard.authenticate_request(request)
            return await asyncio.to_thread(
                service.get_transfer,
                tenant_id=principal.tenant_id,
                transfer_id=request.match_info["transfer_id"],
            )

        try:
            transfer = await status()
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except ResourceNotFoundError:
            return no_store_json({"code": "TRANSFER_NOT_FOUND"}, status=404)
        except (CircuitOpenError, RateLimitExceededError) as error:
            code = 503 if isinstance(error, CircuitOpenError) else 429
            response = no_store_json({"code": error.code}, status=code)
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response

        response = web.StreamResponse(
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-store",
            }
        )
        try:
            await response.prepare(request)
            previous = None
            # Bounded snapshot stream. Reconnect reads today's state rather than
            # promising a complete event history. Polls use the same quota as GET.
            for index in range(10):
                if index:
                    await asyncio.sleep(1)
                    if request.transport is None or request.transport.is_closing():
                        break
                    transfer = await status()
                if previous != transfer["version"]:
                    data = json.dumps(_public_status(transfer), separators=(",", ":"))
                    await asyncio.wait_for(
                        response.write(f"event: status\ndata: {data}\n\n".encode()),
                        timeout=2,
                    )
                    previous = transfer["version"]
                if transfer["status"] in {"completed", "cancelled"}:
                    break
        except (
            AuthGuardError,
            ResourceNotFoundError,
            CircuitOpenError,
            RateLimitExceededError,
        ):
            # Headers are already sent. End without disclosing new status;
            # reconnect applies authentication and quota before opening again.
            pass
        except (ConnectionError, TimeoutError):
            return response
        try:
            await response.write_eof()
        except ConnectionError:
            pass
        return response

    app.router.add_get(TRANSFER_STATUS_PATH, get_transfer)
    app.router.add_get(TRANSFER_EVENTS_PATH, stream_transfer, allow_head=False)


def mount_transfer_routes(
    app: web.Application,
    guard: ProdAuthGuard,
    service: MultiStreamQuicAcceleratorService,
) -> None:
    """Mount job submission and tenant-scoped status without starting a worker."""

    async def list_transfers(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request)
            items = await asyncio.to_thread(
                service.list_transfer_statuses, tenant_id=principal.tenant_id
            )
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except (CircuitOpenError, RateLimitExceededError) as error:
            status = 503 if isinstance(error, CircuitOpenError) else 429
            response = no_store_json({"code": error.code}, status=status)
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        return no_store_json({"items": items, "limit": 100})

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
            if total > MAX_TRANSFER_BYTES:
                return no_store_json(
                    {"code": "TRANSFER_TOO_LARGE", "max_bytes": MAX_TRANSFER_BYTES},
                    status=422,
                )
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

    async def cancel_transfer(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request, required_role="operator")
            if request.content_type != "application/json":
                return no_store_json({"code": "JSON_REQUIRED"}, status=415)
            try:
                payload = await request.json()
            except (json.JSONDecodeError, UnicodeError, LookupError):
                return no_store_json({"code": "INVALID_JSON"}, status=400)
            if (
                not isinstance(payload, dict)
                or payload.keys() != {"expected_version"}
                or type(payload["expected_version"]) is not int
                or not 1 <= payload["expected_version"] <= 2**63 - 1
            ):
                return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
            transfer = await asyncio.to_thread(
                service.transition_transfer,
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                transfer_id=request.match_info["transfer_id"],
                expected_version=payload["expected_version"],
                target_status="cancelled",
            )
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except ResourceNotFoundError:
            return no_store_json({"code": "TRANSFER_NOT_FOUND"}, status=404)
        except (OptimisticLockError, DomainValidationError) as error:
            return no_store_json({"code": error.code}, status=409)
        except (CircuitOpenError, RateLimitExceededError) as error:
            status = 503 if isinstance(error, CircuitOpenError) else 429
            response = no_store_json({"code": error.code}, status=status)
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        return no_store_json(_public_status(transfer))

    app.router.add_post(TRANSFER_CANCEL_PATH, cancel_transfer)
    app.router.add_get(TRANSFER_LIST_PATH, list_transfers)
    app.router.add_post(TRANSFER_LIST_PATH, queue_transfer)
    mount_transfer_status(app, guard, service)
    app.router.add_post(TRANSFER_COLLECTION_PATH, queue_transfer)
