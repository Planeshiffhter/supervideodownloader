"""Tenant-scoped F14 workspace indexing and search; held artifacts are denied."""

import asyncio

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch11.f14_r24_hybrid_search import HybridSearchAdapterService
from core.prod_batch11.repositories import (
    Batch11Error,
    CircuitOpenError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

COLLECTION = "/api/v2/supervideodownloader/r24-hybrid-lexical-vector-search-adapter"


def mount_search_routes(
    app: web.Application, guard: ProdAuthGuard, service: HybridSearchAdapterService
):
    async def invoke(request: web.Request, *, operator: bool, action: str):
        try:
            principal = guard.authenticate_request(
                request, required_role="operator" if operator else "viewer"
            )
            if request.content_type != "application/json":
                return no_store_json({"code": "JSON_REQUIRED"}, status=415)
            try:
                body = await request.json()
            except (ValueError, UnicodeError, LookupError):
                return no_store_json({"code": "INVALID_JSON"}, status=400)
            if not isinstance(body, dict):
                return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
            key = request.headers.get("Idempotency-Key", "").strip()
            if operator and not 1 <= len(key) <= 128:
                return no_store_json({"code": "INVALID_IDEMPOTENCY_KEY"}, status=400)
            if action == "create":
                if set(body) != {"index_name", "vector_dims"}:
                    return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
                result = await asyncio.to_thread(
                    service.create_checkpoint,
                    principal.tenant_id,
                    principal.actor_id,
                    **body,
                    idempotency_key=key,
                )
                return no_store_json(result, status=201)
            checkpoint = request.match_info["checkpoint_id"]
            if action == "index":
                required = {
                    "external_doc_id",
                    "title",
                    "body_text",
                    "embedding",
                    "source_kind",
                }
                if not required <= body.keys() or body.keys() - (
                    required | {"metadata"}
                ):
                    return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
                if body["source_kind"] != "workspace":
                    return no_store_json({"code": "ARTIFACT_HELD"}, status=409)
                meta = body.get("metadata", {})
                if (
                    not isinstance(meta, dict)
                    or meta.get("source_kind", "workspace") != "workspace"
                ):
                    return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
                fields = {field: body[field] for field in required - {"source_kind"}}
                result = await asyncio.to_thread(
                    service.index_document,
                    principal.tenant_id,
                    principal.actor_id,
                    checkpoint,
                    **fields,
                    metadata=meta | {"source_kind": "workspace"},
                    idempotency_key=key,
                )
                return no_store_json(result, status=201)
            if not {"query_text", "query_embedding"} <= body.keys() or body.keys() - {
                "query_text",
                "query_embedding",
                "top_k",
            }:
                return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
            if not isinstance(body["query_text"], str):
                return no_store_json({"code": "INVALID_PAYLOAD"}, status=400)
            result = await asyncio.to_thread(
                service.hybrid_search,
                principal.tenant_id,
                principal.actor_id,
                checkpoint,
                **body,
            )
            return no_store_json(result)
        except AuthGuardError as error:
            response = error.to_response()
            response.headers["Cache-Control"] = "no-store"
            return response
        except (RateLimitExceededError, CircuitOpenError) as error:
            response = no_store_json(
                {"code": error.code},
                status=429 if isinstance(error, RateLimitExceededError) else 503,
            )
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        except ResourceNotFoundError:
            return no_store_json({"code": "CHECKPOINT_NOT_FOUND"}, status=404)
        except (Batch11Error, OverflowError, TypeError) as error:
            code = error.code if isinstance(error, Batch11Error) else "INVALID_PAYLOAD"
            return no_store_json(
                {"code": code},
                status=409
                if code in {"ARTIFACT_HELD", "IDEMPOTENCY_CONFLICT"}
                else 400,
            )

    async def create(request):
        return await invoke(request, operator=True, action="create")

    async def index(request):
        return await invoke(request, operator=True, action="index")

    async def search(request):
        return await invoke(request, operator=False, action="search")

    app.router.add_post(COLLECTION, create)
    app.router.add_post(COLLECTION + "/{checkpoint_id}/documents", index)
    app.router.add_post(COLLECTION + "/{checkpoint_id}/search", search)
