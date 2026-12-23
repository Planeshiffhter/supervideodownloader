"""Admin-only explicit local review API, with no autonomous execution."""

from __future__ import annotations

import asyncio
import json
from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch15.f35_autonomous_agent_v2 import AutonomousDomainAgentV2Service
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/self-optimizing-autonomous-domain-agent-v2/runs"


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate field")
        result[k] = v
    return result


def configure_f35(app: web.Application, database: Path):
    secrets = load_validated_secrets()
    svc = None

    async def start(_: web.Application):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: AutonomousDomainAgentV2Service(
                Batch15SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def auth(request):
        with closing(SqliteAuthRepository(database)) as repo:
            key = request.headers.get("X-API-Key", "").strip()
            if (
                request.headers.get("Authorization")
                or not key
                or repo.lookup_api_key(key) is None
            ):
                raise AuthGuardError(
                    401, "UNAUTHENTICATED", "Explicit API key required."
                )
            return ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def handle(request):
        try:
            principal = await asyncio.to_thread(auth, request)
            assert svc is not None
            if request.query:
                return error(400, "INVALID_QUERY")
            name = request.match_info.route.name
            run_id = request.match_info.get("run_id")
            identity = {
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
            }
            status = 200
            if name == "f35_get":
                doc = await asyncio.to_thread(
                    svc.get_owned_run, principal.tenant_id, principal.actor_id, run_id
                )
            else:
                if (
                    request.content_type != "application/json"
                    or request.headers.get("Content-Encoding", "identity").lower()
                    != "identity"
                    or request.content_length is None
                    or not 1 <= request.content_length <= 8192
                ):
                    return error(400, "INVALID_BODY")
                body = json.loads(
                    await asyncio.wait_for(request.read(), timeout=5),
                    object_pairs_hook=_unique,
                )
                if not isinstance(body, dict):
                    return error(400, "INVALID_BODY")
                key = request.headers.get("Idempotency-Key")
                if (
                    name == "f35_create"
                    and {"goal", "plan"}
                    <= set(body)
                    <= {"goal", "plan", "max_steps", "max_cost_usd"}
                    and key
                ):
                    status, doc = await asyncio.to_thread(
                        svc.start_run, **identity, **body, idempotency_key=key
                    )
                elif name == "f35_review" and set(body) == {"expected_version"} and key:
                    doc = await asyncio.to_thread(
                        svc.review_next,
                        **identity,
                        run_id=run_id,
                        **body,
                        idempotency_key=key,
                    )
                elif name == "f35_complete" and set(body) == {"expected_version"}:
                    doc = await asyncio.to_thread(
                        svc.complete_run, **identity, run_id=run_id, **body
                    )
                elif name == "f35_cancel" and set(body) == {"expected_version"}:
                    doc = await asyncio.to_thread(
                        svc.cancel_run, **identity, run_id=run_id, **body
                    )
                else:
                    return error(400, "INVALID_REQUEST")
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return error(400, "INVALID_REVIEW_REQUEST")
        except ResourceNotFoundError:
            return error(404, "NOT_FOUND")
        except OptimisticLockError:
            return error(409, "VERSION_CONFLICT")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return error(503, "SERVICE_UNAVAILABLE")
        return web.json_response(
            doc,
            status=status,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    app.on_startup.append(start)
    app.router.add_post(BASE, handle, name="f35_create")
    app.router.add_get(BASE + "/{run_id}", handle, name="f35_get")
    app.router.add_post(BASE + "/{run_id}/review-next", handle, name="f35_review")
    app.router.add_post(BASE + "/{run_id}/complete", handle, name="f35_complete")
    app.router.add_post(BASE + "/{run_id}/cancel", handle, name="f35_cancel")
