"""Authenticated locale override management and local workspace preview."""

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
from core.prod_batch15.f33_i18n_rtl_compliance import I18nRtlComplianceService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/full-i18n-rtl-regional-compliance-pack"
WORKSPACE = "/workspace/batch-15/f33"
HTML = """<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Locale workspace preview</title><link rel="stylesheet" href="/workspace/batch-15/f33.css"></head><body><main><form id="connect" dir="ltr"><label>API key <input id="key" type="password" autocomplete="off" required></label><label>Locale <input id="locale" value="en" maxlength="24" required></label><button type="submit">Preview</button><button id="disconnect" type="button">Disconnect</button></form><p id="notice" role="status" dir="ltr">Not connected</p><section id="panel" hidden><h1 id="title"></h1><h2 id="status"></h2><p id="empty"></p><button id="refresh" type="button"></button></section></main><script src="/workspace/batch-15/f33.js" defer></script></body></html>"""
CSS = """body{font:16px system-ui,sans-serif;background:#f3f5f7;color:#18232e;margin:0}main{max-inline-size:48rem;margin-inline:auto;padding:1.5rem}form{display:flex;flex-wrap:wrap;gap:.6rem;align-items:end}label{display:grid;gap:.3rem}input,button{font:inherit;padding:.5rem}section{background:white;border:1px solid #cbd5e1;border-radius:.75rem;padding:1.5rem;text-align:start}h1,h2,p{overflow-wrap:anywhere;white-space:pre-wrap}"""
JS = """'use strict';
const byId=id=>document.getElementById(id);
let credential='',generation=0;
function clearView(message,clearKey=true){
  generation++;
  if(clearKey){ credential=''; byId('key').value=''; byId('key').required=true; }
  document.documentElement.lang='en';document.documentElement.dir='ltr';
  for(const id of ['title','status','empty','refresh'])byId(id).textContent='';
  byId('panel').hidden=true;byId('notice').textContent=message;
}
async function refresh(){
  const current=++generation;
  document.documentElement.lang='en';document.documentElement.dir='ltr';
  for(const id of ['title','status','empty','refresh'])byId(id).textContent='';
  byId('panel').hidden=true;byId('notice').textContent='Loading';
  try{
    const response=await fetch('/api/v2/supervideodownloader/full-i18n-rtl-regional-compliance-pack/resolve?locale='+encodeURIComponent(byId('locale').value),{headers:{'X-API-Key':credential},cache:'no-store'});
    if(current!==generation)return;
    if(!response.ok){clearView('Access or locale unavailable');return;}
    const data=await response.json();
    if(current!==generation)return;
    if(!['rtl','ltr'].includes(data.direction))throw Error('Invalid direction');
    document.documentElement.lang=data.locale;document.documentElement.dir=data.direction;
    for(const [id,key] of Object.entries({title:'workspace.title',status:'workspace.status',empty:'workspace.empty',refresh:'workspace.refresh'}))byId(id).textContent=data.messages[key];
    byId('panel').hidden=false;byId('notice').textContent='Preview loaded';
  }catch(_){if(current===generation)clearView('Preview unavailable');}
}
byId('connect').addEventListener('submit',event=>{
  event.preventDefault();if(byId('key').value)credential=byId('key').value;
  byId('key').value='';byId('key').required=false;refresh();
});
byId('refresh').addEventListener('click',refresh);
byId('disconnect').addEventListener('click',()=>clearView('Not connected'));
"""


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate JSON key")
        result[k] = v
    return result


def configure_f33(app: web.Application, database: Path):
    secrets = load_validated_secrets()
    svc = None

    async def start(_: web.Application):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: I18nRtlComplianceService(
                Batch15SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def authenticate(request, role):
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
                request, required_role=role
            )

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def handle(request):
        try:
            action = request.match_info.route.name
            principal = await asyncio.to_thread(
                authenticate, request, "viewer" if action == "f33_resolve" else "admin"
            )
            assert svc is not None
            identity = {
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
            }
            if action == "f33_resolve":
                if list(request.query.keys()) != ["locale"]:
                    return error(400, "INVALID_QUERY")
                doc = await asyncio.to_thread(
                    svc.resolve_workspace, principal.tenant_id, request.query["locale"]
                )
                return web.json_response(
                    doc,
                    headers={
                        "Cache-Control": "no-store",
                        "X-Content-Type-Options": "nosniff",
                    },
                )
            if (
                request.query
                or request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
            ):
                return error(400, "INVALID_BODY")
            if (
                request.content_length is None
                or not 1 <= request.content_length <= 131072
            ):
                return error(413, "INVALID_LENGTH")
            raw = await asyncio.wait_for(request.read(), timeout=5)
            body = json.loads(raw, object_pairs_hook=_unique)
            if not isinstance(body, dict):
                return error(400, "INVALID_BODY")
            if action == "f33_create":
                if (
                    not {"locale", "messages"}
                    <= set(body)
                    <= {"locale", "messages", "compliance_region", "retention_days"}
                ):
                    return error(400, "INVALID_BODY")
                key = request.headers.get("Idempotency-Key")
                if not key:
                    return error(400, "IDEMPOTENCY_REQUIRED")
                status, doc = await asyncio.to_thread(
                    svc.create_bundle, **identity, **body, idempotency_key=key
                )
            elif action == "f33_update":
                if "expected_version" not in body or not set(body) <= {
                    "expected_version",
                    "messages",
                    "compliance_region",
                    "retention_days",
                }:
                    return error(400, "INVALID_BODY")
                doc = await asyncio.to_thread(
                    svc.update_bundle,
                    **identity,
                    bundle_id=request.match_info["bundle_id"],
                    **body,
                )
                status = 200
            else:
                return error(404, "NOT_FOUND")
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return error(400, "INVALID_LOCALE_REQUEST")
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

    def asset(text, kind):
        async def serve(_):
            return web.Response(
                text=text,
                content_type=kind,
                headers={
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                },
            )

        return serve

    app.on_startup.append(start)
    app.router.add_get(BASE + "/resolve", handle, name="f33_resolve")
    app.router.add_post(BASE + "/bundles", handle, name="f33_create")
    app.router.add_post(BASE + "/bundles/{bundle_id}/update", handle, name="f33_update")
    app.router.add_get(WORKSPACE, asset(HTML, "text/html"))
    app.router.add_get(WORKSPACE + ".css", asset(CSS, "text/css"))
    app.router.add_get(WORKSPACE + ".js", asset(JS, "application/javascript"))
