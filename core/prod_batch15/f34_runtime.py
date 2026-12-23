"""Local PWA preference preview; public shell cache only, no external push."""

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
from core.prod_batch15.f34_offline_pwa_push import OfflinePwaPushService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/offline-first-responsive-pwa-push-alerts/cursors"
SHELL = "/workspace/batch-15/f34/"
HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Offline preferences preview</title><link rel="stylesheet" href="./style.css"><link rel="manifest" href="./manifest.json"></head><body><main><h1>Offline preferences preview</h1><p>This preview queues layout preferences only. No downloads or push notifications are sent.</p><form id="connect"><label>API key<input id="key" type="password" autocomplete="off" required></label><label>Device ID<input id="device" maxlength="64" required></label><button>Connect</button></form><p id="notice" role="status">Not connected</p><section id="panel" hidden><p id="summary"></p><label>Density<select id="density"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select></label><button id="queue">Queue preference</button><button id="sync" disabled>Sync queued preference</button><button id="disconnect">Disconnect / discard local queue</button></section></main><script src="./app.js" defer></script></body></html>"""
CSS = """body{font:16px system-ui,sans-serif;background:#f5f7fa;color:#172332;margin:0}main{max-width:42rem;margin:auto;padding:1.3rem}form,section{display:grid;gap:.6rem;background:white;padding:1rem;border-radius:.65rem}section[hidden]{display:none}label{display:grid;gap:.25rem}button,input,select{font:inherit;padding:.6rem}h1{font-size:1.5rem}p{overflow-wrap:anywhere}"""
MANIFEST = json.dumps(
    {
        "name": "Offline Preferences Preview",
        "short_name": "Preferences",
        "start_url": SHELL,
        "scope": SHELL,
        "display": "standalone",
        "background_color": "#f5f7fa",
        "theme_color": "#172332",
    }
)
SW = """'use strict';
const CACHE='svd-f34-public-shell-v1';
const PATHS=['/workspace/batch-15/f34/','/workspace/batch-15/f34/style.css','/workspace/batch-15/f34/app.js','/workspace/batch-15/f34/manifest.json'];
self.addEventListener('install',event=>event.waitUntil((async()=>{const cache=await caches.open(CACHE);await cache.addAll(PATHS.map(path=>new Request(path,{credentials:'omit',cache:'reload'})));await self.skipWaiting();})()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{for(const key of await caches.keys())if(key.startsWith('svd-f34-public-shell-')&&key!==CACHE)await caches.delete(key);await self.clients.claim();})()));
self.addEventListener('fetch',event=>{
 const url=new URL(event.request.url);
 if(event.request.method!=='GET'||url.origin!==self.location.origin||url.search||!PATHS.includes(url.pathname)||event.request.headers.has('X-API-Key')||event.request.headers.has('Authorization'))return;
 event.respondWith((async()=>{const cache=await caches.open(CACHE);return await cache.match(url.pathname)||fetch(new Request(url.href,{credentials:'omit'}));})());
});
"""
JS = """'use strict';
const byId=id=>document.getElementById(id);
const base='/api/v2/supervideodownloader/offline-first-responsive-pwa-push-alerts/cursors';
let key='',cursor=null,pending=null,generation=0,busy=false;
function notice(s){byId('notice').textContent=s;}
function reset(s){generation++;key='';cursor=null;pending=null;busy=false;byId('key').value='';byId('summary').textContent='';byId('panel').hidden=true;byId('sync').disabled=true;byId('queue').disabled=false;notice(s);}
function show(){byId('panel').hidden=false;byId('summary').textContent='Saved density: '+cursor.preferences.density+'; sequence: '+cursor.last_seq;byId('density').value=cursor.preferences.density;byId('queue').disabled=!!pending;byId('sync').disabled=!pending||busy;}
async function post(path,body,idem){return fetch(base+path,{method:'POST',headers:{'X-API-Key':key,'Content-Type':'application/json','Idempotency-Key':idem},body:JSON.stringify(body),cache:'no-store'});}
byId('connect').addEventListener('submit',async e=>{
 e.preventDefault();const next=byId('key').value,device=byId('device').value;
 if(!next)return;
 reset('Connecting');key=next;const current=generation;
 try{const response=await post('',{device_id:device},'device-'+device);if(current!==generation)return;if(!response.ok){reset('Unable to connect');return;}
 const value=await response.json();if(current!==generation)return;if(!value.preferences){reset('Local cursor unavailable');return;}cursor=value;show();notice('Connected');}
 catch(_){if(current===generation)reset('Server unavailable; shell is offline');}
});
byId('queue').addEventListener('click',()=>{if(!cursor||pending)return;pending={body:{client_seq:cursor.last_seq,expected_version:cursor.version,operations:[{op:'set_density',value:byId('density').value}]},key:crypto.randomUUID()};byId('queue').disabled=true;byId('sync').disabled=false;notice('Preference queued in memory');});
byId('sync').addEventListener('click',async()=>{if(!pending||busy||!cursor)return;busy=true;byId('sync').disabled=true;notice('Syncing');const current=generation;
 try{const response=await post('/'+cursor.cursor_id+'/sync',pending.body,pending.key);if(current!==generation)return;if(response.status===401||response.status===403||response.status===404){reset('Access denied');return;}if(!response.ok){busy=false;notice('Conflict or invalid request; reconnect to discard queue');return;}const value=await response.json();if(current!==generation)return;cursor=value;pending=null;busy=false;show();notice('Preference synced');}
 catch(_){if(current===generation){busy=false;byId('sync').disabled=false;notice('Offline; preference still queued, retry sync');}}
});
byId('disconnect').addEventListener('click',()=>reset('Not connected'));
if('serviceWorker' in navigator)navigator.serviceWorker.register('./sw.js').catch(()=>{});
"""


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate field")
        result[k] = v
    return result


def configure_f34(app: web.Application, database: Path):
    secrets = load_validated_secrets()
    svc = None

    async def start(_: web.Application):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: OfflinePwaPushService(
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
                request, required_role="operator"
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
            if (
                request.query
                or request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
            ):
                return error(400, "INVALID_BODY")
            if (
                request.content_length is None
                or not 1 <= request.content_length <= 8192
            ):
                return error(413, "INVALID_LENGTH")
            body = json.loads(
                await asyncio.wait_for(request.read(), timeout=5),
                object_pairs_hook=_unique,
            )
            key = request.headers.get("Idempotency-Key")
            if not isinstance(body, dict) or not key:
                return error(400, "INVALID_BODY_OR_KEY")
            identity = {
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
            }
            name = request.match_info.route.name
            if name == "f34_register" and set(body) == {"device_id"}:
                status, doc = await asyncio.to_thread(
                    svc.register_device, **identity, **body, idempotency_key=key
                )
            elif name == "f34_sync" and set(body) == {
                "operations",
                "client_seq",
                "expected_version",
            }:
                doc = await asyncio.to_thread(
                    svc.sync_mutations,
                    **identity,
                    cursor_id=request.match_info["cursor_id"],
                    **body,
                    idempotency_key=key,
                )
                status = 200
            elif name == "f34_draft" and set(body) == {"title", "body"}:
                doc = await asyncio.to_thread(
                    svc.dispatch_push_alert,
                    **identity,
                    cursor_id=request.match_info["cursor_id"],
                    **body,
                    idempotency_key=key,
                )
                status = 201
            else:
                return error(400, "INVALID_BODY")
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return error(400, "INVALID_SYNC_REQUEST")
        except ResourceNotFoundError:
            return error(404, "NOT_FOUND")
        except OptimisticLockError:
            return error(409, "VERSION_CONFLICT")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return error(503, "SERVICE_UNAVAILABLE")
        # Public client needs only its preferences/cursor, never historical alert content.
        return web.json_response(
            {k: v for k, v in doc.items() if k != "alerts"},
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
                    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                },
            )

        return serve

    app.on_startup.append(start)
    app.router.add_post(BASE, handle, name="f34_register")
    app.router.add_post(BASE + "/{cursor_id}/sync", handle, name="f34_sync")
    app.router.add_post(BASE + "/{cursor_id}/draft-alert", handle, name="f34_draft")
    for suffix, content, kind in (
        ("", HTML, "text/html"),
        ("app.js", JS, "application/javascript"),
        ("style.css", CSS, "text/css"),
        ("manifest.json", MANIFEST, "application/manifest+json"),
        ("sw.js", SW, "application/javascript"),
    ):
        app.router.add_get(SHELL + suffix, asset(content, kind))
