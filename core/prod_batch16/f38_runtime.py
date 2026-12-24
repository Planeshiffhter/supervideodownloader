"""Explicit local workspace routes; the public shell contains no private state."""

import asyncio
import json
from contextlib import closing

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch16.f38_standalone_web_app import (
    StandaloneWebAppService,
    STRICT_CSP_POLICY,
    MODULES,
)
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/standalone-web-application/profiles"
SHELL = "/workspace/batch-16/f38/"
HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Ghost Downloader workspace</title><link rel="stylesheet" href="/workspace/batch-16/f38/style.css"><script defer src="/workspace/batch-16/f38/app.js"></script></head>
<body><header><h1>Ghost Downloader workspace</h1><p>Local standalone preview · no hosted or billing connection</p></header><main>
<form id="connect"><label>Profile ID<input id="profile" required autocomplete="off"></label><label>Admin API key<input id="key" type="password" required autocomplete="off"></label><button>Connect</button></form>
<p id="notice" role="status" aria-live="polite">Connect to an existing local profile.</p><button id="disconnect" disabled>Disconnect</button>
<nav aria-label="Workspace routes"><button data-route="queue">Queue</button><button data-route="feeds">Feeds</button><button data-route="storage">Storage</button><button data-route="rpc">RPC</button><button data-route="settings">Settings</button></nav>
<label>Navigate (Ctrl or Cmd + K)<select id="palette"><option value="queue">Queue</option><option value="feeds">Feeds</option><option value="storage">Storage</option><option value="rpc">RPC</option><option value="settings">Settings</option></select></label>
<section aria-labelledby="heading"><h2 id="heading">Queue</h2><p id="content">Not connected</p>
<form id="preferences" hidden><label>Theme<select id="theme"><option>dark</option><option>light</option><option>system</option></select></label><button>Save preferences</button></form><button id="refresh" disabled>Refresh</button></section></main></body></html>"""
CSS = """*{box-sizing:border-box}html{color-scheme:dark;background:#101827;color:#f2f5f9;font:16px system-ui}html[data-theme=light]{color-scheme:light;background:#f5f7fa;color:#17243b}html[data-theme=system]{color-scheme:light dark;background:Canvas;color:CanvasText}body{margin:0}header,main{max-width:900px;margin:auto;padding:20px}h1{font-size:1.6rem}form:not([hidden]),nav{display:flex;gap:12px;flex-wrap:wrap;align-items:end;margin:16px 0}label{display:flex;flex-direction:column;gap:6px}input,select,button{font:inherit;padding:10px;max-width:100%;border:1px solid currentColor;border-radius:6px}button{cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #4795f5;outline-offset:3px}section{border:1px solid currentColor;padding:16px;border-radius:10px;margin-top:18px}#content{white-space:pre-wrap;overflow-wrap:anywhere}@media(max-width:560px){form:not([hidden]){flex-direction:column;align-items:stretch}}"""
JS = r"""'use strict';
const byId=id=>document.getElementById(id), root='/workspace/batch-16/f38/', api='/api/v2/supervideodownloader/standalone-web-application/profiles/';
const allowed=['queue','feeds','storage','rpc','settings'];let credential='',profileId='',state=null,epoch=0,route=location.pathname.slice(root.length)||'queue',busy=false;
if(!allowed.includes(route))route='queue';
function theme(value){document.documentElement.dataset.theme=value;}
function notice(value){byId('notice').textContent=value;}
function clear(){state=null;theme('system');byId('content').textContent='Not connected';byId('preferences').hidden=true;}
function disconnect(message='Disconnected'){epoch++;credential='';profileId='';busy=false;byId('key').value='';byId('profile').value='';byId('disconnect').disabled=true;byId('refresh').disabled=true;clear();notice(message);}
function render(){byId('heading').textContent=route[0].toUpperCase()+route.slice(1);byId('palette').value=route;byId('preferences').hidden=true;
 if(!state){byId('content').textContent=credential?'Loading…':'Not connected';return;}
 if(route==='settings'){byId('content').textContent='Profile: '+state.profile.app_name+' · local preferences only';byId('preferences').hidden=false;byId('theme').value=state.profile.theme_mode;return;}
 if(!state.profile.enabled_modules.includes(route)){byId('content').textContent='Module not enabled in this local profile.';return;}
 if(route==='queue'){byId('content').textContent='Local persisted status (not live network progress)\n'+Object.entries(state.queue).map(([kind,data])=>kind+': '+(!data.available?'Unavailable':data.truncated?'Too many records to summarize':Object.entries(data.counts).map(([k,v])=>k+' '+v).join(', ')||'No jobs')).join('\n');return;}
 byId('content').textContent='Degraded mode: this module is not connected in the standalone preview.';}
function navigate(next,push=true){if(!allowed.includes(next))return;route=next;if(push)history.pushState({},'',root+next);render();}
async function call(suffix,body){const options={headers:{'X-API-Key':credential},cache:'no-store'};if(body!==undefined){options.method='POST';options.headers['Content-Type']='application/json';options.body=JSON.stringify(body);}const response=await fetch(api+encodeURIComponent(profileId)+suffix,options);if(!response.ok){const error=new Error('Request failed');error.status=response.status;throw error;}return response.json();}
async function load(){const current=++epoch;busy=true;state=null;render();notice('Loading…');try{const result=await call('/bootstrap');if(current!==epoch)return;state=result;theme(state.profile.theme_mode);notice('Connected · local profile');render();}catch(error){if(current!==epoch)return;disconnect(error.status===401||error.status===403||error.status===404?'Access unavailable':'Connection unavailable');}finally{if(current===epoch)busy=false;}}
byId('connect').addEventListener('submit',event=>{event.preventDefault();const id=byId('profile').value.trim(),key=byId('key').value.trim();if(!id||!key)return;credential=key;profileId=id;byId('key').value='';byId('disconnect').disabled=false;byId('refresh').disabled=false;load();});
byId('disconnect').addEventListener('click',()=>disconnect());byId('refresh').addEventListener('click',()=>{if(credential&&!busy)load();});
byId('preferences').addEventListener('submit',async event=>{event.preventDefault();if(!state||busy)return;const old=state.profile.theme_mode,next=byId('theme').value,current=epoch;busy=true;theme(next);notice('Saving…');try{const updated=await call('/update',{theme_mode:next,expected_version:state.profile.version});if(current!==epoch)return;state.profile=updated;notice('Preferences saved');render();}catch(error){if(current!==epoch)return;theme(old);if(error.status===401||error.status===403||error.status===404){disconnect('Access unavailable');return;}notice('Save failed; preference restored. Refresh to reconcile.');render();}finally{if(current===epoch)busy=false;}});
document.querySelectorAll('[data-route]').forEach(button=>button.addEventListener('click',()=>navigate(button.dataset.route)));byId('palette').addEventListener('change',()=>navigate(byId('palette').value));window.addEventListener('popstate',()=>navigate(location.pathname.slice(root.length)||'queue',false));document.addEventListener('keydown',event=>{if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){event.preventDefault();byId('palette').focus();}});render();"""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field.")
        result[key] = value
    return result


def configure_f38(app, database):
    secrets = load_validated_secrets()
    svc = None

    async def start(_):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: StandaloneWebAppService(
                Batch16SqliteDatabase(database, signing_secret=secrets.signing_secret)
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

    def reply(doc, status=200):
        return web.json_response(
            doc,
            status=status,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    async def handle(request):
        try:
            principal = await asyncio.to_thread(auth, request)
            assert svc is not None
            if request.query:
                raise ValueError("Unexpected query")
            identity = {
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
            }
            ident = request.match_info.get("profile_id")
            if request.method == "GET":
                return reply(
                    await asyncio.to_thread(svc.bootstrap, **identity, profile_id=ident)
                )
            if (
                request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 4096
            ):
                raise ValueError("Invalid body")
            body = json.loads(
                await asyncio.wait_for(request.read(), timeout=5),
                object_pairs_hook=_unique,
            )
            if not isinstance(body, dict):
                raise ValueError("Invalid body")
            if request.match_info.route.name == "f38_create" and {
                "app_name",
                "base_url",
            } <= set(body) <= {"app_name", "base_url", "theme_mode", "enabled_modules"}:
                key = request.headers.get("Idempotency-Key", "")
                if not 1 <= len(key) <= 128:
                    raise ValueError("Missing key")
                status, doc = await asyncio.to_thread(
                    svc.create_profile, **identity, **body, idempotency_key=key
                )
                return reply(doc, status)
            if request.match_info.route.name == "f38_update" and {
                "expected_version"
            } <= set(body) <= {"expected_version", "theme_mode", "enabled_modules"}:
                return reply(
                    await asyncio.to_thread(
                        svc.update_profile, **identity, profile_id=ident, **body
                    )
                )
            raise ValueError("Invalid request")
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return reply({"error": {"code": "INVALID_PROFILE"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except OptimisticLockError:
            return reply({"error": {"code": "VERSION_CONFLICT"}}, 409)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)
        except CircuitOpenError:
            return reply({"error": {"code": "SERVICE_UNAVAILABLE"}}, 503)

    async def shell(request):
        path = request.path.removeprefix(SHELL)
        content, kind = (
            (JS, "application/javascript")
            if path == "app.js"
            else (CSS, "text/css")
            if path == "style.css"
            else (HTML, "text/html")
        )
        return web.Response(
            text=content,
            content_type=kind,
            headers={
                "Content-Security-Policy": STRICT_CSP_POLICY,
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
            },
        )

    app.on_startup.append(start)
    app.router.add_post(BASE, handle, name="f38_create")
    app.router.add_get(BASE + "/{profile_id}/bootstrap", handle)
    app.router.add_post(BASE + "/{profile_id}/update", handle, name="f38_update")
    for path in ("", "app.js", "style.css", *MODULES):
        app.router.add_get(SHELL + path, shell)
