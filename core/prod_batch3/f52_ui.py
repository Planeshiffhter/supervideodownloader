"""Private intake shell, no public tenant data or release surface."""

from aiohttp import web

SHELL = "/workspace/batch-3/f52"
HTML = """<!doctype html><html lang="en"><meta charset="utf-8"><title>Private intake</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<h1 id="brand">Private intake</h1><p>Files remain held. No clearance or release is provided here.</p>
<label>Admin API key <input id="key" type="password" autocomplete="off"></label>
<button id="connect">Connect</button><button id="disconnect">Disconnect</button>
<p role="status" id="status">Disconnected</p><fieldset id="controls" disabled>
<legend>Portal setup and intake</legend>
<label>Portal slug <input id="slug" maxlength="49"></label>
<label>Brand <input id="name" maxlength="80"></label>
<label>Quota (bytes) <input id="quota" type="number" value="1048576"></label>
<button id="create">Create private portal</button>
<label>Portal <select id="portals"></select></label><button id="refresh">Refresh</button>
<p id="quotaInfo"></p><label>Local file <input id="file" type="file"></label>
<button id="upload">Hold file</button><button id="scan">Scan operator folder</button>
<ul id="receipts"></ul></fieldset><script src="/workspace/batch-3/f52/app.js"></script></html>"""

JS = """'use strict';
const byId=id=>document.getElementById(id), base='/api/v2/supervideodownloader/branded-portal/portals';
let key='', rows=[], current=null, pendingCreate=null, busy=false, generation=0;
function disconnect(){
  generation++; key=''; rows=[]; current=null; pendingCreate=null;
  byId('key').value=''; byId('file').value=''; byId('portals').replaceChildren();
  byId('receipts').replaceChildren(); byId('brand').textContent='Private intake';
  byId('quotaInfo').textContent=''; byId('controls').disabled=true;
  byId('status').textContent='Disconnected';
}
async function call(path, options={}){
  const started=generation, headers={'X-API-Key':key,...options.headers};
  const res=await fetch(base+path,{...options,headers,cache:'no-store'});
  if(started!==generation)throw new Error('Disconnected');
  if(res.status===401||res.status===403){disconnect(); throw new Error('Access denied');}
  const doc=await res.json();
  if(started!==generation)throw new Error('Disconnected');
  if(!res.ok)throw new Error(doc.error||'Request failed');
  return doc;
}
async function show(id){
  if(!id){current=null;byId('receipts').replaceChildren();byId('brand').textContent='Private intake';byId('quotaInfo').textContent='';return;}
  current=await call('/'+encodeURIComponent(id));
  byId('brand').textContent=current.brand_name;
  byId('quotaInfo').textContent=current.bytes_used+' / '+current.quota_bytes+' bytes held';
  const result=await call('/'+encodeURIComponent(id)+'/uploads');
  byId('receipts').replaceChildren(...result.uploads.map(r=>{const li=document.createElement('li');li.textContent=r.filename+' — '+r.scan_verdict;return li;}));
}
async function refresh(id){
  rows=(await call('')).portals;
  byId('portals').replaceChildren(...rows.map(r=>{const o=document.createElement('option');o.value=r.portal_id;o.textContent=r.portal_slug;return o;}));
  if(id&&rows.some(r=>r.portal_id===id))byId('portals').value=id;
  await show(byId('portals').value);
}
async function run(fn){
  if(busy)return;busy=true;const started=generation;
  try{await fn();}catch(e){if(started===generation||e.message==='Access denied')byId('status').textContent=e.message;}
  finally{busy=false;}
}
// Authentication material is kept in memory only.
byId('connect').onclick=()=>{const supplied=byId('key').value;if(busy)return;disconnect();key=supplied;return run(async()=>{await refresh();byId('controls').disabled=false;byId('status').textContent='Connected';});};
byId('disconnect').onclick=disconnect;
byId('refresh').onclick=()=>run(async()=>{await refresh(current?.portal_id);byId('status').textContent='Refreshed';});
byId('portals').onchange=()=>run(async()=>await show(byId('portals').value));
byId('create').onclick=()=>run(async()=>{
  const body=JSON.stringify({portal_slug:byId('slug').value,brand_name:byId('name').value,watch_subdir:'inbox',quota_bytes:Number(byId('quota').value)});
  if(!pendingCreate||pendingCreate.body!==body)pendingCreate={body,id:crypto.randomUUID()};
  const p=await call('',{method:'POST',headers:{'Content-Type':'application/json','Idempotency-Key':pendingCreate.id},body});
  pendingCreate=null;await refresh(p.portal_id);byId('status').textContent='Portal created';
});
byId('upload').onclick=()=>run(async()=>{
  const file=byId('file').files[0];if(!current||!file)throw new Error('Choose a portal and local file');
  if(file.size>1048576)throw new Error('File exceeds 1 MiB');
  const p=await call('/'+encodeURIComponent(current.portal_id)+'/upload',{method:'POST',headers:{'Content-Type':'application/octet-stream','X-Filename':file.name,'X-Expected-Version':String(current.version)},body:file});
  await show(p.portal_id);byId('status').textContent=p.replayed?'Receipt replayed':'Receipt saved';
});
byId('scan').onclick=()=>run(async()=>{
  if(!current)throw new Error('Choose a portal');
  const p=await call('/'+encodeURIComponent(current.portal_id)+'/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_version:current.version})});
  await show(p.portal_id);byId('status').textContent='Folder checked';
});
"""

# Public static shell is inert until an authenticated API call. No external resources.
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def configure_f52_ui(app):
    async def page(_request):
        return web.Response(text=HTML, content_type="text/html", headers=HEADERS)

    async def script(_request):
        return web.Response(
            text=JS, content_type="application/javascript", headers=HEADERS
        )

    app.router.add_get(SHELL, page)
    app.router.add_get(SHELL + "/app.js", script)
