"""Same-origin operator console for reviewing local exports, not executing them."""

from aiohttp import web

WORKSPACE = "/workspace/batch-12/f19"
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Local export review</title><link rel="stylesheet" href="/workspace/batch-12/f19/style.css"></head>
<body><main><h1>Local export review</h1>
<p>Review imported links before taking any separate authorized download action. No downloads start here.</p>
<section><h2>Operator connection</h2><label for="key">API key</label>
<input id="key" type="password" autocomplete="off" spellcheck="false"><button id="connect">Connect</button>
<button id="disconnect" disabled>Disconnect</button><p id="status" role="status" aria-live="polite">Disconnected.</p></section>
<fieldset id="controls" disabled><legend>Review workspace</legend>
<label for="name">New workspace name</label><input id="name" maxlength="128">
<label for="template">Template slug</label><input id="template" value="starter" maxlength="128">
<button id="create">Create workspace</button>
<label for="workspace">Existing workspace</label><select id="workspace"></select>
<button id="refresh">Refresh workspaces</button><button id="moreWorkspaces">More workspaces</button>
<label for="format">Export format</label><select id="format"><option value="idm_csv">IDM CSV</option><option value="aria2_txt">aria2 list</option><option value="ytdlp_json">yt-dlp JSON</option><option value="browser_bookmarks">Bookmarks HTML</option></select>
<label for="file">Local export (up to 1 MiB)</label><input id="file" type="file">
<button id="upload">Import for review</button>
<label for="job">Imported export</label><select id="job"></select><button id="moreJobs">More exports</button><button id="review">Review links</button>
<table><caption>Review required; no download started</caption><thead><tr><th scope="col">Title</th><th scope="col">Asset URL</th><th scope="col">Status</th></tr></thead><tbody id="items"></tbody></table>
</fieldset></main><script src="/workspace/batch-12/f19/console.js" defer></script></body></html>"""
CSS = """body{font:1rem system-ui,sans-serif;margin:0;background:#f4f6fa;color:#172235}
main{max-width:58rem;margin:auto;padding:1.25rem}section,fieldset{padding:1rem;margin:1rem 0;background:white;border:1px solid #b8c2d0;border-radius:.5rem}
label{display:block;margin-top:.7rem}input,select,button{font:inherit;padding:.45rem;margin:.25rem;max-width:95%}
button{cursor:pointer}button:disabled{cursor:default}table{width:100%;border-collapse:collapse;table-layout:fixed}
td,th{padding:.5rem;text-align:left;border-bottom:1px solid #d9dfe7;overflow-wrap:anywhere}
#status{min-height:1.5em}fieldset:disabled{opacity:.6}"""
JS = r"""
"use strict";
const byId = id => document.getElementById(id);
const api = "/api/v2/supervideodownloader/zero-friction-importer-interactive-templates";
const collection = api + "/onboardings";
let credential = "", generation = 0, busy = false, workspaceOffset = 0, jobOffset = 0;
let createRetry = null, uploadRetry = null;
const status = value => { byId("status").textContent = value; };
function controls() {
  byId("controls").disabled = !credential || busy;
  byId("connect").disabled = !!credential || busy;
  byId("disconnect").disabled = !credential;
  byId("key").disabled = !!credential || busy;
}
function clearPrivate() {
  for (const id of ["workspace", "job", "items"]) byId(id).replaceChildren();
  byId("file").value = ""; byId("key").value = ""; byId("name").value = "";
  workspaceOffset = jobOffset = 0; createRetry = uploadRetry = null;
}
function disconnect(message = "Disconnected.") {
  generation++; credential = ""; busy = false; clearPrivate(); controls(); status(message);
}
async function request(path, options = {}) {
  const stamp = generation;
  const headers = {"X-API-Key": credential, ...options.headers};
  const response = await fetch(path, {...options, headers, credentials:"omit", redirect:"error", cache:"no-store", signal:AbortSignal.timeout(15000)});
  if (stamp !== generation) throw new Error("connection changed");
  if (response.status === 401 || response.status === 403) {
    disconnect("Access denied or expired. Connect again with an operator key.");
    throw new Error("connection changed");
  }
  if (!response.ok) throw new Error("Request failed (" + response.status + "). Check the input or retry.");
  const result = await response.json();
  if (stamp !== generation) throw new Error("connection changed");
  return result;
}
function appendOptions(id, rows, label) {
  const select = byId(id);
  for (const row of rows) {
    if (Array.from(select.options).some(o => o.value === row.id)) continue;
    const option = document.createElement("option");
    option.value = row.id; option.textContent = label(row); select.append(option);
  }
}
const workspacePath = () => collection + "/" + encodeURIComponent(byId("workspace").value);
async function workspaces(reset) {
  if (reset) { byId("workspace").replaceChildren(); workspaceOffset = 0; }
  const result = await request(collection + "?limit=100&offset=" + workspaceOffset);
  appendOptions("workspace", result.items, row => row.workspace_name);
  workspaceOffset += result.items.length;
  byId("moreWorkspaces").disabled = result.items.length < 100;
  if (reset) await jobs(true);
  status(workspaceOffset ? "Workspaces loaded." : "No workspaces. Create one to begin.");
}
async function jobs(reset) {
  if (reset) { byId("job").replaceChildren(); byId("items").replaceChildren(); jobOffset = 0; }
  if (!byId("workspace").value) { byId("moreJobs").disabled = true; return; }
  const result = await request(workspacePath() + "/imports?limit=100&offset=" + jobOffset);
  appendOptions("job", result.items, row => row.id + " (" + row.imported_count + " items)");
  jobOffset += result.items.length; byId("moreJobs").disabled = result.items.length < 100;
}
async function review() {
  byId("items").replaceChildren();
  if (!byId("job").value) { status("Select an imported export."); return; }
  const result = await request(api + "/imports/" + encodeURIComponent(byId("job").value) + "/items");
  for (const item of result.items) {
    const tr = document.createElement("tr");
    for (const value of [item.title, item.asset_url, item.review_status]) {
      const td = document.createElement("td"); td.textContent = value; tr.append(td);
    }
    byId("items").append(tr);
  }
  status(result.items.length + " links require review. No download started.");
}
function run(operation) {
  return async () => {
    if (!credential || busy) return;
    const stamp = generation; busy = true; controls(); status("Working…");
    try { await operation(); }
    catch (error) { if (stamp === generation) status(error.message || "Request failed. Retry."); }
    finally { if (stamp === generation) { busy = false; controls(); } }
  };
}
byId("connect").onclick = () => {
  credential = byId("key").value.trim(); byId("key").value = "";
  if (!credential) { status("Enter an operator key."); return; }
  generation++; run(() => workspaces(true))();
};
byId("disconnect").onclick = () => disconnect();
byId("refresh").onclick = run(() => workspaces(true));
byId("moreWorkspaces").onclick = run(() => workspaces(false));
byId("workspace").onchange = run(async () => { uploadRetry = null; await jobs(true); status("Workspace selected."); });
byId("moreJobs").onclick = run(async () => { await jobs(false); status("Exports loaded."); });
byId("job").onchange = run(review);
byId("review").onclick = run(review);
byId("create").onclick = run(async () => {
  const body = JSON.stringify({workspace_name:byId("name").value.trim(), template_slug:byId("template").value.trim()});
  if (!createRetry || createRetry.body !== body) createRetry = {body, key:crypto.randomUUID()};
  const row = await request(collection, {method:"POST",headers:{"Content-Type":"application/json","Idempotency-Key":createRetry.key},body});
  await workspaces(true); appendOptions("workspace",[row],r => r.workspace_name);
  byId("workspace").value = row.id; await jobs(true); createRetry = null; byId("name").value = ""; status("Workspace created.");
});
byId("upload").onclick = run(async () => {
  const file = byId("file").files[0], workspace = byId("workspace").value, format = byId("format").value;
  if (!workspace || !file || !file.size || file.size > 1048576) {status("Select a workspace and a nonempty export up to 1 MiB.");return;}
  if (!uploadRetry || uploadRetry.file !== file || uploadRetry.workspace !== workspace || uploadRetry.format !== format)
    uploadRetry = {file,workspace,format,key:crypto.randomUUID()};
  const row = await request(workspacePath() + "/imports?format=" + encodeURIComponent(format),
    {method:"POST",headers:{"Content-Type":"application/octet-stream","Idempotency-Key":uploadRetry.key},body:file});
  uploadRetry = null; byId("file").value = "";
  await jobs(true); appendOptions("job",[row],r => r.id + " (" + r.imported_count + " items)");
  byId("job").value = row.id; await review();
});
window.addEventListener("pagehide", () => disconnect());
controls();
"""


def mount_f19_review_console(app: web.Application) -> None:
    async def page(request):
        return web.Response(text=HTML, content_type="text/html", headers=HEADERS)

    async def script(request):
        return web.Response(
            text=JS, content_type="application/javascript", headers=HEADERS
        )

    async def style(request):
        return web.Response(text=CSS, content_type="text/css", headers=HEADERS)

    app.router.add_get(WORKSPACE, page, allow_head=False)
    app.router.add_get(WORKSPACE + "/console.js", script, allow_head=False)
    app.router.add_get(WORKSPACE + "/style.css", style, allow_head=False)
