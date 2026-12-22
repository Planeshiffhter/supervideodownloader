"""Same-origin F02 workspace; credentials are kept only in the live document."""

from aiohttp import web

from core.prod_batch9.f02_routes import CANONICAL_COLLECTION

MOUNT_PATH = "/workspace/batch-9/f02"
_SCRIPT_PATH = MOUNT_PATH + "/console.js"

_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dataset transfers | Ghost Downloader</title></head>
<body>
<main>
<h1>Dataset transfers</h1>
<p>Queue an authorized HTTPS asset. A trusted local operator must run the worker.
Verified bytes remain private; completion does not publish an artifact.</p>
<form id="connect"><label>API credential
<input id="credential" type="password" autocomplete="off" required></label>
<button>Connect</button></form>
<button id="disconnect" type="button" disabled>Disconnect</button>
<p role="status" id="message" aria-live="polite">Disconnected</p>
<form id="queue" hidden>
<h2>Queue a transfer</h2>
<label>Asset URL <input name="source_url" type="url" required maxlength="4096"></label><br>
<label>Dataset name <input name="dataset_name" required maxlength="256"></label><br>
<label>Size in bytes <input name="total_bytes" type="number" min="1" step="1" required></label><br>
<label>BLAKE3-256 <input name="expected_blake3" pattern="[0-9A-Fa-f]{64}" required></label><br>
<button>Queue transfer</button></form>
<section id="workspace" hidden>
<h2>Recent transfers</h2><button id="refresh" type="button">Refresh</button>
<p id="empty">No transfers</p>
<table><thead><tr><th>Name</th><th>Status</th><th>Verified bytes</th><th>Version</th><th>Actions</th></tr></thead>
<tbody id="jobs"></tbody></table>
<p id="stream" aria-live="polite"></p>
</section></main>
<script src="/workspace/batch-9/f02/console.js" defer></script>
</body></html>"""

_JS = r"""
'use strict';
const root = __COLLECTION__;
const $ = id => document.getElementById(id);
let key = '', epoch = 0, controller = null, watch = null, retry = null, busy = false;
let jobs = new Map();
const terminal = status => ['completed', 'cancelled'].includes(status);
function message(text) { $('message').textContent = text; }
function stopWatch() {
  if (watch) watch.abort();
  watch = null;
  $('stream').textContent = '';
}
function disconnect() {
  epoch++;
  if (controller) controller.abort();
  stopWatch();
  key = ''; retry = null; busy = false; jobs.clear();
  $('credential').value = '';
  $('queue').reset(); $('queue').hidden = true;
  $('workspace').hidden = true; $('disconnect').disabled = true;
  $('connect').hidden = false; render(); message('Disconnected');
}
function render() {
  $('jobs').replaceChildren();
  $('empty').hidden = jobs.size !== 0;
  for (const job of jobs.values()) {
    const row = document.createElement('tr');
    for (const value of [job.dataset_name, job.status,
          job.bytes_verified + ' / ' + job.total_bytes, job.version]) {
      const cell = document.createElement('td');
      cell.textContent = String(value); row.append(cell);
    }
    const actions = document.createElement('td');
    const stream = document.createElement('button');
    stream.textContent = 'Watch progress';
    stream.onclick = () => startWatch(job.id);
    actions.append(stream);
    if (!terminal(job.status)) {
      const cancel = document.createElement('button');
      cancel.textContent = 'Cancel';
      cancel.onclick = () => mutate(async () => {
        try {
          const result = await call(root + '/' + encodeURIComponent(job.id) + '/cancel',
                {method: 'POST', body: JSON.stringify({expected_version: job.version})});
          jobs.set(result.id, result); render(); message('Transfer cancelled');
        } catch (error) {
          if (error.status === 409) { await refresh(); message('Transfer changed; review the latest version.'); }
          else throw error;
        }
      });
      actions.append(cancel);
    }
    row.append(actions); $('jobs').append(row);
  }
}
async function call(path, options = {}, signal = controller.signal) {
  const current = epoch;
  const response = await fetch(path, {...options, signal, credentials: 'omit',
    cache: 'no-store', redirect: 'error',
    headers: {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
              ...options.headers}});
  if (!response.ok) {
    const error = new Error('Request failed (' + response.status + ')');
    error.status = response.status; throw error;
  }
  const result = await response.json();
  if (current !== epoch) throw new Error('Disconnected');
  return result;
}
async function refresh() {
  const current = epoch;
  const result = await call(root);
  if (current !== epoch) return;
  jobs = new Map(result.items.map(job => [job.id, job])); render();
}
async function mutate(work) {
  if (!key || busy) return;
  const current = epoch;
  busy = true;
  try { await work(); }
  catch (error) {
    if (current !== epoch) return;
    if (error.status === 401) { disconnect(); message('Credential expired or invalid. Reconnect.'); }
    else message(error.status === 403 ? 'Permission denied' : error.message + '. Retry if needed.');
  } finally { if (current === epoch) busy = false; }
}
$('connect').onsubmit = async event => {
  event.preventDefault(); key = $('credential').value.trim(); $('credential').value = '';
  if (!key) return;
  epoch++; controller = new AbortController();
  $('connect').hidden = true; $('disconnect').disabled = false;
  await mutate(async () => {
    await refresh(); $('queue').hidden = false; $('workspace').hidden = false;
    message('Connected');
  });
};
$('disconnect').onclick = disconnect;
$('refresh').onclick = () => mutate(async () => { await refresh(); message('Refreshed'); });
$('queue').onsubmit = event => {
  event.preventDefault();
  if (busy || !key) return;
  const form = new FormData(event.target);
  const total = Number(form.get('total_bytes'));
  if (!Number.isSafeInteger(total) || total <= 0) { message('Enter an exact positive byte count.'); return; }
  const payload = JSON.stringify({source_url: form.get('source_url'),
    dataset_name: form.get('dataset_name'), total_bytes: total,
    expected_blake3: form.get('expected_blake3')});
  // A lost response must retry with the same key, not queue another transfer.
  if (!retry || retry.payload !== payload) retry = {payload, id: crypto.randomUUID()};
  const attempt = retry;
  mutate(async () => {
    const result = await call(root, {method: 'POST', body: attempt.payload,
      headers: {'Idempotency-Key': attempt.id}});
    jobs.set(result.id, result); render();
    retry = null; $('queue').reset(); message('Transfer queued');
  });
};
async function startWatch(id) {
  stopWatch();
  const current = epoch, stream = new AbortController();
  watch = stream;
  try {
    const path = root + '/' + encodeURIComponent(id) + '/events';
    while (!stream.signal.aborted && current === epoch) {
      const response = await fetch(path, {signal: stream.signal, credentials: 'omit',
        cache: 'no-store', redirect: 'error', headers: {'Authorization': 'Bearer ' + key}});
      if (!response.ok) {
        if (response.status === 401) { disconnect(); message('Credential expired or invalid. Reconnect.'); return; }
        throw new Error('Progress unavailable (' + response.status + ')');
      }
      $('stream').textContent = 'Watching progress';
      const reader = response.body.getReader(), decoder = new TextDecoder();
      let buffer = '';
      try {
        while (!stream.signal.aborted) {
          const part = await reader.read();
          if (part.done) break;
          buffer += decoder.decode(part.value, {stream: true});
          if (buffer.length > 65536) throw new Error('Invalid progress response');
          let boundary;
          while ((boundary = buffer.indexOf('\n\n')) !== -1) {
            const frame = buffer.slice(0, boundary); buffer = buffer.slice(boundary + 2);
            const data = frame.split('\n').find(line => line.startsWith('data: '));
            if (!data) continue;
            const job = JSON.parse(data.slice(6));
            if (current !== epoch || watch !== stream) return;
            if (job.id !== id) throw new Error('Invalid progress response');
            const old = jobs.get(id);
            if (!old || job.version >= old.version) { jobs.set(id, job); render(); }
            if (terminal(job.status)) { $('stream').textContent = 'Transfer ended'; return; }
          }
        }
      } finally { await reader.cancel().catch(() => {}); }
      $('stream').textContent = 'Reconnecting progress…';
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  } catch (error) {
    if (!stream.signal.aborted && current === epoch) $('stream').textContent = error.message;
  }
}
""".replace("__COLLECTION__", repr(CANONICAL_COLLECTION))

_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
}


def mount_f02_console(app: web.Application) -> None:
    async def page(request: web.Request) -> web.Response:
        return web.Response(text=_HTML, content_type="text/html", headers=_HEADERS)

    async def script(request: web.Request) -> web.Response:
        return web.Response(
            text=_JS, content_type="application/javascript", headers=_HEADERS
        )

    app.router.add_get(MOUNT_PATH, page)
    app.router.add_get(_SCRIPT_PATH, script)
