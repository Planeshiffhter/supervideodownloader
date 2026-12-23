"""Mounted interactive CRUD web console for Batch 14 (R13-F26 – R13-F30)."""

from __future__ import annotations

MOUNT_PATH = "/workspace/batch-14"


def render_batch14_console_html() -> str:
    """Return a self-contained interactive CRUD console wired via authenticated fetch()."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Batch 14 Operations Console (R13-F26 to R13-F30)</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
    h1 { margin: 0 0 8px; font-size: 1.4rem; }
    .sub { color: var(--muted); margin: 0 0 18px; font-size: 0.9rem; }
    .auth-bar { display: flex; gap: 10px; flex-wrap: wrap; background: var(--card); border: 1px solid var(--border); padding: 12px; border-radius: 10px; margin-bottom: 18px; }
    .auth-bar input { flex: 1; min-width: 240px; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: #020617; color: var(--text); }
    button { background: var(--accent); color: #020617; border: none; padding: 8px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .card h2 { margin: 0 0 8px; font-size: 1.05rem; color: var(--accent); }
    .status { font-size: 0.8rem; padding: 4px 8px; border-radius: 999px; display: inline-block; margin-bottom: 8px; }
    .status.loading { background: #1d4ed8; }
    .status.empty { background: #475569; }
    .status.success { background: #15803d; }
    .status.degraded { background: #b45309; }
    .status.error { background: #b91c1c; }
    pre { background: #020617; border: 1px solid var(--border); padding: 10px; border-radius: 6px; max-height: 200px; overflow: auto; font-size: 0.78rem; }
    .row { display: flex; gap: 8px; margin-bottom: 8px; }
    .row input { flex: 1; padding: 6px 8px; border-radius: 6px; border: 1px solid var(--border); background: #020617; color: var(--text); }
  </style>
</head>
<body>
  <h1>Batch 14 Production Console — R13-F26 to R13-F30</h1>
  <p class="sub">Branded Email Edge · SSO/SCIM Audit · LightRAG Multi-Hop Graph · Multilingual TTS &amp; Voice · Neural OCR Ingestion</p>

  <div class="auth-bar">
    <input id="authToken" type="password" placeholder="Bearer session token or API key" />
    <select id="authMode">
      <option value="bearer">Authorization: Bearer</option>
      <option value="apikey">X-API-Key</option>
    </select>
    <button onclick="refreshAll()">Refresh All 5 Features</button>
    <span id="globalBanner" class="status empty">Idle</span>
  </div>

  <div class="grid">
    <section class="card">
      <h2>R13-F26 · R25 Branded Email Edge</h2>
      <span id="status-f26" class="status empty">empty</span>
      <div class="row">
        <input id="f26-dom" placeholder="domain (e.g. mail.acme.example)" />
        <button onclick="createF26()">Create</button>
      </div>
      <pre id="out-f26">No email domains loaded.</pre>
    </section>

    <section class="card">
      <h2>R13-F27 · SSO (SAML/OIDC) &amp; SCIM Audit</h2>
      <span id="status-f27" class="status empty">empty</span>
      <div class="row">
        <input id="f27-iss" placeholder="https://idp.acme.example" />
        <button onclick="createF27()">Create</button>
      </div>
      <pre id="out-f27">No SSO providers loaded.</pre>
    </section>

    <section class="card">
      <h2>R13-F28 · R42 LightRAG Knowledge Graph</h2>
      <span id="status-f28" class="status empty">empty</span>
      <div class="row">
        <input id="f28-key" placeholder="entity_key (e.g. project-alpha)" />
        <button onclick="createF28()">Create</button>
      </div>
      <pre id="out-f28">No graph entities loaded.</pre>
    </section>

    <section class="card">
      <h2>R13-F29 · R02 Multilingual TTS &amp; Voice</h2>
      <span id="status-f29" class="status empty">empty</span>
      <div class="row">
        <input id="f29-loc" placeholder="locale (e.g. en-US)" />
        <button onclick="createF29()">Create</button>
      </div>
      <pre id="out-f29">No audio sessions loaded.</pre>
    </section>

    <section class="card">
      <h2>R13-F30 · R34 Neural OCR &amp; Attachment Ingestion</h2>
      <span id="status-f30" class="status empty">empty</span>
      <div class="row">
        <input id="f30-file" placeholder="filename (e.g. invoice.pdf)" />
        <button onclick="createF30()">Ingest</button>
      </div>
      <pre id="out-f30">No OCR jobs loaded.</pre>
    </section>
  </div>

  <script>
    function authHeaders(extra) {
      const token = document.getElementById('authToken').value.trim();
      const mode = document.getElementById('authMode').value;
      const headers = Object.assign({ 'Content-Type': 'application/json' }, extra || {});
      if (token) {
        if (mode === 'apikey') headers['X-API-Key'] = token;
        else headers['Authorization'] = 'Bearer ' + token;
      }
      return headers;
    }

    function setState(id, state, text) {
      const el = document.getElementById('status-' + id);
      el.className = 'status ' + state;
      el.textContent = state;
      document.getElementById('out-' + id).textContent = text;
    }

    async function apiFetch(id, url, options) {
      setState(id, 'loading', 'Loading...');
      try {
        const resp = await fetch(url, Object.assign({ headers: authHeaders() }, options || {}));
        const body = await resp.json();
        if (resp.status === 429 || resp.status === 503) {
          setState(id, 'degraded', JSON.stringify(body, null, 2));
          return;
        }
        if (!resp.ok) {
          setState(id, 'error', JSON.stringify(body, null, 2));
          return;
        }
        const items = body.items || (Array.isArray(body) ? body : [body]);
        setState(id, items.length === 0 ? 'empty' : 'success', JSON.stringify(body, null, 2));
      } catch (err) {
        setState(id, 'error', String(err));
      }
    }

    function refreshAll() {
      apiFetch('f26', '/api/v2/supervideodownloader/f26-r25-branded-email/domains');
      apiFetch('f27', '/api/v2/supervideodownloader/f27-sso-scim-audit/providers');
      apiFetch('f28', '/api/v2/supervideodownloader/f28-r42-lightrag-graph/entities');
      apiFetch('f29', '/api/v2/supervideodownloader/f29-r02-tts-voice-mode/sessions');
      apiFetch('f30', '/api/v2/supervideodownloader/f30-r34-neural-ocr/jobs');
    }

    function createF26() {
      const dom = document.getElementById('f26-dom').value.trim() || 'mail.example.org';
      apiFetch('f26', '/api/v2/supervideodownloader/f26-r25-branded-email/domains', {
        method: 'POST',
        body: JSON.stringify({ domain_name: dom }),
      });
    }

    function createF27() {
      const iss = document.getElementById('f27-iss').value.trim() || 'https://idp.example.org';
      apiFetch('f27', '/api/v2/supervideodownloader/f27-sso-scim-audit/providers', {
        method: 'POST',
        body: JSON.stringify({ protocol: 'oidc', issuer_url: iss, client_id: 'svd-web', client_secret: 'super-secret-client-value' }),
      });
    }

    function createF28() {
      const key = document.getElementById('f28-key').value.trim() || 'entity-default';
      apiFetch('f28', '/api/v2/supervideodownloader/f28-r42-lightrag-graph/entities', {
        method: 'POST',
        body: JSON.stringify({ entity_key: key, entity_type: 'concept', summary: 'LightRAG node' }),
      });
    }

    function createF29() {
      const loc = document.getElementById('f29-loc').value.trim() || 'en-US';
      apiFetch('f29', '/api/v2/supervideodownloader/f29-r02-tts-voice-mode/sessions', {
        method: 'POST',
        body: JSON.stringify({ locale: loc, voice_id: 'kore', text_to_synthesize: 'Downloads ready.' }),
      });
    }

    function createF30() {
      const fn = document.getElementById('f30-file').value.trim() || 'scan.pdf';
      apiFetch('f30', '/api/v2/supervideodownloader/f30-r34-neural-ocr/jobs', {
        method: 'POST',
        body: JSON.stringify({ filename: fn, mime_type: 'application/pdf', payload_text: 'Invoice #100', page_tokens: [{ page_num: 1, text: 'Invoice #100', confidence: 0.94, bbox: [0, 0, 100, 20] }] }),
      });
    }
  </script>
</body>
</html>
"""
