"""Mounted interactive CRUD web console for Batch 13 (R13-F21 – R13-F25)."""

from __future__ import annotations

MOUNT_PATH = "/workspace/batch-13"


def render_batch13_console_html() -> str:
    """Return a self-contained interactive CRUD console wired via authenticated fetch()."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Batch 13 Operations Console (R13-F21 to R13-F25)</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; }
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
  <h1>Batch 13 Production Console — R13-F21 to R13-F25</h1>
  <p class="sub">Edge Caching · CRDT Multiplayer Co-Editing · Embedded Analytics · Deterministic PDF Export · Feature Flags SDK</p>

  <div class="auth-bar">
    <input id="authToken" type="password" placeholder="Bearer session token or API key (sent via Authorization / X-API-Key)" />
    <select id="authMode">
      <option value="bearer">Authorization: Bearer</option>
      <option value="apikey">X-API-Key</option>
    </select>
    <button onclick="refreshAll()">Refresh All 5 Features</button>
    <span id="globalBanner" class="status empty">Idle — enter credential</span>
  </div>

  <div class="grid">
    <section class="card" id="card-f21">
      <h2>R13-F21 · Edge Caching &amp; Singleflight</h2>
      <span id="status-f21" class="status empty">empty</span>
      <div class="row">
        <input id="f21-ns" placeholder="cache_namespace (e.g. edge-cdn-us)" />
        <button onclick="createF21()">Create</button>
      </div>
      <pre id="out-f21">No benchmark runs loaded.</pre>
    </section>

    <section class="card" id="card-f22">
      <h2>R13-F22 · R11 CRDT Co-Editing &amp; Presence</h2>
      <span id="status-f22" class="status empty">empty</span>
      <div class="row">
        <input id="f22-slug" placeholder="room_slug (e.g. storyboard-room-1)" />
        <button onclick="createF22()">Create</button>
      </div>
      <pre id="out-f22">No CRDT rooms loaded.</pre>
    </section>

    <section class="card" id="card-f23">
      <h2>R13-F23 · R37 Embedded Analytics</h2>
      <span id="status-f23" class="status empty">empty</span>
      <div class="row">
        <input id="f23-slug" placeholder="dashboard slug (e.g. exec-kpi-q4)" />
        <button onclick="createF23()">Create</button>
      </div>
      <pre id="out-f23">No dashboards loaded.</pre>
    </section>

    <section class="card" id="card-f24">
      <h2>R13-F24 · R01 Deterministic PDF Export</h2>
      <span id="status-f24" class="status empty">empty</span>
      <div class="row">
        <input id="f24-name" placeholder="template name (e.g. exec-brand-v1)" />
        <button onclick="createF24()">Create</button>
      </div>
      <pre id="out-f24">No export templates loaded.</pre>
    </section>

    <section class="card" id="card-f25">
      <h2>R13-F25 · R16 Feature Flags SDK</h2>
      <span id="status-f25" class="status empty">empty</span>
      <div class="row">
        <input id="f25-key" placeholder="flag_key (e.g. quic-v3-rollout)" />
        <button onclick="createF25()">Create</button>
      </div>
      <pre id="out-f25">No feature flags loaded.</pre>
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
      apiFetch('f21', '/api/v2/supervideodownloader/f21-edge-caching-streaming/benchmarks');
      apiFetch('f22', '/api/v2/supervideodownloader/f22-r11-crdt-coediting/docs');
      apiFetch('f23', '/api/v2/supervideodownloader/f23-r37-embedded-analytics/dashboards');
      apiFetch('f24', '/api/v2/supervideodownloader/f24-r01-pdf-report-export/templates');
      apiFetch('f25', '/api/v2/supervideodownloader/f25-r16-feature-flags/flags');
    }

    function createF21() {
      const ns = document.getElementById('f21-ns').value.trim() || 'edge-default';
      apiFetch('f21', '/api/v2/supervideodownloader/f21-edge-caching-streaming/benchmarks', {
        method: 'POST',
        body: JSON.stringify({ cache_namespace: ns, baseline_p95_ms: 120.0, optimized_p95_ms: 48.0 }),
      });
    }

    function createF22() {
      const slug = document.getElementById('f22-slug').value.trim() || 'room-default';
      apiFetch('f22', '/api/v2/supervideodownloader/f22-r11-crdt-coediting/docs', {
        method: 'POST',
        body: JSON.stringify({ room_slug: slug, title: 'Collab ' + slug }),
      });
    }

    function createF23() {
      const slug = document.getElementById('f23-slug').value.trim() || 'exec-default';
      apiFetch('f23', '/api/v2/supervideodownloader/f23-r37-embedded-analytics/dashboards', {
        method: 'POST',
        body: JSON.stringify({ slug: slug, title: 'Dashboard ' + slug }),
      });
    }

    function createF24() {
      const name = document.getElementById('f24-name').value.trim() || 'brand-default';
      apiFetch('f24', '/api/v2/supervideodownloader/f24-r01-pdf-report-export/templates', {
        method: 'POST',
        body: JSON.stringify({ name: name, brand_primary_hex: '#0F172A', header_text: 'Executive Report' }),
      });
    }

    function createF25() {
      const key = document.getElementById('f25-key').value.trim() || 'flag-default';
      apiFetch('f25', '/api/v2/supervideodownloader/f25-r16-feature-flags/flags', {
        method: 'POST',
        body: JSON.stringify({ flag_key: key, rollout_pct: 50.0 }),
      });
    }
  </script>
</body>
</html>
"""
