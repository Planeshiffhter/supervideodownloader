"""Mounted interactive CRUD web console for Batch 15 (R13-F31 – R13-F35)."""

from __future__ import annotations

MOUNT_PATH = "/workspace/batch-15"


def render_batch15_console_html() -> str:
    """Return a self-contained interactive CRUD console wired via authenticated fetch()."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Batch 15 Operations Console (R13-F31 to R13-F35)</title>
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
  <h1>Batch 15 Production Console — R13-F31 to R13-F35</h1>
  <p class="sub">Sovereign Air-Gapped Helm · Sandboxed Plugin Runtime · i18n/RTL Compliance · Offline PWA &amp; Push · Autonomous Agent v2</p>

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
      <h2>R13-F31 · Sovereign Docker/Helm Bundle</h2>
      <span id="status-f31" class="status empty">empty</span>
      <div class="row">
        <input id="f31-tag" placeholder="release_tag (e.g. v2.1.0-airgap)" />
        <button onclick="createF31()">Stage</button>
      </div>
      <pre id="out-f31">No releases staged.</pre>
    </section>

    <section class="card">
      <h2>R13-F32 · Sandboxed Plugin Runtime</h2>
      <span id="status-f32" class="status empty">empty</span>
      <div class="row">
        <input id="f32-slug" placeholder="plugin_slug (e.g. subtitle-clean)" />
        <button onclick="createF32()">Install</button>
      </div>
      <pre id="out-f32">No plugins installed.</pre>
    </section>

    <section class="card">
      <h2>R13-F33 · i18n, RTL &amp; Regional Compliance</h2>
      <span id="status-f33" class="status empty">empty</span>
      <div class="row">
        <input id="f33-loc" placeholder="locale (e.g. ar-SA)" />
        <button onclick="createF33()">Create</button>
      </div>
      <pre id="out-f33">No locale bundles loaded.</pre>
    </section>

    <section class="card">
      <h2>R13-F34 · Offline PWA &amp; Push Alerts</h2>
      <span id="status-f34" class="status empty">empty</span>
      <div class="row">
        <input id="f34-dev" placeholder="device_id (e.g. pixel-9-pro)" />
        <button onclick="createF34()">Register</button>
      </div>
      <pre id="out-f34">No PWA cursors registered.</pre>
    </section>

    <section class="card">
      <h2>R13-F35 · Autonomous Domain Agent v2</h2>
      <span id="status-f35" class="status empty">empty</span>
      <div class="row">
        <input id="f35-goal" placeholder="goal (e.g. optimize batch queue)" />
        <button onclick="createF35()">Start</button>
      </div>
      <pre id="out-f35">No agent runs active.</pre>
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
      apiFetch('f31', '/api/v2/supervideodownloader/f31-sovereign-deploy/releases');
      apiFetch('f32', '/api/v2/supervideodownloader/f32-plugin-runtime/plugins');
      apiFetch('f33', '/api/v2/supervideodownloader/f33-i18n-rtl-compliance/bundles');
      apiFetch('f34', '/api/v2/supervideodownloader/f34-offline-pwa-push/cursors');
      apiFetch('f35', '/api/v2/supervideodownloader/f35-autonomous-agent-v2/runs');
    }

    function createF31() {
      const tag = document.getElementById('f31-tag').value.trim() || 'v1.0.0-airgap';
      apiFetch('f31', '/api/v2/supervideodownloader/f31-sovereign-deploy/releases', {
        method: 'POST',
        body: JSON.stringify({
          release_tag: tag,
          chart_version: '1.0.0',
          images: [{ component_name: 'api', image_ref: 'registry.local/svd:1.0', digest_sha256: 'sha256:' + 'a'.repeat(64) }],
        }),
      });
    }

    function createF32() {
      const slug = document.getElementById('f32-slug').value.trim() || 'plugin-default';
      apiFetch('f32', '/api/v2/supervideodownloader/f32-plugin-runtime/plugins', {
        method: 'POST',
        body: JSON.stringify({ plugin_slug: slug, semver: '1.0.0', capabilities: ['read_metadata'], package_sha256: 'b'.repeat(64) }),
      });
    }

    function createF33() {
      const loc = document.getElementById('f33-loc').value.trim() || 'ar-SA';
      apiFetch('f33', '/api/v2/supervideodownloader/f33-i18n-rtl-compliance/bundles', {
        method: 'POST',
        body: JSON.stringify({ locale: loc, messages: { welcome: 'Marhaba' }, compliance_region: 'GLOBAL' }),
      });
    }

    function createF34() {
      const dev = document.getElementById('f34-dev').value.trim() || 'device-default';
      apiFetch('f34', '/api/v2/supervideodownloader/f34-offline-pwa-push/cursors', {
        method: 'POST',
        body: JSON.stringify({ device_id: dev, push_endpoint_url: 'https://push.example.org/sub/1' }),
      });
    }

    function createF35() {
      const goal = document.getElementById('f35-goal').value.trim() || 'Audit download pipeline';
      apiFetch('f35', '/api/v2/supervideodownloader/f35-autonomous-agent-v2/runs', {
        method: 'POST',
        body: JSON.stringify({ goal: goal, plan: ['inspect', 'optimize'], max_steps: 5, max_cost_usd: 0.5 }),
      });
    }
  </script>
</body>
</html>
"""
