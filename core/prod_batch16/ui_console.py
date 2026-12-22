"""Mounted interactive CRUD web console for Batch 16 (R13-F36 – R13-F40 — Final Platform Batch)."""

from __future__ import annotations

MOUNT_PATH = "/workspace/batch-16"


def render_batch16_console_html() -> str:
    """Return a self-contained interactive CRUD console wired via authenticated fetch()."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Batch 16 Operations Console (R13-F36 to R13-F40)</title>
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
  <h1>Batch 16 Production Console — R13-F36 to R13-F40 (Final 80/80 Batch)</h1>
  <p class="sub">Geo-Replication · Federated Data Marketplace · Standalone Web App · Standalone Desktop App · Final Platform Certification</p>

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
      <h2>R13-F36 · Active-Active Geo-Replication</h2>
      <span id="status-f36" class="status empty">empty</span>
      <div class="row">
        <input id="f36-reg" placeholder="home_region (e.g. us-east-1)" />
        <button onclick="createF36()">Create</button>
      </div>
      <pre id="out-f36">No topologies configured.</pre>
    </section>

    <section class="card">
      <h2>R13-F37 · Federated Sharing Marketplace</h2>
      <span id="status-f37" class="status empty">empty</span>
      <div class="row">
        <input id="f37-slug" placeholder="dataset_slug (e.g. media-corpus-v1)" />
        <button onclick="createF37()">Publish</button>
      </div>
      <pre id="out-f37">No listings published.</pre>
    </section>

    <section class="card">
      <h2>R13-F38 · Standalone Web Application</h2>
      <span id="status-f38" class="status empty">empty</span>
      <div class="row">
        <input id="f38-name" placeholder="app_name (e.g. svd-web-prod)" />
        <button onclick="createF38()">Provision</button>
      </div>
      <pre id="out-f38">No web profiles configured.</pre>
    </section>

    <section class="card">
      <h2>R13-F39 · Standalone Desktop Application</h2>
      <span id="status-f39" class="status empty">empty</span>
      <div class="row">
        <input id="f39-ver" placeholder="version_tag (e.g. v2.0.0)" />
        <button onclick="createF39()">Register</button>
      </div>
      <pre id="out-f39">No desktop builds registered.</pre>
    </section>

    <section class="card">
      <h2>R13-F40 · Final Platform Integration</h2>
      <span id="status-f40" class="status empty">empty</span>
      <div class="row">
        <input id="f40-ver" placeholder="platform_version (e.g. 2.0.0-ga)" />
        <button onclick="createF40()">Certify</button>
      </div>
      <pre id="out-f40">No platform certifications recorded.</pre>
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
      apiFetch('f36', '/api/v2/supervideodownloader/f36-geo-replication/topologies');
      apiFetch('f37', '/api/v2/supervideodownloader/f37-federated-sharing/listings');
      apiFetch('f38', '/api/v2/supervideodownloader/f38-standalone-web-app/profiles');
      apiFetch('f39', '/api/v2/supervideodownloader/f39-standalone-desktop-app/builds');
      apiFetch('f40', '/api/v2/supervideodownloader/f40-final-platform-integration/certifications');
    }

    function createF36() {
      const reg = document.getElementById('f36-reg').value.trim() || 'us-east-1';
      apiFetch('f36', '/api/v2/supervideodownloader/f36-geo-replication/topologies', {
        method: 'POST',
        body: JSON.stringify({ home_region: reg, replica_regions: ['eu-west-1', 'ap-south-1'] }),
      });
    }

    function createF37() {
      const slug = document.getElementById('f37-slug').value.trim() || 'dataset-default';
      apiFetch('f37', '/api/v2/supervideodownloader/f37-federated-sharing/listings', {
        method: 'POST',
        body: JSON.stringify({ dataset_slug: slug, title: 'Shared Corpus', price_usd: 0.0 }),
      });
    }

    function createF38() {
      const name = document.getElementById('f38-name').value.trim() || 'svd-web-prod';
      apiFetch('f38', '/api/v2/supervideodownloader/f38-standalone-web-app/profiles', {
        method: 'POST',
        body: JSON.stringify({ app_name: name, base_url: 'https://app.example.org', theme_mode: 'dark' }),
      });
    }

    function createF39() {
      const ver = document.getElementById('f39-ver').value.trim() || 'v2.0.0';
      apiFetch('f39', '/api/v2/supervideodownloader/f39-standalone-desktop-app/builds', {
        method: 'POST',
        body: JSON.stringify({ target_os: 'linux', arch: 'x64', version_tag: ver, binary_sha256: 'a'.repeat(64), auto_update_url: 'https://updates.example.org/releases' }),
      });
    }

    function createF40() {
      const ver = document.getElementById('f40-ver').value.trim() || '2.0.0-ga';
      apiFetch('f40', '/api/v2/supervideodownloader/f40-final-platform-integration/certifications', {
        method: 'POST',
        body: JSON.stringify({ platform_version: ver, batches_verified: 16, features_verified: 80, tests_passed: 488 }),
      });
    }
  </script>
</body>
</html>
"""
