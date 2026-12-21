"""Mounted interactive CRUD web console for Batch 9 (R13-F01 through R13-F05, Tracker #1)."""

from __future__ import annotations


from aiohttp import web

MOUNT_PATH = "/workspace/batch-9"

_CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Batch 9 Production Console (R13-F01 – R13-F05)</title>
  <style>
    :root {
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 20px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 14px;
      margin-bottom: 18px;
    }
    .auth-bar {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }
    input, select, button {
      background: #0b1220;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 13px;
    }
    button {
      background: var(--accent);
      color: #082f49;
      font-weight: 600;
      cursor: pointer;
      border: none;
    }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 16px;
    }
    .tab-btn {
      background: var(--panel);
      color: var(--muted);
      border: 1px solid var(--border);
    }
    .tab-btn.active {
      background: var(--accent);
      color: #082f49;
      border-color: var(--accent);
    }
    .status-banner {
      padding: 10px 14px;
      border-radius: 8px;
      margin-bottom: 16px;
      font-size: 13px;
      border: 1px solid var(--border);
      background: var(--panel);
    }
    .status-loading { border-color: var(--accent); color: var(--accent); }
    .status-empty { border-color: var(--muted); color: var(--muted); }
    .status-error { border-color: var(--err); color: #fecaca; }
    .status-degraded { border-color: var(--warn); color: #fde68a; }
    .status-success { border-color: var(--ok); color: #bbf7d0; }
    .panel {
      display: none;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }
    .panel.active { display: block; }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }
    pre {
      background: #0b1220;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-size: 12px;
      max-height: 360px;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1 style="margin:0;font-size:20px;">Batch 9 Production Console — R13-F01 to R13-F05 (Tracker #1)</h1>
      <div style="color:var(--muted);font-size:12px;">Live SQLite WAL • Authenticated API Key / HMAC Session • Zero Spoofed Headers</div>
    </div>
    <div class="auth-bar">
      <select id="authMode">
        <option value="api-key">X-API-Key</option>
        <option value="bearer">Authorization: Bearer</option>
      </select>
      <input id="authToken" type="password" placeholder="Paste API key or session token" size="34" />
      <button onclick="refreshActiveTab()">Refresh</button>
    </div>
  </header>

  <div id="statusBanner" class="status-banner status-empty" data-state="empty">
    State: empty — enter an API key or HMAC session token and select a feature tab.
  </div>

  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('f01', this)">R13-F01 HTTP/3 QUIC Accelerator</button>
    <button class="tab-btn" onclick="switchTab('f02', this)">R13-F02 Resumable BLAKE3 Fetcher</button>
    <button class="tab-btn" onclick="switchTab('f03', this)">R13-F03 HLS/DASH Assembler</button>
    <button class="tab-btn" onclick="switchTab('f04', this)">R13-F04 Browser Cookie Bridge</button>
    <button class="tab-btn" onclick="switchTab('f05', this)">R13-F05 Headless JSON-RPC SDK</button>
  </div>

  <section id="panel-f01" class="panel active">
    <h2>R13-F01: Multi-Stream HTTP/3 &amp; QUIC Accelerator</h2>
    <div class="form-grid">
      <input id="f01Url" placeholder="HTTPS target URL" value="https://cdn.example.com/weights.bin" />
      <input id="f01Bytes" type="number" placeholder="Total bytes" value="104857600" />
      <input id="f01Streams" type="number" placeholder="Streams" value="8" />
      <button id="createF01Button" onclick="createF01()">Queue QUIC transfer</button>
    </div>
    <div class="form-grid">
      <label for="f01Queued">Queued transfer</label>
      <select id="f01Queued" aria-label="Queued transfer"><option value="">Select a queued transfer</option></select>
      <button id="cancelF01Button" disabled onclick="cancelF01()">Cancel selected transfer</button>
    </div>
    <pre id="out-f01">[]</pre>
  </section>

  <section id="panel-f02" class="panel">
    <h2>R13-F02: Resumable BLAKE3 Weight/Dataset Fetcher</h2>
    <div class="form-grid">
      <input id="f02Url" placeholder="HTTPS source URL" value="https://huggingface.co/org/model/model.safetensors" />
      <input id="f02Name" placeholder="Dataset name" value="qwen-weights-v1" />
      <input id="f02Bytes" type="number" placeholder="Total bytes" value="4194304" />
      <button onclick="createF02()">Create Resumable Fetch</button>
    </div>
    <pre id="out-f02">[]</pre>
  </section>

  <section id="panel-f03" class="panel">
    <h2>R13-F03: HLS/DASH Encrypted Stream Assembler</h2>
    <div class="form-grid">
      <input id="f03Url" placeholder="HTTPS manifest URL" value="https://media.example.com/live/master.m3u8" />
      <select id="f03Fmt"><option value="hls">hls</option><option value="dash">dash</option></select>
      <button onclick="createF03()">Create Stream Session</button>
    </div>
    <pre id="out-f03">[]</pre>
  </section>

  <section id="panel-f04" class="panel">
    <h2>R13-F04: Authenticated Browser Cookie Bridge</h2>
    <div class="form-grid">
      <input id="f04Domain" placeholder="Public domain" value="archive.example.com" />
      <select id="f04Browser"><option value="chromium">chromium</option><option value="firefox">firefox</option><option value="edge">edge</option><option value="safari">safari</option></select>
      <button onclick="createF04()">Create Cookie Bridge</button>
    </div>
    <pre id="out-f04">[]</pre>
  </section>

  <section id="panel-f05" class="panel">
    <h2>R13-F05: Headless JSON-RPC Daemon SDK</h2>
    <div class="form-grid">
      <input id="f05Name" placeholder="Daemon name" value="edge-daemon-01" />
      <button onclick="createF05()">Create JSON-RPC Daemon</button>
    </div>
    <pre id="out-f05">[]</pre>
  </section>

  <script>
    let activeTab = "f01";
    let pendingF01 = null;
    let authVersion = 0;
    let f01ListVersion = 0;
    let f01Cancelling = false;
    const f01Queued = document.getElementById("f01Queued");
    const cancelF01Button = document.getElementById("cancelF01Button");

    function syncCancelF01Button() {
      cancelF01Button.disabled = f01Cancelling || !f01Queued.value;
    }

    function renderF01Queue(items) {
      const selected = f01Queued.value;
      f01Queued.replaceChildren(new Option("Select a queued transfer", ""));
      for (const item of items) {
        if (item.status === "queued" && /^f01_tx_[0-9a-f]{16}$/.test(item.id) &&
            Number.isSafeInteger(item.version) && item.version > 0) {
          const option = new Option(item.id, item.id);
          option.dataset.version = String(item.version);
          f01Queued.add(option);
        }
      }
      if ([...f01Queued.options].some((option) => option.value === selected)) {
        f01Queued.value = selected;
      }
      syncCancelF01Button();
    }

    function resetCredentials() {
      authVersion++;
      pendingF01 = null;
      renderF01Queue([]);
      document.getElementById("out-f01").textContent = "[]";
    }

    f01Queued.addEventListener("change", syncCancelF01Button);
    document.getElementById("authToken").addEventListener("input", resetCredentials);
    document.getElementById("authMode").addEventListener("change", resetCredentials);

    const ENDPOINTS = {
      f01: "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator/transfers",
      f02: "/api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher/fetches",
      f03: "/api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/sessions",
      f04: "/api/v2/supervideodownloader/authenticated-browser-cookie-bridge/bridges",
      f05: "/api/v2/supervideodownloader/headless-json-rpc-daemon-sdk/daemons"
    };

    function setStatus(state, message) {
      const el = document.getElementById("statusBanner");
      el.className = "status-banner status-" + state;
      el.dataset.state = state;
      el.textContent = "State: " + state + " — " + message;
    }

    function authHeaders() {
      const token = document.getElementById("authToken").value.trim();
      const mode = document.getElementById("authMode").value;
      const headers = { "Content-Type": "application/json" };
      if (token) {
        if (mode === "bearer") {
          headers["Authorization"] = "Bearer " + token;
        } else {
          headers["X-API-Key"] = token;
        }
      }
      return headers;
    }

    async function apiCall(url, options) {
      setStatus("loading", "Calling " + url + " ...");
      try {
        const res = await fetch(url, Object.assign({ headers: authHeaders() }, options || {}));
        const body = await res.json().catch(() => ({}));
        if (res.status === 503 || res.status === 429) {
          setStatus("degraded", "HTTP " + res.status + " — " + (body.error && body.error.message || "Service degraded/rate-limited"));
          return null;
        }
        if (res.status === 422 && body.code === "TRANSFER_TOO_LARGE" && Number.isSafeInteger(body.max_bytes)) {
          setStatus("error", "This worker accepts files up to " + (body.max_bytes / 1048576) + " MiB.");
          return null;
        }
        if (!res.ok) {
          setStatus("error", "HTTP " + res.status + " — " + (body.error && body.error.message || "Request failed"));
          return null;
        }
        const items = body.items;
        if (Array.isArray(items) && items.length === 0) {
          setStatus("empty", "No records found for this tenant.");
        } else {
          setStatus("success", "HTTP " + res.status + " OK");
        }
        return body;
      } catch (err) {
        setStatus("error", "Network error: " + String(err));
        return null;
      }
    }

    function switchTab(tab, btn) {
      activeTab = tab;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      if (btn) btn.classList.add("active");
      document.getElementById("panel-" + tab).classList.add("active");
      refreshActiveTab();
    }

    async function refreshActiveTab() {
      const tab = activeTab;
      const credentials = authVersion;
      const listVersion = tab === "f01" ? ++f01ListVersion : null;
      const data = await apiCall(ENDPOINTS[tab], { method: "GET" });
      if (credentials !== authVersion || tab !== activeTab) return;
      if (tab === "f01" && listVersion !== f01ListVersion) return;
      if (data) {
        document.getElementById("out-" + tab).textContent = JSON.stringify(data, null, 2);
      } else if (tab === "f01") {
        document.getElementById("out-f01").textContent = "[]";
      }
      if (tab === "f01") renderF01Queue(Array.isArray(data?.items) ? data.items : []);
    }

    async function cancelF01() {
      if (cancelF01Button.disabled) return;
      const option = f01Queued.selectedOptions[0];
      const id = option.value;
      const expected_version = Number(option.dataset.version);
      const credentials = authVersion;
      f01Cancelling = true;
      syncCancelF01Button();
      const path = ENDPOINTS.f01.slice(0, -"/transfers".length) + "/" + encodeURIComponent(id) + "/cancel";
      try {
        const result = await apiCall(path, {
          method: "POST",
          body: JSON.stringify({ expected_version })
        });
        if (credentials !== authVersion || activeTab !== "f01") return;
        await refreshActiveTab();
        if (credentials !== authVersion || activeTab !== "f01") return;
        if (result?.status === "cancelled") {
          setStatus("success", "Transfer cancelled: " + id);
        } else {
          setStatus("error", "Cancellation not confirmed. Check the refreshed status before retrying.");
        }
      } finally {
        f01Cancelling = false;
        syncCancelF01Button();
      }
    }

    async function createF01() {
      const button = document.getElementById("createF01Button");
      if (button.disabled) return;
      const body = JSON.stringify({
        target_url: document.getElementById("f01Url").value,
        total_bytes: Number(document.getElementById("f01Bytes").value),
        stream_count: Number(document.getElementById("f01Streams").value)
      });
      if (!window.crypto || !window.crypto.randomUUID) {
        setStatus("error", "Open this console over HTTPS or loopback HTTP before queueing.");
        return;
      }
      if (!pendingF01 || pendingF01.body !== body) {
        pendingF01 = { body, key: window.crypto.randomUUID() };
      }
      const attempt = pendingF01;
      button.disabled = true;
      try {
        const data = await apiCall(ENDPOINTS.f01, {
          method: "POST",
          headers: Object.assign(authHeaders(), { "Idempotency-Key": attempt.key }),
          body
        });
        if (data) {
          if (pendingF01 === attempt) pendingF01 = null;
          if (activeTab === "f01") await refreshActiveTab();
        }
      } finally {
        button.disabled = false;
      }
    }

    async function createF02() {
      const data = await apiCall(ENDPOINTS.f02, {
        method: "POST",
        body: JSON.stringify({
          source_url: document.getElementById("f02Url").value,
          dataset_name: document.getElementById("f02Name").value,
          total_bytes: Number(document.getElementById("f02Bytes").value),
          expected_blake2b_256: "a".repeat(64)
        })
      });
      if (data) refreshActiveTab();
    }

    async function createF03() {
      const data = await apiCall(ENDPOINTS.f03, {
        method: "POST",
        body: JSON.stringify({
          manifest_url: document.getElementById("f03Url").value,
          stream_format: document.getElementById("f03Fmt").value
        })
      });
      if (data) refreshActiveTab();
    }

    async function createF04() {
      const data = await apiCall(ENDPOINTS.f04, {
        method: "POST",
        body: JSON.stringify({
          target_domain: document.getElementById("f04Domain").value,
          browser_family: document.getElementById("f04Browser").value
        })
      });
      if (data) refreshActiveTab();
    }

    async function createF05() {
      const data = await apiCall(ENDPOINTS.f05, {
        method: "POST",
        body: JSON.stringify({
          daemon_name: document.getElementById("f05Name").value
        })
      });
      if (data) refreshActiveTab();
    }
  </script>
</body>
</html>
"""


def render_batch9_console_html() -> str:
    """Return the mounted interactive CRUD console HTML for Batch 9."""
    return _CONSOLE_HTML


def mount_batch9_console(app: web.Application) -> None:
    """Register the console shell; every data operation uses its API's auth."""

    async def console(request: web.Request) -> web.Response:
        return web.Response(
            text=render_batch9_console_html(),
            content_type="text/html",
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'none'; connect-src 'self'",
                "X-Content-Type-Options": "nosniff",
            },
        )

    app.router.add_get(MOUNT_PATH, console)
