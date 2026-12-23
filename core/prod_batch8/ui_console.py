"""Mounted interactive CRUD web console for Batch 8 (R13-F76 through R13-F80)."""

from __future__ import annotations

MOUNT_PATH = "/workspace/batch-8"

_CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Batch 8 Production Console (R13-F76 – R13-F80)</title>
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
    input, select, textarea, button {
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
    button.secondary {
      background: #334155;
      color: var(--text);
    }
    button.danger {
      background: var(--err);
      color: #fff;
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
      <h1 style="margin:0;font-size:20px;">Batch 8 Production Console — R13-F76 to R13-F80</h1>
      <div style="color:var(--muted);font-size:12px;">Live SQLite WAL • Authenticated API Key / HMAC Session • Zero Spoofed Headers</div>
    </div>
    <div class="auth-bar">
      <select id="authMode">
        <option value="api-key">X-API-Key</option>
        <option value="bearer">Authorization: Bearer</option>
      </select>
      <input id="authToken" type="password" placeholder="Paste API key or session token" size="34" />
      <button id="refreshBtn" onclick="refreshActiveTab()">Refresh</button>
    </div>
  </header>

  <div id="statusBanner" class="status-banner status-empty" data-state="empty">
    State: empty — enter an API key or HMAC session token and select a feature tab.
  </div>

  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('f76', this)">R13-F76 Render-Farm Pre-Stager</button>
    <button class="tab-btn" onclick="switchTab('f77', this)">R13-F77 Satellite/Edge FEC</button>
    <button class="tab-btn" onclick="switchTab('f78', this)">R13-F78 Multi-Cloud Migration</button>
    <button class="tab-btn" onclick="switchTab('f79', this)">R13-F79 Open-Weight AI Router</button>
    <button class="tab-btn" onclick="switchTab('f80', this)">R13-F80 Autonomous NL Execution</button>
  </div>

  <section id="panel-f76" class="panel active">
    <h2>R13-F76: Render-Farm Asset Pre-Stager</h2>
    <div class="form-grid">
      <input id="f76Namespace" placeholder="K8s namespace (e.g. studio-vfx)" value="studio-vfx" />
      <input id="f76JobName" placeholder="Job name" value="shot-042-render" />
      <input id="f76Nodes" placeholder="DAG nodes comma-separated" value="ingest,rig,shade,render" />
      <button onclick="createF76Job()">Create Pre-Stage Job</button>
    </div>
    <pre id="out-f76">[]</pre>
  </section>

  <section id="panel-f77" class="panel">
    <h2>R13-F77: High-Latency Satellite/Edge Mode</h2>
    <div class="form-grid">
      <input id="f77Name" placeholder="Link name" value="starlink-maritime-01" />
      <input id="f77Url" placeholder="HTTPS endpoint" value="https://edge.example.com/uplink" />
      <input id="f77Rtt" type="number" placeholder="RTT ms" value="600" />
      <input id="f77Loss" type="number" placeholder="Loss %" value="5" />
      <button onclick="createF77Link()">Create Satellite Link</button>
    </div>
    <pre id="out-f77">[]</pre>
  </section>

  <section id="panel-f78" class="panel">
    <h2>R13-F78: Multi-Cloud Migration Orchestrator</h2>
    <div class="form-grid">
      <input id="f78Name" placeholder="Migration name" value="pb-archive-to-r2" />
      <select id="f78Src"><option value="s3">s3</option><option value="gcp">gcp</option><option value="azure">azure</option><option value="r2">r2</option></select>
      <input id="f78SrcUri" placeholder="Source URI" value="s3://prod-media/raw" />
      <select id="f78Dst"><option value="r2">r2</option><option value="s3">s3</option><option value="gcp">gcp</option><option value="azure">azure</option></select>
      <input id="f78DstUri" placeholder="Dest URI" value="r2://edge-vault/raw" />
      <input id="f78Tb" type="number" placeholder="Total TB" value="250" />
      <button onclick="createF78Migration()">Create Migration</button>
    </div>
    <pre id="out-f78">[]</pre>
  </section>

  <section id="panel-f79" class="panel">
    <h2>R13-F79: Open-Weight AI Model &amp; Unit Economics Router</h2>
    <div class="form-grid">
      <button onclick="seedF79Matrix()">Seed Audited Apache-2.0/MIT Matrix</button>
      <input id="f79Name" placeholder="Model name" value="Qwen3.5-4B-Custom" />
      <input id="f79License" placeholder="Weight license" value="Apache-2.0" />
      <button class="secondary" onclick="registerF79Model()">Register Custom Model</button>
    </div>
    <pre id="out-f79">[]</pre>
  </section>

  <section id="panel-f80" class="panel">
    <h2>R13-F80: Autonomous Natural-Language AI Execution Engine</h2>
    <div class="form-grid">
      <input id="f80Prompt" placeholder="Natural-language transfer prompt" value="Mirror Q4 arXiv PDFs and verify SHA-256 over VPN" />
      <input id="f80Url" placeholder="Target HTTPS URL" value="https://arxiv.org/pdf/2601.00001.pdf" />
      <input id="f80Gb" type="number" placeholder="Estimated GB" value="12" />
      <button onclick="createF80Plan()">Create HITL Plan</button>
    </div>
    <pre id="out-f80">[]</pre>
  </section>

  <script>
    let activeTab = "f76";

    const ENDPOINTS = {
      f76: "/api/v2/supervideodownloader/render-farm-prestager/jobs",
      f77: "/api/v2/supervideodownloader/satellite-edge/links",
      f78: "/api/v2/supervideodownloader/multicloud-migration/migrations",
      f79: "/api/v2/supervideodownloader/open-weight-router/models",
      f80: "/api/v2/supervideodownloader/nl-ai-execution/plans"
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
        if (!res.ok) {
          setStatus("error", "HTTP " + res.status + " — " + (body.error && body.error.message || "Request failed"));
          return null;
        }
        const items = body.items || body.models || body.jobs || body.links || body.migrations || body.plans;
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
      const data = await apiCall(ENDPOINTS[activeTab], { method: "GET" });
      if (data) {
        document.getElementById("out-" + activeTab).textContent = JSON.stringify(data, null, 2);
      }
    }

    async function createF76Job() {
      const nodes = document.getElementById("f76Nodes").value.split(",").map((s) => s.trim()).filter(Boolean);
      const edges = [];
      for (let i = 0; i < nodes.length - 1; i++) edges.push([nodes[i], nodes[i + 1]]);
      const data = await apiCall(ENDPOINTS.f76, {
        method: "POST",
        body: JSON.stringify({
          namespace: document.getElementById("f76Namespace").value,
          job_name: document.getElementById("f76JobName").value,
          dag_nodes: nodes,
          dag_edges: edges
        })
      });
      if (data) refreshActiveTab();
    }

    async function createF77Link() {
      const data = await apiCall(ENDPOINTS.f77, {
        method: "POST",
        body: JSON.stringify({
          link_name: document.getElementById("f77Name").value,
          endpoint_url: document.getElementById("f77Url").value,
          rtt_ms: Number(document.getElementById("f77Rtt").value),
          packet_loss_pct: Number(document.getElementById("f77Loss").value)
        })
      });
      if (data) refreshActiveTab();
    }

    async function createF78Migration() {
      const data = await apiCall(ENDPOINTS.f78, {
        method: "POST",
        body: JSON.stringify({
          migration_name: document.getElementById("f78Name").value,
          source_provider: document.getElementById("f78Src").value,
          source_uri: document.getElementById("f78SrcUri").value,
          dest_provider: document.getElementById("f78Dst").value,
          dest_uri: document.getElementById("f78DstUri").value,
          total_tb: Number(document.getElementById("f78Tb").value),
          target_tb_per_day: 120.0,
          cutover_window_utc: "2026-12-20T02:00:00Z"
        })
      });
      if (data) refreshActiveTab();
    }

    async function seedF79Matrix() {
      const data = await apiCall("/api/v2/supervideodownloader/open-weight-router/models/seed", {
        method: "POST",
        body: JSON.stringify({})
      });
      if (data) refreshActiveTab();
    }

    async function registerF79Model() {
      const data = await apiCall(ENDPOINTS.f79, {
        method: "POST",
        body: JSON.stringify({
          model_name: document.getElementById("f79Name").value,
          modality: "Metadata/Manifest SLM",
          params_label: "4B",
          weight_license: document.getElementById("f79License").value,
          vram_profile: "CPU / 4 GB GGUF",
          deployment_tier: "desktop_cpu",
          cost_per_1k_transfers_usd: 0.0
        })
      });
      if (data) refreshActiveTab();
    }

    async function createF80Plan() {
      const data = await apiCall(ENDPOINTS.f80, {
        method: "POST",
        body: JSON.stringify({
          prompt_text: document.getElementById("f80Prompt").value,
          target_urls: [document.getElementById("f80Url").value],
          estimated_gb: Number(document.getElementById("f80Gb").value),
          disk_cap_gb: 100.0,
          bandwidth_cap_mbps: 500.0
        })
      });
      if (data) refreshActiveTab();
    }
  </script>
</body>
</html>
"""


def render_batch8_console_html() -> str:
    """Return the mounted interactive CRUD console HTML for Batch 8."""
    return _CONSOLE_HTML
