"""Mounted interactive CRUD web console for Production Batch 11 (R13-F11 through R13-F15)."""

from __future__ import annotations

MOUNT_PATH = "/workspace/batch-11"


def render_batch11_console_html() -> str:
    """Return self-contained interactive CRUD console wired via authenticated fetch()."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader — Production Batch 11 Console (R13-F11..F15)</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
    }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    header {
      padding: 16px 24px;
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
    }
    .badge {
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      background: var(--card);
      border: 1px solid var(--border);
    }
    .badge.loading { border-color: var(--accent); color: var(--accent); }
    .badge.empty { border-color: var(--muted); color: var(--muted); }
    .badge.error { border-color: var(--err); color: var(--err); }
    .badge.degraded { border-color: var(--warn); color: var(--warn); }
    .badge.success { border-color: var(--ok); color: var(--ok); }
    main { max-width: 1120px; margin: 20px auto; padding: 0 20px 40px; }
    .auth-bar, .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      margin-bottom: 16px;
    }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    input, select, textarea, button {
      background: #0b1220;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 13px;
    }
    button { cursor: pointer; font-weight: 600; }
    button.primary { background: #0284c7; border-color: #0284c7; }
    button.danger { background: #b91c1c; border-color: #b91c1c; }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 14px; }
    .tab.active { background: #0284c7; border-color: #0284c7; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
    th, td { border-bottom: 1px solid var(--border); padding: 8px; text-align: left; }
    pre {
      background: #0b1220;
      padding: 12px;
      border-radius: 8px;
      overflow-x: auto;
      font-size: 12px;
      border: 1px solid var(--border);
    }
  </style>
</head>
<body>
  <header>
    <div>
      <strong>SuperVideoDownloader — Production Batch 11 Console</strong>
      <div style="color:var(--muted);font-size:12px;">R13-F11 Telemetry · R13-F12 Typed MCP · R13-F13 CloudEvents Bridge · R13-F14 Hybrid Search · R13-F15 CI Suite</div>
    </div>
    <span id="ui-state-badge" class="badge empty" data-state="empty">STATE: EMPTY</span>
  </header>

  <main>
    <section class="auth-bar">
      <div class="row">
        <label>Auth Mode:
          <select id="auth-mode">
            <option value="bearer">Authorization: Bearer</option>
            <option value="apikey">X-API-Key</option>
          </select>
        </label>
        <input id="auth-token" type="password" placeholder="Paste verified session token or API key" style="flex:1;min-width:260px;" />
        <button class="primary" onclick="refreshCurrent()">Refresh</button>
      </div>
    </section>

    <div class="tabs" id="feature-tabs"></div>

    <section class="panel">
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <strong id="active-title">R13-F11 — R07 Telemetry &amp; Metering</strong>
        <span id="active-endpoint" style="color:var(--muted);font-size:12px;"></span>
      </div>
      <div style="margin-bottom:10px;">
        <textarea id="create-payload" rows="4" style="width:100%;box-sizing:border-box;"></textarea>
      </div>
      <div class="row">
        <input id="idempotency-key" placeholder="Optional Idempotency-Key" />
        <button class="primary" onclick="createRecord()">Create Record</button>
        <input id="delete-id" placeholder="Record ID to delete" />
        <input id="delete-version" type="number" min="1" value="1" style="width:80px;" />
        <button class="danger" onclick="deleteRecord()">Delete (Optimistic Lock)</button>
      </div>
      <table>
        <thead><tr><th>ID</th><th>Name</th><th>Status</th><th>Version</th><th>Updated</th></tr></thead>
        <tbody id="records-tbody"><tr><td colspan="5">No records loaded yet.</td></tr></tbody>
      </table>
      <pre id="output-log">Ready.</pre>
    </section>
  </main>

  <script>
    const FEATURES = [
      {
        code: "R13-F11",
        title: "R13-F11 — R07 Telemetry & Metering",
        endpoint: "/api/v2/supervideodownloader/r07-telemetry-error-usage-metering-hook/windows",
        sample: { service_name: "ghost-dl-edge", slo_target_pct: 99.9, latency_budget_ms: 180, head_sample_rate: 0.1 }
      },
      {
        code: "R13-F12",
        title: "R13-F12 — Typed MCP Server",
        endpoint: "/api/v2/supervideodownloader/typed-mcp-server-tool-schema-contract/schemas",
        sample: { tool_name: "fetch_media", schema_version: "1.0.0", input_schema: { properties: { url: { type: "string" } }, required: ["url"] }, required_capability: "mcp.download", requires_hitl: false }
      },
      {
        code: "R13-F13",
        title: "R13-F13 — R03 CloudEvents Bridge",
        endpoint: "/api/v2/supervideodownloader/r03-cloudevents-durable-workflow-bridge/bridges",
        sample: { workflow_name: "post-download-sync", trigger_event_type: "com.aether.r13.download.done.v1", target_endpoint: "https://hooks.example.com/n8n", steps_dag: [{ id: "validate", depends_on: [] }, { id: "notify", depends_on: ["validate"] }] }
      },
      {
        code: "R13-F14",
        title: "R13-F14 — R24 Hybrid Search",
        endpoint: "/api/v2/supervideodownloader/r24-hybrid-lexical-vector-search-adapter/checkpoints",
        sample: { index_name: "media-catalog-v1", rrf_k: 60, vector_dims: 4 }
      },
      {
        code: "R13-F15",
        title: "R13-F15 — Automated CI Suite",
        endpoint: "/api/v2/supervideodownloader/automated-contract-load-regression-ci-suite/suites",
        sample: { suite_name: "release-gate-v1", contract_version: "1.0.0", p95_budget_ms: 180.0, min_coverage_pct: 85.0 }
      }
    ];

    let activeIdx = 0;

    function setUiState(state, message) {
      const badge = document.getElementById("ui-state-badge");
      badge.className = "badge " + state;
      badge.dataset.state = state;
      badge.textContent = "STATE: " + state.toUpperCase();
      if (message) {
        document.getElementById("output-log").textContent = message;
      }
    }

    function authHeaders(extra) {
      const headers = Object.assign({ "Content-Type": "application/json" }, extra || {});
      const token = document.getElementById("auth-token").value.trim();
      const mode = document.getElementById("auth-mode").value;
      if (token) {
        if (mode === "bearer") headers["Authorization"] = "Bearer " + token;
        else headers["X-API-Key"] = token;
      }
      return headers;
    }

    function selectFeature(idx) {
      activeIdx = idx;
      const f = FEATURES[idx];
      document.getElementById("active-title").textContent = f.title;
      document.getElementById("active-endpoint").textContent = f.endpoint;
      document.getElementById("create-payload").value = JSON.stringify(f.sample, null, 2);
      document.querySelectorAll(".tab").forEach((el, i) => {
        el.classList.toggle("active", i === idx);
      });
    }

    function renderRows(items) {
      const tbody = document.getElementById("records-tbody");
      if (!items || items.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5">No records found.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map((item) => {
        const name = item.service_name || item.tool_name || item.workflow_name || item.index_name || item.suite_name || "-";
        return `<tr><td>${item.id || ""}</td><td>${name}</td><td>${item.status || ""}</td><td>${item.version || 1}</td><td>${item.updated_at || ""}</td></tr>`;
      }).join("");
    }

    async function refreshCurrent() {
      const f = FEATURES[activeIdx];
      setUiState("loading", "Fetching " + f.endpoint + " ...");
      try {
        const resp = await fetch(f.endpoint, { method: "GET", headers: authHeaders() });
        const body = await resp.json();
        if (resp.status === 429 || resp.status === 503) {
          setUiState("degraded", JSON.stringify(body, null, 2));
          return;
        }
        if (!resp.ok) {
          setUiState("error", JSON.stringify(body, null, 2));
          return;
        }
        const items = body.items || [];
        renderRows(items);
        setUiState(items.length ? "success" : "empty", JSON.stringify(body, null, 2));
      } catch (err) {
        setUiState("error", String(err));
      }
    }

    async function createRecord() {
      const f = FEATURES[activeIdx];
      setUiState("loading", "Creating record on " + f.endpoint + " ...");
      try {
        const payload = JSON.parse(document.getElementById("create-payload").value);
        const idem = document.getElementById("idempotency-key").value.trim();
        const extra = idem ? { "Idempotency-Key": idem } : {};
        const resp = await fetch(f.endpoint, {
          method: "POST",
          headers: authHeaders(extra),
          body: JSON.stringify(payload)
        });
        const body = await resp.json();
        if (resp.status === 429 || resp.status === 503) {
          setUiState("degraded", JSON.stringify(body, null, 2));
          return;
        }
        if (!resp.ok) {
          setUiState("error", JSON.stringify(body, null, 2));
          return;
        }
        setUiState("success", JSON.stringify(body, null, 2));
        await refreshCurrent();
      } catch (err) {
        setUiState("error", String(err));
      }
    }

    async function deleteRecord() {
      const f = FEATURES[activeIdx];
      const recId = document.getElementById("delete-id").value.trim();
      const version = Number(document.getElementById("delete-version").value || "1");
      if (!recId) {
        setUiState("error", "Record ID is required for delete.");
        return;
      }
      setUiState("loading", "Deleting " + recId + " ...");
      try {
        const resp = await fetch(`${f.endpoint}/${encodeURIComponent(recId)}?expected_version=${version}`, {
          method: "DELETE",
          headers: authHeaders()
        });
        const body = await resp.json();
        if (resp.status === 429 || resp.status === 503) {
          setUiState("degraded", JSON.stringify(body, null, 2));
          return;
        }
        if (!resp.ok) {
          setUiState("error", JSON.stringify(body, null, 2));
          return;
        }
        setUiState("success", JSON.stringify(body, null, 2));
        await refreshCurrent();
      } catch (err) {
        setUiState("error", String(err));
      }
    }

    const tabsEl = document.getElementById("feature-tabs");
    FEATURES.forEach((f, idx) => {
      const btn = document.createElement("button");
      btn.className = "tab";
      btn.textContent = f.code;
      btn.onclick = () => selectFeature(idx);
      tabsEl.appendChild(btn);
    });
    selectFeature(0);
  </script>
</body>
</html>
"""
