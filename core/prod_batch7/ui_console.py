"""Layer 4 Web Interactive CRUD Console for Production Batch 7 (R13-F71-R13-F75).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-7`` using Python standard library modules only. Every form
field name, JSON payload key, action sub-route, DELETE ``?expected_version=...``
query parameter, and record ID handling matches the Batch 7 REST API contract.
"""

from __future__ import annotations

import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-7"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F71",
        "slug": "smart-archive",
        "title": "Smart Archive",
        "endpoint": "/api/v2/supervideodownloader/smart-archive",
        "id_key": "id",
        "summary": "Extract bounded archives and inspect archive entry manifests.",
    },
    {
        "code": "R13-F72",
        "slug": "cost-chargeback",
        "title": "Cost Chargeback",
        "endpoint": "/api/v2/supervideodownloader/cost-chargeback",
        "id_key": "id",
        "summary": "Track transfer usage by project tag and generate Stripe invoices.",
    },
    {
        "code": "R13-F73",
        "slug": "unified-sdk",
        "title": "Unified SDK",
        "endpoint": "/api/v2/supervideodownloader/unified-sdk",
        "id_key": "id",
        "summary": "Register ABI contracts and generate typed SDK codegen snippets.",
    },
    {
        "code": "R13-F74",
        "slug": "cdn-origin-shield",
        "title": "CDN Origin Shield",
        "endpoint": "/api/v2/supervideodownloader/cdn-origin-shield",
        "id_key": "id",
        "summary": "Sign byte-range edge URLs and trigger origin shield prewarms.",
    },
    {
        "code": "R13-F75",
        "slug": "retention-purge",
        "title": "Retention Purge",
        "endpoint": "/api/v2/supervideodownloader/retention-purge",
        "id_key": "id",
        "summary": "Track crypto-shredding records, legal holds, and purge execution.",
    },
)

_CONSOLE_HTML_TEMPLATE: Final[str] = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="app-mount" content="__MOUNT_PATH__">
  <title>Production Batch 7 Console (R13-F71-R13-F75) - Super Video Downloader</title>
  <style>
    :root {
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #273449;
      --border: #475569;
      --text: #f8fafc;
      --text-muted: #cbd5e1;
      --accent: #38bdf8;
      --accent-strong: #0284c7;
      --success-bg: #064e3b;
      --success-text: #a7f3d0;
      --warn-bg: #78350f;
      --warn-text: #fde68a;
      --error-bg: #7f1d1d;
      --error-text: #fecaca;
      --loading-bg: #1e3a8a;
      --loading-text: #bfdbfe;
      --empty-bg: #334155;
      --empty-text: #e2e8f0;
      --focus: #fbbf24;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      padding: 1rem 1.5rem;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0 0 0.25rem; font-size: 1.35rem; }
    .subtitle { margin: 0; color: var(--text-muted); font-size: 0.9rem; }
    main { max-width: 1200px; margin: 0 auto; padding: 1.25rem 1.5rem 2.5rem; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
      margin-bottom: 1rem;
    }
    .auth-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.75rem;
      align-items: end;
    }
    label {
      display: block;
      font-size: 0.85rem;
      color: var(--text-muted);
      margin-bottom: 0.25rem;
    }
    input, select, textarea {
      width: 100%;
      padding: 0.5rem 0.65rem;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      font: inherit;
      font-size: 0.9rem;
    }
    textarea { min-height: 68px; font-family: ui-monospace, monospace; }
    input:focus, select:focus, textarea:focus, button:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.4rem 0;
    }
    .checkbox-row input[type="checkbox"] {
      width: auto;
      margin: 0;
    }
    .checkbox-row label {
      margin: 0;
      color: var(--text);
    }
    button {
      padding: 0.5rem 0.9rem;
      border-radius: 6px;
      border: 1px solid transparent;
      background: var(--accent-strong);
      color: #ffffff;
      font-weight: 600;
      font-size: 0.88rem;
      cursor: pointer;
    }
    button:hover { background: var(--accent); color: #0f172a; }
    button.secondary {
      background: var(--surface-alt);
      border-color: var(--border);
      color: var(--text);
    }
    button.danger { background: #b91c1c; color: #ffffff; }
    button.danger:hover { background: #ef4444; color: #ffffff; }
    .tablist {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 1rem;
    }
    .tab-btn {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text-muted);
    }
    .tab-btn[aria-selected="true"] {
      background: var(--accent-strong);
      border-color: var(--accent);
      color: #ffffff;
    }
    .status-bar {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.65rem 0.9rem;
      border-radius: 8px;
      margin-bottom: 1rem;
      font-size: 0.9rem;
      border: 1px solid transparent;
    }
    .state-badge {
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      background: rgba(255, 255, 255, 0.14);
    }
    .status-loading { background: var(--loading-bg); color: var(--loading-text); }
    .status-empty { background: var(--empty-bg); color: var(--empty-text); }
    .status-error { background: var(--error-bg); color: var(--error-text); }
    .status-degraded { background: var(--warn-bg); color: var(--warn-text); }
    .status-success { background: var(--success-bg); color: var(--success-text); }
    .panel-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 1rem;
    }
    .btn-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.75rem; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 0.5rem;
      font-size: 0.86rem;
    }
    th, td {
      text-align: left;
      padding: 0.5rem 0.6rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
    }
    th { color: var(--text-muted); font-weight: 600; }
    pre {
      margin: 0.5rem 0 0;
      padding: 0.75rem;
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow-x: auto;
      font-size: 0.82rem;
      max-height: 280px;
      color: #e2e8f0;
    }
    .hidden { display: none; }
    .note { font-size: 0.8rem; color: var(--text-muted); margin-top: 0.5rem; }
    .field { margin-bottom: 0.6rem; }
  </style>
</head>
<body>
  <header>
    <h1>Production Batch 7 Console (R13-F71-R13-F75)</h1>
    <p class="subtitle">
      Mount path: <code>__MOUNT_PATH__</code> &middot; Authenticated CRUD &amp;
      action console for Super Video Downloader.
    </p>
  </header>

  <main>
    <section class="card" aria-label="Authentication settings">
      <div class="auth-grid">
        <div>
          <label for="bearer-input">Bearer Token (in-memory only)</label>
          <input id="bearer-input" type="password" autocomplete="off"
                 placeholder="eyJ... (optional)">
        </div>
        <div>
          <label for="apikey-input">X-API-Key (in-memory only)</label>
          <input id="apikey-input" type="password" autocomplete="off"
                 placeholder="svd_... (optional)">
        </div>
        <div class="btn-row">
          <button id="save-auth-btn" type="button">Apply Auth</button>
          <button id="clear-auth-btn" type="button" class="secondary">Clear</button>
        </div>
      </div>
      <p class="note">
        Credentials stay in JS memory for this session only (never saved to
        localStorage/sessionStorage). No spoofable
        <code>x-tenant-id</code> or <code>x-actor-id</code> headers are sent.
      </p>
    </section>

    <div id="status-bar" class="status-bar status-empty" role="status"
         aria-live="polite" data-state="empty">
      <span id="state-badge" class="state-badge">empty</span>
      <span id="status-text">Ready. Select a feature tab and click Refresh.</span>
    </div>

    <div id="tablist" class="tablist" role="tablist"
         aria-label="Batch 7 modules"></div>

    <section id="workspace-panel" class="card" role="tabpanel"></section>

    <section class="card" aria-label="API response output">
      <strong>Last API Response</strong>
      <pre id="output-pre">{}</pre>
    </section>
  </main>

  <script>
    (() => {
      "use strict";

      const FEATURES = __FEATURE_CONFIG_JSON__;

      const authState = {
        bearerToken: "",
        apiKey: "",
      };

      const uiState = {
        activeCode: FEATURES[0].code,
        recordsByCode: {},
        selectedByCode: {},
      };

      const statusBar = document.getElementById("status-bar");
      const stateBadge = document.getElementById("state-badge");
      const statusText = document.getElementById("status-text");
      const outputPre = document.getElementById("output-pre");
      const tablist = document.getElementById("tablist");
      const workspace = document.getElementById("workspace-panel");

      function setUiState(state, message, payload) {
        const valid = ["loading", "empty", "error", "degraded", "success"];
        const normalized = valid.includes(state) ? state : "error";
        statusBar.dataset.state = normalized;
        statusBar.className = "status-bar status-" + normalized;
        stateBadge.textContent = normalized;
        statusText.textContent = message;
        if (payload !== undefined) {
          outputPre.textContent =
            typeof payload === "string"
              ? payload
              : JSON.stringify(payload, null, 2);
        }
      }

      function buildHeaders(hasJsonBody) {
        const headers = { Accept: "application/json" };
        if (hasJsonBody) {
          headers["Content-Type"] = "application/json";
        }
        if (authState.bearerToken) {
          headers["Authorization"] = "Bearer " + authState.bearerToken;
        }
        if (authState.apiKey) {
          headers["X-API-Key"] = authState.apiKey;
        }
        return headers;
      }

      async function apiRequest(method, path, body) {
        setUiState("loading", method + " " + path + " ...");
        const hasBody = body !== undefined && body !== null;
        try {
          const resp = await fetch(path, {
            method,
            headers: buildHeaders(hasBody),
            body: hasBody ? JSON.stringify(body) : undefined,
          });
          const rawText = await resp.text();
          let data = rawText;
          try {
            data = rawText ? JSON.parse(rawText) : {};
          } catch (_err) {
            data = { raw: rawText };
          }
          if (resp.status === 429 || resp.status === 503) {
            setUiState(
              "degraded",
              "HTTP " + resp.status + " (degraded/rate-limited) on " + path,
              data
            );
            return { ok: false, status: resp.status, data };
          }
          if (!resp.ok) {
            setUiState(
              "error",
              "HTTP " + resp.status + " error on " + method + " " + path,
              data
            );
            return { ok: false, status: resp.status, data };
          }
          return { ok: true, status: resp.status, data };
        } catch (err) {
          setUiState("error", "Network error: " + String(err), { error: String(err) });
          return { ok: false, status: 0, data: null };
        }
      }

      function extractRecords(payload) {
        if (Array.isArray(payload)) return payload;
        if (payload && Array.isArray(payload.items)) return payload.items;
        if (payload && Array.isArray(payload.records)) return payload.records;
        if (payload && Array.isArray(payload.data)) return payload.data;
        return [];
      }

      function activeFeature() {
        return FEATURES.find((f) => f.code === uiState.activeCode) || FEATURES[0];
      }

      function fieldEl(id, label, type, value, placeholder) {
        const wrap = document.createElement("div");
        wrap.className = "field";
        const lbl = document.createElement("label");
        lbl.htmlFor = id;
        lbl.textContent = label;
        const input =
          type === "textarea"
            ? document.createElement("textarea")
            : document.createElement("input");
        input.id = id;
        if (type !== "textarea") input.type = type || "text";
        if (value !== undefined && value !== null) input.value = String(value);
        if (placeholder) input.placeholder = placeholder;
        wrap.appendChild(lbl);
        wrap.appendChild(input);
        return wrap;
      }

      function checkboxEl(id, label, checked) {
        const wrap = document.createElement("div");
        wrap.className = "checkbox-row";
        const input = document.createElement("input");
        input.id = id;
        input.type = "checkbox";
        input.checked = Boolean(checked);
        const lbl = document.createElement("label");
        lbl.htmlFor = id;
        lbl.textContent = label;
        wrap.appendChild(input);
        wrap.appendChild(lbl);
        return wrap;
      }

      function val(id) {
        const el = document.getElementById(id);
        return el ? el.value.trim() : "";
      }

      function checked(id) {
        const el = document.getElementById(id);
        return el ? Boolean(el.checked) : false;
      }

      function numVal(id, fallback) {
        const raw = val(id);
        if (!raw) return fallback;
        const n = Number(raw);
        return Number.isFinite(n) ? n : fallback;
      }

      function renderTabs() {
        tablist.innerHTML = "";
        FEATURES.forEach((feat) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.role = "tab";
          btn.className = "tab-btn";
          btn.textContent = feat.code + " " + feat.title;
          btn.setAttribute(
            "aria-selected",
            feat.code === uiState.activeCode ? "true" : "false"
          );
          btn.addEventListener("click", () => {
            uiState.activeCode = feat.code;
            renderTabs();
            renderWorkspace();
          });
          tablist.appendChild(btn);
        });
      }

      async function refreshList(feat) {
        const res = await apiRequest("GET", feat.endpoint);
        if (!res.ok) return;
        const items = extractRecords(res.data);
        uiState.recordsByCode[feat.code] = items;
        if (items.length === 0) {
          setUiState("empty", feat.code + ": 0 records found.", res.data);
        } else {
          setUiState(
            "success",
            feat.code + ": loaded " + items.length + " record(s).",
            res.data
          );
        }
        renderWorkspace();
      }

      async function deleteRecord(feat, record) {
        const recId = record[feat.id_key] || record.id || "";
        const version =
          record.version !== undefined ? record.version : val("delete-version");
        const query =
          version !== "" && version !== undefined
            ? "?expected_version=" + encodeURIComponent(String(version))
            : "";
        const url = feat.endpoint + "/" + encodeURIComponent(String(recId)) + query;
        const res = await apiRequest("DELETE", url);
        if (res.ok) {
          setUiState("success", "Deleted " + recId, res.data);
          await refreshList(feat);
        }
      }

      function buildCreateFields(feat) {
        const frag = document.createDocumentFragment();
        if (feat.code === "R13-F71") {
          frag.appendChild(fieldEl("c-name", "name", "text", "", "archive-policy-1"));
          frag.appendChild(fieldEl("c-format", "archive_format", "text", "zip", "zip"));
          frag.appendChild(
            fieldEl("c-ratio", "max_compression_ratio", "number", "10", "10")
          );
        } else if (feat.code === "R13-F72") {
          frag.appendChild(fieldEl("c-name", "name", "text", "", "billing-team-1"));
          frag.appendChild(
            fieldEl("c-customer", "stripe_customer_ref", "text", "", "cus_12345")
          );
          frag.appendChild(
            fieldEl("c-rate", "rate_per_gb_usd", "number", "0.08", "0.08")
          );
          frag.appendChild(
            fieldEl("c-budget", "monthly_budget_usd", "number", "500", "500")
          );
        } else if (feat.code === "R13-F73") {
          frag.appendChild(fieldEl("c-name", "name", "text", "", "sdk-profile-1"));
          frag.appendChild(
            fieldEl("c-audience", "oidc_audience", "text", "", "svd-api")
          );
          frag.appendChild(
            fieldEl("c-grpc", "grpc_endpoint", "text", "", "grpc.example.com:443")
          );
        } else if (feat.code === "R13-F74") {
          frag.appendChild(fieldEl("c-name", "name", "text", "", "shield-edge-1"));
          frag.appendChild(
            fieldEl("c-origin", "origin_url", "text", "", "https://origin.example.com")
          );
          frag.appendChild(
            fieldEl("c-ttl", "default_ttl_seconds", "number", "3600", "3600")
          );
        } else if (feat.code === "R13-F75") {
          frag.appendChild(fieldEl("c-name", "name", "text", "", "purge-policy-1"));
          frag.appendChild(fieldEl("c-reg", "regulation", "text", "GDPR", "GDPR"));
          frag.appendChild(
            fieldEl("c-ttl-hours", "default_ttl_hours", "number", "720", "720")
          );
        }
        return frag;
      }

      function createPayload(feat) {
        if (feat.code === "R13-F71") {
          return {
            name: val("c-name"),
            archive_format: val("c-format") || "zip",
            max_compression_ratio: numVal("c-ratio", 10),
          };
        }
        if (feat.code === "R13-F72") {
          return {
            name: val("c-name"),
            stripe_customer_ref: val("c-customer"),
            rate_per_gb_usd: numVal("c-rate", 0.08),
            monthly_budget_usd: numVal("c-budget", 500),
          };
        }
        if (feat.code === "R13-F73") {
          return {
            name: val("c-name"),
            oidc_audience: val("c-audience"),
            grpc_endpoint: val("c-grpc"),
          };
        }
        if (feat.code === "R13-F74") {
          return {
            name: val("c-name"),
            origin_url: val("c-origin"),
            default_ttl_seconds: Math.trunc(numVal("c-ttl", 3600)),
          };
        }
        return {
          name: val("c-name"),
          regulation: val("c-reg") || "GDPR",
          default_ttl_hours: Math.trunc(numVal("c-ttl-hours", 720)),
        };
      }

      function buildActionSection(feat, selectedId) {
        const box = document.createElement("div");
        const idField = fieldEl(
          "action-id",
          "Target Record ID",
          "text",
          selectedId || "",
          "Select a row or paste ID"
        );
        box.appendChild(idField);
        box.appendChild(
          fieldEl("delete-version", "expected_version (for DELETE)", "number", "1", "1")
        );

        const row = document.createElement("div");
        row.className = "btn-row";

        if (feat.code === "R13-F71") {
          box.appendChild(
            fieldEl("a-archive-b64", "archive_base64", "textarea", "", "UEsDB...")
          );
          const extractBtn = document.createElement("button");
          extractBtn.type = "button";
          extractBtn.textContent = "POST /extract";
          extractBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/extract",
              { archive_base64: val("a-archive-b64") }
            );
            if (res.ok) setUiState("success", "Archive extracted for " + rid, res.data);
          });
          const entriesBtn = document.createElement("button");
          entriesBtn.type = "button";
          entriesBtn.className = "secondary";
          entriesBtn.textContent = "GET /entries";
          entriesBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "GET",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/entries"
            );
            if (res.ok) setUiState("success", "Loaded entries for " + rid, res.data);
          });
          row.appendChild(extractBtn);
          row.appendChild(entriesBtn);
        } else if (feat.code === "R13-F72") {
          box.appendChild(
            fieldEl("a-project-tag", "project_tag", "text", "", "media-pipeline")
          );
          box.appendChild(
            fieldEl("a-transfer-gb", "transfer_gb", "number", "12.5", "12.5")
          );
          const usageBtn = document.createElement("button");
          usageBtn.type = "button";
          usageBtn.textContent = "POST /usage";
          usageBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/usage",
              {
                project_tag: val("a-project-tag"),
                transfer_gb: numVal("a-transfer-gb", 0),
              }
            );
            if (res.ok) setUiState("success", "Usage recorded for " + rid, res.data);
          });
          const invBtn = document.createElement("button");
          invBtn.type = "button";
          invBtn.className = "secondary";
          invBtn.textContent = "POST /invoice";
          invBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/invoice",
              {}
            );
            if (res.ok) setUiState("success", "Invoice generated for " + rid, res.data);
          });
          row.appendChild(usageBtn);
          row.appendChild(invBtn);
        } else if (feat.code === "R13-F73") {
          box.appendChild(fieldEl("a-sdk-lang", "sdk_lang", "text", "python", "python"));
          box.appendChild(fieldEl("a-semver", "semver", "text", "1.0.0", "1.0.0"));
          box.appendChild(
            fieldEl("a-abi-sha", "abi_sha256", "text", "", "64-char hex digest")
          );
          box.appendChild(
            fieldEl("a-asset-uri", "asset_uri", "text", "", "https://example.com/v.mp4")
          );
          const contractBtn = document.createElement("button");
          contractBtn.type = "button";
          contractBtn.textContent = "POST /contracts";
          contractBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/contracts",
              {
                sdk_lang: val("a-sdk-lang"),
                semver: val("a-semver"),
                abi_sha256: val("a-abi-sha"),
              }
            );
            if (res.ok) setUiState("success", "Contract registered for " + rid, res.data);
          });
          const codegenBtn = document.createElement("button");
          codegenBtn.type = "button";
          codegenBtn.className = "secondary";
          codegenBtn.textContent = "POST /codegen";
          codegenBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/codegen",
              {
                sdk_lang: val("a-sdk-lang"),
                asset_uri: val("a-asset-uri"),
              }
            );
            if (res.ok) setUiState("success", "Codegen complete for " + rid, res.data);
          });
          row.appendChild(contractBtn);
          row.appendChild(codegenBtn);
        } else if (feat.code === "R13-F74") {
          box.appendChild(
            fieldEl("a-obj-path", "object_path", "text", "", "/videos/sample.mp4")
          );
          box.appendChild(
            fieldEl("a-byte-range", "byte_range", "text", "bytes=0-1048575", "bytes=0-1023")
          );
          box.appendChild(
            fieldEl("a-pop-region", "pop_region", "text", "ap-south-1", "ap-south-1")
          );
          const signBtn = document.createElement("button");
          signBtn.type = "button";
          signBtn.textContent = "POST /sign-url";
          signBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/sign-url",
              {
                object_path: val("a-obj-path"),
                byte_range: val("a-byte-range"),
                pop_region: val("a-pop-region"),
              }
            );
            if (res.ok) setUiState("success", "Signed URL created for " + rid, res.data);
          });
          const prewarmBtn = document.createElement("button");
          prewarmBtn.type = "button";
          prewarmBtn.className = "secondary";
          prewarmBtn.textContent = "POST /prewarm";
          prewarmBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/prewarm",
              {}
            );
            if (res.ok) setUiState("success", "Prewarm queued for " + rid, res.data);
          });
          row.appendChild(signBtn);
          row.appendChild(prewarmBtn);
        } else if (feat.code === "R13-F75") {
          box.appendChild(
            fieldEl("a-transfer-ref", "transfer_ref", "text", "", "tx_001")
          );
          box.appendChild(
            fieldEl("a-key-sha", "data_key_sha256", "text", "", "64-char hex digest")
          );
          box.appendChild(checkboxEl("a-legal-hold", "legal_hold", false));
          const recBtn = document.createElement("button");
          recBtn.type = "button";
          recBtn.textContent = "POST /records";
          recBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/records",
              {
                transfer_ref: val("a-transfer-ref"),
                data_key_sha256: val("a-key-sha"),
                legal_hold: checked("a-legal-hold"),
              }
            );
            if (res.ok) setUiState("success", "Retention record added for " + rid, res.data);
          });
          const purgeBtn = document.createElement("button");
          purgeBtn.type = "button";
          purgeBtn.className = "secondary";
          purgeBtn.textContent = "POST /execute-purge";
          purgeBtn.addEventListener("click", async () => {
            const rid = val("action-id");
            const res = await apiRequest(
              "POST",
              feat.endpoint + "/" + encodeURIComponent(rid) + "/execute-purge",
              {}
            );
            if (res.ok) setUiState("success", "Purge executed for " + rid, res.data);
          });
          row.appendChild(recBtn);
          row.appendChild(purgeBtn);
        }

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "danger";
        delBtn.textContent = "DELETE";
        delBtn.addEventListener("click", async () => {
          const rid = val("action-id");
          const ver = val("delete-version");
          const query = ver ? "?expected_version=" + encodeURIComponent(ver) : "";
          const res = await apiRequest(
            "DELETE",
            feat.endpoint + "/" + encodeURIComponent(rid) + query
          );
          if (res.ok) {
            setUiState("success", "Deleted " + rid, res.data);
            await refreshList(feat);
          }
        });
        row.appendChild(delBtn);

        box.appendChild(row);
        return box;
      }

      function renderWorkspace() {
        const feat = activeFeature();
        const items = uiState.recordsByCode[feat.code] || [];
        const selectedId = uiState.selectedByCode[feat.code] || "";

        workspace.innerHTML = "";
        const heading = document.createElement("h2");
        heading.style.margin = "0 0 0.25rem";
        heading.style.fontSize = "1.1rem";
        heading.textContent = feat.code + " - " + feat.title;
        workspace.appendChild(heading);

        const desc = document.createElement("p");
        desc.className = "subtitle";
        desc.style.marginBottom = "1rem";
        desc.textContent = feat.summary + " (" + feat.endpoint + ")";
        workspace.appendChild(desc);

        const grid = document.createElement("div");
        grid.className = "panel-grid";

        const createCard = document.createElement("div");
        createCard.style.background = "var(--surface-alt)";
        createCard.style.padding = "0.9rem";
        createCard.style.borderRadius = "8px";
        const cTitle = document.createElement("h3");
        cTitle.style.margin = "0 0 0.6rem";
        cTitle.style.fontSize = "0.95rem";
        cTitle.textContent = "Create Record";
        createCard.appendChild(cTitle);
        createCard.appendChild(buildCreateFields(feat));
        const cBtnRow = document.createElement("div");
        cBtnRow.className = "btn-row";
        const createBtn = document.createElement("button");
        createBtn.type = "button";
        createBtn.textContent = "Create";
        createBtn.addEventListener("click", async () => {
          const res = await apiRequest("POST", feat.endpoint, createPayload(feat));
          if (res.ok) {
            setUiState("success", feat.code + " record created.", res.data);
            await refreshList(feat);
          }
        });
        const refreshBtn = document.createElement("button");
        refreshBtn.type = "button";
        refreshBtn.className = "secondary";
        refreshBtn.textContent = "Refresh List";
        refreshBtn.addEventListener("click", () => refreshList(feat));
        cBtnRow.appendChild(createBtn);
        cBtnRow.appendChild(refreshBtn);
        createCard.appendChild(cBtnRow);

        const actionCard = document.createElement("div");
        actionCard.style.background = "var(--surface-alt)";
        actionCard.style.padding = "0.9rem";
        actionCard.style.borderRadius = "8px";
        const aTitle = document.createElement("h3");
        aTitle.style.margin = "0 0 0.6rem";
        aTitle.style.fontSize = "0.95rem";
        aTitle.textContent = "Actions & Delete";
        actionCard.appendChild(aTitle);
        actionCard.appendChild(buildActionSection(feat, selectedId));

        grid.appendChild(createCard);
        grid.appendChild(actionCard);
        workspace.appendChild(grid);

        const listHeader = document.createElement("h3");
        listHeader.style.margin = "1.25rem 0 0.4rem";
        listHeader.style.fontSize = "0.95rem";
        listHeader.textContent = "Records (" + items.length + ")";
        workspace.appendChild(listHeader);

        if (items.length === 0) {
          const empty = document.createElement("p");
          empty.className = "note";
          empty.textContent = "No records loaded yet. Click Refresh List or Create.";
          workspace.appendChild(empty);
          return;
        }

        const table = document.createElement("table");
        table.innerHTML =
          "<thead><tr><th>ID</th><th>Name</th><th>Version</th>" +
          "<th>Details</th><th>Actions</th></tr></thead>";
        const tbody = document.createElement("tbody");
        items.forEach((rec) => {
          const tr = document.createElement("tr");
          const id = rec[feat.id_key] || rec.id || "";
          const ver = rec.version !== undefined ? rec.version : "";
          const tdId = document.createElement("td");
          tdId.textContent = String(id);
          const tdName = document.createElement("td");
          tdName.textContent = String(rec.name || "");
          const tdVer = document.createElement("td");
          tdVer.textContent = String(ver);
          const tdDetails = document.createElement("td");
          tdDetails.textContent = JSON.stringify(rec);
          const tdAct = document.createElement("td");
          const selBtn = document.createElement("button");
          selBtn.type = "button";
          selBtn.className = "secondary";
          selBtn.textContent = "Select";
          selBtn.addEventListener("click", () => {
            uiState.selectedByCode[feat.code] = String(id);
            const idInput = document.getElementById("action-id");
            const verInput = document.getElementById("delete-version");
            if (idInput) idInput.value = String(id);
            if (verInput && ver !== "") verInput.value = String(ver);
          });
          const rowDelBtn = document.createElement("button");
          rowDelBtn.type = "button";
          rowDelBtn.className = "danger";
          rowDelBtn.style.marginLeft = "0.35rem";
          rowDelBtn.textContent = "Delete";
          rowDelBtn.addEventListener("click", () => deleteRecord(feat, rec));
          tdAct.appendChild(selBtn);
          tdAct.appendChild(rowDelBtn);
          tr.appendChild(tdId);
          tr.appendChild(tdName);
          tr.appendChild(tdVer);
          tr.appendChild(tdDetails);
          tr.appendChild(tdAct);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        workspace.appendChild(table);
      }

      document.getElementById("save-auth-btn").addEventListener("click", () => {
        authState.bearerToken = val("bearer-input");
        authState.apiKey = val("apikey-input");
        setUiState("success", "Auth headers updated in memory for this session.");
      });

      document.getElementById("clear-auth-btn").addEventListener("click", () => {
        authState.bearerToken = "";
        authState.apiKey = "";
        document.getElementById("bearer-input").value = "";
        document.getElementById("apikey-input").value = "";
        setUiState("empty", "Auth credentials cleared from memory.");
      });

      renderTabs();
      renderWorkspace();
    })();
  </script>
</body>
</html>
"""


def _safe_json_for_script(value: object) -> str:
    """Serialize JSON safely for embedding inside an HTML ``<script>`` tag."""
    raw = json.dumps(value, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_batch7_console_html() -> str:
    """Render the standalone interactive CRUD console for Batch 7 (R13-F71-R13-F75).

    Auth credentials (Bearer token or ``X-API-Key``) are kept strictly in browser
    memory for the active page session-never persisted to Web Storage, never
    hardcoded, and accompanied by zero spoofable identity headers.
    """
    feature_config_json = _safe_json_for_script(FEATURE_SPECS)
    return _CONSOLE_HTML_TEMPLATE.replace("__MOUNT_PATH__", MOUNT_PATH).replace(
        "__FEATURE_CONFIG_JSON__", feature_config_json
    )


__all__ = [
    "FEATURE_SPECS",
    "MOUNT_PATH",
    "render_batch7_console_html",
]
