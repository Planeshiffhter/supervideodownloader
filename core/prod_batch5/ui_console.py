"""Layer 4 Web Interactive CRUD Console for Production Batch 5 (R13-F61–R13-F65).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-5`` using Python 3.13 standard library modules only. Every form
field name, JSON payload key, action sub-route, DELETE ``?expected_version=...``
query parameter, and record ID handling matches the Batch 5 REST API contract.
"""

from __future__ import annotations

import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-5"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F61",
        "slug": "mcp-transfers",
        "title": "MCP Transfers",
        "endpoint": "/api/v2/supervideodownloader/mcp-transfers",
        "id_key": "id",
        "summary": "Manage scoped MCP transfer agents and invoke RPC tools.",
    },
    {
        "code": "R13-F62",
        "slug": "workflow-hooks",
        "title": "R03 Workflow Hooks",
        "endpoint": "/api/v2/supervideodownloader/workflow-hooks",
        "id_key": "id",
        "summary": "Configure signed webhook hooks and trigger workflow events.",
    },
    {
        "code": "R13-F63",
        "slug": "rebac-governance",
        "title": "R22 ReBAC Governance",
        "endpoint": "/api/v2/supervideodownloader/rebac-governance",
        "id_key": "id",
        "summary": "Manage ReBAC governance policies, tuples, and access checks.",
    },
    {
        "code": "R13-F64",
        "slug": "audit-ledger",
        "title": "Audit Ledger",
        "endpoint": "/api/v2/supervideodownloader/audit-ledger",
        "id_key": "id",
        "summary": "Append custody ledger entries and verify hash-chain integrity.",
    },
    {
        "code": "R13-F65",
        "slug": "browser-extension",
        "title": "Browser Extension",
        "endpoint": "/api/v2/supervideodownloader/browser-extension",
        "id_key": "id",
        "summary": "Register browser extensions and perform secure handoffs.",
    },
)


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


def render_batch5_console_html() -> str:
    """Render the standalone interactive CRUD console for Batch 5 (R13-F61–R13-F65).

    Auth credentials (Bearer token or ``X-API-Key``) are kept strictly in browser
    memory for the active page session—never persisted to Web Storage, never
    hardcoded, and accompanied by zero spoofable identity headers.
    """
    feature_config_json = _safe_json_for_script(FEATURE_SPECS)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="app-mount" content="{MOUNT_PATH}">
  <title>Production Batch 5 Console (R13-F61–R13-F65) — Super Video Downloader</title>
  <style>
    :root {{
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
      --focus: #facc15;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .skip-link {{
      position: absolute;
      left: -9999px;
      top: 0;
      background: var(--focus);
      color: #0f172a;
      padding: 0.75rem 1rem;
      font-weight: 700;
      z-index: 1000;
    }}
    .skip-link:focus {{
      left: 0.5rem;
      top: 0.5rem;
    }}
    :focus-visible {{
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }}
    header[role="banner"] {{
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 1rem 1.5rem;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 1.25rem;
    }}
    .brand p {{
      margin: 0.2rem 0 0;
      color: var(--text-muted);
      font-size: 0.875rem;
    }}
    .identity-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.75rem;
      font-size: 0.875rem;
    }}
    .identity-chip {{
      display: inline-block;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      color: var(--text);
    }}
    .auth-bar {{
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
      padding: 0.75rem 1.5rem;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.75rem;
    }}
    .auth-bar label {{
      font-size: 0.85rem;
      font-weight: 600;
    }}
    .auth-bar input {{
      min-width: 12rem;
      max-width: 20rem;
      flex: 1 1 12rem;
    }}
    .banner {{
      padding: 0.75rem 1.5rem;
      font-weight: 600;
      display: none;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }}
    .banner[data-visible="true"] {{
      display: flex;
    }}
    .banner--degraded {{
      background: var(--warn-bg);
      color: var(--warn-text);
      border-bottom: 1px solid #f59e0b;
    }}
    .banner--error {{
      background: var(--error-bg);
      color: var(--error-text);
      border-bottom: 1px solid #ef4444;
    }}
    .banner--success {{
      background: var(--success-bg);
      color: var(--success-text);
      border-bottom: 1px solid #10b981;
    }}
    nav[aria-label="Production Batch 5 Features"] {{
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 0.5rem 1.5rem 0;
    }}
    [role="tablist"] {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
    }}
    [role="tab"] {{
      appearance: none;
      border: 1px solid var(--border);
      border-bottom: none;
      border-radius: 0.5rem 0.5rem 0 0;
      background: var(--surface-alt);
      color: var(--text);
      padding: 0.65rem 1rem;
      font-weight: 600;
      cursor: pointer;
    }}
    [role="tab"][aria-selected="true"] {{
      background: var(--accent-strong);
      color: #ffffff;
      border-color: var(--accent);
    }}
    main[role="main"] {{
      max-width: 1240px;
      margin: 0 auto;
      padding: 1.5rem;
    }}
    .state-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 1rem;
      padding: 0.75rem 1rem;
      border-radius: 0.5rem;
      background: var(--surface);
      border: 1px solid var(--border);
    }}
    .state-pill {{
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.2rem 0.7rem;
      border-radius: 999px;
      font-size: 0.85rem;
      font-weight: 700;
      text-transform: uppercase;
      background: var(--surface-alt);
      border: 1px solid var(--border);
    }}
    .state-pill[data-ui-state="loading"] {{ background: #1e3a8a; color: #dbeafe; }}
    .state-pill[data-ui-state="empty"] {{ background: #334155; color: #e2e8f0; }}
    .state-pill[data-ui-state="error"] {{ background: var(--error-bg); color: var(--error-text); }}
    .state-pill[data-ui-state="degraded"] {{ background: var(--warn-bg); color: var(--warn-text); }}
    .state-pill[data-ui-state="success"] {{ background: var(--success-bg); color: var(--success-text); }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.75rem;
      padding: 1.25rem;
    }}
    .panel[hidden] {{
      display: none;
    }}
    .panel-header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: baseline;
      gap: 0.75rem;
      margin-bottom: 1rem;
    }}
    .panel-header h2 {{
      margin: 0;
      font-size: 1.15rem;
    }}
    .endpoint-tag {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      color: var(--accent);
    }}
    .forms-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
      gap: 1rem;
      margin-bottom: 1.25rem;
    }}
    .card {{
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 1rem;
    }}
    .card h3 {{
      margin: 0 0 0.75rem;
      font-size: 1rem;
    }}
    .field {{
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
      margin-bottom: 0.75rem;
    }}
    .field label {{
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--text-muted);
    }}
    input, select, textarea {{
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 0.375rem;
      padding: 0.5rem 0.65rem;
      font-size: 0.9rem;
    }}
    textarea {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
      min-height: 4.5rem;
      resize: vertical;
    }}
    .actions-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-top: 0.5rem;
    }}
    button {{
      appearance: none;
      border: 1px solid var(--accent);
      background: var(--accent-strong);
      color: #ffffff;
      border-radius: 0.375rem;
      padding: 0.5rem 0.9rem;
      font-size: 0.875rem;
      font-weight: 600;
      cursor: pointer;
    }}
    button.secondary {{
      background: var(--surface-alt);
      border-color: var(--border);
      color: var(--text);
    }}
    button.danger {{
      background: #991b1b;
      border-color: #f87171;
      color: #ffffff;
    }}
    .state-view {{
      display: none;
      padding: 1rem;
      border-radius: 0.5rem;
      border: 1px dashed var(--border);
      margin-bottom: 1rem;
    }}
    .state-view[data-visible="true"] {{
      display: block;
    }}
    .table-wrap {{
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.875rem;
    }}
    th, td {{
      text-align: left;
      padding: 0.6rem 0.75rem;
      border-bottom: 1px solid var(--border);
    }}
    th {{
      color: var(--text-muted);
      background: var(--surface-alt);
    }}
    .response-panel {{
      margin-top: 1.25rem;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.75rem;
      padding: 1rem;
    }}
    .response-panel h3 {{
      margin: 0 0 0.5rem;
      font-size: 0.95rem;
      color: var(--text-muted);
    }}
    .response-panel pre {{
      margin: 0;
      padding: 0.75rem;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      overflow-x: auto;
      max-height: 16rem;
      color: var(--text);
    }}
    footer[role="contentinfo"] {{
      max-width: 1240px;
      margin: 1rem auto 2rem;
      padding: 0 1.5rem;
      color: var(--text-muted);
      font-size: 0.8rem;
    }}
  </style>
</head>
<body data-mount="{MOUNT_PATH}">
  <a class="skip-link" href="#main-content">Skip to main content</a>

  <header role="banner">
    <div class="brand">
      <h1>Super Video Downloader — Batch 5 Console</h1>
      <p>Mount: <code>{MOUNT_PATH}</code> · Features R13-F61 through R13-F65</p>
    </div>
    <div class="identity-bar" aria-label="Security model">
      <span class="identity-chip">Auth: In-memory only</span>
      <span class="identity-chip">Spoofable headers: disabled</span>
    </div>
  </header>

  <section class="auth-bar" aria-label="Authentication and idempotency controls">
    <label for="bearer-token-input">Bearer Token</label>
    <input
      id="bearer-token-input"
      type="password"
      autocomplete="off"
      placeholder="Optional Authorization: Bearer token"
    >
    <label for="api-key-input">X-API-Key</label>
    <input
      id="api-key-input"
      type="password"
      autocomplete="off"
      placeholder="Optional X-API-Key header"
    >
    <label for="idempotency-key-input">Idempotency-Key</label>
    <input
      id="idempotency-key-input"
      type="text"
      autocomplete="off"
      placeholder="Auto-generated per write if blank"
    >
    <button type="button" class="secondary" id="btn-clear-auth">Clear Auth</button>
    <button type="button" class="secondary" id="btn-refresh-all">Refresh Active Tab</button>
  </section>

  <div
    id="degraded-banner"
    class="banner banner--degraded"
    role="alert"
    data-state="degraded"
    data-visible="false"
  >
    <span id="degraded-banner-text">
      Degraded mode active: upstream service reported rate-limit or partial availability (429/503).
    </span>
    <button type="button" class="secondary" id="btn-dismiss-degraded">Dismiss</button>
  </div>

  <div
    id="error-banner"
    class="banner banner--error"
    role="alert"
    data-state="error"
    data-visible="false"
  >
    <span id="error-banner-text">Request failed.</span>
    <button type="button" class="secondary" id="btn-retry-last">Retry</button>
  </div>

  <div
    id="success-banner"
    class="banner banner--success"
    role="status"
    aria-live="polite"
    data-state="success"
    data-visible="false"
  >
    <span id="success-banner-text">Operation completed successfully.</span>
  </div>

  <nav aria-label="Production Batch 5 Features">
    <div role="tablist" aria-label="Batch 5 modules">
      <button
        type="button"
        role="tab"
        id="tab-R13-F61"
        aria-selected="true"
        aria-controls="panel-R13-F61"
        data-feature="R13-F61"
      >R13-F61: MCP Transfers</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F62"
        aria-selected="false"
        aria-controls="panel-R13-F62"
        data-feature="R13-F62"
      >R13-F62: R03 Workflow Hooks</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F63"
        aria-selected="false"
        aria-controls="panel-R13-F63"
        data-feature="R13-F63"
      >R13-F63: R22 ReBAC Governance</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F64"
        aria-selected="false"
        aria-controls="panel-R13-F64"
        data-feature="R13-F64"
      >R13-F64: Audit Ledger</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F65"
        aria-selected="false"
        aria-controls="panel-R13-F65"
        data-feature="R13-F65"
      >R13-F65: Browser Extension</button>
    </div>
  </nav>

  <main id="main-content" role="main" tabindex="-1">
    <section class="state-bar" aria-label="Live console state">
      <div>
        <span>UI State: </span>
        <span id="ui-state-pill" class="state-pill" data-ui-state="empty">empty</span>
      </div>
      <div id="live-status" role="status" aria-live="polite">
        Ready. Provide Bearer token or X-API-Key if required, then refresh or create a record.
      </div>
    </section>

    <div
      id="state-loading"
      class="state-view"
      data-ui-state="loading"
      data-visible="false"
      aria-busy="true"
    >
      Loading Batch 5 records from authenticated API…
    </div>
    <div id="state-empty" class="state-view" data-ui-state="empty" data-visible="true">
      No records found for this module yet. Use the form below to create one.
    </div>
    <div id="state-error" class="state-view" data-ui-state="error" data-visible="false">
      Unable to load records. Check the error banner above and retry.
    </div>
    <div id="state-degraded" class="state-view" data-ui-state="degraded" data-visible="false">
      Service reported degraded state (HTTP 429/503 or degraded header). Retry shortly.
    </div>

    <!-- R13-F61: MCP Transfers -->
    <section
      id="panel-R13-F61"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F61"
      data-feature="R13-F61"
    >
      <div class="panel-header">
        <h2>R13-F61: MCP Transfers</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/mcp-transfers</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F61">
          <h3>Create MCP Transfer Profile</h3>
          <div class="field">
            <label for="f61-name">Name</label>
            <input id="f61-name" name="name" type="text" required placeholder="mcp-media-agent">
          </div>
          <div class="field">
            <label for="f61-agent-scope">Agent Scope</label>
            <input id="f61-agent-scope" name="agent_scope" type="text" required placeholder="transfers:write">
          </div>
          <div class="field">
            <label for="f61-byte-quota-bytes">Byte Quota (bytes)</label>
            <input id="f61-byte-quota-bytes" name="byte_quota_bytes" type="number" min="1" value="1073741824" required>
          </div>
          <div class="field">
            <label for="f61-max-dispatch-ms">Max Dispatch (ms)</label>
            <input id="f61-max-dispatch-ms" name="max_dispatch_ms" type="number" min="1" value="5000" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create</button>
            <button type="button" class="secondary" data-refresh="R13-F61">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F61">
          <h3>Invoke RPC (POST /&#123;id&#125;/invoke)</h3>
          <div class="field">
            <label for="f61-target-id">Record ID</label>
            <input id="f61-target-id" name="id" type="text" required placeholder="record id">
          </div>
          <div class="field">
            <label for="f61-rpc-id">RPC ID</label>
            <input id="f61-rpc-id" name="rpc_id" type="text" required placeholder="rpc-001">
          </div>
          <div class="field">
            <label for="f61-tool-name">Tool Name</label>
            <input id="f61-tool-name" name="tool_name" type="text" required placeholder="start_transfer">
          </div>
          <div class="field">
            <label for="f61-params">Params (JSON)</label>
            <textarea id="f61-params" name="params" placeholder='{{"url":"https://example.com/video.mp4"}}'>{{}}</textarea>
          </div>
          <div class="field">
            <label for="f61-expected-version">Expected Version (for Delete)</label>
            <input id="f61-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Invoke</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="MCP transfer profiles">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Name</th>
              <th scope="col">Version</th>
              <th scope="col">Status</th>
              <th scope="col">Details</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody id="tbody-R13-F61"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F62: R03 Workflow Hooks -->
    <section
      id="panel-R13-F62"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F62"
      data-feature="R13-F62"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F62: R03 Workflow Hooks</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/workflow-hooks</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F62">
          <h3>Create Workflow Hook</h3>
          <div class="field">
            <label for="f62-name">Name</label>
            <input id="f62-name" name="name" type="text" required placeholder="on-transfer-complete">
          </div>
          <div class="field">
            <label for="f62-trigger-event">Trigger Event</label>
            <input id="f62-trigger-event" name="trigger_event" type="text" required placeholder="transfer.completed">
          </div>
          <div class="field">
            <label for="f62-target-url">Target URL</label>
            <input id="f62-target-url" name="target_url" type="url" required placeholder="https://hooks.example.com/ingest">
          </div>
          <div class="field">
            <label for="f62-webhook-secret">Webhook Secret</label>
            <input id="f62-webhook-secret" name="webhook_secret" type="password" autocomplete="off" required placeholder="Enter signing secret">
          </div>
          <div class="field">
            <label for="f62-outbox-retention-hours">Outbox Retention (hours)</label>
            <input id="f62-outbox-retention-hours" name="outbox_retention_hours" type="number" min="1" value="72" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create</button>
            <button type="button" class="secondary" data-refresh="R13-F62">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F62">
          <h3>Trigger Hook (POST /&#123;id&#125;/trigger)</h3>
          <div class="field">
            <label for="f62-target-id">Record ID</label>
            <input id="f62-target-id" name="id" type="text" required placeholder="record id">
          </div>
          <div class="field">
            <label for="f62-event-payload">Event Payload (JSON)</label>
            <textarea id="f62-event-payload" name="event_payload" placeholder='{{"transfer_id":"tx-100","status":"completed"}}'>{{}}</textarea>
          </div>
          <div class="field">
            <label for="f62-expected-version">Expected Version (for Delete)</label>
            <input id="f62-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Trigger</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Workflow hooks">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Name</th>
              <th scope="col">Version</th>
              <th scope="col">Status</th>
              <th scope="col">Details</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody id="tbody-R13-F62"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F63: R22 ReBAC Governance -->
    <section
      id="panel-R13-F63"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F63"
      data-feature="R13-F63"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F63: R22 ReBAC Governance</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/rebac-governance</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F63">
          <h3>Create ReBAC Governance Policy</h3>
          <div class="field">
            <label for="f63-name">Name</label>
            <input id="f63-name" name="name" type="text" required placeholder="prod-rebac-policy">
          </div>
          <div class="field">
            <label for="f63-oidc-issuer">OIDC Issuer</label>
            <input id="f63-oidc-issuer" name="oidc_issuer" type="url" required placeholder="https://idp.example.com/">
          </div>
          <div class="field">
            <label for="f63-fail-closed-timeout-ms">Fail-Closed Timeout (ms)</label>
            <input id="f63-fail-closed-timeout-ms" name="fail_closed_timeout_ms" type="number" min="1" value="250" required>
          </div>
          <div class="field">
            <label for="f63-compliance-profile">Compliance Profile</label>
            <input id="f63-compliance-profile" name="compliance_profile" type="text" required placeholder="soc2-strict">
          </div>
          <div class="actions-row">
            <button type="submit">Create</button>
            <button type="button" class="secondary" data-refresh="R13-F63">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F63">
          <h3>Tuples &amp; Check (POST /&#123;id&#125;/tuples | /check)</h3>
          <div class="field">
            <label for="f63-target-id">Record ID</label>
            <input id="f63-target-id" name="id" type="text" required placeholder="record id">
          </div>
          <div class="field">
            <label for="f63-subject">Subject</label>
            <input id="f63-subject" name="subject" type="text" required placeholder="user:alice">
          </div>
          <div class="field">
            <label for="f63-relation">Relation</label>
            <input id="f63-relation" name="relation" type="text" required placeholder="viewer">
          </div>
          <div class="field">
            <label for="f63-object-ref">Object Ref</label>
            <input id="f63-object-ref" name="object_ref" type="text" required placeholder="transfer:tx-100">
          </div>
          <div class="field">
            <label for="f63-expected-version">Expected Version (for Delete)</label>
            <input id="f63-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit" data-rebac-op="tuples">Add Tuple</button>
            <button type="button" class="secondary" id="btn-f63-check">Check Access</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="ReBAC governance policies">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Name</th>
              <th scope="col">Version</th>
              <th scope="col">Status</th>
              <th scope="col">Details</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody id="tbody-R13-F63"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F64: Audit Ledger -->
    <section
      id="panel-R13-F64"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F64"
      data-feature="R13-F64"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F64: Audit Ledger</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/audit-ledger</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F64">
          <h3>Create Audit Ledger</h3>
          <div class="field">
            <label for="f64-name">Name</label>
            <input id="f64-name" name="name" type="text" required placeholder="immutable-custody-ledger">
          </div>
          <div class="field">
            <label for="f64-retention-years">Retention (years)</label>
            <input id="f64-retention-years" name="retention_years" type="number" min="1" value="7" required>
          </div>
          <div class="field">
            <label for="f64-tsa-authority">TSA Authority</label>
            <input id="f64-tsa-authority" name="tsa_authority" type="text" required placeholder="https://tsa.example.com">
          </div>
          <div class="field">
            <label for="f64-max-clock-skew-ms">Max Clock Skew (ms)</label>
            <input id="f64-max-clock-skew-ms" name="max_clock_skew_ms" type="number" min="1" value="500" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create</button>
            <button type="button" class="secondary" data-refresh="R13-F64">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F64">
          <h3>Append Entry / Verify (POST /entries · GET /verify)</h3>
          <div class="field">
            <label for="f64-target-id">Record ID</label>
            <input id="f64-target-id" name="id" type="text" required placeholder="record id">
          </div>
          <div class="field">
            <label for="f64-transfer-ref">Transfer Ref</label>
            <input id="f64-transfer-ref" name="transfer_ref" type="text" required placeholder="tx-2026-001">
          </div>
          <div class="field">
            <label for="f64-sha256-manifest">SHA-256 Manifest</label>
            <input id="f64-sha256-manifest" name="sha256_manifest" type="text" required placeholder="e3b0c44298fc1c149afbf4c8996fb924...">
          </div>
          <div class="field">
            <label for="f64-bytes-transferred">Bytes Transferred</label>
            <input id="f64-bytes-transferred" name="bytes_transferred" type="number" min="0" value="1048576" required>
          </div>
          <div class="field">
            <label for="f64-custody-actor">Custody Actor</label>
            <input id="f64-custody-actor" name="custody_actor" type="text" required placeholder="svc-ingest">
          </div>
          <div class="field">
            <label for="f64-expected-version">Expected Version (for Delete)</label>
            <input id="f64-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Append Entry</button>
            <button type="button" class="secondary" id="btn-f64-verify">Verify Ledger</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Audit ledgers">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Name</th>
              <th scope="col">Version</th>
              <th scope="col">Status</th>
              <th scope="col">Details</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody id="tbody-R13-F64"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F65: Browser Extension -->
    <section
      id="panel-R13-F65"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F65"
      data-feature="R13-F65"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F65: Browser Extension</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/browser-extension</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F65">
          <h3>Create Browser Extension Profile</h3>
          <div class="field">
            <label for="f65-name">Name</label>
            <input id="f65-name" name="name" type="text" required placeholder="chromium-companion">
          </div>
          <div class="field">
            <label for="f65-browser-kind">Browser Kind</label>
            <select id="f65-browser-kind" name="browser_kind">
              <option value="chrome" selected>chrome</option>
              <option value="firefox">firefox</option>
              <option value="edge">edge</option>
              <option value="safari">safari</option>
            </select>
          </div>
          <div class="field">
            <label for="f65-allowed-domains">Allowed Domains (comma-separated)</label>
            <input id="f65-allowed-domains" name="allowed_domains" type="text" required placeholder="example.com,cdn.example.com">
          </div>
          <div class="field">
            <label for="f65-max-handoff-ms">Max Handoff (ms)</label>
            <input id="f65-max-handoff-ms" name="max_handoff_ms" type="number" min="1" value="1500" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create</button>
            <button type="button" class="secondary" data-refresh="R13-F65">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F65">
          <h3>Handoff (POST /&#123;id&#125;/handoff)</h3>
          <div class="field">
            <label for="f65-target-id">Record ID</label>
            <input id="f65-target-id" name="id" type="text" required placeholder="record id">
          </div>
          <div class="field">
            <label for="f65-source-url">Source URL</label>
            <input id="f65-source-url" name="source_url" type="url" required placeholder="https://cdn.example.com/clip.mp4">
          </div>
          <div class="field">
            <label for="f65-mime-type">MIME Type</label>
            <input id="f65-mime-type" name="mime_type" type="text" required placeholder="video/mp4">
          </div>
          <div class="field">
            <label for="f65-filename">Filename</label>
            <input id="f65-filename" name="filename" type="text" required placeholder="clip.mp4">
          </div>
          <div class="field">
            <label for="f65-file-size-bytes">File Size (bytes)</label>
            <input id="f65-file-size-bytes" name="file_size_bytes" type="number" min="0" value="4194304" required>
          </div>
          <div class="field">
            <label for="f65-extension-origin">Extension Origin</label>
            <input id="f65-extension-origin" name="extension_origin" type="text" required placeholder="chrome-extension://abcdefghijklmnop">
          </div>
          <div class="field">
            <label for="f65-expected-version">Expected Version (for Delete)</label>
            <input id="f65-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Handoff</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Browser extension profiles">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Name</th>
              <th scope="col">Version</th>
              <th scope="col">Status</th>
              <th scope="col">Details</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody id="tbody-R13-F65"></tbody>
        </table>
      </div>
    </section>

    <section class="response-panel" aria-label="Last API response">
      <h3>Last Response Output</h3>
      <pre id="last-response-output">No API calls executed yet.</pre>
    </section>
  </main>

  <footer role="contentinfo">
    Super Video Downloader · Production Batch 5 Interactive Console ({MOUNT_PATH})
  </footer>

  <script>
    (() => {{
      "use strict";

      const FEATURES = {feature_config_json};
      const FEATURE_MAP = Object.fromEntries(FEATURES.map((f) => [f.code, f]));
      let activeFeature = "R13-F61";
      let lastAction = null;

      // Credentials stored strictly in JS memory; never written to Web Storage.
      const authState = {{
        bearerToken: "",
        apiKey: "",
      }};

      const uiStatePill = document.getElementById("ui-state-pill");
      const liveStatus = document.getElementById("live-status");
      const stateLoading = document.getElementById("state-loading");
      const stateEmpty = document.getElementById("state-empty");
      const stateError = document.getElementById("state-error");
      const stateDegraded = document.getElementById("state-degraded");
      const degradedBanner = document.getElementById("degraded-banner");
      const degradedBannerText = document.getElementById("degraded-banner-text");
      const errorBanner = document.getElementById("error-banner");
      const errorBannerText = document.getElementById("error-banner-text");
      const successBanner = document.getElementById("success-banner");
      const successBannerText = document.getElementById("success-banner-text");
      const lastResponseOutput = document.getElementById("last-response-output");
      const bearerInput = document.getElementById("bearer-token-input");
      const apiKeyInput = document.getElementById("api-key-input");
      const idempotencyInput = document.getElementById("idempotency-key-input");

      bearerInput.addEventListener("input", () => {{
        authState.bearerToken = (bearerInput.value || "").trim();
      }});
      apiKeyInput.addEventListener("input", () => {{
        authState.apiKey = (apiKeyInput.value || "").trim();
      }});
      document.getElementById("btn-clear-auth").addEventListener("click", () => {{
        authState.bearerToken = "";
        authState.apiKey = "";
        bearerInput.value = "";
        apiKeyInput.value = "";
        setUiState("empty", "Cleared in-memory auth credentials.");
      }});

      function nextIdempotencyKey() {{
        const custom = (idempotencyInput.value || "").trim();
        if (custom) return custom;
        if (window.crypto && typeof window.crypto.randomUUID === "function") {{
          return window.crypto.randomUUID();
        }}
        return "idem-" + Date.now() + "-" + Math.random().toString(16).slice(2);
      }}

      function buildAuthHeaders(method, hasBody) {{
        const headers = {{ Accept: "application/json" }};
        if (hasBody) {{
          headers["Content-Type"] = "application/json";
        }}
        if (authState.bearerToken) {{
          headers["Authorization"] = "Bearer " + authState.bearerToken;
        }}
        if (authState.apiKey) {{
          headers["X-API-Key"] = authState.apiKey;
        }}
        if (method === "POST" || method === "PATCH" || method === "DELETE") {{
          headers["Idempotency-Key"] = nextIdempotencyKey();
        }}
        return headers;
      }}

      function showResponse(data) {{
        if (data === null || data === undefined) {{
          lastResponseOutput.textContent = "(empty response)";
          return;
        }}
        try {{
          lastResponseOutput.textContent = JSON.stringify(data, null, 2);
        }} catch (_err) {{
          lastResponseOutput.textContent = String(data);
        }}
      }}

      function setUiState(state, message) {{
        uiStatePill.dataset.uiState = state;
        uiStatePill.textContent = state;
        liveStatus.textContent = message;

        stateLoading.dataset.visible = state === "loading" ? "true" : "false";
        stateEmpty.dataset.visible = state === "empty" ? "true" : "false";
        stateError.dataset.visible = state === "error" ? "true" : "false";
        stateDegraded.dataset.visible = state === "degraded" ? "true" : "false";

        if (state === "error") {{
          errorBannerText.textContent = message;
          errorBanner.dataset.visible = "true";
          degradedBanner.dataset.visible = "false";
          successBanner.dataset.visible = "false";
        }} else if (state === "degraded") {{
          degradedBannerText.textContent = message;
          degradedBanner.dataset.visible = "true";
          errorBanner.dataset.visible = "false";
          successBanner.dataset.visible = "false";
        }} else if (state === "success") {{
          successBannerText.textContent = message;
          successBanner.dataset.visible = "true";
          errorBanner.dataset.visible = "false";
          degradedBanner.dataset.visible = "false";
        }} else {{
          errorBanner.dataset.visible = "false";
          degradedBanner.dataset.visible = "false";
          successBanner.dataset.visible = "false";
        }}
      }}

      async function apiRequest(url, options) {{
        const method = (options && options.method) || "GET";
        const hasBody = Boolean(options && options.body);
        const opts = Object.assign(
          {{
            method,
            credentials: "same-origin",
            headers: buildAuthHeaders(method, hasBody),
          }},
          options || {{}}
        );
        const response = await fetch(url, opts);
        const text = await response.text();
        let data = null;
        if (text) {{
          try {{
            data = JSON.parse(text);
          }} catch (_err) {{
            data = {{ raw: text }};
          }}
        }}
        showResponse(data);

        const isDegradedStatus =
          response.status === 429 ||
          response.status === 503 ||
          response.status === 206 ||
          response.headers.get("X-Service-Degraded") === "true" ||
          Boolean(data && (data.degraded === true || data.status === "degraded"));

        if (!response.ok) {{
          const errObj = data && typeof data.error === "object" ? data.error : null;
          const detail =
            (errObj && errObj.message) ||
            (data &&
              (data.detail ||
                data.message ||
                (typeof data.error === "string" ? data.error : ""))) ||
            "HTTP " + response.status;
          const err = new Error(String(detail));
          err.status = response.status;
          err.isDegraded = isDegradedStatus;
          throw err;
        }}
        return {{ data, isDegraded: isDegradedStatus }};
      }}

      function extractItems(payload) {{
        if (Array.isArray(payload)) return payload;
        if (payload && Array.isArray(payload.items)) return payload.items;
        if (payload && Array.isArray(payload.data)) return payload.data;
        if (payload && Array.isArray(payload.records)) return payload.records;
        return [];
      }}

      function createCell(text) {{
        const td = document.createElement("td");
        td.textContent = text == null ? "" : String(text);
        return td;
      }}

      function extractRecordId(item) {{
        return String(
          item.id ||
            item.transfer_id ||
            item.hook_id ||
            item.policy_id ||
            item.ledger_id ||
            item.extension_id ||
            ""
        );
      }}

      function populateActionForm(featureCode, recordId, version) {{
        const actionForm = document.getElementById("form-action-" + featureCode);
        if (!actionForm) return;
        const idInput = actionForm.querySelector('[name="id"]');
        if (idInput) idInput.value = recordId;
        const verInput = actionForm.querySelector('[name="expected_version"]');
        if (verInput) verInput.value = String(version);
      }}

      function buildDetailsText(featureCode, item) {{
        if (featureCode === "R13-F61") {{
          return (
            (item.agent_scope || "") +
            (item.byte_quota_bytes != null ? " · quota " + item.byte_quota_bytes + " B" : "")
          );
        }}
        if (featureCode === "R13-F62") {{
          return (
            (item.trigger_event || "") +
            (item.target_url ? " -> " + item.target_url : "")
          );
        }}
        if (featureCode === "R13-F63") {{
          return (
            (item.compliance_profile || "") +
            (item.oidc_issuer ? " · " + item.oidc_issuer : "")
          );
        }}
        if (featureCode === "R13-F64") {{
          return (
            (item.retention_years != null ? item.retention_years + " yr" : "") +
            (item.tsa_authority ? " · " + item.tsa_authority : "")
          );
        }}
        const domains = Array.isArray(item.allowed_domains)
          ? item.allowed_domains.join(", ")
          : item.allowed_domains || "";
        return (item.browser_kind || "") + (domains ? " · " + domains : "");
      }}

      function renderTable(featureCode, items) {{
        const tbody = document.getElementById("tbody-" + featureCode);
        tbody.textContent = "";
        for (const item of items) {{
          const tr = document.createElement("tr");
          const recordId = extractRecordId(item);
          const version = Number(item.version != null ? item.version : 1);
          const name = item.name || "n/a";
          const status = item.status || item.state || "active";
          const details = buildDetailsText(featureCode, item);

          tr.appendChild(createCell(recordId));
          tr.appendChild(createCell(name));
          tr.appendChild(createCell(version));
          tr.appendChild(createCell(status));
          tr.appendChild(createCell(details));

          const actionTd = document.createElement("td");
          const selectBtn = document.createElement("button");
          selectBtn.type = "button";
          selectBtn.className = "secondary";
          selectBtn.textContent = "Select";
          selectBtn.addEventListener("click", () =>
            populateActionForm(featureCode, recordId, version)
          );
          actionTd.appendChild(selectBtn);

          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "danger";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", () =>
            deleteRecord(featureCode, recordId, version)
          );
          actionTd.appendChild(delBtn);

          tr.appendChild(actionTd);
          tbody.appendChild(tr);
        }}
      }}

      function handleRequestError(prefix, err) {{
        if (err && err.isDegraded) {{
          setUiState("degraded", prefix + " degraded (" + err.status + "): " + err.message);
        }} else {{
          setUiState("error", prefix + " failed: " + (err ? err.message : "unknown error"));
        }}
      }}

      function parseJsonField(raw, fallback) {{
        const trimmed = String(raw || "").trim();
        if (!trimmed) return fallback;
        return JSON.parse(trimmed);
      }}

      async function refreshFeature(featureCode) {{
        const spec = FEATURE_MAP[featureCode];
        lastAction = () => refreshFeature(featureCode);
        setUiState("loading", "Loading " + spec.code + " (" + spec.title + ")…");
        try {{
          const {{ data, isDegraded }} = await apiRequest(spec.endpoint, {{ method: "GET" }});
          const items = extractItems(data);
          renderTable(featureCode, items);
          if (isDegraded) {{
            setUiState(
              "degraded",
              spec.code + " loaded in degraded mode (" + items.length + " records)."
            );
          }} else if (items.length === 0) {{
            setUiState("empty", spec.code + " returned no records.");
          }} else {{
            setUiState(
              "success",
              spec.code + " loaded " + items.length + " record(s)."
            );
          }}
        }} catch (err) {{
          handleRequestError(spec.code + " refresh", err);
        }}
      }}

      async function createRecord(featureCode, payload) {{
        const spec = FEATURE_MAP[featureCode];
        lastAction = () => createRecord(featureCode, payload);
        setUiState("loading", "Creating record in " + spec.code + "…");
        try {{
          const {{ isDegraded }} = await apiRequest(spec.endpoint, {{
            method: "POST",
            body: JSON.stringify(payload),
          }});
          if (isDegraded) {{
            setUiState("degraded", spec.code + " created record in degraded mode.");
          }} else {{
            setUiState("success", spec.code + " record created.");
          }}
          await refreshFeature(featureCode);
        }} catch (err) {{
          handleRequestError(spec.code + " create", err);
        }}
      }}

      async function postAction(featureCode, recordId, subpath, payload, label) {{
        const spec = FEATURE_MAP[featureCode];
        if (!recordId) {{
          setUiState("error", "Record ID is required for " + label + ".");
          return;
        }}
        const targetUrl =
          spec.endpoint + "/" + encodeURIComponent(recordId) + "/" + subpath;
        lastAction = () => postAction(featureCode, recordId, subpath, payload, label);
        setUiState("loading", "Running " + label + " on " + recordId + "…");
        try {{
          const {{ isDegraded }} = await apiRequest(targetUrl, {{
            method: "POST",
            body: JSON.stringify(payload),
          }});
          if (isDegraded) {{
            setUiState("degraded", label + " completed in degraded mode.");
          }} else {{
            setUiState("success", label + " succeeded for " + recordId + ".");
          }}
        }} catch (err) {{
          handleRequestError(label, err);
        }}
      }}

      async function getAction(featureCode, recordId, subpath, label) {{
        const spec = FEATURE_MAP[featureCode];
        if (!recordId) {{
          setUiState("error", "Record ID is required for " + label + ".");
          return;
        }}
        const targetUrl =
          spec.endpoint + "/" + encodeURIComponent(recordId) + "/" + subpath;
        lastAction = () => getAction(featureCode, recordId, subpath, label);
        setUiState("loading", "Running " + label + " on " + recordId + "…");
        try {{
          const {{ isDegraded }} = await apiRequest(targetUrl, {{ method: "GET" }});
          if (isDegraded) {{
            setUiState("degraded", label + " returned degraded status.");
          }} else {{
            setUiState("success", label + " succeeded for " + recordId + ".");
          }}
        }} catch (err) {{
          handleRequestError(label, err);
        }}
      }}

      async function deleteRecord(featureCode, recordId, expectedVersion) {{
        if (!recordId) return;
        const spec = FEATURE_MAP[featureCode];
        const version = Number(expectedVersion != null ? expectedVersion : 1);
        const targetUrl =
          spec.endpoint +
          "/" +
          encodeURIComponent(recordId) +
          "?expected_version=" +
          encodeURIComponent(String(version));
        lastAction = () => deleteRecord(featureCode, recordId, version);
        setUiState("loading", "Deleting " + recordId + " from " + spec.code + "…");
        try {{
          await apiRequest(targetUrl, {{ method: "DELETE" }});
          setUiState("success", "Deleted " + recordId + " from " + spec.code + ".");
          await refreshFeature(featureCode);
        }} catch (err) {{
          handleRequestError(spec.code + " delete", err);
        }}
      }}

      function activateTab(featureCode) {{
        activeFeature = featureCode;
        document.querySelectorAll('[role="tab"]').forEach((tab) => {{
          const selected = tab.dataset.feature === featureCode;
          tab.setAttribute("aria-selected", selected ? "true" : "false");
          tab.tabIndex = selected ? 0 : -1;
        }});
        document.querySelectorAll('[role="tabpanel"]').forEach((panel) => {{
          panel.hidden = panel.dataset.feature !== featureCode;
        }});
        refreshFeature(featureCode);
      }}

      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      tabs.forEach((tab, idx) => {{
        tab.addEventListener("click", () => activateTab(tab.dataset.feature));
        tab.addEventListener("keydown", (event) => {{
          if (event.key === "ArrowRight") {{
            const next = tabs[(idx + 1) % tabs.length];
            next.focus();
            activateTab(next.dataset.feature);
          }} else if (event.key === "ArrowLeft") {{
            const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
            prev.focus();
            activateTab(prev.dataset.feature);
          }} else if (event.key === "Home") {{
            tabs[0].focus();
            activateTab(tabs[0].dataset.feature);
          }} else if (event.key === "End") {{
            tabs[tabs.length - 1].focus();
            activateTab(tabs[tabs.length - 1].dataset.feature);
          }}
        }});
      }});

      document.querySelectorAll("[data-refresh]").forEach((btn) => {{
        btn.addEventListener("click", () => refreshFeature(btn.dataset.refresh));
      }});
      document.getElementById("btn-refresh-all").addEventListener("click", () => {{
        refreshFeature(activeFeature);
      }});
      document.getElementById("btn-dismiss-degraded").addEventListener("click", () => {{
        degradedBanner.dataset.visible = "false";
      }});
      document.getElementById("btn-retry-last").addEventListener("click", () => {{
        if (typeof lastAction === "function") lastAction();
      }});

      // R13-F61: MCP Transfers
      document.getElementById("form-create-R13-F61").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F61", {{
          name: String(fd.get("name") || "").trim(),
          agent_scope: String(fd.get("agent_scope") || "").trim(),
          byte_quota_bytes: parseInt(String(fd.get("byte_quota_bytes") || "0"), 10),
          max_dispatch_ms: parseInt(String(fd.get("max_dispatch_ms") || "0"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F61").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        let params;
        try {{
          params = parseJsonField(fd.get("params"), {{}});
        }} catch (err) {{
          setUiState("error", "R13-F61 invalid JSON in params: " + err.message);
          return;
        }}
        postAction(
          "R13-F61",
          String(fd.get("id") || "").trim(),
          "invoke",
          {{
            rpc_id: String(fd.get("rpc_id") || "").trim(),
            tool_name: String(fd.get("tool_name") || "").trim(),
            params,
          }},
          "R13-F61 invoke"
        );
      }});

      // R13-F62: R03 Workflow Hooks
      document.getElementById("form-create-R13-F62").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F62", {{
          name: String(fd.get("name") || "").trim(),
          trigger_event: String(fd.get("trigger_event") || "").trim(),
          target_url: String(fd.get("target_url") || "").trim(),
          webhook_secret: String(fd.get("webhook_secret") || ""),
          outbox_retention_hours: parseInt(
            String(fd.get("outbox_retention_hours") || "72"),
            10
          ),
        }});
      }});
      document.getElementById("form-action-R13-F62").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        let eventPayload;
        try {{
          eventPayload = parseJsonField(fd.get("event_payload"), {{}});
        }} catch (err) {{
          setUiState("error", "R13-F62 invalid JSON in event_payload: " + err.message);
          return;
        }}
        postAction(
          "R13-F62",
          String(fd.get("id") || "").trim(),
          "trigger",
          {{ event_payload: eventPayload }},
          "R13-F62 trigger"
        );
      }});

      // R13-F63: R22 ReBAC Governance
      document.getElementById("form-create-R13-F63").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F63", {{
          name: String(fd.get("name") || "").trim(),
          oidc_issuer: String(fd.get("oidc_issuer") || "").trim(),
          fail_closed_timeout_ms: parseInt(
            String(fd.get("fail_closed_timeout_ms") || "250"),
            10
          ),
          compliance_profile: String(fd.get("compliance_profile") || "").trim(),
        }});
      }});
      function readRebacForm() {{
        const fd = new FormData(document.getElementById("form-action-R13-F63"));
        return {{
          id: String(fd.get("id") || "").trim(),
          payload: {{
            subject: String(fd.get("subject") || "").trim(),
            relation: String(fd.get("relation") || "").trim(),
            object_ref: String(fd.get("object_ref") || "").trim(),
          }},
        }};
      }}
      document.getElementById("form-action-R13-F63").addEventListener("submit", (e) => {{
        e.preventDefault();
        const {{ id, payload }} = readRebacForm();
        postAction("R13-F63", id, "tuples", payload, "R13-F63 add tuple");
      }});
      document.getElementById("btn-f63-check").addEventListener("click", () => {{
        const {{ id, payload }} = readRebacForm();
        postAction("R13-F63", id, "check", payload, "R13-F63 check");
      }});

      // R13-F64: Audit Ledger
      document.getElementById("form-create-R13-F64").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F64", {{
          name: String(fd.get("name") || "").trim(),
          retention_years: parseInt(String(fd.get("retention_years") || "7"), 10),
          tsa_authority: String(fd.get("tsa_authority") || "").trim(),
          max_clock_skew_ms: parseInt(String(fd.get("max_clock_skew_ms") || "500"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F64").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        postAction(
          "R13-F64",
          String(fd.get("id") || "").trim(),
          "entries",
          {{
            transfer_ref: String(fd.get("transfer_ref") || "").trim(),
            sha256_manifest: String(fd.get("sha256_manifest") || "").trim(),
            bytes_transferred: parseInt(String(fd.get("bytes_transferred") || "0"), 10),
            custody_actor: String(fd.get("custody_actor") || "").trim(),
          }},
          "R13-F64 append entry"
        );
      }});
      document.getElementById("btn-f64-verify").addEventListener("click", () => {{
        const fd = new FormData(document.getElementById("form-action-R13-F64"));
        getAction(
          "R13-F64",
          String(fd.get("id") || "").trim(),
          "verify",
          "R13-F64 verify"
        );
      }});

      // R13-F65: Browser Extension
      document.getElementById("form-create-R13-F65").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const domainsRaw = String(fd.get("allowed_domains") || "");
        const allowedDomains = domainsRaw
          .split(",")
          .map((d) => d.trim())
          .filter(Boolean);
        createRecord("R13-F65", {{
          name: String(fd.get("name") || "").trim(),
          browser_kind: String(fd.get("browser_kind") || "chrome").trim(),
          allowed_domains: allowedDomains,
          max_handoff_ms: parseInt(String(fd.get("max_handoff_ms") || "1500"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F65").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        postAction(
          "R13-F65",
          String(fd.get("id") || "").trim(),
          "handoff",
          {{
            source_url: String(fd.get("source_url") || "").trim(),
            mime_type: String(fd.get("mime_type") || "").trim(),
            filename: String(fd.get("filename") || "").trim(),
            file_size_bytes: parseInt(String(fd.get("file_size_bytes") || "0"), 10),
            extension_origin: String(fd.get("extension_origin") || "").trim(),
          }},
          "R13-F65 handoff"
        );
      }});
    }})();
  </script>
</body>
</html>
"""


__all__ = ["FEATURE_SPECS", "MOUNT_PATH", "render_batch5_console_html"]
