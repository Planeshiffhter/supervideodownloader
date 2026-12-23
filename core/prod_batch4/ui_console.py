"""Layer 4 Web Interactive CRUD Console for Production Batch 4 (R13-F56–R13-F60).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-4`` using Python 3.13 standard library modules only. Every form
field name, JSON payload key, PATCH body, DELETE ``?expected_version=...`` query
parameter, and record ID key matches the Batch 4 API schema exactly.
"""

from __future__ import annotations

import html
import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-4"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F56",
        "slug": "c2c-relay",
        "title": "Cloud-to-Cloud Zero-Disk Relay",
        "endpoint": "/api/v2/supervideodownloader/c2c-relay",
        "id_key": "relay_id",
        "summary": "Orchestrate direct cloud-to-cloud relays across S3, R2, and GCS.",
    },
    {
        "code": "R13-F57",
        "slug": "queue-hud",
        "title": "Virtualized Queue HUD",
        "endpoint": "/api/v2/supervideodownloader/queue-hud",
        "id_key": "hud_id",
        "summary": "Manage virtualized transfer queue HUD sessions and protocol rows.",
    },
    {
        "code": "R13-F58",
        "slug": "nvme-writer",
        "title": "NVMe Direct-I/O Writer",
        "endpoint": "/api/v2/supervideodownloader/nvme-writer",
        "id_key": "writer_id",
        "summary": "Preallocate sector-aligned NVMe targets and commit offset writes.",
    },
    {
        "code": "R13-F59",
        "slug": "dataset-pull",
        "title": "Sharded Dataset Puller",
        "endpoint": "/api/v2/supervideodownloader/dataset-pull",
        "id_key": "pull_id",
        "summary": "Pull sharded Parquet and WebDataset TAR corpora with SPDX tracking.",
    },
    {
        "code": "R13-F60",
        "slug": "telemetry-bi",
        "title": "Telemetry & Egress BI Stream",
        "endpoint": "/api/v2/supervideodownloader/telemetry-bi",
        "id_key": "stream_bi_id",
        "summary": "Track egress cost rates, label cardinality caps, and regional rollups.",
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


def render_batch4_console_html(
    *,
    tenant_id: str,
    actor_id: str,
    roles: tuple[str, ...],
) -> str:
    """Render the standalone interactive CRUD console for Batch 4 (R13-F56–R13-F60).

    All identity metadata is escaped with :func:`html.escape` to prevent XSS.
    Client requests authenticate strictly via same-origin session cookies and an
    optional ``Authorization: Bearer <token>`` header, with ``Idempotency-Key``
    support on mutating operations and zero spoofable identity headers.
    """
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_actor = html.escape(actor_id, quote=True)
    safe_roles = tuple(html.escape(role, quote=True) for role in roles)
    roles_badges_html = (
        "".join(f'<span class="role-badge">{role}</span>' for role in safe_roles)
        or '<span class="role-badge role-badge--empty">viewer</span>'
    )

    feature_config_json = _safe_json_for_script(FEATURE_SPECS)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="app-mount" content="{MOUNT_PATH}">
  <title>Production Batch 4 Console (R13-F56–R13-F60) — Super Video Downloader</title>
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
    .identity-chip, .role-badge {{
      display: inline-block;
      padding: 0.25rem 0.6rem;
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
      font-size: 0.875rem;
      font-weight: 600;
    }}
    .auth-bar input {{
      min-width: 14rem;
      max-width: 24rem;
      flex: 1 1 14rem;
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
    nav[aria-label="Production Batch 4 Features"] {{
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
      max-width: 1200px;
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
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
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
    footer[role="contentinfo"] {{
      max-width: 1200px;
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
      <h1>Super Video Downloader — Batch 4 Console</h1>
      <p>Mount: <code>{MOUNT_PATH}</code> · Features R13-F56 through R13-F60</p>
    </div>
    <div class="identity-bar" aria-label="Authenticated session context">
      <span class="identity-chip">Tenant: <strong id="ctx-tenant">{safe_tenant}</strong></span>
      <span class="identity-chip">Actor: <strong id="ctx-actor">{safe_actor}</strong></span>
      <span aria-label="Assigned roles">{roles_badges_html}</span>
    </div>
  </header>

  <section class="auth-bar" aria-label="Authentication and idempotency controls">
    <label for="bearer-token-input">Bearer Token (optional; cookie session active by default)</label>
    <input
      id="bearer-token-input"
      type="password"
      autocomplete="off"
      placeholder="Paste Bearer token if not using same-origin cookie session"
    >
    <label for="idempotency-key-input">Idempotency-Key (optional)</label>
    <input
      id="idempotency-key-input"
      type="text"
      autocomplete="off"
      placeholder="Auto-generated per write if blank"
    >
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
      Degraded mode active: upstream service reported partial availability.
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

  <nav aria-label="Production Batch 4 Features">
    <div role="tablist" aria-label="Batch 4 modules">
      <button
        type="button"
        role="tab"
        id="tab-R13-F56"
        aria-selected="true"
        aria-controls="panel-R13-F56"
        data-feature="R13-F56"
      >R13-F56: C2C Relay</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F57"
        aria-selected="false"
        aria-controls="panel-R13-F57"
        data-feature="R13-F57"
      >R13-F57: Queue HUD</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F58"
        aria-selected="false"
        aria-controls="panel-R13-F58"
        data-feature="R13-F58"
      >R13-F58: NVMe Writer</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F59"
        aria-selected="false"
        aria-controls="panel-R13-F59"
        data-feature="R13-F59"
      >R13-F59: Dataset Pull</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F60"
        aria-selected="false"
        aria-controls="panel-R13-F60"
        data-feature="R13-F60"
      >R13-F60: Telemetry BI</button>
    </div>
  </nav>

  <main id="main-content" role="main" tabindex="-1">
    <section class="state-bar" aria-label="Live console state">
      <div>
        <span>UI State: </span>
        <span id="ui-state-pill" class="state-pill" data-ui-state="empty">empty</span>
      </div>
      <div id="live-status" role="status" aria-live="polite">
        Ready. Select a Batch 4 module or refresh to load records.
      </div>
    </section>

    <div
      id="state-loading"
      class="state-view"
      data-ui-state="loading"
      data-visible="false"
      aria-busy="true"
    >
      Loading Batch 4 records from authenticated API…
    </div>
    <div id="state-empty" class="state-view" data-ui-state="empty" data-visible="true">
      No records found for this module yet. Use the form below to create one.
    </div>
    <div id="state-error" class="state-view" data-ui-state="error" data-visible="false">
      Unable to load records. Check the error banner above and retry.
    </div>

    <!-- R13-F56: Cloud-to-Cloud Zero-Disk Relay -->
    <section
      id="panel-R13-F56"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F56"
      data-feature="R13-F56"
    >
      <div class="panel-header">
        <h2>R13-F56: Cloud-to-Cloud Zero-Disk Relay</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/c2c-relay</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F56">
          <h3>Create C2C Relay</h3>
          <div class="field">
            <label for="f56-source-provider">Source Provider</label>
            <select id="f56-source-provider" name="source_provider">
              <option value="s3" selected>s3</option>
              <option value="r2">r2</option>
              <option value="gcs">gcs</option>
            </select>
          </div>
          <div class="field">
            <label for="f56-source-url">Source URL</label>
            <input id="f56-source-url" name="source_url" type="url" required placeholder="https://src-bucket.s3.amazonaws.com/video.mp4">
          </div>
          <div class="field">
            <label for="f56-dest-provider">Destination Provider</label>
            <select id="f56-dest-provider" name="dest_provider">
              <option value="s3">s3</option>
              <option value="r2" selected>r2</option>
              <option value="gcs">gcs</option>
            </select>
          </div>
          <div class="field">
            <label for="f56-dest-url">Destination URL</label>
            <input id="f56-dest-url" name="dest_url" type="url" required placeholder="https://dest-bucket.r2.cloudflarestorage.com/video.mp4">
          </div>
          <div class="field">
            <label for="f56-region">Region</label>
            <input id="f56-region" name="region" type="text" required placeholder="us-east-1">
          </div>
          <div class="actions-row">
            <button type="submit">Create Relay</button>
            <button type="button" class="secondary" data-refresh="R13-F56">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F56">
          <h3>Stream Relay Chunk (PATCH)</h3>
          <div class="field">
            <label for="f56-target-id">Relay ID</label>
            <input id="f56-target-id" name="relay_id" type="text" required placeholder="relay_id">
          </div>
          <div class="field">
            <label for="f56-payload-text">Payload Text</label>
            <input id="f56-payload-text" name="payload_text" type="text" required placeholder="c2c-relay-chunk-payload">
          </div>
          <div class="field">
            <label for="f56-expected-version">Expected Version</label>
            <input id="f56-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Stream Chunk</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Cloud-to-cloud relays">
          <thead>
            <tr><th scope="col">Relay ID</th><th scope="col">Route</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Region / URL</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F56"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F57: Virtualized Queue HUD -->
    <section
      id="panel-R13-F57"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F57"
      data-feature="R13-F57"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F57: Virtualized Queue HUD</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/queue-hud</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F57">
          <h3>Create Queue HUD</h3>
          <div class="field">
            <label for="f57-workspace-name">Workspace Name</label>
            <input id="f57-workspace-name" name="workspace_name" type="text" required placeholder="studio-ingest-hud">
          </div>
          <div class="field">
            <label for="f57-max-virtual-rows">Max Virtual Rows</label>
            <input id="f57-max-virtual-rows" name="max_virtual_rows" type="number" min="1" value="10000" required>
          </div>
          <div class="field">
            <label for="f57-frame-budget-ms">Frame Budget (ms)</label>
            <input id="f57-frame-budget-ms" name="frame_budget_ms" type="number" step="0.1" min="0.1" value="16.6" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create HUD</button>
            <button type="button" class="secondary" data-refresh="R13-F57">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F57">
          <h3>Upsert Queue Row (PATCH)</h3>
          <div class="field">
            <label for="f57-target-id">HUD ID</label>
            <input id="f57-target-id" name="hud_id" type="text" required placeholder="hud_id">
          </div>
          <div class="field">
            <label for="f57-title">Title</label>
            <input id="f57-title" name="title" type="text" required placeholder="4k-master-transfer.mkv">
          </div>
          <div class="field">
            <label for="f57-protocol">Protocol</label>
            <select id="f57-protocol" name="protocol">
              <option value="http3" selected>http3</option>
              <option value="s3">s3</option>
              <option value="bt">bt</option>
              <option value="tus">tus</option>
              <option value="hf">hf</option>
            </select>
          </div>
          <div class="field">
            <label for="f57-bytes-total">Bytes Total</label>
            <input id="f57-bytes-total" name="bytes_total" type="number" min="0" value="10485760" required>
          </div>
          <div class="field">
            <label for="f57-bytes-done">Bytes Done</label>
            <input id="f57-bytes-done" name="bytes_done" type="number" min="0" value="5242880" required>
          </div>
          <div class="field">
            <label for="f57-expected-version">Expected Version</label>
            <input id="f57-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Update HUD Row</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Virtualized queue HUD sessions">
          <thead>
            <tr><th scope="col">HUD ID</th><th scope="col">Workspace</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Rows / Budget</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F57"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F58: NVMe Direct-I/O Writer -->
    <section
      id="panel-R13-F58"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F58"
      data-feature="R13-F58"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F58: NVMe Direct-I/O Writer</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/nvme-writer</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F58">
          <h3>Create NVMe Writer</h3>
          <div class="field">
            <label for="f58-target-filename">Target Filename</label>
            <input id="f58-target-filename" name="target_filename" type="text" required placeholder="nvme-capture-01.mp4">
          </div>
          <div class="field">
            <label for="f58-prealloc-bytes">Prealloc Bytes</label>
            <input id="f58-prealloc-bytes" name="prealloc_bytes" type="number" min="1" value="104857600" required>
          </div>
          <div class="field">
            <label for="f58-sector-size-bytes">Sector Size (bytes)</label>
            <input id="f58-sector-size-bytes" name="sector_size_bytes" type="number" min="512" value="4096" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Writer</button>
            <button type="button" class="secondary" data-refresh="R13-F58">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F58">
          <h3>Write Aligned Block (PATCH)</h3>
          <div class="field">
            <label for="f58-target-id">Writer ID</label>
            <input id="f58-target-id" name="writer_id" type="text" required placeholder="writer_id">
          </div>
          <div class="field">
            <label for="f58-offset-bytes">Offset Bytes</label>
            <input id="f58-offset-bytes" name="offset_bytes" type="number" min="0" value="0" required>
          </div>
          <div class="field">
            <label for="f58-payload-text">Payload Text</label>
            <input id="f58-payload-text" name="payload_text" type="text" required placeholder="nvme-sector-payload">
          </div>
          <div class="field">
            <label for="f58-expected-version">Expected Version</label>
            <input id="f58-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Write Block</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="NVMe direct-I/O writers">
          <thead>
            <tr><th scope="col">Writer ID</th><th scope="col">Target Filename</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Prealloc / Sector</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F58"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F59: Sharded Dataset Puller -->
    <section
      id="panel-R13-F59"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F59"
      data-feature="R13-F59"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F59: Sharded Dataset Puller</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/dataset-pull</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F59">
          <h3>Create Dataset Pull</h3>
          <div class="field">
            <label for="f59-dataset-name">Dataset Name</label>
            <input id="f59-dataset-name" name="dataset_name" type="text" required placeholder="open-video-corpus-v1">
          </div>
          <div class="field">
            <label for="f59-dataset-format">Dataset Format</label>
            <select id="f59-dataset-format" name="dataset_format">
              <option value="parquet" selected>parquet</option>
              <option value="webdataset_tar">webdataset_tar</option>
            </select>
          </div>
          <div class="field">
            <label for="f59-license-spdx">License SPDX</label>
            <input id="f59-license-spdx" name="license_spdx" type="text" required placeholder="Apache-2.0">
          </div>
          <div class="field">
            <label for="f59-total-shards">Total Shards</label>
            <input id="f59-total-shards" name="total_shards" type="number" min="1" value="16" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Pull</button>
            <button type="button" class="secondary" data-refresh="R13-F59">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F59">
          <h3>Commit Dataset Shard (PATCH)</h3>
          <div class="field">
            <label for="f59-target-id">Pull ID</label>
            <input id="f59-target-id" name="pull_id" type="text" required placeholder="pull_id">
          </div>
          <div class="field">
            <label for="f59-shard-index">Shard Index</label>
            <input id="f59-shard-index" name="shard_index" type="number" min="0" value="0" required>
          </div>
          <div class="field">
            <label for="f59-payload-text">Payload Text</label>
            <input id="f59-payload-text" name="payload_text" type="text" required placeholder="dataset-shard-payload">
          </div>
          <div class="field">
            <label for="f59-expected-version">Expected Version</label>
            <input id="f59-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Commit Shard</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Sharded dataset pull jobs">
          <thead>
            <tr><th scope="col">Pull ID</th><th scope="col">Dataset Name</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Format / Shards</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F59"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F60: Telemetry & Egress BI Stream -->
    <section
      id="panel-R13-F60"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F60"
      data-feature="R13-F60"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F60: Telemetry &amp; Egress BI Stream</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/telemetry-bi</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F60">
          <h3>Create Telemetry BI Stream</h3>
          <div class="field">
            <label for="f60-project-key">Project Key</label>
            <input id="f60-project-key" name="project_key" type="text" required placeholder="media-egress-prod">
          </div>
          <div class="field">
            <label for="f60-rate-per-gb-usd">Rate per GB (USD)</label>
            <input id="f60-rate-per-gb-usd" name="rate_per_gb_usd" type="number" step="0.001" min="0" value="0.09" required>
          </div>
          <div class="field">
            <label for="f60-max-label-cardinality">Max Label Cardinality</label>
            <input id="f60-max-label-cardinality" name="max_label_cardinality" type="number" min="1" value="500" required>
          </div>
          <div class="field">
            <label for="f60-anomaly-threshold-gb">Anomaly Threshold (GB)</label>
            <input id="f60-anomaly-threshold-gb" name="anomaly_threshold_gb" type="number" step="0.1" min="0.1" value="250.0" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create BI Stream</button>
            <button type="button" class="secondary" data-refresh="R13-F60">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F60">
          <h3>Record Egress Telemetry Sample (PATCH)</h3>
          <div class="field">
            <label for="f60-target-id">Stream BI ID</label>
            <input id="f60-target-id" name="stream_bi_id" type="text" required placeholder="stream_bi_id">
          </div>
          <div class="field">
            <label for="f60-region-rollup">Region Rollup</label>
            <input id="f60-region-rollup" name="region_rollup" type="text" required placeholder="us-east-1">
          </div>
          <div class="field">
            <label for="f60-bytes-egress">Bytes Egress</label>
            <input id="f60-bytes-egress" name="bytes_egress" type="number" min="0" value="1073741824" required>
          </div>
          <div class="field">
            <label for="f60-latency-ms">Latency (ms)</label>
            <input id="f60-latency-ms" name="latency_ms" type="number" step="0.1" min="0" value="24.5" required>
          </div>
          <div class="field">
            <label for="f60-expected-version">Expected Version</label>
            <input id="f60-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Record Sample</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Telemetry BI streams">
          <thead>
            <tr><th scope="col">Stream BI ID</th><th scope="col">Project Key</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Rate / Threshold</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F60"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer role="contentinfo">
    Super Video Downloader · Production Batch 4 Interactive Console ({MOUNT_PATH})
  </footer>

  <script>
    (() => {{
      "use strict";

      const FEATURES = {feature_config_json};
      const FEATURE_MAP = Object.fromEntries(FEATURES.map((f) => [f.code, f]));
      let activeFeature = "R13-F56";
      let lastAction = null;

      const uiStatePill = document.getElementById("ui-state-pill");
      const liveStatus = document.getElementById("live-status");
      const stateLoading = document.getElementById("state-loading");
      const stateEmpty = document.getElementById("state-empty");
      const stateError = document.getElementById("state-error");
      const degradedBanner = document.getElementById("degraded-banner");
      const degradedBannerText = document.getElementById("degraded-banner-text");
      const errorBanner = document.getElementById("error-banner");
      const errorBannerText = document.getElementById("error-banner-text");
      const successBanner = document.getElementById("success-banner");
      const successBannerText = document.getElementById("success-banner-text");
      const tokenInput = document.getElementById("bearer-token-input");
      const idempotencyInput = document.getElementById("idempotency-key-input");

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
        const token = (tokenInput.value || "").trim();
        if (token) {{
          headers["Authorization"] = "Bearer " + token;
        }}
        if (method === "POST" || method === "PATCH" || method === "DELETE") {{
          headers["Idempotency-Key"] = nextIdempotencyKey();
        }}
        return headers;
      }}

      function setUiState(state, message) {{
        uiStatePill.dataset.uiState = state;
        uiStatePill.textContent = state;
        liveStatus.textContent = message;

        stateLoading.dataset.visible = state === "loading" ? "true" : "false";
        stateEmpty.dataset.visible = state === "empty" ? "true" : "false";
        stateError.dataset.visible = state === "error" ? "true" : "false";

        if (state === "error") {{
          errorBannerText.textContent = message;
          errorBanner.dataset.visible = "true";
          successBanner.dataset.visible = "false";
        }} else if (state === "degraded") {{
          degradedBannerText.textContent = message;
          degradedBanner.dataset.visible = "true";
          errorBanner.dataset.visible = "false";
        }} else if (state === "success") {{
          successBannerText.textContent = message;
          successBanner.dataset.visible = "true";
          errorBanner.dataset.visible = "false";
        }} else {{
          errorBanner.dataset.visible = "false";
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
        const isDegraded =
          response.status === 206 ||
          response.headers.get("X-Service-Degraded") === "true" ||
          Boolean(data && (data.degraded === true || data.status === "degraded"));

        if (!response.ok) {{
          const errObj = data && typeof data.error === "object" ? data.error : null;
          const detail =
            (errObj && errObj.message) ||
            (data && (data.detail || data.message || (typeof data.error === "string" ? data.error : ""))) ||
            "HTTP " + response.status;
          throw new Error(String(detail));
        }}
        return {{ data, isDegraded }};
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

      function extractRecordId(featureCode, item) {{
        const spec = FEATURE_MAP[featureCode];
        if (spec && spec.id_key && item[spec.id_key]) {{
          return String(item[spec.id_key]);
        }}
        return String(
          item.relay_id ||
            item.hud_id ||
            item.writer_id ||
            item.pull_id ||
            item.stream_bi_id ||
            item.id ||
            ""
        );
      }}

      function populateActionForm(featureCode, recordId, version) {{
        const actionForm = document.getElementById("form-action-" + featureCode);
        if (!actionForm) return;
        const spec = FEATURE_MAP[featureCode];
        const idInput = actionForm.querySelector('[name="' + spec.id_key + '"]');
        if (idInput) idInput.value = recordId;
        const verInput = actionForm.querySelector('[name="expected_version"]');
        if (verInput) verInput.value = String(version);
      }}

      function renderTable(featureCode, items) {{
        const tbody = document.getElementById("tbody-" + featureCode);
        tbody.textContent = "";
        for (const item of items) {{
          const tr = document.createElement("tr");
          const recordId = extractRecordId(featureCode, item);
          const version = Number(item.version != null ? item.version : 1);
          const routeLabel =
            item.source_provider && item.dest_provider
              ? item.source_provider + " -> " + item.dest_provider
              : "";
          const target =
            routeLabel ||
            item.workspace_name ||
            item.target_filename ||
            item.dataset_name ||
            item.project_key ||
            "n/a";
          const status = item.status || item.state || "active";
          const details =
            (item.region ? item.region + " · " + (item.dest_url || item.source_url || "") : "") ||
            (item.max_virtual_rows != null
              ? String(item.max_virtual_rows) + " rows / " + String(item.frame_budget_ms || "") + " ms"
              : "") ||
            (item.prealloc_bytes != null
              ? String(item.prealloc_bytes) + " B / " + String(item.sector_size_bytes || "") + " B"
              : "") ||
            (item.dataset_format
              ? item.dataset_format + " (" + String(item.total_shards || 0) + " shards)"
              : "") ||
            (item.rate_per_gb_usd != null
              ? "$" + String(item.rate_per_gb_usd) + "/GB · " + String(item.anomaly_threshold_gb || "") + " GB"
              : "");

          tr.appendChild(createCell(recordId));
          tr.appendChild(createCell(target));
          tr.appendChild(createCell(version));
          tr.appendChild(createCell(status));
          tr.appendChild(createCell(details));

          const actionTd = document.createElement("td");
          const selectBtn = document.createElement("button");
          selectBtn.type = "button";
          selectBtn.className = "secondary";
          selectBtn.textContent = "Select";
          selectBtn.addEventListener("click", () => populateActionForm(featureCode, recordId, version));
          actionTd.appendChild(selectBtn);

          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "danger";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", () => deleteRecord(featureCode, recordId, version));
          actionTd.appendChild(delBtn);

          tr.appendChild(actionTd);
          tbody.appendChild(tr);
        }}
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
          setUiState("error", spec.code + " refresh failed: " + err.message);
        }}
      }}

      async function createRecord(featureCode, payload) {{
        const spec = FEATURE_MAP[featureCode];
        lastAction = () => createRecord(featureCode, payload);
        setUiState("loading", "Submitting to " + spec.code + "…");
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
          setUiState("error", spec.code + " create failed: " + err.message);
        }}
      }}

      async function patchRecord(featureCode, recordId, payload) {{
        const spec = FEATURE_MAP[featureCode];
        const targetUrl = spec.endpoint + "/" + encodeURIComponent(recordId);
        lastAction = () => patchRecord(featureCode, recordId, payload);
        setUiState("loading", "Updating " + recordId + " in " + spec.code + "…");
        try {{
          const {{ isDegraded }} = await apiRequest(targetUrl, {{
            method: "PATCH",
            body: JSON.stringify(payload),
          }});
          if (isDegraded) {{
            setUiState("degraded", spec.code + " updated " + recordId + " in degraded mode.");
          }} else {{
            setUiState("success", "Updated " + recordId + " in " + spec.code + ".");
          }}
          await refreshFeature(featureCode);
        }} catch (err) {{
          setUiState("error", spec.code + " update failed: " + err.message);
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
          setUiState("error", spec.code + " delete failed: " + err.message);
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

      // R13-F56: Cloud-to-Cloud Zero-Disk Relay
      document.getElementById("form-create-R13-F56").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F56", {{
          source_provider: String(fd.get("source_provider") || "s3").trim(),
          source_url: String(fd.get("source_url") || "").trim(),
          dest_provider: String(fd.get("dest_provider") || "r2").trim(),
          dest_url: String(fd.get("dest_url") || "").trim(),
          region: String(fd.get("region") || "").trim(),
        }});
      }});
      document.getElementById("form-action-R13-F56").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const relayId = String(fd.get("relay_id") || "").trim();
        patchRecord("R13-F56", relayId, {{
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F57: Virtualized Queue HUD
      document.getElementById("form-create-R13-F57").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F57", {{
          workspace_name: String(fd.get("workspace_name") || "").trim(),
          max_virtual_rows: parseInt(String(fd.get("max_virtual_rows") || "10000"), 10),
          frame_budget_ms: parseFloat(String(fd.get("frame_budget_ms") || "16.6")),
        }});
      }});
      document.getElementById("form-action-R13-F57").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const hudId = String(fd.get("hud_id") || "").trim();
        patchRecord("R13-F57", hudId, {{
          title: String(fd.get("title") || "").trim(),
          protocol: String(fd.get("protocol") || "http3").trim(),
          bytes_total: parseInt(String(fd.get("bytes_total") || "0"), 10),
          bytes_done: parseInt(String(fd.get("bytes_done") || "0"), 10),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F58: NVMe Direct-I/O Writer
      document.getElementById("form-create-R13-F58").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F58", {{
          target_filename: String(fd.get("target_filename") || "").trim(),
          prealloc_bytes: parseInt(String(fd.get("prealloc_bytes") || "0"), 10),
          sector_size_bytes: parseInt(String(fd.get("sector_size_bytes") || "4096"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F58").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const writerId = String(fd.get("writer_id") || "").trim();
        patchRecord("R13-F58", writerId, {{
          offset_bytes: parseInt(String(fd.get("offset_bytes") || "0"), 10),
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F59: Sharded Dataset Puller
      document.getElementById("form-create-R13-F59").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F59", {{
          dataset_name: String(fd.get("dataset_name") || "").trim(),
          dataset_format: String(fd.get("dataset_format") || "parquet").trim(),
          license_spdx: String(fd.get("license_spdx") || "").trim(),
          total_shards: parseInt(String(fd.get("total_shards") || "1"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F59").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const pullId = String(fd.get("pull_id") || "").trim();
        patchRecord("R13-F59", pullId, {{
          shard_index: parseInt(String(fd.get("shard_index") || "0"), 10),
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F60: Telemetry & Egress BI Stream
      document.getElementById("form-create-R13-F60").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F60", {{
          project_key: String(fd.get("project_key") || "").trim(),
          rate_per_gb_usd: parseFloat(String(fd.get("rate_per_gb_usd") || "0")),
          max_label_cardinality: parseInt(String(fd.get("max_label_cardinality") || "1"), 10),
          anomaly_threshold_gb: parseFloat(String(fd.get("anomaly_threshold_gb") || "0")),
        }});
      }});
      document.getElementById("form-action-R13-F60").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const streamBiId = String(fd.get("stream_bi_id") || "").trim();
        patchRecord("R13-F60", streamBiId, {{
          region_rollup: String(fd.get("region_rollup") || "").trim(),
          bytes_egress: parseInt(String(fd.get("bytes_egress") || "0"), 10),
          latency_ms: parseFloat(String(fd.get("latency_ms") || "0")),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


__all__ = ["FEATURE_SPECS", "MOUNT_PATH", "render_batch4_console_html"]
