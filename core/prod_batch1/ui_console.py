"""Layer 4 Web Interactive CRUD Console for Production Batch 1 (R13-F41–R13-F45).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-1`` using Python 3.13 standard library modules only.
"""

from __future__ import annotations

import html
import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-1"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F41",
        "slug": "quic-transfer",
        "title": "QUIC Transfer",
        "endpoint": "/api/v2/supervideodownloader/quic-transfer",
        "summary": "Manage multipath QUIC high-throughput transfer sessions.",
    },
    {
        "code": "R13-F42",
        "slug": "nvme-prefetch",
        "title": "NVMe Prefetch",
        "endpoint": "/api/v2/supervideodownloader/nvme-prefetch",
        "summary": "Schedule and inspect NVMe byte-range prefetch windows.",
    },
    {
        "code": "R13-F43",
        "slug": "s3-multipart",
        "title": "S3 Multipart",
        "endpoint": "/api/v2/supervideodownloader/s3-multipart",
        "summary": "Create S3 multipart uploads and complete individual parts.",
    },
    {
        "code": "R13-F44",
        "slug": "hf-sharder",
        "title": "HF Sharder",
        "endpoint": "/api/v2/supervideodownloader/hf-sharder",
        "summary": "Orchestrate Hugging Face shard jobs and trigger mirror failover.",
    },
    {
        "code": "R13-F45",
        "slug": "blake3-dedup",
        "title": "BLAKE3 Dedup",
        "endpoint": "/api/v2/supervideodownloader/blake3-dedup",
        "summary": "Ingest content-addressed chunks and monitor storage savings.",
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


def render_batch1_console_html(
    *,
    tenant_id: str,
    actor_id: str,
    roles: tuple[str, ...],
) -> str:
    """Render the standalone interactive CRUD console for Batch 1 (R13-F41–R13-F45).

    All identity metadata is escaped with :func:`html.escape` to prevent XSS.
    Client requests authenticate strictly via same-origin session cookies and an
    optional ``Authorization: Bearer <token>`` header.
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
  <title>Production Batch 1 Console (R13-F41–R13-F45) — Super Video Downloader</title>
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
      min-width: 16rem;
      max-width: 28rem;
      flex: 1 1 16rem;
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
    nav[aria-label="Production Batch 1 Features"] {{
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
    input, select {{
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
    .savings-box {{
      margin-top: 0.75rem;
      padding: 0.75rem;
      border-radius: 0.5rem;
      background: var(--bg);
      border: 1px solid var(--border);
      font-size: 0.875rem;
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
      <h1>Super Video Downloader — Batch 1 Console</h1>
      <p>Mount: <code>{MOUNT_PATH}</code> · Features R13-F41 through R13-F45</p>
    </div>
    <div class="identity-bar" aria-label="Authenticated session context">
      <span class="identity-chip">Tenant: <strong id="ctx-tenant">{safe_tenant}</strong></span>
      <span class="identity-chip">Actor: <strong id="ctx-actor">{safe_actor}</strong></span>
      <span aria-label="Assigned roles">{roles_badges_html}</span>
    </div>
  </header>

  <section class="auth-bar" aria-label="Authentication credentials">
    <label for="bearer-token-input">Bearer Token (optional; cookie session active by default)</label>
    <input
      id="bearer-token-input"
      type="password"
      autocomplete="off"
      placeholder="Paste Bearer token if not using same-origin cookie session"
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

  <nav aria-label="Production Batch 1 Features">
    <div role="tablist" aria-label="Batch 1 modules">
      <button
        type="button"
        role="tab"
        id="tab-R13-F41"
        aria-selected="true"
        aria-controls="panel-R13-F41"
        data-feature="R13-F41"
      >R13-F41: QUIC Transfer</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F42"
        aria-selected="false"
        aria-controls="panel-R13-F42"
        data-feature="R13-F42"
      >R13-F42: NVMe Prefetch</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F43"
        aria-selected="false"
        aria-controls="panel-R13-F43"
        data-feature="R13-F43"
      >R13-F43: S3 Multipart</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F44"
        aria-selected="false"
        aria-controls="panel-R13-F44"
        data-feature="R13-F44"
      >R13-F44: HF Sharder</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F45"
        aria-selected="false"
        aria-controls="panel-R13-F45"
        data-feature="R13-F45"
      >R13-F45: BLAKE3 Dedup</button>
    </div>
  </nav>

  <main id="main-content" role="main" tabindex="-1">
    <section class="state-bar" aria-label="Live console state">
      <div>
        <span>UI State: </span>
        <span id="ui-state-pill" class="state-pill" data-ui-state="empty">empty</span>
      </div>
      <div id="live-status" role="status" aria-live="polite">
        Ready. Select a Batch 1 module or refresh to load records.
      </div>
    </section>

    <div
      id="state-loading"
      class="state-view"
      data-ui-state="loading"
      data-visible="false"
      aria-busy="true"
    >
      Loading Batch 1 records from authenticated API…
    </div>
    <div id="state-empty" class="state-view" data-ui-state="empty" data-visible="true">
      No records found for this module yet. Use the form below to create one.
    </div>
    <div id="state-error" class="state-view" data-ui-state="error" data-visible="false">
      Unable to load records. Check the error banner above and retry.
    </div>

    <!-- R13-F41: QUIC Transfer -->
    <section
      id="panel-R13-F41"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F41"
      data-feature="R13-F41"
    >
      <div class="panel-header">
        <h2>R13-F41: QUIC Transfer</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/quic-transfer</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F41">
          <h3>Create QUIC Transfer</h3>
          <div class="field">
            <label for="f41-source-url">Source URL</label>
            <input id="f41-source-url" name="source_url" type="url" required placeholder="https://cdn.example.com/video.mp4">
          </div>
          <div class="field">
            <label for="f41-destination">Destination Path</label>
            <input id="f41-destination" name="destination_path" type="text" required placeholder="/downloads/video.mp4">
          </div>
          <div class="field">
            <label for="f41-streams">Concurrent Streams</label>
            <input id="f41-streams" name="streams" type="number" min="1" max="64" value="8">
          </div>
          <div class="actions-row">
            <button type="submit">Create Transfer</button>
            <button type="button" class="secondary" data-refresh="R13-F41">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F41">
          <h3>Update Transfer Priority</h3>
          <div class="field">
            <label for="f41-target-id">Transfer ID</label>
            <input id="f41-target-id" name="record_id" type="text" required placeholder="transfer-id">
          </div>
          <div class="field">
            <label for="f41-state-select">Target State</label>
            <select id="f41-state-select" name="status">
              <option value="active">Active</option>
              <option value="paused">Paused</option>
              <option value="resumed">Resumed</option>
            </select>
          </div>
          <div class="actions-row">
            <button type="submit">Apply Update</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="QUIC transfers">
          <thead>
            <tr><th scope="col">ID</th><th scope="col">Target</th><th scope="col">Status</th><th scope="col">Details</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F41"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F42: NVMe Prefetch -->
    <section
      id="panel-R13-F42"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F42"
      data-feature="R13-F42"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F42: NVMe Prefetch</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/nvme-prefetch</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F42">
          <h3>Prefetch Byte Range</h3>
          <div class="field">
            <label for="f42-asset-id">Asset ID</label>
            <input id="f42-asset-id" name="asset_id" type="text" required placeholder="asset-4k-stream-01">
          </div>
          <div class="field">
            <label for="f42-offset">Offset Bytes</label>
            <input id="f42-offset" name="offset_bytes" type="number" min="0" value="0" required>
          </div>
          <div class="field">
            <label for="f42-length">Length Bytes</label>
            <input id="f42-length" name="length_bytes" type="number" min="4096" value="1048576" required>
          </div>
          <div class="actions-row">
            <button type="submit">Prefetch Range</button>
            <button type="button" class="secondary" data-refresh="R13-F42">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F42">
          <h3>Reprioritize Prefetch Window</h3>
          <div class="field">
            <label for="f42-target-id">Prefetch ID</label>
            <input id="f42-target-id" name="record_id" type="text" required placeholder="prefetch-id">
          </div>
          <div class="field">
            <label for="f42-priority">Priority</label>
            <select id="f42-priority" name="priority">
              <option value="high">High</option>
              <option value="normal">Normal</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div class="actions-row">
            <button type="submit">Update Priority</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="NVMe prefetch windows">
          <thead>
            <tr><th scope="col">ID</th><th scope="col">Asset</th><th scope="col">Status</th><th scope="col">Byte Range</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F42"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F43: S3 Multipart -->
    <section
      id="panel-R13-F43"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F43"
      data-feature="R13-F43"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F43: S3 Multipart</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/s3-multipart</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F43">
          <h3>Create Multipart Upload</h3>
          <div class="field">
            <label for="f43-bucket">Bucket</label>
            <input id="f43-bucket" name="bucket" type="text" required placeholder="media-archive-bucket">
          </div>
          <div class="field">
            <label for="f43-key">Object Key</label>
            <input id="f43-key" name="object_key" type="text" required placeholder="exports/master.mkv">
          </div>
          <div class="field">
            <label for="f43-part-size">Part Size (MB)</label>
            <input id="f43-part-size" name="part_size_mb" type="number" min="5" max="5120" value="16">
          </div>
          <div class="actions-row">
            <button type="submit">Create Upload</button>
            <button type="button" class="secondary" data-refresh="R13-F43">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F43">
          <h3>Complete Part</h3>
          <div class="field">
            <label for="f43-upload-id">Upload ID</label>
            <input id="f43-upload-id" name="record_id" type="text" required placeholder="upload-id">
          </div>
          <div class="field">
            <label for="f43-part-number">Part Number</label>
            <input id="f43-part-number" name="part_number" type="number" min="1" max="10000" value="1" required>
          </div>
          <div class="field">
            <label for="f43-etag">Part ETag</label>
            <input id="f43-etag" name="etag" type="text" required placeholder="etag-sha256-part-1">
          </div>
          <div class="actions-row">
            <button type="submit">Complete Part</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="S3 multipart uploads">
          <thead>
            <tr><th scope="col">ID</th><th scope="col">Object</th><th scope="col">Status</th><th scope="col">Details</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F43"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F44: HF Sharder -->
    <section
      id="panel-R13-F44"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F44"
      data-feature="R13-F44"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F44: HF Sharder</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/hf-sharder</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F44">
          <h3>Create Shard Job</h3>
          <div class="field">
            <label for="f44-repo-id">Repository ID</label>
            <input id="f44-repo-id" name="repo_id" type="text" required placeholder="org/dataset-video-shards">
          </div>
          <div class="field">
            <label for="f44-shard-count">Shard Count</label>
            <input id="f44-shard-count" name="shard_count" type="number" min="1" max="512" value="4" required>
          </div>
          <div class="field">
            <label for="f44-mirror-url">Primary Mirror URL</label>
            <input id="f44-mirror-url" name="mirror_url" type="url" required placeholder="https://huggingface.co">
          </div>
          <div class="actions-row">
            <button type="submit">Create Shard Job</button>
            <button type="button" class="secondary" data-refresh="R13-F44">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F44">
          <h3>Failover Mirror</h3>
          <div class="field">
            <label for="f44-job-id">Shard Job ID</label>
            <input id="f44-job-id" name="record_id" type="text" required placeholder="shard-job-id">
          </div>
          <div class="field">
            <label for="f44-failover-mirror">Fallback Mirror URL</label>
            <input id="f44-failover-mirror" name="target_mirror" type="url" required placeholder="https://hf-mirror.example.org">
          </div>
          <div class="actions-row">
            <button type="submit">Trigger Failover</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Hugging Face shard jobs">
          <thead>
            <tr><th scope="col">ID</th><th scope="col">Repository</th><th scope="col">Status</th><th scope="col">Mirror</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F44"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F45: BLAKE3 Dedup -->
    <section
      id="panel-R13-F45"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F45"
      data-feature="R13-F45"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F45: BLAKE3 Dedup</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/blake3-dedup</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F45">
          <h3>Ingest / Dedup Chunk</h3>
          <div class="field">
            <label for="f45-chunk-key">Chunk Key</label>
            <input id="f45-chunk-key" name="chunk_key" type="text" required placeholder="chunk-0001">
          </div>
          <div class="field">
            <label for="f45-blake3-hash">BLAKE3 Digest</label>
            <input id="f45-blake3-hash" name="blake3_hash" type="text" required placeholder="64-hex-blake3-digest">
          </div>
          <div class="field">
            <label for="f45-size-bytes">Chunk Size (Bytes)</label>
            <input id="f45-size-bytes" name="size_bytes" type="number" min="1" value="65536" required>
          </div>
          <div class="actions-row">
            <button type="submit">Ingest Chunk</button>
            <button type="button" class="secondary" data-refresh="R13-F45">Refresh List</button>
          </div>
        </form>
        <div class="card">
          <h3>Deduplication Savings</h3>
          <p>Inspect real-time BLAKE3 deduplication ratio and saved bytes.</p>
          <div class="actions-row">
            <button type="button" id="btn-view-savings">View Savings</button>
          </div>
          <div id="savings-output" class="savings-box" aria-live="polite">
            Savings metrics not loaded yet.
          </div>
        </div>
      </div>
      <div class="table-wrap">
        <table aria-label="BLAKE3 deduplicated chunks">
          <thead>
            <tr><th scope="col">ID</th><th scope="col">Chunk</th><th scope="col">Status</th><th scope="col">Digest / Size</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F45"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer role="contentinfo">
    Super Video Downloader · Production Batch 1 Interactive Console ({MOUNT_PATH})
  </footer>

  <script>
    (() => {{
      "use strict";

      const FEATURES = {feature_config_json};
      const FEATURE_MAP = Object.fromEntries(FEATURES.map((f) => [f.code, f]));
      let activeFeature = "R13-F41";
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

      function buildAuthHeaders(hasBody) {{
        const headers = {{ Accept: "application/json" }};
        if (hasBody) {{
          headers["Content-Type"] = "application/json";
        }}
        const token = (tokenInput.value || "").trim();
        if (token) {{
          headers["Authorization"] = "Bearer " + token;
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
        const opts = Object.assign(
          {{
            method: "GET",
            credentials: "same-origin",
            headers: buildAuthHeaders(Boolean(options && options.body)),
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
          const detail =
            (data && (data.detail || data.error || data.message)) ||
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

      function renderTable(featureCode, items) {{
        const tbody = document.getElementById("tbody-" + featureCode);
        tbody.textContent = "";
        for (const item of items) {{
          const tr = document.createElement("tr");
          const recordId = String(
            item.id || item.upload_id || item.job_id || item.chunk_id || item.transfer_id || ""
          );
          const target =
            item.source_url ||
            item.asset_id ||
            item.object_key ||
            item.repo_id ||
            item.chunk_key ||
            "n/a";
          const status = item.status || item.state || "active";
          const details =
            item.destination_path ||
            item.mirror_url ||
            item.blake3_hash ||
            (item.offset_bytes != null
              ? item.offset_bytes + " + " + item.length_bytes + " B"
              : item.bucket || "");

          tr.appendChild(createCell(recordId));
          tr.appendChild(createCell(target));
          tr.appendChild(createCell(status));
          tr.appendChild(createCell(details));

          const actionTd = document.createElement("td");
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "danger";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", () => deleteRecord(featureCode, recordId));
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

      async function deleteRecord(featureCode, recordId) {{
        if (!recordId) return;
        const spec = FEATURE_MAP[featureCode];
        const targetUrl = spec.endpoint + "/" + encodeURIComponent(recordId);
        lastAction = () => deleteRecord(featureCode, recordId);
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

      // R13-F41 forms
      document.getElementById("form-create-R13-F41").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F41", {{
          source_url: String(fd.get("source_url") || ""),
          destination_path: String(fd.get("destination_path") || ""),
          streams: Number(fd.get("streams") || 8),
        }});
      }});
      document.getElementById("form-action-R13-F41").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const id = String(fd.get("record_id") || "").trim();
        const url = FEATURE_MAP["R13-F41"].endpoint + "/" + encodeURIComponent(id);
        setUiState("loading", "Updating QUIC transfer " + id + "…");
        try {{
          await apiRequest(url, {{
            method: "PATCH",
            body: JSON.stringify({{ status: String(fd.get("status") || "active") }}),
          }});
          setUiState("success", "Updated QUIC transfer " + id + ".");
          await refreshFeature("R13-F41");
        }} catch (err) {{
          setUiState("error", "R13-F41 update failed: " + err.message);
        }}
      }});

      // R13-F42 forms
      document.getElementById("form-create-R13-F42").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F42", {{
          asset_id: String(fd.get("asset_id") || ""),
          offset_bytes: Number(fd.get("offset_bytes") || 0),
          length_bytes: Number(fd.get("length_bytes") || 1048576),
        }});
      }});
      document.getElementById("form-action-R13-F42").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const id = String(fd.get("record_id") || "").trim();
        const url = FEATURE_MAP["R13-F42"].endpoint + "/" + encodeURIComponent(id);
        setUiState("loading", "Updating NVMe prefetch " + id + "…");
        try {{
          await apiRequest(url, {{
            method: "PATCH",
            body: JSON.stringify({{ priority: String(fd.get("priority") || "normal") }}),
          }});
          setUiState("success", "Updated NVMe prefetch " + id + ".");
          await refreshFeature("R13-F42");
        }} catch (err) {{
          setUiState("error", "R13-F42 update failed: " + err.message);
        }}
      }});

      // R13-F43 forms
      document.getElementById("form-create-R13-F43").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F43", {{
          bucket: String(fd.get("bucket") || ""),
          object_key: String(fd.get("object_key") || ""),
          part_size_mb: Number(fd.get("part_size_mb") || 16),
        }});
      }});
      document.getElementById("form-action-R13-F43").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const id = String(fd.get("record_id") || "").trim();
        const url = FEATURE_MAP["R13-F43"].endpoint + "/" + encodeURIComponent(id) + "/parts";
        setUiState("loading", "Completing S3 multipart part for " + id + "…");
        try {{
          await apiRequest(url, {{
            method: "POST",
            body: JSON.stringify({{
              part_number: Number(fd.get("part_number") || 1),
              etag: String(fd.get("etag") || ""),
            }}),
          }});
          setUiState("success", "Completed part for upload " + id + ".");
          await refreshFeature("R13-F43");
        }} catch (err) {{
          setUiState("error", "R13-F43 complete part failed: " + err.message);
        }}
      }});

      // R13-F44 forms
      document.getElementById("form-create-R13-F44").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F44", {{
          repo_id: String(fd.get("repo_id") || ""),
          shard_count: Number(fd.get("shard_count") || 4),
          mirror_url: String(fd.get("mirror_url") || ""),
        }});
      }});
      document.getElementById("form-action-R13-F44").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const id = String(fd.get("record_id") || "").trim();
        const url = FEATURE_MAP["R13-F44"].endpoint + "/" + encodeURIComponent(id) + "/failover";
        setUiState("loading", "Failing over mirror for shard job " + id + "…");
        try {{
          await apiRequest(url, {{
            method: "POST",
            body: JSON.stringify({{
              target_mirror: String(fd.get("target_mirror") || ""),
            }}),
          }});
          setUiState("success", "Mirror failover triggered for " + id + ".");
          await refreshFeature("R13-F44");
        }} catch (err) {{
          setUiState("error", "R13-F44 failover failed: " + err.message);
        }}
      }});

      // R13-F45 forms
      document.getElementById("form-create-R13-F45").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F45", {{
          chunk_key: String(fd.get("chunk_key") || ""),
          blake3_hash: String(fd.get("blake3_hash") || ""),
          size_bytes: Number(fd.get("size_bytes") || 65536),
        }});
      }});
      document.getElementById("btn-view-savings").addEventListener("click", async () => {{
        const savingsOut = document.getElementById("savings-output");
        const url = FEATURE_MAP["R13-F45"].endpoint + "/savings";
        setUiState("loading", "Fetching BLAKE3 deduplication savings…");
        try {{
          const {{ data, isDegraded }} = await apiRequest(url, {{ method: "GET" }});
          savingsOut.textContent = JSON.stringify(data || {{}}, null, 2);
          if (isDegraded) {{
            setUiState("degraded", "Loaded deduplication savings in degraded mode.");
          }} else {{
            setUiState("success", "Loaded BLAKE3 deduplication savings.");
          }}
        }} catch (err) {{
          savingsOut.textContent = "Failed to load savings: " + err.message;
          setUiState("error", "R13-F45 savings lookup failed: " + err.message);
        }}
      }});
    }})();
  </script>
</body>
</html>
"""


__all__ = ["FEATURE_SPECS", "MOUNT_PATH", "render_batch1_console_html"]
