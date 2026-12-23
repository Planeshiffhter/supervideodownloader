"""Layer 4 Web Interactive CRUD Console for Production Batch 3 (R13-F51–R13-F55).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-3`` using Python 3.13 standard library modules only. Every form
field name, JSON payload key, PATCH body, DELETE ``?expected_version=...`` query
parameter, and record ID key matches the Batch 3 API schema exactly.
"""

from __future__ import annotations

import html
import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-3"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F51",
        "slug": "geo-egress",
        "title": "Geo-Egress Routing Sidecar",
        "endpoint": "/api/v2/supervideodownloader/geo-egress",
        "id_key": "binding_id",
        "summary": "Manage regional geo-egress sidecar bindings and probe telemetry.",
    },
    {
        "code": "R13-F52",
        "slug": "branded-portal",
        "title": "Branded Client Upload Portal",
        "endpoint": "/api/v2/supervideodownloader/branded-portal",
        "id_key": "portal_id",
        "summary": "Provision branded upload portals with watch subdirectories and quotas.",
    },
    {
        "code": "R13-F53",
        "slug": "malware-gate",
        "title": "Zero-Trust Malware Quarantine Gate",
        "endpoint": "/api/v2/supervideodownloader/malware-gate",
        "id_key": "policy_id",
        "summary": "Enforce container allowlists and malware scan budgets on ingest.",
    },
    {
        "code": "R13-F54",
        "slug": "tus-presign",
        "title": "TUS Resumable Presigned Upload",
        "endpoint": "/api/v2/supervideodownloader/tus-presign",
        "id_key": "upload_id",
        "summary": "Coordinate resumable TUS presigned uploads with offset checkpoints.",
    },
    {
        "code": "R13-F55",
        "slug": "bandwidth-shaper",
        "title": "Adaptive WAN Bandwidth Shaper",
        "endpoint": "/api/v2/supervideodownloader/bandwidth-shaper",
        "id_key": "shaper_id",
        "summary": "Shape WAN egress bandwidth with VoIP reserves, peak caps, and SLAs.",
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


def render_batch3_console_html(
    *,
    tenant_id: str,
    actor_id: str,
    roles: tuple[str, ...],
) -> str:
    """Render the standalone interactive CRUD console for Batch 3 (R13-F51–R13-F55).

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
  <title>Production Batch 3 Console (R13-F51–R13-F55) — Super Video Downloader</title>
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
    nav[aria-label="Production Batch 3 Features"] {{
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
    .field--checkbox {{
      flex-direction: row;
      align-items: center;
      gap: 0.5rem;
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
    input[type="checkbox"] {{
      width: 1rem;
      height: 1rem;
      padding: 0;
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
      <h1>Super Video Downloader — Batch 3 Console</h1>
      <p>Mount: <code>{MOUNT_PATH}</code> · Features R13-F51 through R13-F55</p>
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

  <nav aria-label="Production Batch 3 Features">
    <div role="tablist" aria-label="Batch 3 modules">
      <button
        type="button"
        role="tab"
        id="tab-R13-F51"
        aria-selected="true"
        aria-controls="panel-R13-F51"
        data-feature="R13-F51"
      >R13-F51: Geo-Egress</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F52"
        aria-selected="false"
        aria-controls="panel-R13-F52"
        data-feature="R13-F52"
      >R13-F52: Branded Portal</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F53"
        aria-selected="false"
        aria-controls="panel-R13-F53"
        data-feature="R13-F53"
      >R13-F53: Malware Gate</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F54"
        aria-selected="false"
        aria-controls="panel-R13-F54"
        data-feature="R13-F54"
      >R13-F54: TUS Presign</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F55"
        aria-selected="false"
        aria-controls="panel-R13-F55"
        data-feature="R13-F55"
      >R13-F55: Bandwidth Shaper</button>
    </div>
  </nav>

  <main id="main-content" role="main" tabindex="-1">
    <section class="state-bar" aria-label="Live console state">
      <div>
        <span>UI State: </span>
        <span id="ui-state-pill" class="state-pill" data-ui-state="empty">empty</span>
      </div>
      <div id="live-status" role="status" aria-live="polite">
        Ready. Select a Batch 3 module or refresh to load records.
      </div>
    </section>

    <div
      id="state-loading"
      class="state-view"
      data-ui-state="loading"
      data-visible="false"
      aria-busy="true"
    >
      Loading Batch 3 records from authenticated API…
    </div>
    <div id="state-empty" class="state-view" data-ui-state="empty" data-visible="true">
      No records found for this module yet. Use the form below to create one.
    </div>
    <div id="state-error" class="state-view" data-ui-state="error" data-visible="false">
      Unable to load records. Check the error banner above and retry.
    </div>

    <!-- R13-F51: Geo-Egress Routing Sidecar -->
    <section
      id="panel-R13-F51"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F51"
      data-feature="R13-F51"
    >
      <div class="panel-header">
        <h2>R13-F51: Geo-Egress Routing Sidecar</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/geo-egress</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F51">
          <h3>Create Geo-Egress Binding</h3>
          <div class="field">
            <label for="f51-sidecar-url">Sidecar URL</label>
            <input id="f51-sidecar-url" name="sidecar_url" type="url" required placeholder="https://egress-eu.example.org/proxy">
          </div>
          <div class="field">
            <label for="f51-target-region">Target Region</label>
            <input id="f51-target-region" name="target_region" type="text" required placeholder="eu-west-1">
          </div>
          <div class="field">
            <label for="f51-allowed-regions">Allowed Regions (comma-separated)</label>
            <input id="f51-allowed-regions" name="allowed_regions" type="text" required placeholder="eu-west-1, eu-central-1, us-east-1">
          </div>
          <div class="actions-row">
            <button type="submit">Create Binding</button>
            <button type="button" class="secondary" data-refresh="R13-F51">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F51">
          <h3>Record Egress Telemetry (PATCH)</h3>
          <div class="field">
            <label for="f51-target-id">Binding ID</label>
            <input id="f51-target-id" name="binding_id" type="text" required placeholder="binding_id">
          </div>
          <div class="field">
            <label for="f51-observed-latency-ms">Observed Latency (ms)</label>
            <input id="f51-observed-latency-ms" name="observed_latency_ms" type="number" step="0.1" min="0" value="38.5" required>
          </div>
          <div class="field">
            <label for="f51-observed-throughput-mbps">Observed Throughput (Mbps)</label>
            <input id="f51-observed-throughput-mbps" name="observed_throughput_mbps" type="number" step="0.1" min="0" value="125.0" required>
          </div>
          <div class="field">
            <label for="f51-expected-version">Expected Version</label>
            <input id="f51-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="field field--checkbox">
            <input id="f51-sidecar-failed" name="sidecar_failed" type="checkbox">
            <label for="f51-sidecar-failed">Sidecar Failed</label>
          </div>
          <div class="actions-row">
            <button type="submit">Record Telemetry</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Geo-egress routing sidecar bindings">
          <thead>
            <tr><th scope="col">Binding ID</th><th scope="col">Target Region</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Sidecar URL</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F51"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F52: Branded Client Upload Portal -->
    <section
      id="panel-R13-F52"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F52"
      data-feature="R13-F52"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F52: Branded Client Upload Portal</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/branded-portal</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F52">
          <h3>Create Branded Portal</h3>
          <div class="field">
            <label for="f52-portal-slug">Portal Slug</label>
            <input id="f52-portal-slug" name="portal_slug" type="text" required placeholder="acme-client-uploads">
          </div>
          <div class="field">
            <label for="f52-brand-name">Brand Name</label>
            <input id="f52-brand-name" name="brand_name" type="text" required placeholder="Acme Studios">
          </div>
          <div class="field">
            <label for="f52-watch-subdir">Watch Subdir</label>
            <input id="f52-watch-subdir" name="watch_subdir" type="text" required placeholder="incoming/acme">
          </div>
          <div class="field">
            <label for="f52-quota-bytes">Quota Bytes</label>
            <input id="f52-quota-bytes" name="quota_bytes" type="number" min="1" value="104857600" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Portal</button>
            <button type="button" class="secondary" data-refresh="R13-F52">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F52">
          <h3>Ingest Portal Upload (PATCH)</h3>
          <div class="field">
            <label for="f52-target-id">Portal ID</label>
            <input id="f52-target-id" name="portal_id" type="text" required placeholder="portal_id">
          </div>
          <div class="field">
            <label for="f52-filename">Filename</label>
            <input id="f52-filename" name="filename" type="text" required placeholder="client-clip.mp4">
          </div>
          <div class="field">
            <label for="f52-payload-text">Payload Text</label>
            <input id="f52-payload-text" name="payload_text" type="text" required placeholder="portal-upload-payload">
          </div>
          <div class="field">
            <label for="f52-expected-version">Expected Version</label>
            <input id="f52-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Ingest Upload</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Branded client upload portals">
          <thead>
            <tr><th scope="col">Portal ID</th><th scope="col">Portal Slug</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Brand / Watch Subdir</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F52"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F53: Zero-Trust Malware Quarantine Gate -->
    <section
      id="panel-R13-F53"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F53"
      data-feature="R13-F53"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F53: Zero-Trust Malware Quarantine Gate</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/malware-gate</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F53">
          <h3>Create Malware Gate Policy</h3>
          <div class="field">
            <label for="f53-policy-name">Policy Name</label>
            <input id="f53-policy-name" name="policy_name" type="text" required placeholder="strict-media-gate">
          </div>
          <div class="field">
            <label for="f53-allowed-containers">Allowed Containers (comma-separated)</label>
            <input id="f53-allowed-containers" name="allowed_containers" type="text" required value="mp4, mkv, mov" placeholder="mp4, mkv, mov">
          </div>
          <div class="field">
            <label for="f53-max-scan-budget-ms">Max Scan Budget (ms)</label>
            <input id="f53-max-scan-budget-ms" name="max_scan_budget_ms" type="number" min="1" value="2500" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Policy</button>
            <button type="button" class="secondary" data-refresh="R13-F53">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F53">
          <h3>Scan Ingest Payload (PATCH)</h3>
          <div class="field">
            <label for="f53-target-id">Policy ID</label>
            <input id="f53-target-id" name="policy_id" type="text" required placeholder="policy_id">
          </div>
          <div class="field">
            <label for="f53-filename">Filename</label>
            <input id="f53-filename" name="filename" type="text" required placeholder="sample.mp4">
          </div>
          <div class="field">
            <label for="f53-payload-text">Payload Text</label>
            <input id="f53-payload-text" name="payload_text" type="text" required placeholder="clean-media-payload">
          </div>
          <div class="field">
            <label for="f53-expected-version">Expected Version</label>
            <input id="f53-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Scan Payload</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Zero-trust malware quarantine gate policies">
          <thead>
            <tr><th scope="col">Policy ID</th><th scope="col">Policy Name</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Allowed Containers</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F53"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F54: TUS Resumable Presigned Upload -->
    <section
      id="panel-R13-F54"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F54"
      data-feature="R13-F54"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F54: TUS Resumable Presigned Upload</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/tus-presign</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F54">
          <h3>Create TUS Presigned Upload</h3>
          <div class="field">
            <label for="f54-object-key">Object Key</label>
            <input id="f54-object-key" name="object_key" type="text" required placeholder="uploads/2026/master.mp4">
          </div>
          <div class="field">
            <label for="f54-upload-length">Upload Length (bytes)</label>
            <input id="f54-upload-length" name="upload_length" type="number" min="1" value="1048576" required>
          </div>
          <div class="field">
            <label for="f54-presign-ttl-seconds">Presign TTL (seconds)</label>
            <input id="f54-presign-ttl-seconds" name="presign_ttl_seconds" type="number" min="1" value="900" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Upload</button>
            <button type="button" class="secondary" data-refresh="R13-F54">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F54">
          <h3>Append TUS Chunk (PATCH)</h3>
          <div class="field">
            <label for="f54-target-id">Upload ID</label>
            <input id="f54-target-id" name="upload_id" type="text" required placeholder="upload_id">
          </div>
          <div class="field">
            <label for="f54-upload-offset">Upload Offset (bytes)</label>
            <input id="f54-upload-offset" name="upload_offset" type="number" min="0" value="0" required>
          </div>
          <div class="field">
            <label for="f54-payload-text">Payload Text</label>
            <input id="f54-payload-text" name="payload_text" type="text" required placeholder="tus-chunk-payload">
          </div>
          <div class="field">
            <label for="f54-expected-version">Expected Version</label>
            <input id="f54-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Append Chunk</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="TUS resumable presigned uploads">
          <thead>
            <tr><th scope="col">Upload ID</th><th scope="col">Object Key</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Upload Length</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F54"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F55: Adaptive WAN Bandwidth Shaper -->
    <section
      id="panel-R13-F55"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F55"
      data-feature="R13-F55"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F55: Adaptive WAN Bandwidth Shaper</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/bandwidth-shaper</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F55">
          <h3>Create Bandwidth Shaper Policy</h3>
          <div class="field">
            <label for="f55-policy-name">Policy Name</label>
            <input id="f55-policy-name" name="policy_name" type="text" required placeholder="studio-wan-shaper">
          </div>
          <div class="field">
            <label for="f55-wan-capacity-mbps">WAN Capacity (Mbps)</label>
            <input id="f55-wan-capacity-mbps" name="wan_capacity_mbps" type="number" step="0.1" min="0.1" value="500.0" required>
          </div>
          <div class="field">
            <label for="f55-voip-reserve-mbps">VoIP Reserve (Mbps)</label>
            <input id="f55-voip-reserve-mbps" name="voip_reserve_mbps" type="number" step="0.1" min="0" value="50.0" required>
          </div>
          <div class="field">
            <label for="f55-peak-cap-mbps">Peak Cap (Mbps)</label>
            <input id="f55-peak-cap-mbps" name="peak_cap_mbps" type="number" step="0.1" min="0.1" value="300.0" required>
          </div>
          <div class="field">
            <label for="f55-off-peak-start-hour">Off-Peak Start Hour (0–23)</label>
            <input id="f55-off-peak-start-hour" name="off_peak_start_hour" type="number" min="0" max="23" value="22" required>
          </div>
          <div class="field">
            <label for="f55-off-peak-end-hour">Off-Peak End Hour (0–23)</label>
            <input id="f55-off-peak-end-hour" name="off_peak_end_hour" type="number" min="0" max="23" value="6" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Shaper</button>
            <button type="button" class="secondary" data-refresh="R13-F55">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F55">
          <h3>Schedule Shaped Transfer (PATCH)</h3>
          <div class="field">
            <label for="f55-target-id">Shaper ID</label>
            <input id="f55-target-id" name="shaper_id" type="text" required placeholder="shaper_id">
          </div>
          <div class="field">
            <label for="f55-job-name">Job Name</label>
            <input id="f55-job-name" name="job_name" type="text" required placeholder="nightly-archive-sync">
          </div>
          <div class="field">
            <label for="f55-bytes-remaining">Bytes Remaining</label>
            <input id="f55-bytes-remaining" name="bytes_remaining" type="number" min="0" value="10485760" required>
          </div>
          <div class="field">
            <label for="f55-priority-class">Priority Class</label>
            <select id="f55-priority-class" name="priority_class">
              <option value="critical">critical</option>
              <option value="standard" selected>standard</option>
              <option value="bulk">bulk</option>
            </select>
          </div>
          <div class="field">
            <label for="f55-sla-deadline-epoch">SLA Deadline Epoch</label>
            <input id="f55-sla-deadline-epoch" name="sla_deadline_epoch" type="number" min="0" value="1893456000" required>
          </div>
          <div class="field">
            <label for="f55-expected-version">Expected Version</label>
            <input id="f55-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Schedule Job</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Adaptive WAN bandwidth shapers">
          <thead>
            <tr><th scope="col">Shaper ID</th><th scope="col">Policy Name</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">WAN Capacity</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F55"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer role="contentinfo">
    Super Video Downloader · Production Batch 3 Interactive Console ({MOUNT_PATH})
  </footer>

  <script>
    (() => {{
      "use strict";

      const FEATURES = {feature_config_json};
      const FEATURE_MAP = Object.fromEntries(FEATURES.map((f) => [f.code, f]));
      let activeFeature = "R13-F51";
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
          item.binding_id ||
            item.portal_id ||
            item.policy_id ||
            item.upload_id ||
            item.shaper_id ||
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
          const target =
            item.target_region ||
            item.portal_slug ||
            item.policy_name ||
            item.object_key ||
            "n/a";
          const status = item.status || item.state || "active";
          const details =
            item.sidecar_url ||
            (item.brand_name ? item.brand_name + " / " + (item.watch_subdir || "") : "") ||
            (Array.isArray(item.allowed_containers) ? item.allowed_containers.join(", ") : "") ||
            (item.upload_length != null ? String(item.upload_length) + " bytes" : "") ||
            (item.wan_capacity_mbps != null ? String(item.wan_capacity_mbps) + " Mbps" : "");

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

      // R13-F51: Geo-Egress Routing Sidecar
      document.getElementById("form-create-R13-F51").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const allowedRegions = String(fd.get("allowed_regions") || "")
          .split(/[\\n,]+/)
          .map((item) => item.trim())
          .filter(Boolean);
        createRecord("R13-F51", {{
          sidecar_url: String(fd.get("sidecar_url") || "").trim(),
          target_region: String(fd.get("target_region") || "").trim(),
          allowed_regions: allowedRegions,
        }});
      }});
      document.getElementById("form-action-R13-F51").addEventListener("submit", (e) => {{
        e.preventDefault();
        const form = e.currentTarget;
        const fd = new FormData(form);
        const bindingId = String(fd.get("binding_id") || "").trim();
        patchRecord("R13-F51", bindingId, {{
          observed_latency_ms: parseFloat(String(fd.get("observed_latency_ms") || "0")),
          observed_throughput_mbps: parseFloat(String(fd.get("observed_throughput_mbps") || "0")),
          sidecar_failed: Boolean(form.querySelector('[name="sidecar_failed"]').checked),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F52: Branded Client Upload Portal
      document.getElementById("form-create-R13-F52").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F52", {{
          portal_slug: String(fd.get("portal_slug") || "").trim(),
          brand_name: String(fd.get("brand_name") || "").trim(),
          watch_subdir: String(fd.get("watch_subdir") || "").trim(),
          quota_bytes: parseInt(String(fd.get("quota_bytes") || "0"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F52").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const portalId = String(fd.get("portal_id") || "").trim();
        patchRecord("R13-F52", portalId, {{
          filename: String(fd.get("filename") || "").trim(),
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F53: Zero-Trust Malware Quarantine Gate
      document.getElementById("form-create-R13-F53").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const allowedContainers = String(fd.get("allowed_containers") || "")
          .split(/[\\n,]+/)
          .map((item) => item.trim())
          .filter(Boolean);
        createRecord("R13-F53", {{
          policy_name: String(fd.get("policy_name") || "").trim(),
          allowed_containers: allowedContainers,
          max_scan_budget_ms: parseInt(String(fd.get("max_scan_budget_ms") || "0"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F53").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const policyId = String(fd.get("policy_id") || "").trim();
        patchRecord("R13-F53", policyId, {{
          filename: String(fd.get("filename") || "").trim(),
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F54: TUS Resumable Presigned Upload
      document.getElementById("form-create-R13-F54").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F54", {{
          object_key: String(fd.get("object_key") || "").trim(),
          upload_length: parseInt(String(fd.get("upload_length") || "0"), 10),
          presign_ttl_seconds: parseInt(String(fd.get("presign_ttl_seconds") || "0"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F54").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const uploadId = String(fd.get("upload_id") || "").trim();
        patchRecord("R13-F54", uploadId, {{
          upload_offset: parseInt(String(fd.get("upload_offset") || "0"), 10),
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F55: Adaptive WAN Bandwidth Shaper
      document.getElementById("form-create-R13-F55").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F55", {{
          policy_name: String(fd.get("policy_name") || "").trim(),
          wan_capacity_mbps: parseFloat(String(fd.get("wan_capacity_mbps") || "0")),
          voip_reserve_mbps: parseFloat(String(fd.get("voip_reserve_mbps") || "0")),
          peak_cap_mbps: parseFloat(String(fd.get("peak_cap_mbps") || "0")),
          off_peak_start_hour: parseInt(String(fd.get("off_peak_start_hour") || "0"), 10),
          off_peak_end_hour: parseInt(String(fd.get("off_peak_end_hour") || "0"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F55").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const shaperId = String(fd.get("shaper_id") || "").trim();
        patchRecord("R13-F55", shaperId, {{
          job_name: String(fd.get("job_name") || "").trim(),
          bytes_remaining: parseInt(String(fd.get("bytes_remaining") || "0"), 10),
          priority_class: String(fd.get("priority_class") || "standard").trim(),
          sla_deadline_epoch: parseInt(String(fd.get("sla_deadline_epoch") || "0"), 10),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


__all__ = ["FEATURE_SPECS", "MOUNT_PATH", "render_batch3_console_html"]
