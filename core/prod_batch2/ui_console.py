"""Layer 4 Web Interactive CRUD Console for Production Batch 2 (R13-F46–R13-F50).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-2`` using Python 3.13 standard library modules only. Every form
field name, JSON payload key, PATCH body, DELETE ``?expected_version=...`` query
parameter, and record ID key matches ``core/prod_batch2/app_factory.py`` exactly.
"""

from __future__ import annotations

import html
import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-2"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F46",
        "slug": "bt-webseed",
        "title": "BitTorrent/WebSeed Hybrid Swarm",
        "endpoint": "/api/v2/supervideodownloader/bt-webseed",
        "id_key": "swarm_id",
        "summary": "Orchestrate hybrid BitTorrent swarm and HTTP WebSeed downloads.",
    },
    {
        "code": "R13-F47",
        "slug": "oauth-archive",
        "title": "Creator OAuth Archive Importer",
        "endpoint": "/api/v2/supervideodownloader/oauth-archive",
        "id_key": "archive_id",
        "summary": "Import creator media archives via OAuth-authenticated sync jobs.",
    },
    {
        "code": "R13-F48",
        "slug": "live-ingest",
        "title": "Growing-File Live Stream Ingest",
        "endpoint": "/api/v2/supervideodownloader/live-ingest",
        "id_key": "ingest_id",
        "summary": "Capture live streams into growing media files with checkpoints.",
    },
    {
        "code": "R13-F49",
        "slug": "e2ee-stream",
        "title": "R08 Client-Side E2EE Streaming",
        "endpoint": "/api/v2/supervideodownloader/e2ee-stream",
        "id_key": "stream_id",
        "summary": "Manage end-to-end encrypted streams with client-side key envelopes.",
    },
    {
        "code": "R13-F50",
        "slug": "mirror-failover",
        "title": "Adaptive Multi-Mirror Failover",
        "endpoint": "/api/v2/supervideodownloader/mirror-failover",
        "id_key": "pool_id",
        "summary": "Monitor mirror health and trigger adaptive multi-mirror failover.",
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


def render_batch2_console_html(
    *,
    tenant_id: str,
    actor_id: str,
    roles: tuple[str, ...],
) -> str:
    """Render the standalone interactive CRUD console for Batch 2 (R13-F46–R13-F50).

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
  <title>Production Batch 2 Console (R13-F46–R13-F50) — Super Video Downloader</title>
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
    nav[aria-label="Production Batch 2 Features"] {{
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
      <h1>Super Video Downloader — Batch 2 Console</h1>
      <p>Mount: <code>{MOUNT_PATH}</code> · Features R13-F46 through R13-F50</p>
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

  <nav aria-label="Production Batch 2 Features">
    <div role="tablist" aria-label="Batch 2 modules">
      <button
        type="button"
        role="tab"
        id="tab-R13-F46"
        aria-selected="true"
        aria-controls="panel-R13-F46"
        data-feature="R13-F46"
      >R13-F46: BitTorrent/WebSeed</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F47"
        aria-selected="false"
        aria-controls="panel-R13-F47"
        data-feature="R13-F47"
      >R13-F47: OAuth Archive</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F48"
        aria-selected="false"
        aria-controls="panel-R13-F48"
        data-feature="R13-F48"
      >R13-F48: Live Ingest</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F49"
        aria-selected="false"
        aria-controls="panel-R13-F49"
        data-feature="R13-F49"
      >R13-F49: E2EE Stream</button>
      <button
        type="button"
        role="tab"
        id="tab-R13-F50"
        aria-selected="false"
        aria-controls="panel-R13-F50"
        data-feature="R13-F50"
      >R13-F50: Mirror Failover</button>
    </div>
  </nav>

  <main id="main-content" role="main" tabindex="-1">
    <section class="state-bar" aria-label="Live console state">
      <div>
        <span>UI State: </span>
        <span id="ui-state-pill" class="state-pill" data-ui-state="empty">empty</span>
      </div>
      <div id="live-status" role="status" aria-live="polite">
        Ready. Select a Batch 2 module or refresh to load records.
      </div>
    </section>

    <div
      id="state-loading"
      class="state-view"
      data-ui-state="loading"
      data-visible="false"
      aria-busy="true"
    >
      Loading Batch 2 records from authenticated API…
    </div>
    <div id="state-empty" class="state-view" data-ui-state="empty" data-visible="true">
      No records found for this module yet. Use the form below to create one.
    </div>
    <div id="state-error" class="state-view" data-ui-state="error" data-visible="false">
      Unable to load records. Check the error banner above and retry.
    </div>

    <!-- R13-F46: BitTorrent/WebSeed Hybrid Swarm -->
    <section
      id="panel-R13-F46"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F46"
      data-feature="R13-F46"
    >
      <div class="panel-header">
        <h2>R13-F46: BitTorrent/WebSeed Hybrid Swarm</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/bt-webseed</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F46">
          <h3>Create Hybrid Swarm</h3>
          <div class="field">
            <label for="f46-info-hash-sha256">Info Hash SHA-256 (64 hex chars)</label>
            <input id="f46-info-hash-sha256" name="info_hash_sha256" type="text" required minlength="64" maxlength="64" placeholder="64-hex-character sha256 info hash">
          </div>
          <div class="field">
            <label for="f46-tracker-url">Tracker URL</label>
            <input id="f46-tracker-url" name="tracker_url" type="url" required placeholder="https://tracker.example.org/announce">
          </div>
          <div class="field">
            <label for="f46-webseed-url">WebSeed URL</label>
            <input id="f46-webseed-url" name="webseed_url" type="url" required placeholder="https://cdn.example.org/archive.mp4">
          </div>
          <div class="field">
            <label for="f46-bytes-total">Bytes Total</label>
            <input id="f46-bytes-total" name="bytes_total" type="number" min="1" value="1048576" required>
          </div>
          <div class="field field--checkbox">
            <input id="f46-private-tracker-tls" name="private_tracker_tls" type="checkbox" checked>
            <label for="f46-private-tracker-tls">Private Tracker TLS</label>
          </div>
          <div class="field field--checkbox">
            <input id="f46-create-isp-throttled" name="isp_throttled" type="checkbox">
            <label for="f46-create-isp-throttled">ISP Throttled</label>
          </div>
          <div class="actions-row">
            <button type="submit">Create Swarm</button>
            <button type="button" class="secondary" data-refresh="R13-F46">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F46">
          <h3>Record Swarm Transfer (PATCH)</h3>
          <div class="field">
            <label for="f46-target-id">Swarm ID</label>
            <input id="f46-target-id" name="swarm_id" type="text" required placeholder="swarm_id">
          </div>
          <div class="field">
            <label for="f46-bytes-from-peers">Bytes From Peers</label>
            <input id="f46-bytes-from-peers" name="bytes_from_peers" type="number" min="0" value="65536" required>
          </div>
          <div class="field">
            <label for="f46-bytes-from-webseed">Bytes From WebSeed</label>
            <input id="f46-bytes-from-webseed" name="bytes_from_webseed" type="number" min="0" value="32768" required>
          </div>
          <div class="field">
            <label for="f46-expected-version">Expected Version</label>
            <input id="f46-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="field field--checkbox">
            <input id="f46-patch-isp-throttled" name="isp_throttled" type="checkbox">
            <label for="f46-patch-isp-throttled">ISP Throttled</label>
          </div>
          <div class="actions-row">
            <button type="submit">Apply Update</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="BitTorrent WebSeed hybrid swarms">
          <thead>
            <tr><th scope="col">Swarm ID</th><th scope="col">Info Hash</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">WebSeed URL</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F46"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F47: Creator OAuth Archive Importer -->
    <section
      id="panel-R13-F47"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F47"
      data-feature="R13-F47"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F47: Creator OAuth Archive Importer</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/oauth-archive</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F47">
          <h3>Create OAuth Archive</h3>
          <div class="field">
            <label for="f47-platform">Platform</label>
            <select id="f47-platform" name="platform">
              <option value="youtube">youtube</option>
              <option value="vimeo">vimeo</option>
            </select>
          </div>
          <div class="field">
            <label for="f47-channel-id">Channel ID</label>
            <input id="f47-channel-id" name="channel_id" type="text" required placeholder="creator-channel-01">
          </div>
          <div class="field">
            <label for="f47-consent-scope">Consent Scope</label>
            <input id="f47-consent-scope" name="consent_scope" type="text" value="youtube.readonly" required>
          </div>
          <div class="field field--checkbox">
            <input id="f47-consent-granted" name="consent_granted" type="checkbox" checked>
            <label for="f47-consent-granted">Consent Granted</label>
          </div>
          <div class="field">
            <label for="f47-initial-title">Initial Title</label>
            <input id="f47-initial-title" name="initial_title" type="text" value="creator archive" required>
          </div>
          <div class="field">
            <label for="f47-quota-remaining">Quota Remaining</label>
            <input id="f47-quota-remaining" name="quota_remaining" type="number" min="0" value="10000" required>
          </div>
          <div class="actions-row">
            <button type="submit">Create Archive</button>
            <button type="button" class="secondary" data-refresh="R13-F47">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F47">
          <h3>Sync Incremental Archive (PATCH)</h3>
          <div class="field">
            <label for="f47-target-id">Archive ID</label>
            <input id="f47-target-id" name="archive_id" type="text" required placeholder="archive_id">
          </div>
          <div class="field">
            <label for="f47-next-cursor">Next Cursor</label>
            <input id="f47-next-cursor" name="next_cursor" type="text" value="page_2" required>
          </div>
          <div class="field">
            <label for="f47-new-items-count">New Items Count</label>
            <input id="f47-new-items-count" name="new_items_count" type="number" min="0" value="3" required>
          </div>
          <div class="field">
            <label for="f47-quota-cost">Quota Cost</label>
            <input id="f47-quota-cost" name="quota_cost" type="number" min="0" value="10" required>
          </div>
          <div class="field">
            <label for="f47-item-title">Item Title</label>
            <input id="f47-item-title" name="item_title" type="text" value="episode_02">
          </div>
          <div class="field">
            <label for="f47-expected-version">Expected Version</label>
            <input id="f47-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Sync Archive</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Creator OAuth archive imports">
          <thead>
            <tr><th scope="col">Archive ID</th><th scope="col">Channel</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Platform / Scope</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F47"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F48: Growing-File Live Stream Ingest -->
    <section
      id="panel-R13-F48"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F48"
      data-feature="R13-F48"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F48: Growing-File Live Stream Ingest</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/live-ingest</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F48">
          <h3>Create Live Ingest</h3>
          <div class="field">
            <label for="f48-stream-name">Stream Name</label>
            <input id="f48-stream-name" name="stream_name" type="text" required placeholder="live-broadcast-01">
          </div>
          <div class="field">
            <label for="f48-source-url">Source URL</label>
            <input id="f48-source-url" name="source_url" type="url" required placeholder="https://live.example.org/feed.m3u8">
          </div>
          <div class="field">
            <label for="f48-stream-token">Stream Token (16+ chars)</label>
            <input id="f48-stream-token" name="stream_token" type="password" autocomplete="off" minlength="16" required placeholder="At least 16 characters">
          </div>
          <div class="actions-row">
            <button type="submit">Start Ingest</button>
            <button type="button" class="secondary" data-refresh="R13-F48">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F48">
          <h3>Append MOOF Checkpoint (PATCH)</h3>
          <div class="field">
            <label for="f48-target-id">Ingest ID</label>
            <input id="f48-target-id" name="ingest_id" type="text" required placeholder="ingest_id">
          </div>
          <div class="field">
            <label for="f48-payload-text">Payload Text</label>
            <input id="f48-payload-text" name="payload_text" type="text" required placeholder="moof-segment-payload">
          </div>
          <div class="field">
            <label for="f48-moof-sequence">MOOF Sequence</label>
            <input id="f48-moof-sequence" name="moof_sequence" type="number" min="1" value="1" required>
          </div>
          <div class="field">
            <label for="f48-expected-version">Expected Version</label>
            <input id="f48-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="field field--checkbox">
            <input id="f48-corrupt-tail" name="corrupt_tail" type="checkbox">
            <label for="f48-corrupt-tail">Corrupt Tail</label>
          </div>
          <div class="actions-row">
            <button type="submit">Append Checkpoint</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Growing-file live stream ingest sessions">
          <thead>
            <tr><th scope="col">Ingest ID</th><th scope="col">Stream Name</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Source URL</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F48"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F49: R08 Client-Side E2EE Streaming -->
    <section
      id="panel-R13-F49"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F49"
      data-feature="R13-F49"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F49: R08 Client-Side E2EE Streaming</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/e2ee-stream</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F49">
          <h3>Create E2EE Stream</h3>
          <div class="field">
            <label for="f49-kms-key-id">KMS Key ID</label>
            <input id="f49-kms-key-id" name="kms_key_id" type="text" required placeholder="kms-key-prod-01">
          </div>
          <div class="field">
            <label for="f49-cipher-suite">Cipher Suite</label>
            <select id="f49-cipher-suite" name="cipher_suite">
              <option value="xchacha20_poly1305_envelope">xchacha20_poly1305_envelope</option>
            </select>
          </div>
          <div class="actions-row">
            <button type="submit">Create E2EE Stream</button>
            <button type="button" class="secondary" data-refresh="R13-F49">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F49">
          <h3>Encrypt Stream Chunk (PATCH)</h3>
          <div class="field">
            <label for="f49-target-id">Stream ID</label>
            <input id="f49-target-id" name="stream_id" type="text" required placeholder="stream_id">
          </div>
          <div class="field">
            <label for="f49-payload-text">Payload Text</label>
            <input id="f49-payload-text" name="payload_text" type="text" required placeholder="chunk-plaintext-payload">
          </div>
          <div class="field">
            <label for="f49-expected-version">Expected Version</label>
            <input id="f49-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="actions-row">
            <button type="submit">Encrypt Chunk</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Client-side E2EE streaming sessions">
          <thead>
            <tr><th scope="col">Stream ID</th><th scope="col">KMS Key ID</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Cipher Suite</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F49"></tbody>
        </table>
      </div>
    </section>

    <!-- R13-F50: Adaptive Multi-Mirror Failover -->
    <section
      id="panel-R13-F50"
      class="panel"
      role="tabpanel"
      aria-labelledby="tab-R13-F50"
      data-feature="R13-F50"
      hidden
    >
      <div class="panel-header">
        <h2>R13-F50: Adaptive Multi-Mirror Failover</h2>
        <span class="endpoint-tag">/api/v2/supervideodownloader/mirror-failover</span>
      </div>
      <div class="forms-grid">
        <form class="card" id="form-create-R13-F50">
          <h3>Create Mirror Pool</h3>
          <div class="field">
            <label for="f50-asset-key">Asset Key</label>
            <input id="f50-asset-key" name="asset_key" type="text" required placeholder="asset-master-4k">
          </div>
          <div class="field">
            <label for="f50-expected-etag">Expected ETag</label>
            <input id="f50-expected-etag" name="expected_etag" type="text" required placeholder="etag-sha256-v1">
          </div>
          <div class="field">
            <label for="f50-mirrors">Mirrors (comma-separated HTTPS URLs)</label>
            <input id="f50-mirrors" name="mirrors" type="text" required placeholder="https://mirror-a.example.org/v.mp4, https://mirror-b.example.org/v.mp4">
          </div>
          <div class="actions-row">
            <button type="submit">Create Mirror Pool</button>
            <button type="button" class="secondary" data-refresh="R13-F50">Refresh List</button>
          </div>
        </form>
        <form class="card" id="form-action-R13-F50">
          <h3>Record Probe / Failover (PATCH)</h3>
          <div class="field">
            <label for="f50-target-id">Pool ID</label>
            <input id="f50-target-id" name="pool_id" type="text" required placeholder="pool_id">
          </div>
          <div class="field">
            <label for="f50-observed-latency-ms">Observed Latency (ms)</label>
            <input id="f50-observed-latency-ms" name="observed_latency_ms" type="number" step="0.1" min="0" value="42.5" required>
          </div>
          <div class="field">
            <label for="f50-observed-etag">Observed ETag</label>
            <input id="f50-observed-etag" name="observed_etag" type="text" required placeholder="etag-sha256-v1">
          </div>
          <div class="field">
            <label for="f50-expected-version">Expected Version</label>
            <input id="f50-expected-version" name="expected_version" type="number" min="1" value="1" required>
          </div>
          <div class="field field--checkbox">
            <input id="f50-upstream-failed" name="upstream_failed" type="checkbox">
            <label for="f50-upstream-failed">Upstream Failed</label>
          </div>
          <div class="actions-row">
            <button type="submit">Record Probe</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table aria-label="Adaptive multi-mirror failover pools">
          <thead>
            <tr><th scope="col">Pool ID</th><th scope="col">Asset Key</th><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Active Mirror</th><th scope="col">Actions</th></tr>
          </thead>
          <tbody id="tbody-R13-F50"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer role="contentinfo">
    Super Video Downloader · Production Batch 2 Interactive Console ({MOUNT_PATH})
  </footer>

  <script>
    (() => {{
      "use strict";

      const FEATURES = {feature_config_json};
      const FEATURE_MAP = Object.fromEntries(FEATURES.map((f) => [f.code, f]));
      let activeFeature = "R13-F46";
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
          item.swarm_id ||
            item.archive_id ||
            item.ingest_id ||
            item.stream_id ||
            item.pool_id ||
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
            item.info_hash_sha256 ||
            item.channel_id ||
            item.stream_name ||
            item.kms_key_id ||
            item.asset_key ||
            "n/a";
          const status = item.status || item.state || "active";
          const details =
            item.webseed_url ||
            (item.platform ? item.platform + " / " + (item.consent_scope || "") : "") ||
            item.source_url ||
            item.cipher_suite ||
            item.active_mirror ||
            (Array.isArray(item.mirrors) ? item.mirrors[0] || "" : "");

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

      // R13-F46: BitTorrent/WebSeed Hybrid Swarm
      document.getElementById("form-create-R13-F46").addEventListener("submit", (e) => {{
        e.preventDefault();
        const form = e.currentTarget;
        const fd = new FormData(form);
        createRecord("R13-F46", {{
          info_hash_sha256: String(fd.get("info_hash_sha256") || "").trim(),
          tracker_url: String(fd.get("tracker_url") || "").trim(),
          webseed_url: String(fd.get("webseed_url") || "").trim(),
          bytes_total: parseInt(String(fd.get("bytes_total") || "0"), 10),
          private_tracker_tls: Boolean(form.querySelector('[name="private_tracker_tls"]').checked),
          isp_throttled: Boolean(form.querySelector('[name="isp_throttled"]').checked),
        }});
      }});
      document.getElementById("form-action-R13-F46").addEventListener("submit", (e) => {{
        e.preventDefault();
        const form = e.currentTarget;
        const fd = new FormData(form);
        const swarmId = String(fd.get("swarm_id") || "").trim();
        patchRecord("R13-F46", swarmId, {{
          bytes_from_peers: parseInt(String(fd.get("bytes_from_peers") || "0"), 10),
          bytes_from_webseed: parseInt(String(fd.get("bytes_from_webseed") || "0"), 10),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
          isp_throttled: Boolean(form.querySelector('[name="isp_throttled"]').checked),
        }});
      }});

      // R13-F47: Creator OAuth Archive Importer
      document.getElementById("form-create-R13-F47").addEventListener("submit", (e) => {{
        e.preventDefault();
        const form = e.currentTarget;
        const fd = new FormData(form);
        createRecord("R13-F47", {{
          platform: String(fd.get("platform") || "youtube").trim(),
          channel_id: String(fd.get("channel_id") || "").trim(),
          consent_scope: String(fd.get("consent_scope") || "youtube.readonly").trim(),
          consent_granted: Boolean(form.querySelector('[name="consent_granted"]').checked),
          initial_title: String(fd.get("initial_title") || "creator archive").trim(),
          quota_remaining: parseInt(String(fd.get("quota_remaining") || "10000"), 10),
        }});
      }});
      document.getElementById("form-action-R13-F47").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const archiveId = String(fd.get("archive_id") || "").trim();
        patchRecord("R13-F47", archiveId, {{
          next_cursor: String(fd.get("next_cursor") || "page_2").trim(),
          new_items_count: parseInt(String(fd.get("new_items_count") || "3"), 10),
          quota_cost: parseInt(String(fd.get("quota_cost") || "10"), 10),
          item_title: String(fd.get("item_title") || "").trim(),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F48: Growing-File Live Stream Ingest
      document.getElementById("form-create-R13-F48").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F48", {{
          stream_name: String(fd.get("stream_name") || "").trim(),
          source_url: String(fd.get("source_url") || "").trim(),
          stream_token: String(fd.get("stream_token") || "").trim(),
        }});
      }});
      document.getElementById("form-action-R13-F48").addEventListener("submit", (e) => {{
        e.preventDefault();
        const form = e.currentTarget;
        const fd = new FormData(form);
        const ingestId = String(fd.get("ingest_id") || "").trim();
        patchRecord("R13-F48", ingestId, {{
          payload_text: String(fd.get("payload_text") || ""),
          moof_sequence: parseInt(String(fd.get("moof_sequence") || "1"), 10),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
          corrupt_tail: Boolean(form.querySelector('[name="corrupt_tail"]').checked),
        }});
      }});

      // R13-F49: R08 Client-Side E2EE Streaming
      document.getElementById("form-create-R13-F49").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        createRecord("R13-F49", {{
          kms_key_id: String(fd.get("kms_key_id") || "").trim(),
          cipher_suite: String(fd.get("cipher_suite") || "xchacha20_poly1305_envelope").trim(),
        }});
      }});
      document.getElementById("form-action-R13-F49").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const streamId = String(fd.get("stream_id") || "").trim();
        patchRecord("R13-F49", streamId, {{
          payload_text: String(fd.get("payload_text") || ""),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
        }});
      }});

      // R13-F50: Adaptive Multi-Mirror Failover
      document.getElementById("form-create-R13-F50").addEventListener("submit", (e) => {{
        e.preventDefault();
        const fd = new FormData(e.currentTarget);
        const mirrors = String(fd.get("mirrors") || "")
          .split(/[\\n,]+/)
          .map((item) => item.trim())
          .filter(Boolean);
        createRecord("R13-F50", {{
          asset_key: String(fd.get("asset_key") || "").trim(),
          expected_etag: String(fd.get("expected_etag") || "").trim(),
          mirrors,
        }});
      }});
      document.getElementById("form-action-R13-F50").addEventListener("submit", (e) => {{
        e.preventDefault();
        const form = e.currentTarget;
        const fd = new FormData(form);
        const poolId = String(fd.get("pool_id") || "").trim();
        patchRecord("R13-F50", poolId, {{
          observed_latency_ms: parseFloat(String(fd.get("observed_latency_ms") || "0")),
          observed_etag: String(fd.get("observed_etag") || "").trim(),
          expected_version: parseInt(String(fd.get("expected_version") || "1"), 10),
          upstream_failed: Boolean(form.querySelector('[name="upstream_failed"]').checked),
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


__all__ = ["FEATURE_SPECS", "MOUNT_PATH", "render_batch2_console_html"]
