"""Layer 4 Web Interactive CRUD Console for Production Batch 6 (R13-F66–R13-F70).

Provides a standalone, WCAG 2.2 AA accessible HTML5/CSS/JS workspace mounted at
``/workspace/batch-6`` using Python 3.13 standard library modules only. Every form
field name, JSON payload key, action sub-route, DELETE ``?expected_version=...``
query parameter, and record ID handling matches the Batch 6 REST API contract.
"""

from __future__ import annotations

import json
from typing import Final

MOUNT_PATH: Final[str] = "/workspace/batch-6"

FEATURE_SPECS: Final[tuple[dict[str, str], ...]] = (
    {
        "code": "R13-F66",
        "slug": "multi-wan-bonding",
        "title": "Multi-WAN Bonding",
        "endpoint": "/api/v2/supervideodownloader/multi-wan-bonding",
        "id_key": "id",
        "summary": "Configure multi-WAN subflows and weighted packet scheduling.",
    },
    {
        "code": "R13-F67",
        "slug": "delta-sync",
        "title": "Delta-Sync FastCDC",
        "endpoint": "/api/v2/supervideodownloader/delta-sync",
        "id_key": "id",
        "summary": "Index content with FastCDC chunking and compute delta diffs.",
    },
    {
        "code": "R13-F68",
        "slug": "air-gapped-node",
        "title": "Air-Gapped Node",
        "endpoint": "/api/v2/supervideodownloader/air-gapped-node",
        "id_key": "id",
        "summary": "Register offline container bundles and verify digest drift.",
    },
    {
        "code": "R13-F69",
        "slug": "lan-peer-cache",
        "title": "LAN Peer Cache",
        "endpoint": "/api/v2/supervideodownloader/lan-peer-cache",
        "id_key": "id",
        "summary": "Register LAN cache peers and resolve local asset hits.",
    },
    {
        "code": "R13-F70",
        "slug": "bit-rot-guard",
        "title": "Bit-Rot Guard",
        "endpoint": "/api/v2/supervideodownloader/bit-rot-guard",
        "id_key": "id",
        "summary": "Manage object-lock checksum manifests and run integrity scrubs.",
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


def render_batch6_console_html() -> str:
    """Render the standalone interactive CRUD console for Batch 6 (R13-F66–R13-F70).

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
  <title>Production Batch 6 Console (R13-F66–R13-F70) — Super Video Downloader</title>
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
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI",
        Roboto, sans-serif;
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
    .skip-link:focus {{ left: 0.5rem; top: 0.5rem; }}
    :focus-visible {{
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }}
    header {{
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 1rem 1.5rem;
    }}
    header h1 {{
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.01em;
    }}
    .subtitle {{
      margin: 0.25rem 0 0;
      color: var(--text-muted);
      font-size: 0.9rem;
    }}
    .auth-bar {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      align-items: flex-end;
      margin-top: 1rem;
      padding: 0.75rem;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
    }}
    .field {{
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      min-width: 180px;
      flex: 1 1 200px;
    }}
    label {{
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-muted);
    }}
    input, textarea, select {{
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 0.375rem;
      padding: 0.5rem 0.65rem;
      font: inherit;
      font-size: 0.9rem;
    }}
    textarea {{ min-height: 76px; resize: vertical; }}
    button {{
      background: var(--accent-strong);
      color: #fff;
      border: 1px solid transparent;
      border-radius: 0.375rem;
      padding: 0.5rem 0.9rem;
      font: inherit;
      font-size: 0.875rem;
      font-weight: 600;
      cursor: pointer;
    }}
    button:hover {{ background: var(--accent); color: #0f172a; }}
    button.secondary {{
      background: var(--surface-alt);
      color: var(--text);
      border-color: var(--border);
    }}
    button.danger {{
      background: #991b1b;
      color: #fff;
    }}
    button.danger:hover {{ background: #dc2626; color: #fff; }}
    main {{
      max-width: 1280px;
      margin: 0 auto;
      padding: 1.25rem 1.5rem 3rem;
    }}
    .tablist {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 1rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 0.75rem;
    }}
    .tab-btn {{
      background: var(--surface);
      color: var(--text-muted);
      border: 1px solid var(--border);
    }}
    .tab-btn[aria-selected="true"] {{
      background: var(--accent-strong);
      color: #fff;
      border-color: var(--accent);
    }}
    .state-banner {{
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.65rem 1rem;
      border-radius: 0.5rem;
      margin-bottom: 1rem;
      border: 1px solid var(--border);
      background: var(--surface);
      font-size: 0.9rem;
    }}
    .state-badge {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .state-loading .state-badge {{ background: #1e3a8a; color: #dbeafe; }}
    .state-empty .state-badge {{ background: #334155; color: #e2e8f0; }}
    .state-success {{ background: var(--success-bg); color: var(--success-text); }}
    .state-success .state-badge {{ background: #047857; color: #ecfdf5; }}
    .state-degraded {{ background: var(--warn-bg); color: var(--warn-text); }}
    .state-degraded .state-badge {{ background: #b45309; color: #fffbeb; }}
    .state-error {{ background: var(--error-bg); color: var(--error-text); }}
    .state-error .state-badge {{ background: #b91c1c; color: #fef2f2; }}
    .panel-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 1rem;
      margin-bottom: 1rem;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 1rem;
    }}
    .card h2, .card h3 {{
      margin: 0 0 0.75rem;
      font-size: 1rem;
    }}
    .form-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 0.65rem;
      margin-bottom: 0.75rem;
    }}
    .actions-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.85rem;
      margin-top: 0.5rem;
    }}
    th, td {{
      text-align: left;
      padding: 0.5rem 0.6rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{
      color: var(--text-muted);
      font-weight: 600;
      background: var(--surface-alt);
    }}
    pre {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 0.375rem;
      padding: 0.75rem;
      overflow: auto;
      max-height: 280px;
      font-size: 0.8rem;
      margin: 0;
    }}
    .hidden {{ display: none !important; }}
    .muted {{ color: var(--text-muted); font-size: 0.82rem; }}
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to console content</a>
  <header>
    <h1>Production Batch 6 Console (R13-F66–R13-F70)</h1>
    <p class="subtitle">
      Mounted at <code>{MOUNT_PATH}</code> &middot; Authenticated session memory only
      (no Web Storage, no spoofable identity headers).
    </p>
    <div class="auth-bar" role="region" aria-label="Authentication credentials">
      <div class="field">
        <label for="bearer-input">Bearer Token (Authorization header)</label>
        <input id="bearer-input" type="password" autocomplete="off"
               placeholder="In-memory Bearer token">
      </div>
      <div class="field">
        <label for="apikey-input">API Key (X-API-Key header)</label>
        <input id="apikey-input" type="password" autocomplete="off"
               placeholder="In-memory X-API-Key">
      </div>
      <div class="actions-row">
        <button id="auth-apply-btn" type="button">Apply Session Auth</button>
        <button id="auth-clear-btn" type="button" class="secondary">Clear Auth</button>
      </div>
    </div>
  </header>

  <main id="main-content">
    <nav class="tablist" role="tablist" aria-label="Batch 6 features">
      <button class="tab-btn" role="tab" id="tab-f66" aria-selected="true"
              aria-controls="panel-f66" data-slug="multi-wan-bonding">
        R13-F66 Multi-WAN Bonding
      </button>
      <button class="tab-btn" role="tab" id="tab-f67" aria-selected="false"
              aria-controls="panel-f67" data-slug="delta-sync">
        R13-F67 Delta-Sync FastCDC
      </button>
      <button class="tab-btn" role="tab" id="tab-f68" aria-selected="false"
              aria-controls="panel-f68" data-slug="air-gapped-node">
        R13-F68 Air-Gapped Node
      </button>
      <button class="tab-btn" role="tab" id="tab-f69" aria-selected="false"
              aria-controls="panel-f69" data-slug="lan-peer-cache">
        R13-F69 LAN Peer Cache
      </button>
      <button class="tab-btn" role="tab" id="tab-f70" aria-selected="false"
              aria-controls="panel-f70" data-slug="bit-rot-guard">
        R13-F70 Bit-Rot Guard
      </button>
    </nav>

    <div id="state-banner" class="state-banner state-empty"
         role="status" aria-live="polite" data-state="empty">
      <span id="state-badge" class="state-badge">empty</span>
      <span id="state-message">Ready. Enter credentials and load records.</span>
    </div>

    <section id="panel-f66" class="feature-panel" role="tabpanel"
             aria-labelledby="tab-f66" data-slug="multi-wan-bonding">
      <div class="panel-grid">
        <div class="card">
          <h2>Create Multi-WAN Bonding Profile</h2>
          <div class="form-grid">
            <div class="field">
              <label for="f66-name">name</label>
              <input id="f66-name" type="text" placeholder="primary-bond">
            </div>
            <div class="field">
              <label for="f66-protocol">protocol</label>
              <input id="f66-protocol" type="text" value="mptcp">
            </div>
            <div class="field">
              <label for="f66-buffer">reorder_buffer_kb</label>
              <input id="f66-buffer" type="number" value="256">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="create"
                    data-slug="multi-wan-bonding">Create</button>
            <button type="button" class="secondary" data-action="list"
                    data-slug="multi-wan-bonding">Refresh List</button>
          </div>
        </div>
        <div class="card">
          <h3>Actions: Subflows &amp; Schedule</h3>
          <div class="form-grid">
            <div class="field">
              <label for="f66-target-id">Target ID</label>
              <input id="f66-target-id" type="text" placeholder="record id">
            </div>
            <div class="field">
              <label for="f66-version">expected_version (Delete)</label>
              <input id="f66-version" type="number" value="1">
            </div>
            <div class="field">
              <label for="f66-iface">interface_name</label>
              <input id="f66-iface" type="text" value="eth0">
            </div>
            <div class="field">
              <label for="f66-link-type">link_type</label>
              <input id="f66-link-type" type="text" value="fiber">
            </div>
            <div class="field">
              <label for="f66-bw">bandwidth_mbps</label>
              <input id="f66-bw" type="number" value="500">
            </div>
            <div class="field">
              <label for="f66-rtt">rtt_ms</label>
              <input id="f66-rtt" type="number" value="12">
            </div>
            <div class="field">
              <label for="f66-loss">loss_pct</label>
              <input id="f66-loss" type="number" step="0.1" value="0.1">
            </div>
            <div class="field">
              <label for="f66-payload-mb">payload_mb</label>
              <input id="f66-payload-mb" type="number" value="100">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="f66-subflows">POST /subflows</button>
            <button type="button" data-action="f66-schedule">POST /schedule</button>
            <button type="button" class="danger" data-action="delete"
                    data-slug="multi-wan-bonding">Delete</button>
          </div>
        </div>
      </div>
    </section>

    <section id="panel-f67" class="feature-panel hidden" role="tabpanel"
             aria-labelledby="tab-f67" data-slug="delta-sync">
      <div class="panel-grid">
        <div class="card">
          <h2>Create Delta-Sync FastCDC Profile</h2>
          <div class="form-grid">
            <div class="field">
              <label for="f67-name">name</label>
              <input id="f67-name" type="text" placeholder="cdc-profile">
            </div>
            <div class="field">
              <label for="f67-min">min_chunk_bytes</label>
              <input id="f67-min" type="number" value="16384">
            </div>
            <div class="field">
              <label for="f67-avg">avg_chunk_bytes</label>
              <input id="f67-avg" type="number" value="65536">
            </div>
            <div class="field">
              <label for="f67-max">max_chunk_bytes</label>
              <input id="f67-max" type="number" value="262144">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="create"
                    data-slug="delta-sync">Create</button>
            <button type="button" class="secondary" data-action="list"
                    data-slug="delta-sync">Refresh List</button>
          </div>
        </div>
        <div class="card">
          <h3>Actions: Index &amp; Diff</h3>
          <div class="form-grid">
            <div class="field">
              <label for="f67-target-id">Target ID</label>
              <input id="f67-target-id" type="text" placeholder="record id">
            </div>
            <div class="field">
              <label for="f67-version">expected_version (Delete)</label>
              <input id="f67-version" type="number" value="1">
            </div>
          </div>
          <div class="field" style="margin-bottom:0.75rem;">
            <label for="f67-payload">payload_text</label>
            <textarea id="f67-payload" placeholder="Text payload for FastCDC"></textarea>
          </div>
          <div class="actions-row">
            <button type="button" data-action="f67-index">POST /index</button>
            <button type="button" data-action="f67-diff">POST /diff</button>
            <button type="button" class="danger" data-action="delete"
                    data-slug="delta-sync">Delete</button>
          </div>
        </div>
      </div>
    </section>

    <section id="panel-f68" class="feature-panel hidden" role="tabpanel"
             aria-labelledby="tab-f68" data-slug="air-gapped-node">
      <div class="panel-grid">
        <div class="card">
          <h2>Create Air-Gapped Node</h2>
          <div class="form-grid">
            <div class="field">
              <label for="f68-name">name</label>
              <input id="f68-name" type="text" placeholder="vault-node-1">
            </div>
            <div class="field">
              <label for="f68-regime">compliance_regime</label>
              <input id="f68-regime" type="text" value="fedramp-high">
            </div>
            <div class="field">
              <label for="f68-ns">k8s_namespace</label>
              <input id="f68-ns" type="text" value="svd-airgap">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="create"
                    data-slug="air-gapped-node">Create</button>
            <button type="button" class="secondary" data-action="list"
                    data-slug="air-gapped-node">Refresh List</button>
          </div>
        </div>
        <div class="card">
          <h3>Actions: Bundles &amp; Verify Drift</h3>
          <div class="form-grid">
            <div class="field">
              <label for="f68-target-id">Target ID</label>
              <input id="f68-target-id" type="text" placeholder="record id">
            </div>
            <div class="field">
              <label for="f68-version">expected_version (Delete)</label>
              <input id="f68-version" type="number" value="1">
            </div>
            <div class="field">
              <label for="f68-image">image_ref</label>
              <input id="f68-image" type="text" value="registry.local/svd:1.0.0">
            </div>
            <div class="field">
              <label for="f68-sha">image_sha256</label>
              <input id="f68-sha" type="text" placeholder="64-char sha256">
            </div>
            <div class="field">
              <label for="f68-helm">helm_chart_version</label>
              <input id="f68-helm" type="text" value="1.0.0">
            </div>
          </div>
          <div class="field" style="margin-bottom:0.75rem;">
            <label for="f68-observed">observed_digests (JSON object)</label>
            <textarea id="f68-observed">{{}}</textarea>
          </div>
          <div class="actions-row">
            <button type="button" data-action="f68-bundles">POST /bundles</button>
            <button type="button" data-action="f68-verify">POST /verify-drift</button>
            <button type="button" class="danger" data-action="delete"
                    data-slug="air-gapped-node">Delete</button>
          </div>
        </div>
      </div>
    </section>

    <section id="panel-f69" class="feature-panel hidden" role="tabpanel"
             aria-labelledby="tab-f69" data-slug="lan-peer-cache">
      <div class="panel-grid">
        <div class="card">
          <h2>Create LAN Peer Cache</h2>
          <div class="form-grid">
            <div class="field">
              <label for="f69-name">name</label>
              <input id="f69-name" type="text" placeholder="studio-lan">
            </div>
            <div class="field">
              <label for="f69-mdns">mdns_service_name</label>
              <input id="f69-mdns" type="text" value="_svdcache._udp.local">
            </div>
            <div class="field">
              <label for="f69-cidr">subnet_cidr</label>
              <input id="f69-cidr" type="text" value="192.168.10.0/24">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="create"
                    data-slug="lan-peer-cache">Create</button>
            <button type="button" class="secondary" data-action="list"
                    data-slug="lan-peer-cache">Refresh List</button>
          </div>
        </div>
        <div class="card">
          <h3>Actions: Peers &amp; Resolve</h3>
          <div class="form-grid">
            <div class="field">
              <label for="f69-target-id">Target ID</label>
              <input id="f69-target-id" type="text" placeholder="record id">
            </div>
            <div class="field">
              <label for="f69-version">expected_version (Delete)</label>
              <input id="f69-version" type="number" value="1">
            </div>
            <div class="field">
              <label for="f69-host">peer_hostname</label>
              <input id="f69-host" type="text" value="peer-01.local">
            </div>
            <div class="field">
              <label for="f69-ip">lan_ip</label>
              <input id="f69-ip" type="text" value="192.168.10.20">
            </div>
            <div class="field">
              <label for="f69-port">quic_port</label>
              <input id="f69-port" type="number" value="4433">
            </div>
            <div class="field">
              <label for="f69-mode">discovery_mode</label>
              <input id="f69-mode" type="text" value="mdns">
            </div>
            <div class="field">
              <label for="f69-pubkey">peer_pubkey_sha256</label>
              <input id="f69-pubkey" type="text" placeholder="sha256 hex">
            </div>
            <div class="field">
              <label for="f69-hashes">cached_hashes (comma-separated)</label>
              <input id="f69-hashes" type="text" placeholder="hash1,hash2">
            </div>
            <div class="field">
              <label for="f69-speed">link_speed_gbps</label>
              <input id="f69-speed" type="number" step="0.1" value="10.0">
            </div>
            <div class="field">
              <label for="f69-asset-sha">asset_sha256</label>
              <input id="f69-asset-sha" type="text" placeholder="asset sha256">
            </div>
            <div class="field">
              <label for="f69-asset-size">asset_size_bytes</label>
              <input id="f69-asset-size" type="number" value="1048576">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="f69-peers">POST /peers</button>
            <button type="button" data-action="f69-resolve">POST /resolve</button>
            <button type="button" class="danger" data-action="delete"
                    data-slug="lan-peer-cache">Delete</button>
          </div>
        </div>
      </div>
    </section>

    <section id="panel-f70" class="feature-panel hidden" role="tabpanel"
             aria-labelledby="tab-f70" data-slug="bit-rot-guard">
      <div class="panel-grid">
        <div class="card">
          <h2>Create Bit-Rot Guard</h2>
          <div class="form-grid">
            <div class="field">
              <label for="f70-name">name</label>
              <input id="f70-name" type="text" placeholder="archive-guard">
            </div>
            <div class="field">
              <label for="f70-lock">object_lock_mode</label>
              <input id="f70-lock" type="text" value="compliance">
            </div>
            <div class="field">
              <label for="f70-interval">scrub_interval_hours</label>
              <input id="f70-interval" type="number" value="24">
            </div>
          </div>
          <div class="actions-row">
            <button type="button" data-action="create"
                    data-slug="bit-rot-guard">Create</button>
            <button type="button" class="secondary" data-action="list"
                    data-slug="bit-rot-guard">Refresh List</button>
          </div>
        </div>
        <div class="card">
          <h3>Actions: Manifests &amp; Scrub</h3>
          <div class="form-grid">
            <div class="field">
              <label for="f70-target-id">Target ID</label>
              <input id="f70-target-id" type="text" placeholder="record id">
            </div>
            <div class="field">
              <label for="f70-version">expected_version (Delete)</label>
              <input id="f70-version" type="number" value="1">
            </div>
            <div class="field">
              <label for="f70-key">object_key</label>
              <input id="f70-key" type="text" value="masters/clip-01.mp4">
            </div>
            <div class="field">
              <label for="f70-retention">retention_days</label>
              <input id="f70-retention" type="number" value="365">
            </div>
          </div>
          <div class="field" style="margin-bottom:0.75rem;">
            <label for="f70-payload">payload_text</label>
            <textarea id="f70-payload" placeholder="Content to manifest or scrub"></textarea>
          </div>
          <div class="actions-row">
            <button type="button" data-action="f70-manifests">POST /manifests</button>
            <button type="button" data-action="f70-scrub">POST /scrub</button>
            <button type="button" class="danger" data-action="delete"
                    data-slug="bit-rot-guard">Delete</button>
          </div>
        </div>
      </div>
    </section>

    <div class="panel-grid">
      <div class="card">
        <h2>Records</h2>
        <div id="records-empty" class="muted">No records loaded yet.</div>
        <table id="records-table" class="hidden" aria-label="Active feature records">
          <thead>
            <tr>
              <th>ID</th>
              <th>Name</th>
              <th>Version</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody id="records-body"></tbody>
        </table>
      </div>
      <div class="card">
        <h2>Response Output</h2>
        <pre id="response-output">Awaiting request...</pre>
      </div>
    </div>
  </main>

  <script>
    (() => {{
      const FEATURES = {feature_config_json};
      const featureBySlug = Object.fromEntries(FEATURES.map((f) => [f.slug, f]));
      const sessionAuth = {{ bearerToken: "", apiKey: "" }};
      let activeSlug = FEATURES[0].slug;

      const banner = document.getElementById("state-banner");
      const badge = document.getElementById("state-badge");
      const stateMsg = document.getElementById("state-message");
      const output = document.getElementById("response-output");
      const table = document.getElementById("records-table");
      const tbody = document.getElementById("records-body");
      const emptyEl = document.getElementById("records-empty");

      function setState(state, message) {{
        banner.className = "state-banner state-" + state;
        banner.dataset.state = state;
        badge.textContent = state;
        stateMsg.textContent = message;
      }}

      function buildHeaders(mutating) {{
        const headers = {{ Accept: "application/json" }};
        if (mutating) {{
          headers["Content-Type"] = "application/json";
          if (crypto && crypto.randomUUID) {{
            headers["Idempotency-Key"] = crypto.randomUUID();
          }}
        }}
        if (sessionAuth.bearerToken) {{
          headers["Authorization"] = "Bearer " + sessionAuth.bearerToken;
        }}
        if (sessionAuth.apiKey) {{
          headers["X-API-Key"] = sessionAuth.apiKey;
        }}
        return headers;
      }}

      function renderRecords(items) {{
        tbody.innerHTML = "";
        if (!Array.isArray(items) || items.length === 0) {{
          table.classList.add("hidden");
          emptyEl.classList.remove("hidden");
          return;
        }}
        emptyEl.classList.add("hidden");
        table.classList.remove("hidden");
        items.forEach((item) => {{
          const tr = document.createElement("tr");
          const tdId = document.createElement("td");
          tdId.textContent = String(item.id ?? "");
          const tdName = document.createElement("td");
          tdName.textContent = String(item.name ?? "");
          const tdVer = document.createElement("td");
          tdVer.textContent = String(item.version ?? "");
          const tdDetails = document.createElement("td");
          tdDetails.textContent = JSON.stringify(item);
          tr.append(tdId, tdName, tdVer, tdDetails);
          tbody.appendChild(tr);
        }});
      }}

      async function apiRequest(method, url, body) {{
        setState("loading", method + " " + url);
        try {{
          const init = {{
            method,
            headers: buildHeaders(method !== "GET"),
          }};
          if (body !== undefined) {{
            init.body = JSON.stringify(body);
          }}
          const res = await fetch(url, init);
          const text = await res.text();
          let data;
          try {{
            data = text ? JSON.parse(text) : {{}};
          }} catch (_err) {{
            data = {{ raw: text }};
          }}
          output.textContent = JSON.stringify(data, null, 2);
          if (res.status === 429 || res.status === 503) {{
            setState("degraded", "HTTP " + res.status + " — service degraded");
            return null;
          }}
          if (!res.ok) {{
            setState("error", "HTTP " + res.status + " — request failed");
            return null;
          }}
          if (method === "GET") {{
            const items = Array.isArray(data) ? data : (data.items || []);
            renderRecords(items);
            if (items.length === 0) {{
              setState("empty", "Loaded 0 records.");
            }} else {{
              setState("success", "Loaded " + items.length + " record(s).");
            }}
          }} else {{
            setState("success", "HTTP " + res.status + " — completed.");
          }}
          return data;
        }} catch (err) {{
          output.textContent = String(err);
          setState("error", "Network error: " + String(err));
          return null;
        }}
      }}

      function val(id) {{
        return document.getElementById(id).value.trim();
      }}

      function num(id) {{
        return Number(val(id));
      }}

      function parseHashes(raw) {{
        return raw ? raw.split(",").map((s) => s.trim()).filter(Boolean) : [];
      }}

      document.getElementById("auth-apply-btn").addEventListener("click", () => {{
        sessionAuth.bearerToken = val("bearer-input");
        sessionAuth.apiKey = val("apikey-input");
        setState("success", "Session auth updated in memory.");
      }});

      document.getElementById("auth-clear-btn").addEventListener("click", () => {{
        sessionAuth.bearerToken = "";
        sessionAuth.apiKey = "";
        document.getElementById("bearer-input").value = "";
        document.getElementById("apikey-input").value = "";
        setState("empty", "Session auth cleared.");
      }});

      document.querySelectorAll(".tab-btn").forEach((btn) => {{
        btn.addEventListener("click", () => {{
          activeSlug = btn.dataset.slug;
          document.querySelectorAll(".tab-btn").forEach((b) => {{
            b.setAttribute("aria-selected", String(b === btn));
          }});
          document.querySelectorAll(".feature-panel").forEach((panel) => {{
            panel.classList.toggle("hidden", panel.dataset.slug !== activeSlug);
          }});
          setState("empty", "Switched to " + activeSlug + ".");
        }});
      }});

      document.addEventListener("click", async (ev) => {{
        const btn = ev.target.closest("button[data-action]");
        if (!btn) return;
        const action = btn.dataset.action;
        const slug = btn.dataset.slug || activeSlug;
        const spec = featureBySlug[slug];
        if (!spec) return;

        if (action === "list") {{
          await apiRequest("GET", spec.endpoint);
        }} else if (action === "create") {{
          if (slug === "multi-wan-bonding") {{
            await apiRequest("POST", spec.endpoint, {{
              name: val("f66-name"),
              protocol: val("f66-protocol"),
              reorder_buffer_kb: num("f66-buffer"),
            }});
          }} else if (slug === "delta-sync") {{
            await apiRequest("POST", spec.endpoint, {{
              name: val("f67-name"),
              min_chunk_bytes: num("f67-min"),
              avg_chunk_bytes: num("f67-avg"),
              max_chunk_bytes: num("f67-max"),
            }});
          }} else if (slug === "air-gapped-node") {{
            await apiRequest("POST", spec.endpoint, {{
              name: val("f68-name"),
              compliance_regime: val("f68-regime"),
              k8s_namespace: val("f68-ns"),
            }});
          }} else if (slug === "lan-peer-cache") {{
            await apiRequest("POST", spec.endpoint, {{
              name: val("f69-name"),
              mdns_service_name: val("f69-mdns"),
              subnet_cidr: val("f69-cidr"),
            }});
          }} else if (slug === "bit-rot-guard") {{
            await apiRequest("POST", spec.endpoint, {{
              name: val("f70-name"),
              object_lock_mode: val("f70-lock"),
              scrub_interval_hours: num("f70-interval"),
            }});
          }}
        }} else if (action === "delete") {{
          const prefixMap = {{
            "multi-wan-bonding": "f66",
            "delta-sync": "f67",
            "air-gapped-node": "f68",
            "lan-peer-cache": "f69",
            "bit-rot-guard": "f70",
          }};
          const p = prefixMap[slug];
          const id = encodeURIComponent(val(p + "-target-id"));
          const ver = encodeURIComponent(val(p + "-version"));
          await apiRequest("DELETE", spec.endpoint + "/" + id + "?expected_version=" + ver);
        }} else if (action === "f66-subflows") {{
          const id = encodeURIComponent(val("f66-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/subflows", {{
            interface_name: val("f66-iface"),
            link_type: val("f66-link-type"),
            bandwidth_mbps: num("f66-bw"),
            rtt_ms: num("f66-rtt"),
            loss_pct: num("f66-loss"),
          }});
        }} else if (action === "f66-schedule") {{
          const id = encodeURIComponent(val("f66-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/schedule", {{
            payload_mb: num("f66-payload-mb"),
          }});
        }} else if (action === "f67-index") {{
          const id = encodeURIComponent(val("f67-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/index", {{
            payload_text: val("f67-payload"),
          }});
        }} else if (action === "f67-diff") {{
          const id = encodeURIComponent(val("f67-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/diff", {{
            payload_text: val("f67-payload"),
          }});
        }} else if (action === "f68-bundles") {{
          const id = encodeURIComponent(val("f68-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/bundles", {{
            image_ref: val("f68-image"),
            image_sha256: val("f68-sha"),
            helm_chart_version: val("f68-helm"),
          }});
        }} else if (action === "f68-verify") {{
          const id = encodeURIComponent(val("f68-target-id"));
          let observed = {{}};
          try {{
            observed = JSON.parse(val("f68-observed") || "{{}}");
          }} catch (err) {{
            setState("error", "Invalid observed_digests JSON: " + String(err));
            return;
          }}
          await apiRequest("POST", spec.endpoint + "/" + id + "/verify-drift", {{
            observed_digests: observed,
          }});
        }} else if (action === "f69-peers") {{
          const id = encodeURIComponent(val("f69-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/peers", {{
            peer_hostname: val("f69-host"),
            lan_ip: val("f69-ip"),
            quic_port: num("f69-port"),
            discovery_mode: val("f69-mode"),
            peer_pubkey_sha256: val("f69-pubkey"),
            cached_hashes: parseHashes(val("f69-hashes")),
            link_speed_gbps: num("f69-speed"),
          }});
        }} else if (action === "f69-resolve") {{
          const id = encodeURIComponent(val("f69-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/resolve", {{
            asset_sha256: val("f69-asset-sha"),
            asset_size_bytes: num("f69-asset-size"),
          }});
        }} else if (action === "f70-manifests") {{
          const id = encodeURIComponent(val("f70-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/manifests", {{
            object_key: val("f70-key"),
            payload_text: val("f70-payload"),
            retention_days: num("f70-retention"),
          }});
        }} else if (action === "f70-scrub") {{
          const id = encodeURIComponent(val("f70-target-id"));
          await apiRequest("POST", spec.endpoint + "/" + id + "/scrub", {{
            object_key: val("f70-key"),
            payload_text: val("f70-payload"),
          }});
        }}
      }});
    }})();
  </script>
</body>
</html>
"""
