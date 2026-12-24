"""Unified Master Web Portal for the SuperVideoDownloader Production Platform."""

from __future__ import annotations

from dataclasses import dataclass
from html import escape

MASTER_PORTAL_PATH: str = "/workspace"

__all__ = [
    "BATCH_CONSOLES",
    "MASTER_PORTAL_PATH",
    "BatchConsole",
    "render_master_portal_html",
]


@dataclass(frozen=True, slots=True)
class BatchConsole:
    """Metadata describing a mounted batch console."""

    batch_number: int
    feature_range: str
    path: str
    title: str


BATCH_CONSOLES: tuple[BatchConsole, ...] = (
    BatchConsole(1, "R13-F41..F45", "/workspace/batch-1", "Batch 1"),
    BatchConsole(2, "R13-F46..F50", "/workspace/batch-2", "Batch 2"),
    BatchConsole(3, "R13-F51..F55", "/workspace/batch-3", "Batch 3"),
    BatchConsole(4, "R13-F56..F60", "/workspace/batch-4", "Batch 4"),
    BatchConsole(5, "R13-F61..F65", "/workspace/batch-5", "Batch 5"),
    BatchConsole(6, "R13-F66..F70", "/workspace/batch-6", "Batch 6"),
    BatchConsole(7, "R13-F71..F75", "/workspace/batch-7", "Batch 7"),
    BatchConsole(8, "R13-F76..F80", "/workspace/batch-8", "Batch 8"),
    BatchConsole(9, "R13-F01..F05", "/workspace/batch-9", "Batch 9"),
    BatchConsole(10, "R13-F06..F10", "/workspace/batch-10", "Batch 10"),
    BatchConsole(11, "R13-F11..F15", "/workspace/batch-11", "Batch 11"),
    BatchConsole(12, "R13-F16..F20", "/workspace/batch-12", "Batch 12"),
    BatchConsole(13, "R13-F21..F25", "/workspace/batch-13", "Batch 13"),
    BatchConsole(14, "R13-F26..F30", "/workspace/batch-14", "Batch 14"),
    BatchConsole(15, "R13-F31..F35", "/workspace/batch-15", "Batch 15"),
    BatchConsole(16, "R13-F36..F40", "/workspace/batch-16", "Batch 16"),
)


def _render_batch_cards() -> str:
    """Render HTML anchor cards for all 12 mounted batch consoles."""
    cards: list[str] = []
    for console in BATCH_CONSOLES:
        title = escape(console.title, quote=True)
        feature_range = escape(console.feature_range, quote=True)
        path = escape(console.path, quote=True)
        cards.append(
            f'      <a class="batch-card" href="{path}">\n'
            f'        <div class="batch-card__header">\n'
            f'          <span class="batch-card__title">{title}</span>\n'
            f'          <span class="batch-card__badge">{feature_range}</span>\n'
            f"        </div>\n"
            f'        <div class="batch-card__meta">\n'
            f'          <span class="batch-card__path">{path}</span>\n'
            f'          <span class="batch-card__arrow" aria-hidden="true">&rarr;</span>\n'
            f"        </div>\n"
            f"      </a>"
        )
    return "\n".join(cards)


def render_master_portal_html() -> str:
    """Return a self-contained responsive dark-theme HTML5 control plane page."""
    batch_cards_html = _render_batch_cards()
    total_batches = len(BATCH_CONSOLES)
    total_features = total_batches * 5

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SuperVideoDownloader &mdash; Production Platform Control Plane</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #0b0f17;
      --surface: #121826;
      --surface-hover: #182133;
      --border: #243047;
      --text: #e6edf7;
      --muted: #93a3bc;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.14);
      --ok: #34d399;
      --ok-soft: rgba(52, 211, 153, 0.14);
      --warn: #fbbf24;
      --err: #f87171;
      --err-soft: rgba(248, 113, 113, 0.14);
      --radius: 12px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}

    * {{
      box-sizing: border-box;
    }}

    body {{
      margin: 0;
      min-height: 100vh;
      background: radial-gradient(circle at top right, #132038 0%, var(--bg) 52%);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }}

    .container {{
      max-width: 1180px;
      margin: 0 auto;
      padding: 2rem 1.25rem 3rem;
    }}

    header {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding-bottom: 1.5rem;
      border-bottom: 1px solid var(--border);
      margin-bottom: 1.75rem;
    }}

    .brand h1 {{
      margin: 0;
      font-size: clamp(1.45rem, 2.6vw, 2rem);
      font-weight: 700;
      letter-spacing: -0.02em;
    }}

    .brand p {{
      margin: 0.35rem 0 0;
      color: var(--muted);
      font-size: 0.95rem;
    }}

    .header-actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      align-items: center;
    }}

    .btn {{
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.55rem 0.95rem;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      text-decoration: none;
      font-size: 0.875rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
    }}

    .btn:hover {{
      background: var(--surface-hover);
      border-color: var(--accent);
    }}

    .btn--primary {{
      background: var(--accent-soft);
      border-color: rgba(56, 189, 248, 0.45);
      color: var(--accent);
    }}

    .status-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}

    .status-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1rem 1.1rem;
    }}

    .status-card__label {{
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 0.35rem;
    }}

    .status-card__value {{
      font-family: var(--mono);
      font-size: 1.05rem;
      font-weight: 600;
      color: var(--text);
    }}

    .status-card__detail {{
      margin-top: 0.35rem;
      font-size: 0.8rem;
      color: var(--muted);
      word-break: break-word;
    }}

    .pill {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.78rem;
      font-weight: 600;
    }}

    .pill--ok {{
      background: var(--ok-soft);
      color: var(--ok);
    }}

    .pill--err {{
      background: var(--err-soft);
      color: var(--err);
    }}

    .pill--pending {{
      background: rgba(251, 191, 36, 0.14);
      color: var(--warn);
    }}

    h2 {{
      margin: 0 0 1rem;
      font-size: 1.15rem;
      font-weight: 600;
      color: var(--text);
    }}

    .batch-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}

    .batch-card {{
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 0.9rem;
      padding: 1.1rem;
      border-radius: var(--radius);
      background: var(--surface);
      border: 1px solid var(--border);
      color: inherit;
      text-decoration: none;
      transition: transform 0.12s ease, background 0.15s ease, border-color 0.15s ease;
    }}

    .batch-card:hover {{
      transform: translateY(-2px);
      background: var(--surface-hover);
      border-color: var(--accent);
    }}

    .batch-card__header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
    }}

    .batch-card__title {{
      font-size: 1rem;
      font-weight: 600;
    }}

    .batch-card__badge {{
      padding: 0.2rem 0.5rem;
      border-radius: 6px;
      background: var(--accent-soft);
      color: var(--accent);
      font-family: var(--mono);
      font-size: 0.78rem;
      white-space: nowrap;
    }}

    .batch-card__meta {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 0.8rem;
      color: var(--muted);
    }}

    .metrics-panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1rem 1.1rem;
    }}

    .metrics-panel__header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 0.6rem;
    }}

    .metrics-panel pre {{
      margin: 0;
      max-height: 240px;
      overflow: auto;
      padding: 0.85rem;
      border-radius: 8px;
      background: #080c12;
      border: 1px solid var(--border);
      color: #cbd5e1;
      font-family: var(--mono);
      font-size: 0.78rem;
      line-height: 1.45;
      white-space: pre-wrap;
    }}

    footer {{
      margin-top: 2rem;
      padding-top: 1.25rem;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.75rem;
      font-size: 0.82rem;
      color: var(--muted);
    }}

    footer a {{
      color: var(--accent);
      text-decoration: none;
    }}

    footer a:hover {{
      text-decoration: underline;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <h1>SuperVideoDownloader Production Platform</h1>
        <p>Unified Master Control Plane &middot; {total_batches} Mounted Batch Consoles &middot; {total_features} Features Total</p>
      </div>
      <div class="header-actions">
        <a class="btn btn--primary" href="/openapi.json">OpenAPI 3.1.0 Spec</a>
        <button class="btn" id="refresh-status" type="button">Refresh Telemetry</button>
      </div>
    </header>

    <section class="status-grid" aria-label="Live service health">
      <div class="status-card">
        <div class="status-card__label">Liveness (/healthz)</div>
        <div class="status-card__value" id="healthz-status"><span class="pill pill--pending">CHECKING</span></div>
        <div class="status-card__detail" id="healthz-detail">Awaiting probe response&hellip;</div>
      </div>
      <div class="status-card">
        <div class="status-card__label">Readiness (/readyz)</div>
        <div class="status-card__value" id="readyz-status"><span class="pill pill--pending">CHECKING</span></div>
        <div class="status-card__detail" id="readyz-detail">Awaiting probe response&hellip;</div>
      </div>
      <div class="status-card">
        <div class="status-card__label">Metrics (/metrics)</div>
        <div class="status-card__value" id="metrics-status"><span class="pill pill--pending">CHECKING</span></div>
        <div class="status-card__detail" id="metrics-detail">Awaiting scrape&hellip;</div>
      </div>
      <div class="status-card">
        <div class="status-card__label">Mounted Scope</div>
        <div class="status-card__value">{total_batches} Batches / {total_features} Features</div>
        <div class="status-card__detail">R13-F41..F80 &amp; R13-F01..F20</div>
      </div>
    </section>

    <section aria-label="Mounted batch consoles">
      <h2>Mounted Batch Consoles</h2>
      <div class="batch-grid">
{batch_cards_html}
      </div>
    </section>

    <section class="metrics-panel" aria-label="Live metrics snapshot">
      <div class="metrics-panel__header">
        <h2 style="margin: 0;">Live Metrics Snapshot</h2>
        <span class="status-card__label" style="margin: 0;" id="last-updated">Never updated</span>
      </div>
      <pre id="metrics-preview">Loading /metrics&hellip;</pre>
    </section>

    <footer>
      <span>Unified Control Plane &middot; {escape(MASTER_PORTAL_PATH, quote=True)}</span>
      <span><a href="/healthz">/healthz</a> &middot; <a href="/readyz">/readyz</a> &middot; <a href="/metrics">/metrics</a> &middot; <a href="/openapi.json">/openapi.json</a></span>
    </footer>
  </div>

  <script>
    (function () {{
      "use strict";

      function setPill(el, ok, label) {{
        el.innerHTML = "";
        const span = document.createElement("span");
        span.className = "pill " + (ok ? "pill--ok" : "pill--err");
        span.textContent = label;
        el.appendChild(span);
      }}

      async function probeEndpoint(url, statusEl, detailEl) {{
        try {{
          const res = await fetch(url, {{ credentials: "same-origin" }});
          const text = await res.text();
          setPill(statusEl, res.ok, res.ok ? "HTTP " + res.status : "FAIL " + res.status);
          detailEl.textContent = text ? text.slice(0, 140) : (res.ok ? "OK" : "Unavailable");
          return {{ ok: res.ok, text: text }};
        }} catch (err) {{
          setPill(statusEl, false, "ERROR");
          detailEl.textContent = err instanceof Error ? err.message : "Network error";
          return {{ ok: false, text: "" }};
        }}
      }}

      async function refreshAll() {{
        const healthzStatus = document.getElementById("healthz-status");
        const healthzDetail = document.getElementById("healthz-detail");
        const readyzStatus = document.getElementById("readyz-status");
        const readyzDetail = document.getElementById("readyz-detail");
        const metricsStatus = document.getElementById("metrics-status");
        const metricsDetail = document.getElementById("metrics-detail");
        const metricsPreview = document.getElementById("metrics-preview");
        const lastUpdated = document.getElementById("last-updated");

        const results = await Promise.all([
          probeEndpoint("/healthz", healthzStatus, healthzDetail),
          probeEndpoint("/readyz", readyzStatus, readyzDetail),
          probeEndpoint("/metrics", metricsStatus, metricsDetail)
        ]);

        const metricsResult = results[2];
        if (metricsResult.ok && metricsResult.text) {{
          const lines = metricsResult.text.split("\\n");
          metricsPreview.textContent = lines.slice(0, 40).join("\\n");
          metricsDetail.textContent = lines.length + " lines scraped";
        }} else {{
          metricsPreview.textContent = metricsResult.text || "Unable to load /metrics";
        }}

        lastUpdated.textContent = "Updated " + new Date().toLocaleTimeString();
      }}

      const btn = document.getElementById("refresh-status");
      if (btn) {{
        btn.addEventListener("click", refreshAll);
      }}
      refreshAll();
    }})();
  </script>
</body>
</html>
"""
