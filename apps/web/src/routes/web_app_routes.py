"""Standalone L1 SaaS aiohttp web application routes for Ghost Downloader 3 (R13-F38)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from aiohttp import web

from apps.web.src.api.typed_client import (
    ProbeFn,
    RemoteCommitFn,
    TypedWebApiClient,
    WorkspaceSessionStore,
)
from apps.web.src.shell.oidc_guard import (
    ApiMcpKeyManager,
    AuthenticatedPrincipal,
    OidcSsoVerifier,
    SecurityError,
    WorkspaceRebacGuard,
    build_dtcg_token_bundle,
    validate_wcag_22_aa,
)

CONTRACT_VERSION = "contracts.ui.webshell.npm.v1"
ALLOWED_DOWNLOAD_SCHEMES: frozenset[str] = frozenset({"http", "https", "magnet"})

L1_BILLING_TIERS: tuple[dict[str, Any], ...] = (
    {
        "tier_id": "free_local_desktop",
        "name": "Free Local Desktop",
        "monthly_usd": 0,
        "display_price": "$0/mo",
        "highlights": [
            "Unlimited local Ghost Downloader 3 queue management",
            "Standalone web shell with zero P8 dependency",
            "W3C DTCG dark/light themes & Cmd/Ctrl+K palette",
        ],
    },
    {
        "tier_id": "pro_cloud_relay",
        "name": "Pro Cloud Relay",
        "monthly_usd": 12,
        "display_price": "$12/mo",
        "highlights": [
            "Remote cloud relay queue workers (R22/R08)",
            "RSS/podcast/channel auto-grabber feeds (R38)",
            "R2/S3 automated storage mirror rules (R20)",
        ],
    },
    {
        "tier_id": "team_archive_api",
        "name": "Team Archive API",
        "monthly_usd": 49,
        "display_price": "$49/mo",
        "highlights": [
            "Multi-seat workspace ReBAC & tenant isolation",
            "Scoped JSON-RPC 2.0 & MCP token console",
            "Shared team archive mirrors & retention policies",
        ],
    },
    {
        "tier_id": "enterprise_bulk_ingest",
        "name": "Enterprise Bulk Ingest",
        "monthly_usd": 299,
        "display_price": "$299/mo",
        "highlights": [
            "OIDC/SAML/Passkey SSO with enforced attestation",
            "Dedicated bulk ingest throughput & SLA support",
            "Audit trails & custom compliance controls",
        ],
    },
)

ONBOARDING_STEPS: tuple[dict[str, Any], ...] = (
    {
        "id": "verify_sso",
        "title": "Confirm OIDC, SAML, or Passkey workspace sign-in",
        "route": "/settings",
        "estimated_seconds": 20,
    },
    {
        "id": "enqueue_first_download",
        "title": "Enqueue your first media download in the Queue",
        "route": "/queue",
        "estimated_seconds": 30,
    },
    {
        "id": "connect_feed_or_mirror",
        "title": "Enable an RSS/podcast auto-grabber or R2/S3 mirror rule",
        "route": "/feeds",
        "estimated_seconds": 35,
    },
    {
        "id": "issue_rpc_token",
        "title": "Generate a scoped API or MCP key for remote automation",
        "route": "/rpc",
        "estimated_seconds": 25,
    },
)

COMMAND_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "nav.queue",
        "title": "Open Download Queue & Speed Graphs",
        "route": "/queue",
        "category": "navigation",
        "shortcut": "G Q",
        "keywords": ["queue", "downloads", "speed", "graph", "enqueue", "active"],
        "resource_type": "queue",
        "action": "read",
    },
    {
        "id": "action.queue.enqueue",
        "title": "Enqueue New Download URL",
        "route": "/queue",
        "category": "action",
        "shortcut": "N",
        "keywords": ["new", "add", "download", "url", "magnet", "enqueue"],
        "resource_type": "queue",
        "action": "write",
    },
    {
        "id": "nav.feeds",
        "title": "Open RSS, Podcast & Channel Auto-Grabbers",
        "route": "/feeds",
        "category": "navigation",
        "shortcut": "G F",
        "keywords": ["feeds", "rss", "podcast", "channel", "auto-grabber", "subscribe"],
        "resource_type": "feeds",
        "action": "read",
    },
    {
        "id": "nav.storage",
        "title": "Open R2/S3 Storage Mirror Rules",
        "route": "/storage",
        "category": "navigation",
        "shortcut": "G S",
        "keywords": ["storage", "r2", "s3", "mirror", "bucket", "archive"],
        "resource_type": "storage",
        "action": "read",
    },
    {
        "id": "nav.rpc",
        "title": "Open API & MCP Token Console",
        "route": "/rpc",
        "category": "navigation",
        "shortcut": "G R",
        "keywords": ["rpc", "api", "mcp", "token", "key", "rotate"],
        "resource_type": "rpc",
        "action": "read",
    },
    {
        "id": "action.rpc.issue",
        "title": "Issue New API or MCP Key",
        "route": "/rpc",
        "category": "action",
        "shortcut": "Shift+K",
        "keywords": ["create", "issue", "api", "mcp", "secret", "token"],
        "resource_type": "rpc",
        "action": "write",
    },
    {
        "id": "nav.settings",
        "title": "Open Workspace, Tenant Switcher, ReBAC & Billing",
        "route": "/settings",
        "category": "navigation",
        "shortcut": "G ,",
        "keywords": ["settings", "workspace", "tenant", "rbac", "rebac", "billing", "plan"],
        "resource_type": "settings",
        "action": "read",
    },
)


@dataclass(slots=True)
class WebVitalsBudgetTracker:
    """Tracks and validates Core Web Vitals budgets (LCP < 1.2s, CLS < 0.05, INP < 100ms)."""

    lcp_budget_ms: float = 1200.0
    cls_budget: float = 0.05
    inp_budget_ms: float = 100.0
    latest_lcp_ms: float = 840.0
    latest_cls: float = 0.012
    latest_inp_ms: float = 42.0
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.updated_at:
            self.updated_at = datetime.now(UTC).isoformat()

    def record(self, *, lcp_ms: float, cls: float, inp_ms: float) -> dict[str, Any]:
        if lcp_ms < 0 or cls < 0 or inp_ms < 0:
            raise ValueError("Web Vitals metrics must be non-negative")
        self.latest_lcp_ms = round(float(lcp_ms), 2)
        self.latest_cls = round(float(cls), 4)
        self.latest_inp_ms = round(float(inp_ms), 2)
        self.updated_at = datetime.now(UTC).isoformat()
        return self.report()

    def report(self) -> dict[str, Any]:
        violations: list[dict[str, Any]] = []
        if self.latest_lcp_ms >= self.lcp_budget_ms:
            violations.append(
                {
                    "metric": "LCP",
                    "observed": self.latest_lcp_ms,
                    "budget": self.lcp_budget_ms,
                    "unit": "ms",
                }
            )
        if self.latest_cls >= self.cls_budget:
            violations.append(
                {
                    "metric": "CLS",
                    "observed": self.latest_cls,
                    "budget": self.cls_budget,
                    "unit": "score",
                }
            )
        if self.latest_inp_ms >= self.inp_budget_ms:
            violations.append(
                {
                    "metric": "INP",
                    "observed": self.latest_inp_ms,
                    "budget": self.inp_budget_ms,
                    "unit": "ms",
                }
            )
        return {
            "budgets": {
                "lcp_ms_lt": self.lcp_budget_ms,
                "cls_lt": self.cls_budget,
                "inp_ms_lt": self.inp_budget_ms,
            },
            "metrics": {
                "lcp_ms": self.latest_lcp_ms,
                "cls": self.latest_cls,
                "inp_ms": self.latest_inp_ms,
            },
            "within_budget": len(violations) == 0,
            "violations": violations,
            "updated_at": self.updated_at,
        }


OIDC_VERIFIER_KEY: web.AppKey[OidcSsoVerifier] = web.AppKey("oidc_verifier", OidcSsoVerifier)
REBAC_GUARD_KEY: web.AppKey[WorkspaceRebacGuard] = web.AppKey("rebac_guard", WorkspaceRebacGuard)
KEY_MANAGER_KEY: web.AppKey[ApiMcpKeyManager] = web.AppKey("key_manager", ApiMcpKeyManager)
API_CLIENT_KEY: web.AppKey[TypedWebApiClient] = web.AppKey("api_client", TypedWebApiClient)
VITALS_TRACKER_KEY: web.AppKey[WebVitalsBudgetTracker] = web.AppKey("vitals_tracker", WebVitalsBudgetTracker)
QUEUE_COMMIT_FN_KEY: web.AppKey[RemoteCommitFn | None] = web.AppKey("queue_commit_fn", object)  # type: ignore[arg-type]


def _json_error(status: int, code: str, message: str, *, extra: dict[str, Any] | None = None) -> web.Response:
    body: dict[str, Any] = {"error": {"code": code, "message": message}}
    if extra is not None:
        body.update(extra)
    return web.json_response(body, status=status)


def _extract_target_tenant(request: web.Request) -> str | None:
    header_tenant = request.headers.get("X-Tenant-Id")
    if header_tenant is not None and header_tenant.strip():
        return header_tenant.strip()
    query_tenant = request.query.get("tenant_id")
    if query_tenant is not None and query_tenant.strip():
        return query_tenant.strip()
    return None


def _authenticate_and_authorize(
    request: web.Request,
    *,
    resource_type: str,
    action: str,
    resource_id: str | None = None,
    require_passkey: bool = False,
) -> AuthenticatedPrincipal:
    verifier = request.app[OIDC_VERIFIER_KEY]
    guard = request.app[REBAC_GUARD_KEY]
    auth_header = request.headers.get("Authorization", "")
    principal = verifier.verify_token(auth_header)
    target_tenant = _extract_target_tenant(request)
    guard.enforce(
        principal,
        resource_type=resource_type,
        action=action,
        target_tenant_id=target_tenant,
        resource_id=resource_id,
        require_passkey=require_passkey,
    )
    return principal


def _fuzzy_score(query: str, text: str, keywords: list[str]) -> float:
    q = query.strip().lower()
    if not q:
        return 1.0
    haystack = text.lower()
    if q in haystack:
        return 100.0 - haystack.index(q) * 0.5
    for kw in keywords:
        if q == kw.lower():
            return 95.0
        if kw.lower().startswith(q):
            return 85.0
        if q in kw.lower():
            return 70.0

    # Ordered subsequence match
    combined = f"{haystack} {' '.join(k.lower() for k in keywords)}"
    pos = 0
    matched = 0
    for ch in q:
        idx = combined.find(ch, pos)
        if idx == -1:
            return 0.0
        pos = idx + 1
        matched += 1
    return round(40.0 * (matched / max(len(q), 1)), 2)


def _build_onboarding_checklist(completed_ids: list[str]) -> dict[str, Any]:
    completed_set = set(completed_ids)
    steps = [
        {
            "id": step["id"],
            "title": step["title"],
            "route": step["route"],
            "estimated_seconds": step["estimated_seconds"],
            "completed": step["id"] in completed_set,
        }
        for step in ONBOARDING_STEPS
    ]
    total_estimated = sum(int(step["estimated_seconds"]) for step in steps)
    completed_count = sum(1 for step in steps if step["completed"])
    return {
        "target_seconds": 120,
        "total_estimated_seconds": total_estimated,
        "completed_count": completed_count,
        "total_steps": len(steps),
        "steps": steps,
    }


async def handle_session_bootstrap(request: web.Request) -> web.Response:
    """GET /api/v2/session/bootstrap - Hydrate standalone session, flags, DTCG tokens, WCAG, banners, billing."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="session", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    client = request.app[API_CLIENT_KEY]
    session = client.session_store.get_session(tenant_id=principal.tenant_id, user_id=principal.user_id)
    if session is None:
        session = client.session_store.upsert_session(tenant_id=principal.tenant_id, user_id=principal.user_id)

    theme_raw = session.prefs.get("theme", "dark")
    theme: Literal["dark", "light"] = "light" if theme_raw == "light" else "dark"

    banners, eval_ms = await client.evaluate_degraded_banners()
    feature_flags, flags_source = client.get_feature_flags(principal.tenant_id)
    dtcg_bundle = build_dtcg_token_bundle(theme=theme)
    wcag_report = validate_wcag_22_aa(dtcg_bundle)
    completed_steps = session.prefs.get("completed_onboarding_steps", [])
    if not isinstance(completed_steps, list):
        completed_steps = []
    onboarding = _build_onboarding_checklist([str(s) for s in completed_steps])

    return web.json_response(
        {
            "contract_version": CONTRACT_VERSION,
            "ownership": {
                "adapter": "THIN-ADAPTER",
                "repo": "R13",
                "feature": "R13-F38",
                "tokens_owner": "OWN-13",
                "p8_dependency": False,
                "standalone_mode": True,
            },
            "session": session.to_dict(),
            "principal": principal.to_dict(),
            "feature_flags": {
                "source": flags_source,
                "flags": feature_flags,
            },
            "design_tokens": dtcg_bundle,
            "accessibility": wcag_report,
            "degraded_banners": banners,
            "banner_evaluation_ms": eval_ms,
            "onboarding": onboarding,
            "billing_tiers": list(L1_BILLING_TIERS),
        }
    )


async def handle_get_queue(request: web.Request) -> web.Response:
    """GET /queue - Remote download manager and speed graphs."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="queue", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    client = request.app[API_CLIENT_KEY]
    banners, eval_ms = await client.evaluate_degraded_banners()
    queue_data = client.list_queue(principal.tenant_id)
    queue_data["degraded_banners"] = banners
    queue_data["banner_evaluation_ms"] = eval_ms
    queue_data["standalone_mode"] = True
    return web.json_response(queue_data)


async def handle_post_queue(request: web.Request) -> web.Response:
    """POST /queue - Optimistic enqueue with deterministic rollback on failure."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="queue", action="write")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return _json_error(400, "INVALID_JSON", "Request body must be valid JSON")

    if not isinstance(payload, dict):
        return _json_error(400, "INVALID_PAYLOAD", "Request body must be a JSON object")

    body_tenant = payload.get("tenant_id")
    if isinstance(body_tenant, str) and body_tenant.strip() and body_tenant.strip() != principal.tenant_id:
        return _json_error(
            403,
            "CROSS_TENANT_IDOR_DENIED",
            f"Cross-tenant access denied for tenant {body_tenant!r}",
        )

    url = payload.get("url")
    filename = payload.get("filename")
    if not isinstance(url, str) or not url.strip():
        return _json_error(400, "INVALID_URL", "url is required")
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in ALLOWED_DOWNLOAD_SCHEMES:
        return _json_error(400, "UNSUPPORTED_SCHEME", "URL scheme must be http, https, or magnet")

    resolved_filename = (
        filename.strip()
        if isinstance(filename, str) and filename.strip()
        else (Path(parsed.path).name or "download.bin")
    )
    priority = str(payload.get("priority", "normal")).lower()
    if priority not in {"low", "normal", "high"}:
        return _json_error(400, "INVALID_PRIORITY", "priority must be low, normal, or high")

    target_mirror_raw = payload.get("target_mirror")
    target_mirror = target_mirror_raw.strip() if isinstance(target_mirror_raw, str) and target_mirror_raw.strip() else None

    client = request.app[API_CLIENT_KEY]
    commit_fn = request.app[QUEUE_COMMIT_FN_KEY]

    result = await client.enqueue_download(
        tenant_id=principal.tenant_id,
        url=url.strip(),
        filename=resolved_filename,
        priority=priority,
        target_mirror=target_mirror,
        remote_commit=commit_fn,
    )
    if not result.ok:
        return _json_error(
            409,
            "OPTIMISTIC_MUTATION_ROLLED_BACK",
            result.error if result.error is not None else "Remote commit failed",
            extra={"mutation": result.to_dict()},
        )
    return web.json_response({"mutation": result.to_dict()}, status=201)


async def handle_get_feeds(request: web.Request) -> web.Response:
    """GET /feeds - RSS/podcast/channel auto-grabbers."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="feeds", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    client = request.app[API_CLIENT_KEY]
    banners, eval_ms = await client.evaluate_degraded_banners()
    feeds_data = client.list_feeds(principal.tenant_id)
    feeds_data["degraded_banners"] = banners
    feeds_data["banner_evaluation_ms"] = eval_ms
    return web.json_response(feeds_data)


async def handle_get_storage(request: web.Request) -> web.Response:
    """GET /storage - R2/S3 mirror rules."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="storage", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    client = request.app[API_CLIENT_KEY]
    banners, eval_ms = await client.evaluate_degraded_banners()
    storage_data = client.list_storage_rules(principal.tenant_id)
    storage_data["degraded_banners"] = banners
    storage_data["banner_evaluation_ms"] = eval_ms
    return web.json_response(storage_data)


async def handle_get_rpc(request: web.Request) -> web.Response:
    """GET /rpc - API and MCP token management console."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="rpc", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    key_manager = request.app[KEY_MANAGER_KEY]
    return web.json_response(
        {
            "tenant_id": principal.tenant_id,
            "rpc_protocols": ["json-rpc-2.0", "mcp-2025"],
            "mcp_endpoint": f"/rpc/mcp/{principal.tenant_id}",
            "keys": key_manager.list_keys(principal.tenant_id),
        }
    )


async def handle_post_rpc(request: web.Request) -> web.Response:
    """POST /rpc - Issue, rotate, or revoke API/MCP tokens."""
    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return _json_error(400, "INVALID_JSON", "Request body must be valid JSON")

    if not isinstance(payload, dict):
        return _json_error(400, "INVALID_PAYLOAD", "Request body must be a JSON object")

    operation = str(payload.get("operation", "issue")).lower()
    action_map = {"issue": "write", "rotate": "rotate_key", "revoke": "delete"}
    required_action = action_map.get(operation)
    if required_action is None:
        return _json_error(400, "INVALID_OPERATION", "operation must be issue, rotate, or revoke")

    try:
        principal = _authenticate_and_authorize(request, resource_type="rpc", action=required_action)
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    key_manager = request.app[KEY_MANAGER_KEY]
    try:
        if operation == "issue":
            key_type = str(payload.get("key_type", "api")).lower()
            label = str(payload.get("label", ""))
            scopes = payload.get("scopes", [])
            if not isinstance(scopes, list):
                return _json_error(400, "INVALID_SCOPES", "scopes must be a list of strings")
            record, plaintext = key_manager.issue_key(
                tenant_id=principal.tenant_id,
                user_id=principal.user_id,
                key_type=key_type,  # type: ignore[arg-type]
                label=label,
                scopes=scopes,
            )
            return web.json_response({"key": record.to_public_dict(), "secret": plaintext}, status=201)

        key_id = str(payload.get("key_id", "")).strip()
        if not key_id:
            return _json_error(400, "MISSING_KEY_ID", "key_id is required")

        if operation == "rotate":
            record, plaintext = key_manager.rotate_key(
                tenant_id=principal.tenant_id,
                key_id=key_id,
                actor_user_id=principal.user_id,
            )
            return web.json_response({"key": record.to_public_dict(), "secret": plaintext}, status=200)

        revoked = key_manager.revoke_key(tenant_id=principal.tenant_id, key_id=key_id)
        return web.json_response({"key": revoked.to_public_dict()}, status=200)
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))
    except ValueError as exc:
        return _json_error(400, "VALIDATION_ERROR", str(exc))


async def handle_get_settings(request: web.Request) -> web.Response:
    """GET /settings - Workspace/tenant switcher, RBAC/ReBAC matrix, and L1 billing console."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="settings", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    client = request.app[API_CLIENT_KEY]
    guard = request.app[REBAC_GUARD_KEY]
    session = client.session_store.get_session(tenant_id=principal.tenant_id, user_id=principal.user_id)
    if session is None:
        session = client.session_store.upsert_session(tenant_id=principal.tenant_id, user_id=principal.user_id)

    active_tier = str(session.prefs.get("billing_tier", "free_local_desktop"))
    return web.json_response(
        {
            "tenant_id": principal.tenant_id,
            "workspace_switcher": {
                "active_tenant_id": principal.tenant_id,
                "available_tenants": list(
                    principal.allowed_tenants if len(principal.allowed_tenants) > 0 else (principal.tenant_id,)
                ),
            },
            "rebac": {
                "guard_policy": "SES-1 fail-closed",
                "roles": list(principal.roles),
                "effective_permissions": guard.describe_principal_permissions(principal),
            },
            "billing": {
                "active_tier_id": active_tier,
                "tiers": list(L1_BILLING_TIERS),
            },
            "session": session.to_dict(),
        }
    )


async def handle_patch_settings(request: web.Request) -> web.Response:
    """PATCH /settings - Persist workspace preferences to supervideodownloader_web_workspace_sessions_f38."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="settings", action="write")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return _json_error(400, "INVALID_JSON", "Request body must be valid JSON")

    if not isinstance(payload, dict):
        return _json_error(400, "INVALID_PAYLOAD", "Request body must be a JSON object")

    allowed_pref_keys = {
        "theme",
        "speed_unit",
        "default_concurrency",
        "compact_queue_rows",
        "completed_onboarding_steps",
        "billing_tier",
    }
    patch = {k: v for k, v in payload.items() if k in allowed_pref_keys}
    if "theme" in patch and patch["theme"] not in {"dark", "light"}:
        return _json_error(400, "INVALID_THEME", "theme must be 'dark' or 'light'")
    if "billing_tier" in patch:
        valid_tiers = {tier["tier_id"] for tier in L1_BILLING_TIERS}
        if patch["billing_tier"] not in valid_tiers:
            return _json_error(400, "INVALID_BILLING_TIER", "Unrecognized billing_tier")

    client = request.app[API_CLIENT_KEY]
    updated = client.session_store.update_prefs(
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        patch=patch,
    )
    return web.json_response({"session": updated.to_dict()})


async def handle_command_palette(request: web.Request) -> web.Response:
    """GET /api/v2/command-palette - Cmd/Ctrl+K fuzzy command search filtered by ReBAC."""
    try:
        principal = _authenticate_and_authorize(request, resource_type="command_palette", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    guard = request.app[REBAC_GUARD_KEY]
    query = request.query.get("q", "")

    scored: list[tuple[float, dict[str, Any]]] = []
    for cmd in COMMAND_CATALOG:
        if not guard.check_access(
            principal,
            resource_type=str(cmd["resource_type"]),
            action=str(cmd["action"]),
        ):
            continue
        score = _fuzzy_score(query, str(cmd["title"]), list(cmd["keywords"]))
        if score > 0.0:
            scored.append(
                (
                    score,
                    {
                        "id": cmd["id"],
                        "title": cmd["title"],
                        "route": cmd["route"],
                        "category": cmd["category"],
                        "shortcut": cmd["shortcut"],
                        "score": score,
                    },
                )
            )

    scored.sort(key=lambda pair: (-pair[0], str(pair[1]["id"])))
    return web.json_response(
        {
            "contract_version": CONTRACT_VERSION,
            "query": query,
            "hotkey": "Cmd/Ctrl+K",
            "total": len(scored),
            "results": [entry for _, entry in scored],
        }
    )


async def handle_get_web_vitals(request: web.Request) -> web.Response:
    """GET /api/v2/web-vitals - Report Core Web Vitals budget compliance (LCP < 1.2s, CLS < 0.05, INP < 100ms)."""
    try:
        _authenticate_and_authorize(request, resource_type="web_vitals", action="read")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    tracker = request.app[VITALS_TRACKER_KEY]
    return web.json_response(tracker.report())


async def handle_post_web_vitals(request: web.Request) -> web.Response:
    """POST /api/v2/web-vitals - Record Core Web Vitals sample and evaluate budget."""
    try:
        _authenticate_and_authorize(request, resource_type="web_vitals", action="write")
    except SecurityError as exc:
        return _json_error(exc.status_code, exc.error_code, str(exc))

    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return _json_error(400, "INVALID_JSON", "Request body must be valid JSON")

    if not isinstance(payload, dict):
        return _json_error(400, "INVALID_PAYLOAD", "Request body must be a JSON object")

    try:
        lcp_ms = float(payload["lcp_ms"])
        cls = float(payload["cls"])
        inp_ms = float(payload["inp_ms"])
    except (KeyError, TypeError, ValueError):
        return _json_error(400, "INVALID_METRICS", "Numeric lcp_ms, cls, and inp_ms fields are required")

    tracker = request.app[VITALS_TRACKER_KEY]
    try:
        report = tracker.record(lcp_ms=lcp_ms, cls=cls, inp_ms=inp_ms)
    except ValueError as exc:
        return _json_error(400, "INVALID_METRICS", str(exc))

    status = 200 if report["within_budget"] else 422
    return web.json_response(report, status=status)


def create_web_app(
    *,
    signing_secret: str = "supervideodownloader-f38-signing-key",
    allowed_issuers: set[str] | frozenset[str] | None = None,
    expected_audience: str = "supervideodownloader-web",
    db_path: str | Path = ":memory:",
    session_store: WorkspaceSessionStore | None = None,
    sibling_probe: ProbeFn | None = None,
    queue_remote_commit: RemoteCommitFn | None = None,
) -> web.Application:
    """Build the standalone R13-F38 aiohttp web application with zero P8 dependency."""
    app = web.Application()

    verifier = OidcSsoVerifier(
        signing_secret=signing_secret,
        allowed_issuers=allowed_issuers,
        expected_audience=expected_audience,
    )
    rebac_guard = WorkspaceRebacGuard()
    key_manager = ApiMcpKeyManager()
    api_client = TypedWebApiClient(
        session_store=session_store,
        db_path=db_path,
        sibling_probe=sibling_probe,
    )
    vitals_tracker = WebVitalsBudgetTracker()

    app[OIDC_VERIFIER_KEY] = verifier
    app[REBAC_GUARD_KEY] = rebac_guard
    app[KEY_MANAGER_KEY] = key_manager
    app[API_CLIENT_KEY] = api_client
    app[VITALS_TRACKER_KEY] = vitals_tracker
    app[QUEUE_COMMIT_FN_KEY] = queue_remote_commit

    app.router.add_get("/api/v2/session/bootstrap", handle_session_bootstrap)
    app.router.add_get("/api/v2/command-palette", handle_command_palette)
    app.router.add_get("/api/v2/web-vitals", handle_get_web_vitals)
    app.router.add_post("/api/v2/web-vitals", handle_post_web_vitals)
    app.router.add_get("/queue", handle_get_queue)
    app.router.add_post("/queue", handle_post_queue)
    app.router.add_get("/feeds", handle_get_feeds)
    app.router.add_get("/storage", handle_get_storage)
    app.router.add_get("/rpc", handle_get_rpc)
    app.router.add_post("/rpc", handle_post_rpc)
    app.router.add_get("/settings", handle_get_settings)
    app.router.add_patch("/settings", handle_patch_settings)

    async def _on_cleanup(application: web.Application) -> None:
        application[API_CLIENT_KEY].close()

    app.on_cleanup.append(_on_cleanup)
    return app
