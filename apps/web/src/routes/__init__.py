"""HTTP routes and aiohttp application factory for the standalone web application."""

from __future__ import annotations

from apps.web.src.routes.web_app_routes import (
    API_CLIENT_KEY,
    CONTRACT_VERSION,
    KEY_MANAGER_KEY,
    L1_BILLING_TIERS,
    OIDC_VERIFIER_KEY,
    QUEUE_COMMIT_FN_KEY,
    REBAC_GUARD_KEY,
    VITALS_TRACKER_KEY,
    WebVitalsBudgetTracker,
    create_web_app,
)

__all__ = [
    "API_CLIENT_KEY",
    "CONTRACT_VERSION",
    "KEY_MANAGER_KEY",
    "L1_BILLING_TIERS",
    "OIDC_VERIFIER_KEY",
    "QUEUE_COMMIT_FN_KEY",
    "REBAC_GUARD_KEY",
    "VITALS_TRACKER_KEY",
    "WebVitalsBudgetTracker",
    "create_web_app",
]
