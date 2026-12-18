"""Web shell security, ReBAC guard, API/MCP key management, DTCG tokens, and WCAG 2.2 AA validation."""

from __future__ import annotations

from apps.web.src.shell.oidc_guard import (
    ApiMcpKeyManager,
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthorizationError,
    CrossTenantAccessError,
    ManagedKeyRecord,
    OidcSsoVerifier,
    SecurityError,
    TokenExpiredError,
    WorkspaceRebacGuard,
    build_dtcg_token_bundle,
    compute_contrast_ratio,
    mint_sso_token,
    validate_dtcg_token_bundle,
    validate_wcag_22_aa,
)

__all__ = [
    "ApiMcpKeyManager",
    "AuthenticatedPrincipal",
    "AuthenticationError",
    "AuthorizationError",
    "CrossTenantAccessError",
    "ManagedKeyRecord",
    "OidcSsoVerifier",
    "SecurityError",
    "TokenExpiredError",
    "WorkspaceRebacGuard",
    "build_dtcg_token_bundle",
    "compute_contrast_ratio",
    "mint_sso_token",
    "validate_dtcg_token_bundle",
    "validate_wcag_22_aa",
]
