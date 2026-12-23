-- Phase 0: Centralized Fail-Closed Auth, API Key & Session Tables
CREATE TABLE IF NOT EXISTS svd_auth_api_keys (
    key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    lookup_hash TEXT NOT NULL UNIQUE,
    roles_json TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_auth_api_keys_tenant
    ON svd_auth_api_keys (tenant_id, revoked);

CREATE TABLE IF NOT EXISTS svd_auth_sessions (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    roles_json TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_auth_sessions_tenant
    ON svd_auth_sessions (tenant_id, revoked);
