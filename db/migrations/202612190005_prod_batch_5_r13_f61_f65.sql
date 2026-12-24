-- Batch 5 (R13-F61 through R13-F65) Production SQLite Migration
-- Normalized multi-tenant schema with WAL mode, cascading deletes,
-- idempotency keys, optimistic locking, immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b5_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b5_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    units REAL NOT NULL DEFAULT 0.0,
    unit_kind TEXT NOT NULL DEFAULT 'ops',
    cost_usd REAL NOT NULL DEFAULT 0.0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_usage_tenant_feature
    ON svd_b5_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b5_cloudevents_outbox (
    event_id TEXT PRIMARY KEY,
    specversion TEXT NOT NULL DEFAULT '1.0',
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    datacontenttype TEXT NOT NULL DEFAULT 'application/json',
    data_json TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_events_tenant_type
    ON svd_b5_cloudevents_outbox (tenant_id, event_type, created_at);

-- R13-F61: MCP Server for Agentic Transfers
CREATE TABLE IF NOT EXISTS svd_b5_mcp_servers (
    server_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    agent_scope TEXT NOT NULL,
    allowed_tools_json TEXT NOT NULL DEFAULT '["fetch_asset","sync_s3","verify_manifest","list_transfers"]',
    byte_quota_bytes INTEGER NOT NULL DEFAULT 1073741824,
    bytes_used INTEGER NOT NULL DEFAULT 0,
    max_dispatch_ms INTEGER NOT NULL DEFAULT 100,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_mcp_servers_tenant
    ON svd_b5_mcp_servers (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b5_mcp_invocations (
    invocation_id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    rpc_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    params_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    requested_bytes INTEGER NOT NULL DEFAULT 0,
    dispatch_ms REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'succeeded',
    created_at TEXT NOT NULL,
    FOREIGN KEY (server_id) REFERENCES svd_b5_mcp_servers(server_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_mcp_invocations_server
    ON svd_b5_mcp_invocations (server_id, created_at);

-- R13-F62: R03 Workflow Trigger & Post-Hooks
CREATE TABLE IF NOT EXISTS svd_b5_workflow_hooks (
    hook_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    trigger_event TEXT NOT NULL,
    target_url TEXT NOT NULL,
    signing_secret_enc TEXT NOT NULL,
    payload_template_json TEXT NOT NULL DEFAULT '{}',
    upstream_hook_ids_json TEXT NOT NULL DEFAULT '[]',
    outbox_retention_hours INTEGER NOT NULL DEFAULT 72,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_workflow_hooks_tenant
    ON svd_b5_workflow_hooks (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b5_hook_deliveries (
    delivery_id TEXT PRIMARY KEY,
    hook_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    delivery_status TEXT NOT NULL DEFAULT 'queued',
    http_status INTEGER,
    last_error TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    FOREIGN KEY (hook_id) REFERENCES svd_b5_workflow_hooks(hook_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_hook_deliveries_hook
    ON svd_b5_hook_deliveries (hook_id, delivery_status, created_at);

-- R13-F63: R22 ReBAC Multi-Tenant Governance
CREATE TABLE IF NOT EXISTS svd_b5_rebac_policies (
    policy_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    oidc_issuer TEXT NOT NULL,
    fail_closed_timeout_ms INTEGER NOT NULL DEFAULT 10,
    compliance_profile TEXT NOT NULL DEFAULT 'SOC2_ISO27001',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_rebac_policies_tenant
    ON svd_b5_rebac_policies (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b5_rebac_tuples (
    tuple_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    relation TEXT NOT NULL,
    object_ref TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (policy_id, subject, relation, object_ref),
    FOREIGN KEY (policy_id) REFERENCES svd_b5_rebac_policies(policy_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_rebac_tuples_policy
    ON svd_b5_rebac_tuples (policy_id, subject, relation);

-- R13-F64: Immutable Transfer Audit Ledger
CREATE TABLE IF NOT EXISTS svd_b5_audit_ledgers (
    ledger_stream_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    retention_years INTEGER NOT NULL DEFAULT 7,
    tsa_authority TEXT NOT NULL DEFAULT 'rfc3161-svd-local-tsa',
    max_clock_skew_ms INTEGER NOT NULL DEFAULT 5000,
    entry_count INTEGER NOT NULL DEFAULT 0,
    head_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_audit_ledgers_tenant
    ON svd_b5_audit_ledgers (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b5_audit_entries (
    entry_id TEXT PRIMARY KEY,
    ledger_stream_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    seq_no INTEGER NOT NULL,
    transfer_ref TEXT NOT NULL,
    sha256_manifest TEXT NOT NULL,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    custody_actor TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    tsa_token TEXT NOT NULL,
    tsa_timestamp TEXT NOT NULL,
    worm_retain_until TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (ledger_stream_id, seq_no),
    FOREIGN KEY (ledger_stream_id) REFERENCES svd_b5_audit_ledgers(ledger_stream_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_audit_entries_stream
    ON svd_b5_audit_entries (ledger_stream_id, seq_no);

-- R13-F65: Browser Extension (Chrome/FF/Edge)
CREATE TABLE IF NOT EXISTS svd_b5_extension_profiles (
    profile_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    browser_kind TEXT NOT NULL,
    manifest_version INTEGER NOT NULL DEFAULT 3,
    allowed_domains_json TEXT NOT NULL DEFAULT '[]',
    allowed_mimes_json TEXT NOT NULL DEFAULT '["video/mp4","video/webm","application/octet-stream","application/x-tar","application/zip","application/pdf"]',
    max_handoff_ms INTEGER NOT NULL DEFAULT 50,
    pairing_token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_extension_profiles_tenant
    ON svd_b5_extension_profiles (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b5_extension_handoffs (
    handoff_id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    source_url TEXT NOT NULL,
    domain TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL DEFAULT 0,
    safe_mime_verdict TEXT NOT NULL,
    native_frame_sha256 TEXT NOT NULL,
    handoff_ms REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'dispatched',
    created_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES svd_b5_extension_profiles(profile_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b5_extension_handoffs_profile
    ON svd_b5_extension_handoffs (profile_id, created_at);
