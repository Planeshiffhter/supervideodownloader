-- Batch 10 (R13-F06 through R13-F10 — Tracker #1 4-Layer Production Upgrade)
-- Features:
--   R13-F06: Bandwidth Shaping & Proxy Mesh (R28)
--   R13-F07: Automated Post-Download Media Hooks
--   R13-F08: Malware Hash & Quarantine Scanner
--   R13-F09: R22 Authzed ReBAC & Tenant Isolation
--   R13-F10: R38 Unified AI Router & DLP Guardrails

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b10_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b10_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    units REAL NOT NULL DEFAULT 1.0,
    unit_kind TEXT NOT NULL DEFAULT 'ops',
    cost_usd REAL NOT NULL DEFAULT 0.0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_usage_tenant_feature
    ON svd_b10_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b10_cloudevents_outbox (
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

CREATE INDEX IF NOT EXISTS idx_svd_b10_ce_tenant_type
    ON svd_b10_cloudevents_outbox (tenant_id, event_type, created_at);

-- ============================================================================
-- R13-F06: Bandwidth Shaping & Proxy Mesh (R28)
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f06_state_f06 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    policy_name TEXT NOT NULL,
    max_bandwidth_mbps REAL NOT NULL,
    burst_mbps REAL NOT NULL,
    region_allowlist_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f06_tenant
    ON supervideodownloader_core_f06_state_f06 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b10_f06_proxy_routes (
    route_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    proxy_url TEXT NOT NULL,
    region TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    cost_per_gb_usd REAL NOT NULL,
    rrf_score REAL NOT NULL,
    healthy INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY (policy_id) REFERENCES supervideodownloader_core_f06_state_f06(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f06_routes_policy
    ON svd_b10_f06_proxy_routes (tenant_id, policy_id, rrf_score DESC);

-- ============================================================================
-- R13-F07: Automated Post-Download Media Hooks
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f07_state_f07 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    hook_name TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    trigger_events_json TEXT NOT NULL,
    max_retries INTEGER NOT NULL DEFAULT 3,
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f07_tenant
    ON supervideodownloader_core_f07_state_f07 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b10_f07_hook_deliveries (
    delivery_id TEXT PRIMARY KEY,
    hook_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    delivery_key TEXT NOT NULL,
    event_name TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    backoff_ms INTEGER NOT NULL DEFAULT 0,
    signature_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'delivered',
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, hook_id, delivery_key),
    FOREIGN KEY (hook_id) REFERENCES supervideodownloader_core_f07_state_f07(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f07_deliveries_hook
    ON svd_b10_f07_hook_deliveries (tenant_id, hook_id, created_at);

-- ============================================================================
-- R13-F08: Malware Hash & Quarantine Scanner
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f08_state_f08 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    scanner_name TEXT NOT NULL,
    cpu_quota_ms INTEGER NOT NULL DEFAULT 500,
    ram_quota_mb INTEGER NOT NULL DEFAULT 256,
    blocked_hashes_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f08_tenant
    ON supervideodownloader_core_f08_state_f08 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b10_f08_quarantine_records (
    record_id TEXT PRIMARY KEY,
    scanner_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    artifact_name TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    matched_rule TEXT,
    quarantined INTEGER NOT NULL DEFAULT 0,
    receipt_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scanner_id) REFERENCES supervideodownloader_core_f08_state_f08(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f08_records_scanner
    ON svd_b10_f08_quarantine_records (tenant_id, scanner_id, quarantined);

-- ============================================================================
-- R13-F09: R22 Authzed ReBAC & Tenant Isolation
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_reliability_incidents_f09 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    namespace TEXT NOT NULL,
    zed_token INTEGER NOT NULL DEFAULT 1,
    fail_closed INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'healthy',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f09_tenant
    ON supervideodownloader_reliability_incidents_f09 (tenant_id, namespace, status);

CREATE TABLE IF NOT EXISTS svd_b10_f09_rebac_tuples (
    tuple_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    object_ref TEXT NOT NULL,
    relation TEXT NOT NULL,
    subject_ref TEXT NOT NULL,
    zed_token INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, policy_id, object_ref, relation, subject_ref),
    FOREIGN KEY (policy_id) REFERENCES supervideodownloader_reliability_incidents_f09(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f09_tuples_lookup
    ON svd_b10_f09_rebac_tuples (tenant_id, policy_id, object_ref, relation, subject_ref);

-- ============================================================================
-- R13-F10: R38 Unified AI Router & DLP Guardrails
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_ai_routing_traces_f10 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    router_name TEXT NOT NULL,
    candidates_json TEXT NOT NULL,
    dlp_mode TEXT NOT NULL DEFAULT 'redact',
    fallback_model TEXT NOT NULL DEFAULT 'local-qwen3.5-4b',
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f10_tenant
    ON supervideodownloader_ai_routing_traces_f10 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b10_f10_dlp_events (
    trace_id TEXT PRIMARY KEY,
    router_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    pareto_score REAL NOT NULL,
    dlp_findings_json TEXT NOT NULL,
    sanitized_prompt_sha256 TEXT NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0,
    trace_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (router_id) REFERENCES supervideodownloader_ai_routing_traces_f10(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b10_f10_events_router
    ON svd_b10_f10_dlp_events (tenant_id, router_id, created_at);

-- F08: retain verdicts until an explicit audited retention workflow exists.
CREATE UNIQUE INDEX IF NOT EXISTS idx_b10_f08_record_tenant
    ON svd_b10_f08_quarantine_records(record_id, tenant_id);
CREATE TRIGGER IF NOT EXISTS svd_b10_f08_protect_held_record
    BEFORE DELETE ON svd_b10_f08_quarantine_records
    BEGIN SELECT RAISE(ABORT, 'Held scan records require retention workflow'); END;
CREATE TABLE IF NOT EXISTS svd_b10_f08_retained_objects (
    record_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK(size_bytes > 0 AND size_bytes <= 536870912),
    destination_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending', 'stored')),
    updated_at TEXT NOT NULL,
    FOREIGN KEY(record_id, tenant_id)
        REFERENCES svd_b10_f08_quarantine_records(record_id, tenant_id)
);
