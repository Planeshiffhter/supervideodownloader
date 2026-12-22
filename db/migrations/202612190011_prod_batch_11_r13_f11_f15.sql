-- Production Batch 11 (R13-F11 through R13-F15, Tracker #1)
-- Normalized SQLite WAL schema with strict tenant isolation, optimistic locking,
-- cascading deletes, idempotency deduplication, immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- Shared Batch 11 Idempotency Deduplication Table
CREATE TABLE IF NOT EXISTS svd_b11_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

-- Shared Batch 11 Immutable Usage Ledger
CREATE TABLE IF NOT EXISTS svd_b11_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    operation TEXT NOT NULL,
    units REAL NOT NULL CHECK (units >= 0),
    cost_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (cost_micro_usd >= 0),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b11_usage_tenant_feat
    ON svd_b11_usage_ledger (tenant_id, feature_code, created_at DESC);

-- Shared Batch 11 CloudEvents 1.0 Outbox
CREATE TABLE IF NOT EXISTS svd_b11_cloudevents_outbox (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    specversion TEXT NOT NULL DEFAULT '1.0',
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    event_time TEXT NOT NULL,
    datacontenttype TEXT NOT NULL DEFAULT 'application/json',
    data_json TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b11_events_tenant_type
    ON svd_b11_cloudevents_outbox (tenant_id, event_type, created_at DESC);

-- ============================================================================
-- R13-F11: R07 Telemetry, Error & Usage Metering Hook
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_telemetry_slo_windows_f11 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    service_name TEXT NOT NULL,
    slo_target_pct REAL NOT NULL CHECK (slo_target_pct > 0.0 AND slo_target_pct <= 100.0),
    latency_budget_ms INTEGER NOT NULL CHECK (latency_budget_ms > 0),
    head_sample_rate REAL NOT NULL CHECK (head_sample_rate >= 0.0 AND head_sample_rate <= 1.0),
    cost_anomaly_threshold_usd REAL NOT NULL DEFAULT 5.0 CHECK (cost_anomaly_threshold_usd >= 0.0),
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b11_f11_tenant_service
    ON supervideodownloader_telemetry_slo_windows_f11 (tenant_id, service_name);

CREATE TABLE IF NOT EXISTS svd_b11_f11_span_samples (
    id TEXT PRIMARY KEY,
    slo_window_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    span_name TEXT NOT NULL,
    duration_ms REAL NOT NULL CHECK (duration_ms >= 0.0),
    is_error INTEGER NOT NULL DEFAULT 0 CHECK (is_error IN (0, 1)),
    cost_usd REAL NOT NULL DEFAULT 0.0 CHECK (cost_usd >= 0.0),
    sampled INTEGER NOT NULL CHECK (sampled IN (0, 1)),
    sample_reason TEXT NOT NULL,
    span_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (slo_window_id) REFERENCES supervideodownloader_telemetry_slo_windows_f11 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b11_f11_spans_window
    ON svd_b11_f11_span_samples (tenant_id, slo_window_id, created_at DESC);

-- ============================================================================
-- R13-F12: Typed MCP Server & Tool-Schema Contract
-- ============================================================================
CREATE TABLE IF NOT EXISTS svd_b11_f12_tool_schemas (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    input_schema_json TEXT NOT NULL,
    required_capability TEXT NOT NULL,
    requires_hitl INTEGER NOT NULL DEFAULT 0 CHECK (requires_hitl IN (0, 1)),
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, tool_name, schema_version)
);
CREATE INDEX IF NOT EXISTS idx_b11_f12_schemas_tenant
    ON svd_b11_f12_tool_schemas (tenant_id, tool_name);

CREATE TABLE IF NOT EXISTS supervideodownloader_mcp_tool_invocations_f12 (
    id TEXT PRIMARY KEY,
    tool_schema_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    capability_token_hash TEXT NOT NULL,
    approval_status TEXT NOT NULL,
    approved_by TEXT,
    result_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending_approval',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tool_schema_id) REFERENCES svd_b11_f12_tool_schemas (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b11_f12_invocations_tenant
    ON supervideodownloader_mcp_tool_invocations_f12 (tenant_id, tool_schema_id, created_at DESC);

-- ============================================================================
-- R13-F13: R03 CloudEvents & Durable Workflow Bridge
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_cloudevents_outbox_f13 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    workflow_name TEXT NOT NULL,
    trigger_event_type TEXT NOT NULL,
    target_endpoint TEXT NOT NULL,
    steps_dag_json TEXT NOT NULL DEFAULT '[]',
    retry_limit INTEGER NOT NULL DEFAULT 3 CHECK (retry_limit >= 0 AND retry_limit <= 10),
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b11_f13_bridges_tenant
    ON supervideodownloader_cloudevents_outbox_f13 (tenant_id, workflow_name);

CREATE TABLE IF NOT EXISTS svd_b11_f13_workflow_runs (
    id TEXT PRIMARY KEY,
    bridge_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    run_status TEXT NOT NULL,
    envelope_hmac TEXT NOT NULL,
    output_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (bridge_id) REFERENCES supervideodownloader_cloudevents_outbox_f13 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b11_f13_runs_bridge
    ON svd_b11_f13_workflow_runs (tenant_id, bridge_id, created_at DESC);

-- ============================================================================
-- R13-F14: R24 Hybrid Lexical-Vector Search Adapter
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_search_sync_checkpoints_f14 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    rrf_k INTEGER NOT NULL DEFAULT 60 CHECK (rrf_k >= 1 AND rrf_k <= 1000),
    vector_dims INTEGER NOT NULL DEFAULT 4 CHECK (vector_dims >= 2 AND vector_dims <= 1536),
    synced_doc_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_token TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, index_name)
);
CREATE INDEX IF NOT EXISTS idx_b11_f14_checkpoints_tenant
    ON supervideodownloader_search_sync_checkpoints_f14 (tenant_id, index_name);

CREATE TABLE IF NOT EXISTS svd_b11_f14_search_documents (
    id TEXT PRIMARY KEY,
    checkpoint_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    external_doc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body_text TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    content_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES supervideodownloader_search_sync_checkpoints_f14 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b11_f14_docs_checkpoint
    ON svd_b11_f14_search_documents (tenant_id, checkpoint_id, external_doc_id);

-- ============================================================================
-- R13-F15: Automated Contract, Load & Regression CI Suite
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_ci_quality_snapshots_f15 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    contract_version TEXT NOT NULL,
    p95_budget_ms REAL NOT NULL CHECK (p95_budget_ms > 0.0),
    min_coverage_pct REAL NOT NULL DEFAULT 85.0 CHECK (min_coverage_pct >= 0.0 AND min_coverage_pct <= 100.0),
    stages_dag_json TEXT NOT NULL DEFAULT '[]',
    last_verdict TEXT NOT NULL DEFAULT 'pending',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b11_f15_suites_tenant
    ON supervideodownloader_ci_quality_snapshots_f15 (tenant_id, suite_name);

CREATE TABLE IF NOT EXISTS svd_b11_f15_contract_checks (
    id TEXT PRIMARY KEY,
    suite_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    check_kind TEXT NOT NULL,
    passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
    observed_p95_ms REAL NOT NULL DEFAULT 0.0,
    breaking_changes_count INTEGER NOT NULL DEFAULT 0,
    idor_violations_count INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL DEFAULT '{}',
    verdict_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (suite_id) REFERENCES supervideodownloader_ci_quality_snapshots_f15 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b11_f15_checks_suite
    ON svd_b11_f15_contract_checks (tenant_id, suite_id, created_at DESC);
