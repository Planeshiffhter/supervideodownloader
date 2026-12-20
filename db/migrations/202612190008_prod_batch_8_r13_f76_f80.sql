-- Batch 8 (R13-F76 through R13-F80) Normalized SQLite WAL Migration
-- Features:
--   R13-F76: R17/R09 Render-Farm Asset Pre-Stager
--   R13-F77: High-Latency Satellite/Edge Mode
--   R13-F78: Multi-Cloud Migration Orchestrator
--   R13-F79: Open-Weight AI Model Research & Unit Economics Router
--   R13-F80: Autonomous Natural-Language AI Execution Engine

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b8_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b8_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_svd_b8_usage_tenant_feature
    ON svd_b8_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b8_cloudevents_outbox (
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

CREATE INDEX IF NOT EXISTS idx_svd_b8_ce_tenant_type
    ON svd_b8_cloudevents_outbox (tenant_id, event_type, created_at);

-- ============================================================================
-- R13-F76: R17/R09 Render-Farm Asset Pre-Stager
-- ============================================================================

CREATE TABLE IF NOT EXISTS svd_b8_f76_prestage_jobs (
    job_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    job_name TEXT NOT NULL,
    dag_nodes_json TEXT NOT NULL,
    dag_edges_json TEXT NOT NULL,
    topo_order_json TEXT NOT NULL,
    gpu_wait_pct REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'staged',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f76_jobs_tenant_ns
    ON svd_b8_f76_prestage_jobs (tenant_id, namespace, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b8_f76_nvme_nodes (
    node_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    k8s_node TEXT NOT NULL,
    namespace TEXT NOT NULL,
    nvme_mount TEXT NOT NULL,
    capacity_gb REAL NOT NULL,
    used_gb REAL NOT NULL DEFAULT 0.0,
    standby_role TEXT NOT NULL DEFAULT 'primary',
    status TEXT NOT NULL DEFAULT 'ready',
    evicted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES svd_b8_f76_prestage_jobs(job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f76_nodes_job
    ON svd_b8_f76_nvme_nodes (tenant_id, job_id, status);

CREATE TABLE IF NOT EXISTS svd_b8_f76_staged_assets (
    asset_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    asset_uri TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    target_node_id TEXT NOT NULL,
    lookahead_stage INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'prestaged',
    created_at TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES svd_b8_f76_prestage_jobs(job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f76_assets_job
    ON svd_b8_f76_staged_assets (tenant_id, job_id, lookahead_stage);

-- ============================================================================
-- R13-F77: High-Latency Satellite/Edge Mode
-- ============================================================================

CREATE TABLE IF NOT EXISTS svd_b8_f77_sat_links (
    link_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    link_name TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    rtt_ms REAL NOT NULL,
    packet_loss_pct REAL NOT NULL,
    fec_data_shards INTEGER NOT NULL,
    fec_parity_shards INTEGER NOT NULL,
    max_fec_overhead_pct REAL NOT NULL DEFAULT 35.0,
    effective_utilization_pct REAL NOT NULL,
    e2ee_key_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f77_links_tenant
    ON svd_b8_f77_sat_links (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b8_f77_fec_blocks (
    block_id TEXT PRIMARY KEY,
    link_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    data_shards INTEGER NOT NULL,
    parity_shards INTEGER NOT NULL,
    overhead_pct REAL NOT NULL,
    recovered_shards INTEGER NOT NULL DEFAULT 0,
    encrypted_tag_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'verified',
    created_at TEXT NOT NULL,
    FOREIGN KEY (link_id) REFERENCES svd_b8_f77_sat_links(link_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f77_blocks_link
    ON svd_b8_f77_fec_blocks (tenant_id, link_id, created_at);

-- ============================================================================
-- R13-F78: Multi-Cloud Migration Orchestrator
-- ============================================================================

CREATE TABLE IF NOT EXISTS svd_b8_f78_migrations (
    migration_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    migration_name TEXT NOT NULL,
    source_provider TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    dest_provider TEXT NOT NULL,
    dest_uri TEXT NOT NULL,
    total_tb REAL NOT NULL,
    target_tb_per_day REAL NOT NULL DEFAULT 100.0,
    cutover_window_utc TEXT NOT NULL,
    adaptive_pool_size INTEGER NOT NULL DEFAULT 32,
    throttle_events INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'planned',
    manifest_hash_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f78_migrations_tenant
    ON svd_b8_f78_migrations (tenant_id, state, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b8_f78_migration_objects (
    object_id TEXT PRIMARY KEY,
    migration_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    source_sha256 TEXT NOT NULL,
    dest_sha256 TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'queued',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (migration_id) REFERENCES svd_b8_f78_migrations(migration_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f78_objects_migration
    ON svd_b8_f78_migration_objects (tenant_id, migration_id, state);

-- ============================================================================
-- R13-F79: Open-Weight AI Model Research & Unit Economics Router
-- ============================================================================

CREATE TABLE IF NOT EXISTS svd_b8_f79_model_catalog (
    model_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    modality TEXT NOT NULL,
    params_label TEXT NOT NULL,
    weight_license TEXT NOT NULL,
    vram_profile TEXT NOT NULL,
    deployment_tier TEXT NOT NULL,
    cost_per_1k_transfers_usd REAL NOT NULL DEFAULT 0.0,
    commercial_allowed INTEGER NOT NULL DEFAULT 1,
    quarantine_reason TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f79_models_tenant
    ON svd_b8_f79_model_catalog (tenant_id, commercial_allowed, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b8_f79_routing_decisions (
    decision_id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    combo_profile TEXT NOT NULL,
    workload_transfers INTEGER NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    gross_margin_pct REAL NOT NULL,
    signature_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (model_id) REFERENCES svd_b8_f79_model_catalog(model_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f79_decisions_model
    ON svd_b8_f79_routing_decisions (tenant_id, model_id, created_at);

-- ============================================================================
-- R13-F80: Autonomous Natural-Language AI Execution Engine
-- ============================================================================

CREATE TABLE IF NOT EXISTS svd_b8_f80_nl_plans (
    plan_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    prompt_text TEXT NOT NULL,
    parsed_tools_json TEXT NOT NULL,
    target_domains_json TEXT NOT NULL,
    estimated_gb REAL NOT NULL,
    disk_cap_gb REAL NOT NULL,
    bandwidth_cap_mbps REAL NOT NULL,
    hitl_approved INTEGER NOT NULL DEFAULT 0,
    hitl_approved_by TEXT,
    hitl_approved_at TEXT,
    status TEXT NOT NULL DEFAULT 'awaiting_hitl',
    manifest_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f80_plans_tenant
    ON svd_b8_f80_nl_plans (tenant_id, status, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b8_f80_chunk_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    target_uri TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    total_chunks INTEGER NOT NULL,
    bytes_transferred INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'checkpointed',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (plan_id) REFERENCES svd_b8_f80_nl_plans(plan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b8_f80_checkpoints_plan
    ON svd_b8_f80_chunk_checkpoints (tenant_id, plan_id, chunk_index);
