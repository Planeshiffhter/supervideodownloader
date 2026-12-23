-- Batch 13 Production Migration: R13-F21 through R13-F25 (Issue #1)
-- Strict tenant isolation, optimistic locking, cascading deletes, CloudEvents 1.0, immutable usage ledger

PRAGMA foreign_keys = ON;

-- ============================================================================
-- Shared Batch 13 Idempotency, Immutable Usage Ledger & CloudEvents 1.0 Outbox
-- ============================================================================

CREATE TABLE IF NOT EXISTS svd_batch13_idempotency (
    tenant_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_code, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_batch13_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    units REAL NOT NULL DEFAULT 1.0,
    unit_type TEXT NOT NULL DEFAULT 'request',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_b13_ledger_tenant
    ON svd_batch13_usage_ledger (tenant_id, feature_code, created_at);

CREATE TABLE IF NOT EXISTS svd_batch13_cloudevents (
    event_id TEXT PRIMARY KEY,
    specversion TEXT NOT NULL DEFAULT '1.0',
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    event_time TEXT NOT NULL,
    datacontenttype TEXT NOT NULL DEFAULT 'application/json',
    data_json TEXT NOT NULL,
    signature_hmac TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_b13_ce_tenant
    ON svd_batch13_cloudevents (tenant_id, feature_code, event_time);

-- ============================================================================
-- R13-F21: Edge Caching, Streaming & Latency Optimization
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_perf_benchmark_runs_f21 (
    benchmark_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    cache_namespace TEXT NOT NULL,
    baseline_p95_ms REAL NOT NULL,
    optimized_p95_ms REAL NOT NULL,
    reduction_pct REAL NOT NULL,
    sla_met INTEGER NOT NULL DEFAULT 0,
    singleflight_coalesced INTEGER NOT NULL DEFAULT 0,
    lru_max_bytes INTEGER NOT NULL DEFAULT 67108864,
    ttl_seconds INTEGER NOT NULL DEFAULT 300,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, cache_namespace)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_edge_cache_entries_f21 (
    entry_id TEXT PRIMARY KEY,
    benchmark_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    etag_sha256 TEXT NOT NULL,
    content_bytes INTEGER NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    coalesced_waiters INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, benchmark_id, cache_key),
    FOREIGN KEY (benchmark_id)
        REFERENCES supervideodownloader_perf_benchmark_runs_f21 (benchmark_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f21_entries_tenant
    ON supervideodownloader_edge_cache_entries_f21 (tenant_id, benchmark_id, last_accessed_at);

-- ============================================================================
-- R13-F22: R11 CRDT Multiplayer Co-Editing & Presence
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_collab_crdt_snapshots_f22 (
    doc_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    room_slug TEXT NOT NULL,
    title TEXT NOT NULL,
    state_json TEXT NOT NULL DEFAULT '{}',
    vector_clock_json TEXT NOT NULL DEFAULT '{}',
    state_sha256 TEXT NOT NULL,
    max_concurrent_editors INTEGER NOT NULL DEFAULT 25,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, room_slug)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_collab_presence_f22 (
    presence_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    cursor_json TEXT NOT NULL DEFAULT '{}',
    lamport_clock INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT NOT NULL,
    UNIQUE (tenant_id, doc_id, actor_id),
    FOREIGN KEY (doc_id)
        REFERENCES supervideodownloader_collab_crdt_snapshots_f22 (doc_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f22_presence_doc
    ON supervideodownloader_collab_presence_f22 (tenant_id, doc_id, last_seen_at);

-- ============================================================================
-- R13-F23: R37 Embedded Analytics & Executive Dashboards
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_report_schedules_f23 (
    dashboard_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    cron_expr TEXT NOT NULL DEFAULT '0 8 * * 1',
    widgets_json TEXT NOT NULL DEFAULT '[]',
    rls_filters_json TEXT NOT NULL DEFAULT '{}',
    max_embed_ttl_seconds INTEGER NOT NULL DEFAULT 900,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, slug)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_embed_tokens_f23 (
    jti TEXT PRIMARY KEY,
    dashboard_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    viewer_subject TEXT NOT NULL,
    scopes_json TEXT NOT NULL DEFAULT '["read"]',
    token_sha256 TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (dashboard_id)
        REFERENCES supervideodownloader_report_schedules_f23 (dashboard_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f23_tokens_dashboard
    ON supervideodownloader_embed_tokens_f23 (tenant_id, dashboard_id, revoked);

-- ============================================================================
-- R13-F24: R01 Deterministic PDF & Branded Report Export
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_export_templates_f24 (
    template_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    brand_primary_hex TEXT NOT NULL DEFAULT '#0F172A',
    header_text TEXT NOT NULL DEFAULT '',
    footer_text TEXT NOT NULL DEFAULT '',
    watermark_text TEXT NOT NULL DEFAULT '',
    schema_version TEXT NOT NULL DEFAULT 'pdf-a-1b',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_document_export_jobs_f24 (
    job_id TEXT PRIMARY KEY,
    template_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    title TEXT NOT NULL,
    sections_json TEXT NOT NULL DEFAULT '[]',
    pdf_sha256 TEXT NOT NULL,
    pdf_byte_size INTEGER NOT NULL,
    pdf_base64 TEXT NOT NULL,
    render_ms REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'rendered',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (template_id)
        REFERENCES supervideodownloader_export_templates_f24 (template_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f24_jobs_tenant
    ON supervideodownloader_document_export_jobs_f24 (tenant_id, template_id, created_at);

-- ============================================================================
-- R13-F25: R16 Feature Flags & Controlled Rollout SDK
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_feature_flags_f25 (
    flag_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    flag_key TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    kill_switch INTEGER NOT NULL DEFAULT 0,
    rollout_pct REAL NOT NULL DEFAULT 0.0,
    variants_json TEXT NOT NULL DEFAULT '["control","treatment"]',
    salt TEXT NOT NULL,
    prerequisites_json TEXT NOT NULL DEFAULT '[]',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, flag_key)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_experiment_assignments_f25 (
    assignment_id TEXT PRIMARY KEY,
    flag_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    flag_key TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    bucket_value REAL NOT NULL,
    assigned_variant TEXT NOT NULL,
    matched_reason TEXT NOT NULL,
    evaluated_at TEXT NOT NULL,
    UNIQUE (tenant_id, flag_id, subject_id),
    FOREIGN KEY (flag_id)
        REFERENCES supervideodownloader_feature_flags_f25 (flag_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f25_assignments_flag
    ON supervideodownloader_experiment_assignments_f25 (tenant_id, flag_id, subject_id);
