-- Batch 15 Production Migration: R13-F31 through R13-F35 (Issue #1)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_batch15_idempotency (
    tenant_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_code, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_batch15_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_b15_ledger_tenant
    ON svd_batch15_usage_ledger (tenant_id, feature_code, created_at);

CREATE TABLE IF NOT EXISTS svd_batch15_cloudevents (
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

CREATE INDEX IF NOT EXISTS idx_b15_ce_tenant
    ON svd_batch15_cloudevents (tenant_id, feature_code, event_time);

-- ============================================================================
-- R13-F31: Air-Gapped Sovereign Docker/Helm Bundle
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_deployment_release_meta_f31 (
    release_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    release_tag TEXT NOT NULL,
    chart_version TEXT NOT NULL,
    air_gapped INTEGER NOT NULL DEFAULT 1,
    helm_values_yaml TEXT NOT NULL,
    attestation_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, release_tag)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_release_images_f31 (
    image_id TEXT PRIMARY KEY,
    release_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    component_name TEXT NOT NULL,
    image_ref TEXT NOT NULL,
    digest_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, release_id, component_name),
    FOREIGN KEY (release_id)
        REFERENCES supervideodownloader_deployment_release_meta_f31 (release_id)
        ON DELETE CASCADE
);

-- ============================================================================
-- R13-F32: Sandboxed Plugin & Marketplace Hook Runtime
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_installed_extensions_f32 (
    plugin_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    plugin_slug TEXT NOT NULL,
    semver TEXT NOT NULL,
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    dependencies_json TEXT NOT NULL DEFAULT '[]',
    package_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'review_required',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, plugin_slug)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_plugin_invocations_f32 (
    invocation_id TEXT PRIMARY KEY,
    plugin_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    hook_name TEXT NOT NULL,
    requested_capability TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    result_status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (plugin_id)
        REFERENCES supervideodownloader_installed_extensions_f32 (plugin_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS svd_b15_f32_manifest_reviews (
    plugin_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    plugin_version INTEGER NOT NULL,
    manifest_json TEXT NOT NULL,
    FOREIGN KEY (plugin_id)
        REFERENCES supervideodownloader_installed_extensions_f32 (plugin_id)
        ON DELETE CASCADE
);

-- ============================================================================
-- R13-F33: Full i18n, RTL & Regional Compliance Pack
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_i18n_override_bundles_f33 (
    bundle_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    locale TEXT NOT NULL,
    is_rtl INTEGER NOT NULL DEFAULT 0,
    messages_json TEXT NOT NULL DEFAULT '{}',
    gzip_bytes INTEGER NOT NULL DEFAULT 0,
    bundle_sha256 TEXT NOT NULL,
    compliance_region TEXT NOT NULL DEFAULT 'GLOBAL',
    retention_days INTEGER NOT NULL DEFAULT 90,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, locale)
);

-- ============================================================================
-- R13-F34: Offline-First Responsive PWA & Push Alerts
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_mobile_sync_cursors_f34 (
    cursor_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    push_endpoint_url TEXT NOT NULL,
    last_seq INTEGER NOT NULL DEFAULT 0,
    pending_ops_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'legacy_unverified',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, device_id)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_pwa_push_alerts_f34 (
    alert_id TEXT PRIMARY KEY,
    cursor_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'local_draft',
    created_at TEXT NOT NULL,
    FOREIGN KEY (cursor_id)
        REFERENCES supervideodownloader_mobile_sync_cursors_f34 (cursor_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS svd_b15_f34_local_preferences (
    cursor_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    density TEXT NOT NULL CHECK (density IN ('comfortable','compact')),
    sort_order TEXT NOT NULL CHECK (sort_order IN ('recent','name')),
    FOREIGN KEY (cursor_id)
        REFERENCES supervideodownloader_mobile_sync_cursors_f34 (cursor_id)
        ON DELETE CASCADE
);

-- ============================================================================
-- R13-F35: Self-Optimizing Autonomous Domain Agent v2
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_autonomous_agent_runs_f35 (
    run_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    goal TEXT NOT NULL,
    max_steps INTEGER NOT NULL DEFAULT 10,
    max_cost_usd REAL NOT NULL DEFAULT 1.0,
    steps_executed INTEGER NOT NULL DEFAULT 0,
    cost_spent_usd REAL NOT NULL DEFAULT 0.0,
    plan_json TEXT NOT NULL DEFAULT '[]',
    state_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'review_pending',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS supervideodownloader_agent_step_traces_f35 (
    trace_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    action_name TEXT NOT NULL,
    observation TEXT NOT NULL,
    step_cost_usd REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id)
        REFERENCES supervideodownloader_autonomous_agent_runs_f35 (run_id)
        ON DELETE CASCADE
);
