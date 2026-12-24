-- Batch 16 Production Migration: R13-F36 through R13-F40 (Issue #1 — Final Batch, 80/80)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_batch16_idempotency (
    tenant_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_code, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_batch16_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_b16_ledger_tenant
    ON svd_batch16_usage_ledger (tenant_id, feature_code, created_at);

CREATE TABLE IF NOT EXISTS svd_batch16_cloudevents (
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

CREATE INDEX IF NOT EXISTS idx_b16_ce_tenant
    ON svd_batch16_cloudevents (tenant_id, feature_code, event_time);

-- ============================================================================
-- R13-F36: Active-Active Multi-Region Geo-Replication
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_region_topology_f36 (
    topology_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    home_region TEXT NOT NULL,
    replica_regions_json TEXT NOT NULL DEFAULT '[]',
    conflict_strategy TEXT NOT NULL DEFAULT 'lww_hlc',
    rpo_seconds INTEGER NOT NULL DEFAULT 5,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, home_region)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_replication_events_f36 (
    repl_id TEXT PRIMARY KEY,
    topology_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    source_region TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    hlc_ts INTEGER NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (topology_id)
        REFERENCES supervideodownloader_region_topology_f36 (topology_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_b16_f36_local_entity
    ON supervideodownloader_replication_events_f36
    (tenant_id, topology_id, entity_key, hlc_ts, source_region);

-- ============================================================================
-- R13-F37: Cross-Org Federated Sharing & Data Marketplace
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_federated_listings_f37 (
    listing_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    dataset_slug TEXT NOT NULL,
    title TEXT NOT NULL,
    price_usd REAL NOT NULL DEFAULT 0.0,
    license_code TEXT NOT NULL DEFAULT 'MIT',
    manifest_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, dataset_slug)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_federated_grants_f37 (
    grant_id TEXT PRIMARY KEY,
    listing_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    grantee_org TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'read',
    grant_signature_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_review',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (listing_id)
        REFERENCES supervideodownloader_federated_listings_f37 (listing_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_b16_f37_listing_grants
    ON supervideodownloader_federated_grants_f37 (tenant_id, listing_id);

-- ============================================================================
-- R13-F38: Standalone Web Application
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_web_app_profiles_f38 (
    profile_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    theme_mode TEXT NOT NULL DEFAULT 'dark',
    csp_policy_sha256 TEXT NOT NULL,
    enabled_modules_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'legacy_unverified',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, app_name)
);

-- ============================================================================
-- R13-F39: Standalone Desktop Application
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_desktop_builds_f39 (
    build_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    target_os TEXT NOT NULL,
    arch TEXT NOT NULL,
    version_tag TEXT NOT NULL,
    binary_sha256 TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    auto_update_url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'legacy_unverified',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, target_os, arch, version_tag)
);

-- ============================================================================
-- R13-F40: Final Platform Integration
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_platform_certifications_f40 (
    cert_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    platform_version TEXT NOT NULL,
    batches_verified INTEGER NOT NULL,
    features_verified INTEGER NOT NULL,
    tests_passed INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    attestation_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'legacy_unverified',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, platform_version)
);
