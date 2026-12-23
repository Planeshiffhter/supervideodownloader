-- Batch 7 (R13-F71 through R13-F75) Production SQLite Migration
-- Normalized multi-tenant schema with WAL mode, cascading deletes,
-- idempotency keys, optimistic locking, immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b7_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b7_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_svd_b7_usage_tenant_feature
    ON svd_b7_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b7_cloudevents_outbox (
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

CREATE INDEX IF NOT EXISTS idx_svd_b7_events_tenant_type
    ON svd_b7_cloudevents_outbox (tenant_id, event_type, created_at);

-- R13-F71: Smart Archive Extraction & Indexing
CREATE TABLE IF NOT EXISTS svd_b7_archive_jobs (
    job_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    archive_format TEXT NOT NULL DEFAULT 'zip',
    max_compression_ratio REAL NOT NULL DEFAULT 50.0,
    max_uncompressed_bytes INTEGER NOT NULL DEFAULT 1073741824,
    indexed_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_archive_jobs_tenant
    ON svd_b7_archive_jobs (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b7_archive_entries (
    entry_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    member_path TEXT NOT NULL,
    compressed_bytes INTEGER NOT NULL,
    uncompressed_bytes INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    taxonomy_tag TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES svd_b7_archive_jobs(job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_archive_entries_job
    ON svd_b7_archive_entries (job_id, taxonomy_tag);

-- R13-F72: Per-Project Cost Chargeback Billing
CREATE TABLE IF NOT EXISTS svd_b7_chargeback_accounts (
    account_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    stripe_customer_ref TEXT NOT NULL,
    rate_per_gb_usd REAL NOT NULL DEFAULT 0.04,
    tax_rate_pct REAL NOT NULL DEFAULT 8.0,
    monthly_budget_usd REAL NOT NULL DEFAULT 500.0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_chargeback_accounts_tenant
    ON svd_b7_chargeback_accounts (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b7_chargeback_events (
    event_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    project_tag TEXT NOT NULL,
    transfer_gb REAL NOT NULL,
    subtotal_usd REAL NOT NULL,
    tax_usd REAL NOT NULL,
    total_usd REAL NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES svd_b7_chargeback_accounts(account_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_chargeback_events_account
    ON svd_b7_chargeback_events (account_id, project_tag, created_at);

-- R13-F73: Rust/Python/Node/Go Unified SDK
CREATE TABLE IF NOT EXISTS svd_b7_sdk_profiles (
    profile_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    oidc_audience TEXT NOT NULL,
    mtls_required INTEGER NOT NULL DEFAULT 1,
    grpc_endpoint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_sdk_profiles_tenant
    ON svd_b7_sdk_profiles (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b7_sdk_contracts (
    contract_id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    sdk_lang TEXT NOT NULL,
    semver TEXT NOT NULL,
    abi_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (profile_id, sdk_lang, semver),
    FOREIGN KEY (profile_id) REFERENCES svd_b7_sdk_profiles(profile_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_sdk_contracts_profile
    ON svd_b7_sdk_contracts (profile_id, sdk_lang);

-- R13-F74: CDN Origin Shield & Edge Cache
CREATE TABLE IF NOT EXISTS svd_b7_cdn_shields (
    shield_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    origin_url TEXT NOT NULL,
    pop_regions_json TEXT NOT NULL DEFAULT '["iad","fra","sin","nrt"]',
    default_ttl_seconds INTEGER NOT NULL DEFAULT 300,
    egress_rate_per_gb_usd REAL NOT NULL DEFAULT 0.04,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_cdn_shields_tenant
    ON svd_b7_cdn_shields (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b7_cdn_pop_entries (
    pop_entry_id TEXT PRIMARY KEY,
    shield_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    pop_region TEXT NOT NULL,
    object_path TEXT NOT NULL,
    byte_range TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    warmed_at TEXT NOT NULL,
    UNIQUE (shield_id, pop_region, object_path, byte_range),
    FOREIGN KEY (shield_id) REFERENCES svd_b7_cdn_shields(shield_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_cdn_pop_entries_shield
    ON svd_b7_cdn_pop_entries (shield_id, pop_region);

-- R13-F75: Scheduled Compliance Retention Purge
CREATE TABLE IF NOT EXISTS svd_b7_retention_policies (
    policy_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    regulation TEXT NOT NULL DEFAULT 'GDPR_ART17',
    default_ttl_hours INTEGER NOT NULL DEFAULT 168,
    grace_period_hours INTEGER NOT NULL DEFAULT 24,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_retention_policies_tenant
    ON svd_b7_retention_policies (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b7_retention_records (
    record_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    transfer_ref TEXT NOT NULL,
    data_key_sha256 TEXT NOT NULL,
    legal_hold INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    purge_status TEXT NOT NULL DEFAULT 'active',
    erasure_cert_hmac TEXT,
    purged_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (policy_id) REFERENCES svd_b7_retention_policies(policy_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b7_retention_records_policy
    ON svd_b7_retention_records (policy_id, purge_status, expires_at);
