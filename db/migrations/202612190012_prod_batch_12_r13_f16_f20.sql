-- Production Batch 12 (R13-F16 through R13-F20, Tracker #1)
-- Normalized SQLite WAL schema with strict tenant isolation, optimistic locking,
-- cascading deletes, idempotency deduplication, immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- Shared Batch 12 Idempotency Deduplication Table
CREATE TABLE IF NOT EXISTS svd_b12_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

-- Shared Batch 12 Immutable Usage Ledger
CREATE TABLE IF NOT EXISTS svd_b12_usage_ledger (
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
CREATE INDEX IF NOT EXISTS idx_b12_usage_tenant_feat
    ON svd_b12_usage_ledger (tenant_id, feature_code, created_at DESC);

-- Shared Batch 12 CloudEvents 1.0 Outbox
CREATE TABLE IF NOT EXISTS svd_b12_cloudevents_outbox (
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
CREATE INDEX IF NOT EXISTS idx_b12_events_tenant_type
    ON svd_b12_cloudevents_outbox (tenant_id, event_type, created_at DESC);

-- ============================================================================
-- R13-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_api_key_grants_f16 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    grant_name TEXT NOT NULL,
    contract_version TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('openapi', 'grpc', 'dual')),
    scopes_json TEXT NOT NULL DEFAULT '[]',
    key_lookup_hash TEXT NOT NULL UNIQUE,
    key_pbkdf2_salt TEXT NOT NULL,
    key_pbkdf2_hash TEXT NOT NULL,
    frozen INTEGER NOT NULL DEFAULT 1 CHECK (frozen IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b12_f16_grants_tenant
    ON supervideodownloader_api_key_grants_f16 (tenant_id, grant_name);

CREATE TABLE IF NOT EXISTS svd_b12_f16_sdk_artifacts (
    id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    target_language TEXT NOT NULL CHECK (target_language IN ('python', 'typescript', 'go', 'rust')),
    sdk_version TEXT NOT NULL,
    schema_hash TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    artifact_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (grant_id) REFERENCES supervideodownloader_api_key_grants_f16 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b12_f16_artifacts_grant
    ON svd_b12_f16_sdk_artifacts (tenant_id, grant_id, created_at DESC);

-- ============================================================================
-- R13-F17: Postgres/Object-Store Partitioning & Backup
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_storage_partition_catalog_f17 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    shard_count INTEGER NOT NULL CHECK (shard_count >= 2 AND shard_count <= 256),
    range_granularity TEXT NOT NULL CHECK (range_granularity IN ('daily', 'weekly', 'monthly')),
    retention_days INTEGER NOT NULL CHECK (retention_days >= 7 AND retention_days <= 3650),
    backup_endpoint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, table_name)
);
CREATE INDEX IF NOT EXISTS idx_b12_f17_catalog_tenant
    ON supervideodownloader_storage_partition_catalog_f17 (tenant_id, table_name);

CREATE TABLE IF NOT EXISTS svd_b12_f17_backup_snapshots (
    id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    partition_key TEXT NOT NULL,
    shard_index INTEGER NOT NULL CHECK (shard_index >= 0),
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    payload_sha256 TEXT NOT NULL,
    snapshot_hmac TEXT NOT NULL,
    restore_verified INTEGER NOT NULL DEFAULT 0 CHECK (restore_verified IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (catalog_id) REFERENCES supervideodownloader_storage_partition_catalog_f17 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b12_f17_snapshots_catalog
    ON svd_b12_f17_backup_snapshots (tenant_id, catalog_id, created_at DESC);

-- ============================================================================
-- R13-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_security_audit_ledger_f18 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    vault_name TEXT NOT NULL,
    cipher_suite TEXT NOT NULL DEFAULT 'MLS_128_DHKEMX25519_AES128GCM_SHA256',
    allow_downgrade INTEGER NOT NULL DEFAULT 0 CHECK (allow_downgrade = 0),
    key_salt_hex TEXT NOT NULL,
    kdf_iterations INTEGER NOT NULL CHECK (kdf_iterations >= 100000),
    rebac_graph_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    prev_ledger_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, vault_name)
);
CREATE INDEX IF NOT EXISTS idx_b12_f18_vaults_tenant
    ON supervideodownloader_security_audit_ledger_f18 (tenant_id, vault_name);

CREATE TABLE IF NOT EXISTS svd_b12_f18_vault_envelopes (
    id TEXT PRIMARY KEY,
    vault_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    nonce_hex TEXT NOT NULL,
    envelope_mac TEXT NOT NULL,
    cipher_suite TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (vault_id) REFERENCES supervideodownloader_security_audit_ledger_f18 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b12_f18_envelopes_vault
    ON svd_b12_f18_vault_envelopes (tenant_id, vault_id, created_at DESC);

-- ============================================================================
-- R13-F19: Zero-Friction Importer & Interactive Templates
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_onboarding_progress_f19 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    workspace_name TEXT NOT NULL,
    template_slug TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('created', 'template_selected', 'imported', 'completed')),
    steps_dag_json TEXT NOT NULL DEFAULT '[]',
    completed_steps_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_b12_f19_onboarding_tenant
    ON supervideodownloader_onboarding_progress_f19 (tenant_id, workspace_name);

CREATE TABLE IF NOT EXISTS svd_b12_f19_import_jobs (
    id TEXT PRIMARY KEY,
    onboarding_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    source_format TEXT NOT NULL CHECK (source_format IN ('idm_csv', 'aria2_txt', 'ytdlp_json', 'browser_bookmarks')),
    source_url TEXT NOT NULL,
    imported_count INTEGER NOT NULL CHECK (imported_count >= 0),
    job_status TEXT NOT NULL,
    attestation_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (onboarding_id) REFERENCES supervideodownloader_onboarding_progress_f19 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b12_f19_imports_onboarding
    ON svd_b12_f19_import_jobs (tenant_id, onboarding_id, created_at DESC);

-- ============================================================================
-- R13-F20: Stripe/Usage Metering & Self-Serve Billing
-- ============================================================================
CREATE TABLE IF NOT EXISTS supervideodownloader_billing_entitlements_f20 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    plan_tier TEXT NOT NULL CHECK (plan_tier IN ('free', 'pro', 'team', 'enterprise')),
    monthly_quota_gb INTEGER NOT NULL CHECK (monthly_quota_gb > 0),
    overage_rate_cents_per_gb INTEGER NOT NULL CHECK (overage_rate_cents_per_gb >= 0),
    used_gb REAL NOT NULL DEFAULT 0.0 CHECK (used_gb >= 0.0),
    billing_email TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, plan_tier)
);
CREATE INDEX IF NOT EXISTS idx_b12_f20_billing_tenant
    ON supervideodownloader_billing_entitlements_f20 (tenant_id, plan_tier);

CREATE TABLE IF NOT EXISTS svd_b12_f20_usage_invoices (
    id TEXT PRIMARY KEY,
    entitlement_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    period_label TEXT NOT NULL,
    consumed_gb REAL NOT NULL CHECK (consumed_gb >= 0.0),
    overage_gb REAL NOT NULL CHECK (overage_gb >= 0.0),
    total_cents INTEGER NOT NULL CHECK (total_cents >= 0),
    invoice_status TEXT NOT NULL,
    receipt_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (entitlement_id) REFERENCES supervideodownloader_billing_entitlements_f20 (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_b12_f20_invoices_entitlement
    ON svd_b12_f20_usage_invoices (tenant_id, entitlement_id, created_at DESC);

-- Local backup object receipts are distinct from caller-supplied checksum checks.
CREATE UNIQUE INDEX IF NOT EXISTS idx_b12_f17_snapshot_tenant_identity
    ON svd_b12_f17_backup_snapshots(id, tenant_id);
CREATE TABLE IF NOT EXISTS svd_b12_f17_local_objects (
    snapshot_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    object_directory_id TEXT NOT NULL,
    storage_state TEXT NOT NULL CHECK(storage_state IN ('pending','stored')),
    stored_at TEXT,
    restore_directory_id TEXT,
    restore_state TEXT CHECK(restore_state IS NULL OR restore_state IN ('pending','verified')),
    restored_at TEXT,
    FOREIGN KEY(snapshot_id, tenant_id) REFERENCES svd_b12_f17_backup_snapshots(id, tenant_id)
);

-- F19 durable review queue; no imported link is automatically downloaded.
CREATE UNIQUE INDEX IF NOT EXISTS idx_b12_f19_job_tenant_identity
    ON svd_b12_f19_import_jobs(id, tenant_id);
CREATE TABLE IF NOT EXISTS svd_b12_f19_import_items (
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    item_index INTEGER NOT NULL CHECK(item_index >= 0),
    asset_url TEXT NOT NULL,
    title TEXT,
    review_status TEXT NOT NULL DEFAULT 'review_required' CHECK(review_status = 'review_required'),
    PRIMARY KEY(job_id, tenant_id, item_index),
    UNIQUE(job_id, tenant_id, asset_url),
    FOREIGN KEY(job_id, tenant_id) REFERENCES svd_b12_f19_import_jobs(id, tenant_id) ON DELETE CASCADE
);

-- F20 fixed-point local draft accounting is explicitly isolated by UTC month.
CREATE UNIQUE INDEX IF NOT EXISTS idx_b12_f20_entitlement_tenant_identity
    ON supervideodownloader_billing_entitlements_f20(id, tenant_id);
CREATE TABLE IF NOT EXISTS svd_b12_f20_billing_periods (
    entitlement_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    period_label TEXT NOT NULL,
    consumed_units INTEGER NOT NULL CHECK(consumed_units >= 0),
    quota_gb INTEGER NOT NULL CHECK(quota_gb > 0),
    rate_cents_per_gb INTEGER NOT NULL CHECK(rate_cents_per_gb >= 0),
    base_cents INTEGER NOT NULL CHECK(base_cents >= 0),
    quoted_total_cents INTEGER NOT NULL CHECK(quoted_total_cents >= 0),
    PRIMARY KEY(entitlement_id, tenant_id, period_label),
    FOREIGN KEY(entitlement_id, tenant_id) REFERENCES supervideodownloader_billing_entitlements_f20(id, tenant_id)
);
