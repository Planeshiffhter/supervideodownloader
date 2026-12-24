-- Batch 3 Production Migration: R13-F51 through R13-F55 (Tracker #2)
-- Normalized SQLite WAL schema with cascading child tables, idempotency,
-- immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;

-- Shared Batch 3 operational tables
CREATE TABLE IF NOT EXISTS svd_b3_idempotency (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b3_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    bytes_saved INTEGER NOT NULL DEFAULT 0,
    units_consumed INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_usage_tenant_feat
    ON svd_b3_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b3_cloudevents_outbox (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    specversion TEXT NOT NULL DEFAULT '1.0',
    datacontenttype TEXT NOT NULL DEFAULT 'application/json',
    data_json TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_ce_tenant
    ON svd_b3_cloudevents_outbox (tenant_id, created_at);

-- R13-F51: R28 Geo-Routed Egress Binding
CREATE TABLE IF NOT EXISTS svd_b3_geo_bindings (
    binding_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    sidecar_url TEXT NOT NULL,
    target_region TEXT NOT NULL,
    allowed_regions_json TEXT NOT NULL,
    route_mode TEXT NOT NULL DEFAULT 'blocked',
    estimated_gain_pct REAL NOT NULL DEFAULT 0.0,
    last_latency_ms REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'review_pending',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_geo_tenant
    ON svd_b3_geo_bindings (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b3_geo_routes (
    route_id TEXT PRIMARY KEY,
    binding_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    selected_region TEXT NOT NULL,
    route_mode TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    throughput_mbps REAL NOT NULL,
    fallback_triggered INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES svd_b3_geo_bindings(binding_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_geo_routes_binding
    ON svd_b3_geo_routes (tenant_id, binding_id, created_at);

-- R13-F52: Branded Portal & Watch-Folder
CREATE TABLE IF NOT EXISTS svd_b3_portals (
    portal_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    portal_slug TEXT NOT NULL,
    brand_name TEXT NOT NULL,
    watch_subdir TEXT NOT NULL,
    quota_bytes INTEGER NOT NULL,
    bytes_used INTEGER NOT NULL DEFAULT 0,
    uploads_accepted INTEGER NOT NULL DEFAULT 0,
    uploads_blocked INTEGER NOT NULL DEFAULT 0,
    rebac_policy TEXT NOT NULL DEFAULT 'tenant_member',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_portals_tenant
    ON svd_b3_portals (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b3_portal_uploads (
    upload_record_id TEXT PRIMARY KEY,
    portal_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    scan_verdict TEXT NOT NULL,
    auto_tags_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (portal_id) REFERENCES svd_b3_portals(portal_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_portal_uploads_portal
    ON svd_b3_portal_uploads (tenant_id, portal_id, created_at);

-- R13-F53: Pre-Transfer Media & Malware Gate
CREATE TABLE IF NOT EXISTS svd_b3_malware_policies (
    policy_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    allowed_containers_json TEXT NOT NULL,
    blocked_hashes_json TEXT NOT NULL,
    yara_patterns_json TEXT NOT NULL,
    max_scan_budget_ms INTEGER NOT NULL DEFAULT 200,
    total_scanned INTEGER NOT NULL DEFAULT 0,
    total_quarantined INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_malware_tenant
    ON svd_b3_malware_policies (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b3_scan_verdicts (
    verdict_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    detected_container TEXT NOT NULL,
    matched_rules_json TEXT NOT NULL,
    scan_duration_ms REAL NOT NULL,
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (policy_id) REFERENCES svd_b3_malware_policies(policy_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_scan_verdicts_policy
    ON svd_b3_scan_verdicts (tenant_id, policy_id, created_at);

-- R13-F54: Resumable TUS v2 & S3 Presign API
CREATE TABLE IF NOT EXISTS svd_b3_tus_uploads (
    upload_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    upload_length INTEGER NOT NULL,
    upload_offset INTEGER NOT NULL DEFAULT 0,
    tus_version TEXT NOT NULL DEFAULT '1.0.0',
    presign_ttl_seconds INTEGER NOT NULL DEFAULT 900,
    final_sha256_hex TEXT,
    status TEXT NOT NULL DEFAULT 'in_progress',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_tus_tenant
    ON svd_b3_tus_uploads (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b3_tus_chunks (
    chunk_id TEXT PRIMARY KEY,
    upload_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    byte_offset INTEGER NOT NULL,
    byte_length INTEGER NOT NULL,
    chunk_sha256_hex TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (upload_id) REFERENCES svd_b3_tus_uploads(upload_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_tus_chunks_upload
    ON svd_b3_tus_chunks (tenant_id, upload_id, byte_offset);

-- R13-F55: Bandwidth Shaper & Off-Peak Queue
CREATE TABLE IF NOT EXISTS svd_b3_bandwidth_shapers (
    shaper_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    wan_capacity_mbps REAL NOT NULL,
    voip_reserve_mbps REAL NOT NULL,
    peak_cap_mbps REAL NOT NULL,
    off_peak_start_hour INTEGER NOT NULL DEFAULT 22,
    off_peak_end_hour INTEGER NOT NULL DEFAULT 6,
    max_clock_drift_ms INTEGER NOT NULL DEFAULT 500,
    jobs_dispatched INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_shapers_tenant
    ON svd_b3_bandwidth_shapers (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b3_queued_jobs (
    job_id TEXT PRIMARY KEY,
    shaper_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    job_name TEXT NOT NULL,
    bytes_remaining INTEGER NOT NULL,
    priority_class TEXT NOT NULL,
    sla_deadline_epoch INTEGER NOT NULL,
    allocated_mbps REAL NOT NULL DEFAULT 0.0,
    scheduled_window TEXT NOT NULL DEFAULT 'off_peak',
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TEXT NOT NULL,
    FOREIGN KEY (shaper_id) REFERENCES svd_b3_bandwidth_shapers(shaper_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b3_queued_jobs_shaper
    ON svd_b3_queued_jobs (tenant_id, shaper_id, status);

-- F51 local configuration policy receipts are NOT route or location evidence.
CREATE TABLE IF NOT EXISTS svd_b3_f51_policy_reviews (
    review_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    request_key TEXT NOT NULL,
    declared_region TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    configured_region TEXT NOT NULL,
    matches_policy INTEGER NOT NULL CHECK (matches_policy IN (0,1)),
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, actor_id, request_key)
);

-- F52 newly provisioned private intake, legacy portals are not authorized.
CREATE TABLE IF NOT EXISTS svd_b3_f52_owners (
    portal_id TEXT PRIMARY KEY REFERENCES svd_b3_portals(portal_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    portal_slug TEXT NOT NULL,
    UNIQUE(tenant_id, actor_id, portal_slug)
);
CREATE TABLE IF NOT EXISTS svd_b3_f52_held (
    upload_id TEXT PRIMARY KEY REFERENCES svd_b3_portal_uploads(upload_record_id) ON DELETE CASCADE,
    portal_id TEXT NOT NULL REFERENCES svd_b3_portals(portal_id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    payload BLOB,
    UNIQUE(portal_id, filename)
);

-- F53 new owner-scoped policies and bounded receipt provenance; no release.
CREATE TABLE IF NOT EXISTS svd_b3_f53_owners (
    policy_id TEXT PRIMARY KEY REFERENCES svd_b3_malware_policies(policy_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS svd_b3_f53_receipts (
    verdict_id TEXT PRIMARY KEY REFERENCES svd_b3_scan_verdicts(verdict_id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL REFERENCES svd_b3_malware_policies(policy_id) ON DELETE CASCADE,
    request_key TEXT,
    source_upload_id TEXT,
    byte_length INTEGER NOT NULL,
    UNIQUE(policy_id, request_key)
);

-- F54 newly provisioned owner-bound held upload chunks, no legacy file authority.
CREATE TABLE IF NOT EXISTS svd_b3_f54_owners (
    upload_id TEXT PRIMARY KEY REFERENCES svd_b3_tus_uploads(upload_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    expected_sha256 TEXT
);
CREATE TABLE IF NOT EXISTS svd_b3_f54_payloads (
    chunk_id TEXT PRIMARY KEY REFERENCES svd_b3_tus_chunks(chunk_id) ON DELETE CASCADE,
    upload_id TEXT NOT NULL REFERENCES svd_b3_tus_uploads(upload_id) ON DELETE CASCADE,
    byte_offset INTEGER NOT NULL,
    payload BLOB NOT NULL,
    UNIQUE(upload_id, byte_offset)
);
