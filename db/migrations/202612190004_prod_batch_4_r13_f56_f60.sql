-- Batch 4 Production Migration: R13-F56 through R13-F60 (Tracker #2)
-- Normalized SQLite WAL schema with cascading child tables, idempotency,
-- immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b4_idempotency (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b4_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_svd_b4_usage_tenant_feat
    ON svd_b4_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b4_cloudevents_outbox (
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

CREATE INDEX IF NOT EXISTS idx_svd_b4_ce_tenant
    ON svd_b4_cloudevents_outbox (tenant_id, created_at);

-- R13-F56: Cloud-to-Cloud Zero-Egress Relay
CREATE TABLE IF NOT EXISTS svd_b4_c2c_relays (
    relay_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_provider TEXT NOT NULL,
    source_url TEXT NOT NULL,
    dest_provider TEXT NOT NULL,
    dest_url TEXT NOT NULL,
    region TEXT NOT NULL,
    route_strategy TEXT NOT NULL DEFAULT 'r2_zero_egress',
    ephemeral_ram_only INTEGER NOT NULL DEFAULT 1,
    bytes_relayed INTEGER NOT NULL DEFAULT 0,
    estimated_egress_usd REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'ready',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_c2c_tenant
    ON svd_b4_c2c_relays (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b4_c2c_hops (
    hop_id TEXT PRIMARY KEY,
    relay_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    bytes_relayed INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    egress_cost_usd REAL NOT NULL,
    route_strategy TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (relay_id) REFERENCES svd_b4_c2c_relays(relay_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_c2c_hops_relay
    ON svd_b4_c2c_hops (tenant_id, relay_id, created_at);

-- R13-F57: PyQt6/Tauri Unified Queue HUD
CREATE TABLE IF NOT EXISTS svd_b4_queue_huds (
    hud_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workspace_name TEXT NOT NULL,
    max_virtual_rows INTEGER NOT NULL DEFAULT 10000,
    frame_budget_ms REAL NOT NULL DEFAULT 16.0,
    total_jobs INTEGER NOT NULL DEFAULT 0,
    last_frame_ms REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_hud_tenant
    ON svd_b4_queue_huds (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b4_hud_jobs (
    job_id TEXT PRIMARY KEY,
    hud_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    title TEXT NOT NULL,
    protocol TEXT NOT NULL,
    bytes_total INTEGER NOT NULL,
    bytes_done INTEGER NOT NULL DEFAULT 0,
    priority_score REAL NOT NULL DEFAULT 0.5,
    status TEXT NOT NULL DEFAULT 'queued',
    encrypted_meta TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (hud_id) REFERENCES svd_b4_queue_huds(hud_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_hud_jobs_hud
    ON svd_b4_hud_jobs (tenant_id, hud_id, priority_score DESC);

-- R13-F58: Zero-Copy Direct-to-NVMe Writer
CREATE TABLE IF NOT EXISTS svd_b4_nvme_writers (
    writer_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_filename TEXT NOT NULL,
    prealloc_bytes INTEGER NOT NULL,
    sector_size_bytes INTEGER NOT NULL DEFAULT 4096,
    io_mode TEXT NOT NULL DEFAULT 'direct_aligned',
    bytes_written INTEGER NOT NULL DEFAULT 0,
    scrubbed_on_delete INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'allocated',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_nvme_tenant
    ON svd_b4_nvme_writers (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b4_nvme_extents (
    extent_id TEXT PRIMARY KEY,
    writer_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    offset_bytes INTEGER NOT NULL,
    length_bytes INTEGER NOT NULL,
    aligned_4k INTEGER NOT NULL,
    io_mode TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (writer_id) REFERENCES svd_b4_nvme_writers(writer_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_nvme_extents_writer
    ON svd_b4_nvme_extents (tenant_id, writer_id, offset_bytes);

-- R13-F59: AI Dataset Parquet/WebDataset Pull
CREATE TABLE IF NOT EXISTS svd_b4_dataset_pulls (
    pull_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    dataset_format TEXT NOT NULL,
    license_spdx TEXT NOT NULL,
    total_shards INTEGER NOT NULL,
    shards_indexed INTEGER NOT NULL DEFAULT 0,
    bytes_pulled INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ready',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_dataset_tenant
    ON svd_b4_dataset_pulls (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b4_dataset_shards (
    shard_id TEXT PRIMARY KEY,
    pull_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    shard_index INTEGER NOT NULL,
    shard_format TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    tar_index_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (pull_id) REFERENCES svd_b4_dataset_pulls(pull_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_dataset_shards_pull
    ON svd_b4_dataset_shards (tenant_id, pull_id, shard_index);

-- R13-F60: R07 Transfer Telemetry & Cost BI
CREATE TABLE IF NOT EXISTS svd_b4_telemetry_streams (
    stream_bi_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    project_key TEXT NOT NULL,
    rate_per_gb_usd REAL NOT NULL DEFAULT 0.04,
    max_label_cardinality INTEGER NOT NULL DEFAULT 50,
    anomaly_threshold_gb REAL NOT NULL DEFAULT 100.0,
    total_spans INTEGER NOT NULL DEFAULT 0,
    total_egress_bytes INTEGER NOT NULL DEFAULT 0,
    total_cost_usd REAL NOT NULL DEFAULT 0.0,
    anomalies_detected INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_bi_tenant
    ON svd_b4_telemetry_streams (tenant_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b4_telemetry_spans (
    span_id TEXT PRIMARY KEY,
    stream_bi_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    region_rollup TEXT NOT NULL,
    bytes_egress INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    latency_ms REAL NOT NULL,
    anomaly_flagged INTEGER NOT NULL DEFAULT 0,
    attributes_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (stream_bi_id) REFERENCES svd_b4_telemetry_streams(stream_bi_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b4_bi_spans_stream
    ON svd_b4_telemetry_spans (tenant_id, stream_bi_id, created_at);
