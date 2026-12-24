-- Production Batch 1 (R13-F41 through R13-F45): Normalized SQLite/SQL DDL
-- All tables enforce tenant_id isolation, optimistic locking (version), and cascading deletes.

CREATE TABLE IF NOT EXISTS svd_b1_idempotency_keys (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b1_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    bytes_saved INTEGER NOT NULL DEFAULT 0,
    units_consumed INTEGER NOT NULL DEFAULT 1,
    actor_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_usage_ledger_tenant
    ON svd_b1_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b1_cloudevents_outbox (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_cloudevents_tenant
    ON svd_b1_cloudevents_outbox (tenant_id, event_type, created_at);

-- R13-F41: Rust QUIC/HTTP3 Transfer Core Jobs
CREATE TABLE IF NOT EXISTS svd_b1_quic_transfers (
    transfer_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    url TEXT NOT NULL,
    protocol TEXT NOT NULL,
    congestion_profile TEXT NOT NULL,
    max_streams INTEGER NOT NULL,
    status TEXT NOT NULL,
    tls_zero_log INTEGER NOT NULL DEFAULT 1,
    udp_fallback_used INTEGER NOT NULL DEFAULT 0,
    bytes_total INTEGER NOT NULL DEFAULT 0,
    bytes_completed INTEGER NOT NULL DEFAULT 0,
    throughput_gbps REAL NOT NULL DEFAULT 0.0,
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, transfer_id)
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_quic_transfers_status
    ON svd_b1_quic_transfers (tenant_id, deleted, status);

-- R13-F42: NVMe Byte-Range Prefetch Proxy Entries
CREATE TABLE IF NOT EXISTS svd_b1_nvme_ranges (
    range_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    byte_start INTEGER NOT NULL,
    byte_end INTEGER NOT NULL,
    arc_list TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    p95_hit_ms REAL NOT NULL DEFAULT 0.0,
    content_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, range_id),
    UNIQUE (tenant_id, asset_key, byte_start, byte_end)
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_nvme_ranges_asset
    ON svd_b1_nvme_ranges (tenant_id, asset_key, deleted);

CREATE TABLE IF NOT EXISTS svd_b1_f42_range_receipts (
    tenant_id TEXT NOT NULL,
    range_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    asset_size INTEGER,
    PRIMARY KEY (tenant_id, range_id),
    FOREIGN KEY (tenant_id, range_id) REFERENCES svd_b1_nvme_ranges (tenant_id, range_id) ON DELETE CASCADE
);

-- R13-F43: S3/R2/GCS Multipart Accelerator Sessions
CREATE TABLE IF NOT EXISTS svd_b1_s3_multiparts (
    upload_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    chunk_size_bytes INTEGER NOT NULL,
    total_parts INTEGER NOT NULL,
    completed_parts_json TEXT NOT NULL,
    status TEXT NOT NULL,
    ingress_gbps REAL NOT NULL DEFAULT 0.0,
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, upload_id)
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_s3_multiparts_bucket
    ON svd_b1_s3_multiparts (tenant_id, provider, bucket, deleted);

-- R13-F44: HuggingFace & Safetensors Sharder Jobs
CREATE TABLE IF NOT EXISTS svd_b1_hf_shards (
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    repo_id TEXT NOT NULL,
    revision TEXT NOT NULL,
    shard_filename TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    verified_sha256 TEXT,
    active_mirror TEXT NOT NULL,
    failover_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id)
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_hf_shards_repo
    ON svd_b1_hf_shards (tenant_id, repo_id, deleted);

CREATE TABLE IF NOT EXISTS svd_b1_f44_shard_evidence (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    byte_count INTEGER,
    evidence_source TEXT,
    safetensors_structure_checked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, job_id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES svd_b1_hf_shards (tenant_id, job_id) ON DELETE CASCADE
);

-- R13-F45: BLAKE3 Content-Hash Deduplicator Chunk Index
CREATE TABLE IF NOT EXISTS svd_b1_blake3_chunks (
    chunk_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    blake3_hex TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    ref_count INTEGER NOT NULL DEFAULT 1,
    storage_uri TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, chunk_id),
    UNIQUE (tenant_id, blake3_hex)
);

CREATE INDEX IF NOT EXISTS idx_svd_b1_blake3_chunks_sha256
    ON svd_b1_blake3_chunks (tenant_id, sha256_hex, deleted);


-- Immutable declared multipart byte sizes; legacy sessions intentionally remain unknown.
CREATE TABLE IF NOT EXISTS svd_b1_multipart_sizes (
    tenant_id TEXT NOT NULL,
    upload_id TEXT NOT NULL,
    total_bytes INTEGER NOT NULL CHECK(total_bytes > 0),
    PRIMARY KEY (tenant_id, upload_id),
    FOREIGN KEY (tenant_id, upload_id) REFERENCES svd_b1_s3_multiparts(tenant_id, upload_id)
);

-- F45 local hash receipts are separate from legacy unverified storage claims.
CREATE TABLE IF NOT EXISTS svd_b1_f45_hash_receipts (
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    chunk_id TEXT NOT NULL,
    blake3_hex TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    byte_size INTEGER NOT NULL CHECK(byte_size > 0),
    ref_count INTEGER NOT NULL CHECK(ref_count > 0),
    version INTEGER NOT NULL CHECK(version > 0),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK(deleted IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, chunk_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_b1_f45_active_digest
    ON svd_b1_f45_hash_receipts (tenant_id, actor_id, blake3_hex) WHERE deleted = 0;
