-- Normalized SQLite DDL migration for Production Batch 2 (R13-F46 through R13-F50)
-- Part of #2 (R13-F46, R13-F47, R13-F48, R13-F49, R13-F50)

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b2_idempotency_keys (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b2_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    bytes_transferred INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferred >= 0),
    bytes_saved INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saved >= 0),
    units_consumed INTEGER NOT NULL DEFAULT 1 CHECK (units_consumed >= 0),
    actor_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_usage_tenant_feature
    ON svd_b2_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b2_cloudevents_outbox (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_events_tenant_type
    ON svd_b2_cloudevents_outbox (tenant_id, event_type, created_at);

-- R13-F46: BitTorrent/WebSeed Hybrid Swarm + Verified Piece Table
CREATE TABLE IF NOT EXISTS svd_b2_bt_swarms (
    swarm_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    info_hash_sha256 TEXT NOT NULL,
    tracker_url TEXT NOT NULL,
    webseed_url TEXT NOT NULL,
    private_tracker_tls INTEGER NOT NULL DEFAULT 1 CHECK (private_tracker_tls IN (0, 1)),
    route_mode TEXT NOT NULL DEFAULT 'direct_hybrid',
    peer_quality_score REAL NOT NULL DEFAULT 0.0,
    piece_size_bytes INTEGER NOT NULL DEFAULT 262144 CHECK (piece_size_bytes > 0),
    piece_hashes_json TEXT NOT NULL DEFAULT '[]',
    bytes_total INTEGER NOT NULL CHECK (bytes_total > 0),
    bytes_from_peers INTEGER NOT NULL DEFAULT 0 CHECK (bytes_from_peers >= 0),
    bytes_from_webseed INTEGER NOT NULL DEFAULT 0 CHECK (bytes_from_webseed >= 0),
    origin_offload_pct REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_bt_swarms_tenant
    ON svd_b2_bt_swarms (tenant_id, deleted, created_at);

CREATE TABLE IF NOT EXISTS svd_b2_bt_pieces (
    piece_record_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    piece_index INTEGER NOT NULL CHECK (piece_index >= 0),
    source TEXT NOT NULL CHECK (source IN ('peer', 'webseed')),
    byte_length INTEGER NOT NULL CHECK (byte_length > 0),
    verified_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (swarm_id, piece_index),
    FOREIGN KEY (swarm_id) REFERENCES svd_b2_bt_swarms(swarm_id) ON DELETE CASCADE
);

-- R13-F47: Creator OAuth Archive Importer + Encrypted OAuth Token Vault
CREATE TABLE IF NOT EXISTS svd_b2_oauth_archives (
    archive_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('youtube', 'vimeo')),
    channel_id TEXT NOT NULL,
    consent_scope TEXT NOT NULL,
    consent_granted INTEGER NOT NULL DEFAULT 1 CHECK (consent_granted IN (0, 1)),
    sync_cursor TEXT NOT NULL DEFAULT 'initial',
    items_synced INTEGER NOT NULL DEFAULT 0 CHECK (items_synced >= 0),
    auto_tags_json TEXT NOT NULL DEFAULT '[]',
    quota_remaining INTEGER NOT NULL DEFAULT 10000 CHECK (quota_remaining >= 0),
    status TEXT NOT NULL DEFAULT 'ready',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_oauth_archives_tenant
    ON svd_b2_oauth_archives (tenant_id, deleted, created_at);

CREATE TABLE IF NOT EXISTS svd_b2_oauth_tokens (
    token_id TEXT PRIMARY KEY,
    archive_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    state_hmac TEXT NOT NULL,
    pkce_challenge TEXT NOT NULL,
    encrypted_access_token TEXT,
    encrypted_refresh_token TEXT,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (archive_id) REFERENCES svd_b2_oauth_archives(archive_id) ON DELETE CASCADE
);

-- R13-F48: Growing-File Live Stream Ingest + Parsed MP4 moof Segments
CREATE TABLE IF NOT EXISTS svd_b2_live_ingests (
    ingest_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    stream_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    moof_sequence INTEGER NOT NULL DEFAULT 0 CHECK (moof_sequence >= 0),
    committed_bytes INTEGER NOT NULL DEFAULT 0 CHECK (committed_bytes >= 0),
    checkpoint_sha256 TEXT NOT NULL,
    ingest_to_edit_ms REAL NOT NULL DEFAULT 0.0,
    qc_glitch_flagged INTEGER NOT NULL DEFAULT 0 CHECK (qc_glitch_flagged IN (0, 1)),
    qc_notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ingesting',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_live_ingests_tenant
    ON svd_b2_live_ingests (tenant_id, deleted, created_at);

CREATE TABLE IF NOT EXISTS svd_b2_live_segments (
    segment_id TEXT PRIMARY KEY,
    ingest_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    moof_sequence INTEGER NOT NULL CHECK (moof_sequence >= 1),
    byte_offset INTEGER NOT NULL CHECK (byte_offset >= 0),
    byte_length INTEGER NOT NULL CHECK (byte_length > 0),
    box_format TEXT NOT NULL DEFAULT 'iso_bmff_moof',
    segment_sha256 TEXT NOT NULL,
    qc_passed INTEGER NOT NULL DEFAULT 1 CHECK (qc_passed IN (0, 1)),
    created_at TEXT NOT NULL,
    UNIQUE (ingest_id, moof_sequence),
    FOREIGN KEY (ingest_id) REFERENCES svd_b2_live_ingests(ingest_id) ON DELETE CASCADE
);

-- R13-F49: R08 Client-Side E2EE Streaming + Authenticated Encrypted Chunks
CREATE TABLE IF NOT EXISTS svd_b2_e2ee_streams (
    stream_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    cipher_suite TEXT NOT NULL DEFAULT 'xchacha20_poly1305_envelope',
    kms_key_id TEXT NOT NULL,
    wrapped_dek_hex TEXT NOT NULL,
    chunks_encrypted INTEGER NOT NULL DEFAULT 0 CHECK (chunks_encrypted >= 0),
    plaintext_bytes INTEGER NOT NULL DEFAULT 0 CHECK (plaintext_bytes >= 0),
    last_ciphertext_sha256 TEXT,
    last_nonce_hex TEXT,
    cpu_overhead_pct REAL NOT NULL DEFAULT 0.0,
    zero_knowledge INTEGER NOT NULL DEFAULT 1 CHECK (zero_knowledge = 1),
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_e2ee_streams_tenant
    ON svd_b2_e2ee_streams (tenant_id, deleted, created_at);

CREATE TABLE IF NOT EXISTS svd_b2_e2ee_chunks (
    chunk_record_id TEXT PRIMARY KEY,
    stream_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL CHECK (chunk_index >= 1),
    nonce_hex TEXT NOT NULL,
    aad TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    auth_tag_hex TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    plaintext_len INTEGER NOT NULL CHECK (plaintext_len > 0),
    created_at TEXT NOT NULL,
    UNIQUE (stream_id, chunk_index),
    FOREIGN KEY (stream_id) REFERENCES svd_b2_e2ee_streams(stream_id) ON DELETE CASCADE
);

-- R13-F50: Adaptive Multi-Mirror Failover + Probe History
CREATE TABLE IF NOT EXISTS svd_b2_mirror_pools (
    pool_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    expected_etag TEXT NOT NULL,
    manifest_signature_hex TEXT NOT NULL,
    mirrors_json TEXT NOT NULL,
    active_mirror_url TEXT NOT NULL,
    ewma_latency_ms REAL NOT NULL DEFAULT 0.0,
    failover_count INTEGER NOT NULL DEFAULT 0 CHECK (failover_count >= 0),
    last_swap_ms REAL NOT NULL DEFAULT 0.0,
    anomaly_score REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'healthy',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b2_mirror_pools_tenant
    ON svd_b2_mirror_pools (tenant_id, deleted, created_at);

CREATE TABLE IF NOT EXISTS svd_b2_mirror_probes (
    probe_id TEXT PRIMARY KEY,
    pool_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    mirror_url TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    observed_latency_ms REAL NOT NULL,
    observed_etag TEXT NOT NULL,
    stale_etag INTEGER NOT NULL DEFAULT 0 CHECK (stale_etag IN (0, 1)),
    healthy INTEGER NOT NULL DEFAULT 1 CHECK (healthy IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (pool_id) REFERENCES svd_b2_mirror_pools(pool_id) ON DELETE CASCADE
);

-- Newly reviewed F46 manifests only. Legacy transfer counters are not evidence.
CREATE TABLE IF NOT EXISTS svd_b2_f46_review_owners (
    swarm_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tracker_digest TEXT NOT NULL,
    webseed_digest TEXT NOT NULL,
    FOREIGN KEY (swarm_id) REFERENCES svd_b2_bt_swarms(swarm_id)
);
CREATE INDEX IF NOT EXISTS idx_b2_f46_review_owner
    ON svd_b2_f46_review_owners(tenant_id, actor_id, swarm_id);

-- F47 local, owner-supplied metadata only; no provider credential adoption.
CREATE TABLE IF NOT EXISTS svd_b2_f47_local_owners (
    archive_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    local_limit INTEGER NOT NULL CHECK(local_limit BETWEEN 1 AND 10000),
    local_permission INTEGER NOT NULL CHECK(local_permission IN (0,1)),
    FOREIGN KEY(archive_id) REFERENCES svd_b2_oauth_archives(archive_id)
);
CREATE INDEX IF NOT EXISTS idx_b2_f47_owner
    ON svd_b2_f47_local_owners(tenant_id,actor_id,archive_id);
CREATE TABLE IF NOT EXISTS svd_b2_f47_local_items (
    archive_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    title TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(archive_id,item_id),
    FOREIGN KEY(archive_id) REFERENCES svd_b2_f47_local_owners(archive_id)
);

-- F48 retained private local fragments, committed atomically with checkpoints.
CREATE TABLE IF NOT EXISTS svd_b2_f48_local_owners (
    ingest_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    locator_digest TEXT NOT NULL,
    FOREIGN KEY(ingest_id) REFERENCES svd_b2_live_ingests(ingest_id)
);
CREATE INDEX IF NOT EXISTS idx_b2_f48_review_owner
    ON svd_b2_f48_local_owners(tenant_id,actor_id,ingest_id);
CREATE TABLE IF NOT EXISTS svd_b2_f48_retained_segments (
    segment_id TEXT PRIMARY KEY,
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 33 AND 1048576),
    FOREIGN KEY(segment_id) REFERENCES svd_b2_live_segments(segment_id)
);

-- F49 opaque client-encrypted bytes, separate from legacy server-key claims.
CREATE TABLE IF NOT EXISTS svd_b2_f49_streams (
    stream_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    client_key_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    ciphertext_bytes INTEGER NOT NULL DEFAULT 0,
    retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id,actor_id,client_key_id)
);
CREATE INDEX IF NOT EXISTS idx_b2_f49_owner ON svd_b2_f49_streams(tenant_id,actor_id,retired);
CREATE TABLE IF NOT EXISTS svd_b2_f49_chunks (
    stream_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL CHECK(chunk_index BETWEEN 1 AND 4096),
    nonce BLOB NOT NULL CHECK(length(nonce)=12),
    ciphertext BLOB NOT NULL CHECK(length(ciphertext) BETWEEN 17 AND 262160),
    ciphertext_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(stream_id,chunk_index),
    UNIQUE(stream_id,nonce),
    FOREIGN KEY(stream_id) REFERENCES svd_b2_f49_streams(stream_id)
);

-- F50 owner-scoped local fixture receipts; never live mirror health.
CREATE TABLE IF NOT EXISTS svd_b2_f50_reviews (
    review_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    expected_size INTEGER NOT NULL,
    candidates_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS svd_b2_f50_checks (
    review_id TEXT NOT NULL REFERENCES svd_b2_f50_reviews(review_id) ON DELETE CASCADE,
    candidate TEXT NOT NULL,
    observed_sha256 TEXT NOT NULL,
    observed_size INTEGER NOT NULL,
    matched INTEGER NOT NULL CHECK (matched IN (0, 1)),
    PRIMARY KEY (review_id, candidate)
);
