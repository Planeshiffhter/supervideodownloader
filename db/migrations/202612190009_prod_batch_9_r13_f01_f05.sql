-- Batch 9 (R13-F01 through R13-F05 — Tracker #1 4-Layer Production Upgrade)
-- Features:
--   R13-F01: Multi-Stream HTTP/3 & QUIC Accelerator
--   R13-F02: Resumable BLAKE3 Weight/Dataset Fetcher
--   R13-F03: HLS/DASH Encrypted Stream Assembler
--   R13-F04: Authenticated Browser Cookie Bridge
--   R13-F05: Headless JSON-RPC Daemon SDK

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b9_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b9_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_svd_b9_usage_tenant_feature
    ON svd_b9_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b9_cloudevents_outbox (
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

CREATE INDEX IF NOT EXISTS idx_svd_b9_ce_tenant_type
    ON svd_b9_cloudevents_outbox (tenant_id, event_type, created_at);

-- ============================================================================
-- R13-F01: Multi-Stream HTTP/3 & QUIC Accelerator
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f01_state_f01 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    target_url TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'http3_quic',
    stream_count INTEGER NOT NULL DEFAULT 8,
    dag_nodes_json TEXT NOT NULL,
    dag_edges_json TEXT NOT NULL,
    topo_order_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f01_tenant_status
    ON supervideodownloader_core_f01_state_f01 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b9_f01_stream_segments (
    segment_id TEXT PRIMARY KEY,
    transfer_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    segment_index INTEGER NOT NULL,
    byte_start INTEGER NOT NULL,
    byte_end INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (transfer_id) REFERENCES supervideodownloader_core_f01_state_f01(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f01_segments_transfer
    ON svd_b9_f01_stream_segments (tenant_id, transfer_id, segment_index);

-- ============================================================================
-- R13-F02: Resumable BLAKE3 Weight/Dataset Fetcher
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f02_state_f02 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    source_url TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    total_bytes INTEGER NOT NULL,
    chunk_size_bytes INTEGER NOT NULL,
    worker_concurrency INTEGER NOT NULL DEFAULT 8,
    expected_blake2b_256 TEXT NOT NULL,
    bytes_verified INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'queued',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f02_tenant_status
    ON supervideodownloader_core_f02_state_f02 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b9_f02_chunk_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    fetch_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    byte_length INTEGER NOT NULL,
    blake2b_256 TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (fetch_id) REFERENCES supervideodownloader_core_f02_state_f02(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f02_chunks_fetch
    ON svd_b9_f02_chunk_checkpoints (tenant_id, fetch_id, chunk_index);

-- ============================================================================
-- R13-F03: HLS/DASH Encrypted Stream Assembler
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f03_state_f03 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    manifest_url TEXT NOT NULL,
    stream_format TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    lamport_clock INTEGER NOT NULL DEFAULT 0,
    compacted_segments INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'initialized',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f03_tenant_status
    ON supervideodownloader_core_f03_state_f03 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b9_f03_stream_deltas (
    delta_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    lamport_clock INTEGER NOT NULL,
    segment_sha256 TEXT NOT NULL,
    mac_hmac TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    compacted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES supervideodownloader_core_f03_state_f03(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f03_deltas_session
    ON svd_b9_f03_stream_deltas (tenant_id, session_id, sequence_num);

-- ============================================================================
-- R13-F04: Authenticated Browser Cookie Bridge
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f04_state_f04 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    target_domain TEXT NOT NULL,
    browser_family TEXT NOT NULL,
    confidence_score REAL NOT NULL DEFAULT 0.95,
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f04_tenant_domain
    ON supervideodownloader_core_f04_state_f04 (tenant_id, target_domain, status);

CREATE TABLE IF NOT EXISTS svd_b9_f04_cookie_grants (
    grant_id TEXT PRIMARY KEY,
    bridge_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    cookie_name TEXT NOT NULL,
    cookie_scope_domain TEXT NOT NULL,
    sealed_digest_hmac TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (bridge_id) REFERENCES supervideodownloader_core_f04_state_f04(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f04_grants_bridge
    ON svd_b9_f04_cookie_grants (tenant_id, bridge_id, revoked);

-- ============================================================================
-- R13-F05: Headless JSON-RPC Daemon SDK
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_core_f05_state_f05 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    daemon_name TEXT NOT NULL,
    policy_nodes_json TEXT NOT NULL,
    policy_edges_json TEXT NOT NULL,
    policy_order_json TEXT NOT NULL,
    allowed_methods_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL DEFAULT '{}',
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f05_tenant_status
    ON supervideodownloader_core_f05_state_f05 (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS svd_b9_f05_rpc_audit_chain (
    entry_id TEXT PRIMARY KEY,
    daemon_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    rpc_method TEXT NOT NULL,
    request_id TEXT NOT NULL,
    params_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (daemon_id) REFERENCES supervideodownloader_core_f05_state_f05(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b9_f05_audit_daemon
    ON svd_b9_f05_rpc_audit_chain (tenant_id, daemon_id, created_at);
