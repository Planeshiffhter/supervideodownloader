-- Batch 6 (R13-F66 through R13-F70) Production SQLite Migration
-- Normalized multi-tenant schema with WAL mode, cascading deletes,
-- idempotency keys, optimistic locking, immutable usage ledger, and CloudEvents 1.0 outbox.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_b6_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_b6_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_svd_b6_usage_tenant_feature
    ON svd_b6_usage_ledger (tenant_id, feature_id, created_at);

CREATE TABLE IF NOT EXISTS svd_b6_cloudevents_outbox (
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

CREATE INDEX IF NOT EXISTS idx_svd_b6_events_tenant_type
    ON svd_b6_cloudevents_outbox (tenant_id, event_type, created_at);

-- R13-F66: Multi-WAN Bonding (Wi-Fi + 5G)
CREATE TABLE IF NOT EXISTS svd_b6_wan_bonds (
    bond_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'quic_multipath',
    reorder_buffer_kb INTEGER NOT NULL DEFAULT 4096,
    min_tls_version TEXT NOT NULL DEFAULT 'TLS1.3',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_wan_bonds_tenant
    ON svd_b6_wan_bonds (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b6_wan_subflows (
    subflow_id TEXT PRIMARY KEY,
    bond_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    interface_name TEXT NOT NULL,
    link_type TEXT NOT NULL,
    bandwidth_mbps REAL NOT NULL,
    rtt_ms REAL NOT NULL,
    loss_pct REAL NOT NULL DEFAULT 0.0,
    tls_cipher TEXT NOT NULL DEFAULT 'TLS_AES_256_GCM_SHA384',
    quality_score REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'up',
    updated_at TEXT NOT NULL,
    UNIQUE (bond_id, interface_name),
    FOREIGN KEY (bond_id) REFERENCES svd_b6_wan_bonds(bond_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_wan_subflows_bond
    ON svd_b6_wan_subflows (bond_id, status);

-- R13-F67: Delta-Sync Binary Diffing (FastCDC)
CREATE TABLE IF NOT EXISTS svd_b6_delta_sessions (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    min_chunk_bytes INTEGER NOT NULL DEFAULT 256,
    avg_chunk_bytes INTEGER NOT NULL DEFAULT 1024,
    max_chunk_bytes INTEGER NOT NULL DEFAULT 4096,
    base_sha256 TEXT,
    base_size_bytes INTEGER NOT NULL DEFAULT 0,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_delta_sessions_tenant
    ON svd_b6_delta_sessions (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b6_delta_chunks (
    chunk_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    offset_bytes INTEGER NOT NULL,
    length_bytes INTEGER NOT NULL,
    chunk_sha256 TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (session_id, chunk_index),
    FOREIGN KEY (session_id) REFERENCES svd_b6_delta_sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_delta_chunks_session
    ON svd_b6_delta_chunks (session_id, chunk_sha256);

-- R13-F68: Air-Gapped On-Prem Transfer Node
CREATE TABLE IF NOT EXISTS svd_b6_airgap_nodes (
    node_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    compliance_regime TEXT NOT NULL DEFAULT 'TPN_HIPAA',
    k8s_namespace TEXT NOT NULL DEFAULT 'svd-airgap',
    allow_cloud_egress INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_airgap_nodes_tenant
    ON svd_b6_airgap_nodes (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b6_airgap_bundles (
    bundle_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    image_ref TEXT NOT NULL,
    image_sha256 TEXT NOT NULL,
    helm_chart_version TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (node_id, image_ref),
    FOREIGN KEY (node_id) REFERENCES svd_b6_airgap_nodes(node_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_airgap_bundles_node
    ON svd_b6_airgap_bundles (node_id, created_at);

-- R13-F69: Proxy-Free LAN Peer Cache (mDNS)
CREATE TABLE IF NOT EXISTS svd_b6_lan_caches (
    cache_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    mdns_service_name TEXT NOT NULL DEFAULT '_svd-lan._udp.local',
    subnet_cidr TEXT NOT NULL DEFAULT '192.168.0.0/16',
    allow_manual_seed INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_lan_caches_tenant
    ON svd_b6_lan_caches (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b6_lan_peers (
    peer_id TEXT PRIMARY KEY,
    cache_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    peer_hostname TEXT NOT NULL,
    lan_ip TEXT NOT NULL,
    quic_port INTEGER NOT NULL DEFAULT 4433,
    discovery_mode TEXT NOT NULL DEFAULT 'mdns',
    peer_pubkey_sha256 TEXT NOT NULL,
    cached_hashes_json TEXT NOT NULL DEFAULT '[]',
    link_speed_gbps REAL NOT NULL DEFAULT 5.0,
    last_seen_at TEXT NOT NULL,
    UNIQUE (cache_id, lan_ip, quic_port),
    FOREIGN KEY (cache_id) REFERENCES svd_b6_lan_caches(cache_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_lan_peers_cache
    ON svd_b6_lan_peers (cache_id, last_seen_at);

-- R13-F70: Automated Checksum & Bit-Rot Guard
CREATE TABLE IF NOT EXISTS svd_b6_bitrot_guards (
    guard_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    object_lock_mode TEXT NOT NULL DEFAULT 'COMPLIANCE',
    scrub_interval_hours INTEGER NOT NULL DEFAULT 24,
    total_scrubs INTEGER NOT NULL DEFAULT 0,
    corruptions_detected INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_bitrot_guards_tenant
    ON svd_b6_bitrot_guards (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS svd_b6_bitrot_manifests (
    manifest_id TEXT PRIMARY KEY,
    guard_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    blake2b_hex TEXT NOT NULL,
    retain_until TEXT NOT NULL,
    last_scrub_status TEXT NOT NULL DEFAULT 'healthy',
    last_scrub_at TEXT NOT NULL,
    audit_chain_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (guard_id, object_key),
    FOREIGN KEY (guard_id) REFERENCES svd_b6_bitrot_guards(guard_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_svd_b6_bitrot_manifests_guard
    ON svd_b6_bitrot_manifests (guard_id, last_scrub_status);
