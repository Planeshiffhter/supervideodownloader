-- Batch 14 Production Migration: R13-F26 through R13-F30 (Issue #1)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS svd_batch14_idempotency (
    tenant_id TEXT NOT NULL,
    feature_code TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feature_code, idempotency_key)
);

CREATE TABLE IF NOT EXISTS svd_batch14_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_b14_ledger_tenant
    ON svd_batch14_usage_ledger (tenant_id, feature_code, created_at);

CREATE TABLE IF NOT EXISTS svd_batch14_cloudevents (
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

CREATE INDEX IF NOT EXISTS idx_b14_ce_tenant
    ON svd_batch14_cloudevents (tenant_id, feature_code, event_time);

-- ============================================================================
-- R13-F26: R25 Branded Email Edge & Inbound Reply Pipe
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_email_domains_f26 (
    domain_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    dkim_selector TEXT NOT NULL DEFAULT 'svd2026',
    mta_sts_mode TEXT NOT NULL DEFAULT 'enforce',
    reply_webhook_secret_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_verification',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, domain_name)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_comms_delivery_log_f26 (
    delivery_id TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_sha256 TEXT NOT NULL,
    dkim_signature_hmac TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft_metadata',
    created_at TEXT NOT NULL,
    FOREIGN KEY (domain_id)
        REFERENCES supervideodownloader_email_domains_f26 (domain_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f26_delivery_domain
    ON supervideodownloader_comms_delivery_log_f26 (tenant_id, domain_id, created_at);

-- ============================================================================
-- R13-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_sso_providers_f27 (
    provider_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    issuer_url TEXT NOT NULL,
    client_id TEXT NOT NULL,
    secret_salt_hex TEXT NOT NULL,
    secret_pbkdf2_hex TEXT NOT NULL,
    scim_enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending_verification',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, issuer_url)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_enterprise_scim_sync_f27 (
    sync_id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    scim_group TEXT NOT NULL,
    rebac_relation TEXT NOT NULL,
    rebac_object TEXT NOT NULL,
    member_subjects_json TEXT NOT NULL DEFAULT '[]',
    prev_audit_hash TEXT NOT NULL,
    audit_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (provider_id)
        REFERENCES supervideodownloader_sso_providers_f27 (provider_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f27_scim_provider
    ON supervideodownloader_enterprise_scim_sync_f27 (tenant_id, provider_id, created_at);

-- Preserve local audit history across provider retirement; database-owner
-- tampering still requires independently anchored evidence.
CREATE TRIGGER IF NOT EXISTS f27_audit_no_update
BEFORE UPDATE ON supervideodownloader_enterprise_scim_sync_f27
BEGIN
    SELECT RAISE(ABORT, 'F27 audit records are append-only');
END;

CREATE TRIGGER IF NOT EXISTS f27_audit_no_delete
BEFORE DELETE ON supervideodownloader_enterprise_scim_sync_f27
BEGIN
    SELECT RAISE(ABORT, 'F27 audit records are append-only');
END;

CREATE TRIGGER IF NOT EXISTS f27_audit_same_tenant
BEFORE INSERT ON supervideodownloader_enterprise_scim_sync_f27
WHEN NOT EXISTS (
    SELECT 1 FROM supervideodownloader_sso_providers_f27
    WHERE tenant_id=NEW.tenant_id AND provider_id=NEW.provider_id
)
BEGIN
    SELECT RAISE(ABORT, 'F27 audit provider tenant mismatch');
END;

-- ============================================================================
-- R13-F28: R42 LightRAG Multi-Hop Context Enrichment
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_graph_sync_entities_f28 (
    entity_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    attributes_json TEXT NOT NULL DEFAULT '{}',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, entity_key)
);

CREATE TABLE IF NOT EXISTS supervideodownloader_graph_edges_f28 (
    edge_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_entity_id TEXT NOT NULL,
    target_entity_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    is_hierarchical INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, source_entity_id, target_entity_id, relation_type),
    FOREIGN KEY (source_entity_id)
        REFERENCES supervideodownloader_graph_sync_entities_f28 (entity_id)
        ON DELETE CASCADE,
    FOREIGN KEY (target_entity_id)
        REFERENCES supervideodownloader_graph_sync_entities_f28 (entity_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f28_edges_source
    ON supervideodownloader_graph_edges_f28 (tenant_id, source_entity_id);

-- ============================================================================
-- R13-F29: R02 Multilingual TTS & R10 Voice Command Mode
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_audio_media_sessions_f29 (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    locale TEXT NOT NULL,
    voice_id TEXT NOT NULL,
    codec TEXT NOT NULL DEFAULT 'opus',
    sample_rate_hz INTEGER NOT NULL DEFAULT 24000,
    vad_threshold REAL NOT NULL DEFAULT 0.5,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    audio_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS supervideodownloader_voice_commands_f29 (
    command_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    transcript TEXT NOT NULL,
    parsed_intent TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0,
    vad_speech_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id)
        REFERENCES supervideodownloader_audio_media_sessions_f29 (session_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f29_cmds_session
    ON supervideodownloader_voice_commands_f29 (tenant_id, session_id, created_at);

-- ============================================================================
-- R13-F30: R34 Neural OCR & R43 Attachment Ingestion
-- ============================================================================

CREATE TABLE IF NOT EXISTS supervideodownloader_ocr_extraction_jobs_f30 (
    job_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    routed_engine TEXT NOT NULL,
    avg_confidence REAL NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 1,
    markdown_output TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'review_required',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS supervideodownloader_ocr_page_boxes_f30 (
    box_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    page_num INTEGER NOT NULL,
    text_token TEXT NOT NULL,
    confidence REAL NOT NULL,
    bbox_json TEXT NOT NULL,
    FOREIGN KEY (job_id)
        REFERENCES supervideodownloader_ocr_extraction_jobs_f30 (job_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f30_boxes_job
    ON supervideodownloader_ocr_page_boxes_f30 (tenant_id, job_id, page_num);
