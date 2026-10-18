-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Initial Schema (Target Port: 5099)

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Multi-Tenant Workspaces
CREATE TABLE IF NOT EXISTS workspaces (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(128) NOT NULL,
    client_organization VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Authorized Scopes (Fail-Closed Boundaries)
CREATE TABLE IF NOT EXISTS scopes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    allowed_cidrs JSONB NOT NULL,
    blacklisted_ips JSONB NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    signing_pubkey TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Targets
CREATE TABLE IF NOT EXISTS targets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scope_id UUID NOT NULL REFERENCES scopes(id) ON DELETE RESTRICT,
    ip_address INET NOT NULL,
    hostname VARCHAR(256),
    os_type VARCHAR(64) NOT NULL DEFAULT 'linux',
    arch VARCHAR(32) NOT NULL DEFAULT 'x86_64',
    last_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Campaigns
CREATE TABLE IF NOT EXISTS campaigns (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    mitre_profile VARCHAR(128),
    status VARCHAR(32) NOT NULL DEFAULT 'CREATED',
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Validation Runs
CREATE TABLE IF NOT EXISTS validation_runs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE RESTRICT,
    plugin_id VARCHAR(128) NOT NULL,
    current_state VARCHAR(64) NOT NULL DEFAULT 'STATE_PENDING',
    duration_ms INT DEFAULT 0,
    cleanup_verified BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

-- 6. Evidence Artifacts
CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    run_id UUID NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    artifact_type VARCHAR(64) NOT NULL,
    raw_output TEXT,
    sha256_digest CHAR(64) NOT NULL,
    metadata JSONB,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Tamper-Evident WORM Audit Ledger
CREATE TABLE IF NOT EXISTS audit_ledger (
    sequence_id BIGSERIAL PRIMARY KEY,
    run_id UUID REFERENCES validation_runs(id) ON DELETE RESTRICT,
    event_type VARCHAR(64) NOT NULL,
    prev_block_hash CHAR(64) NOT NULL,
    current_block_hash CHAR(64) NOT NULL,
    block_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_validation_runs_state ON validation_runs(current_state);
CREATE INDEX IF NOT EXISTS idx_validation_runs_target ON validation_runs(target_id);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_artifacts(sha256_digest);
CREATE INDEX IF NOT EXISTS idx_audit_ledger_seq ON audit_ledger(sequence_id);
