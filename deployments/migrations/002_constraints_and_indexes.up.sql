-- Rric00 Evidence-Driven Security Validation Platform
-- Migration 002: Integrity Constraints and Performance Indexes

-- 1. Table Constraints
ALTER TABLE workspaces 
    ADD CONSTRAINT uq_workspaces_name UNIQUE (name);

ALTER TABLE scopes 
    ADD CONSTRAINT chk_scopes_time_window CHECK (window_end > window_start);

ALTER TABLE campaigns 
    ADD CONSTRAINT chk_campaigns_status CHECK (status IN ('CREATED', 'ACTIVE', 'PAUSED', 'COMPLETED', 'ABORTED'));

ALTER TABLE validation_runs 
    ADD CONSTRAINT chk_validation_runs_state CHECK (current_state IN (
        'STATE_PENDING',
        'STATE_SCOPE_VALIDATING',
        'STATE_QUEUED',
        'STATE_DISPATCHED',
        'STATE_RUNNING',
        'STATE_EVIDENCE_COLLECTED',
        'STATE_TIMEOUT',
        'STATE_ERROR',
        'STATE_CLEANUP_ORDERED',
        'STATE_COMPLETED',
        'STATE_FAILED',
        'STATE_ABORTED'
    ));

ALTER TABLE evidence_artifacts 
    ADD CONSTRAINT chk_evidence_sha256_len CHECK (length(sha256_digest) = 64);

-- 2. Performance Query Indexes
CREATE INDEX IF NOT EXISTS idx_scopes_workspace ON scopes(workspace_id);
CREATE INDEX IF NOT EXISTS idx_targets_scope ON targets(scope_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_workspace ON campaigns(workspace_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_status ON campaigns(status);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence_artifacts(run_id);
CREATE INDEX IF NOT EXISTS idx_audit_run ON audit_ledger(run_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_ledger(block_timestamp);
