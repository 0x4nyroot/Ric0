-- Rollback Migration 002: Integrity Constraints and Performance Indexes

-- 1. Drop Indexes
DROP INDEX IF EXISTS idx_audit_timestamp;
DROP INDEX IF EXISTS idx_audit_run;
DROP INDEX IF EXISTS idx_evidence_run;
DROP INDEX IF EXISTS idx_campaigns_status;
DROP INDEX IF EXISTS idx_campaigns_workspace;
DROP INDEX IF EXISTS idx_targets_scope;
DROP INDEX IF EXISTS idx_scopes_workspace;

-- 2. Drop Constraints
ALTER TABLE evidence_artifacts DROP CONSTRAINT IF EXISTS chk_evidence_sha256_len;
ALTER TABLE validation_runs DROP CONSTRAINT IF EXISTS chk_validation_runs_state;
ALTER TABLE campaigns DROP CONSTRAINT IF EXISTS chk_campaigns_status;
ALTER TABLE scopes DROP CONSTRAINT IF EXISTS chk_scopes_time_window;
ALTER TABLE workspaces DROP CONSTRAINT IF EXISTS uq_workspaces_name;
