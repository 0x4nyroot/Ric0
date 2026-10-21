-- deployments/migrations/007_scope_revocations.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)
-- Scope Revocation List (CRL/SRL) persistence for in-band and out-of-band killswitch enforcement.

BEGIN;

CREATE TABLE IF NOT EXISTS scope_revocations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id VARCHAR(128) NOT NULL,
    scope_id VARCHAR(128) NOT NULL,
    reason TEXT NOT NULL,
    revoked_by VARCHAR(128) NOT NULL DEFAULT 'operator',
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    signature BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_scope_revocations_task ON scope_revocations(task_id);
CREATE INDEX idx_scope_revocations_scope ON scope_revocations(scope_id);
CREATE INDEX idx_scope_revocations_revoked_at ON scope_revocations(revoked_at);

COMMENT ON TABLE scope_revocations IS 'Emergency scope revocation records tracking terminated task authorizations';
COMMENT ON COLUMN scope_revocations.task_id IS 'Unique task identifier revoked by operator or security gate';
COMMENT ON COLUMN scope_revocations.signature IS 'Control Plane Ed25519 signature authenticating revocation order';

COMMIT;
