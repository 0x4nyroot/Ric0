-- deployments/migrations/006_worm_object_storage.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)
-- Decouples raw_output BLOB from PostgreSQL and establishes tamper-proof S3 WORM vault references.

BEGIN;

ALTER TABLE evidence_artifacts
    DROP COLUMN IF EXISTS raw_output,
    ADD COLUMN storage_backend VARCHAR(32) NOT NULL DEFAULT 's3_worm',
    ADD COLUMN bucket_name VARCHAR(128) NOT NULL DEFAULT 'rric00-evidence-vault',
    ADD COLUMN object_key VARCHAR(512) NOT NULL DEFAULT '',
    ADD COLUMN content_type VARCHAR(64) NOT NULL DEFAULT 'application/octet-stream',
    ADD COLUMN size_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN s3_etag VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN s3_version_id VARCHAR(128),
    ADD COLUMN worm_retention_until TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '365 days'),
    ADD COLUMN worm_lock_mode VARCHAR(32) NOT NULL DEFAULT 'COMPLIANCE',
    ADD COLUMN legal_hold_active BOOLEAN NOT NULL DEFAULT FALSE;

-- Ensure legacy rows have unique object keys before applying unique constraint
UPDATE evidence_artifacts SET object_key = 'legacy/' || id::text WHERE object_key = '';

ALTER TABLE evidence_artifacts
    ADD CONSTRAINT uq_evidence_object_key UNIQUE (bucket_name, object_key);

CREATE INDEX idx_evidence_retention ON evidence_artifacts(worm_retention_until);
CREATE INDEX idx_evidence_storage_backend ON evidence_artifacts(storage_backend);

ALTER TABLE audit_ledger
    ADD COLUMN IF NOT EXISTS attestation_public_key VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS attestation_signature VARCHAR(128) NOT NULL DEFAULT '';

COMMENT ON COLUMN evidence_artifacts.object_key IS 'S3 WORM object key path (e.g. runs/{run_id}/{type}_{ts}.bin)';
COMMENT ON COLUMN evidence_artifacts.sha256_digest IS 'Cryptographic SHA-256 digest of object payload; strictly bound to WORM audit ledger';
COMMENT ON COLUMN evidence_artifacts.worm_lock_mode IS 'S3 Object Lock retention mode (strictly COMPLIANCE)';

COMMIT;
