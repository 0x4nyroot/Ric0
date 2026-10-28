-- deployments/migrations/006_worm_object_storage.down.sql
-- Rollback WORM object storage schema for PostgreSQL 16+ on Port 5099

BEGIN;

DROP INDEX IF EXISTS idx_evidence_storage_backend;
DROP INDEX IF EXISTS idx_evidence_retention;

ALTER TABLE evidence_artifacts
    DROP CONSTRAINT IF EXISTS uq_evidence_object_key,
    DROP COLUMN IF EXISTS legal_hold_active,
    DROP COLUMN IF EXISTS worm_lock_mode,
    DROP COLUMN IF EXISTS worm_retention_until,
    DROP COLUMN IF EXISTS s3_version_id,
    DROP COLUMN IF EXISTS s3_etag,
    DROP COLUMN IF EXISTS size_bytes,
    DROP COLUMN IF EXISTS content_type,
    DROP COLUMN IF EXISTS object_key,
    DROP COLUMN IF EXISTS bucket_name,
    DROP COLUMN IF EXISTS storage_backend,
    ADD COLUMN raw_output TEXT NOT NULL DEFAULT '';

ALTER TABLE audit_ledger
    DROP COLUMN IF EXISTS attestation_public_key,
    DROP COLUMN IF EXISTS attestation_signature;

COMMIT;
