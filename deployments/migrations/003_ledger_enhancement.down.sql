-- Rollback Migration 003: WORM Audit Ledger Schema Enhancement

ALTER TABLE audit_ledger 
    DROP COLUMN IF EXISTS payload_data;

ALTER TABLE audit_ledger 
    DROP COLUMN IF EXISTS artifact_sha;
