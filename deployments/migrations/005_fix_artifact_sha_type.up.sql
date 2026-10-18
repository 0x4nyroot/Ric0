-- Rric00 Evidence-Driven Security Validation Platform
-- Migration 005: Fix artifact_sha type from CHAR(64) to VARCHAR(64) to prevent space-padding

ALTER TABLE audit_ledger 
    ALTER COLUMN artifact_sha TYPE VARCHAR(64);

UPDATE audit_ledger 
    SET artifact_sha = TRIM(artifact_sha) 
    WHERE artifact_sha LIKE '% ';
