-- Rric00 Evidence-Driven Security Validation Platform
-- Migration 005 Down: Revert artifact_sha to CHAR(64)

ALTER TABLE audit_ledger 
    ALTER COLUMN artifact_sha TYPE CHAR(64);
