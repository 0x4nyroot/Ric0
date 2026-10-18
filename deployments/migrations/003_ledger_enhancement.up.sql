-- Rric00 Evidence-Driven Security Validation Platform
-- Migration 003: WORM Audit Ledger Schema Enhancement

ALTER TABLE audit_ledger 
    ADD COLUMN IF NOT EXISTS artifact_sha VARCHAR(64) NOT NULL DEFAULT '';

ALTER TABLE audit_ledger 
    ADD COLUMN IF NOT EXISTS payload_data TEXT;
