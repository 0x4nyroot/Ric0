-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Plugin Catalog Schema (Target Port: 5099)

CREATE TABLE IF NOT EXISTS plugins (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(32) NOT NULL,
    category VARCHAR(64) NOT NULL,
    mitre_tactic VARCHAR(64) NOT NULL,
    mitre_technique_id VARCHAR(32) NOT NULL,
    privileges_required VARCHAR(16) NOT NULL,
    reversibility VARCHAR(16) NOT NULL,
    impact_level VARCHAR(16) NOT NULL,
    manifest_yaml TEXT NOT NULL,
    sha256_checksum CHAR(64) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_plugins_mitre_technique_id ON plugins (mitre_technique_id);
CREATE INDEX IF NOT EXISTS idx_plugins_category ON plugins (category);
CREATE INDEX IF NOT EXISTS idx_plugins_is_active ON plugins (is_active);
