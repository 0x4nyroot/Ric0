-- deployments/migrations/010_closed_loop_detection.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)
-- Schema migration for Closed-Loop EDR/SIEM Detection Ingestion & Bipartite Security Control Validation

BEGIN;

CREATE TABLE IF NOT EXISTS detection_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    source VARCHAR(32) NOT NULL,
    alert_id VARCHAR(128) NOT NULL,
    alert_title TEXT NOT NULL,
    severity VARCHAR(32) NOT NULL,
    verdict VARCHAR(32) NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    latency_ms BIGINT NOT NULL,
    raw_telemetry JSONB,
    matched_rule TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_detection_records_run_id ON detection_records(run_id);
CREATE INDEX IF NOT EXISTS idx_detection_records_detected_at ON detection_records(detected_at);
CREATE INDEX IF NOT EXISTS idx_detection_records_source ON detection_records(source);
CREATE INDEX IF NOT EXISTS idx_detection_records_verdict ON detection_records(verdict);

ALTER TABLE validation_runs ADD COLUMN IF NOT EXISTS detection_verdict VARCHAR(32) DEFAULT 'PENDING';
ALTER TABLE validation_runs ADD COLUMN IF NOT EXISTS detection_dossier_hash VARCHAR(64);
ALTER TABLE validation_runs ADD COLUMN IF NOT EXISTS detection_correlated_at TIMESTAMPTZ;

COMMIT;
