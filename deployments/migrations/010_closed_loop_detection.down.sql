-- deployments/migrations/010_closed_loop_detection.down.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)

BEGIN;

DROP TABLE IF EXISTS detection_records CASCADE;

ALTER TABLE validation_runs DROP COLUMN IF EXISTS detection_verdict;
ALTER TABLE validation_runs DROP COLUMN IF EXISTS detection_dossier_hash;
ALTER TABLE validation_runs DROP COLUMN IF EXISTS detection_correlated_at;

COMMIT;
