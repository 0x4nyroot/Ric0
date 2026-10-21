-- deployments/migrations/007_scope_revocations.down.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)
-- Rollback migration 007 (Drop scope_revocations table)

BEGIN;

DROP TABLE IF EXISTS scope_revocations CASCADE;

COMMIT;
