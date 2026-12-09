-- deployments/migrations/017_scan_checkpoints.down.sql
BEGIN;

DROP INDEX IF EXISTS idx_scan_checkpoints_target;
DROP TABLE IF EXISTS public.scan_checkpoints;

COMMIT;
