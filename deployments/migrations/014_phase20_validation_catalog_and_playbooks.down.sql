-- deployments/migrations/014_phase20_validation_catalog_and_playbooks.down.sql
-- Rollback for Phase 20 Schema v3.1, Playbooks, and OAST Interactions (PostgreSQL Port 5099).

BEGIN;

DROP TABLE IF EXISTS public.oast_interactions;
DROP TABLE IF EXISTS public.playbook_step_bindings;
DROP TABLE IF EXISTS public.playbook_runs;
DROP TABLE IF EXISTS public.playbooks;

DROP INDEX IF EXISTS public.idx_plugins_safety_tier;
DROP INDEX IF EXISTS public.idx_plugins_domain_family;

ALTER TABLE public.plugins
    DROP COLUMN IF EXISTS safety_tier,
    DROP COLUMN IF EXISTS execution_layer,
    DROP COLUMN IF EXISTS domain_family,
    DROP COLUMN IF EXISTS schema_version;

COMMIT;
