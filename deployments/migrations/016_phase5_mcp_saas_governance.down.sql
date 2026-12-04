-- deployments/migrations/016_phase5_mcp_saas_governance.down.sql
-- Rollback for Phase 5 MCP Governance, Encrypted Auth Profiles, SaaS Sessions, Schedules & Webhooks.

BEGIN;

DROP TABLE IF EXISTS public.drift_baselines;
DROP TABLE IF EXISTS public.alert_webhooks;
DROP TABLE IF EXISTS public.validation_schedules;
DROP TABLE IF EXISTS public.saas_audit_sessions;
DROP TABLE IF EXISTS public.auth_profiles;
DROP TABLE IF EXISTS public.scope_policies;

COMMIT;
