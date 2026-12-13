-- deployments/migrations/017_scan_checkpoints.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099
-- Adds durable checkpoint & sharding state for resumable and distributed autonomous web/API scans.

BEGIN;

CREATE TABLE IF NOT EXISTS public.scan_checkpoints (
    scan_id          TEXT PRIMARY KEY,
    workspace_id     UUID REFERENCES public.workspaces(id) ON DELETE SET NULL,
    target_host      TEXT NOT NULL,
    target_port      INTEGER NOT NULL CHECK (target_port <> 5432 AND target_port BETWEEN 1 AND 65535),
    use_tls          BOOLEAN NOT NULL DEFAULT FALSE,
    scan_profile     TEXT NOT NULL DEFAULT 'full_exploit',
    shard_index      INTEGER NOT NULL DEFAULT 0,
    shard_total      INTEGER NOT NULL DEFAULT 1,
    completed_phases JSONB NOT NULL DEFAULT '{}'::jsonb,
    surface_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    waf_report_json  JSONB,
    findings_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_checkpoints_target
    ON public.scan_checkpoints (target_host, target_port, updated_at DESC);

COMMIT;
