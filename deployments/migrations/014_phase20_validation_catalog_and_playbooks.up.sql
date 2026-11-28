-- deployments/migrations/014_phase20_validation_catalog_and_playbooks.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Rule 4.1 Compliance — port 5432 prohibited)
-- Adds Phase 20 Schema v3.1 plugin metadata columns, DAG Playbooks, Playbook Runs, Step Bindings, and OAST Interactions.

BEGIN;

-- 1. Extend public.plugins for Schema v3.1 and longer domain-scoped plugin IDs
ALTER TABLE public.plugins
    ALTER COLUMN id TYPE VARCHAR(128);

ALTER TABLE public.plugins
    ADD COLUMN IF NOT EXISTS schema_version VARCHAR(16) NOT NULL DEFAULT '3.0',
    ADD COLUMN IF NOT EXISTS domain_family VARCHAR(32) NOT NULL DEFAULT 'mitre',
    ADD COLUMN IF NOT EXISTS execution_layer VARCHAR(32) NOT NULL DEFAULT 'native_c_probe',
    ADD COLUMN IF NOT EXISTS safety_tier VARCHAR(32) NOT NULL DEFAULT 'safe_readonly';

CREATE INDEX IF NOT EXISTS idx_plugins_domain_family ON public.plugins (domain_family);
CREATE INDEX IF NOT EXISTS idx_plugins_safety_tier ON public.plugins (safety_tier);

-- 2. DAG Playbook definitions (playbook_001..050)
CREATE TABLE IF NOT EXISTS public.playbooks (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    wave VARCHAR(64) NOT NULL,
    safety_tier VARCHAR(32) NOT NULL DEFAULT 'safe_readonly',
    max_duration_seconds INT NOT NULL DEFAULT 120,
    rollback_policy VARCHAR(32) NOT NULL DEFAULT 'lifo_mandatory',
    definition_yaml TEXT NOT NULL,
    sha256_checksum CHAR(64) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_playbooks_wave ON public.playbooks (wave);
CREATE INDEX IF NOT EXISTS idx_playbooks_safety_tier ON public.playbooks (safety_tier);

-- 3. Playbook execution runs
CREATE TABLE IF NOT EXISTS public.playbook_runs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    playbook_id VARCHAR(64) NOT NULL REFERENCES public.playbooks(id) ON DELETE RESTRICT,
    workspace_id UUID REFERENCES public.workspaces(id) ON DELETE SET NULL,
    scope_id UUID REFERENCES public.scopes(id) ON DELETE RESTRICT,
    target_host VARCHAR(256) NOT NULL,
    target_port INT NOT NULL DEFAULT 80,
    status VARCHAR(32) NOT NULL DEFAULT 'CREATED',
    verdict VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    rollback_executed BOOLEAN NOT NULL DEFAULT FALSE,
    zero_residue_verified BOOLEAN NOT NULL DEFAULT FALSE,
    duration_ms INT NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_playbook_runs_playbook_id ON public.playbook_runs (playbook_id);
CREATE INDEX IF NOT EXISTS idx_playbook_runs_status ON public.playbook_runs (status);

-- 4. Playbook DAG step bindings (cross-probe evidence binding audit trail)
CREATE TABLE IF NOT EXISTS public.playbook_step_bindings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    playbook_run_id UUID NOT NULL REFERENCES public.playbook_runs(id) ON DELETE CASCADE,
    node_id VARCHAR(128) NOT NULL,
    probe_id VARCHAR(128) NOT NULL,
    depends_on JSONB NOT NULL DEFAULT '[]'::jsonb,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    verdict VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    bound_inputs_redacted JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_sha256 CHAR(64),
    cleanup_verified BOOLEAN NOT NULL DEFAULT FALSE,
    duration_ms INT NOT NULL DEFAULT 0,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_playbook_step_bindings_run_id ON public.playbook_step_bindings (playbook_run_id);

-- 5. Centralized OAST Callback Interactions (DNS / HTTP / SMTP)
CREATE TABLE IF NOT EXISTS public.oast_interactions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    run_id UUID,
    playbook_run_id UUID REFERENCES public.playbook_runs(id) ON DELETE CASCADE,
    step_id VARCHAR(128) NOT NULL DEFAULT '',
    oast_nonce VARCHAR(128) NOT NULL,
    protocol VARCHAR(16) NOT NULL,
    source_ip INET,
    request_summary TEXT NOT NULL DEFAULT '',
    sha256_digest CHAR(64) NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_oast_interactions_nonce ON public.oast_interactions (oast_nonce);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_run_id ON public.oast_interactions (run_id);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_playbook_run_id ON public.oast_interactions (playbook_run_id);

COMMIT;
