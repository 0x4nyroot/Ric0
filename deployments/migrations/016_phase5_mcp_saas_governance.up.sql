-- deployments/migrations/016_phase5_mcp_saas_governance.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Rule 4.1 Compliance)
-- Adds persistent Scope Policies, Encrypted Auth Profiles, B2B SaaS Audit Sessions,
-- Continuous Validation Schedules, Signed Alert Webhooks, and Drift Baselines.

BEGIN;

-- 1. Persistent Scope Policies (Fail-Closed CIDR/Host/Port/Window governance)
CREATE TABLE IF NOT EXISTS public.scope_policies (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    allowed_cidrs     JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_hosts     JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_ports     JSONB NOT NULL DEFAULT '[]'::jsonb,
    prohibited_ports  JSONB NOT NULL DEFAULT '[5432]'::jsonb,
    window_start      TIMESTAMPTZ,
    window_end        TIMESTAMPTZ,
    is_active         BOOLEAN NOT NULL DEFAULT TRUE,
    created_by        TEXT NOT NULL DEFAULT 'mcp',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT scope_policies_prohibit_5432 CHECK (NOT (allowed_ports @> '[5432]'::jsonb))
);

CREATE INDEX IF NOT EXISTS idx_scope_policies_workspace_active
    ON public.scope_policies (workspace_id, is_active);

-- 2. Encrypted Multi-Role HTTP Auth Profiles (ChaCha20-Poly1305 ciphertext only)
CREATE TABLE IF NOT EXISTS public.auth_profiles (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    role_label         TEXT NOT NULL DEFAULT 'user',
    tenant_label       TEXT NOT NULL DEFAULT 'default',
    auth_type          TEXT NOT NULL CHECK (auth_type IN ('bearer', 'cookie', 'api_key', 'basic', 'custom_header', 'oauth2')),
    header_name        TEXT NOT NULL DEFAULT 'Authorization',
    ciphertext_b64     TEXT NOT NULL,
    nonce_b64          TEXT NOT NULL,
    key_id             TEXT NOT NULL DEFAULT 'v1',
    fingerprint_sha256 TEXT NOT NULL,
    metadata           JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, name)
);

CREATE INDEX IF NOT EXISTS idx_auth_profiles_workspace
    ON public.auth_profiles (workspace_id, tenant_label, role_label);

-- 3. B2B SaaS Audit Sessions (Multi-Tenant, SSO, Race, Invite, Webhook SSRF)
CREATE TABLE IF NOT EXISTS public.saas_audit_sessions (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    audit_type         TEXT NOT NULL CHECK (audit_type IN ('tenant_matrix', 'webhook_ssrf', 'sso_oidc', 'billing_race', 'invite_flow', 'posture', 'authz_diff', 'crud_isolation')),
    target_host        TEXT NOT NULL,
    target_port        INTEGER NOT NULL DEFAULT 443 CHECK (target_port <> 5432),
    total_checks       INTEGER NOT NULL DEFAULT 0,
    passed_checks      INTEGER NOT NULL DEFAULT 0,
    failed_checks      INTEGER NOT NULL DEFAULT 0,
    findings_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_saas_audit_sessions_workspace_type
    ON public.saas_audit_sessions (workspace_id, audit_type, created_at DESC);

-- 4. Continuous Validation Schedules
CREATE TABLE IF NOT EXISTS public.validation_schedules (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    target_host        TEXT NOT NULL,
    target_port        INTEGER NOT NULL DEFAULT 443 CHECK (target_port <> 5432),
    cron_expr          TEXT NOT NULL,
    job_type           TEXT NOT NULL CHECK (job_type IN ('campaign', 'saas_blueprint', 'playbook', 'api_audit')),
    config_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_id        TEXT NOT NULL DEFAULT '',
    last_run_at        TIMESTAMPTZ,
    next_run_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_validation_schedules_workspace_enabled
    ON public.validation_schedules (workspace_id, enabled);

-- 5. Signed Alert Webhooks (HMAC-SHA256 secret stored encrypted)
CREATE TABLE IF NOT EXISTS public.alert_webhooks (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    url                TEXT NOT NULL,
    events             JSONB NOT NULL DEFAULT '["finding.high","drift.detected"]'::jsonb,
    secret_ciphertext  TEXT NOT NULL DEFAULT '',
    secret_nonce       TEXT NOT NULL DEFAULT '',
    secret_fingerprint TEXT NOT NULL DEFAULT '',
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_webhooks_workspace_enabled
    ON public.alert_webhooks (workspace_id, enabled);

-- 6. Posture & API Drift Baselines
CREATE TABLE IF NOT EXISTS public.drift_baselines (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    baseline_type      TEXT NOT NULL CHECK (baseline_type IN ('campaign', 'saas_audit', 'api_routes')),
    source_id          TEXT NOT NULL,
    snapshot_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, name)
);

COMMIT;
