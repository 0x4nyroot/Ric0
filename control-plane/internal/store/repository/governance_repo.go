package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/store"
)

// ScopePolicyRecord models a persistent row in public.scope_policies.
type ScopePolicyRecord struct {
	ID              string     `json:"id"`
	WorkspaceID     string     `json:"workspace_id,omitempty"`
	Name            string     `json:"name"`
	Description     string     `json:"description,omitempty"`
	AllowedCIDRs    []string   `json:"allowed_cidrs"`
	AllowedHosts    []string   `json:"allowed_hosts"`
	AllowedPorts    []int      `json:"allowed_ports"`
	ProhibitedPorts []int      `json:"prohibited_ports"`
	WindowStart     *time.Time `json:"window_start,omitempty"`
	WindowEnd       *time.Time `json:"window_end,omitempty"`
	IsActive        bool       `json:"is_active"`
	CreatedBy       string     `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// AuthProfileRecord models an encrypted row in public.auth_profiles.
// CiphertextB64 and NonceB64 are omitted from external API responses.
type AuthProfileRecord struct {
	ID                string         `json:"id"`
	WorkspaceID       string         `json:"workspace_id,omitempty"`
	Name              string         `json:"name"`
	RoleLabel         string         `json:"role_label"`
	TenantLabel       string         `json:"tenant_label"`
	AuthType          string         `json:"auth_type"`
	HeaderName        string         `json:"header_name"`
	CiphertextB64     string         `json:"-"`
	NonceB64          string         `json:"-"`
	KeyID             string         `json:"key_id"`
	FingerprintSHA256 string         `json:"fingerprint_sha256"`
	SecretSet         bool           `json:"secret_set"`
	Metadata          map[string]any `json:"metadata,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// SaaSAuditSessionRecord models a row in public.saas_audit_sessions.
type SaaSAuditSessionRecord struct {
	ID           string           `json:"id"`
	WorkspaceID  string           `json:"workspace_id,omitempty"`
	AuditType    string           `json:"audit_type"`
	TargetHost   string           `json:"target_host"`
	TargetPort   int              `json:"target_port"`
	TotalChecks  int              `json:"total_checks"`
	PassedChecks int              `json:"passed_checks"`
	FailedChecks int              `json:"failed_checks"`
	Findings     []map[string]any `json:"findings"`
	Summary      map[string]any   `json:"summary"`
	CreatedAt    time.Time        `json:"created_at"`
}

// ValidationScheduleRecord models a row in public.validation_schedules.
type ValidationScheduleRecord struct {
	ID          string         `json:"id"`
	WorkspaceID string         `json:"workspace_id,omitempty"`
	Name        string         `json:"name"`
	TargetHost  string         `json:"target_host"`
	TargetPort  int            `json:"target_port"`
	CronExpr    string         `json:"cron_expr"`
	JobType     string         `json:"job_type"`
	Config      map[string]any `json:"config,omitempty"`
	Enabled     bool           `json:"enabled"`
	LastRunID   string         `json:"last_run_id,omitempty"`
	LastRunAt   *time.Time     `json:"last_run_at,omitempty"`
	NextRunAt   *time.Time     `json:"next_run_at,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// AlertWebhookRecord models a row in public.alert_webhooks.
type AlertWebhookRecord struct {
	ID                string    `json:"id"`
	WorkspaceID       string    `json:"workspace_id,omitempty"`
	Name              string    `json:"name"`
	URL               string    `json:"url"`
	Events            []string  `json:"events"`
	SecretCiphertext  string    `json:"-"`
	SecretNonce       string    `json:"-"`
	SecretFingerprint string    `json:"secret_fingerprint,omitempty"`
	SecretSet         bool      `json:"secret_set"`
	Enabled           bool      `json:"enabled"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// GovernanceRepository manages Migration 016 governance tables on PostgreSQL Port 5099.
type GovernanceRepository struct {
	db store.DBTX
}

// NewGovernanceRepository instantiates a PostgreSQL-backed GovernanceRepository.
func NewGovernanceRepository(db store.DBTX) *GovernanceRepository {
	return &GovernanceRepository{db: db}
}

func nullableUUID(id string) any {
	if id == "" || !store.IsValidUUID(id) {
		return nil
	}
	return id
}

// UpsertScopePolicy inserts or updates a scope policy record (rejecting port 5432).
func (r *GovernanceRepository) UpsertScopePolicy(ctx context.Context, rec *ScopePolicyRecord) (*ScopePolicyRecord, error) {
	if rec == nil || rec.Name == "" {
		return nil, errors.New("scope policy name is required")
	}
	for _, p := range rec.AllowedPorts {
		if p == 5432 {
			return nil, errors.New("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md; PostgreSQL must use 5099")
		}
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	if len(rec.ProhibitedPorts) == 0 {
		rec.ProhibitedPorts = []int{5432}
	}
	cidrsJSON, _ := json.Marshal(rec.AllowedCIDRs)
	hostsJSON, _ := json.Marshal(rec.AllowedHosts)
	portsJSON, _ := json.Marshal(rec.AllowedPorts)
	prohibJSON, _ := json.Marshal(rec.ProhibitedPorts)

	query := `
		INSERT INTO public.scope_policies (
			id, workspace_id, name, description, allowed_cidrs, allowed_hosts,
			allowed_ports, prohibited_ports, window_start, window_end, is_active, created_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			allowed_cidrs = EXCLUDED.allowed_cidrs,
			allowed_hosts = EXCLUDED.allowed_hosts,
			allowed_ports = EXCLUDED.allowed_ports,
			prohibited_ports = EXCLUDED.prohibited_ports,
			window_start = EXCLUDED.window_start,
			window_end = EXCLUDED.window_end,
			is_active = EXCLUDED.is_active,
			updated_at = NOW()
		RETURNING created_at, updated_at;
	`
	if err := r.db.QueryRow(
		ctx, query,
		rec.ID, nullableUUID(rec.WorkspaceID), rec.Name, rec.Description,
		cidrsJSON, hostsJSON, portsJSON, prohibJSON,
		rec.WindowStart, rec.WindowEnd, rec.IsActive, rec.CreatedBy,
	).Scan(&rec.CreatedAt, &rec.UpdatedAt); err != nil {
		return nil, fmt.Errorf("upsert scope_policy: %w", err)
	}
	return rec, nil
}

// DeactivateScopePolicy marks a scope policy inactive by ID.
func (r *GovernanceRepository) DeactivateScopePolicy(ctx context.Context, id string) (bool, error) {
	if !store.IsValidUUID(id) {
		return false, fmt.Errorf("invalid policy UUID %q", id)
	}
	tag, err := r.db.Exec(ctx, `UPDATE public.scope_policies SET is_active = FALSE, updated_at = NOW() WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("deactivate scope_policy: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// UpsertAuthProfile stores an encrypted auth profile (ciphertext only).
func (r *GovernanceRepository) UpsertAuthProfile(ctx context.Context, rec *AuthProfileRecord) (*AuthProfileRecord, error) {
	if rec == nil || rec.Name == "" {
		return nil, errors.New("auth profile name is required")
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	metaJSON, _ := json.Marshal(rec.Metadata)
	query := `
		INSERT INTO public.auth_profiles (
			id, workspace_id, name, role_label, tenant_label, auth_type, header_name,
			ciphertext_b64, nonce_b64, key_id, fingerprint_sha256, metadata
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (workspace_id, name) DO UPDATE SET
			role_label = EXCLUDED.role_label,
			tenant_label = EXCLUDED.tenant_label,
			auth_type = EXCLUDED.auth_type,
			header_name = EXCLUDED.header_name,
			ciphertext_b64 = EXCLUDED.ciphertext_b64,
			nonce_b64 = EXCLUDED.nonce_b64,
			key_id = EXCLUDED.key_id,
			fingerprint_sha256 = EXCLUDED.fingerprint_sha256,
			metadata = EXCLUDED.metadata,
			updated_at = NOW()
		RETURNING id, created_at, updated_at;
	`
	if err := r.db.QueryRow(
		ctx, query,
		rec.ID, nullableUUID(rec.WorkspaceID), rec.Name, rec.RoleLabel, rec.TenantLabel,
		rec.AuthType, rec.HeaderName, rec.CiphertextB64, rec.NonceB64, rec.KeyID,
		rec.FingerprintSHA256, metaJSON,
	).Scan(&rec.ID, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
		return nil, fmt.Errorf("upsert auth_profile: %w", err)
	}
	rec.SecretSet = rec.CiphertextB64 != ""
	return rec, nil
}

// SaveSaaSAuditSession persists a B2B SaaS audit session for diffing and compliance tracking.
func (r *GovernanceRepository) SaveSaaSAuditSession(ctx context.Context, rec *SaaSAuditSessionRecord) (*SaaSAuditSessionRecord, error) {
	if rec == nil {
		return nil, errors.New("saas audit session cannot be nil")
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	findingsJSON, _ := json.Marshal(rec.Findings)
	summaryJSON, _ := json.Marshal(rec.Summary)
	query := `
		INSERT INTO public.saas_audit_sessions (
			id, workspace_id, audit_type, target_host, target_port,
			total_checks, passed_checks, failed_checks, findings_json, summary_json
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING created_at;
	`
	if err := r.db.QueryRow(
		ctx, query,
		rec.ID, nullableUUID(rec.WorkspaceID), rec.AuditType, rec.TargetHost, rec.TargetPort,
		rec.TotalChecks, rec.PassedChecks, rec.FailedChecks, findingsJSON, summaryJSON,
	).Scan(&rec.CreatedAt); err != nil {
		return nil, fmt.Errorf("save saas_audit_session: %w", err)
	}
	return rec, nil
}

// SaveValidationSchedule inserts a new recurring validation schedule.
func (r *GovernanceRepository) SaveValidationSchedule(ctx context.Context, rec *ValidationScheduleRecord) (*ValidationScheduleRecord, error) {
	if rec == nil || rec.Name == "" {
		return nil, errors.New("schedule name is required")
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	cfgJSON, _ := json.Marshal(rec.Config)
	query := `
		INSERT INTO public.validation_schedules (
			id, workspace_id, name, target_host, target_port, cron_expr,
			job_type, config_json, enabled, next_run_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING created_at, updated_at;
	`
	if err := r.db.QueryRow(
		ctx, query,
		rec.ID, nullableUUID(rec.WorkspaceID), rec.Name, rec.TargetHost, rec.TargetPort,
		rec.CronExpr, rec.JobType, cfgJSON, rec.Enabled, rec.NextRunAt,
	).Scan(&rec.CreatedAt, &rec.UpdatedAt); err != nil {
		return nil, fmt.Errorf("save validation_schedule: %w", err)
	}
	return rec, nil
}

// SaveAlertWebhook persists a signed alert webhook configuration.
func (r *GovernanceRepository) SaveAlertWebhook(ctx context.Context, rec *AlertWebhookRecord) (*AlertWebhookRecord, error) {
	if rec == nil || rec.Name == "" || rec.URL == "" {
		return nil, errors.New("webhook name and url are required")
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	evJSON, _ := json.Marshal(rec.Events)
	query := `
		INSERT INTO public.alert_webhooks (
			id, workspace_id, name, url, events, secret_ciphertext,
			secret_nonce, secret_fingerprint, enabled
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING created_at, updated_at;
	`
	if err := r.db.QueryRow(
		ctx, query,
		rec.ID, nullableUUID(rec.WorkspaceID), rec.Name, rec.URL, evJSON,
		rec.SecretCiphertext, rec.SecretNonce, rec.SecretFingerprint, rec.Enabled,
	).Scan(&rec.CreatedAt, &rec.UpdatedAt); err != nil {
		return nil, fmt.Errorf("save alert_webhook: %w", err)
	}
	rec.SecretSet = rec.SecretCiphertext != ""
	return rec, nil
}
