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

// DriftBaselineRecord models a row in public.drift_baselines.
type DriftBaselineRecord struct {
	ID           string         `json:"id"`
	WorkspaceID  string         `json:"workspace_id,omitempty"`
	Name         string         `json:"name"`
	BaselineType string         `json:"baseline_type"`
	SourceID     string         `json:"source_id"`
	Snapshot     map[string]any `json:"snapshot"`
	CreatedAt    time.Time      `json:"created_at"`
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
	wsParam := nullableUUID(rec.WorkspaceID)
	// When workspace_id is NULL, PostgreSQL UNIQUE(workspace_id, name) allows duplicates;
	// update any existing NULL-workspace row with the same name first.
	if wsParam == nil {
		var existingID string
		if qErr := r.db.QueryRow(
			ctx,
			`SELECT id FROM public.auth_profiles WHERE workspace_id IS NULL AND name = $1 LIMIT 1`,
			rec.Name,
		).Scan(&existingID); qErr == nil && existingID != "" {
			rec.ID = existingID
			upd := `
				UPDATE public.auth_profiles SET
					role_label = $2, tenant_label = $3, auth_type = $4, header_name = $5,
					ciphertext_b64 = $6, nonce_b64 = $7, key_id = $8, fingerprint_sha256 = $9,
					metadata = $10, updated_at = NOW()
				WHERE id = $1
				RETURNING created_at, updated_at;
			`
			if err := r.db.QueryRow(
				ctx, upd,
				rec.ID, rec.RoleLabel, rec.TenantLabel, rec.AuthType, rec.HeaderName,
				rec.CiphertextB64, rec.NonceB64, rec.KeyID, rec.FingerprintSHA256, metaJSON,
			).Scan(&rec.CreatedAt, &rec.UpdatedAt); err != nil {
				return nil, fmt.Errorf("update auth_profile: %w", err)
			}
			rec.SecretSet = rec.CiphertextB64 != ""
			return rec, nil
		}
	}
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
		rec.ID, wsParam, rec.Name, rec.RoleLabel, rec.TenantLabel,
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

// GetAuthProfile retrieves an encrypted auth profile by workspace and name.
func (r *GovernanceRepository) GetAuthProfile(ctx context.Context, workspaceID, name string) (*AuthProfileRecord, error) {
	if name == "" {
		return nil, errors.New("auth profile name is required")
	}
	var query string
	var args []any
	if ws := nullableUUID(workspaceID); ws != nil {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, role_label, tenant_label, auth_type,
			       header_name, ciphertext_b64, nonce_b64, key_id, fingerprint_sha256, metadata, created_at, updated_at
			FROM public.auth_profiles
			WHERE (workspace_id = $1 OR workspace_id IS NULL) AND name = $2
			ORDER BY (workspace_id IS NOT NULL) DESC
			LIMIT 1;
		`
		args = []any{ws, name}
	} else {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, role_label, tenant_label, auth_type,
			       header_name, ciphertext_b64, nonce_b64, key_id, fingerprint_sha256, metadata, created_at, updated_at
			FROM public.auth_profiles
			WHERE workspace_id IS NULL AND name = $1
			LIMIT 1;
		`
		args = []any{name}
	}
	rec := &AuthProfileRecord{}
	var metaRaw []byte
	if err := r.db.QueryRow(ctx, query, args...).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.RoleLabel, &rec.TenantLabel, &rec.AuthType,
		&rec.HeaderName, &rec.CiphertextB64, &rec.NonceB64, &rec.KeyID, &rec.FingerprintSHA256,
		&metaRaw, &rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("get auth_profile: %w", err)
	}
	_ = json.Unmarshal(metaRaw, &rec.Metadata)
	rec.SecretSet = rec.CiphertextB64 != ""
	return rec, nil
}

// ListAuthProfiles returns auth profile metadata (never returning ciphertext or nonce).
func (r *GovernanceRepository) ListAuthProfiles(ctx context.Context, workspaceID string) ([]*AuthProfileRecord, error) {
	var query string
	var args []any
	if ws := nullableUUID(workspaceID); ws != nil {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, role_label, tenant_label, auth_type,
			       header_name, key_id, fingerprint_sha256, (ciphertext_b64 <> ''), metadata, created_at, updated_at
			FROM public.auth_profiles
			WHERE workspace_id = $1
			ORDER BY name ASC;
		`
		args = []any{ws}
	} else {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, role_label, tenant_label, auth_type,
			       header_name, key_id, fingerprint_sha256, (ciphertext_b64 <> ''), metadata, created_at, updated_at
			FROM public.auth_profiles
			ORDER BY name ASC;
		`
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list auth_profiles: %w", err)
	}
	defer rows.Close()
	out := make([]*AuthProfileRecord, 0)
	for rows.Next() {
		rec := &AuthProfileRecord{}
		var metaRaw []byte
		if err := rows.Scan(
			&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.RoleLabel, &rec.TenantLabel, &rec.AuthType,
			&rec.HeaderName, &rec.KeyID, &rec.FingerprintSHA256, &rec.SecretSet, &metaRaw,
			&rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan auth_profile: %w", err)
		}
		_ = json.Unmarshal(metaRaw, &rec.Metadata)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteAuthProfile removes an auth profile by workspace and name.
func (r *GovernanceRepository) DeleteAuthProfile(ctx context.Context, workspaceID, name string) (bool, error) {
	if name == "" {
		return false, errors.New("auth profile name is required")
	}
	var query string
	var args []any
	if ws := nullableUUID(workspaceID); ws != nil {
		query = `DELETE FROM public.auth_profiles WHERE workspace_id = $1 AND name = $2`
		args = []any{ws, name}
	} else {
		query = `DELETE FROM public.auth_profiles WHERE workspace_id IS NULL AND name = $1`
		args = []any{name}
	}
	tag, err := r.db.Exec(ctx, query, args...)
	if err != nil {
		return false, fmt.Errorf("delete auth_profile: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// GetSaaSAuditSession retrieves a persisted SaaS audit session by ID.
func (r *GovernanceRepository) GetSaaSAuditSession(ctx context.Context, id string) (*SaaSAuditSessionRecord, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("invalid session UUID %q", id)
	}
	query := `
		SELECT id, COALESCE(workspace_id::text, ''), audit_type, target_host, target_port,
		       total_checks, passed_checks, failed_checks, findings_json, summary_json, created_at
		FROM public.saas_audit_sessions
		WHERE id = $1;
	`
	rec := &SaaSAuditSessionRecord{}
	var findingsRaw, summaryRaw []byte
	if err := r.db.QueryRow(ctx, query, id).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.AuditType, &rec.TargetHost, &rec.TargetPort,
		&rec.TotalChecks, &rec.PassedChecks, &rec.FailedChecks, &findingsRaw, &summaryRaw, &rec.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("get saas_audit_session: %w", err)
	}
	_ = json.Unmarshal(findingsRaw, &rec.Findings)
	_ = json.Unmarshal(summaryRaw, &rec.Summary)
	return rec, nil
}

// ListValidationSchedules lists recurring validation schedules.
func (r *GovernanceRepository) ListValidationSchedules(ctx context.Context, workspaceID string) ([]*ValidationScheduleRecord, error) {
	var query string
	var args []any
	if ws := nullableUUID(workspaceID); ws != nil {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, target_host, target_port, cron_expr,
			       job_type, config_json, enabled, last_run_id, last_run_at, next_run_at, created_at, updated_at
			FROM public.validation_schedules
			WHERE workspace_id = $1
			ORDER BY name ASC;
		`
		args = []any{ws}
	} else {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, target_host, target_port, cron_expr,
			       job_type, config_json, enabled, last_run_id, last_run_at, next_run_at, created_at, updated_at
			FROM public.validation_schedules
			ORDER BY name ASC;
		`
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list validation_schedules: %w", err)
	}
	defer rows.Close()
	out := make([]*ValidationScheduleRecord, 0)
	for rows.Next() {
		rec := &ValidationScheduleRecord{}
		var cfgRaw []byte
		if err := rows.Scan(
			&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.TargetHost, &rec.TargetPort, &rec.CronExpr,
			&rec.JobType, &cfgRaw, &rec.Enabled, &rec.LastRunID, &rec.LastRunAt, &rec.NextRunAt,
			&rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan validation_schedule: %w", err)
		}
		_ = json.Unmarshal(cfgRaw, &rec.Config)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetValidationScheduleEnabled enables or disables a schedule by ID.
func (r *GovernanceRepository) SetValidationScheduleEnabled(ctx context.Context, id string, enabled bool) (*ValidationScheduleRecord, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("invalid schedule UUID %q", id)
	}
	query := `
		UPDATE public.validation_schedules
		SET enabled = $2, updated_at = NOW()
		WHERE id = $1
		RETURNING id, COALESCE(workspace_id::text, ''), name, target_host, target_port, cron_expr,
		          job_type, config_json, enabled, last_run_id, last_run_at, next_run_at, created_at, updated_at;
	`
	rec := &ValidationScheduleRecord{}
	var cfgRaw []byte
	if err := r.db.QueryRow(ctx, query, id, enabled).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.TargetHost, &rec.TargetPort, &rec.CronExpr,
		&rec.JobType, &cfgRaw, &rec.Enabled, &rec.LastRunID, &rec.LastRunAt, &rec.NextRunAt,
		&rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("toggle validation_schedule: %w", err)
	}
	_ = json.Unmarshal(cfgRaw, &rec.Config)
	return rec, nil
}

// DeleteValidationSchedule removes a schedule by ID.
func (r *GovernanceRepository) DeleteValidationSchedule(ctx context.Context, id string) (bool, error) {
	if !store.IsValidUUID(id) {
		return false, fmt.Errorf("invalid schedule UUID %q", id)
	}
	tag, err := r.db.Exec(ctx, `DELETE FROM public.validation_schedules WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete validation_schedule: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ListAlertWebhooks lists webhook metadata (never returning secret ciphertext/nonce).
func (r *GovernanceRepository) ListAlertWebhooks(ctx context.Context, workspaceID string) ([]*AlertWebhookRecord, error) {
	var query string
	var args []any
	if ws := nullableUUID(workspaceID); ws != nil {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, url, events, secret_fingerprint,
			       (secret_ciphertext <> ''), enabled, created_at, updated_at
			FROM public.alert_webhooks
			WHERE workspace_id = $1
			ORDER BY name ASC;
		`
		args = []any{ws}
	} else {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, url, events, secret_fingerprint,
			       (secret_ciphertext <> ''), enabled, created_at, updated_at
			FROM public.alert_webhooks
			ORDER BY name ASC;
		`
	}
	rows, err := r.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list alert_webhooks: %w", err)
	}
	defer rows.Close()
	out := make([]*AlertWebhookRecord, 0)
	for rows.Next() {
		rec := &AlertWebhookRecord{}
		var evRaw []byte
		if err := rows.Scan(
			&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.URL, &evRaw, &rec.SecretFingerprint,
			&rec.SecretSet, &rec.Enabled, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan alert_webhook: %w", err)
		}
		_ = json.Unmarshal(evRaw, &rec.Events)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetAlertWebhook retrieves a webhook including sealed secret fields for internal HMAC signing.
func (r *GovernanceRepository) GetAlertWebhook(ctx context.Context, id string) (*AlertWebhookRecord, error) {
	if !store.IsValidUUID(id) {
		return nil, fmt.Errorf("invalid webhook UUID %q", id)
	}
	query := `
		SELECT id, COALESCE(workspace_id::text, ''), name, url, events, secret_ciphertext,
		       secret_nonce, secret_fingerprint, enabled, created_at, updated_at
		FROM public.alert_webhooks
		WHERE id = $1;
	`
	rec := &AlertWebhookRecord{}
	var evRaw []byte
	if err := r.db.QueryRow(ctx, query, id).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.URL, &evRaw, &rec.SecretCiphertext,
		&rec.SecretNonce, &rec.SecretFingerprint, &rec.Enabled, &rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("get alert_webhook: %w", err)
	}
	_ = json.Unmarshal(evRaw, &rec.Events)
	rec.SecretSet = rec.SecretCiphertext != ""
	return rec, nil
}

// DeleteAlertWebhook removes a webhook by ID.
func (r *GovernanceRepository) DeleteAlertWebhook(ctx context.Context, id string) (bool, error) {
	if !store.IsValidUUID(id) {
		return false, fmt.Errorf("invalid webhook UUID %q", id)
	}
	tag, err := r.db.Exec(ctx, `DELETE FROM public.alert_webhooks WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete alert_webhook: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// UpsertDriftBaseline stores or updates a posture/API drift baseline.
func (r *GovernanceRepository) UpsertDriftBaseline(ctx context.Context, rec *DriftBaselineRecord) (*DriftBaselineRecord, error) {
	if rec == nil || rec.Name == "" {
		return nil, errors.New("drift baseline name is required")
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	snapJSON, _ := json.Marshal(rec.Snapshot)
	wsParam := nullableUUID(rec.WorkspaceID)
	if wsParam == nil {
		var existingID string
		if qErr := r.db.QueryRow(
			ctx,
			`SELECT id FROM public.drift_baselines WHERE workspace_id IS NULL AND name = $1 LIMIT 1`,
			rec.Name,
		).Scan(&existingID); qErr == nil && existingID != "" {
			rec.ID = existingID
			upd := `
				UPDATE public.drift_baselines
				SET baseline_type = $2, source_id = $3, snapshot_json = $4, created_at = NOW()
				WHERE id = $1
				RETURNING created_at;
			`
			if err := r.db.QueryRow(ctx, upd, rec.ID, rec.BaselineType, rec.SourceID, snapJSON).Scan(&rec.CreatedAt); err != nil {
				return nil, fmt.Errorf("update drift_baseline: %w", err)
			}
			return rec, nil
		}
	}
	query := `
		INSERT INTO public.drift_baselines (id, workspace_id, name, baseline_type, source_id, snapshot_json)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (workspace_id, name) DO UPDATE SET
			baseline_type = EXCLUDED.baseline_type,
			source_id = EXCLUDED.source_id,
			snapshot_json = EXCLUDED.snapshot_json,
			created_at = NOW()
		RETURNING id, created_at;
	`
	if err := r.db.QueryRow(ctx, query, rec.ID, wsParam, rec.Name, rec.BaselineType, rec.SourceID, snapJSON).Scan(&rec.ID, &rec.CreatedAt); err != nil {
		return nil, fmt.Errorf("upsert drift_baseline: %w", err)
	}
	return rec, nil
}

// GetDriftBaseline retrieves a drift baseline by workspace and name.
func (r *GovernanceRepository) GetDriftBaseline(ctx context.Context, workspaceID, name string) (*DriftBaselineRecord, error) {
	if name == "" {
		return nil, errors.New("drift baseline name is required")
	}
	var query string
	var args []any
	if ws := nullableUUID(workspaceID); ws != nil {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, baseline_type, source_id, snapshot_json, created_at
			FROM public.drift_baselines
			WHERE (workspace_id = $1 OR workspace_id IS NULL) AND name = $2
			ORDER BY (workspace_id IS NOT NULL) DESC
			LIMIT 1;
		`
		args = []any{ws, name}
	} else {
		query = `
			SELECT id, COALESCE(workspace_id::text, ''), name, baseline_type, source_id, snapshot_json, created_at
			FROM public.drift_baselines
			WHERE workspace_id IS NULL AND name = $1
			LIMIT 1;
		`
		args = []any{name}
	}
	rec := &DriftBaselineRecord{}
	var snapRaw []byte
	if err := r.db.QueryRow(ctx, query, args...).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.Name, &rec.BaselineType, &rec.SourceID, &snapRaw, &rec.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("get drift_baseline: %w", err)
	}
	_ = json.Unmarshal(snapRaw, &rec.Snapshot)
	return rec, nil
}
