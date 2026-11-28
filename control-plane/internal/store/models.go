package store

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// IsValidUUID validates standard 36-character hyphenated UUID representation.
func IsValidUUID(u string) bool {
	return uuidRegex.MatchString(u)
}

// Workspace represents a multi-tenant workspace partitioning tests and assets.
type Workspace struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	ClientOrganization string    `json:"client_organization"`
	CreatedAt          time.Time `json:"created_at"`
}

// Scope represents authorized boundaries (CIDRs, blacklists, and time windows).
type Scope struct {
	ID             string    `json:"id"`
	WorkspaceID    string    `json:"workspace_id"`
	Name           string    `json:"name"`
	AllowedCIDRs   []string  `json:"allowed_cidrs"`
	BlacklistedIPs []string  `json:"blacklisted_ips"`
	WindowStart    time.Time `json:"window_start"`
	WindowEnd      time.Time `json:"window_end"`
	SigningPubkey  string    `json:"signing_pubkey"`
	CreatedAt      time.Time `json:"created_at"`
}

// Target represents a target host inside an authorized scope.
type Target struct {
	ID             string     `json:"id"`
	ScopeID        string     `json:"scope_id"`
	IPAddress      net.IP     `json:"ip_address"`
	Hostname       string     `json:"hostname"`
	OSType         string     `json:"os_type"`
	Arch           string     `json:"arch"`
	LastVerifiedAt *time.Time `json:"last_verified_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// CampaignStatus represents the lifecycle state of a validation campaign.
type CampaignStatus string

const (
	CampaignStatusCreated   CampaignStatus = "CREATED"
	CampaignStatusActive    CampaignStatus = "ACTIVE"
	CampaignStatusPaused    CampaignStatus = "PAUSED"
	CampaignStatusCompleted CampaignStatus = "COMPLETED"
	CampaignStatusAborted   CampaignStatus = "ABORTED"
)

// Campaign organizes multiple validation runs towards a specific security assessment profile.
type Campaign struct {
	ID           string         `json:"id"`
	WorkspaceID  string         `json:"workspace_id"`
	Name         string         `json:"name"`
	MitreProfile string         `json:"mitre_profile"`
	Status       CampaignStatus `json:"status"`
	StartedAt    *time.Time     `json:"started_at,omitempty"`
	FinishedAt   *time.Time     `json:"finished_at,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

// ValidationRun tracks the execution and FSM lifecycle of a specific atomic probe against a target.
type ValidationRun struct {
	ID              string             `json:"id"`
	CampaignID      string             `json:"campaign_id"`
	TargetID        string             `json:"target_id"`
	PluginID        string             `json:"plugin_id"`
	CurrentState    statemachine.State `json:"current_state"`
	DurationMs      int                `json:"duration_ms"`
	CleanupVerified bool               `json:"cleanup_verified"`
	ErrorMessage    *string            `json:"error_message,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	FinishedAt      *time.Time         `json:"finished_at,omitempty"`
}

// EvidenceArtifact represents forensic artifacts captured during a validation run.
// Decoupled from relational BLOB storage in Migration 006: raw data resides in S3 WORM vault.
type EvidenceArtifact struct {
	ID                   string          `json:"id"`
	RunID                string          `json:"run_id"`
	ArtifactType         string          `json:"artifact_type"`
	StorageBackend       string          `json:"storage_backend"`
	BucketName           string          `json:"bucket_name"`
	ObjectKey            string          `json:"object_key"`
	ContentType          string          `json:"content_type"`
	SizeBytes            int64           `json:"size_bytes"`
	S3ETag               string          `json:"s3_etag"`
	S3VersionID          *string         `json:"s3_version_id,omitempty"`
	WORMRetentionUntil   time.Time       `json:"worm_retention_until"`
	WORMLockMode         string          `json:"worm_lock_mode"`
	LegalHoldActive      bool            `json:"legal_hold_active"`
	SHA256Digest         string          `json:"sha256_digest"`
	Metadata             json.RawMessage `json:"metadata,omitempty"`
	AttestationPublicKey []byte          `json:"attestation_public_key,omitempty"`
	AttestationSignature []byte          `json:"attestation_signature,omitempty"`
	CapturedAt           time.Time       `json:"captured_at"`

	// Deprecated: RawOutput is removed from PostgreSQL 5099 in migration 006. Use WORM ObjectKey and S3 streaming.
	RawOutput string `json:"raw_output,omitempty"`
}

// AuditLedgerEntry represents an immutable WORM ledger block recorded in PostgreSQL.
type AuditLedgerEntry struct {
	SequenceID           uint64    `json:"sequence_id"`
	RunID                *string   `json:"run_id,omitempty"`
	EventType            string    `json:"event_type"`
	PrevBlockHash        string    `json:"prev_block_hash"`
	CurrentBlockHash     string    `json:"current_block_hash"`
	ArtifactSHA          string    `json:"artifact_sha"`
	PayloadData          *string   `json:"payload_data,omitempty"`
	AttestationPublicKey string    `json:"attestation_public_key,omitempty"`
	AttestationSignature string    `json:"attestation_signature,omitempty"`
	BlockTimestamp       time.Time `json:"block_timestamp"`
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// Validate performs basic integrity validation on workspace entity.
func (w *Workspace) Validate() error {
	if w.Name == "" {
		return fmt.Errorf("workspace name cannot be empty")
	}
	if len(w.Name) > 128 {
		return fmt.Errorf("workspace name cannot exceed 128 characters")
	}
	if w.ClientOrganization == "" {
		return fmt.Errorf("client organization cannot be empty")
	}
	if len(w.ClientOrganization) > 128 {
		return fmt.Errorf("client organization cannot exceed 128 characters")
	}
	return nil
}

// Validate performs basic integrity validation on scope entity.
func (s *Scope) Validate() error {
	if s.Name == "" {
		return fmt.Errorf("scope name cannot be empty")
	}
	if len(s.Name) > 128 {
		return fmt.Errorf("scope name cannot exceed 128 characters")
	}
	if len(s.AllowedCIDRs) == 0 {
		return fmt.Errorf("scope must configure at least one allowed CIDR")
	}
	for _, cidr := range s.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid CIDR in allowed_cidrs '%s': %w", cidr, err)
		}
	}
	for _, ipStr := range s.BlacklistedIPs {
		if ip := net.ParseIP(ipStr); ip == nil {
			return fmt.Errorf("invalid IP in blacklisted_ips '%s'", ipStr)
		}
	}
	if s.WindowStart.IsZero() || s.WindowEnd.IsZero() {
		return fmt.Errorf("scope window_start and window_end must be non-zero timestamps")
	}
	if !s.WindowEnd.After(s.WindowStart) {
		return fmt.Errorf("scope window_end must be strictly after window_start")
	}
	if s.SigningPubkey == "" {
		return fmt.Errorf("scope signing_pubkey cannot be empty")
	}
	return nil
}

// Validate performs basic integrity validation on target entity.
func (t *Target) Validate() error {
	if len(t.IPAddress) == 0 {
		return fmt.Errorf("target IP address cannot be nil or empty")
	}
	if len(t.Hostname) > 256 {
		return fmt.Errorf("target hostname cannot exceed 256 characters")
	}
	if len(t.OSType) > 64 {
		return fmt.Errorf("target os_type cannot exceed 64 characters")
	}
	if len(t.Arch) > 32 {
		return fmt.Errorf("target arch cannot exceed 32 characters")
	}
	return nil
}

// Validate performs basic integrity validation on campaign entity.
func (c *Campaign) Validate() error {
	if c.Name == "" {
		return fmt.Errorf("campaign name cannot be empty")
	}
	if len(c.Name) > 128 {
		return fmt.Errorf("campaign name cannot exceed 128 characters")
	}
	if len(c.MitreProfile) > 128 {
		return fmt.Errorf("mitre_profile cannot exceed 128 characters")
	}
	switch c.Status {
	case CampaignStatusCreated, CampaignStatusActive, CampaignStatusPaused, CampaignStatusCompleted, CampaignStatusAborted:
		return nil
	default:
		return fmt.Errorf("invalid campaign status: %s", c.Status)
	}
}

// Validate performs basic integrity validation on validation run entity.
func (v *ValidationRun) Validate() error {
	if v.PluginID == "" {
		return fmt.Errorf("plugin_id cannot be empty")
	}
	if len(v.PluginID) > 128 {
		return fmt.Errorf("plugin_id cannot exceed 128 characters")
	}
	if v.DurationMs < 0 {
		return fmt.Errorf("duration_ms cannot be negative")
	}
	switch v.CurrentState {
	case "",
		statemachine.StatePending,
		statemachine.StateScopeValidating,
		statemachine.StateQueued,
		statemachine.StateDispatched,
		statemachine.StateRunning,
		statemachine.StateEvidenceCollected,
		statemachine.StateTimeout,
		statemachine.StateError,
		statemachine.StateCleanupOrdered,
		statemachine.StateCompleted,
		statemachine.StateFailed,
		statemachine.StateAborted:
		return nil
	default:
		return fmt.Errorf("invalid current_state: %s", v.CurrentState)
	}
}

// Validate performs basic integrity validation on evidence artifact entity,
// including WORM immutability and compliance mode invariants.
func (e *EvidenceArtifact) Validate() error {
	if !isHex64(e.SHA256Digest) {
		return fmt.Errorf("sha256_digest must be strictly 64 hexadecimal characters, got '%s'", e.SHA256Digest)
	}
	if e.ArtifactType == "" {
		return fmt.Errorf("artifact_type cannot be empty")
	}
	if len(e.ArtifactType) > 64 {
		return fmt.Errorf("artifact_type cannot exceed 64 characters")
	}
	if len(e.Metadata) > 0 && !json.Valid(e.Metadata) {
		return fmt.Errorf("metadata must be valid JSON")
	}
	if e.StorageBackend != "" && e.StorageBackend != "s3_worm" && e.StorageBackend != "memory_dev" {
		return fmt.Errorf("unsupported storage_backend '%s' (expected 's3_worm' or 'memory_dev')", e.StorageBackend)
	}
	if e.StorageBackend == "s3_worm" {
		if e.BucketName == "" {
			return fmt.Errorf("bucket_name cannot be empty for s3_worm storage")
		}
		if e.ObjectKey == "" {
			return fmt.Errorf("object_key cannot be empty for s3_worm storage")
		}
		if e.WORMLockMode != "" && e.WORMLockMode != "COMPLIANCE" {
			return fmt.Errorf("worm_lock_mode must strictly be COMPLIANCE, got '%s'", e.WORMLockMode)
		}
	}
	if e.SizeBytes < 0 {
		return fmt.Errorf("size_bytes cannot be negative")
	}
	return nil
}

// SetWORMDefaults sets safe defaults for WORM fields on an EvidenceArtifact.
func (e *EvidenceArtifact) SetWORMDefaults(bucket, key, etag string, size int64, retentionDays int) {
	if e.StorageBackend == "" {
		e.StorageBackend = "s3_worm"
	}
	if e.BucketName == "" {
		e.BucketName = bucket
	}
	if e.ObjectKey == "" {
		e.ObjectKey = key
	}
	if e.ContentType == "" {
		e.ContentType = "application/octet-stream"
	}
	if e.SizeBytes == 0 {
		e.SizeBytes = size
	}
	if e.S3ETag == "" {
		e.S3ETag = etag
	}
	if e.WORMLockMode == "" {
		e.WORMLockMode = "COMPLIANCE"
	}
	if e.WORMRetentionUntil.IsZero() {
		days := retentionDays
		if days <= 0 {
			days = 365
		}
		e.WORMRetentionUntil = time.Now().UTC().AddDate(0, 0, days)
	}
}

// Plugin represents a registered validation plugin metadata and catalog entry.
type Plugin struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Version            string    `json:"version"`
	Category           string    `json:"category"`
	MitreTactic        string    `json:"mitre_tactic"`
	MitreTechniqueID   string    `json:"mitre_technique_id"`
	PrivilegesRequired string    `json:"privileges_required"`
	Reversibility      string    `json:"reversibility"`
	ImpactLevel        string    `json:"impact_level"`
	ManifestYAML       string    `json:"manifest_yaml"`
	SHA256Checksum     string    `json:"sha256_checksum"`
	SchemaVersion      string    `json:"schema_version,omitempty"`
	DomainFamily       string    `json:"domain_family,omitempty"`
	ExecutionLayer     string    `json:"execution_layer,omitempty"`
	SafetyTier         string    `json:"safety_tier,omitempty"`
	IsActive           bool      `json:"is_active"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// Validate performs basic integrity validation on plugin entity.
func (p *Plugin) Validate() error {
	if p.ID == "" {
		return fmt.Errorf("plugin id cannot be empty")
	}
	if len(p.ID) > 128 {
		return fmt.Errorf("plugin id cannot exceed 128 characters")
	}
	if p.Name == "" {
		return fmt.Errorf("plugin name cannot be empty")
	}
	if len(p.Name) > 255 {
		return fmt.Errorf("plugin name cannot exceed 255 characters")
	}
	if p.Version == "" {
		return fmt.Errorf("plugin version cannot be empty")
	}
	if len(p.Version) > 32 {
		return fmt.Errorf("plugin version cannot exceed 32 characters")
	}
	if p.Category == "" {
		return fmt.Errorf("plugin category cannot be empty")
	}
	if p.MitreTactic == "" {
		return fmt.Errorf("plugin mitre_tactic cannot be empty")
	}
	if p.MitreTechniqueID == "" {
		return fmt.Errorf("plugin mitre_technique_id cannot be empty")
	}
	if !isHex64(p.SHA256Checksum) {
		return fmt.Errorf("sha256_checksum must be strictly 64 hexadecimal characters, got '%s'", p.SHA256Checksum)
	}
	return nil
}

// ScopeRevocation models a task scope revocation record.
type ScopeRevocation struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	ScopeID   string    `json:"scope_id"`
	Reason    string    `json:"reason"`
	RevokedBy string    `json:"revoked_by"`
	RevokedAt time.Time `json:"revoked_at"`
	Signature []byte    `json:"signature,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Validate performs integrity checks on a ScopeRevocation entity.
func (r *ScopeRevocation) Validate() error {
	if r.TaskID == "" {
		return fmt.Errorf("task_id cannot be empty")
	}
	if len(r.TaskID) > 128 {
		return fmt.Errorf("task_id cannot exceed 128 characters")
	}
	if r.ScopeID == "" {
		return fmt.Errorf("scope_id cannot be empty")
	}
	if len(r.ScopeID) > 128 {
		return fmt.Errorf("scope_id cannot exceed 128 characters")
	}
	if r.Reason == "" {
		return fmt.Errorf("reason cannot be empty")
	}
	return nil
}

// DetectionRecord models a closed-loop EDR/SIEM alert correlation entry.
type DetectionRecord struct {
	ID           string    `json:"id"`
	RunID        string    `json:"run_id"`
	Source       string    `json:"source"`
	AlertID      string    `json:"alert_id"`
	AlertTitle   string    `json:"alert_title"`
	Severity     string    `json:"severity"`
	Verdict      string    `json:"verdict"`
	DetectedAt   time.Time `json:"detected_at"`
	LatencyMs    int64     `json:"latency_ms"`
	RawTelemetry []byte    `json:"raw_telemetry,omitempty"`
	MatchedRule  string    `json:"matched_rule,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Validate performs integrity checks on a DetectionRecord entity.
func (d *DetectionRecord) Validate() error {
	if d.RunID == "" {
		return fmt.Errorf("run_id cannot be empty")
	}
	if d.Source == "" {
		return fmt.Errorf("source cannot be empty")
	}
	if d.AlertID == "" {
		return fmt.Errorf("alert_id cannot be empty")
	}
	if d.AlertTitle == "" {
		return fmt.Errorf("alert_title cannot be empty")
	}
	if d.Verdict == "" {
		return fmt.Errorf("verdict cannot be empty")
	}
	if d.LatencyMs < 0 {
		return fmt.Errorf("latency_ms cannot be negative")
	}
	if len(d.RawTelemetry) > 0 && !json.Valid(d.RawTelemetry) {
		return fmt.Errorf("raw_telemetry must be valid JSON")
	}
	return nil
}

