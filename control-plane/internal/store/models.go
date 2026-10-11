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
type EvidenceArtifact struct {
	ID            string          `json:"id"`
	RunID         string          `json:"run_id"`
	ArtifactType  string          `json:"artifact_type"`
	RawOutput     string          `json:"raw_output"`
	SHA256Digest  string          `json:"sha256_digest"`
	Metadata      json.RawMessage `json:"metadata,omitempty"`
	CapturedAt    time.Time       `json:"captured_at"`
}

// AuditLedgerEntry represents an immutable WORM ledger block recorded in PostgreSQL.
type AuditLedgerEntry struct {
	SequenceID       uint64    `json:"sequence_id"`
	RunID            *string   `json:"run_id,omitempty"`
	EventType        string    `json:"event_type"`
	PrevBlockHash    string    `json:"prev_block_hash"`
	CurrentBlockHash string    `json:"current_block_hash"`
	ArtifactSHA      string    `json:"artifact_sha"`
	PayloadData      *string   `json:"payload_data,omitempty"`
	BlockTimestamp   time.Time `json:"block_timestamp"`
}

// Validate performs basic integrity validation on workspace entity.
func (w *Workspace) Validate() error {
	if w.Name == "" {
		return fmt.Errorf("workspace name cannot be empty")
	}
	if w.ClientOrganization == "" {
		return fmt.Errorf("client organization cannot be empty")
	}
	return nil
}

// Validate performs basic integrity validation on scope entity.
func (s *Scope) Validate() error {
	if s.Name == "" {
		return fmt.Errorf("scope name cannot be empty")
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
	if !s.WindowStart.IsZero() && !s.WindowEnd.IsZero() && !s.WindowEnd.After(s.WindowStart) {
		return fmt.Errorf("scope window_end must be strictly after window_start")
	}
	return nil
}

// Validate performs basic integrity validation on target entity.
func (t *Target) Validate() error {
	if t.IPAddress == nil {
		return fmt.Errorf("target IP address cannot be nil")
	}
	return nil
}

// Validate performs basic integrity validation on campaign entity.
func (c *Campaign) Validate() error {
	if c.Name == "" {
		return fmt.Errorf("campaign name cannot be empty")
	}
	switch c.Status {
	case CampaignStatusCreated, CampaignStatusActive, CampaignStatusPaused, CampaignStatusCompleted, CampaignStatusAborted:
		return nil
	default:
		return fmt.Errorf("invalid campaign status: %s", c.Status)
	}
}

// Validate performs basic integrity validation on evidence artifact entity.
func (e *EvidenceArtifact) Validate() error {
	if len(e.SHA256Digest) != 64 {
		return fmt.Errorf("sha256_digest must be strictly 64 hex characters, got %d", len(e.SHA256Digest))
	}
	if e.ArtifactType == "" {
		return fmt.Errorf("artifact_type cannot be empty")
	}
	return nil
}
