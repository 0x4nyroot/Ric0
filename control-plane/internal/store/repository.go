package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/statemachine"
)

var (
	// ErrNotFound is returned when a requested record does not exist in storage.
	ErrNotFound = errors.New("record not found")

	// ErrDuplicateKey is returned when a unique constraint is violated.
	ErrDuplicateKey = errors.New("duplicate key violates unique constraint")

	// ErrForeignKeyViolation is returned when a foreign key constraint is violated.
	ErrForeignKeyViolation = errors.New("foreign key constraint violation")

	// ErrInvalidState is returned when an invalid state transition is requested.
	ErrInvalidState = errors.New("invalid state transition")

	// ErrStateConflict is returned when state drift occurs or concurrent updates clash.
	ErrStateConflict = errors.New("state conflict: database state does not match expected state")

	// ErrValidation is returned when entity-level constraints fail validation.
	ErrValidation = errors.New("entity validation failed")
)

// DBTX is the minimal interface satisfied by *pgxpool.Pool, *pgx.Conn, and pgx.Tx.
type DBTX interface {
	Exec(ctx context.Context, sql string, arguments ...any) (commandTag pgconn.CommandTag, err error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// WorkspaceRepository defines CRUD operations for multi-tenant workspaces.
type WorkspaceRepository interface {
	Create(ctx context.Context, name, clientOrg string) (*Workspace, error)
	GetByID(ctx context.Context, id string) (*Workspace, error)
	GetByName(ctx context.Context, name string) (*Workspace, error)
	List(ctx context.Context) ([]Workspace, error)
	Delete(ctx context.Context, id string) error
}

// ScopeRepository defines operations for fail-closed authorized scopes.
type ScopeRepository interface {
	Create(ctx context.Context, scope *Scope) (*Scope, error)
	GetByID(ctx context.Context, id string) (*Scope, error)
	GetByWorkspaceID(ctx context.Context, workspaceID string) ([]Scope, error)
	List(ctx context.Context) ([]Scope, error)
	UpdateSigningPubkey(ctx context.Context, id string, signingPubkey string) error
	Delete(ctx context.Context, id string) error
}

// TargetRepository defines operations for targets scoped to authorized boundaries.
type TargetRepository interface {
	Create(ctx context.Context, target *Target) (*Target, error)
	GetByID(ctx context.Context, id string) (*Target, error)
	GetByScopeID(ctx context.Context, scopeID string) ([]Target, error)
	UpdateLastVerified(ctx context.Context, id string, verifiedAt time.Time) error
	Delete(ctx context.Context, id string) error
}

// CampaignRepository defines operations for organizing validation campaigns.
type CampaignRepository interface {
	Create(ctx context.Context, campaign *Campaign) (*Campaign, error)
	GetByID(ctx context.Context, id string) (*Campaign, error)
	GetByWorkspaceID(ctx context.Context, workspaceID string) ([]Campaign, error)
	UpdateStatus(ctx context.Context, id string, status CampaignStatus) error
	SetStarted(ctx context.Context, id string, startedAt time.Time) error
	SetFinished(ctx context.Context, id string, finishedAt time.Time) error
	Delete(ctx context.Context, id string) error
}

// ValidationRunRepository defines operations for validation runs, managing FSM state sync.
type ValidationRunRepository interface {
	Create(ctx context.Context, run *ValidationRun) (*ValidationRun, error)
	GetByID(ctx context.Context, id string) (*ValidationRun, error)
	GetState(ctx context.Context, id string) (statemachine.State, error)
	GetByCampaignID(ctx context.Context, campaignID string) ([]ValidationRun, error)
	UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error
	SetCleanupVerified(ctx context.Context, id string, verified bool) error
	SetError(ctx context.Context, id string, errMsg string) error
	SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error
	Delete(ctx context.Context, id string) error
}

// EvidenceArtifactRepository defines operations for immutable forensic evidence storage and lookup.
type EvidenceArtifactRepository interface {
	Create(ctx context.Context, artifact *EvidenceArtifact) (*EvidenceArtifact, error)
	GetByID(ctx context.Context, id string) (*EvidenceArtifact, error)
	GetByRunID(ctx context.Context, runID string) ([]EvidenceArtifact, error)
	GetBySHA256(ctx context.Context, digest string) ([]EvidenceArtifact, error)
	ListRecent(ctx context.Context, limit int) ([]EvidenceArtifact, error)
	CountByRunID(ctx context.Context, runID string) (int64, error)
	Delete(ctx context.Context, id string) error
}

// AuditLedgerRepository defines operations for the append-only cryptographic WORM audit ledger.
type AuditLedgerRepository interface {
	AppendBlock(ctx context.Context, entry *AuditLedgerEntry) (uint64, error)
	ReadChain(ctx context.Context, fromSeq uint64, limit int) ([]AuditLedgerEntry, error)
	GetLatestBlock(ctx context.Context) (*AuditLedgerEntry, error)
	CountBlocks(ctx context.Context) (int64, error)
}

// PluginRepository defines operations for plugin catalog persistence.
type PluginRepository interface {
	UpsertPlugin(ctx context.Context, plugin *Plugin) error
	GetPluginByID(ctx context.Context, id string) (*Plugin, error)
	ListPlugins(ctx context.Context, activeOnly bool) ([]Plugin, error)
	DeactivatePlugin(ctx context.Context, id string) error
}

// ScopeRevocationRepository defines operations for tracking revoked task scope tokens.
type ScopeRevocationRepository interface {
	CreateRevocation(ctx context.Context, rev *ScopeRevocation) error
	IsTaskRevoked(ctx context.Context, taskID string) (bool, error)
	GetRevocationByTaskID(ctx context.Context, taskID string) (*ScopeRevocation, error)
	ListRecentRevocations(ctx context.Context, limit int) ([]ScopeRevocation, error)
}

// DetectionRepository defines operations for closed-loop EDR/SIEM detection persistence.
type DetectionRepository interface {
	Create(ctx context.Context, record *DetectionRecord) error
	CreateBatch(ctx context.Context, records []DetectionRecord) error
	GetByRunID(ctx context.Context, runID string) ([]DetectionRecord, error)
	UpdateRunDetectionVerdict(ctx context.Context, runID string, verdict, dossierHash string, correlatedAt time.Time) error
}

// ScanCheckpointRecord models durable scan phase & findings state stored in public.scan_checkpoints.
type ScanCheckpointRecord struct {
	ScanID          string    `json:"scan_id"`
	WorkspaceID     string    `json:"workspace_id,omitempty"`
	TargetHost      string    `json:"target_host"`
	TargetPort      int       `json:"target_port"`
	UseTLS          bool      `json:"use_tls"`
	ScanProfile     string    `json:"scan_profile"`
	ShardIndex      int       `json:"shard_index"`
	ShardTotal      int       `json:"shard_total"`
	CompletedPhases []byte    `json:"completed_phases"`
	SurfaceJSON     []byte    `json:"surface_json"`
	WAFReportJSON   []byte    `json:"waf_report_json,omitempty"`
	FindingsJSON    []byte    `json:"findings_json"`
	UpdatedAt       time.Time `json:"updated_at"`
	CreatedAt       time.Time `json:"created_at"`
}

// ScanCheckpointRepository defines CRUD operations for resumable scan checkpoints on PostgreSQL (Port 5099).
type ScanCheckpointRepository interface {
	Upsert(ctx context.Context, cp *ScanCheckpointRecord) error
	GetByScanID(ctx context.Context, scanID string) (*ScanCheckpointRecord, error)
	ListRecent(ctx context.Context, limit int) ([]ScanCheckpointRecord, error)
	Delete(ctx context.Context, scanID string) error
}

// Repositories aggregates all table repository contracts into a unified access container.
type Repositories struct {
	Workspaces       WorkspaceRepository
	Scopes           ScopeRepository
	Targets          TargetRepository
	Campaigns        CampaignRepository
	ValidationRuns   ValidationRunRepository
	Evidence         EvidenceArtifactRepository
	AuditLedger      AuditLedgerRepository
	Plugins          PluginRepository
	ScopeRevocations ScopeRevocationRepository
	Detections       DetectionRepository
	ScanCheckpoints  ScanCheckpointRepository
}

