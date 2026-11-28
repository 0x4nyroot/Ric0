package playbook

import (
	"context"
	"time"
)

// Playbook represents a declarative multi-step Attack-Path DAG verification scenario.
type Playbook struct {
	SchemaVersion      string         `yaml:"schema_version" json:"schema_version"`
	PlaybookID         string         `yaml:"playbook_id" json:"playbook_id"`
	Name               string         `yaml:"name" json:"name"`
	Wave               string         `yaml:"wave" json:"wave"`
	DomainFamily       string         `yaml:"domain_family,omitempty" json:"domain_family,omitempty"`
	SafetyTier         string         `yaml:"safety_tier" json:"safety_tier"`
	MaxDurationSeconds int            `yaml:"max_duration_seconds" json:"max_duration_seconds"`
	RollbackPolicy     string         `yaml:"rollback_policy" json:"rollback_policy"`
	Nodes              []PlaybookNode `yaml:"nodes" json:"nodes"`
}

// PlaybookNode is one vertex in the verification DAG.
type PlaybookNode struct {
	ID        string         `yaml:"id" json:"id"`
	DependsOn []string       `yaml:"depends_on,omitempty" json:"depends_on,omitempty"`
	When      string         `yaml:"when,omitempty" json:"when,omitempty"`
	ProbeID   string         `yaml:"probe_id" json:"probe_id"`
	Params    map[string]any `yaml:"params,omitempty" json:"params,omitempty"`
}

// StepResult captures the outcome, redacted bound inputs, and evidence of a DAG node.
type StepResult struct {
	NodeID          string         `json:"node_id"`
	ProbeID         string         `json:"probe_id"`
	Status          string         `json:"status"`
	Verdict         string         `json:"verdict"`
	Skipped         bool           `json:"skipped,omitempty"`
	BoundInputs     map[string]any `json:"bound_inputs_redacted,omitempty"`
	Evidence        map[string]any `json:"evidence,omitempty"`
	CleanupVerified bool           `json:"cleanup_verified"`
	DurationMs      int64          `json:"duration_ms"`
}

// RunResult summarizes a completed or rolled-back DAG Playbook execution.
type RunResult struct {
	PlaybookRunID       string        `json:"playbook_run_id"`
	PlaybookID          string        `json:"playbook_id"`
	TargetHost          string        `json:"target_host"`
	TargetPort          int           `json:"target_port"`
	SafetyTier          string        `json:"safety_tier"`
	DryRunOnly          bool          `json:"dry_run_only"`
	Status              string        `json:"status"`
	Verdict             string        `json:"verdict"`
	Steps               []StepResult  `json:"steps"`
	RollbackExecuted    bool          `json:"rollback_executed"`
	RolledBackNodes     []string      `json:"rolled_back_nodes,omitempty"`
	ZeroResidueVerified bool          `json:"zero_residue_verified"`
	DurationMs          int64         `json:"duration_ms"`
	Error               string        `json:"error,omitempty"`
	CompletedAt         time.Time     `json:"completed_at"`
}

// ScopeCheckFunc validates whether a target host/port/mutation is authorized before running any DAG node.
type ScopeCheckFunc func(ctx context.Context, targetHost string, targetPort int, requiresControlledMutation bool) error

// ProbeExecFunc executes a single probe node and returns its structured result map + optional cleanup hook.
type ProbeExecFunc func(ctx context.Context, probeID string, targetHost string, params map[string]any) (result map[string]any, cleanup func(context.Context) error, err error)

// RunOptions configures a Playbook DAG execution.
type RunOptions struct {
	PlaybookRunID  string
	TargetHost     string
	TargetPort     int
	APIprefix      string
	Vars           map[string]any
	DryRunOnly     bool
	ScopeChecker   ScopeCheckFunc
	ProbeExecutor  ProbeExecFunc
}
