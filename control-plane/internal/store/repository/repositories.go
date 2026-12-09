package repository

import "github.com/rric00/control-plane/internal/store"

// NewRepositories initializes and aggregates all implemented table repositories.
func NewRepositories(db store.DBTX) *store.Repositories {
	return &store.Repositories{
		Workspaces:     NewWorkspaceRepository(db),
		Scopes:         NewScopeRepository(db),
		Targets:        NewTargetRepository(db),
		Campaigns:      NewCampaignRepository(db),
		ValidationRuns: NewValidationRunRepository(db),
		Evidence:         NewEvidenceArtifactRepository(db),
		AuditLedger:      NewAuditLedgerRepository(db),
		Plugins:          NewPluginRepository(db),
		ScopeRevocations: NewScopeRevocationRepository(db),
		Detections:       NewDetectionRepository(db),
		ScanCheckpoints:  NewScanCheckpointRepository(db),
	}
}
