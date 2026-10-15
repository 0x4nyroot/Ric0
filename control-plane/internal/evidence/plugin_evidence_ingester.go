package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

var (
	ErrNilValidationResult = errors.New("plugin evidence: validation result raw JSON cannot be empty")
	ErrMalformedJSON       = errors.New("plugin evidence: malformed validation result JSON")
)

// PythonArtifact mirrors the structure produced by the Python Validation SDK.
type PythonArtifact struct {
	ArtifactType string         `json:"artifact_type"`
	Identifier   string         `json:"identifier"`
	SHA256       string         `json:"sha256"`
	Data         map[string]any `json:"data"`
}

// PythonValidationResult mirrors the root JSON payload returned by SecurityValidationPlugin.run_safe.
type PythonValidationResult struct {
	PluginID              string           `json:"plugin_id"`
	Status                string           `json:"status"`
	StartTime             float64          `json:"start_time"`
	EndTime               float64          `json:"end_time"`
	DurationMs            float64          `json:"duration_ms"`
	Evidence              []PythonArtifact `json:"evidence"`
	CleanupSuccess        bool             `json:"cleanup_success"`
	SystemResidueDetected bool             `json:"system_residue_detected"`
	Message               string           `json:"message"`
	Telemetry             map[string]any   `json:"telemetry,omitempty"`
}

// PluginIngestionSummary reports persisted artifacts count and ledger blocks created.
type PluginIngestionSummary struct {
	RunID                 string                    `json:"run_id"`
	PluginID              string                    `json:"plugin_id"`
	Status                string                    `json:"status"`
	TotalArtifacts        int                       `json:"total_artifacts"`
	Artifacts             []*store.EvidenceArtifact `json:"artifacts"`
	CleanupSuccess        bool                      `json:"cleanup_success"`
	SystemResidueDetected bool                      `json:"system_residue_detected"`
	LedgerBlocksCreated   int                       `json:"ledger_blocks_created"`
}

// PluginEvidenceIngester parses structured Python ValidationResult payloads,
// inserts each artifact into PostgreSQL 5099, and seals them in the SHA-256 WORM audit ledger.
type PluginEvidenceIngester struct {
	repo      store.EvidenceArtifactRepository
	ledgerSvc *LedgerService
}

// NewPluginEvidenceIngester instantiates a new PluginEvidenceIngester.
func NewPluginEvidenceIngester(repo store.EvidenceArtifactRepository, ledgerSvc *LedgerService) *PluginEvidenceIngester {
	return &PluginEvidenceIngester{
		repo:      repo,
		ledgerSvc: ledgerSvc,
	}
}

// IngestPluginValidationResult unmarshals the raw JSON, stores each artifact,
// and cryptographically records each event into the WORM audit ledger.
func (p *PluginEvidenceIngester) IngestPluginValidationResult(ctx context.Context, runID string, rawJSON []byte) (*PluginIngestionSummary, error) {
	if p.repo == nil {
		return nil, ErrNilEvidenceRepo
	}
	if len(rawJSON) == 0 {
		return nil, ErrNilValidationResult
	}

	var res PythonValidationResult
	if err := json.Unmarshal(rawJSON, &res); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedJSON, err)
	}

	persistedArtifacts := make([]*store.EvidenceArtifact, 0, len(res.Evidence))
	ledgerBlocks := 0

	var runIDForLedger string
	if store.IsValidUUID(runID) {
		runIDForLedger = runID
	}

	// 1. Process and persist each structured evidence artifact
	for _, art := range res.Evidence {
		rawOutputBytes, err := json.Marshal(art.Data)
		if err != nil {
			rawOutputBytes = []byte("{}")
		}

		metaBytes, _ := json.Marshal(map[string]any{
			"identifier": art.Identifier,
			"plugin_id":  res.PluginID,
			"status":     res.Status,
		})

		artifactEntity := &store.EvidenceArtifact{
			RunID:        runID,
			ArtifactType: art.ArtifactType,
			RawOutput:    string(rawOutputBytes),
			SHA256Digest: art.SHA256,
			Metadata:     metaBytes,
			CapturedAt:   time.Now(),
		}

		created, err := p.repo.Create(ctx, artifactEntity)
		if err != nil {
			return nil, fmt.Errorf("failed inserting plugin evidence artifact '%s': %w", art.Identifier, err)
		}
		persistedArtifacts = append(persistedArtifacts, created)

		// 2. Record WORM audit block
		if p.ledgerSvc != nil {
			payloadStr := string(rawOutputBytes)
			eventType := fmt.Sprintf("PLUGIN_EVIDENCE_%s", art.Identifier)
			if _, err := p.ledgerSvc.RecordEvent(ctx, runIDForLedger, eventType, art.SHA256, &payloadStr); err != nil {
				return nil, fmt.Errorf("failed sealing artifact in WORM ledger: %w", err)
			}
			ledgerBlocks++
		}
	}

	// 3. Record system residue or cleanup events in WORM ledger if present
	if p.ledgerSvc != nil {
		if res.SystemResidueDetected {
			msg := fmt.Sprintf("Residue detected during cleanup of plugin '%s'", res.PluginID)
			_, _ = p.ledgerSvc.RecordEvent(ctx, runIDForLedger, "SYSTEM_RESIDUE_DETECTED", "", &msg)
			ledgerBlocks++
		}
		if res.CleanupSuccess {
			msg := fmt.Sprintf("Zero-residue cleanup verified for plugin '%s'", res.PluginID)
			_, _ = p.ledgerSvc.RecordEvent(ctx, runIDForLedger, "CLEANUP_VERIFIED", "", &msg)
			ledgerBlocks++
		}
	}

	return &PluginIngestionSummary{
		RunID:                 runID,
		PluginID:              res.PluginID,
		Status:                res.Status,
		TotalArtifacts:        len(persistedArtifacts),
		Artifacts:             persistedArtifacts,
		CleanupSuccess:        res.CleanupSuccess,
		SystemResidueDetected: res.SystemResidueDetected,
		LedgerBlocksCreated:   ledgerBlocks,
	}, nil
}
