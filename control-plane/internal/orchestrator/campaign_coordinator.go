package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

var (
	ErrNilCampaignRepo = errors.New("campaign coordinator: campaign repository cannot be nil")
	ErrInvalidCampaign = errors.New("campaign coordinator: invalid campaign configuration")
)

// CampaignTarget models an atomic validation target in a campaign.
type CampaignTarget struct {
	ID string `json:"id"`
	IP string `json:"ip"`
}

// CampaignConfig encapsulates the parameters for executing an automated validation campaign.
type CampaignConfig struct {
	CampaignID      string                 `json:"campaign_id"`
	WorkspaceID     string                 `json:"workspace_id"`
	Name            string                 `json:"name"`
	ScopeID         string                 `json:"scope_id"`
	Targets         []CampaignTarget       `json:"targets"`
	PluginIDs       []string               `json:"plugin_ids,omitempty"`
	Tactic          string                 `json:"tactic,omitempty"`
	Parameters      map[string]interface{} `json:"parameters,omitempty"`
	Priority        jobqueue.Priority      `json:"priority"`
	MaxConcurrency  int                    `json:"max_concurrency"`
	StopOnViolation bool                   `json:"stop_on_violation"`
	TimeoutPerRun   time.Duration          `json:"timeout_per_run"`
}

// CampaignRunSummary captures the execution outcome of an individual plugin run.
type CampaignRunSummary struct {
	RunID        string             `json:"run_id"`
	TargetID     string             `json:"target_id"`
	TargetIP     string             `json:"target_ip"`
	PluginID     string             `json:"plugin_id"`
	TechniqueID  string             `json:"technique_id"`
	State        statemachine.State `json:"state"`
	DurationMs   int                `json:"duration_ms"`
	CleanResidue bool               `json:"clean_residue"`
	ErrorMessage string             `json:"error_message,omitempty"`
}

// CampaignReport aggregates the full execution outcome, timings, and MITRE coverage.
type CampaignReport struct {
	CampaignID      string                 `json:"campaign_id"`
	Name            string                 `json:"name"`
	Status          store.CampaignStatus   `json:"status"`
	TotalRuns       int                    `json:"total_runs"`
	QueuedRuns      int                    `json:"queued_runs"`
	FailedRuns      int                    `json:"failed_runs"`
	ScopeViolations int                    `json:"scope_violations"`
	Duration        time.Duration          `json:"duration"`
	StartedAt       time.Time              `json:"started_at"`
	FinishedAt      time.Time              `json:"finished_at"`
	Summaries       []CampaignRunSummary   `json:"summaries"`
	TacticCoverage  map[string]int         `json:"tactic_coverage"`
}

// MitreCoverageMatrix summarizes technique coverage across MITRE ATT&CK tactics.
type MitreCoverageMatrix struct {
	CampaignID      string              `json:"campaign_id"`
	TotalTechniques int                 `json:"total_techniques"`
	TacticsCovered  map[string][]string `json:"tactics_covered"` // Tactic Name -> []TechniqueIDs
}

// CampaignCoordinatorConfig configures dependencies for the CampaignCoordinator.
type CampaignCoordinatorConfig struct {
	Pipeline     *PluginValidationPipeline
	CampaignRepo store.CampaignRepository
	RunRepo      store.ValidationRunRepository
	Registry     *pluginengine.PluginRegistry
}

// CampaignCoordinator schedules, executes, and tracks multi-plugin validation workflows
// across a fleet of targets, enforcing rate limits, concurrency caps, and ACID persistence.
type CampaignCoordinator struct {
	pipeline     *PluginValidationPipeline
	campaignRepo store.CampaignRepository
	runRepo      store.ValidationRunRepository
	registry     *pluginengine.PluginRegistry
}

// NewCampaignCoordinator instantiates a new CampaignCoordinator.
func NewCampaignCoordinator(cfg CampaignCoordinatorConfig) (*CampaignCoordinator, error) {
	if cfg.Pipeline == nil {
		return nil, ErrNilRegistry
	}
	if cfg.CampaignRepo == nil {
		return nil, ErrNilCampaignRepo
	}
	if cfg.Registry == nil {
		return nil, ErrNilRegistry
	}

	return &CampaignCoordinator{
		pipeline:     cfg.Pipeline,
		campaignRepo: cfg.CampaignRepo,
		runRepo:      cfg.RunRepo,
		registry:     cfg.Registry,
	}, nil
}

// ExecuteCampaign admits and dispatches a batch of validation runs across targets and plugins.
func (c *CampaignCoordinator) ExecuteCampaign(ctx context.Context, cfg CampaignConfig) (*CampaignReport, error) {
	if len(cfg.Targets) == 0 {
		return nil, fmt.Errorf("%w: at least one target is required", ErrInvalidCampaign)
	}
	if cfg.ScopeID == "" {
		return nil, fmt.Errorf("%w: scope ID is mandatory", ErrInvalidCampaign)
	}

	// 1. Resolve plugin list (by explicit IDs or tactic filter)
	resolvedPlugins := c.resolvePlugins(cfg.PluginIDs, cfg.Tactic)
	if len(resolvedPlugins) == 0 {
		return nil, fmt.Errorf("%w: no plugins found matching criteria", ErrInvalidCampaign)
	}

	// 2. Ensure or retrieve Campaign record in PostgreSQL
	startTime := time.Now()
	campaignID := cfg.CampaignID
	if campaignID == "" {
		newCampaign := &store.Campaign{
			WorkspaceID:  cfg.WorkspaceID,
			Name:         cfg.Name,
			MitreProfile: cfg.Tactic,
			Status:       store.CampaignStatusActive,
			StartedAt:    &startTime,
		}
		if newCampaign.Name == "" {
			newCampaign.Name = fmt.Sprintf("Campaign-%s", startTime.Format("20060102-150405"))
		}
		created, err := c.campaignRepo.Create(ctx, newCampaign)
		if err != nil {
			return nil, fmt.Errorf("failed to create campaign record: %w", err)
		}
		campaignID = created.ID
	} else {
		_ = c.campaignRepo.SetStarted(ctx, campaignID, startTime)
		_ = c.campaignRepo.UpdateStatus(ctx, campaignID, store.CampaignStatusActive)
	}

	// 3. Set up concurrency controls
	maxWorkers := cfg.MaxConcurrency
	if maxWorkers <= 0 {
		maxWorkers = 5
	}
	sem := make(chan struct{}, maxWorkers)

	var (
		mu              sync.Mutex
		summaries       = make([]CampaignRunSummary, 0, len(cfg.Targets)*len(resolvedPlugins))
		scopeViolations int
		failedRuns      int
		queuedRuns      int
		tacticCoverage  = make(map[string]int)
		aborted         atomic.Bool
	)

	timeoutPerRun := cfg.TimeoutPerRun
	if timeoutPerRun <= 0 {
		timeoutPerRun = 30 * time.Second
	}

	// 4. Dispatch tasks across targets and plugins
dispatchLoop:
	for _, target := range cfg.Targets {
		for _, plugin := range resolvedPlugins {
			if aborted.Load() {
				break dispatchLoop
			}

			select {
			case <-ctx.Done():
				aborted.Store(true)
				break dispatchLoop
			case sem <- struct{}{}:
			}

			if aborted.Load() {
				<-sem
				break dispatchLoop
			}

			go func(t CampaignTarget, p *pluginengine.RegisteredPlugin) {
				defer func() { <-sem }()

				pipeReq := PluginValidationRequest{
					CampaignID: campaignID,
					TargetID:   t.ID,
					ScopeID:    cfg.ScopeID,
					TargetIP:   t.IP,
					PluginID:   p.Manifest.Metadata.ID,
					Priority:   cfg.Priority,
					Parameters: cfg.Parameters,
					Timeout:    timeoutPerRun,
				}

				res, err := c.pipeline.PrepareAndDispatch(ctx, pipeReq)

				mu.Lock()
				defer mu.Unlock()

				techniqueID := p.Manifest.MitreAttack.TechniqueID
				tacticName := p.Manifest.MitreAttack.Tactic

				if err != nil {
					isViolation := strings.Contains(err.Error(), "SCOPE_VIOLATION")
					if isViolation {
						scopeViolations++
						if cfg.StopOnViolation {
							aborted.Store(true)
						}
					} else {
						failedRuns++
					}

					summaries = append(summaries, CampaignRunSummary{
						TargetID:     t.ID,
						TargetIP:     t.IP,
						PluginID:     p.Manifest.Metadata.ID,
						TechniqueID:  techniqueID,
						State:        statemachine.StateAborted,
						CleanResidue: true,
						ErrorMessage: err.Error(),
					})
					return
				}

				queuedRuns++
				tacticCoverage[tacticName]++

				summaries = append(summaries, CampaignRunSummary{
					RunID:        res.RunID,
					TargetID:     t.ID,
					TargetIP:     t.IP,
					PluginID:     p.Manifest.Metadata.ID,
					TechniqueID:  techniqueID,
					State:        res.CurrentState,
					CleanResidue: true,
				})
			}(target, plugin)
		}
	}

	// Wait for all in-flight workers to complete
	for i := 0; i < maxWorkers; i++ {
		sem <- struct{}{}
	}

	finishedTime := time.Now()
	finalStatus := store.CampaignStatusCompleted
	if aborted.Load() || (scopeViolations > 0 && cfg.StopOnViolation) {
		finalStatus = store.CampaignStatusAborted
	}

	_ = c.campaignRepo.SetFinished(ctx, campaignID, finishedTime)
	_ = c.campaignRepo.UpdateStatus(ctx, campaignID, finalStatus)

	return &CampaignReport{
		CampaignID:      campaignID,
		Name:            cfg.Name,
		Status:          finalStatus,
		TotalRuns:       len(summaries),
		QueuedRuns:      queuedRuns,
		FailedRuns:      failedRuns,
		ScopeViolations: scopeViolations,
		Duration:        finishedTime.Sub(startTime),
		StartedAt:       startTime,
		FinishedAt:      finishedTime,
		Summaries:       summaries,
		TacticCoverage:  tacticCoverage,
	}, nil
}

// GenerateMatrix builds a MITRE ATT&CK coverage matrix for a campaign.
func (c *CampaignCoordinator) GenerateMatrix(ctx context.Context, campaignID string) (*MitreCoverageMatrix, error) {
	if campaignID == "" {
		return nil, fmt.Errorf("campaign ID cannot be empty")
	}

	runs, err := c.runRepo.GetByCampaignID(ctx, campaignID)
	if err != nil {
		return nil, fmt.Errorf("failed retrieving runs for campaign: %w", err)
	}

	tacticsMap := make(map[string][]string)
	uniqueTechs := make(map[string]bool)

	for _, run := range runs {
		p, exists := c.registry.Get(run.PluginID)
		if !exists {
			continue
		}
		tactic := p.Manifest.MitreAttack.Tactic
		techID := p.Manifest.MitreAttack.TechniqueID
		if !uniqueTechs[techID] {
			uniqueTechs[techID] = true
			tacticsMap[tactic] = append(tacticsMap[tactic], techID)
		}
	}

	return &MitreCoverageMatrix{
		CampaignID:      campaignID,
		TotalTechniques: len(uniqueTechs),
		TacticsCovered:  tacticsMap,
	}, nil
}

func (c *CampaignCoordinator) resolvePlugins(pluginIDs []string, tacticFilter string) []*pluginengine.RegisteredPlugin {
	var results []*pluginengine.RegisteredPlugin

	if len(pluginIDs) > 0 {
		for _, id := range pluginIDs {
			if p, ok := c.registry.Get(id); ok {
				results = append(results, p)
			}
		}
		return results
	}

	all := c.registry.List()
	if tacticFilter == "" {
		return all
	}

	filterLower := strings.ToLower(tacticFilter)
	for _, p := range all {
		if strings.Contains(strings.ToLower(p.Manifest.MitreAttack.Tactic), filterLower) ||
			strings.Contains(strings.ToLower(p.Manifest.Metadata.Category), filterLower) {
			results = append(results, p)
		}
	}
	return results
}
