package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
)

var (
	ErrNilRegistry       = errors.New("pipeline: plugin registry cannot be nil")
	ErrNilBundler        = errors.New("pipeline: plugin bundler cannot be nil")
	ErrNilTokenBinder    = errors.New("pipeline: token binder cannot be nil")
	ErrNilOrchestrator   = errors.New("pipeline: orchestrator cannot be nil")
	ErrPluginNotFound    = errors.New("pipeline: requested plugin not found in registry")
)

// PluginValidationRequest encapsulates parameters required to dispatch a plugin validation.
type PluginValidationRequest struct {
	CampaignID string                 `json:"campaign_id"`
	TargetID   string                 `json:"target_id"`
	ScopeID    string                 `json:"scope_id"`
	TargetIP   string                 `json:"target_ip"`
	PluginID   string                 `json:"plugin_id"`
	Priority   jobqueue.Priority      `json:"priority"`
	Parameters map[string]interface{} `json:"parameters"`
	Timeout    time.Duration          `json:"timeout"`
}

// PluginValidationResult represents the staged validation run.
type PluginValidationResult struct {
	RunID            string                  `json:"run_id"`
	CurrentState     statemachine.State      `json:"current_state"`
	SignedScopeToken *scope.SignedScopeToken `json:"signed_scope_token"`
	BundleSHA256     string                  `json:"bundle_sha256"`
	CreatedAt        time.Time               `json:"created_at"`
}

// PluginPipelineConfig configures dependencies for the plugin validation pipeline.
type PluginPipelineConfig struct {
	Registry     *pluginengine.PluginRegistry
	Bundler      *pluginengine.PluginBundler
	TokenBinder  *pluginengine.PluginTokenBinder
	Orchestrator *Orchestrator
}

// PluginValidationPipeline coordinates in-memory bundling, cryptographic scope token binding,
// and queuing into the Orchestrator lifecycle.
type PluginValidationPipeline struct {
	registry     *pluginengine.PluginRegistry
	bundler      *pluginengine.PluginBundler
	tokenBinder  *pluginengine.PluginTokenBinder
	orchestrator *Orchestrator
}

// NewPluginValidationPipeline instantiates a new PluginValidationPipeline.
func NewPluginValidationPipeline(cfg PluginPipelineConfig) (*PluginValidationPipeline, error) {
	if cfg.Registry == nil {
		return nil, ErrNilRegistry
	}
	if cfg.Bundler == nil {
		return nil, ErrNilBundler
	}
	if cfg.TokenBinder == nil {
		return nil, ErrNilTokenBinder
	}
	if cfg.Orchestrator == nil {
		return nil, ErrNilOrchestrator
	}

	return &PluginValidationPipeline{
		registry:     cfg.Registry,
		bundler:      cfg.Bundler,
		tokenBinder:  cfg.TokenBinder,
		orchestrator: cfg.Orchestrator,
	}, nil
}

// PrepareAndDispatch validates inputs, bundles plugin files in RAM, binds the bundle SHA-256
// into an Ed25519 signed scope token, and queues the job in the Orchestrator.
func (p *PluginValidationPipeline) PrepareAndDispatch(ctx context.Context, req PluginValidationRequest) (*PluginValidationResult, error) {
	// 1. Fetch registered plugin from registry
	plugin, exists := p.registry.Get(req.PluginID)
	if !exists || plugin == nil {
		return nil, fmt.Errorf("%w: '%s'", ErrPluginNotFound, req.PluginID)
	}

	// 2. Validate input parameters against manifest schema
	if req.Parameters == nil {
		req.Parameters = make(map[string]interface{})
	}
	if err := manifest.ValidateParameters(plugin.Manifest.Parameters, req.Parameters); err != nil {
		return nil, fmt.Errorf("parameter validation failed for plugin '%s': %w", req.PluginID, err)
	}

	// 3. Build in-memory plugin payload bundle
	bundle, rawBundleJSON, err := p.bundler.BundlePlugin(plugin, req.Parameters)
	if err != nil {
		return nil, fmt.Errorf("failed bundling plugin: %w", err)
	}

	// 4. Calculate execution timeout
	timeout := req.Timeout
	if timeout <= 0 {
		timeoutSeconds := plugin.Manifest.SafetyContract.TimeoutSeconds
		if timeoutSeconds <= 0 {
			timeoutSeconds = 15
		}
		timeout = time.Duration(timeoutSeconds) * time.Second
	}

	// 5. Delegate to Orchestrator with the bundled payload
	startReq := StartValidationRequest{
		CampaignID:   req.CampaignID,
		TargetID:     req.TargetID,
		ScopeID:      req.ScopeID,
		TargetIP:     req.TargetIP,
		PluginID:     req.PluginID,
		Priority:     req.Priority,
		Payload:      rawBundleJSON,
		BundleSHA256: bundle.BundleSHA256,
		Timeout:      timeout,
	}

	res, err := p.orchestrator.StartValidation(ctx, startReq)
	if err != nil {
		return nil, err
	}

	return &PluginValidationResult{
		RunID:            res.RunID,
		CurrentState:     res.CurrentState,
		SignedScopeToken: res.SignedScopeToken,
		BundleSHA256:     bundle.BundleSHA256,
		CreatedAt:        res.CreatedAt,
	}, nil
}
