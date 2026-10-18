package orchestrator

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/statemachine"
)

func setupTestPipeline(t *testing.T) (*PluginValidationPipeline, *pluginengine.PluginRegistry) {
	orch, _, _ := setupTestOrchestrator(t)
	reg := pluginengine.NewPluginRegistry()
	bundler := pluginengine.NewPluginBundler()

	signer := orch.tokenSigner
	binder, err := pluginengine.NewPluginTokenBinder(signer)
	if err != nil {
		t.Fatalf("failed creating token binder: %v", err)
	}

	// Create temp python entrypoint
	tmpPy, err := os.CreateTemp("", "rico_plugin_*.py")
	if err != nil {
		t.Fatalf("failed creating temp python file: %v", err)
	}
	_, _ = tmpPy.WriteString("print('hello pipeline')")
	_ = tmpPy.Close()

	// Register test plugin
	m := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "plugin-test-pipeline",
			Name:        "Test Pipeline",
			Version:     "1.0.0",
			Category:    "Discovery",
			Author:      "Rico Core",
			Description: "Test pipeline execution",
		},
		MitreAttack: manifest.MitreAttack{
			Tactic:      "TA0007 - Discovery",
			TechniqueID: "T1082",
			Matrix:      "Enterprise",
		},
		Requirements: manifest.Requirements{
			TargetOS:           []string{"linux"},
			Architectures:      []string{"x86_64"},
			PrivilegesRequired: "user",
		},
		SafetyContract: manifest.SafetyContract{
			TimeoutSeconds:  10,
			Reversibility:   "read_only",
			ImpactLevel:     "low",
			RequiresNetwork: false,
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"test_key"},
		},
	}

	_ = reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m,
		Dir:      "/tmp",
		PyPath:   tmpPy.Name(),
		YamlPath: "",
		Checksum: "1111222233334444555566667777888811112222333344445555666677778888",
	})

	pipeline, err := NewPluginValidationPipeline(PluginPipelineConfig{
		Registry:     reg,
		Bundler:      bundler,
		TokenBinder:  binder,
		Orchestrator: orch,
	})
	if err != nil {
		t.Fatalf("failed creating plugin validation pipeline: %v", err)
	}

	return pipeline, reg
}

func TestPluginValidationPipeline_PrepareAndDispatch_Success(t *testing.T) {
	pipeline, _ := setupTestPipeline(t)

	req := PluginValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-01",
		ScopeID:    "scope-vlan-1",
		TargetIP:   "192.168.1.50", // within allowed CIDR
		PluginID:   "plugin-test-pipeline",
		Priority:   jobqueue.PriorityNormal,
		Parameters: map[string]interface{}{},
		Timeout:    5 * time.Second,
	}

	res, err := pipeline.PrepareAndDispatch(context.Background(), req)
	if err != nil {
		t.Fatalf("expected successful dispatch, got: %v", err)
	}

	if res.RunID == "" {
		t.Fatalf("expected non-empty RunID")
	}
	if res.CurrentState != statemachine.StateQueued {
		t.Fatalf("expected StateQueued, got: %v", res.CurrentState)
	}
	if len(res.BundleSHA256) != 64 {
		t.Fatalf("expected 64-char hex BundleSHA256, got: '%s'", res.BundleSHA256)
	}
	if res.SignedScopeToken == nil || res.SignedScopeToken.Payload.BundleSHA256 != res.BundleSHA256 {
		t.Fatalf("expected signed scope token BundleSHA256 '%s', got '%v'",
			res.BundleSHA256, res.SignedScopeToken)
	}
}

func TestPluginValidationPipeline_PluginNotFound(t *testing.T) {
	pipeline, _ := setupTestPipeline(t)

	req := PluginValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-01",
		ScopeID:    "scope-vlan-1",
		TargetIP:   "192.168.1.50",
		PluginID:   "non-existent-plugin",
		Priority:   jobqueue.PriorityNormal,
	}

	_, err := pipeline.PrepareAndDispatch(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error for non-existent plugin, got nil")
	}
}
