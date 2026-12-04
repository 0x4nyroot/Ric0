package playbook

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const samplePlaybookYAML = `
schema_version: "1.0"
playbook_id: "playbook_001"
name: "OAuth Redirect/PKCE Check to Multi-Tenant BOLA Validation"
wave: "Dalga 1A (Faz 21)"
safety_tier: "safe_readonly"
max_duration_seconds: 120
rollback_policy: "lifo_mandatory"
nodes:
  - id: "discover_api"
    probe_id: "appsec_326_well_known_openid_config_audit"
    params:
      target_host: "{{scope.target_host}}"
      target_port: 8080
  - id: "pkce_check"
    depends_on: ["discover_api"]
    when: "nodes.discover_api.verdict == 'CONTROL_GAP_CONFIRMED' || nodes.discover_api.evidence.token_endpoint != ''"
    probe_id: "weblogic_029"
    params:
      target_path: "{{nodes.discover_api.evidence.token_endpoint}}"
      auth_token: "secret-bearer-token"
`

func TestPlaybook_DAGCycleRejection(t *testing.T) {
	cyclic := `
schema_version: "1.0"
playbook_id: "playbook_cycle"
name: "Cyclic"
wave: "Test"
safety_tier: "safe_readonly"
nodes:
  - id: "a"
    depends_on: ["b"]
    probe_id: "weblogic_001"
  - id: "b"
    depends_on: ["a"]
    probe_id: "weblogic_002"
`
	if _, err := ParsePlaybookYAML([]byte(cyclic)); !errors.Is(err, ErrDAGCycle) {
		t.Fatalf("expected ErrDAGCycle, got: %v", err)
	}
}

func TestPlaybook_EvidenceBindingAndRedaction(t *testing.T) {
	pb, err := ParsePlaybookYAML([]byte(samplePlaybookYAML))
	if err != nil {
		t.Fatalf("ParsePlaybookYAML failed: %v", err)
	}

	var seenTargetPath string
	res, err := Execute(context.Background(), pb, RunOptions{
		PlaybookRunID: "pb-run-01",
		TargetHost:    "127.0.0.1",
		TargetPort:    8080,
		ProbeExecutor: func(ctx context.Context, probeID, targetHost string, params map[string]any) (map[string]any, func(context.Context) error, error) {
			if probeID == "appsec_326_well_known_openid_config_audit" {
				return map[string]any{
					"verdict": "CONTROL_ENFORCED",
					"evidence": map[string]any{
						"token_endpoint": "/oauth/token",
					},
				}, nil, nil
			}
			seenTargetPath, _ = params["target_path"].(string)
			return map[string]any{
				"verdict": "CONTROL_GAP_CONFIRMED",
			}, nil, nil
		},
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if seenTargetPath != "/oauth/token" {
		t.Fatalf("expected bound target_path '/oauth/token', got %q", seenTargetPath)
	}
	if res.Verdict != "CONTROL_GAP_CONFIRMED" || len(res.Steps) != 2 {
		t.Fatalf("unexpected run result: %+v", res)
	}
	if res.Steps[1].BoundInputs["auth_token"] != "[REDACTED]" {
		t.Fatalf("expected sensitive auth_token redacted in step binding, got: %v", res.Steps[1].BoundInputs["auth_token"])
	}
}

func TestPlaybook_LIFORollbackAndScopeViolation(t *testing.T) {
	pb := &Playbook{
		SchemaVersion:  "1.0",
		PlaybookID:     "playbook_002",
		Name:           "Canary Rollback Test",
		Wave:           "Dalga 1A",
		SafetyTier:     "controlled_canary_rollback",
		RollbackPolicy: "lifo_mandatory",
		Nodes: []PlaybookNode{
			{ID: "step1", ProbeID: "weblogic_001"},
			{ID: "step2", DependsOn: []string{"step1"}, ProbeID: "weblogic_002"},
		},
	}

	var rollbackOrder []string
	res, err := Execute(context.Background(), pb, RunOptions{
		PlaybookRunID: "pb-run-02",
		TargetHost:    "127.0.0.1",
		TargetPort:    8080,
		ProbeExecutor: func(ctx context.Context, probeID, targetHost string, params map[string]any) (map[string]any, func(context.Context) error, error) {
			if probeID == "weblogic_001" {
				return map[string]any{"verdict": "CONTROL_ENFORCED"}, func(context.Context) error {
					rollbackOrder = append(rollbackOrder, "step1")
					return nil
				}, nil
			}
			return nil, func(context.Context) error {
				rollbackOrder = append(rollbackOrder, "step2")
				return nil
			}, errors.New("simulated failure")
		},
	})
	if err == nil {
		t.Fatal("expected execution error on step2")
	}
	if !res.RollbackExecuted || len(rollbackOrder) != 2 || rollbackOrder[0] != "step2" || rollbackOrder[1] != "step1" {
		t.Fatalf("expected LIFO rollback [step2, step1], got: %v", rollbackOrder)
	}

	// Port 5432 must fail-closed immediately
	res5432, err5432 := Execute(context.Background(), pb, RunOptions{
		PlaybookRunID: "pb-run-5432",
		TargetHost:    "127.0.0.1",
		TargetPort:    5432,
		ProbeExecutor: func(ctx context.Context, probeID, targetHost string, params map[string]any) (map[string]any, func(context.Context) error, error) {
			return nil, nil, nil
		},
	})
	if err5432 == nil || !strings.Contains(res5432.Verdict, "SCOPE_VIOLATION") {
		t.Fatalf("expected SCOPE_VIOLATION for port 5432, got res=%+v err=%v", res5432, err5432)
	}
}

func TestPlaybook_LoadPhase21Dalga1ACatalog(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 12 {
		t.Fatalf("expected at least 12 Dalga 1A playbooks, got %d", len(pbs))
	}
	for i := 0; i < 12; i++ {
		if pbs[i].DomainFamily != "weblogic" {
			t.Errorf("playbook %s expected domain_family 'weblogic', got %q", pbs[i].PlaybookID, pbs[i].DomainFamily)
		}
		if len(pbs[i].Nodes) < 3 {
			t.Errorf("playbook %s expected at least 3 DAG nodes, got %d", pbs[i].PlaybookID, len(pbs[i].Nodes))
		}
	}
}

func TestPlaybook_LoadPhase22Dalga1BCatalog(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 18 {
		t.Fatalf("expected at least 18 playbooks (Dalga 1A + Dalga 1B), got %d", len(pbs))
	}
	clientCount := 0
	for _, pb := range pbs {
		if pb.DomainFamily == "client" {
			clientCount++
			if pb.SafetyTier != "safe_readonly" {
				t.Errorf("client playbook %s expected safety_tier 'safe_readonly', got %q", pb.PlaybookID, pb.SafetyTier)
			}
			if len(pb.Nodes) < 4 {
				t.Errorf("client playbook %s expected at least 4 DAG nodes, got %d", pb.PlaybookID, len(pb.Nodes))
			}
		}
	}
	if clientCount != 6 {
		t.Fatalf("expected exactly 6 Dalga 1B client playbooks (playbook_013..018), got %d", clientCount)
	}
}

func TestPlaybook_LoadPhase23Dalga2ACatalog(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 28 {
		t.Fatalf("expected at least 28 playbooks (Dalga 1A + 1B + 2A), got %d", len(pbs))
	}
	adCount := 0
	for _, pb := range pbs {
		if pb.DomainFamily == "ad" {
			adCount++
			if len(pb.Nodes) < 4 {
				t.Errorf("ad playbook %s expected at least 4 DAG nodes, got %d", pb.PlaybookID, len(pb.Nodes))
			}
		}
	}
	if adCount != 10 {
		t.Fatalf("expected exactly 10 Dalga 2A AD playbooks (playbook_019..028), got %d", adCount)
	}
}

func TestPlaybook_LoadPhase24Dalga2BCatalog(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 34 {
		t.Fatalf("expected at least 34 playbooks (Dalga 1A + 1B + 2A + 2B), got %d", len(pbs))
	}
	netCount := 0
	for _, pb := range pbs {
		if pb.DomainFamily == "net" {
			netCount++
			if len(pb.Nodes) < 4 {
				t.Errorf("net playbook %s expected at least 4 DAG nodes, got %d", pb.PlaybookID, len(pb.Nodes))
			}
		}
	}
	if netCount != 6 {
		t.Fatalf("expected exactly 6 Dalga 2B Net playbooks (playbook_029..034), got %d", netCount)
	}
}

func TestPlaybook_LoadPhase25Dalga3Catalog(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 46 {
		t.Fatalf("expected at least 46 playbooks (Dalga 1A..3), got %d", len(pbs))
	}
	cloudCount, k8sCount, cicdCount := 0, 0, 0
	for _, pb := range pbs {
		switch pb.DomainFamily {
		case "cloud":
			cloudCount++
		case "k8s":
			k8sCount++
		case "cicd":
			cicdCount++
		}
	}
	if cloudCount != 5 || k8sCount != 4 || cicdCount != 3 {
		t.Fatalf("expected Dalga 3 playbooks (5 cloud, 4 k8s, 3 cicd), got (%d, %d, %d)", cloudCount, k8sCount, cicdCount)
	}
}

func TestPlaybook_LoadPhase26Dalga4Catalog(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 50 {
		t.Fatalf("expected at least 50 playbooks (Dalga 1A..4), got %d", len(pbs))
	}
	protoCount := 0
	for _, pb := range pbs {
		if pb.DomainFamily == "proto" {
			protoCount++
		}
	}
	if protoCount != 4 {
		t.Fatalf("expected 4 Dalga 4 proto playbooks (playbook_047..050), got %d", protoCount)
	}
}

func TestBindNodeParams_TargetPortCoercedToInt(t *testing.T) {
	bound := bindNodeParams(
		map[string]any{
			"target_host": "{{scope.target_host}}",
			"target_port": "{{scope.target_port}}",
		},
		"127.0.0.1",
		10088,
		"",
		nil,
		nil,
	)
	port, ok := bound["target_port"].(int)
	if !ok {
		t.Fatalf("expected target_port to bind as int, got %T (%v)", bound["target_port"], bound["target_port"])
	}
	if port != 10088 {
		t.Fatalf("expected target_port 10088, got %d", port)
	}
}

func TestBindNodeParams_InheritsScopePortHostAndAPIPrefix(t *testing.T) {
	// Node omitting target_host, target_port, and api_prefix must inherit from RunOptions.
	bound := bindNodeParams(
		map[string]any{
			"target_path": "/api/v1/coupons/apply",
		},
		"10.0.0.42",
		3443,
		"/v2",
		nil,
		nil,
	)
	if bound["target_host"] != "10.0.0.42" {
		t.Fatalf("expected inherited target_host '10.0.0.42', got %v", bound["target_host"])
	}
	if port, ok := bound["target_port"].(int); !ok || port != 3443 {
		t.Fatalf("expected inherited target_port int(3443), got %T(%v)", bound["target_port"], bound["target_port"])
	}
	if bound["api_prefix"] != "/v2" {
		t.Fatalf("expected inherited api_prefix '/v2', got %v", bound["api_prefix"])
	}

	// Explicit node-level override must still take precedence over RunOptions.
	override := bindNodeParams(
		map[string]any{
			"target_port": 9443,
		},
		"10.0.0.42",
		3443,
		"",
		nil,
		nil,
	)
	if port, ok := override["target_port"].(int); !ok || port != 9443 {
		t.Fatalf("expected explicit node override target_port int(9443), got %T(%v)", override["target_port"], override["target_port"])
	}
}

func TestAllPlaybooks_ForwardCustomTargetPortWithout8080Fallback(t *testing.T) {
	pbs, err := LoadPlaybooksFromDir("../../../playbooks")
	if err != nil {
		t.Fatalf("LoadPlaybooksFromDir failed: %v", err)
	}
	if len(pbs) < 52 {
		t.Fatalf("expected at least 52 playbooks, got %d", len(pbs))
	}

	const customPort = 13370
	for _, pb := range pbs {
		for _, node := range pb.Nodes {
			if rawPort, exists := node.Params["target_port"]; exists {
				if p, ok := rawPort.(int); ok && p == 8080 {
					t.Errorf("playbook %s node %s has hardcoded target_port: 8080 (must use {{scope.target_port}})",
						pb.PlaybookID, node.ID)
				}
			}
		}

		var seenPorts []int
		res, execErr := Execute(context.Background(), pb, RunOptions{
			PlaybookRunID: "pb-port-test-" + pb.PlaybookID,
			TargetHost:    "127.0.0.1",
			TargetPort:    customPort,
			APIprefix:     "/custom-api",
			ProbeExecutor: func(ctx context.Context, probeID, targetHost string, params map[string]any) (map[string]any, func(context.Context) error, error) {
				port, ok := params["target_port"].(int)
				if !ok {
					t.Errorf("playbook %s probe %s did not receive int target_port (got %T=%v)",
						pb.PlaybookID, probeID, params["target_port"], params["target_port"])
				}
				seenPorts = append(seenPorts, port)
				return map[string]any{"verdict": "CONTROL_ENFORCED", "cleanup_verified": true}, nil, nil
			},
		})
		if execErr != nil {
			t.Fatalf("Execute(%s) failed: %v", pb.PlaybookID, execErr)
		}
		if len(seenPorts) == 0 {
			t.Errorf("playbook %s executed 0 nodes", pb.PlaybookID)
		}
		for idx, gotPort := range seenPorts {
			if gotPort != customPort {
				t.Errorf("playbook %s step %d received target_port=%d, want %d (status=%s)",
					pb.PlaybookID, idx, gotPort, customPort, res.Status)
			}
		}
	}
}
