package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCP_PlaybookInfoAndValidate(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	// Valid DAG YAML
	validYAML := `
schema_version: "1.0"
playbook_id: "pb_test_dag"
name: "Test DAG Playbook"
wave: "wave1"
domain_family: "appsec"
safety_tier: "safe_readonly"
max_duration_seconds: 60
rollback_policy: "lifo"
nodes:
  - id: "step1"
    probe_id: "appsec_001"
  - id: "step2"
    depends_on: ["step1"]
    when: "nodes.step1.status == COMPLETED"
    probe_id: "appsec_002"
`
	res, err := handlePlaybookValidate(context.Background(), srv, map[string]any{"yaml_content": validYAML})
	if err != nil || res.IsError {
		t.Fatalf("expected valid playbook, got err=%v res=%v", err, res)
	}
	if !strings.Contains(res.Content[0].Text, `"valid": true`) {
		t.Fatalf("expected valid=true, got %s", res.Content[0].Text)
	}

	// Cyclic DAG YAML must fail topological sort
	cyclicYAML := `
schema_version: "1.0"
playbook_id: "pb_cycle"
name: "Cyclic Playbook"
wave: "wave1"
safety_tier: "safe_readonly"
max_duration_seconds: 60
rollback_policy: "lifo"
nodes:
  - id: "a"
    depends_on: ["b"]
    probe_id: "appsec_001"
  - id: "b"
    depends_on: ["a"]
    probe_id: "appsec_002"
`
	resCycle, err := handlePlaybookValidate(context.Background(), srv, map[string]any{"yaml_content": cyclicYAML})
	if err != nil || resCycle.IsError {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(resCycle.Content[0].Text, `"valid": false`) {
		t.Fatalf("expected valid=false for cyclic DAG, got %s", resCycle.Content[0].Text)
	}

	// Info on missing playbook returns errorResult
	resInfo, err := handlePlaybookInfo(context.Background(), srv, map[string]any{"playbook_id": "nonexistent_pb_999"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !resInfo.IsError {
		t.Fatalf("expected errorResult for missing playbook, got %s", resInfo.Content[0].Text)
	}
}

func TestMCP_OpenAPIInspect(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	spec := `{
		"openapi": "3.0.3",
		"paths": {
			"/api/users/{id}": {
				"get": {
					"parameters": [
						{"name": "verbose", "in": "query", "schema": {"type": "boolean"}}
					]
				},
				"post": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"required": ["email"],
									"properties": {
										"email": {"type": "string", "format": "email"},
										"role": {"type": "string"}
									}
								}
							}
						}
					}
				}
			}
		}
	}`

	res, err := handleOpenAPIInspect(context.Background(), srv, map[string]any{"spec_content": spec})
	if err != nil || res.IsError {
		t.Fatalf("openapi_inspect failed: err=%v res=%v", err, res)
	}
	if !strings.Contains(res.Content[0].Text, `"operation_count": 2`) {
		t.Fatalf("expected operation_count 2, got %s", res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, `"email"`) {
		t.Fatalf("expected extracted body field 'email', got %s", res.Content[0].Text)
	}
}

func TestMCP_OASTListenersAndDetectionProviders(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	// Start HTTP OAST listener on ephemeral loopback port
	resStart, err := handleOASTListenerStart(context.Background(), srv, map[string]any{
		"protocol":    "http",
		"listen_addr": "127.0.0.1:0",
	})
	if err != nil || resStart.IsError {
		t.Fatalf("oast_listener_start failed: err=%v res=%v", err, resStart)
	}
	if !strings.Contains(resStart.Content[0].Text, `"STARTED"`) {
		t.Fatalf("expected STARTED, got %s", resStart.Content[0].Text)
	}

	// Query interactions
	resInt, err := handleOASTInteractions(context.Background(), srv, map[string]any{"protocol": "http"})
	if err != nil || resInt.IsError {
		t.Fatalf("oast_interactions failed: err=%v res=%v", err, resInt)
	}

	// Stop listeners
	resStop, err := handleOASTListenerStop(context.Background(), srv, map[string]any{})
	if err != nil || resStop.IsError {
		t.Fatalf("oast_listener_stop failed: err=%v res=%v", err, resStop)
	}

	// Detection providers
	resDet, err := handleDetectionProviders(context.Background(), srv, map[string]any{"ping": false})
	if err != nil || resDet.IsError {
		t.Fatalf("detection_providers failed: err=%v res=%v", err, resDet)
	}
	if !strings.Contains(resDet.Content[0].Text, `"providers"`) {
		t.Fatalf("expected providers field, got %s", resDet.Content[0].Text)
	}
}

func TestMCP_PromptsAndResourcesExtended(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	// prompts/list should include 8 prompts
	pBytes, err := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":10,"method":"prompts/list"}`))
	if err != nil {
		t.Fatalf("prompts/list failed: %v", err)
	}
	var pResp struct {
		Result PromptsListResult `json:"result"`
	}
	if err := json.Unmarshal(pBytes, &pResp); err != nil {
		t.Fatalf("unmarshal prompts/list: %v", err)
	}
	if len(pResp.Result.Prompts) != 24 {
		t.Fatalf("expected 24 prompts, got %d", len(pResp.Result.Prompts))
	}

	// resources/list should include 37 resources
	rBytes, err := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":11,"method":"resources/list"}`))
	if err != nil {
		t.Fatalf("resources/list failed: %v", err)
	}
	var rResp struct {
		Result ResourcesListResult `json:"result"`
	}
	if err := json.Unmarshal(rBytes, &rResp); err != nil {
		t.Fatalf("unmarshal resources/list: %v", err)
	}
	if len(rResp.Result.Resources) != 37 {
		t.Fatalf("expected 37 resources, got %d", len(rResp.Result.Resources))
	}

	// Read rico://detection/providers resource
	resRead, err := handleResourceDetectionProviders(context.Background(), srv, "rico://detection/providers")
	if err != nil {
		t.Fatalf("handleResourceDetectionProviders failed: %v", err)
	}
	if !strings.Contains(resRead.Text, `"providers"`) {
		t.Fatalf("expected providers in resource text, got %s", resRead.Text)
	}
}

func TestMCP_ValidationGuardsOnNewDBTools(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	if res, _ := handleWorkspaceCreate(context.Background(), srv, map[string]any{"name": ""}); !res.IsError {
		t.Fatalf("expected error for missing workspace name/org")
	}
	if res, _ := handleCampaignGet(context.Background(), srv, map[string]any{"campaign_id": "not-a-uuid"}); !res.IsError {
		t.Fatalf("expected error for invalid campaign_id UUID")
	}
	if res, _ := handleRunList(context.Background(), srv, map[string]any{"campaign_id": "bad"}); !res.IsError {
		t.Fatalf("expected error for invalid campaign_id UUID in run_list")
	}
	if res, _ := handleEvidenceDossier(context.Background(), srv, map[string]any{"run_id": "bad"}); !res.IsError {
		t.Fatalf("expected error for invalid run_id UUID in evidence_dossier")
	}
	if res, _ := handleDetectionHistory(context.Background(), srv, map[string]any{"run_id": "bad"}); !res.IsError {
		t.Fatalf("expected error for invalid run_id UUID in detection_history")
	}
	if res, _ := handleLedgerVerify(context.Background(), srv, map[string]any{"mode": "invalid"}); !res.IsError {
		t.Fatalf("expected error for invalid ledger_verify mode")
	}
}
