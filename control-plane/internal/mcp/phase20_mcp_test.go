package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/oast"
)

func TestMCP_Phase20_Playbook_OAST_DOM_And_Params(t *testing.T) {
	oastSvc, err := oast.NewService("oast.rico.local", nil)
	if err != nil {
		t.Fatalf("oast.NewService failed: %v", err)
	}
	nonce, err := oastSvc.GenerateNonce("run-mcp-1", "step-1", "")
	if err != nil {
		t.Fatalf("GenerateNonce failed: %v", err)
	}
	oastSvc.RecordInteraction(oast.ProtocolHTTP, nonce, "127.0.0.1", "GET /oast/"+nonce)

	mockSidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audit" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"SUCCESS","verdict":"CONTROL_ENFORCED","findings_count":0,"findings":[],"zero_target_dependency":true}`))
	}))
	defer mockSidecar.Close()

	srv := NewServer(ServerOptions{
		ProjectRoot:   findProjectRoot(),
		OASTService:   oastSvc,
		DOMSidecarURL: mockSidecar.URL,
	})
	defer srv.Close()

	ctx := context.Background()

	// 1. rico_playbook_list finds playbook_001
	listRes, err := handlePlaybookList(ctx, srv, map[string]any{"domain_family": "weblogic"})
	if err != nil || listRes.IsError {
		t.Fatalf("handlePlaybookList failed: res=%+v err=%v", listRes, err)
	}
	if !strings.Contains(listRes.Content[0].Text, "playbook_001") {
		t.Fatalf("expected playbook_001 in list output: %s", listRes.Content[0].Text)
	}

	// 2. rico_playbook_run dry_run_only succeeds, port 5432 fails closed
	runRes, err := handlePlaybookRun(ctx, srv, map[string]any{
		"playbook_id":  "playbook_001",
		"target_host":  "127.0.0.1",
		"target_port":  float64(8080),
		"dry_run_only": true,
	})
	if err != nil || runRes.IsError {
		t.Fatalf("handlePlaybookRun dry_run_only failed: res=%+v err=%v", runRes, err)
	}
	bad5432, _ := handlePlaybookRun(ctx, srv, map[string]any{
		"playbook_id": "playbook_001",
		"target_host": "127.0.0.1",
		"target_port": float64(5432),
	})
	if !bad5432.IsError || !strings.Contains(bad5432.Content[0].Text, "SCOPE_VIOLATION") {
		t.Fatalf("expected SCOPE_VIOLATION for port 5432, got: %+v", bad5432)
	}

	// 3. rico_oast_status & resource rico://oast/interactions/{run_id}
	oastRes, err := handleOASTStatus(ctx, srv, map[string]any{"run_id": "run-mcp-1", "oast_nonce": nonce})
	if err != nil || oastRes.IsError {
		t.Fatalf("handleOASTStatus failed: res=%+v err=%v", oastRes, err)
	}
	if !strings.Contains(oastRes.Content[0].Text, `"observed": true`) {
		t.Fatalf("expected observed=true in oast status: %s", oastRes.Content[0].Text)
	}
	readReq := `{"jsonrpc":"2.0","id":77,"method":"resources/read","params":{"uri":"rico://oast/interactions/run-mcp-1"}}`
	resBytes, err := srv.HandleMessage(ctx, []byte(readReq))
	if err != nil || !strings.Contains(string(resBytes), nonce) {
		t.Fatalf("expected OAST resource read to include nonce %s, got: %s (err=%v)", nonce, string(resBytes), err)
	}

	// 4. rico_dom_audit routes to sidecar and fails closed when URL unset
	domRes, err := handleDOMAudit(ctx, srv, map[string]any{
		"target_host": "127.0.0.1",
		"target_port": float64(3000),
		"entry_path":  "/login",
	})
	if err != nil || domRes.IsError || !strings.Contains(domRes.Content[0].Text, "cp_dom_sidecar") {
		t.Fatalf("handleDOMAudit failed: res=%+v err=%v", domRes, err)
	}

	srvNoSidecar := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srvNoSidecar.Close()
	domFail, _ := handleDOMAudit(ctx, srvNoSidecar, map[string]any{"target_host": "127.0.0.1"})
	if !domFail.IsError || !strings.Contains(domFail.Content[0].Text, "DOM_SIDECAR_UNAVAILABLE") {
		t.Fatalf("expected DOM_SIDECAR_UNAVAILABLE when sidecar URL is unset, got: %+v", domFail)
	}

	// 5. rico_scope_generate_token with allow_controlled_mutation
	tokRes, err := handleScopeGenerateToken(ctx, srv, map[string]any{
		"target":                    "127.0.0.1",
		"allow_controlled_mutation": true,
		"allowed_canary_prefix":     "rico-canary-",
	})
	if err != nil || tokRes.IsError {
		t.Fatalf("handleScopeGenerateToken failed: res=%+v err=%v", tokRes, err)
	}
	var tokObj map[string]any
	if uErr := json.Unmarshal([]byte(tokRes.Content[0].Text), &tokObj); uErr != nil {
		t.Fatalf("unmarshal token json: %v", uErr)
	}
	if tokObj["allow_controlled_mutation"] != true || tokObj["allowed_canary_prefix"] != "rico-canary-" {
		t.Fatalf("expected allow_controlled_mutation=true in generated token: %+v", tokObj)
	}

	// 6. mergeProbeRuntimeParams validates new v4 fields cleanly
	encoded, merged, err := mergeProbeRuntimeParams(map[string]any{
		"oast_nonce":                nonce,
		"ad_domain":                 "CORP.LOCAL",
		"ldap_base_dn":              "DC=corp,DC=local",
		"k8s_namespace":             "default",
		"dom_sidecar_depth":         float64(3),
		"allow_controlled_mutation": true,
	}, "127.0.0.1")
	if err != nil || encoded == "" || merged["dom_sidecar_depth"] != 3 {
		t.Fatalf("mergeProbeRuntimeParams v4 failed: err=%v merged=%+v", err, merged)
	}
	if _, _, err := mergeProbeRuntimeParams(map[string]any{"oast_nonce": "bad\r\nnonce"}, "127.0.0.1"); err == nil {
		t.Fatal("expected CR/LF oast_nonce to be rejected")
	}
}

func TestMCP_Phase20_RBAC_NewTools(t *testing.T) {
	dir := t.TempDir()
	authFile := filepath.Join(dir, "mcp-auth.json")
	cfg := map[string]any{
		"principals": []map[string]any{
			{"id": "viewer-1", "role": "viewer", "token_sha256": sha256Hex("tok-v")},
			{"id": "op-1", "role": "operator", "token_sha256": sha256Hex("tok-op")},
		},
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(authFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srv.Close()
	ht := NewHTTPTransport(srv, HTTPTransportOptions{AuthFile: authFile})
	defer ht.Close()
	ts := httptest.NewServer(ht)
	defer ts.Close()

	// Viewer allowed on rico_playbook_list and rico_oast_status
	code, res, _ := callHTTPMCPTool(t, ts.URL, "tok-v", "", "rico_playbook_list", map[string]any{})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("viewer rico_playbook_list failed: code=%d res=%v", code, res)
	}
	// Viewer denied on rico_playbook_run and rico_dom_audit
	code, res, _ = callHTTPMCPTool(t, ts.URL, "tok-v", "", "rico_playbook_run", map[string]any{"playbook_id": "playbook_001"})
	if code != http.StatusOK || res["error"] == nil || !strings.Contains(res["error"].(map[string]any)["message"].(string), "RBAC_DENIED") {
		t.Fatalf("expected RBAC_DENIED for viewer on rico_playbook_run, got code=%d res=%v", code, res)
	}
	code, res, _ = callHTTPMCPTool(t, ts.URL, "tok-v", "", "rico_dom_audit", map[string]any{"target_host": "127.0.0.1"})
	if code != http.StatusOK || res["error"] == nil || !strings.Contains(res["error"].(map[string]any)["message"].(string), "RBAC_DENIED") {
		t.Fatalf("expected RBAC_DENIED for viewer on rico_dom_audit, got code=%d res=%v", code, res)
	}
	// Operator allowed on rico_playbook_run (dry_run_only)
	code, res, _ = callHTTPMCPTool(t, ts.URL, "tok-op", "", "rico_playbook_run", map[string]any{"playbook_id": "playbook_001", "dry_run_only": true})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("operator rico_playbook_run failed: code=%d res=%v", code, res)
	}
}
