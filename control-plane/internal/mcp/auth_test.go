package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

type multiTenantClusterStub struct {
	stubClusterClient
}

func (c *multiTenantClusterStub) GetClusterStatus(_ context.Context, in *ricov3.ClusterStatusRequest, _ ...grpc.CallOption) (*ricov3.ClusterStatusResponse, error) {
	c.mu.Lock()
	c.lastStatusFilter = in.GetZone()
	c.mu.Unlock()

	allSlaves := []*ricov3.SlaveStatus{
		{
			SlaveId: "slave-dmz-a",
			Zone:    "dmz-a",
			Region:  "eu-west",
			Healthy: true,
			Runners: []*ricov3.RunnerInfo{
				{
					SessionId:   "sess-acme-nat",
					RunnerIp:    "10.20.0.15",
					RemoteAddr:  "203.0.113.45:51422",
					LocalIps:    []string{"10.20.0.15"},
					NatDetected: true,
				},
			},
		},
		{
			SlaveId: "slave-corp-b",
			Zone:    "corp-b",
			Region:  "us-east",
			Healthy: true,
			Runners: []*ricov3.RunnerInfo{
				{
					SessionId:  "sess-globex-1",
					RunnerIp:   "172.16.4.9",
					RemoteAddr: "172.16.4.9:51423",
					LocalIps:   []string{"172.16.4.9"},
				},
			},
		},
	}

	filtered := make([]*ricov3.SlaveStatus, 0, len(allSlaves))
	healthy := int32(0)
	runners := int32(0)
	for _, sl := range allSlaves {
		if in.GetZone() != "" && sl.GetZone() != in.GetZone() {
			continue
		}
		if sl.GetHealthy() {
			healthy++
		}
		runners += int32(len(sl.GetRunners()))
		filtered = append(filtered, sl)
	}

	return &ricov3.ClusterStatusResponse{
		MasterId:        "master-multitenant-test",
		MandatoryDbPort: 5099,
		DbConnected:     true,
		TotalSlaves:     int32(len(filtered)),
		HealthySlaves:   healthy,
		TotalRunners:    runners,
		Slaves:          filtered,
	}, nil
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func callHTTPMCPTool(t *testing.T, url, bearer, sessionID, toolName string, args map[string]any) (int, map[string]any, string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatalf("marshal RPC failed: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatalf("new HTTP request failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if sessionID != "" {
		req.Header.Set(HeaderMCPSessionID, sessionID)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP POST /mcp failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var decoded map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&decoded)
	return resp.StatusCode, decoded, resp.Header.Get(HeaderMCPSessionID)
}

func TestMCP_AuthPolicy_FileLoadAndConstantTimeVerify(t *testing.T) {
	dir := t.TempDir()

	// Empty principals list must fail closed.
	emptyPath := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyPath, []byte(`{"principals":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthPolicyFromFile(emptyPath); err == nil {
		t.Fatal("expected empty principals JSON to fail closed")
	}

	// Unknown role must fail closed.
	badRolePath := filepath.Join(dir, "bad_role.json")
	if err := os.WriteFile(badRolePath, []byte(`{"principals":[{"id":"x","role":"superuser","token_sha256":"`+sha256Hex("abc")+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthPolicyFromFile(badRolePath); err == nil {
		t.Fatal("expected unknown RBAC role to fail closed")
	}

	validPath := filepath.Join(dir, "valid.json")
	cfg := map[string]any{
		"principals": []map[string]any{
			{
				"id":                "acme-recon",
				"role":              "recon",
				"workspace_id":      "ws-acme",
				"allowed_scope_ids": []string{"scope-acme-1"},
				"allowed_zones":     []string{"dmz-a"},
				"token_sha256":      sha256Hex("tok-acme-viewer"),
			},
			{
				"id":           "global-admin",
				"role":         "admin",
				"token_sha256": sha256Hex("tok-admin"),
			},
		},
	}
	rawCfg, _ := json.Marshal(cfg)
	if err := os.WriteFile(validPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	policy, err := LoadAuthPolicyFromFile(validPath)
	if err != nil {
		t.Fatalf("LoadAuthPolicyFromFile failed: %v", err)
	}
	if !policy.RequiresAuth() {
		t.Fatal("expected RequiresAuth() == true")
	}

	p, ok := policy.AuthenticateBearer("tok-acme-viewer")
	if !ok || p == nil {
		t.Fatal("expected viewer token authentication to succeed")
	}
	if p.Role != RoleViewer {
		t.Fatalf("expected 'recon' role to normalize to %q, got %q", RoleViewer, p.Role)
	}
	if _, ok := policy.AuthenticateBearer("wrong-token"); ok {
		t.Fatal("expected invalid token to be rejected")
	}
	if _, ok := policy.AuthenticateBearer(""); ok {
		t.Fatal("expected empty token to be rejected")
	}
}

func TestMCP_RBAC_And_TenantIsolationOverHTTP(t *testing.T) {
	dir := t.TempDir()
	authFile := filepath.Join(dir, "mcp-auth.json")
	const (
		tokViewer = "rric-viewer-acme-token-001"
		tokAcmeOp = "rric-operator-acme-token-002"
		tokGlobex = "rric-operator-globex-token-003"
		tokAdmin  = "rric-admin-master-token-004"
	)
	cfg := map[string]any{
		"principals": []map[string]any{
			{
				"id":                "agent-acme-viewer",
				"role":              "viewer",
				"workspace_id":      "ws-acme",
				"allowed_scope_ids": []string{"scope-acme-1"},
				"allowed_zones":     []string{"dmz-a"},
				"token_sha256":      sha256Hex(tokViewer),
			},
			{
				"id":                "agent-acme-operator",
				"role":              "operator",
				"workspace_id":      "ws-acme",
				"allowed_scope_ids": []string{"scope-acme-1"},
				"allowed_zones":     []string{"dmz-a"},
				"token_sha256":      sha256Hex(tokAcmeOp),
			},
			{
				"id":                "agent-globex-operator",
				"role":              "operator",
				"workspace_id":      "ws-globex",
				"allowed_scope_ids": []string{"scope-globex-1"},
				"allowed_zones":     []string{"corp-b"},
				"token_sha256":      sha256Hex(tokGlobex),
			},
			{
				"id":           "agent-root-admin",
				"role":         "admin",
				"token_sha256": sha256Hex(tokAdmin),
			},
		},
	}
	rawCfg, _ := json.Marshal(cfg)
	if err := os.WriteFile(authFile, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	stub := &multiTenantClusterStub{}
	srv := NewServer(ServerOptions{
		ProjectRoot:   findProjectRoot(),
		ClusterClient: stub,
	})
	defer srv.Close()

	ht := NewHTTPTransport(srv, HTTPTransportOptions{
		AuthFile: authFile,
	})
	defer ht.Close()
	ts := httptest.NewServer(ht)
	defer ts.Close()

	// 1. Unauthenticated / invalid token -> 401
	code, _, _ := callHTTPMCPTool(t, ts.URL, "invalid-token", "", "rico_server_status", map[string]any{"check_listener": false})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 for wrong bearer token, got %d", code)
	}

	// 2. Viewer RBAC: allowed read tools, denied execute/campaign/token-signing
	code, res, _ := callHTTPMCPTool(t, ts.URL, tokViewer, "", "rico_plugin_catalog", map[string]any{"limit": 3})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("expected viewer to run rico_plugin_catalog, got code=%d res=%v", code, res)
	}
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokViewer, "", "rico_execute_probe", map[string]any{"plugin_id": "T1082_sysinfo"})
	if code != http.StatusOK || res["error"] == nil || !strings.Contains(res["error"].(map[string]any)["message"].(string), "RBAC_DENIED") {
		t.Fatalf("expected viewer rico_execute_probe to return RBAC_DENIED, got code=%d res=%v", code, res)
	}
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokViewer, "", "rico_scope_generate_token", map[string]any{"target_ip": "127.0.0.1"})
	if code != http.StatusOK || res["error"] == nil || !strings.Contains(res["error"].(map[string]any)["message"].(string), "RBAC_DENIED") {
		t.Fatalf("expected viewer rico_scope_generate_token to return RBAC_DENIED, got code=%d res=%v", code, res)
	}

	// 3. Tenant-scoped Cluster Status filters out foreign zones and reports NAT local_ips
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokViewer, "", "rico_cluster_status", map[string]any{})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("viewer rico_cluster_status failed: code=%d res=%v", code, res)
	}
	statusText := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(statusText, "slave-dmz-a") || !strings.Contains(statusText, `"nat_detected": true`) {
		t.Fatalf("expected Acme tenant cluster_status to contain slave-dmz-a and nat_detected=true, got: %s", statusText)
	}
	if strings.Contains(statusText, "slave-corp-b") || strings.Contains(statusText, "globex") {
		t.Fatalf("TENANT_LEAK: Acme viewer saw Globex slave in cluster_status: %s", statusText)
	}

	// Cross-zone cluster_status request must fail closed
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokViewer, "", "rico_cluster_status", map[string]any{"zone": "corp-b"})
	errText := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(errText, "TENANT_ISOLATION_VIOLATION") {
		t.Fatalf("expected TENANT_ISOLATION_VIOLATION for cross-zone status query, got: %s", errText)
	}

	// 4. Operator RBAC + Tenant auto-pinning & cross-tenant rejection
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokAcmeOp, "", "rico_execute_probe", map[string]any{
		"plugin_id":      "T1082_sysinfo",
		"target_host":    "127.0.0.1",
		"execution_mode": "remote",
	})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("Acme operator execute_probe failed: code=%d res=%v", code, res)
	}
	isErr, _ := res["result"].(map[string]any)["isError"].(bool)
	if isErr {
		t.Fatalf("Acme operator execute_probe returned tool error: %v", res)
	}
	if stub.lastRemoteTask == nil ||
		stub.lastRemoteTask.GetScopeId() != "scope-acme-1" ||
		stub.lastRemoteTask.GetWorkspaceId() != "ws-acme" ||
		stub.lastRemoteTask.GetZone() != "dmz-a" {
		t.Fatalf("expected auto-pinned Acme scope/workspace/zone on gRPC RemoteTaskRequest, got %+v", stub.lastRemoteTask)
	}

	// Operator denied Admin-only token signing tool
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokAcmeOp, "", "rico_scope_generate_token", map[string]any{"target_ip": "127.0.0.1"})
	if res["error"] == nil || !strings.Contains(res["error"].(map[string]any)["message"].(string), "RBAC_DENIED") {
		t.Fatalf("expected operator rico_scope_generate_token to return RBAC_DENIED, got: %v", res)
	}

	// Cross-tenant scope_id rejected
	_, res, _ = callHTTPMCPTool(t, ts.URL, tokAcmeOp, "", "rico_execute_probe", map[string]any{
		"plugin_id":      "T1082_sysinfo",
		"scope_id":       "scope-globex-1",
		"execution_mode": "remote",
	})
	if txt := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(txt, "TENANT_ISOLATION_VIOLATION") {
		t.Fatalf("expected TENANT_ISOLATION_VIOLATION on cross-tenant scope_id, got: %s", txt)
	}

	// Cross-tenant workspace_id rejected
	_, res, _ = callHTTPMCPTool(t, ts.URL, tokAcmeOp, "", "rico_execute_probe", map[string]any{
		"plugin_id":      "T1082_sysinfo",
		"workspace_id":   "ws-globex",
		"execution_mode": "remote",
	})
	if txt := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(txt, "TENANT_ISOLATION_VIOLATION") {
		t.Fatalf("expected TENANT_ISOLATION_VIOLATION on cross-tenant workspace_id, got: %s", txt)
	}

	// Cross-tenant zone in multi-target campaign rejected
	_, res, _ = callHTTPMCPTool(t, ts.URL, tokAcmeOp, "", "rico_campaign_run", map[string]any{
		"campaign_id":    "acme-camp-cross-zone",
		"plugins":        []any{"T1082_sysinfo"},
		"execution_mode": "remote",
		"targets": []any{
			map[string]any{"target_host": "10.0.1.5", "zone": "dmz-a"},
			map[string]any{"target_host": "10.0.2.5", "zone": "corp-b"},
		},
	})
	if txt := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(txt, "TENANT_ISOLATION_VIOLATION") {
		t.Fatalf("expected TENANT_ISOLATION_VIOLATION on cross-zone campaign target, got: %s", txt)
	}

	// 5. Admin allowed to run rico_scope_generate_token
	code, res, _ = callHTTPMCPTool(t, ts.URL, tokAdmin, "", "rico_scope_generate_token", map[string]any{
		"target_ip":        "127.0.0.1",
		"duration_seconds": 300,
	})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("expected admin to invoke rico_scope_generate_token, got code=%d res=%v", code, res)
	}

	// 6. Cross-tenant Mcp-Session-Id reuse returns 403 Forbidden
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}`
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	initReq.Header.Set("Authorization", "Bearer "+tokAcmeOp)
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatalf("initialize failed: %v", err)
	}
	_ = initResp.Body.Close()
	acmeSid := initResp.Header.Get(HeaderMCPSessionID)
	if acmeSid == "" {
		t.Fatal("expected session id from initialize")
	}

	hijackCode, _, _ := callHTTPMCPTool(t, ts.URL, tokGlobex, acmeSid, "rico_server_status", map[string]any{"check_listener": false})
	if hijackCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 Forbidden when Globex tries to hijack Acme session ID, got %d", hijackCode)
	}
}

func TestMCP_HTTPTransport_BadAuthFileFailClosed(t *testing.T) {
	srv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srv.Close()

	missingPath := filepath.Join(t.TempDir(), "does-not-exist.json")

	// ServeHTTP must immediately fail closed at startup
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.ServeHTTP(ctx, "127.0.0.1:0", HTTPTransportOptions{AuthFile: missingPath}); err == nil {
		t.Fatal("expected ServeHTTP to fail when AuthFile does not exist")
	}

	// Direct HTTPTransport instantiation must fail closed with 503 rather than allowing unauthenticated calls
	ht := NewHTTPTransport(srv, HTTPTransportOptions{AuthFile: missingPath})
	defer ht.Close()
	ts := httptest.NewServer(ht)
	defer ts.Close()

	code, _, _ := callHTTPMCPTool(t, ts.URL, "", "", "rico_server_status", map[string]any{})
	if code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 fail-closed when auth config failed loading, got %d", code)
	}
}

func TestMCP_RBAC_AllBuiltinToolsRegistered(t *testing.T) {
	builtins := BuiltinTools()
	seen := make(map[string]struct{}, len(builtins))
	for _, rt := range builtins {
		name := rt.Tool.Name
		seen[name] = struct{}{}
		role, ok := toolRequiredRole[name]
		if !ok {
			t.Errorf("builtin MCP tool %q is missing from toolRequiredRole RBAC map (would silently fail-closed to RoleAdmin)", name)
			continue
		}
		if _, err := NormalizeRole(role); err != nil {
			t.Errorf("builtin MCP tool %q has invalid RBAC role %q: %v", name, role, err)
		}
	}
	for name := range toolRequiredRole {
		if _, ok := seen[name]; !ok {
			t.Errorf("orphan tool %q present in toolRequiredRole but not in BuiltinTools()", name)
		}
	}

	// Explicit regression check for rico_discover_endpoints across all 3 RBAC tiers
	viewer := &AuthPrincipal{ID: "v1", Role: RoleViewer}
	operator := &AuthPrincipal{ID: "o1", Role: RoleOperator}
	admin := &AuthPrincipal{ID: "a1", Role: RoleAdmin}
	for _, p := range []*AuthPrincipal{viewer, operator, admin} {
		if err := p.AllowsTool("rico_discover_endpoints"); err != nil {
			t.Errorf("expected role=%s to be permitted for rico_discover_endpoints, got: %v", p.Role, err)
		}
	}
	// Viewer must remain denied active operator tools like rico_workflow_run
	if err := viewer.AllowsTool("rico_workflow_run"); err == nil {
		t.Errorf("expected viewer to be denied rico_workflow_run")
	}
	if err := operator.AllowsTool("rico_workflow_run"); err != nil {
		t.Errorf("expected operator to be permitted for rico_workflow_run, got: %v", err)
	}
}

func TestMCP_RBAC_DiscoverEndpointsOverHTTP(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /internal/health\n"))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/api/ping">Ping</a></body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()

	// Extract ephemeral port from httptest server
	parts := strings.Split(strings.TrimPrefix(targetSrv.URL, "http://"), ":")
	if len(parts) != 2 {
		t.Fatalf("unexpected target server URL: %s", targetSrv.URL)
	}
	var targetPort int
	if err := json.Unmarshal([]byte(parts[1]), &targetPort); err != nil {
		t.Fatalf("parse port: %v", err)
	}

	const (
		tokViewer   = "rric-disc-viewer-tok"
		tokOperator = "rric-disc-operator-tok"
	)
	srv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srv.Close()

	ht := NewHTTPTransport(srv, HTTPTransportOptions{
		Principals: []AuthPrincipal{
			{ID: "disc-viewer", Role: RoleViewer, Token: tokViewer},
			{ID: "disc-operator", Role: RoleOperator, Token: tokOperator},
		},
	})
	defer ht.Close()
	ts := httptest.NewServer(ht)
	defer ts.Close()

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"viewer", tokViewer},
		{"operator", tokOperator},
	} {
		code, res, _ := callHTTPMCPTool(t, ts.URL, tc.token, "", "rico_discover_endpoints", map[string]any{
			"target_host": "127.0.0.1",
			"target_port": targetPort,
		})
		if code != http.StatusOK || res["error"] != nil {
			t.Fatalf("%s rico_discover_endpoints failed: code=%d res=%v", tc.name, code, res)
		}
		resMap := res["result"].(map[string]any)
		if isErr, _ := resMap["isError"].(bool); isErr {
			t.Fatalf("%s rico_discover_endpoints returned tool error: %v", tc.name, resMap)
		}
		txt := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(txt, "/internal/health") || !strings.Contains(txt, "/api/ping") {
			t.Errorf("%s expected discovered routes in output, got: %s", tc.name, txt)
		}
	}

	// Viewer must still be denied rico_workflow_run over HTTP RBAC
	code, res, _ := callHTTPMCPTool(t, ts.URL, tokViewer, "", "rico_workflow_run", map[string]any{
		"target_host": "127.0.0.1",
		"target_port": targetPort,
		"steps":       []any{map[string]any{"name": "s1", "method": "GET", "path": "/"}},
	})
	if code != http.StatusOK || res["error"] == nil || !strings.Contains(res["error"].(map[string]any)["message"].(string), "RBAC_DENIED") {
		t.Fatalf("expected viewer rico_workflow_run to return RBAC_DENIED, got code=%d res=%v", code, res)
	}
}

func TestMCP_RBAC_LocalScopeTokenEnforcesAllowedScopeIDs(t *testing.T) {
	srv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srv.Close()

	// Issue a valid Ed25519 token signed by this server for foreign scope "scope-foreign-b"
	signedForeign, rawForeign, err := srv.tokenSigner.IssueToken("task-foreign-1", "scope-foreign-b", "93.184.216.34", "any", 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}
	foreignEnvelope := hex.EncodeToString(rawForeign) + "." + hex.EncodeToString(signedForeign.Signature)

	const tokTenantOp = "tok-tenant-a-op"
	ht := NewHTTPTransport(srv, HTTPTransportOptions{
		Principals: []AuthPrincipal{
			{
				ID:              "tenant-a-op",
				Role:            RoleOperator,
				AllowedScopeIDs: []string{"scope-tenant-a"},
				Token:           tokTenantOp,
			},
		},
	})
	defer ht.Close()
	ts := httptest.NewServer(ht)
	defer ts.Close()

	cases := []struct {
		tool string
		args map[string]any
	}{
		{
			"rico_discover_endpoints",
			map[string]any{"target_host": "93.184.216.34", "target_port": 80, "scope_token": foreignEnvelope},
		},
		{
			"rico_workflow_run",
			map[string]any{
				"target_host": "93.184.216.34",
				"target_port": 80,
				"scope_token": foreignEnvelope,
				"steps":       []any{map[string]any{"name": "s1", "method": "GET", "path": "/"}},
			},
		},
		{
			"rico_execute_probe",
			map[string]any{"plugin_id": "T1082", "target_host": "93.184.216.34", "scope_token": foreignEnvelope},
		},
		{
			"rico_campaign_run",
			map[string]any{
				"campaign_id": "camp-tenant-test",
				"target_host": "93.184.216.34",
				"scope_token": foreignEnvelope,
				"plugins":     []any{"T1082"},
			},
		},
	}

	for _, tc := range cases {
		code, res, _ := callHTTPMCPTool(t, ts.URL, tokTenantOp, "", tc.tool, tc.args)
		if code != http.StatusOK || res["error"] != nil {
			t.Fatalf("%s unexpected HTTP/RPC failure: code=%d res=%v", tc.tool, code, res)
		}
		resMap := res["result"].(map[string]any)
		isErr, _ := resMap["isError"].(bool)
		txt := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !isErr || !strings.Contains(txt, "TENANT_ISOLATION_VIOLATION") {
			t.Errorf("%s: expected TENANT_ISOLATION_VIOLATION for foreign scope_token, got isError=%v text=%q", tc.tool, isErr, txt)
		}
	}
}
