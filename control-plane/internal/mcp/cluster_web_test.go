package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/store"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

func TestMCP_ClusterRouting_DiscoverEndpointsAndWorkflow_OverLiveMTLS(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := cluster.GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := cluster.NewMasterServer(cluster.MasterConfig{
		MasterID:          "master-mcp-web",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		DBPort:            store.DefaultDBPort,
		HeartbeatInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	ctx := context.Background()
	ws, err := repos.Workspaces.Create(ctx, "ws-dmz-web", "DMZ Web Tenant")
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:   ws.ID,
		Name:          "dmz-web-scope",
		AllowedCIDRs:  []string{"10.250.0.0/24"},
		WindowStart:   time.Now().Add(-1 * time.Hour),
		WindowEnd:     time.Now().Add(2 * time.Hour),
		SigningPubkey: hex.EncodeToString(master.TokenSigner().PublicKey()),
	})
	if err != nil {
		t.Fatalf("create scope: %v", err)
	}

	var redeemCount int
	var redeemMu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"openapi": "3.0.3",
			"paths": {
				"/api/v2/invoices": {
					"post": {
						"requestBody": {
							"content": {
								"application/json": {
									"schema": {
										"type": "object",
										"required": ["invoice"],
										"properties": {
											"invoice": {
												"type": "object",
												"required": ["recipient_email"],
												"properties": {
													"recipient_email": {"type": "string", "format": "email"}
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}`))
	})
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"dmz-wf-jwt","ticket_id":"t-505"}`))
	})
	mux.HandleFunc("/api/tickets/t-505/redeem", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dmz-wf-jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		redeemMu.Lock()
		redeemCount++
		n := redeemCount
		redeemMu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><a href="/api/v2/status">Status</a></body></html>`))
	})

	isolatedTarget := httptest.NewServer(mux)
	defer isolatedTarget.Close()
	parsedURL, _ := url.Parse(isolatedTarget.URL)
	actualAddr := parsedURL.Host
	actualPort, _ := strconv.Atoi(parsedURL.Port())

	var slaveHits atomic.Int32
	slaveDialer := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		slaveHits.Add(1)
		if strings.HasPrefix(addr, "10.250.0.20:") {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dCtx, network, actualAddr)
		}
		return nil, net.UnknownNetworkError("blocked outside dmz-web")
	}

	slave, err := cluster.NewSlaveNode(cluster.SlaveConfig{
		SlaveID:           "slave-dmz-web",
		Zone:              "dmz-web",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		HTTPDialContext:   slaveDialer,
		TLS:               pki.SlaveTLSConfig(),
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("Slave Start failed: %v", err)
	}
	defer func() { _ = slave.Stop() }()

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	if err := slave.WaitConnected(waitCtx); err != nil {
		t.Fatalf("Slave WaitConnected failed: %v", err)
	}

	// MCP Server talking to Master over real mTLS gRPC
	mcpSrv := NewServer(ServerOptions{
		ProjectRoot:    findProjectRoot(),
		MasterGRPCAddr: master.Addr(),
		ClusterTLS:     pki.MCPClientTLSConfig(),
	})
	defer mcpSrv.Close()

	// 1. Remote rico_discover_endpoints via Master -> Slave mTLS gRPC
	discReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":6101,"method":"tools/call","params":{"name":"rico_discover_endpoints","arguments":{"target_host":"10.250.0.20","target_port":%d,"zone":"dmz-web","scope_id":"%s","workspace_id":"%s"}}}`,
		actualPort, sc.ID, ws.ID,
	)
	discBytes, err := mcpSrv.HandleMessage(ctx, []byte(discReq))
	if err != nil {
		t.Fatalf("rico_discover_endpoints cluster RPC error: %v", err)
	}
	var discResp Response
	_ = json.Unmarshal(discBytes, &discResp)
	discMap := discResp.Result.(map[string]any)
	if isErr, _ := discMap["isError"].(bool); isErr {
		t.Fatalf("rico_discover_endpoints cluster returned error: %v", discMap)
	}
	discText := discMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, want := range []string{
		`"execution_mode": "remote_cluster"`,
		`"slave_id": "slave-dmz-web"`,
		`"zone": "dmz-web"`,
		`"attestation_verified": true`,
		`"db_persisted": true`,
		`"/api/v2/invoices"`,
		`"invoice.recipient_email"`,
		`"/api/v2/status"`,
	} {
		if !strings.Contains(discText, want) {
			t.Errorf("expected %s in remote rico_discover_endpoints output, got:\n%s", want, discText)
		}
	}
	if slaveHits.Load() == 0 {
		t.Fatal("expected HTTP discovery traffic to traverse slave-dmz-web")
	}

	// 2. Remote rico_workflow_run via Master -> Slave mTLS gRPC
	wfReq := fmt.Sprintf(`{
		"jsonrpc":"2.0","id":6102,"method":"tools/call","params":{
			"name":"rico_workflow_run",
			"arguments":{
				"target_host":"10.250.0.20",
				"target_port":%d,
				"zone":"dmz-web",
				"scope_id":"%s",
				"workspace_id":"%s",
				"steps":[
					{"name":"login","method":"POST","path":"/api/auth/login","body":"{}","extract_json":{"tok":"access_token","tid":"ticket_id"},"assert_status":[200]},
					{"name":"redeem","method":"POST","path":"/api/tickets/{{tid}}/redeem","headers":{"Authorization":"Bearer {{tok}}"},"body":"{}","concurrency":4}
				]
			}
		}
	}`, actualPort, sc.ID, ws.ID)
	wfBytes, err := mcpSrv.HandleMessage(ctx, []byte(wfReq))
	if err != nil {
		t.Fatalf("rico_workflow_run cluster RPC error: %v", err)
	}
	var wfResp Response
	_ = json.Unmarshal(wfBytes, &wfResp)
	wfMap := wfResp.Result.(map[string]any)
	if isErr, _ := wfMap["isError"].(bool); isErr {
		t.Fatalf("rico_workflow_run cluster returned error: %v", wfMap)
	}
	wfText := wfMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, want := range []string{
		`"execution_mode": "remote_cluster"`,
		`"slave_id": "slave-dmz-web"`,
		`"zone": "dmz-web"`,
		`"attestation_verified": true`,
		`"verdict": "WORKFLOW_VALIDATION_PASSED"`,
		`"count_2xx": 1`,
		`"count_409_429": 3`,
		`"tok": "***REDACTED***"`,
	} {
		if !strings.Contains(wfText, want) {
			t.Errorf("expected %s in remote rico_workflow_run output, got:\n%s", want, wfText)
		}
	}
	if strings.Contains(wfText, "dmz-wf-jwt") {
		t.Errorf("remote rico_workflow_run leaked raw JWT: %s", wfText)
	}

	// 3. HTTP RBAC + multi-tenant auto-pinning & cross-zone rejection over live mTLS cluster
	const (
		tokDMZViewer = "tok-dmz-viewer"
		tokDMZOp     = "tok-dmz-operator"
	)
	ht := NewHTTPTransport(mcpSrv, HTTPTransportOptions{
		Principals: []AuthPrincipal{
			{
				ID:              "dmz-viewer",
				Role:            RoleViewer,
				WorkspaceID:     ws.ID,
				AllowedScopeIDs: []string{sc.ID},
				AllowedZones:    []string{"dmz-web"},
				Token:           tokDMZViewer,
			},
			{
				ID:              "dmz-operator",
				Role:            RoleOperator,
				WorkspaceID:     ws.ID,
				AllowedScopeIDs: []string{sc.ID},
				AllowedZones:    []string{"dmz-web"},
				Token:           tokDMZOp,
			},
		},
	})
	defer ht.Close()
	httpMCP := httptest.NewServer(ht)
	defer httpMCP.Close()

	// Viewer auto-pins zone/scope/workspace and runs remote discovery via Slave
	code, res, _ := callHTTPMCPTool(t, httpMCP.URL, tokDMZViewer, "", "rico_discover_endpoints", map[string]any{
		"target_host": "10.250.0.20",
		"target_port": actualPort,
	})
	if code != http.StatusOK || res["error"] != nil {
		t.Fatalf("tenant viewer remote discovery failed: code=%d res=%v", code, res)
	}
	vMap := res["result"].(map[string]any)
	if isErr, _ := vMap["isError"].(bool); isErr {
		t.Fatalf("tenant viewer remote discovery returned tool error: %v", vMap)
	}
	vTxt := vMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(vTxt, `"slave_id": "slave-dmz-web"`) {
		t.Errorf("expected viewer discovery auto-routed to slave-dmz-web, got: %s", vTxt)
	}

	// Cross-zone remote discovery rejected fail-closed with TENANT_ISOLATION_VIOLATION
	_, res, _ = callHTTPMCPTool(t, httpMCP.URL, tokDMZViewer, "", "rico_discover_endpoints", map[string]any{
		"target_host": "10.250.0.20",
		"target_port": actualPort,
		"zone":        "corp-foreign",
	})
	if txt := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(txt, "TENANT_ISOLATION_VIOLATION") {
		t.Errorf("expected TENANT_ISOLATION_VIOLATION on cross-zone remote discovery, got: %s", txt)
	}

	// Operator cross-zone remote workflow rejected fail-closed
	_, res, _ = callHTTPMCPTool(t, httpMCP.URL, tokDMZOp, "", "rico_workflow_run", map[string]any{
		"target_host": "10.250.0.20",
		"target_port": actualPort,
		"zone":        "corp-foreign",
		"steps":       []any{map[string]any{"name": "s1", "method": "GET", "path": "/"}},
	})
	if txt := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(txt, "TENANT_ISOLATION_VIOLATION") {
		t.Errorf("expected TENANT_ISOLATION_VIOLATION on cross-zone remote workflow, got: %s", txt)
	}

	// 4. Fail-closed when remote routing requested without Master cluster configured
	localOnlySrv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer localOnlySrv.Close()
	for _, tc := range []struct {
		name string
		req  string
	}{
		{
			"discover_remote_no_master",
			`{"jsonrpc":"2.0","id":6201,"method":"tools/call","params":{"name":"rico_discover_endpoints","arguments":{"target_host":"127.0.0.1","zone":"dmz-web"}}}`,
		},
		{
			"workflow_remote_no_master",
			`{"jsonrpc":"2.0","id":6202,"method":"tools/call","params":{"name":"rico_workflow_run","arguments":{"target_host":"127.0.0.1","execution_mode":"remote","steps":[{"name":"s","method":"GET","path":"/"}]}}}`,
		},
	} {
		rb, _ := localOnlySrv.HandleMessage(ctx, []byte(tc.req))
		var r Response
		_ = json.Unmarshal(rb, &r)
		rm := r.Result.(map[string]any)
		if isErr, _ := rm["isError"].(bool); !isErr {
			t.Errorf("%s: expected fail-closed error when Master cluster not configured, got: %v", tc.name, rm)
		}
	}
}

func TestMCP_CampaignAutoDiscover_ClusterModeRoutesDiscoveryToSlave(t *testing.T) {
	stub := &stubClusterClient{}
	srv := NewServer(ServerOptions{
		ProjectRoot:   findProjectRoot(),
		ClusterClient: stub,
	})
	defer srv.Close()

	// Override stub ExecuteRemoteTask output via a tiny wrapper returning realistic Slave discovery JSON
	discStub := &discoveryAwareClusterStub{stubClusterClient: stub}
	srv2 := NewServer(ServerOptions{
		ProjectRoot:   findProjectRoot(),
		ClusterClient: discStub,
	})
	defer srv2.Close()

	req := `{"jsonrpc":"2.0","id":6301,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"camp-cluster-auto","target_host":"10.250.0.20","target_port":8443,"use_tls":true,"zone":"dmz-web","scope_id":"scope-dmz-1","auto_discover":true,"limit":3}}}`
	respBytes, err := srv2.HandleMessage(context.Background(), []byte(req))
	if err != nil {
		t.Fatalf("rico_campaign_run cluster auto_discover RPC error: %v", err)
	}
	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); isErr {
		t.Fatalf("rico_campaign_run cluster auto_discover returned tool error: %v", resMap)
	}
	if stub.lastRemoteTask == nil || stub.lastRemoteTask.GetPluginId() != cluster.PluginIDDiscoverEndpoints {
		t.Fatalf("expected auto_discover in cluster mode to dispatch %q via ExecuteRemoteTask, got %+v", cluster.PluginIDDiscoverEndpoints, stub.lastRemoteTask)
	}
	if stub.lastCampaignReq == nil || len(stub.lastCampaignReq.GetPluginIds()) != 3 {
		t.Fatalf("expected RunRemoteCampaign to receive 3 Slave-discovered probes, got %+v", stub.lastCampaignReq)
	}
	txt := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, needle := range []string{`"execution_mode": "remote_cluster"`, `"discovery"`, `"/api/v2/graphql"`} {
		if !strings.Contains(txt, needle) {
			t.Errorf("expected %s in cluster auto_discover campaign response, got: %s", needle, txt)
		}
	}

	// Verify per-route target_path and OpenAPI body_template overrides are encoded for MasterServer.RunRemoteCampaign
	rawItemParams := stub.lastCampaignReq.GetParameters()[cluster.ParamCampaignItemParamsJSON]
	if rawItemParams == "" {
		t.Fatalf("expected %s to propagate per-route OpenAPI bindings in cluster campaign, got params=%+v", cluster.ParamCampaignItemParamsJSON, stub.lastCampaignReq.GetParameters())
	}
	var itemOverrides []map[string]string
	if err := json.Unmarshal([]byte(rawItemParams), &itemOverrides); err != nil {
		t.Fatalf("failed decoding %s: %v", cluster.ParamCampaignItemParamsJSON, err)
	}
	if len(itemOverrides) != 3 {
		t.Fatalf("expected 3 per-item override maps aligned with PluginIds, got %d (%+v)", len(itemOverrides), itemOverrides)
	}
	if itemOverrides[0]["target_path"] != "/api/v2/search" ||
		itemOverrides[0]["http_method"] != "POST" ||
		itemOverrides[0]["content_type"] != "application/json" ||
		!strings.Contains(itemOverrides[0]["body_template"], `"query":"{{PAYLOAD}}"`) {
		t.Errorf("expected item[0] SQLi probe to receive discovered nested body_template and target_path=/api/v2/search, got %+v", itemOverrides[0])
	}
	if itemOverrides[1]["target_path"] != "/api/v2/graphql" {
		t.Errorf("expected item[1] GraphQL probe to receive discovered target_path=/api/v2/graphql, got %+v", itemOverrides[1])
	}
}

type discoveryAwareClusterStub struct {
	*stubClusterClient
}

func (d *discoveryAwareClusterStub) ExecuteRemoteTask(ctx context.Context, in *ricov3.RemoteTaskRequest, opts ...grpc.CallOption) (*ricov3.RemoteTaskResponse, error) {
	resp, err := d.stubClusterClient.ExecuteRemoteTask(ctx, in, opts...)
	if err != nil {
		return nil, err
	}
	if in.GetPluginId() == cluster.PluginIDDiscoverEndpoints {
		resp.EvidenceJson = []byte(`{
			"target_host":"10.250.0.20",
			"target_port":8443,
			"endpoint_count":2,
			"paths":["/api/v2/search","/api/v2/graphql"],
			"discovered_endpoints":[
				{
					"path":"/api/v2/search",
					"methods":["POST"],
					"preferred_method":"POST",
					"content_type":"application/json",
					"has_nested_body":true,
					"required_body_fields":["filter.query"],
					"body_template":"{\"filter\":{\"query\":\"{{PAYLOAD}}\"}}",
					"sources":["openapi:/openapi.json"],
					"category":"injection_search",
					"recommended_probes":[
						"plugin-appsec-263-sqli_postgres_dollar_quote_bypass"
					]
				},
				{
					"path":"/api/v2/graphql",
					"methods":["POST"],
					"sources":["openapi:/openapi.json"],
					"category":"graphql",
					"recommended_probes":[
						"plugin-appsec-076-graphql_introspection",
						"plugin-appsec-258-authz_graphql_field_duplication_dos"
					]
				}
			]
		}`)
	}
	return resp, nil
}
