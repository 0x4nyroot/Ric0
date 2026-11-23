package cluster

import (
	"context"
	"encoding/json"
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

	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/webprobe"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCluster_SlaveHTTPDiscoveryAndWorkflow_OverMTLS(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:   "master-web-relay",
		ListenAddr: "127.0.0.1:0",
		TLS: ClusterTLSConfig{
			CAPEM:   pki.CAPEM,
			CertPEM: pki.MasterCertPEM,
			KeyPEM:  pki.MasterKeyPEM,
		},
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

	// Scope permits isolated DMZ subnet 10.240.0.0/24 and rejects everything else
	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.240.0.0/24"})

	// Simulated internal web backend reachable ONLY via dmz-isolated Slave's custom dialer
	var redeemCount int
	var redeemMu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dmz-secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"openapi": "3.0.3",
			"paths": {
				"/api/internal/orders": {
					"post": {
						"requestBody": {
							"content": {
								"application/json": {
									"schema": {
										"type": "object",
										"required": ["order"],
										"properties": {
											"order": {
												"type": "object",
												"required": ["sku"],
												"properties": {
													"sku": {"type": "string"}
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
	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"slave-jwt-999","id":"ord-77"}`))
	})
	mux.HandleFunc("/orders/ord-77/claim", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer slave-jwt-999" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		redeemMu.Lock()
		redeemCount++
		n := redeemCount
		redeemMu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"claimed":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><a href="/api/internal/health">Health</a></body></html>`))
	})

	isolatedSrv := httptest.NewServer(mux)
	defer isolatedSrv.Close()
	parsedURL, _ := url.Parse(isolatedSrv.URL)
	actualAddr := parsedURL.Host
	actualPort, _ := strconv.Atoi(parsedURL.Port())

	var slaveDialHits atomic.Int32
	dmzDialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		slaveDialHits.Add(1)
		// Redirect isolated RFC1918 IP 10.240.0.10 to the in-process isolated httptest backend
		if strings.HasPrefix(addr, "10.240.0.10:") {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, actualAddr)
		}
		return nil, net.UnknownNetworkError("unreachable outside dmz-isolated")
	}

	// Start Slave in dmz-isolated with ZERO C runners connected!
	slaveDMZ, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-dmz-isolated",
		Zone:              "dmz-isolated",
		Region:            "eu-central",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		HTTPDialContext:   dmzDialer,
		TLS: ClusterTLSConfig{
			CAPEM:      pki.CAPEM,
			CertPEM:    pki.SlaveCertPEM,
			KeyPEM:     pki.SlaveKeyPEM,
			ServerName: "rico-master",
		},
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slaveDMZ.Start(); err != nil {
		t.Fatalf("Slave Start failed: %v", err)
	}
	defer func() { _ = slaveDMZ.Stop() }()

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	if err := slaveDMZ.WaitConnected(waitCtx); err != nil {
		t.Fatalf("Slave WaitConnected failed: %v", err)
	}

	// Connect MCP-style mTLS gRPC client to Master
	clientCreds, err := LoadClientTLSCredentials(ClusterTLSConfig{
		CAPEM:      pki.CAPEM,
		CertPEM:    pki.MCPCertPEM,
		KeyPEM:     pki.MCPKeyPEM,
		ServerName: "rico-master",
	})
	if err != nil {
		t.Fatalf("LoadClientTLSCredentials failed: %v", err)
	}
	conn, err := grpc.NewClient(master.Addr(), grpc.WithTransportCredentials(clientCreds))
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := ricov3.NewMasterClusterServiceClient(conn)

	// 1. Remote endpoint discovery over Master -> Slave mTLS tunnel (0 C runners connected)
	discOptsJSON, _ := json.Marshal(webprobe.DiscoveryOptions{
		TargetHost: "10.240.0.10",
		TargetPort: actualPort,
		AuthToken:  "dmz-secret-tok",
		TimeoutSec: 5,
	})
	discResp, err := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:        scopeID,
		PluginId:       PluginIDDiscoverEndpoints,
		TargetHost:     "10.240.0.10",
		Zone:           "dmz-isolated",
		TimeoutSeconds: 15,
		Parameters: map[string]string{
			ParamDiscoveryOptionsJSON: string(discOptsJSON),
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRemoteTask(mcp-discover-endpoints) failed: %v", err)
	}
	if !discResp.GetSuccess() || !discResp.GetAttestationVerified() || !discResp.GetDbPersisted() || !discResp.GetCleanupSuccessful() || !discResp.GetResidualZero() {
		t.Fatalf("unexpected discovery task response flags: %+v", discResp)
	}
	if discResp.GetSlaveId() != "slave-dmz-isolated" || discResp.GetZone() != "dmz-isolated" {
		t.Fatalf("expected routing to slave-dmz-isolated/dmz-isolated, got %s/%s", discResp.GetSlaveId(), discResp.GetZone())
	}
	if slaveDialHits.Load() == 0 {
		t.Fatal("expected HTTP discovery traffic to egress through Slave HTTPDialContext")
	}
	evStr := string(discResp.GetEvidenceJson())
	for _, needle := range []string{`"/api/internal/orders"`, `"order.sku"`, `"/api/internal/health"`, `"body_template"`} {
		if !strings.Contains(evStr, needle) {
			t.Errorf("expected %s in remote discovery evidence JSON, got: %s", needle, evStr)
		}
	}
	if strings.Contains(evStr, "dmz-secret-tok") {
		t.Errorf("discovery evidence must not leak auth_token: %s", evStr)
	}

	// 2. Remote stateful workflow over Master -> Slave mTLS tunnel
	wfOptsJSON, _ := json.Marshal(webprobe.WorkflowOptions{
		TargetHost: "10.240.0.10",
		TargetPort: actualPort,
		TimeoutSec: 5,
		Steps: []webprobe.WorkflowStepSpec{
			{
				Name:         "login",
				Method:       "POST",
				Path:         "/auth/login",
				Body:         `{}`,
				ExtractJSON:  map[string]string{"jwt": "token", "oid": "id"},
				AssertStatus: []int{200},
			},
			{
				Name:        "claim_race",
				Method:      "POST",
				Path:        "/orders/{{oid}}/claim",
				Headers:     map[string]string{"Authorization": "Bearer {{jwt}}"},
				Body:        `{}`,
				Concurrency: 4,
			},
		},
	})
	wfResp, err := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:        scopeID,
		PluginId:       PluginIDWorkflowRun,
		TargetHost:     "10.240.0.10",
		Zone:           "dmz-isolated",
		TimeoutSeconds: 15,
		Parameters: map[string]string{
			ParamWorkflowOptionsJSON: string(wfOptsJSON),
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRemoteTask(mcp-workflow-run) failed: %v", err)
	}
	if !wfResp.GetSuccess() || !wfResp.GetAttestationVerified() || !wfResp.GetDbPersisted() {
		t.Fatalf("unexpected remote workflow response flags: %+v", wfResp)
	}
	wfEv := string(wfResp.GetEvidenceJson())
	for _, needle := range []string{`"WORKFLOW_VALIDATION_PASSED"`, `"race_detected":false`, `"count_2xx":1`, `"count_409_429":3`, `"jwt":"***REDACTED***"`} {
		if !strings.Contains(wfEv, needle) {
			t.Errorf("expected %s in remote workflow evidence JSON, got: %s", needle, wfEv)
		}
	}
	if strings.Contains(wfEv, "slave-jwt-999") {
		t.Errorf("remote workflow evidence leaked raw JWT secret: %s", wfEv)
	}

	// 3. Fail-closed checks BEFORE reaching Slave: out-of-scope IP, host smuggling mismatch, prohibited port 5432
	hitsBefore := slaveDialHits.Load()

	// 3a. Out-of-scope target_host
	_, oosErr := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   PluginIDDiscoverEndpoints,
		TargetHost: "198.51.100.5",
		Zone:       "dmz-isolated",
	})
	if status.Code(oosErr) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for out-of-scope remote discovery, got: %v", oosErr)
	}

	// 3b. Options JSON smuggling different target_host than authorized RemoteTaskRequest.TargetHost
	smuggledJSON, _ := json.Marshal(webprobe.DiscoveryOptions{TargetHost: "198.51.100.5", TargetPort: 80})
	_, smuggleErr := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   PluginIDDiscoverEndpoints,
		TargetHost: "10.240.0.10",
		Zone:       "dmz-isolated",
		Parameters: map[string]string{ParamDiscoveryOptionsJSON: string(smuggledJSON)},
	})
	if status.Code(smuggleErr) != codes.PermissionDenied || !strings.Contains(smuggleErr.Error(), "SCOPE_VIOLATION") {
		t.Fatalf("expected PermissionDenied SCOPE_VIOLATION for target_host smuggling, got: %v", smuggleErr)
	}

	// 3c. Prohibited PostgreSQL port 5432 per GEMINI.md
	port5432JSON, _ := json.Marshal(webprobe.DiscoveryOptions{TargetHost: "10.240.0.10", TargetPort: 5432})
	_, p5432Err := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   PluginIDDiscoverEndpoints,
		TargetHost: "10.240.0.10",
		Zone:       "dmz-isolated",
		Parameters: map[string]string{ParamDiscoveryOptionsJSON: string(port5432JSON)},
	})
	if status.Code(p5432Err) != codes.PermissionDenied || !strings.Contains(p5432Err.Error(), "5432") {
		t.Fatalf("expected PermissionDenied rejecting port 5432, got: %v", p5432Err)
	}

	if slaveDialHits.Load() != hitsBefore {
		t.Fatalf("fail-closed scope rejections must not send any traffic through Slave (hits before=%d after=%d)", hitsBefore, slaveDialHits.Load())
	}

	// 4. Direct Slave-side scope token verification rejects forged/mismatched tokens fail-closed
	rogueSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("GenerateTokenSigner failed: %v", err)
	}
	rogueTok, _, _ := rogueSigner.IssueToken("task-forged", scopeID, "10.240.0.10", PluginIDDiscoverEndpoints, time.Minute)
	rogueBytes, _ := json.Marshal(rogueTok)
	if err := slaveDMZ.verifyMasterScopeTokenForOrder(&ricov3.ExecuteTaskOrder{
		TaskId:           "task-forged",
		ScopeId:          scopeID,
		PluginId:         PluginIDDiscoverEndpoints,
		TargetHost:       "10.240.0.10",
		SignedScopeToken: rogueBytes,
	}); err == nil {
		t.Fatal("expected Slave to reject scope token signed by untrusted key")
	}
}
