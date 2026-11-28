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

	// 4. Direct Slave-side scope token verification rejects forged/mismatched/replayed tokens fail-closed
	rogueSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("GenerateTokenSigner failed: %v", err)
	}
	rogueTok, _, _ := rogueSigner.IssueTokenWithBundle("task-forged", scopeID, "10.240.0.10", PluginIDDiscoverEndpoints, computeSlaveWebTargetBinding("10.240.0.10", 8080), time.Minute)
	rogueBytes, _ := json.Marshal(rogueTok)
	if err := slaveDMZ.verifyMasterScopeTokenForOrder(&ricov3.ExecuteTaskOrder{
		TaskId:           "task-forged",
		ScopeId:          scopeID,
		PluginId:         PluginIDDiscoverEndpoints,
		TargetHost:       "10.240.0.10",
		RunnerTargetIp:   "10.240.0.10",
		SignedScopeToken: rogueBytes,
	}, "10.240.0.10", 8080); err == nil {
		t.Fatal("expected Slave to reject scope token signed by untrusted key")
	}

	// Genuine Master token signed for 10.240.0.10:8080 must NOT be accepted for another host or port
	validTok, _, err := master.TokenSigner().IssueTokenWithBundle(
		"task-bound-1", scopeID, "10.240.0.10", PluginIDDiscoverEndpoints,
		computeSlaveWebTargetBinding("10.240.0.10", 8080), time.Minute,
	)
	if err != nil {
		t.Fatalf("IssueTokenWithBundle failed: %v", err)
	}
	validTokBytes, _ := json.Marshal(validTok)
	validOrder := &ricov3.ExecuteTaskOrder{
		TaskId:           "task-bound-1",
		ScopeId:          scopeID,
		PluginId:         PluginIDDiscoverEndpoints,
		TargetHost:       "10.240.0.10",
		RunnerTargetIp:   "10.240.0.10",
		SignedScopeToken: validTokBytes,
	}
	if err := slaveDMZ.verifyMasterScopeTokenForOrder(validOrder, "10.240.0.10", 8080); err != nil {
		t.Fatalf("expected valid host:port-bound token to pass, got: %v", err)
	}
	if err := slaveDMZ.verifyMasterScopeTokenForOrder(validOrder, "10.240.0.10", 9090); err == nil {
		t.Fatal("expected Slave to reject Master token replayed on different target_port 9090")
	}
	if err := slaveDMZ.verifyMasterScopeTokenForOrder(validOrder, "10.240.0.99", 8080); err == nil {
		t.Fatal("expected Slave to reject Master token replayed on different target_host 10.240.0.99")
	}
	// Legacy unbound token (missing BundleSHA256) must also fail closed on Slave web tasks
	unboundTok, _, _ := master.TokenSigner().IssueToken("task-unbound", scopeID, "10.240.0.10", PluginIDDiscoverEndpoints, time.Minute)
	unboundBytes, _ := json.Marshal(unboundTok)
	if err := slaveDMZ.verifyMasterScopeTokenForOrder(&ricov3.ExecuteTaskOrder{
		TaskId:           "task-unbound",
		ScopeId:          scopeID,
		PluginId:         PluginIDDiscoverEndpoints,
		TargetHost:       "10.240.0.10",
		RunnerTargetIp:   "10.240.0.10",
		SignedScopeToken: unboundBytes,
	}, "10.240.0.10", 8080); err == nil {
		t.Fatal("expected Slave to reject unbound scope token missing target host:port digest")
	}

	// 5. SSRF host-smuggling & port-mismatch attacks fail closed BEFORE touching Slave
	hitsBeforeAttack := slaveDialHits.Load()
	for _, badHost := range []string{"10.240.0.10@169.254.169.254", "http://10.240.0.10:8080", "10.240.0.10:8080"} {
		_, hErr := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
			ScopeId:    scopeID,
			PluginId:   PluginIDDiscoverEndpoints,
			TargetHost: badHost,
			Zone:       "dmz-isolated",
		})
		if status.Code(hErr) != codes.PermissionDenied {
			t.Errorf("expected PermissionDenied for SSRF/malformed target_host %q, got: %v", badHost, hErr)
		}
	}

	// Conflicting JSON target_port vs top-level target_port must fail closed
	conflictJSON, _ := json.Marshal(webprobe.DiscoveryOptions{TargetHost: "10.240.0.10", TargetPort: actualPort})
	_, conflictErr := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   PluginIDDiscoverEndpoints,
		TargetHost: "10.240.0.10",
		Zone:       "dmz-isolated",
		Parameters: map[string]string{
			ParamDiscoveryOptionsJSON: string(conflictJSON),
			"target_port":             "9999",
		},
	})
	if status.Code(conflictErr) != codes.PermissionDenied || !strings.Contains(conflictErr.Error(), "mismatch") {
		t.Fatalf("expected PermissionDenied on conflicting target_port between JSON and params, got: %v", conflictErr)
	}
	if slaveDialHits.Load() != hitsBeforeAttack {
		t.Fatalf("expected zero Slave dial hits on SSRF/port-mismatch rejections, got delta=%d", slaveDialHits.Load()-hitsBeforeAttack)
	}

	// JSON target_port=0 with params["target_port"]=actualPort must resolve to actualPort on BOTH Master and Slave (not port 80!)
	zeroPortJSON, _ := json.Marshal(webprobe.DiscoveryOptions{TargetHost: "10.240.0.10", TargetPort: 0, TimeoutSec: 5})
	decodedOpts, decErr := decodeDiscoveryOptionsForOrder(&ricov3.ExecuteTaskOrder{
		TargetHost: "10.240.0.10",
		Parameters: map[string]string{
			ParamDiscoveryOptionsJSON: string(zeroPortJSON),
			"target_port":             strconv.Itoa(actualPort),
		},
	})
	if decErr != nil || decodedOpts.TargetPort != actualPort {
		t.Fatalf("expected Slave decodeDiscoveryOptionsForOrder to honor params[target_port]=%d when JSON target_port=0, got port=%d err=%v", actualPort, decodedOpts.TargetPort, decErr)
	}
}

func TestCluster_SlaveWebTask_EmergencyRevocationAndCapabilityGuard(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-web-revoke",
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

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.241.0.0/24"})

	// 1. A Slave that does NOT advertise "slave-http-relay" capability must NOT be chosen for web tasks
	legacySlave, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-legacy-no-relay",
		Zone:              "legacy-zone",
		Capabilities:      []string{"wire-v3", "native-c-probes"},
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		TLS:               pki.SlaveTLSConfig(),
	})
	if err != nil {
		t.Fatalf("NewSlaveNode(legacy) failed: %v", err)
	}
	if err := legacySlave.Start(); err != nil {
		t.Fatalf("legacySlave Start failed: %v", err)
	}
	defer func() { _ = legacySlave.Stop() }()

	wCtx, wCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wCancel()
	if err := legacySlave.WaitConnected(wCtx); err != nil {
		t.Fatalf("legacySlave WaitConnected failed: %v", err)
	}

	clientCreds, err := LoadClientTLSCredentials(pki.MCPClientTLSConfig())
	if err != nil {
		t.Fatalf("LoadClientTLSCredentials failed: %v", err)
	}
	conn, err := grpc.NewClient(master.Addr(), grpc.WithTransportCredentials(clientCreds))
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := ricov3.NewMasterClusterServiceClient(conn)

	_, capErr := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   PluginIDDiscoverEndpoints,
		TargetHost: "10.241.0.10",
		Zone:       "legacy-zone",
	})
	if status.Code(capErr) != codes.FailedPrecondition || !strings.Contains(capErr.Error(), CapabilitySlaveHTTPRelay) {
		t.Fatalf("expected FailedPrecondition mentioning %q for legacy slave, got: %v", CapabilitySlaveHTTPRelay, capErr)
	}

	// 2. Emergency RevokeRemoteScope must immediately cancel an in-flight slow Slave web task
	inFlightStarted := make(chan struct{}, 1)
	slowTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlightStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer slowTarget.Close()
	su, _ := url.Parse(slowTarget.URL)
	slowAddr := su.Host
	slowPort, _ := strconv.Atoi(su.Port())

	capableSlave, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-dmz-revoke",
		Zone:              "dmz-revoke",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		HTTPDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "10.241.0.20:") {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, slowAddr)
			}
			return nil, net.UnknownNetworkError("blocked")
		},
		TLS: pki.SlaveTLSConfig(),
	})
	if err != nil {
		t.Fatalf("NewSlaveNode(capable) failed: %v", err)
	}
	if err := capableSlave.Start(); err != nil {
		t.Fatalf("capableSlave Start failed: %v", err)
	}
	defer func() { _ = capableSlave.Stop() }()
	if err := capableSlave.WaitConnected(wCtx); err != nil {
		t.Fatalf("capableSlave WaitConnected failed: %v", err)
	}

	wfSlowJSON, _ := json.Marshal(webprobe.WorkflowOptions{
		TargetHost: "10.241.0.20",
		TargetPort: slowPort,
		TimeoutSec: 15,
		Steps:      []webprobe.WorkflowStepSpec{{Name: "hang", Method: "GET", Path: "/slow"}},
	})

	type execOut struct {
		resp *ricov3.RemoteTaskResponse
		err  error
	}
	doneCh := make(chan execOut, 1)
	t0 := time.Now()
	go func() {
		r, e := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
			ScopeId:        scopeID,
			PluginId:       PluginIDWorkflowRun,
			TargetHost:     "10.241.0.20",
			Zone:           "dmz-revoke",
			TimeoutSeconds: 20,
			Parameters:     map[string]string{ParamWorkflowOptionsJSON: string(wfSlowJSON)},
		})
		doneCh <- execOut{resp: r, err: e}
	}()

	select {
	case <-inFlightStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow Slave HTTP workflow to reach target")
	}

	// Trigger wildcard emergency killswitch across all active Slave tasks
	revResp, revErr := client.RevokeRemoteScope(context.Background(), &ricov3.RemoteRevokeRequest{
		TaskId:    "*",
		ScopeId:   scopeID,
		Reason:    "emergency stop active slave web task",
		RevokedBy: "security-ops",
	})
	if revErr != nil {
		t.Fatalf("RevokeRemoteScope failed: %v", revErr)
	}
	if revResp.GetSessionsRevoked() < 1 {
		t.Fatalf("expected RevokeRemoteScope to cancel active Slave web task (SessionsRevoked >= 1), got %+v", revResp)
	}

	select {
	case out := <-doneCh:
		elapsed := time.Since(t0)
		if elapsed > 4*time.Second {
			t.Fatalf("expected revoked Slave web task to abort immediately, took %v", elapsed)
		}
		if out.err == nil && out.resp.GetSuccess() {
			t.Fatalf("expected revoked Slave web task to fail, got success: %+v", out.resp)
		}
		if out.err == nil && !strings.Contains(out.resp.GetErrorMessage(), "SCOPE_VIOLATION") {
			t.Fatalf("expected SCOPE_VIOLATION revocation error, got: %q", out.resp.GetErrorMessage())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Slave web task failed to abort after emergency RevokeRemoteScope")
	}
}

func TestCluster_SlaveDiscoveryRevocationAfterPartialOpenAPIFailsClosed(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-disc-revoke",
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

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.243.0.0/24"})

	// Serve /openapi.json immediately (populating endpoints > 0), then block on robots.txt until revoked.
	afterOpenAPI := make(chan struct{}, 1)
	slowDiscTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/api/v1/secrets":{"get":{}}}}`))
		case "/.well-known/openid-configuration":
			w.WriteHeader(http.StatusNotFound)
		case "/robots.txt":
			select {
			case afterOpenAPI <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
				w.WriteHeader(http.StatusNotFound)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer slowDiscTarget.Close()
	su, _ := url.Parse(slowDiscTarget.URL)
	targetAddr := su.Host
	targetPort, _ := strconv.Atoi(su.Port())

	slave, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-disc-revoke",
		Zone:              "dmz-disc-revoke",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		HTTPDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "10.243.0.10:") {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, targetAddr)
			}
			return nil, net.UnknownNetworkError("blocked")
		},
		TLS: pki.SlaveTLSConfig(),
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("slave Start failed: %v", err)
	}
	defer func() { _ = slave.Stop() }()

	wCtx, wCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wCancel()
	if err := slave.WaitConnected(wCtx); err != nil {
		t.Fatalf("slave WaitConnected failed: %v", err)
	}

	creds, err := LoadClientTLSCredentials(pki.MCPClientTLSConfig())
	if err != nil {
		t.Fatalf("LoadClientTLSCredentials failed: %v", err)
	}
	conn, err := grpc.NewClient(master.Addr(), grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := ricov3.NewMasterClusterServiceClient(conn)

	discJSON, _ := json.Marshal(webprobe.DiscoveryOptions{
		TargetHost: "10.243.0.10",
		TargetPort: targetPort,
		TimeoutSec: 15,
	})

	type execOut struct {
		resp *ricov3.RemoteTaskResponse
		err  error
	}
	doneCh := make(chan execOut, 1)
	go func() {
		r, e := client.ExecuteRemoteTask(context.Background(), &ricov3.RemoteTaskRequest{
			ScopeId:        scopeID,
			PluginId:       PluginIDDiscoverEndpoints,
			TargetHost:     "10.243.0.10",
			Zone:           "dmz-disc-revoke",
			TimeoutSeconds: 20,
			Parameters: map[string]string{
				ParamDiscoveryOptionsJSON: string(discJSON),
				"target_port":             strconv.Itoa(targetPort),
			},
		})
		doneCh <- execOut{resp: r, err: e}
	}()

	select {
	case <-afterOpenAPI:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Slave discovery to pass /openapi.json and reach /robots.txt")
	}

	if _, revErr := client.RevokeRemoteScope(context.Background(), &ricov3.RemoteRevokeRequest{
		TaskId:    "*",
		ScopeId:   scopeID,
		Reason:    "revoke discovery after partial openapi collection",
		RevokedBy: "security-ops",
	}); revErr != nil {
		t.Fatalf("RevokeRemoteScope failed: %v", revErr)
	}

	select {
	case out := <-doneCh:
		if out.err != nil {
			t.Fatalf("unexpected RPC error: %v", out.err)
		}
		if out.resp.GetSuccess() {
			t.Fatalf("expected revoked discovery task to fail closed even after OpenAPI routes were found, got success: %s", string(out.resp.GetEvidenceJson()))
		}
		if !strings.Contains(out.resp.GetErrorMessage(), "SCOPE_VIOLATION") {
			t.Fatalf("expected SCOPE_VIOLATION error message, got: %q", out.resp.GetErrorMessage())
		}
		if len(out.resp.GetEvidenceJson()) != 0 {
			t.Fatalf("expected zero evidence on revoked discovery task, got %d bytes", len(out.resp.GetEvidenceJson()))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoked Slave discovery task failed to abort")
	}
}

func TestCluster_RunRemoteCampaign_PerItemParamOverrides(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-item-ov",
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

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.242.0.0/24"})

	mux := http.NewServeMux()
	mux.HandleFunc("/spec-a.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/only-from-spec-a":{"get":{}}}}`))
	})
	mux.HandleFunc("/spec-b.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/only-from-spec-b":{"get":{}}}}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html></html>`))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	tu, _ := url.Parse(ts.URL)
	tAddr := tu.Host
	tPort, _ := strconv.Atoi(tu.Port())

	slave, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-item-ov",
		Zone:              "zone-ov",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		HTTPDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "10.242.0.10:") {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, tAddr)
			}
			return nil, net.UnknownNetworkError("blocked")
		},
		TLS: pki.SlaveTLSConfig(),
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("Slave Start failed: %v", err)
	}
	defer func() { _ = slave.Stop() }()
	wCtx, wCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wCancel()
	if err := slave.WaitConnected(wCtx); err != nil {
		t.Fatalf("WaitConnected failed: %v", err)
	}

	clientCreds, _ := LoadClientTLSCredentials(pki.MCPClientTLSConfig())
	conn, err := grpc.NewClient(master.Addr(), grpc.WithTransportCredentials(clientCreds))
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := ricov3.NewMasterClusterServiceClient(conn)

	// 1. Malformed ParamCampaignItemParamsJSON must fail closed with InvalidArgument
	_, badErr := client.RunRemoteCampaign(context.Background(), &ricov3.RemoteCampaignRequest{
		ScopeId:   scopeID,
		PluginIds: []string{PluginIDDiscoverEndpoints},
		Targets:   []*ricov3.CampaignTargetSpec{{TargetId: "t1", TargetHost: "10.242.0.10", Zone: "zone-ov"}},
		Parameters: map[string]string{
			ParamCampaignItemParamsJSON: "{not-a-json-array",
		},
	})
	if status.Code(badErr) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for malformed %s, got: %v", ParamCampaignItemParamsJSON, badErr)
	}

	// 2. Valid per-item overrides deliver distinct openapi_path per PluginIds entry (while stripping reserved keys)
	ovBytes, _ := json.Marshal([]map[string]string{
		{"openapi_path": "/spec-a.json", "target_host": "198.51.100.99"}, // target_host smuggling ignored!
		{"openapi_path": "/spec-b.json"},
	})
	campResp, err := client.RunRemoteCampaign(context.Background(), &ricov3.RemoteCampaignRequest{
		ScopeId:        scopeID,
		PluginIds:      []string{PluginIDDiscoverEndpoints, PluginIDDiscoverEndpoints},
		Targets:        []*ricov3.CampaignTargetSpec{{TargetId: "t1", TargetHost: "10.242.0.10", Zone: "zone-ov"}},
		TimeoutSeconds: 15,
		Parameters: map[string]string{
			"target_port":               strconv.Itoa(tPort),
			ParamCampaignItemParamsJSON: string(ovBytes),
		},
	})
	if err != nil {
		t.Fatalf("RunRemoteCampaign with per-item overrides failed: %v", err)
	}
	if campResp.GetCompletedRuns() != 2 || len(campResp.GetResults()) != 2 {
		t.Fatalf("expected 2 completed runs, got %+v", campResp)
	}
	ev0 := string(campResp.GetResults()[0].GetEvidenceJson())
	ev1 := string(campResp.GetResults()[1].GetEvidenceJson())
	if !strings.Contains(ev0, "/only-from-spec-a") || strings.Contains(ev0, "/only-from-spec-b") {
		t.Errorf("expected result[0] to use /spec-a.json override, got: %s", ev0)
	}
	if !strings.Contains(ev1, "/only-from-spec-b") || strings.Contains(ev1, "/only-from-spec-a") {
		t.Errorf("expected result[1] to use /spec-b.json override, got: %s", ev1)
	}
}
