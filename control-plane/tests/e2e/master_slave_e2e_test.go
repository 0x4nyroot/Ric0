package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/mcp"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
)

func ensureCRunnerBinary(t *testing.T) string {
	t.Helper()
	runnerDir := filepath.Join("..", "..", "..", "runner")
	runnerBin := filepath.Join(runnerDir, "bin", "rico-runner")
	cmd := exec.Command("make", "-C", runnerDir, "bin/rico-runner")
	if out, err := cmd.CombinedOutput(); err != nil {
		if _, statErr := os.Stat(runnerBin); statErr != nil {
			t.Fatalf("failed building C runner binary: %v\nOutput:\n%s", err, string(out))
		}
		t.Logf("[WARN] make -C runner bin/rico-runner failed (%v), using existing binary", err)
	}
	absBin, err := filepath.Abs(runnerBin)
	if err != nil {
		return runnerBin
	}
	return absBin
}

func spawnRealCRunner(
	t *testing.T,
	ctx context.Context,
	runnerBin string,
	wireAddr string,
	cpKeyHex string,
	scopeKeyHex string,
	timeoutSec int,
) *exec.Cmd {
	t.Helper()
	host, port, err := net.SplitHostPort(wireAddr)
	if err != nil {
		t.Fatalf("invalid wireAddr %q: %v", wireAddr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}

	cmd := exec.CommandContext(ctx, runnerBin,
		"--server", host,
		"--port", port,
		"--stream-id", "1",
		"--cp-key", cpKeyHex,
		"--scope-key", scopeKeyHex,
		"--timeout", strconv.Itoa(timeoutSec),
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting real rico-runner binary: %v", err)
	}
	return cmd
}

type mcpRPCSuccess struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func callMCPHTTP(
	t *testing.T,
	client *http.Client,
	mcpURL string,
	bearerToken string,
	sessionID string,
	reqID int,
	method string,
	params any,
) (string, mcpRPCSuccess) {
	t.Helper()
	bodyBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		t.Fatalf("marshal MCP request failed: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, mcpURL, bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatalf("http.NewRequest failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if sessionID != "" {
		req.Header.Set(mcp.HeaderMCPSessionID, sessionID)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP POST %s failed: %v", mcpURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading MCP HTTP response failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 from MCP server, got %d: %s", resp.StatusCode, string(raw))
	}

	var rpcResp mcpRPCSuccess
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		t.Fatalf("failed unmarshaling MCP JSON-RPC response (%s): %v", string(raw), err)
	}
	if rpcResp.Error != nil {
		t.Fatalf("unexpected JSON-RPC protocol error (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	outSession := resp.Header.Get(mcp.HeaderMCPSessionID)
	if outSession == "" {
		outSession = sessionID
	}
	return outSession, rpcResp
}

func decodeToolResultJSON(t *testing.T, rpcResp mcpRPCSuccess) map[string]any {
	t.Helper()
	if len(rpcResp.Result.Content) == 0 {
		t.Fatalf("MCP tools/call returned empty content")
	}
	text := rpcResp.Result.Content[0].Text
	if rpcResp.Result.IsError {
		t.Fatalf("MCP tool returned error: %s", text)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("tool result text is not valid JSON (%s): %v", text, err)
	}
	return m
}

func waitForClusterIdleRunners(t *testing.T, master *cluster.MasterServer, expectedZones map[string]int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := master.GetClusterStatus(context.Background(), &ricov3.ClusterStatusRequest{})
		if err == nil {
			zoneIdle := make(map[string]int)
			for _, sl := range st.GetSlaves() {
				if !sl.GetHealthy() {
					continue
				}
				for _, r := range sl.GetRunners() {
					if !r.GetBusy() {
						zoneIdle[sl.GetZone()]++
					}
				}
			}
			ready := true
			for z, need := range expectedZones {
				if zoneIdle[z] < need {
					ready = false
					break
				}
			}
			if ready {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for idle C runners in expected zones %v", expectedZones)
}

// TestMasterSlave3Tier_E2E_AgenticSwarmAndRealCRunners verifies the full 3-tier distributed
// Agentic Swarm architecture end-to-end with real processes and real cryptography:
//   Layer 1: Concurrent Swarm Agents -> Streamable HTTP/Bearer MCP (POST /mcp)
//   Layer 2: Master Control Plane (Go, Global Scope Authority, Ed25519 signer, WORM Ledger)
//            <-> Regional Slave Control Planes ("dmz-a", "cloud-b") over gRPC HTTP/2 + TLS 1.3 mTLS
//   Layer 3: Slave Control Planes <-> Real compiled Pure C Ephemeral Runners over Wire Protocol v3
func TestMasterSlave3Tier_E2E_AgenticSwarmAndRealCRunners(t *testing.T) {
	runnerBin := ensureCRunnerBinary(t)

	// 0. Spin up local mock target HTTP microservice in DMZ-A zone to verify AppSec parameter forwarding
	var dmzAppHitCount atomic.Int32
	dmzApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dmzAppHitCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/api") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"alg none rejected"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer dmzApp.Close()

	parsedAppURL, err := url.Parse(dmzApp.URL)
	if err != nil {
		t.Fatalf("parse dmzApp URL failed: %v", err)
	}
	appPort, err := strconv.Atoi(parsedAppURL.Port())
	if err != nil {
		t.Fatalf("parse dmzApp port failed: %v", err)
	}

	// 1. Cluster PKI (mTLS) + Master Ed25519 Global Scope Authority + WORM Ledger
	pki, err := cluster.GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	repos := store.NewMemoryRepositories()
	ctx := context.Background()

	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
	if _, err := ledgerSvc.EnsureGenesis(ctx); err != nil {
		t.Fatalf("EnsureGenesis failed: %v", err)
	}
	evidenceIngester := evidence.NewEvidenceIngester(repos.Evidence, ledgerSvc)
	scopeSvc := scope.NewScopeService(repos.Scopes, scope.NewGatekeeper())
	masterSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("GenerateTokenSigner failed: %v", err)
	}
	masterScopePubHex := hex.EncodeToString(masterSigner.PublicKey())

	ws, err := repos.Workspaces.Create(ctx, "ws-e2e-3tier-"+fmt.Sprintf("%d", time.Now().UnixNano()), "3-Tier Swarm Lab")
	if err != nil {
		t.Fatalf("Workspaces.Create failed: %v", err)
	}
	labScope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "swarm-dmz-cloud-scope",
		AllowedCIDRs:   []string{"127.0.0.1/32"},
		BlacklistedIPs: []string{"169.254.169.254"},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(2 * time.Hour),
		SigningPubkey:  masterScopePubHex,
	})
	if err != nil {
		t.Fatalf("Scopes.Create failed: %v", err)
	}

	master, err := cluster.NewMasterServer(cluster.MasterConfig{
		MasterID:          "master-e2e-primary",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		ScopeSvc:          scopeSvc,
		LedgerSvc:         ledgerSvc,
		EvidenceIngester:  evidenceIngester,
		TokenSigner:       masterSigner,
		DBPort:            5099,
		HeartbeatInterval: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master.Start failed: %v", err)
	}
	defer master.Stop()

	// 2. Two Regional Slave Control Planes: DMZ-A & Cloud-B (connecting via mTLS gRPC)
	slaveDMZ, err := cluster.NewSlaveNode(cluster.SlaveConfig{
		SlaveID:           "slave-dmz-a",
		Zone:              "dmz-a",
		Region:            "onprem-eu",
		MasterAddr:        master.Addr(),
		TLS:               pki.SlaveTLSConfig(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode dmz-a failed: %v", err)
	}
	if err := slaveDMZ.Start(); err != nil {
		t.Fatalf("slaveDMZ.Start failed: %v", err)
	}
	defer func() { _ = slaveDMZ.Stop() }()

	slaveCloud, err := cluster.NewSlaveNode(cluster.SlaveConfig{
		SlaveID:           "slave-cloud-b",
		Zone:              "cloud-b",
		Region:            "aws-eu-central-1",
		MasterAddr:        master.Addr(),
		TLS:               pki.SlaveTLSConfig(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode cloud-b failed: %v", err)
	}
	if err := slaveCloud.Start(); err != nil {
		t.Fatalf("slaveCloud.Start failed: %v", err)
	}
	defer func() { _ = slaveCloud.Stop() }()

	connCtx, connCancel := context.WithTimeout(ctx, 5*time.Second)
	defer connCancel()
	if err := slaveDMZ.WaitConnected(connCtx); err != nil {
		t.Fatalf("slaveDMZ WaitConnected failed: %v", err)
	}
	if err := slaveCloud.WaitConnected(connCtx); err != nil {
		t.Fatalf("slaveCloud WaitConnected failed: %v", err)
	}

	// 3. Spawn REAL compiled C Ephemeral Runners against each Slave's Wire v3 listener
	// Notice key separation: --cp-key = Slave Wire Ed25519 key, --scope-key = Master Scope key.
	runnerCtx, cancelRunners := context.WithCancel(context.Background())
	defer cancelRunners()

	runnerDMZ := spawnRealCRunner(t, runnerCtx, runnerBin, slaveDMZ.WireListenAddr(), slaveDMZ.WirePubKeyHex(), masterScopePubHex, 45)
	defer func() {
		if runnerDMZ.Process != nil {
			_ = runnerDMZ.Process.Kill()
			_ = runnerDMZ.Wait()
		}
	}()
	runnerCloud := spawnRealCRunner(t, runnerCtx, runnerBin, slaveCloud.WireListenAddr(), slaveCloud.WirePubKeyHex(), masterScopePubHex, 45)
	defer func() {
		if runnerCloud.Process != nil {
			_ = runnerCloud.Process.Kill()
			_ = runnerCloud.Wait()
		}
	}()

	waitForClusterIdleRunners(t, master, map[string]int{"dmz-a": 1, "cloud-b": 1}, 6*time.Second)

	// 4. Mount Streamable HTTP MCP Server connected to Master over mTLS gRPC
	projectRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve project root failed: %v", err)
	}
	const bearerToken = "swarm-agent-secret-token"
	mcpSrv := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot:    projectRoot,
		Logger:         log.New(io.Discard, "", 0),
		TokenSigner:    masterSigner,
		MasterGRPCAddr: master.Addr(),
		ClusterTLS:     pki.MCPClientTLSConfig(),
	})
	defer mcpSrv.Close()

	httpTransport := mcp.NewHTTPTransport(mcpSrv, mcp.HTTPTransportOptions{
		BearerToken: bearerToken,
		Logger:      log.New(io.Discard, "", 0),
	})
	defer httpTransport.Close()

	mcpHTTP := httptest.NewServer(httpTransport)
	defer mcpHTTP.Close()
	mcpURL := mcpHTTP.URL + "/mcp"
	httpClient := &http.Client{Timeout: 15 * time.Second}

	// Initialize Swarm MCP session
	sessionID, initResp := callMCPHTTP(t, httpClient, mcpURL, bearerToken, "", 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "e2e-swarm-planner", "version": "1.0"},
	})
	if sessionID == "" || initResp.Result.IsError {
		t.Fatalf("failed initializing MCP HTTP session: session=%q resp=%+v", sessionID, initResp)
	}

	// Verify /healthz reports cluster ready
	hzResp, err := httpClient.Get(mcpHTTP.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200 OK, got %d", hzResp.StatusCode)
	}

	// Scenario 1: Cluster status visible to Swarm agents
	_, stRPC := callMCPHTTP(t, httpClient, mcpURL, bearerToken, sessionID, 2, "tools/call", map[string]any{
		"name":      "rico_cluster_status",
		"arguments": map[string]any{},
	})
	stMap := decodeToolResultJSON(t, stRPC)
	if int(stMap["healthy_slaves"].(float64)) != 2 {
		t.Fatalf("expected 2 healthy_slaves in cluster status, got %v", stMap)
	}

	// Scenario 2: Two Swarm agents execute concurrent probes across DMZ-A (AppSec C probe with target_port+api_prefix) & Cloud-B (T1082)
	var swarmWG sync.WaitGroup
	resultsMu := sync.Mutex{}
	agentResults := make(map[string]map[string]any)

	swarmWG.Add(2)
	go func() {
		defer swarmWG.Done()
		_, rpc := callMCPHTTP(t, httpClient, mcpURL, bearerToken, sessionID, 10, "tools/call", map[string]any{
			"name": "rico_execute_probe",
			"arguments": map[string]any{
				"plugin_id":   "plugin-appsec-026-jwt_none_alg",
				"target_host": "127.0.0.1",
				"target_port": appPort,
				"api_prefix":  "/api",
				"scope_id":    labScope.ID,
				"zone":        "dmz-a",
			},
		})
		res := decodeToolResultJSON(t, rpc)
		resultsMu.Lock()
		agentResults["dmz-a"] = res
		resultsMu.Unlock()
	}()
	go func() {
		defer swarmWG.Done()
		_, rpc := callMCPHTTP(t, httpClient, mcpURL, bearerToken, sessionID, 11, "tools/call", map[string]any{
			"name": "rico_execute_probe",
			"arguments": map[string]any{
				"plugin_id":   "T1082",
				"target_host": "127.0.0.1",
				"scope_id":    labScope.ID,
				"zone":        "cloud-b",
			},
		})
		res := decodeToolResultJSON(t, rpc)
		resultsMu.Lock()
		agentResults["cloud-b"] = res
		resultsMu.Unlock()
	}()
	swarmWG.Wait()

	for zone, res := range agentResults {
		if res["execution_mode"] != "remote_cluster" {
			t.Errorf("[%s] expected execution_mode=remote_cluster, got %v", zone, res["execution_mode"])
		}
		if res["zone"] != zone {
			t.Errorf("[%s] expected zone=%s, got %v", zone, zone, res["zone"])
		}
		if res["status"] != "SUCCESS" {
			t.Errorf("[%s] expected status=SUCCESS, got %v (err=%v)", zone, res["status"], res["error"])
		}
		if res["fsm_state"] != "STATE_COMPLETED" {
			t.Errorf("[%s] expected fsm_state=STATE_COMPLETED, got %v", zone, res["fsm_state"])
		}
		if clean, _ := res["cleanup_success"].(bool); !clean {
			t.Errorf("[%s] expected cleanup_success=true, got %v", zone, res)
		}
		if residue, _ := res["system_residue_detected"].(bool); residue {
			t.Errorf("[%s] expected system_residue_detected=false, got %v", zone, res)
		}
		if attested, _ := res["attestation_verified"].(bool); !attested {
			t.Errorf("[%s] expected real C runner Ed25519 attestation_verified=true, got %v", zone, res)
		}
		if hash, _ := res["ledger_block_hash"].(string); len(hash) != 64 {
			t.Errorf("[%s] expected 64-char SHA-256 ledger_block_hash, got %q", zone, hash)
		}
	}
	if dmzAppHitCount.Load() == 0 {
		t.Fatal("expected DMZ-A C runner to hit local HTTP test server via forwarded target_port & api_prefix")
	}

	// Scenario 3: Distributed Campaign across BOTH zones + WORM Full Chain Verification
	_, campRPC := callMCPHTTP(t, httpClient, mcpURL, bearerToken, sessionID, 20, "tools/call", map[string]any{
		"name": "rico_campaign_run",
		"arguments": map[string]any{
			"campaign_id":     "swarm-e2e-campaign",
			"scope_id":        labScope.ID,
			"plugins":         []string{"T1057"},
			"max_concurrency": 2,
			"targets": []map[string]any{
				{"target_host": "127.0.0.1", "zone": "dmz-a"},
				{"target_host": "127.0.0.1", "zone": "cloud-b"},
			},
		},
	})
	campMap := decodeToolResultJSON(t, campRPC)
	if campMap["status"] != "COMPLETED" {
		t.Fatalf("expected distributed campaign COMPLETED, got %v", campMap)
	}
	if int(campMap["succeeded"].(float64)) != 2 {
		t.Fatalf("expected 2 succeeded campaign runs, got %v", campMap["succeeded"])
	}
	dist, _ := campMap["slave_distribution"].(map[string]any)
	if int(dist["slave-dmz-a"].(float64)) != 1 || int(dist["slave-cloud-b"].(float64)) != 1 {
		t.Fatalf("expected 1 run on each slave, got slave_distribution=%v", dist)
	}

	if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		t.Fatalf("VerifyFullChain failed: %v", err)
	}
	blockCount, err := repos.AuditLedger.CountBlocks(ctx)
	if err != nil {
		t.Fatalf("AuditLedger.CountBlocks failed: %v", err)
	}
	if blockCount < 5 {
		t.Fatalf("expected >= 5 WORM ledger blocks (genesis + 4 tasks), got %d", blockCount)
	}

	// Scenario 4a: Fail-closed C runner rejection when --scope-key does NOT match Master's Global Scope Authority
	slaveRogue, err := cluster.NewSlaveNode(cluster.SlaveConfig{
		SlaveID:           "slave-rogue-zone",
		Zone:              "rogue-zone",
		Region:            "untrusted",
		MasterAddr:        master.Addr(),
		TLS:               pki.SlaveTLSConfig(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode rogue failed: %v", err)
	}
	if err := slaveRogue.Start(); err != nil {
		t.Fatalf("slaveRogue.Start failed: %v", err)
	}
	defer func() { _ = slaveRogue.Stop() }()
	if err := slaveRogue.WaitConnected(connCtx); err != nil {
		t.Fatalf("slaveRogue WaitConnected failed: %v", err)
	}

	var bogusKey [32]byte
	if _, err := rand.Read(bogusKey[:]); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	runnerRogue := spawnRealCRunner(t, runnerCtx, runnerBin, slaveRogue.WireListenAddr(), slaveRogue.WirePubKeyHex(), hex.EncodeToString(bogusKey[:]), 25)
	defer func() {
		if runnerRogue.Process != nil {
			_ = runnerRogue.Process.Kill()
			_ = runnerRogue.Wait()
		}
	}()
	waitForClusterIdleRunners(t, master, map[string]int{"rogue-zone": 1}, 5*time.Second)

	_, rogueRPC := callMCPHTTP(t, httpClient, mcpURL, bearerToken, sessionID, 30, "tools/call", map[string]any{
		"name": "rico_execute_probe",
		"arguments": map[string]any{
			"plugin_id":   "T1082",
			"target_host": "127.0.0.1",
			"scope_id":    labScope.ID,
			"zone":        "rogue-zone",
		},
	})
	rogueMap := decodeToolResultJSON(t, rogueRPC)
	if rogueMap["status"] == "SUCCESS" || rogueMap["fsm_state"] == "COMPLETED" {
		t.Fatalf("SECURITY FAILURE: C runner with mismatched --scope-key accepted Master token: %v", rogueMap)
	}
	if errStr, _ := rogueMap["error"].(string); errStr == "" {
		t.Fatalf("expected explicit signature/scope error from C runner on wrong scope key, got %v", rogueMap)
	}

	// Scenario 4b: Out-of-scope target rejected fail-closed at Master BEFORE reaching Slaves
	_, oosRPC := callMCPHTTP(t, httpClient, mcpURL, bearerToken, sessionID, 31, "tools/call", map[string]any{
		"name": "rico_execute_probe",
		"arguments": map[string]any{
			"plugin_id":   "T1082",
			"target_host": "203.0.113.99",
			"scope_id":    labScope.ID,
			"zone":        "dmz-a",
		},
	})
	if !oosRPC.Result.IsError || !strings.Contains(oosRPC.Result.Content[0].Text, "SCOPE_VIOLATION") {
		t.Fatalf("expected fail-closed SCOPE_VIOLATION for out-of-scope host, got: %+v", oosRPC)
	}

	// Scenario 4c: Standalone MCP server with no Master refuses execution_mode=remote (fail-closed)
	standaloneMCP := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot: projectRoot,
		Logger:      log.New(io.Discard, "", 0),
	})
	defer standaloneMCP.Close()
	standaloneHTTP := mcp.NewHTTPTransport(standaloneMCP, mcp.HTTPTransportOptions{})
	defer standaloneHTTP.Close()
	standaloneSrv := httptest.NewServer(standaloneHTTP)
	defer standaloneSrv.Close()
	sSessID, _ := callMCPHTTP(t, httpClient, standaloneSrv.URL+"/mcp", "", "", 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "standalone-check", "version": "1.0"},
	})
	_, noMasterRPC := callMCPHTTP(t, httpClient, standaloneSrv.URL+"/mcp", "", sSessID, 2, "tools/call", map[string]any{
		"name": "rico_execute_probe",
		"arguments": map[string]any{
			"plugin_id":      "T1082",
			"target_host":    "127.0.0.1",
			"execution_mode": "remote",
		},
	})
	if !noMasterRPC.Result.IsError || !strings.Contains(noMasterRPC.Result.Content[0].Text, "fail-closed") {
		t.Fatalf("expected fail-closed error on execution_mode=remote without Master cluster, got: %+v", noMasterRPC)
	}

	// Scenario 5: Live emergency Scope Revocation across all Slaves causes clean zero-residue termination of C runners
	revResp, err := master.RevokeRemoteScope(ctx, &ricov3.RemoteRevokeRequest{
		TaskId:    "*",
		ScopeId:   labScope.ID,
		Reason:    "e2e-emergency-kill-switch",
		RevokedBy: "security-lead",
	})
	if err != nil {
		t.Fatalf("RevokeRemoteScope failed: %v", err)
	}
	if !revResp.GetPersisted() || revResp.GetSlavesNotified() < 2 || revResp.GetSessionsRevoked() < 2 {
		t.Fatalf("expected emergency revoke persisted and >=2 runner sessions terminated, got %+v", revResp)
	}

	// Wait briefly for C runner processes to exit cleanly with RICO_SCOPE_ERR_REVOKED (-8 -> exit 248) or 0
	waitExit := func(name string, cmd *exec.Cmd) {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case exitErr := <-done:
			if exitErr != nil {
				var ee *exec.ExitError
				if !errors.As(exitErr, &ee) || ee.ExitCode() != 248 {
					t.Errorf("%s unexpected exit on FRAME_SCOPE_REVOKE (want 0 or 248): %v", name, exitErr)
				}
			}
			cmd.Process = nil
		case <-time.After(4 * time.Second):
			t.Errorf("%s did not terminate within 4s after FRAME_SCOPE_REVOKE", name)
		}
	}
	waitExit("runnerDMZ", runnerDMZ)
	waitExit("runnerCloud", runnerCloud)
	waitExit("runnerRogue", runnerRogue)
}

func callMCPHTTPRaw(
	t *testing.T,
	client *http.Client,
	mcpURL string,
	bearerToken string,
	sessionID string,
	reqID int,
	method string,
	params any,
) (int, string, mcpRPCSuccess) {
	t.Helper()
	bodyBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		t.Fatalf("marshal MCP request failed: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, mcpURL, bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatalf("http.NewRequest failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if sessionID != "" {
		req.Header.Set(mcp.HeaderMCPSessionID, sessionID)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP POST %s failed: %v", mcpURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading MCP HTTP response failed: %v", err)
	}
	var rpcResp mcpRPCSuccess
	if len(raw) > 0 && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &rpcResp); err != nil {
			t.Fatalf("failed unmarshaling MCP JSON-RPC response (%s): %v", string(raw), err)
		}
	}
	outSession := resp.Header.Get(mcp.HeaderMCPSessionID)
	if outSession == "" {
		outSession = sessionID
	}
	return resp.StatusCode, outSession, rpcResp
}

// TestMasterSlave3Tier_E2E_PersistentKey_NAT_And_TenantRBAC verifies all 4 enterprise cluster readiness items
// together using ClusterCA mTLS PKI, persistent Ed25519 master key across Master restart, REAL C runner
// local interface IP reporting over Wire v3, and Multi-Tenant RBAC + cross-tenant isolation over MCP HTTP.
func TestMasterSlave3Tier_E2E_PersistentKey_NAT_And_TenantRBAC(t *testing.T) {
	runnerBin := ensureCRunnerBinary(t)
	tmpDir := t.TempDir()
	ctx := context.Background()

	// 1. Production-style ClusterCA mTLS PKI + tenant/zone OU SAN certificates
	caDir := filepath.Join(tmpDir, "pki")
	ca, err := cluster.InitClusterCA(caDir, "Rric00 E2E Cluster Authority", 30)
	if err != nil {
		t.Fatalf("InitClusterCA failed: %v", err)
	}
	masterCert, masterKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "master",
		CommonName: "master.e2e.local",
		Hosts:      []string{"master.e2e.local", "localhost", "127.0.0.1"},
		ValidDays:  30,
	})
	if err != nil {
		t.Fatalf("issue master cert failed: %v", err)
	}
	slaveDMZCert, slaveDMZKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "slave",
		CommonName: "slave-dmz-a",
		TenantID:   "ws-acme",
		Zone:       "dmz-a",
		Hosts:      []string{"localhost", "127.0.0.1"},
		ValidDays:  30,
	})
	if err != nil {
		t.Fatalf("issue slave dmz-a cert failed: %v", err)
	}
	slaveCloudCert, slaveCloudKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "slave",
		CommonName: "slave-cloud-b",
		TenantID:   "ws-globex",
		Zone:       "cloud-b",
		Hosts:      []string{"localhost", "127.0.0.1"},
		ValidDays:  30,
	})
	if err != nil {
		t.Fatalf("issue slave cloud-b cert failed: %v", err)
	}
	mcpCert, mcpKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "mcp",
		CommonName: "mcp-gateway",
		Hosts:      []string{"localhost", "127.0.0.1"},
		ValidDays:  30,
	})
	if err != nil {
		t.Fatalf("issue mcp cert failed: %v", err)
	}

	masterTLS := cluster.ClusterTLSConfig{CAPEM: ca.CertPEM, CertPEM: masterCert, KeyPEM: masterKey, ServerName: "master.e2e.local"}
	slaveDMZTLS := cluster.ClusterTLSConfig{CAPEM: ca.CertPEM, CertPEM: slaveDMZCert, KeyPEM: slaveDMZKey, ServerName: "master.e2e.local"}
	slaveCloudTLS := cluster.ClusterTLSConfig{CAPEM: ca.CertPEM, CertPEM: slaveCloudCert, KeyPEM: slaveCloudKey, ServerName: "master.e2e.local"}
	mcpTLS := cluster.ClusterTLSConfig{CAPEM: ca.CertPEM, CertPEM: mcpCert, KeyPEM: mcpKey, ServerName: "master.e2e.local"}

	// 2. Persistent Master Ed25519 Scope Signing Key + Multi-Tenant Workspaces & Scopes
	scopeKeyPath := filepath.Join(tmpDir, "keys", "scope_master.key")
	signer1, created1, err := scope.LoadOrCreateTokenSigner(scopeKeyPath)
	if err != nil || !created1 {
		t.Fatalf("initial LoadOrCreateTokenSigner failed (created=%v): %v", created1, err)
	}
	pubHex := hex.EncodeToString(signer1.PublicKey())

	repos := store.NewMemoryRepositories()
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
	if _, err := ledgerSvc.EnsureGenesis(ctx); err != nil {
		t.Fatalf("EnsureGenesis failed: %v", err)
	}
	evidenceIngester := evidence.NewEvidenceIngester(repos.Evidence, ledgerSvc)
	scopeSvc := scope.NewScopeService(repos.Scopes, scope.NewGatekeeper())

	wsAcme, err := repos.Workspaces.Create(ctx, "ws-acme-"+fmt.Sprintf("%d", time.Now().UnixNano()), "Acme Tenant")
	if err != nil {
		t.Fatalf("create wsAcme failed: %v", err)
	}
	wsGlobex, err := repos.Workspaces.Create(ctx, "ws-globex-"+fmt.Sprintf("%d", time.Now().UnixNano()), "Globex Tenant")
	if err != nil {
		t.Fatalf("create wsGlobex failed: %v", err)
	}

	scopeAcme, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:  wsAcme.ID,
		Name:         "acme-dmz-scope",
		AllowedCIDRs: []string{"127.0.0.1/32"},
		WindowStart:  time.Now().Add(-1 * time.Hour),
		WindowEnd:    time.Now().Add(2 * time.Hour),
		// Intentionally seed an old key so Master boot SyncSigningPubkeys proves automatic DB key sync:
		SigningPubkey: strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("create scopeAcme failed: %v", err)
	}
	scopeGlobex, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:   wsGlobex.ID,
		Name:          "globex-cloud-scope",
		AllowedCIDRs:  []string{"127.0.0.1/32"},
		WindowStart:   time.Now().Add(-1 * time.Hour),
		WindowEnd:     time.Now().Add(2 * time.Hour),
		SigningPubkey: pubHex,
	})
	if err != nil {
		t.Fatalf("create scopeGlobex failed: %v", err)
	}

	// Reserve a fixed local TCP port so master2 can rebind on exact same address after master1 restarts.
	portLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve master TCP port failed: %v", err)
	}
	masterAddr := portLn.Addr().String()
	_ = portLn.Close()

	master1, err := cluster.NewMasterServer(cluster.MasterConfig{
		MasterID:          "master-persistent-1",
		ListenAddr:        masterAddr,
		TLS:               masterTLS,
		Repos:             repos,
		ScopeSvc:          scopeSvc,
		LedgerSvc:         ledgerSvc,
		EvidenceIngester:  evidenceIngester,
		TokenSigner:       signer1,
		SyncScopeKeys:     true,
		DBPort:            5099,
		HeartbeatInterval: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMasterServer master1 failed: %v", err)
	}
	if err := master1.Start(); err != nil {
		t.Fatalf("master1.Start failed: %v", err)
	}
	masterStopped := false
	defer func() {
		if !masterStopped {
			master1.Stop()
		}
	}()

	syncedAcme, err := repos.Scopes.GetByID(ctx, scopeAcme.ID)
	if err != nil || syncedAcme.SigningPubkey != pubHex {
		t.Fatalf("expected SyncSigningPubkeys to update scopeAcme pubkey to %s, got %q (err=%v)", pubHex, syncedAcme.SigningPubkey, err)
	}

	// 3. Connect two Regional Slaves + REAL C Runners pinned to persistent master pubkey
	slaveDMZ, err := cluster.NewSlaveNode(cluster.SlaveConfig{
		SlaveID:           "slave-dmz-a",
		Zone:              "dmz-a",
		MasterAddr:        masterAddr,
		TLS:               slaveDMZTLS,
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode dmz-a failed: %v", err)
	}
	if err := slaveDMZ.Start(); err != nil {
		t.Fatalf("slaveDMZ.Start failed: %v", err)
	}
	defer func() { _ = slaveDMZ.Stop() }()

	slaveCloud, err := cluster.NewSlaveNode(cluster.SlaveConfig{
		SlaveID:           "slave-cloud-b",
		Zone:              "cloud-b",
		MasterAddr:        masterAddr,
		TLS:               slaveCloudTLS,
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode cloud-b failed: %v", err)
	}
	if err := slaveCloud.Start(); err != nil {
		t.Fatalf("slaveCloud.Start failed: %v", err)
	}
	defer func() { _ = slaveCloud.Stop() }()

	connCtx, connCancel := context.WithTimeout(ctx, 5*time.Second)
	defer connCancel()
	if err := slaveDMZ.WaitConnected(connCtx); err != nil {
		t.Fatalf("slaveDMZ WaitConnected failed: %v", err)
	}
	if err := slaveCloud.WaitConnected(connCtx); err != nil {
		t.Fatalf("slaveCloud WaitConnected failed: %v", err)
	}

	runnerCtx, cancelRunners := context.WithCancel(context.Background())
	defer cancelRunners()
	runnerDMZ := spawnRealCRunner(t, runnerCtx, runnerBin, slaveDMZ.WireListenAddr(), slaveDMZ.WirePubKeyHex(), pubHex, 30)
	defer func() {
		if runnerDMZ.Process != nil {
			_ = runnerDMZ.Process.Kill()
			_ = runnerDMZ.Wait()
		}
	}()
	runnerCloud := spawnRealCRunner(t, runnerCtx, runnerBin, slaveCloud.WireListenAddr(), slaveCloud.WirePubKeyHex(), pubHex, 30)
	defer func() {
		if runnerCloud.Process != nil {
			_ = runnerCloud.Process.Kill()
			_ = runnerCloud.Wait()
		}
	}()

	waitForClusterIdleRunners(t, master1, map[string]int{"dmz-a": 1, "cloud-b": 1}, 6*time.Second)

	// 4. Simulate Master Control Plane Restart reloading persistent key from disk WITHOUT restarting Slaves or C Runners
	master1.Stop()
	masterStopped = true

	signer2, created2, err := scope.LoadOrCreateTokenSigner(scopeKeyPath)
	if err != nil || created2 {
		t.Fatalf("reloading persistent scope key failed (created=%v): %v", created2, err)
	}
	if hex.EncodeToString(signer2.PublicKey()) != pubHex {
		t.Fatalf("reloaded Ed25519 key mismatch: got %x want %s", signer2.PublicKey(), pubHex)
	}

	master2, err := cluster.NewMasterServer(cluster.MasterConfig{
		MasterID:          "master-persistent-2",
		ListenAddr:        masterAddr,
		TLS:               masterTLS,
		Repos:             repos,
		ScopeSvc:          scopeSvc,
		LedgerSvc:         ledgerSvc,
		EvidenceIngester:  evidenceIngester,
		TokenSigner:       signer2,
		SyncScopeKeys:     true,
		DBPort:            5099,
		HeartbeatInterval: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMasterServer master2 failed: %v", err)
	}
	if err := master2.Start(); err != nil {
		t.Fatalf("master2.Start failed: %v", err)
	}
	defer master2.Stop()

	// Wait for Slaves (and already-running C Runners) to reconnect automatically to master2
	waitForClusterIdleRunners(t, master2, map[string]int{"dmz-a": 1, "cloud-b": 1}, 8*time.Second)

	// 5. Multi-Tenant RBAC Auth File on MCP Gateway connected to master2 over ClusterCA mTLS gRPC
	const (
		tokAcmeViewer   = "e2e-acme-viewer-token"
		tokAcmeOperator = "e2e-acme-operator-token"
		tokGlobexOp     = "e2e-globex-operator-token"
	)
	digestHex := func(raw string) string {
		s := sha256.Sum256([]byte(raw))
		return hex.EncodeToString(s[:])
	}
	authPath := filepath.Join(tmpDir, "mcp-auth.json")
	authBytes, _ := json.Marshal(map[string]any{
		"principals": []map[string]any{
			{
				"id":                "acme-viewer",
				"role":              "viewer",
				"workspace_id":      wsAcme.ID,
				"allowed_scope_ids": []string{scopeAcme.ID},
				"allowed_zones":     []string{"dmz-a"},
				"token_sha256":      digestHex(tokAcmeViewer),
			},
			{
				"id":                "acme-operator",
				"role":              "operator",
				"workspace_id":      wsAcme.ID,
				"allowed_scope_ids": []string{scopeAcme.ID},
				"allowed_zones":     []string{"dmz-a"},
				"token_sha256":      digestHex(tokAcmeOperator),
			},
			{
				"id":                "globex-operator",
				"role":              "operator",
				"workspace_id":      wsGlobex.ID,
				"allowed_scope_ids": []string{scopeGlobex.ID},
				"allowed_zones":     []string{"cloud-b"},
				"token_sha256":      digestHex(tokGlobexOp),
			},
		},
	})
	if err := os.WriteFile(authPath, authBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	projectRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve projectRoot failed: %v", err)
	}
	mcpSrv := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot:    projectRoot,
		Logger:         log.New(io.Discard, "", 0),
		MasterGRPCAddr: masterAddr,
		ClusterTLS:     mcpTLS,
	})
	defer mcpSrv.Close()

	ht := mcp.NewHTTPTransport(mcpSrv, mcp.HTTPTransportOptions{
		AuthFile: authPath,
		Logger:   log.New(io.Discard, "", 0),
	})
	defer ht.Close()
	mcpHTTP := httptest.NewServer(ht)
	defer mcpHTTP.Close()
	mcpURL := mcpHTTP.URL + "/mcp"
	httpClient := &http.Client{Timeout: 15 * time.Second}

	// 5a. Viewer sees ONLY dmz-a slave + real C-runner local_ips, and cannot execute probes
	_, stRPC := callMCPHTTP(t, httpClient, mcpURL, tokAcmeViewer, "", 1, "tools/call", map[string]any{
		"name":      "rico_cluster_status",
		"arguments": map[string]any{},
	})
	stMap := decodeToolResultJSON(t, stRPC)
	if int(stMap["total_slaves"].(float64)) != 1 {
		t.Fatalf("expected Acme viewer to see exactly 1 filtered slave (dmz-a), got: %v", stMap)
	}
	slavesSlice := stMap["slaves"].([]any)
	dmzSlave := slavesSlice[0].(map[string]any)
	if dmzSlave["zone"] != "dmz-a" {
		t.Fatalf("expected visible slave zone dmz-a, got %v", dmzSlave["zone"])
	}
	dmzRunner := dmzSlave["runners"].([]any)[0].(map[string]any)
	if localIPs, ok := dmzRunner["local_ips"].([]any); !ok || len(localIPs) == 0 {
		t.Fatalf("expected real C runner to report local_ips in FRAME_SESSION_ESTABLISHED, got %v", dmzRunner)
	}

	code, _, deniedRPC := callMCPHTTPRaw(t, httpClient, mcpURL, tokAcmeViewer, "", 2, "tools/call", map[string]any{
		"name":      "rico_execute_probe",
		"arguments": map[string]any{"plugin_id": "T1082_sysinfo", "execution_mode": "remote"},
	})
	if code != http.StatusOK || deniedRPC.Error == nil || !strings.Contains(deniedRPC.Error.Message, "RBAC_DENIED") {
		t.Fatalf("expected viewer rico_execute_probe denied with RBAC_DENIED, got code=%d rpc=%+v", code, deniedRPC)
	}

	// 5b. Acme operator runs probe after Master restart (auto-pinned scopeAcme + wsAcme + dmz-a) against ALREADY running C runner
	_, execAcmeRPC := callMCPHTTP(t, httpClient, mcpURL, tokAcmeOperator, "", 3, "tools/call", map[string]any{
		"name": "rico_execute_probe",
		"arguments": map[string]any{
			"plugin_id":      "T1082_sysinfo",
			"target_host":    "127.0.0.1",
			"execution_mode": "remote",
		},
	})
	acmeRes := decodeToolResultJSON(t, execAcmeRPC)
	if acmeRes["status"] != "SUCCESS" || acmeRes["zone"] != "dmz-a" || acmeRes["attestation_verified"] != true {
		t.Fatalf("expected Acme probe execution across restarted Master using persistent Ed25519 key to succeed cleanly, got %v", acmeRes)
	}

	// 5c. Cross-tenant probe from Acme targeting Globex scope/zone fails closed at MCP & Master
	_, crossRPC := callMCPHTTP(t, httpClient, mcpURL, tokAcmeOperator, "", 4, "tools/call", map[string]any{
		"name": "rico_execute_probe",
		"arguments": map[string]any{
			"plugin_id":      "T1082_sysinfo",
			"scope_id":       scopeGlobex.ID,
			"zone":           "cloud-b",
			"execution_mode": "remote",
		},
	})
	if !crossRPC.Result.IsError || !strings.Contains(crossRPC.Result.Content[0].Text, "TENANT_ISOLATION_VIOLATION") {
		t.Fatalf("expected fail-closed TENANT_ISOLATION_VIOLATION for cross-tenant probe, got %+v", crossRPC)
	}

	// Also verify Master gRPC layer directly rejects cross-tenant WorkspaceId -> ScopeId mismatch
	_, grpcIsolationErr := master2.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:     scopeAcme.ID,
		WorkspaceId: wsGlobex.ID,
		PluginId:    "T1082_sysinfo",
		TargetHost:  "127.0.0.1",
		Zone:        "dmz-a",
	})
	if grpcIsolationErr == nil || !strings.Contains(grpcIsolationErr.Error(), "TENANT_ISOLATION_VIOLATION") {
		t.Fatalf("expected Master gRPC ExecuteRemoteTask to fail closed on tenant mismatch, got: %v", grpcIsolationErr)
	}

	// 5d. Globex operator succeeds in its own cloud-b zone
	_, execGlobexRPC := callMCPHTTP(t, httpClient, mcpURL, tokGlobexOp, "", 5, "tools/call", map[string]any{
		"name": "rico_execute_probe",
		"arguments": map[string]any{
			"plugin_id":      "T1082_sysinfo",
			"target_host":    "127.0.0.1",
			"execution_mode": "remote",
		},
	})
	globexRes := decodeToolResultJSON(t, execGlobexRPC)
	if globexRes["status"] != "SUCCESS" || globexRes["zone"] != "cloud-b" || globexRes["attestation_verified"] != true {
		t.Fatalf("expected Globex operator cloud-b execution to succeed cleanly, got %v", globexRes)
	}
}

