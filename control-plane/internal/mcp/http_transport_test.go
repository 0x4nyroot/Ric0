package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/cluster"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

type stubClusterClient struct {
	mu               sync.Mutex
	lastRemoteTask   *ricov3.RemoteTaskRequest
	lastCampaignReq  *ricov3.RemoteCampaignRequest
	lastStatusFilter string
}

func (c *stubClusterClient) ConnectSlave(_ context.Context, _ ...grpc.CallOption) (ricov3.MasterClusterService_ConnectSlaveClient, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *stubClusterClient) ExecuteRemoteTask(_ context.Context, in *ricov3.RemoteTaskRequest, _ ...grpc.CallOption) (*ricov3.RemoteTaskResponse, error) {
	c.mu.Lock()
	c.lastRemoteTask = in
	c.mu.Unlock()
	return &ricov3.RemoteTaskResponse{
		RunId:               "run-cluster-123",
		TaskId:              "run-cluster-123",
		SlaveId:             "slave-dmz-a",
		Zone:                in.GetZone(),
		RunnerSessionId:     "sess-1",
		RunnerIp:            "127.0.0.1",
		State:               "STATE_COMPLETED",
		Success:             true,
		CleanupSuccessful:   true,
		ResidualZero:        true,
		AttestationVerified: true,
		Sha256Checksum:      strings.Repeat("a", 64),
		EvidenceJson:        []byte(`{"probe":"T1082_sysinfo","os":"linux"}`),
		LedgerBlockHash:     strings.Repeat("b", 64),
		DbPersisted:         true,
		DurationMs:          14,
	}, nil
}

func (c *stubClusterClient) RunRemoteCampaign(_ context.Context, in *ricov3.RemoteCampaignRequest, _ ...grpc.CallOption) (*ricov3.RemoteCampaignResponse, error) {
	c.mu.Lock()
	c.lastCampaignReq = in
	c.mu.Unlock()
	return &ricov3.RemoteCampaignResponse{
		CampaignId:    "camp-remote-99",
		Status:        "COMPLETED",
		TotalRuns:     int32(len(in.GetPluginIds()) * len(in.GetTargets())),
		CompletedRuns: int32(len(in.GetPluginIds()) * len(in.GetTargets())),
		SlaveDistribution: map[string]int32{
			"slave-dmz-a": int32(len(in.GetPluginIds())),
		},
		DurationMs: 25,
	}, nil
}

func (c *stubClusterClient) RevokeRemoteScope(_ context.Context, in *ricov3.RemoteRevokeRequest, _ ...grpc.CallOption) (*ricov3.RemoteRevokeResponse, error) {
	return &ricov3.RemoteRevokeResponse{TaskId: in.GetTaskId(), Persisted: true, SlavesNotified: 1, SessionsRevoked: 1}, nil
}

func (c *stubClusterClient) GetClusterStatus(_ context.Context, in *ricov3.ClusterStatusRequest, _ ...grpc.CallOption) (*ricov3.ClusterStatusResponse, error) {
	c.mu.Lock()
	c.lastStatusFilter = in.GetZone()
	c.mu.Unlock()
	return &ricov3.ClusterStatusResponse{
		MasterId:        "master-test",
		MandatoryDbPort: 5099,
		DbConnected:     true,
		TotalSlaves:     1,
		HealthySlaves:   1,
		TotalRunners:    1,
		Slaves: []*ricov3.SlaveStatus{
			{
				SlaveId: "slave-dmz-a",
				Zone:    "dmz-a",
				Healthy: true,
				Runners: []*ricov3.RunnerInfo{{SessionId: "sess-1", RunnerIp: "127.0.0.1"}},
			},
		},
	}, nil
}

func TestMCP_HTTPTransport_StreamableSessionsAndAuth(t *testing.T) {
	srv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srv.Close()

	ht := NewHTTPTransport(srv, HTTPTransportOptions{
		BearerToken: "secret-swarm-token",
	})
	defer ht.Close()

	ts := httptest.NewServer(ht)
	defer ts.Close()

	// 1. /healthz reports transport readiness
	hResp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hResp.StatusCode)
	}

	// 2. Unauthorized POST /mcp rejected 401
	unauthReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauthorized POST failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", unauthResp.StatusCode)
	}

	// 3. Authorized initialize assigns Mcp-Session-Id
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}`
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	initReq.Header.Set("Authorization", "Bearer secret-swarm-token")
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatalf("initialize POST failed: %v", err)
	}
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initialize, got %d", initResp.StatusCode)
	}
	sid := initResp.Header.Get(HeaderMCPSessionID)
	if sid == "" {
		t.Fatal("expected Mcp-Session-Id header on initialize response")
	}

	// 4. Concurrent Swarm tool calls over same Streamable HTTP endpoint
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_server_status","arguments":{"check_listener":false}}}`, idx+10)
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(payload))
			req.Header.Set("Authorization", "Bearer secret-swarm-token")
			req.Header.Set(HeaderMCPSessionID, sid)
			resp, rErr := http.DefaultClient.Do(req)
			if rErr != nil {
				errs <- rErr
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("agent %d status %d", idx, resp.StatusCode)
				return
			}
			var rpcResp Response
			if dErr := json.NewDecoder(resp.Body).Decode(&rpcResp); dErr != nil || rpcResp.Result == nil {
				errs <- fmt.Errorf("agent %d bad JSON-RPC response: %v", idx, dErr)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// 5. Notification returns 202 Accepted
	notifReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	notifReq.Header.Set("Authorization", "Bearer secret-swarm-token")
	notifReq.Header.Set(HeaderMCPSessionID, sid)
	notifResp, err := http.DefaultClient.Do(notifReq)
	if err != nil {
		t.Fatalf("notification POST failed: %v", err)
	}
	_ = notifResp.Body.Close()
	if notifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for notification, got %d", notifResp.StatusCode)
	}

	// 6. DELETE /mcp tears down session -> subsequent request returns 404
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	delReq.Header.Set("Authorization", "Bearer secret-swarm-token")
	delReq.Header.Set(HeaderMCPSessionID, sid)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /mcp failed: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on DELETE /mcp, got %d", delResp.StatusCode)
	}

	staleReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"ping"}`))
	staleReq.Header.Set("Authorization", "Bearer secret-swarm-token")
	staleReq.Header.Set(HeaderMCPSessionID, sid)
	staleResp, err := http.DefaultClient.Do(staleReq)
	if err != nil {
		t.Fatalf("stale POST failed: %v", err)
	}
	_ = staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted Mcp-Session-Id, got %d", staleResp.StatusCode)
	}
}

func TestMCP_HTTPTransport_LegacySSE(t *testing.T) {
	srv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer srv.Close()

	ht := NewHTTPTransport(srv, HTTPTransportOptions{})
	defer ht.Close()

	ts := httptest.NewServer(ht)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/mcp/sse", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /mcp/sse failed: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	scanner := bufio.NewScanner(sseResp.Body)
	var endpointPath string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: /mcp/message?") {
			endpointPath = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	if endpointPath == "" {
		t.Fatal("did not receive endpoint event on /mcp/sse")
	}

	postResp, err := http.Post(ts.URL+endpointPath, "application/json",
		bytes.NewBufferString(`{"jsonrpc":"2.0","id":"sse-1","method":"ping"}`))
	if err != nil {
		t.Fatalf("POST /mcp/message failed: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on /mcp/message, got %d", postResp.StatusCode)
	}

	var gotMessage string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: {") {
			gotMessage = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	if !strings.Contains(gotMessage, `"id":"sse-1"`) {
		t.Fatalf("expected ping response over SSE event: message, got %q", gotMessage)
	}
}

func TestMCP_ClusterRoutingAndFailClosedRemoteMode(t *testing.T) {
	// 1. Standalone server (no MasterGRPCAddr) MUST fail-closed on execution_mode=remote or zone!=empty
	localOnly := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer localOnly.Close()

	resRemoteFail, err := handleExecuteProbe(context.Background(), localOnly, map[string]any{
		"plugin_id":      "T1082_sysinfo",
		"execution_mode": "remote",
	})
	if err != nil || !resRemoteFail.IsError {
		t.Fatalf("expected fail-closed error when execution_mode=remote without Master, got err=%v res=%+v", err, resRemoteFail)
	}

	resZoneFail, err := handleExecuteProbe(context.Background(), localOnly, map[string]any{
		"plugin_id": "T1082_sysinfo",
		"zone":      "dmz-a",
	})
	if err != nil || !resZoneFail.IsError {
		t.Fatalf("expected fail-closed error when zone set without Master, got err=%v res=%+v", err, resZoneFail)
	}

	// 2. Cluster-backed server routes ExecuteProbe, CampaignRun, and ClusterStatus via Master gRPC client
	stub := &stubClusterClient{}
	clustered := NewServer(ServerOptions{
		ProjectRoot:   findProjectRoot(),
		ClusterClient: stub,
		ClusterTLS:    cluster.ClusterTLSConfig{},
	})
	defer clustered.Close()

	statusRes, err := handleClusterStatus(context.Background(), clustered, map[string]any{"zone": "dmz-a"})
	if err != nil || statusRes.IsError || !strings.Contains(statusRes.Content[0].Text, "slave-dmz-a") {
		t.Fatalf("unexpected handleClusterStatus output: err=%v res=%+v", err, statusRes)
	}

	execRes, err := handleExecuteProbe(context.Background(), clustered, map[string]any{
		"plugin_id":      "T1082_sysinfo",
		"target_host":    "127.0.0.1",
		"target_port":    float64(8080),
		"api_prefix":     "/api",
		"zone":           "dmz-a",
		"scope_id":       "scope-uuid-1",
		"execution_mode": "remote",
	})
	if err != nil || execRes.IsError {
		t.Fatalf("remote handleExecuteProbe failed: err=%v res=%+v", err, execRes)
	}
	if stub.lastRemoteTask == nil || stub.lastRemoteTask.GetZone() != "dmz-a" || stub.lastRemoteTask.GetParameters()["api_prefix"] != "/api" {
		t.Fatalf("expected routed RemoteTaskRequest with zone=dmz-a and api_prefix=/api, got %+v", stub.lastRemoteTask)
	}

	campRes, err := handleCampaignRun(context.Background(), clustered, map[string]any{
		"campaign_id":     "cluster-test",
		"scope_id":        "scope-uuid-1",
		"plugins":         []any{"T1082_sysinfo"},
		"execution_mode":  "remote",
		"max_concurrency": float64(4),
		"targets": []any{
			map[string]any{"target_host": "10.0.1.5", "zone": "dmz-a"},
			map[string]any{"target_host": "10.0.2.5", "zone": "cloud-b"},
		},
	})
	if err != nil || campRes.IsError {
		t.Fatalf("remote handleCampaignRun failed: err=%v res=%+v", err, campRes)
	}
	if stub.lastCampaignReq == nil || len(stub.lastCampaignReq.GetTargets()) != 2 || stub.lastCampaignReq.GetTargets()[1].GetZone() != "cloud-b" {
		t.Fatalf("expected 2 multi-zone targets passed to RunRemoteCampaign, got %+v", stub.lastCampaignReq)
	}
}
