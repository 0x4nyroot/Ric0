package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type loadTestScopeRepo struct {
	scopes map[string]*store.Scope
}

func (m *loadTestScopeRepo) Create(ctx context.Context, s *store.Scope) (*store.Scope, error) {
	m.scopes[s.ID] = s
	return s, nil
}
func (m *loadTestScopeRepo) GetByID(ctx context.Context, id string) (*store.Scope, error) {
	s, ok := m.scopes[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return s, nil
}
func (m *loadTestScopeRepo) GetByWorkspaceID(ctx context.Context, wid string) ([]store.Scope, error) {
	return nil, nil
}
func (m *loadTestScopeRepo) List(ctx context.Context) ([]store.Scope, error) {
	var res []store.Scope
	for _, sc := range m.scopes {
		res = append(res, *sc)
	}
	return res, nil
}
func (m *loadTestScopeRepo) UpdateSigningPubkey(ctx context.Context, id string, signingPubkey string) error {
	sc, ok := m.scopes[id]
	if !ok {
		return store.ErrNotFound
	}
	sc.SigningPubkey = signingPubkey
	return nil
}
func (m *loadTestScopeRepo) Delete(ctx context.Context, id string) error {
	delete(m.scopes, id)
	return nil
}

type loadTestRunRepo struct {
	mu     sync.Mutex
	runs   map[string]*store.ValidationRun
	states map[string]statemachine.State
	seq    int
}

func (m *loadTestRunRepo) Create(ctx context.Context, run *store.ValidationRun) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	id := fmt.Sprintf("bench-run-%05d", m.seq)
	cp := *run
	cp.ID = id
	cp.CreatedAt = time.Now()
	m.runs[id] = &cp
	m.states[id] = run.CurrentState
	return &cp, nil
}
func (m *loadTestRunRepo) GetByID(ctx context.Context, id string) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return r, nil
}
func (m *loadTestRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[id]
	if !ok {
		return "", store.ErrNotFound
	}
	return st, nil
}
func (m *loadTestRunRepo) GetByCampaignID(ctx context.Context, cid string) ([]store.ValidationRun, error) {
	return nil, nil
}
func (m *loadTestRunRepo) UpdateState(ctx context.Context, id string, exp, next statemachine.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[id] = next
	if r, ok := m.runs[id]; ok {
		r.CurrentState = next
	}
	return nil
}
func (m *loadTestRunRepo) SetCleanupVerified(ctx context.Context, id string, v bool) error { return nil }
func (m *loadTestRunRepo) SetError(ctx context.Context, id string, err string) error       { return nil }
func (m *loadTestRunRepo) SetFinished(ctx context.Context, id string, fin time.Time, d int) error {
	return nil
}
func (m *loadTestRunRepo) Delete(ctx context.Context, id string) error { return nil }

func setupBenchServer(t *testing.T) (*orchestrator.Orchestrator, *loadTestRunRepo, *http.ServeMux) {
	scopeRepo := &loadTestScopeRepo{
		scopes: map[string]*store.Scope{
			"scope-load-test": {
				ID:           "scope-load-test",
				WorkspaceID:  "ws-bench",
				AllowedCIDRs: []string{"10.0.0.0/8"},
			},
		},
	}
	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	signer, _ := scope.GenerateTokenSigner()
	q := jobqueue.NewPriorityJobQueue(2000)
	runRepo := &loadTestRunRepo{
		runs:   make(map[string]*store.ValidationRun),
		states: make(map[string]statemachine.State),
	}

	_, priv, _ := protocol.GenerateEd25519KeyPair()
	dispatcher, _ := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{MasterPrivKey: priv})

	orch, err := orchestrator.NewOrchestrator(orchestrator.OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     q,
		RunRepo:      runRepo,
		Dispatcher:   dispatcher,
	})
	if err != nil {
		t.Fatalf("failed initializing orchestrator: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/validations", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CampaignID string `json:"campaign_id"`
			TargetID   string `json:"target_id"`
			ScopeID    string `json:"scope_id"`
			TargetIP   string `json:"target_ip"`
			PluginID   string `json:"plugin_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := orch.StartValidation(r.Context(), orchestrator.StartValidationRequest{
			CampaignID: body.CampaignID,
			TargetID:   body.TargetID,
			ScopeID:    body.ScopeID,
			TargetIP:   body.TargetIP,
			PluginID:   body.PluginID,
			Priority:   jobqueue.PriorityNormal,
			Payload:    []byte(`{}`),
			Timeout:    5 * time.Second,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"run_id": res.RunID,
			"state":  res.CurrentState,
		})
	})

	mux.HandleFunc("GET /api/v1/validations/{id}", func(w http.ResponseWriter, r *http.Request) {
		runID := r.PathValue("id")
		run, err := runRepo.GetByID(r.Context(), runID)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(run)
	})

	return orch, runRepo, mux
}

// TestAPILoad_ValidationCreationBenchmarks measures P50, P95, P99 latencies for 500 validation creations.
// Strictly adheres to GEMINI.md Rule 2: Honest reporting without inflating throughput metrics.
func TestAPILoad_ValidationCreationBenchmarks(t *testing.T) {
	_, _, mux := setupBenchServer(t)
	server := httptest.NewServer(mux)
	defer server.Close()

	const numRequests = 500
	latencies := make([]time.Duration, numRequests)

	client := server.Client()

	startTotal := time.Now()
	for i := 0; i < numRequests; i++ {
		payload := fmt.Sprintf(`{
			"campaign_id": "camp-load-bench",
			"target_id": "target-%d",
			"scope_id": "scope-load-test",
			"target_ip": "10.0.%d.%d",
			"plugin_id": "plugin-mitre-t1082"
		}`, i, (i%10)+1, (i%50)+1)

		reqStart := time.Now()
		resp, err := client.Post(server.URL+"/api/v1/validations", "application/json", bytes.NewBufferString(payload))
		reqDuration := time.Since(reqStart)

		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d returned non-200: %d", i, resp.StatusCode)
		}
		resp.Body.Close()

		latencies[i] = reqDuration
	}
	totalElapsed := time.Since(startTotal)

	// Calculate mathematical percentiles
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })

	p50 := latencies[len(latencies)*50/100]
	p95 := latencies[len(latencies)*95/100]
	p99 := latencies[len(latencies)*99/100]

	var sum time.Duration
	for _, l := range latencies {
		sum += l
	}
	avg := sum / time.Duration(numRequests)
	opsPerSec := float64(numRequests) / totalElapsed.Seconds()

	t.Logf("=== API Load Benchmark Results (N=%d) ===", numRequests)
	t.Logf("  Total Duration : %v", totalElapsed)
	t.Logf("  Throughput     : %.2f requests/sec", opsPerSec)
	t.Logf("  Mean Latency   : %v", avg)
	t.Logf("  P50 Latency    : %v", p50)
	t.Logf("  P95 Latency    : %v", p95)
	t.Logf("  P99 Latency    : %v", p99)

	if p99 > 50*time.Millisecond {
		t.Errorf("P99 latency (%v) exceeded 50ms threshold", p99)
	}
}

// TestAPILoad_ConcurrentStatusQueries runs 1000 concurrent GET requests to evaluate read throughput.
func TestAPILoad_ConcurrentStatusQueries(t *testing.T) {
	_, runRepo, mux := setupBenchServer(t)
	server := httptest.NewServer(mux)
	defer server.Close()

	// Seed 50 runs in repo
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("seed-run-%04d", i)
		runRepo.runs[id] = &store.ValidationRun{
			ID:           id,
			CurrentState: statemachine.StateRunning,
			CreatedAt:    time.Now(),
		}
	}

	const totalQueries = 1000
	const concurrency = 25
	var wg sync.WaitGroup
	wg.Add(concurrency)

	var successCount atomic.Int64
	client := server.Client()

	start := time.Now()
	for c := 0; c < concurrency; c++ {
		workerID := c
		go func() {
			defer wg.Done()
			for i := 0; i < totalQueries/concurrency; i++ {
				runID := fmt.Sprintf("seed-run-%04d", (workerID+i)%50)
				resp, err := client.Get(fmt.Sprintf("%s/api/v1/validations/%s", server.URL, runID))
				if err == nil && resp.StatusCode == http.StatusOK {
					successCount.Add(1)
				}
				if resp != nil {
					resp.Body.Close()
				}
			}
		}()
	}

	wg.Wait()
	elapsed := time.Since(start)
	qps := float64(successCount.Load()) / elapsed.Seconds()

	t.Logf("=== Concurrent Status Queries (N=%d) ===", totalQueries)
	t.Logf("  Successful Requests: %d / %d", successCount.Load(), totalQueries)
	t.Logf("  Read Throughput    : %.2f QPS in %v", qps, elapsed)

	if successCount.Load() != int64(totalQueries) {
		t.Errorf("expected %d successful queries, got %d", totalQueries, successCount.Load())
	}
}
