package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type mockAPIScopeRepo struct {
	scopes map[string]*store.Scope
}

func (m *mockAPIScopeRepo) Create(ctx context.Context, s *store.Scope) (*store.Scope, error) {
	m.scopes[s.ID] = s
	return s, nil
}

func (m *mockAPIScopeRepo) GetByID(ctx context.Context, id string) (*store.Scope, error) {
	s, ok := m.scopes[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return s, nil
}

func (m *mockAPIScopeRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]store.Scope, error) {
	return nil, nil
}

func (m *mockAPIScopeRepo) List(ctx context.Context) ([]store.Scope, error) {
	var res []store.Scope
	for _, sc := range m.scopes {
		res = append(res, *sc)
	}
	return res, nil
}

func (m *mockAPIScopeRepo) UpdateSigningPubkey(ctx context.Context, id string, signingPubkey string) error {
	sc, ok := m.scopes[id]
	if !ok {
		return store.ErrNotFound
	}
	sc.SigningPubkey = signingPubkey
	return nil
}

func (m *mockAPIScopeRepo) Delete(ctx context.Context, id string) error {
	delete(m.scopes, id)
	return nil
}

type mockAPIRunRepo struct {
	mu     sync.Mutex
	runs   map[string]*store.ValidationRun
	states map[string]statemachine.State
	seq    int
}

func newMockAPIRunRepo() *mockAPIRunRepo {
	return &mockAPIRunRepo{
		runs:   make(map[string]*store.ValidationRun),
		states: make(map[string]statemachine.State),
	}
}

func (m *mockAPIRunRepo) Create(ctx context.Context, run *store.ValidationRun) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	id := fmt.Sprintf("run-%04d", m.seq)
	cp := *run
	cp.ID = id
	cp.CreatedAt = time.Now()
	m.runs[id] = &cp
	m.states[id] = run.CurrentState
	return &cp, nil
}

func (m *mockAPIRunRepo) GetByID(ctx context.Context, id string) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return r, nil
}

func (m *mockAPIRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[id]
	if !ok {
		return "", store.ErrNotFound
	}
	return st, nil
}

func (m *mockAPIRunRepo) GetByCampaignID(ctx context.Context, campaignID string) ([]store.ValidationRun, error) {
	return nil, nil
}

func (m *mockAPIRunRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	curr, ok := m.states[id]
	if !ok {
		return store.ErrNotFound
	}
	if curr != expectedState {
		return fmt.Errorf("state conflict: expected %s, got %s", expectedState, curr)
	}
	m.states[id] = newState
	if r, exists := m.runs[id]; exists {
		r.CurrentState = newState
	}
	return nil
}

func (m *mockAPIRunRepo) SetStarted(ctx context.Context, id string, startedAt time.Time) error {
	return nil
}

func (m *mockAPIRunRepo) SetError(ctx context.Context, id string, errorMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, exists := m.runs[id]; exists {
		r.ErrorMessage = &errorMsg
	}
	return nil
}

func (m *mockAPIRunRepo) SetCleanupVerified(ctx context.Context, id string, verified bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, exists := m.runs[id]; exists {
		r.CleanupVerified = verified
	}
	return nil
}

func (m *mockAPIRunRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, exists := m.runs[id]; exists {
		r.FinishedAt = &finishedAt
		r.DurationMs = durationMs
	}
	return nil
}

func (m *mockAPIRunRepo) Delete(ctx context.Context, id string) error {
	delete(m.runs, id)
	return nil
}

type mockAPIEvidenceRepo struct {
	mu        sync.Mutex
	artifacts map[string]*store.EvidenceArtifact
	byRunID   map[string][]*store.EvidenceArtifact
	seq       int
}

func newMockAPIEvidenceRepo() *mockAPIEvidenceRepo {
	return &mockAPIEvidenceRepo{
		artifacts: make(map[string]*store.EvidenceArtifact),
		byRunID:   make(map[string][]*store.EvidenceArtifact),
	}
}

func (m *mockAPIEvidenceRepo) Create(ctx context.Context, artifact *store.EvidenceArtifact) (*store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	cp := *artifact
	cp.ID = fmt.Sprintf("art-%04d", m.seq)
	if cp.CapturedAt.IsZero() {
		cp.CapturedAt = time.Now()
	}
	m.artifacts[cp.ID] = &cp
	m.byRunID[cp.RunID] = append(m.byRunID[cp.RunID], &cp)
	return &cp, nil
}

func (m *mockAPIEvidenceRepo) GetByID(ctx context.Context, id string) (*store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return a, nil
}

func (m *mockAPIEvidenceRepo) GetByRunID(ctx context.Context, runID string) ([]store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.byRunID[runID]
	res := make([]store.EvidenceArtifact, len(list))
	for i, a := range list {
		res[i] = *a
	}
	return res, nil
}

func (m *mockAPIEvidenceRepo) GetBySHA256(ctx context.Context, digest string) ([]store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var res []store.EvidenceArtifact
	for _, a := range m.artifacts {
		if a.SHA256Digest == digest {
			res = append(res, *a)
		}
	}
	return res, nil
}

func (m *mockAPIEvidenceRepo) CountByRunID(ctx context.Context, runID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.byRunID[runID])), nil
}

func (m *mockAPIEvidenceRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.artifacts, id)
	return nil
}

func (m *mockAPIEvidenceRepo) ListRecent(ctx context.Context, limit int) ([]store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	var res []store.EvidenceArtifact
	for _, a := range m.artifacts {
		res = append(res, *a)
		if len(res) >= limit {
			break
		}
	}
	return res, nil
}

func setupTestAPI(t *testing.T) (*ValidationAPI, *mockAPIRunRepo, *mockAPIEvidenceRepo, *http.ServeMux) {
	t.Helper()
	scopeRepo := &mockAPIScopeRepo{scopes: make(map[string]*store.Scope)}
	scopeRepo.scopes["scope-1"] = &store.Scope{
		ID:           "scope-1",
		AllowedCIDRs: []string{"192.168.10.0/24"},
	}

	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	signer, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed generating signer: %v", err)
	}

	queue := jobqueue.NewPriorityJobQueue(100)
	runRepo := newMockAPIRunRepo()
	evidenceRepo := newMockAPIEvidenceRepo()

	_, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed generating master key: %v", err)
	}
	disp, _ := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		MasterPrivKey: priv,
	})

	orch, err := orchestrator.NewOrchestrator(orchestrator.OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     queue,
		RunRepo:      runRepo,
		Dispatcher:   disp,
	})
	if err != nil {
		t.Fatalf("failed initializing orchestrator: %v", err)
	}

	api := NewValidationAPI(orch, runRepo, evidenceRepo)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	return api, runRepo, evidenceRepo, mux
}

func TestValidationAPI_CreateValidation_Success(t *testing.T) {
	_, _, _, mux := setupTestAPI(t)

	reqBody := CreateValidationRequest{
		CampaignID:     "camp-01",
		TargetID:       "target-01",
		ScopeID:        "scope-1",
		TargetIP:       "192.168.10.55",
		PluginID:       "mitre-t1082",
		Priority:       jobqueue.PriorityHigh,
		Payload:        "echo 'api test'",
		TimeoutSeconds: 15,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/validations", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected HTTP 201 Created, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var resp CreateValidationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed decoding response JSON: %v", err)
	}

	if resp.RunID == "" {
		t.Fatal("expected non-empty run_id")
	}
	if resp.CurrentState != statemachine.StateQueued {
		t.Fatalf("expected STATE_QUEUED, got %s", resp.CurrentState)
	}
	if resp.SignedScopeToken == nil || resp.SignedScopeToken.SignatureHex == "" {
		t.Fatal("expected non-empty signed scope token in response")
	}
}

func TestValidationAPI_CreateValidation_ScopeViolation(t *testing.T) {
	_, _, _, mux := setupTestAPI(t)

	reqBody := CreateValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-01",
		ScopeID:    "scope-1",
		TargetIP:   "10.0.0.1", // Out of scope (only 192.168.10.0/24 allowed)
		PluginID:   "mitre-t1082",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/validations", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 Forbidden on scope violation, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var errResp APIErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &errResp)
	if errResp.Error != "SCOPE_VIOLATION" {
		t.Fatalf("expected error code SCOPE_VIOLATION, got %s", errResp.Error)
	}
}

func TestValidationAPI_CreateValidation_InvalidInput(t *testing.T) {
	_, _, _, mux := setupTestAPI(t)

	// Missing mandatory fields
	reqBody := CreateValidationRequest{
		CampaignID: "camp-01",
		TargetIP:   "invalid-ip",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/validations", bytes.NewReader(bodyBytes))
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 Bad Request, got %d", rec.Code)
	}
}

func TestValidationAPI_GetValidation_Found(t *testing.T) {
	_, runRepo, _, mux := setupTestAPI(t)

	runRepo.runs["run-test-123"] = &store.ValidationRun{
		ID:           "run-test-123",
		CampaignID:   "camp-01",
		TargetID:     "target-01",
		PluginID:     "mitre-t1082",
		CurrentState: statemachine.StateRunning,
		CreatedAt:    time.Now().Add(-time.Minute),
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/validations/run-test-123", nil)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var resp ValidationStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed decoding status response: %v", err)
	}

	if resp.ID != "run-test-123" {
		t.Fatalf("expected run ID 'run-test-123', got %s", resp.ID)
	}
	if resp.CurrentState != statemachine.StateRunning {
		t.Fatalf("expected STATE_RUNNING, got %s", resp.CurrentState)
	}
}

func TestValidationAPI_GetValidation_NotFound(t *testing.T) {
	_, _, _, mux := setupTestAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/validations/non-existent-id", nil)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 Not Found, got %d", rec.Code)
	}
}

func TestValidationAPI_AbortValidation_Success(t *testing.T) {
	api, runRepo, _, mux := setupTestAPI(t)

	// Create and schedule run
	res, err := api.orch.StartValidation(context.Background(), orchestrator.StartValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-01",
		ScopeID:    "scope-1",
		TargetIP:   "192.168.10.55",
		PluginID:   "mitre-t1082",
		Priority:   jobqueue.PriorityNormal,
	})
	if err != nil {
		t.Fatalf("StartValidation failed: %v", err)
	}

	abortBody := AbortValidationRequest{
		Reason: "security operator killswitch trigger",
	}
	bodyBytes, _ := json.Marshal(abortBody)

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/validations/%s/abort", res.RunID), bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var resp AbortValidationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed decoding abort response: %v", err)
	}
	if resp.Status != "ABORTED" {
		t.Fatalf("expected status ABORTED, got %s", resp.Status)
	}

	// Verify DB state is STATE_ABORTED
	if runRepo.states[res.RunID] != statemachine.StateAborted {
		t.Fatalf("expected DB state to be STATE_ABORTED, got %s", runRepo.states[res.RunID])
	}
}

func TestValidationAPI_AbortValidation_NotFound(t *testing.T) {
	_, _, _, mux := setupTestAPI(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/validations/non-existent-id/abort", nil)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 Not Found, got %d", rec.Code)
	}
}

func TestValidationAPI_GetEvidence_Success(t *testing.T) {
	_, _, evRepo, mux := setupTestAPI(t)

	runID := "run-evidence-01"
	digest := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	_, err := evRepo.Create(context.Background(), &store.EvidenceArtifact{
		RunID:        runID,
		ArtifactType: "stdout",
		RawOutput:    "SYSTEM_EVIDENCE_OUTPUT",
		SHA256Digest: digest,
		CapturedAt:   time.Now(),
	})
	if err != nil {
		t.Fatalf("failed creating evidence in mock repo: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/evidence/%s", runID), nil)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var resp EvidenceDownloadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed decoding evidence response: %v", err)
	}

	if resp.RunID != runID {
		t.Fatalf("expected run ID '%s', got '%s'", runID, resp.RunID)
	}
	if resp.TotalArtifacts != 1 {
		t.Fatalf("expected 1 artifact, got %d", resp.TotalArtifacts)
	}
	if resp.Artifacts[0].RawOutput != "SYSTEM_EVIDENCE_OUTPUT" {
		t.Fatalf("expected artifact raw output, got '%s'", resp.Artifacts[0].RawOutput)
	}
}

func TestValidationAPI_GetEvidence_NotFound(t *testing.T) {
	_, _, _, mux := setupTestAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/evidence/non-existent-run", nil)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 Not Found, got %d", rec.Code)
	}
}
