package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/store"
)

func TestDetectionAPI_CorrelateAndGet(t *testing.T) {
	repos := store.NewMemoryRepositories()
	engine := detection.NewEngine()
	engine.RegisterProvider(detection.NewSimulatedProvider())

	api := NewDetectionAPI(engine, repos.Detections)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// 1. POST /api/v1/validations/{id}/correlate
	body, _ := json.Marshal(CorrelateRequest{
		TargetIP:    "10.0.0.1",
		TechniqueID: "T1003.001",
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/validations/00000000-0000-0000-0000-000000000001/correlate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", w.Code, w.Body.String())
	}

	var summary detection.CorrelationSummary
	if err := json.NewDecoder(w.Body).Decode(&summary); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if summary.Verdict != detection.VerdictBlocked {
		t.Errorf("expected VerdictBlocked, got: %s", summary.Verdict)
	}

	// 2. GET /api/v1/validations/{id}/detections
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/validations/00000000-0000-0000-0000-000000000001/detections", nil)
	wGet := httptest.NewRecorder()
	mux.ServeHTTP(wGet, reqGet)

	if wGet.Code != http.StatusOK {
		t.Fatalf("expected status 200 for GET, got %d: %s", wGet.Code, wGet.Body.String())
	}

	var getResp struct {
		RunID   string                  `json:"run_id"`
		Total   int                     `json:"total"`
		Records []store.DetectionRecord `json:"records"`
	}
	if err := json.NewDecoder(wGet.Body).Decode(&getResp); err != nil {
		t.Fatalf("failed decoding GET response: %v", err)
	}

	if getResp.Total != 1 {
		t.Errorf("expected 1 stored record, got %d", getResp.Total)
	}
	if getResp.Records[0].Verdict != "BLOCKED" {
		t.Errorf("expected BLOCKED record in storage, got %s", getResp.Records[0].Verdict)
	}
}
