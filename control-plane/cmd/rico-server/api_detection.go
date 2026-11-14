package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/store"
)

// CorrelateRequest models optional JSON body when triggering correlation.
type CorrelateRequest struct {
	TargetIP        string `json:"target_ip"`
	TargetHost      string `json:"target_host"`
	TechniqueID     string `json:"technique_id"`
	ToleranceWindow string `json:"tolerance_window"`
}

// DetectionAPI exposes closed-loop EDR/SIEM telemetry correlation endpoints.
type DetectionAPI struct {
	engine *detection.Engine
	repo   store.DetectionRepository
}

// NewDetectionAPI initializes a new DetectionAPI.
// When engine is nil, it loads providers from environment variables without silently synthesizing fake providers.
func NewDetectionAPI(engine *detection.Engine, repo store.DetectionRepository) *DetectionAPI {
	if engine == nil {
		engine, _ = detection.NewEngineFromEnv()
	}
	return &DetectionAPI{
		engine: engine,
		repo:   repo,
	}
}

// RegisterRoutes registers detection endpoints onto the HTTP router.
func (api *DetectionAPI) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/validations/{id}/correlate", api.HandleCorrelate)
	mux.HandleFunc("GET /api/v1/validations/{id}/detections", api.HandleGetDetections)
}

// HandleCorrelate triggers an asynchronous or synchronous correlation query against configured EDR/SIEMs.
func (api *DetectionAPI) HandleCorrelate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	runID := r.PathValue("id")
	if runID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "run id is required")
		return
	}

	var req CorrelateRequest
	if r.Body != nil && r.ContentLength > 0 {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	tolerance := 2 * time.Minute
	if req.ToleranceWindow != "" {
		if d, err := time.ParseDuration(req.ToleranceWindow); err == nil {
			tolerance = d
		}
	}

	tech := req.TechniqueID
	if tech == "" {
		tech = "T1082"
	}

	now := time.Now()
	query := detection.DetectionQuery{
		RunID:           runID,
		TargetIP:        req.TargetIP,
		TargetHost:      req.TargetHost,
		TechniqueID:     tech,
		StartTime:       now.Add(-10 * time.Second),
		EndTime:         now,
		ToleranceWindow: tolerance,
	}

	summary, err := api.engine.Correlate(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CORRELATION_FAILED", fmt.Sprintf("failed correlating detections: %v", err))
		return
	}

	// Persist to database if repository is configured
	if api.repo != nil {
		var storeRecs []store.DetectionRecord
		for _, rec := range summary.Records {
			rawJSON, _ := json.Marshal(rec.RawTelemetry)
			storeRecs = append(storeRecs, store.DetectionRecord{
				ID:           rec.ID,
				RunID:        rec.RunID,
				Source:       string(rec.Source),
				AlertID:      rec.AlertID,
				AlertTitle:   rec.AlertTitle,
				Severity:     rec.Severity,
				Verdict:      string(rec.Verdict),
				DetectedAt:   rec.DetectedAt,
				LatencyMs:    rec.LatencyMs,
				RawTelemetry: rawJSON,
				MatchedRule:  rec.MatchedRule,
				CreatedAt:    rec.CreatedAt,
			})
		}

		_ = api.repo.CreateBatch(r.Context(), storeRecs)
		_ = api.repo.UpdateRunDetectionVerdict(r.Context(), runID, string(summary.Verdict), summary.DossierHash, summary.CorrelatedAt)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(summary)
}

// HandleGetDetections fetches recorded EDR/SIEM telemetry for a given run ID.
func (api *DetectionAPI) HandleGetDetections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	runID := r.PathValue("id")
	if runID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "run id is required")
		return
	}

	if api.repo == nil {
		writeError(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "detection storage repository not configured")
		return
	}

	records, err := api.repo.GetByRunID(r.Context(), runID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "QUERY_FAILED", fmt.Sprintf("failed fetching detections: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"run_id":  runID,
		"total":   len(records),
		"records": records,
	})
}
