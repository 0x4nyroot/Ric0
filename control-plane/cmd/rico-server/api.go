package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

// CreateValidationRequest models incoming JSON body for initiating a validation run.
type CreateValidationRequest struct {
	CampaignID     string            `json:"campaign_id"`
	TargetID       string            `json:"target_id"`
	ScopeID        string            `json:"scope_id"`
	TargetIP       string            `json:"target_ip"`
	PluginID       string            `json:"plugin_id"`
	Priority       jobqueue.Priority `json:"priority"`
	Payload        string            `json:"payload"`
	TimeoutSeconds int64             `json:"timeout_seconds"`
}

// CreateValidationResponse models JSON response returned after successful admission and staging.
type CreateValidationResponse struct {
	RunID            string              `json:"run_id"`
	CurrentState     statemachine.State  `json:"current_state"`
	SignedScopeToken *ScopeTokenResponse `json:"signed_scope_token,omitempty"`
	CreatedAt        time.Time           `json:"created_at"`
}

// ScopeTokenResponse serializes cryptographic Ed25519 scope tokens for HTTP clients.
type ScopeTokenResponse struct {
	SignatureHex string `json:"signature_hex"`
	RawJSON      string `json:"raw_json"`
}

// ValidationStatusResponse models JSON payload returned by validation status query.
type ValidationStatusResponse struct {
	ID              string             `json:"id"`
	CampaignID      string             `json:"campaign_id"`
	TargetID        string             `json:"target_id"`
	PluginID        string             `json:"plugin_id"`
	CurrentState    statemachine.State `json:"current_state"`
	DurationMs      int                `json:"duration_ms"`
	CleanupVerified bool               `json:"cleanup_verified"`
	ErrorMessage    *string            `json:"error_message,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	FinishedAt      *time.Time         `json:"finished_at,omitempty"`
}

// APIErrorResponse standardizes structured error payloads.
type APIErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, errCode, message string) {
	writeJSON(w, status, APIErrorResponse{
		Error:   errCode,
		Message: message,
	})
}

// AbortValidationRequest encapsulates the optional reason for aborting a validation run.
type AbortValidationRequest struct {
	Reason string `json:"reason"`
}

// AbortValidationResponse confirms successful abort signaling.
type AbortValidationResponse struct {
	RunID  string `json:"run_id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// EvidenceDownloadResponse models the collection of evidence artifacts captured during a run.
type EvidenceDownloadResponse struct {
	RunID          string                   `json:"run_id"`
	TotalArtifacts int                      `json:"total_artifacts"`
	Artifacts      []store.EvidenceArtifact `json:"artifacts"`
}

// ValidationAPI exposes REST endpoints for validation scheduling and querying.
type ValidationAPI struct {
	orch         *orchestrator.Orchestrator
	runRepo      store.ValidationRunRepository
	evidenceRepo store.EvidenceArtifactRepository
	pipeline     *orchestrator.PluginValidationPipeline
}

// NewValidationAPI instantiates a new ValidationAPI.
func NewValidationAPI(orch *orchestrator.Orchestrator, runRepo store.ValidationRunRepository, evidenceRepo store.EvidenceArtifactRepository, pipeline ...*orchestrator.PluginValidationPipeline) *ValidationAPI {
	var p *orchestrator.PluginValidationPipeline
	if len(pipeline) > 0 {
		p = pipeline[0]
	}
	return &ValidationAPI{
		orch:         orch,
		runRepo:      runRepo,
		evidenceRepo: evidenceRepo,
		pipeline:     p,
	}
}

// SetPipeline sets or updates the plugin validation execution pipeline.
func (api *ValidationAPI) SetPipeline(pipeline *orchestrator.PluginValidationPipeline) {
	api.pipeline = pipeline
}

// RegisterRoutes mounts validation API endpoints onto the HTTP router.
func (api *ValidationAPI) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/validations", api.HandleCreateValidation)
	mux.HandleFunc("POST /api/v1/validations/{id}/abort", api.HandleAbortValidation)
	mux.HandleFunc("GET /api/v1/validations/{id}", api.HandleGetValidation)
	mux.HandleFunc("GET /api/v1/evidence/{run_id}", api.HandleGetEvidence)
}

// HandleCreateValidation handles POST /api/v1/validations:
// Decodes JSON input, evaluates scope fail-closed, generates signed token, and queues validation.
func (api *ValidationAPI) HandleCreateValidation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	var req CreateValidationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "MALFORMED_JSON", fmt.Sprintf("failed to parse JSON body: %v", err))
		return
	}

	// 1. Mandatory field validation
	if strings.TrimSpace(req.CampaignID) == "" ||
		strings.TrimSpace(req.TargetID) == "" ||
		strings.TrimSpace(req.ScopeID) == "" ||
		strings.TrimSpace(req.PluginID) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "campaign_id, target_id, scope_id, and plugin_id are mandatory")
		return
	}

	parsedIP := net.ParseIP(strings.TrimSpace(req.TargetIP))
	if parsedIP == nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("invalid target_ip '%s'", req.TargetIP))
		return
	}

	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	// 2. Delegate to PluginValidationPipeline if payload is empty and pipeline is configured
	if len(req.Payload) == 0 && api.pipeline != nil {
		pipeReq := orchestrator.PluginValidationRequest{
			CampaignID: req.CampaignID,
			TargetID:   req.TargetID,
			ScopeID:    req.ScopeID,
			TargetIP:   req.TargetIP,
			PluginID:   req.PluginID,
			Priority:   req.Priority,
			Parameters: nil,
			Timeout:    timeout,
		}
		pipeRes, err := api.pipeline.PrepareAndDispatch(r.Context(), pipeReq)
		if err != nil {
			if strings.Contains(err.Error(), "SCOPE_VIOLATION") {
				writeError(w, http.StatusForbidden, "SCOPE_VIOLATION", err.Error())
				return
			}
			if errors.Is(err, orchestrator.ErrInvalidRequest) {
				writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("failed starting validation: %v", err))
			return
		}

		var tokenResp *ScopeTokenResponse
		if pipeRes.SignedScopeToken != nil {
			tokenResp = &ScopeTokenResponse{
				SignatureHex: hex.EncodeToString(pipeRes.SignedScopeToken.Signature[:]),
				RawJSON:      string(pipeRes.SignedScopeToken.RawJSON),
			}
		}

		writeJSON(w, http.StatusCreated, CreateValidationResponse{
			RunID:            pipeRes.RunID,
			CurrentState:     pipeRes.CurrentState,
			SignedScopeToken: tokenResp,
			CreatedAt:        pipeRes.CreatedAt,
		})
		return
	}

	// 3. Delegate to Orchestrator Core with raw payload
	startReq := orchestrator.StartValidationRequest{
		CampaignID: req.CampaignID,
		TargetID:   req.TargetID,
		ScopeID:    req.ScopeID,
		TargetIP:   req.TargetIP,
		PluginID:   req.PluginID,
		Priority:   req.Priority,
		Payload:    []byte(req.Payload),
		Timeout:    timeout,
	}

	res, err := api.orch.StartValidation(r.Context(), startReq)
	if err != nil {
		if strings.Contains(err.Error(), "SCOPE_VIOLATION") {
			writeError(w, http.StatusForbidden, "SCOPE_VIOLATION", err.Error())
			return
		}
		if errors.Is(err, orchestrator.ErrInvalidRequest) {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("failed starting validation: %v", err))
		return
	}

	// 3. Format response
	var tokenResp *ScopeTokenResponse
	if res.SignedScopeToken != nil {
		tokenResp = &ScopeTokenResponse{
			SignatureHex: hex.EncodeToString(res.SignedScopeToken.Signature[:]),
			RawJSON:      string(res.SignedScopeToken.RawJSON),
		}
	}

	writeJSON(w, http.StatusCreated, CreateValidationResponse{
		RunID:            res.RunID,
		CurrentState:     res.CurrentState,
		SignedScopeToken: tokenResp,
		CreatedAt:        res.CreatedAt,
	})
}

// HandleGetValidation handles GET /api/v1/validations/{id}:
// Returns the current execution status and duration of the requested validation run.
func (api *ValidationAPI) HandleGetValidation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	runID := r.PathValue("id")
	if runID == "" {
		runID = strings.TrimPrefix(r.URL.Path, "/api/v1/validations/")
	}
	runID = strings.TrimSpace(runID)

	if runID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "run ID cannot be empty")
		return
	}

	run, err := api.runRepo.GetByID(r.Context(), runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("validation run '%s' not found", runID))
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("failed retrieving validation run: %v", err))
		return
	}

	resp := ValidationStatusResponse{
		ID:              run.ID,
		CampaignID:      run.CampaignID,
		TargetID:        run.TargetID,
		PluginID:        run.PluginID,
		CurrentState:    run.CurrentState,
		DurationMs:      run.DurationMs,
		CleanupVerified: run.CleanupVerified,
		ErrorMessage:    run.ErrorMessage,
		CreatedAt:       run.CreatedAt,
		FinishedAt:      run.FinishedAt,
	}

	writeJSON(w, http.StatusOK, resp)
}

// HandleAbortValidation handles POST /api/v1/validations/{id}/abort:
// Executes emergency killswitch, stopping the active job and transitioning FSM to terminal abort.
func (api *ValidationAPI) HandleAbortValidation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	runID := r.PathValue("id")
	if runID == "" {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/validations/")
		runID = strings.TrimSuffix(path, "/abort")
	}
	runID = strings.TrimSpace(runID)

	if runID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "run ID cannot be empty")
		return
	}

	var req AbortValidationRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if req.Reason == "" {
		req.Reason = "operator emergency abort"
	}

	if err := api.orch.AbortValidation(r.Context(), runID, req.Reason); err != nil {
		if errors.Is(err, orchestrator.ErrRunNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("validation run '%s' not found", runID))
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("failed aborting validation: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, AbortValidationResponse{
		RunID:  runID,
		Status: "ABORTED",
		Reason: req.Reason,
	})
}

// HandleGetEvidence handles GET /api/v1/evidence/{run_id}:
// Returns the forensic evidence artifacts and SHA-256 digests associated with a validation run.
func (api *ValidationAPI) HandleGetEvidence(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	runID := r.PathValue("run_id")
	if runID == "" {
		runID = strings.TrimPrefix(r.URL.Path, "/api/v1/evidence/")
	}
	runID = strings.TrimSpace(runID)

	if runID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "run ID cannot be empty")
		return
	}

	if api.evidenceRepo == nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "evidence repository not configured")
		return
	}

	artifacts, err := api.evidenceRepo.GetByRunID(r.Context(), runID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("failed querying evidence: %v", err))
		return
	}

	if len(artifacts) == 0 {
		writeError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("no evidence artifacts found for run '%s'", runID))
		return
	}

	writeJSON(w, http.StatusOK, EvidenceDownloadResponse{
		RunID:          runID,
		TotalArtifacts: len(artifacts),
		Artifacts:      artifacts,
	})
}
