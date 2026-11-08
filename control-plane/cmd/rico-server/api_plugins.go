package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/statemachine"
)

// PluginSummaryResponse provides lightweight metadata for list queries.
type PluginSummaryResponse struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	Category         string `json:"category"`
	MitreTactic      string `json:"mitre_tactic"`
	MitreTechniqueID string `json:"mitre_technique_id"`
	ImpactLevel      string `json:"impact_level"`
	Reversibility    string `json:"reversibility"`
	RequiresNetwork  bool   `json:"requires_network"`
}

// ListPluginsResponse models the response for GET /api/v1/plugins.
type ListPluginsResponse struct {
	Total   int                     `json:"total"`
	Plugins []PluginSummaryResponse `json:"plugins"`
}

// PluginDetailResponse models the comprehensive specification for GET /api/v1/plugins/{id}.
type PluginDetailResponse struct {
	ID               string                              `json:"id"`
	Name             string                              `json:"name"`
	Version          string                              `json:"version"`
	Author           string                              `json:"author"`
	Description      string                              `json:"description"`
	Category         string                              `json:"category"`
	MitreAttack      manifest.MitreAttack                `json:"mitre_attack"`
	Requirements     manifest.Requirements               `json:"requirements"`
	SafetyContract   manifest.SafetyContract             `json:"safety_contract"`
	Parameters       map[string]manifest.ParameterSchema `json:"parameters,omitempty"`
	Cleanup          manifest.Cleanup                    `json:"cleanup"`
	EvidenceContract manifest.EvidenceContract           `json:"evidence_contract"`
	YamlPath         string                              `json:"yaml_path"`
	PyPath           string                              `json:"py_path"`
	Checksum         string                              `json:"checksum"`
}

// PluginAPI exposes REST endpoints for plugin discovery, inspection, parameters verification, and execution.
type PluginAPI struct {
	registry *pluginengine.PluginRegistry
	pipeline *orchestrator.PluginValidationPipeline
}

// NewPluginAPI creates a new PluginAPI.
func NewPluginAPI(registry *pluginengine.PluginRegistry, pipeline ...*orchestrator.PluginValidationPipeline) *PluginAPI {
	var p *orchestrator.PluginValidationPipeline
	if len(pipeline) > 0 {
		p = pipeline[0]
	}
	return &PluginAPI{
		registry: registry,
		pipeline: p,
	}
}

// SetPipeline attaches or updates the plugin validation execution pipeline.
func (api *PluginAPI) SetPipeline(pipeline *orchestrator.PluginValidationPipeline) {
	api.pipeline = pipeline
}

// RegisterRoutes mounts plugin API endpoints onto the HTTP router.
func (api *PluginAPI) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/plugins", api.HandleListPlugins)
	mux.HandleFunc("GET /api/v1/plugins/{id}", api.HandleGetPlugin)
	mux.HandleFunc("POST /api/v1/plugins/{id}/validate", api.HandleValidatePluginParameters)
	mux.HandleFunc("POST /api/v1/plugins/{id}/dispatch", api.HandleDispatchPlugin)
}

// HandleListPlugins handles GET /api/v1/plugins with optional query filters.
func (api *PluginAPI) HandleListPlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	categoryFilter := strings.TrimSpace(r.URL.Query().Get("category"))
	tacticFilter := strings.TrimSpace(r.URL.Query().Get("mitre_tactic"))
	impactFilter := strings.TrimSpace(r.URL.Query().Get("impact_level"))

	allPlugins := api.registry.List()
	summaries := make([]PluginSummaryResponse, 0, len(allPlugins))

	for _, p := range allPlugins {
		m := p.Manifest
		if categoryFilter != "" && !strings.EqualFold(m.Metadata.Category, categoryFilter) {
			continue
		}
		if tacticFilter != "" && !strings.Contains(strings.ToLower(m.MitreAttack.Tactic), strings.ToLower(tacticFilter)) {
			continue
		}
		if impactFilter != "" && !strings.EqualFold(m.SafetyContract.ImpactLevel, impactFilter) {
			continue
		}

		summaries = append(summaries, PluginSummaryResponse{
			ID:               m.Metadata.ID,
			Name:             m.Metadata.Name,
			Version:          m.Metadata.Version,
			Category:         m.Metadata.Category,
			MitreTactic:      m.MitreAttack.Tactic,
			MitreTechniqueID: m.MitreAttack.TechniqueID,
			ImpactLevel:      m.SafetyContract.ImpactLevel,
			Reversibility:    m.SafetyContract.Reversibility,
			RequiresNetwork:  m.SafetyContract.RequiresNetwork,
		})
	}

	writeJSON(w, http.StatusOK, ListPluginsResponse{
		Total:   len(summaries),
		Plugins: summaries,
	})
}

// HandleGetPlugin handles GET /api/v1/plugins/{id}: returns full manifest specifications.
func (api *PluginAPI) HandleGetPlugin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	pluginID := strings.TrimSpace(r.PathValue("id"))
	if pluginID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "plugin id is mandatory")
		return
	}

	p, exists := api.registry.Get(pluginID)
	if !exists {
		writeError(w, http.StatusNotFound, "PLUGIN_NOT_FOUND", fmt.Sprintf("plugin '%s' not found", pluginID))
		return
	}

	m := p.Manifest
	resp := PluginDetailResponse{
		ID:               m.Metadata.ID,
		Name:             m.Metadata.Name,
		Version:          m.Metadata.Version,
		Author:           m.Metadata.Author,
		Description:      m.Metadata.Description,
		Category:         m.Metadata.Category,
		MitreAttack:      m.MitreAttack,
		Requirements:     m.Requirements,
		SafetyContract:   m.SafetyContract,
		Parameters:       m.Parameters,
		Cleanup:          m.Cleanup,
		EvidenceContract: m.EvidenceContract,
		YamlPath:         p.YamlPath,
		PyPath:           p.PyPath,
		Checksum:         p.Checksum,
	}

	writeJSON(w, http.StatusOK, resp)
}

// DispatchPluginRequest models the request body for POST /api/v1/plugins/{id}/dispatch.
type DispatchPluginRequest struct {
	CampaignID     string                 `json:"campaign_id"`
	TargetID       string                 `json:"target_id"`
	ScopeID        string                 `json:"scope_id"`
	TargetIP       string                 `json:"target_ip"`
	Priority       jobqueue.Priority      `json:"priority"`
	Parameters     map[string]interface{} `json:"parameters,omitempty"`
	TimeoutSeconds int64                  `json:"timeout_seconds,omitempty"`
}

// DispatchPluginResponse models the result returned upon successful packaging and admission.
type DispatchPluginResponse struct {
	RunID            string              `json:"run_id"`
	PluginID         string              `json:"plugin_id"`
	CurrentState     statemachine.State  `json:"current_state"`
	BundleSHA256     string              `json:"bundle_sha256"`
	SignedScopeToken *ScopeTokenResponse `json:"signed_scope_token,omitempty"`
	CreatedAt        time.Time           `json:"created_at"`
}

// HandleDispatchPlugin handles POST /api/v1/plugins/{id}/dispatch:
// Bundles the requested plugin and validated parameters into RAM, issues an Ed25519 scope token
// cryptographically binding the bundle hash, and queues the execution job.
func (api *PluginAPI) HandleDispatchPlugin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	pluginID := strings.TrimSpace(r.PathValue("id"))
	if pluginID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "plugin id is mandatory")
		return
	}

	if api.pipeline == nil {
		writeError(w, http.StatusServiceUnavailable, "PIPELINE_UNAVAILABLE", "Plugin validation pipeline is not configured on this server")
		return
	}

	if _, exists := api.registry.Get(pluginID); !exists {
		writeError(w, http.StatusNotFound, "PLUGIN_NOT_FOUND", fmt.Sprintf("plugin '%s' not found in registry", pluginID))
		return
	}

	var req DispatchPluginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "MALFORMED_JSON", fmt.Sprintf("failed to parse JSON body: %v", err))
		return
	}

	if strings.TrimSpace(req.CampaignID) == "" ||
		strings.TrimSpace(req.TargetID) == "" ||
		strings.TrimSpace(req.ScopeID) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "campaign_id, target_id, and scope_id are mandatory")
		return
	}

	parsedIP := net.ParseIP(strings.TrimSpace(req.TargetIP))
	if parsedIP == nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("invalid target_ip '%s'", req.TargetIP))
		return
	}

	timeout := time.Duration(req.TimeoutSeconds) * time.Second

	pipeReq := orchestrator.PluginValidationRequest{
		CampaignID: req.CampaignID,
		TargetID:   req.TargetID,
		ScopeID:    req.ScopeID,
		TargetIP:   req.TargetIP,
		PluginID:   pluginID,
		Priority:   req.Priority,
		Parameters: req.Parameters,
		Timeout:    timeout,
	}

	res, err := api.pipeline.PrepareAndDispatch(r.Context(), pipeReq)
	if err != nil {
		if strings.Contains(err.Error(), "SCOPE_VIOLATION") {
			writeError(w, http.StatusForbidden, "SCOPE_VIOLATION", err.Error())
			return
		}
		if strings.Contains(err.Error(), "parameter validation failed") {
			writeError(w, http.StatusBadRequest, "INVALID_PARAMETERS", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("failed dispatching plugin: %v", err))
		return
	}

	var tokenResp *ScopeTokenResponse
	if res.SignedScopeToken != nil {
		tokenResp = &ScopeTokenResponse{
			SignatureHex: hex.EncodeToString(res.SignedScopeToken.Signature[:]),
			RawJSON:      string(res.SignedScopeToken.RawJSON),
		}
	}

	writeJSON(w, http.StatusCreated, DispatchPluginResponse{
		RunID:            res.RunID,
		PluginID:         pluginID,
		CurrentState:     res.CurrentState,
		BundleSHA256:     res.BundleSHA256,
		SignedScopeToken: tokenResp,
		CreatedAt:        res.CreatedAt,
	})
}
