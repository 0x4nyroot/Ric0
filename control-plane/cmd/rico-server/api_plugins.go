package main

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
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

// PluginAPI exposes REST endpoints for plugin discovery, inspection, and parameters verification.
type PluginAPI struct {
	registry *pluginengine.PluginRegistry
}

// NewPluginAPI creates a new PluginAPI.
func NewPluginAPI(registry *pluginengine.PluginRegistry) *PluginAPI {
	return &PluginAPI{
		registry: registry,
	}
}

// RegisterRoutes mounts plugin API endpoints onto the HTTP router.
func (api *PluginAPI) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/plugins", api.HandleListPlugins)
	mux.HandleFunc("GET /api/v1/plugins/{id}", api.HandleGetPlugin)
	mux.HandleFunc("POST /api/v1/plugins/{id}/validate", api.HandleValidatePluginParameters)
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
