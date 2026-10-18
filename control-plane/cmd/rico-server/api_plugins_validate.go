package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/rric00/control-plane/internal/manifest"
)

// ValidatePluginParametersRequest encapsulates input parameters to dry-run validate.
type ValidatePluginParametersRequest struct {
	Parameters map[string]interface{} `json:"parameters"`
	TargetIP   string                 `json:"target_ip,omitempty"`
}

// ValidatePluginParametersResponse models the validation output.
type ValidatePluginParametersResponse struct {
	Valid      bool                   `json:"valid"`
	PluginID   string                 `json:"plugin_id"`
	Parameters map[string]interface{} `json:"parameters,omitempty"`
	Violations []string               `json:"violations,omitempty"`
}

// HandleValidatePluginParameters handles POST /api/v1/plugins/{id}/validate.
func (api *PluginAPI) HandleValidatePluginParameters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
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

	var req ValidatePluginParametersRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "MALFORMED_JSON", fmt.Sprintf("failed to parse JSON body: %v", err))
		return
	}

	if req.Parameters == nil {
		req.Parameters = make(map[string]interface{})
	}

	// Validate against manifest parameter specifications
	if err := manifest.ValidateParameters(p.Manifest.Parameters, req.Parameters); err != nil {
		writeJSON(w, http.StatusBadRequest, ValidatePluginParametersResponse{
			Valid:      false,
			PluginID:   pluginID,
			Violations: []string{err.Error()},
		})
		return
	}

	writeJSON(w, http.StatusOK, ValidatePluginParametersResponse{
		Valid:      true,
		PluginID:   pluginID,
		Parameters: req.Parameters,
	})
}
