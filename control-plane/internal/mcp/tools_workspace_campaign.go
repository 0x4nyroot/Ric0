package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func handleWorkspaceList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("workspace_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	wsRepo := repository.NewWorkspaceRepository(pool)
	items, err := wsRepo.List(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("workspace_list: %v", err)), nil
	}

	if p := PrincipalFromContext(ctx); p != nil && p.WorkspaceID != "" {
		filtered := make([]store.Workspace, 0, 1)
		for _, w := range items {
			if w.ID == p.WorkspaceID || w.Name == p.WorkspaceID {
				filtered = append(filtered, w)
			}
		}
		items = filtered
	}

	return jsonResult(map[string]any{
		"workspaces": items,
		"count":      len(items),
		"db_port":    cfg.Port,
	}), nil
}

func handleWorkspaceCreate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	name := strings.TrimSpace(strArg(args, "name"))
	clientOrg := strings.TrimSpace(strArg(args, "client_organization"))
	if name == "" || clientOrg == "" {
		return errorResult("workspace_create: name and client_organization are required"), nil
	}

	candidate := &store.Workspace{Name: name, ClientOrganization: clientOrg}
	if err := candidate.Validate(); err != nil {
		return errorResult(fmt.Sprintf("workspace_create: %v", err)), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("workspace_create: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	wsRepo := repository.NewWorkspaceRepository(pool)
	ws, err := wsRepo.Create(poolCtx, name, clientOrg)
	if err != nil {
		return errorResult(fmt.Sprintf("workspace_create: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"status":    "CREATED",
		"workspace": ws,
		"db_port":   cfg.Port,
	}), nil
}

func handleScopeList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	workspaceID := strings.TrimSpace(strArg(args, "workspace_id"))
	if p := PrincipalFromContext(ctx); p != nil {
		ws, err := p.ValidateWorkspace(workspaceID)
		if err != nil {
			return errorResult(err.Error()), nil
		}
		if ws != "" {
			workspaceID = ws
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("scope_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	scopeRepo := repository.NewScopeRepository(pool)
	var scopes []store.Scope
	if workspaceID != "" {
		if !store.IsValidUUID(workspaceID) {
			return errorResult("scope_list: workspace_id must be a valid UUID"), nil
		}
		scopes, err = scopeRepo.GetByWorkspaceID(poolCtx, workspaceID)
	} else {
		scopes, err = scopeRepo.List(poolCtx)
	}
	if err != nil {
		return errorResult(fmt.Sprintf("scope_list: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"scopes":  scopes,
		"count":   len(scopes),
		"db_port": cfg.Port,
	}), nil
}

func handleScopeRevocationsList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	limit := 50
	if rawLimit, ok := args["limit"].(float64); ok && int(rawLimit) > 0 {
		limit = int(rawLimit)
		if limit > 500 {
			limit = 500
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("scope_revocations_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	revRepo := repository.NewScopeRevocationRepository(pool)
	items, err := revRepo.ListRecentRevocations(poolCtx, limit)
	if err != nil {
		return errorResult(fmt.Sprintf("scope_revocations_list: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"revocations": items,
		"count":       len(items),
		"db_port":     cfg.Port,
	}), nil
}

func handleCampaignList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	workspaceID := strings.TrimSpace(strArg(args, "workspace_id"))
	statusFilter := strings.ToUpper(strings.TrimSpace(strArg(args, "status")))
	if p := PrincipalFromContext(ctx); p != nil {
		ws, err := p.ValidateWorkspace(workspaceID)
		if err != nil {
			return errorResult(err.Error()), nil
		}
		if ws != "" {
			workspaceID = ws
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	campRepo := repository.NewCampaignRepository(pool)
	var campaigns []store.Campaign
	if workspaceID != "" {
		if !store.IsValidUUID(workspaceID) {
			return errorResult("campaign_list: workspace_id must be a valid UUID"), nil
		}
		campaigns, err = campRepo.GetByWorkspaceID(poolCtx, workspaceID)
		if err != nil {
			return errorResult(fmt.Sprintf("campaign_list: %v", err)), nil
		}
	} else {
		wsRepo := repository.NewWorkspaceRepository(pool)
		workspaces, wErr := wsRepo.List(poolCtx)
		if wErr != nil {
			return errorResult(fmt.Sprintf("campaign_list: %v", wErr)), nil
		}
		for _, ws := range workspaces {
			cs, cErr := campRepo.GetByWorkspaceID(poolCtx, ws.ID)
			if cErr != nil {
				return errorResult(fmt.Sprintf("campaign_list: %v", cErr)), nil
			}
			campaigns = append(campaigns, cs...)
		}
	}

	if statusFilter != "" {
		filtered := make([]store.Campaign, 0, len(campaigns))
		for _, c := range campaigns {
			if strings.EqualFold(string(c.Status), statusFilter) {
				filtered = append(filtered, c)
			}
		}
		campaigns = filtered
	}

	return jsonResult(map[string]any{
		"campaigns": campaigns,
		"count":     len(campaigns),
		"db_port":   cfg.Port,
	}), nil
}

func handleCampaignGet(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	campaignID := strings.TrimSpace(strArg(args, "campaign_id"))
	if !store.IsValidUUID(campaignID) {
		return errorResult("campaign_get: valid UUID campaign_id is required"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_get: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	campRepo := repository.NewCampaignRepository(pool)
	camp, err := campRepo.GetByID(poolCtx, campaignID)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_get: %v", err)), nil
	}

	if p := PrincipalFromContext(ctx); p != nil {
		if _, wsErr := p.ValidateWorkspace(camp.WorkspaceID); wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
	}

	runRepo := repository.NewValidationRunRepository(pool)
	runs, err := runRepo.GetByCampaignID(poolCtx, campaignID)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_get: failed loading runs: %v", err)), nil
	}

	stateCounts := make(map[string]int)
	cleanupVerified := 0
	for _, r := range runs {
		stateCounts[string(r.CurrentState)]++
		if r.CleanupVerified {
			cleanupVerified++
		}
	}

	return jsonResult(map[string]any{
		"campaign":              camp,
		"runs":                  runs,
		"run_count":             len(runs),
		"state_counts":          stateCounts,
		"cleanup_verified_runs": cleanupVerified,
		"db_port":               cfg.Port,
	}), nil
}

func handleRunList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	campaignID := strings.TrimSpace(strArg(args, "campaign_id"))
	if !store.IsValidUUID(campaignID) {
		return errorResult("run_list: valid UUID campaign_id is required"), nil
	}
	stateFilter := strings.ToUpper(strings.TrimSpace(strArg(args, "state")))
	pluginFilter := strings.TrimSpace(strArg(args, "plugin_id"))
	limit := 100
	if rawLimit, ok := args["limit"].(float64); ok && int(rawLimit) > 0 {
		limit = int(rawLimit)
		if limit > 500 {
			limit = 500
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("run_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	runRepo := repository.NewValidationRunRepository(pool)
	runs, err := runRepo.GetByCampaignID(poolCtx, campaignID)
	if err != nil {
		return errorResult(fmt.Sprintf("run_list: %v", err)), nil
	}

	filtered := make([]store.ValidationRun, 0, len(runs))
	for _, r := range runs {
		if stateFilter != "" && !strings.EqualFold(string(r.CurrentState), stateFilter) {
			continue
		}
		if pluginFilter != "" && !strings.EqualFold(r.PluginID, pluginFilter) {
			continue
		}
		filtered = append(filtered, r)
		if len(filtered) >= limit {
			break
		}
	}

	return jsonResult(map[string]any{
		"campaign_id": campaignID,
		"runs":        filtered,
		"count":       len(filtered),
		"db_port":     cfg.Port,
	}), nil
}
