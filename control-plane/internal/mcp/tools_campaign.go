package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/webprobe"
)

func handleCampaignCreate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	name, _ := args["name"].(string)
	target, _ := args["target"].(string)
	tactics, _ := args["tactics"].(string)
	operatorID, _ := args["operator_id"].(string)
	if operatorID == "" {
		operatorID = "operator-mcp"
	}

	if strings.TrimSpace(name) == "" || strings.TrimSpace(target) == "" {
		return errorResult("campaign_create: name and target are required"), nil
	}

	campaignID := uuid.New().String()
	const defaultWorkspaceID = "00000000-0000-0000-0000-000000000001"
	workspaceID := defaultWorkspaceID
	if p := PrincipalFromContext(ctx); p != nil {
		validatedWS, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
		if wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if validatedWS != "" {
			workspaceID = validatedWS
		}
	} else if reqWS := strArg(args, "workspace_id"); reqWS != "" {
		workspaceID = reqWS
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if cfg.Port != 5099 && cfg.Port != 0 {
		return errorResult(fmt.Sprintf("campaign_create: policy violation: %v", err)), nil
	}

	dbPersisted := false
	var dbErr string
	if err != nil {
		dbErr = err.Error()
	} else {
		now := time.Now().UTC()
		created, cErr := repository.NewCampaignRepository(pool).Create(poolCtx, &store.Campaign{
			WorkspaceID:  workspaceID,
			Name:         name,
			MitreProfile: tactics,
			Status:       store.CampaignStatusActive,
			StartedAt:    &now,
		})
		if cErr == nil && created != nil {
			campaignID = created.ID
			dbPersisted = true
		} else if cErr != nil {
			dbErr = cErr.Error()
		}
	}

	tacticList := []string{}
	if strings.TrimSpace(tactics) != "" {
		for _, t := range strings.Split(tactics, ",") {
			if trimmed := strings.TrimSpace(t); trimmed != "" {
				tacticList = append(tacticList, trimmed)
			}
		}
	}

	plan := map[string]any{
		"campaign_id":  campaignID,
		"name":         name,
		"target":       target,
		"tactics":      tacticList,
		"operator_id":  operatorID,
		"status":       "ACTIVE",
		"db_persisted": dbPersisted,
		"db_port":      cfg.Port,
		"steps": []map[string]any{
			{"step": 1, "tactic": "discovery", "action": "pre_check", "status": "PENDING"},
			{"step": 2, "tactic": "execution", "action": "execute", "status": "PENDING"},
			{"step": 3, "tactic": "cleanup", "action": "verify_zero_residue", "status": "PENDING"},
		},
		"created_at": time.Now().UTC().Format(time.RFC3339),
	}
	if dbErr != "" {
		plan["db_error"] = dbErr
	}

	return jsonResult(plan), nil
}

func acceptsCampaignFieldBinding(pid string) bool {
	low := strings.ToLower(pid)
	for _, tok := range []string{
		"sqli", "nosql", "ssti", "ssrf", "xss", "xxe", "orm",
		"blind", "mass_assignment", "race", "cmd_inject", "command_inject",
		"path_traversal", "ldap", "xpath", "deserial",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func firstFlatFieldName(candidates []string) string {
	for _, f := range candidates {
		if f != "" && !strings.Contains(f, ".") && !strings.Contains(f, "[") && !hasHTTPControlOrSpace(f) {
			return f
		}
	}
	return ""
}

func endpointSupportsReadMethod(ep discoveredEndpoint) bool {
	if len(ep.Methods) == 0 {
		return true
	}
	for _, m := range ep.Methods {
		switch strings.ToUpper(strings.TrimSpace(m)) {
		case "GET", "HEAD", "OPTIONS":
			return true
		}
	}
	return false
}

func isGetOnlyCampaignProbe(pid string) bool {
	low := strings.ToLower(pid)
	for _, tok := range []string{
		"cache_poison", "sec_header_", "ratelimit_x_real_ip",
		"clickjacking", "cors_preflight", "cors_private_network",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func parseClampedMillisArg(raw any, maxMs int) int {
	if raw == nil {
		return 0
	}
	var ms int
	switch v := raw.(type) {
	case float64:
		ms = int(v)
	case int:
		ms = v
	case int64:
		ms = int(v)
	default:
		return 0
	}
	if ms < 0 {
		return 0
	}
	if ms > maxMs {
		return maxMs
	}
	return ms
}

func isProbeResultRateLimited(probeRes map[string]any) bool {
	tel, ok := probeRes["telemetry"].(map[string]any)
	if !ok || tel == nil {
		return false
	}
	if v, ok := tel["verdict"].(string); ok && strings.EqualFold(v, "RATE_LIMITED_429") {
		return true
	}
	switch s := tel["http_status"].(type) {
	case int:
		return s == 429
	case int64:
		return s == 429
	case float64:
		return int(s) == 429
	}
	return false
}

// buildCampaignProbeOverrides computes per-probe route and OpenAPI schema parameter overrides
// shared by both local C runner campaigns and Master/Slave sharded cluster campaigns.
func buildCampaignProbeOverrides(
	baseParams map[string]any,
	pid string,
	targetPath string,
	discoveredByPath map[string]discoveredEndpoint,
) map[string]string {
	if targetPath == "" {
		return nil
	}
	overrides := map[string]string{
		"target_path": targetPath,
	}
	ep, ok := discoveredByPath[targetPath]
	if !ok {
		return overrides
	}
	if _, hasM := baseParams["http_method"]; !hasM && ep.PreferredMethod != "" {
		overrides["http_method"] = ep.PreferredMethod
	}
	if !acceptsCampaignFieldBinding(pid) {
		return overrides
	}
	_, hasJF := baseParams["json_field"]
	_, hasPN := baseParams["param_name"]
	_, hasBT := baseParams["body_template"]
	if hasJF || hasPN || hasBT {
		return overrides
	}

	lowCT := strings.ToLower(ep.ContentType)
	switch {
	case strings.HasPrefix(lowCT, "multipart/"):
		// Avoid emitting a boundary-less multipart Content-Type into raw JSON/form C probes;
		// bind the first required non-file text field when available.
		boundField := ""
		for _, mf := range ep.MultipartFields {
			if !mf.IsFile && mf.Required {
				boundField = mf.Name
				break
			}
		}
		if boundField == "" {
			for _, mf := range ep.MultipartFields {
				if !mf.IsFile {
					boundField = mf.Name
					break
				}
			}
		}
		if boundField != "" {
			overrides["param_name"] = boundField
		}
	case ep.BodyTemplate != "" &&
		strings.Contains(ep.BodyTemplate, "{{PAYLOAD}}") &&
		len(ep.BodyTemplate) <= webprobe.MaxSynthesizedTemplateBytes &&
		!hasCRLFOrCtrl(ep.BodyTemplate) &&
		(strings.Contains(lowCT, "json") || ep.HasNestedBody || len(ep.PolymorphicVariants) > 0 || len(ep.RequiredBodyFields) > 1):
		overrides["body_template"] = ep.BodyTemplate
		if ep.ContentType != "" {
			overrides["content_type"] = ep.ContentType
		} else {
			overrides["content_type"] = "application/json"
		}
	case strings.Contains(lowCT, "form-urlencoded") && len(ep.BodyFields) > 0:
		field := ep.BodyFields[0]
		if len(ep.RequiredBodyFields) > 0 {
			field = ep.RequiredBodyFields[0]
		}
		overrides["param_name"] = field
		overrides["content_type"] = ep.ContentType
	case len(ep.BodyFields) > 0:
		field := firstFlatFieldName(ep.RequiredBodyFields)
		if field == "" {
			field = firstFlatFieldName(ep.BodyFields)
		}
		if field != "" {
			overrides["json_field"] = field
			if ep.ContentType != "" {
				overrides["content_type"] = ep.ContentType
			}
		}
	case len(ep.QueryParams) > 0:
		overrides["param_name"] = ep.QueryParams[0]
	}
	return overrides
}

func resolveAutoDiscoverArgsForCampaign(args map[string]any, targetHost string) map[string]any {
	discArgs := make(map[string]any, len(args)+3)
	for k, v := range args {
		discArgs[k] = v
	}
	if strArg(discArgs, "target_host") == "" {
		targets := parseCampaignClusterTargets(args, targetHost)
		if len(targets) > 0 {
			if targets[0].GetTargetHost() != "" {
				discArgs["target_host"] = targets[0].GetTargetHost()
			}
			if strArg(discArgs, "zone") == "" && targets[0].GetZone() != "" {
				discArgs["zone"] = targets[0].GetZone()
			}
			if strArg(discArgs, "slave_id") == "" && targets[0].GetSlaveId() != "" {
				discArgs["slave_id"] = targets[0].GetSlaveId()
			}
		}
	}
	return discArgs
}

func resolveCampaignPlugins(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok {
		return nil, nil
	}
	plugins := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := it.(string)
		if !ok {
			return nil, errors.New("plugins items must be strings")
		}
		cleanID, err := validateProbeID(s)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, cleanID)
	}
	return plugins, nil
}

func selectNativeProbesForTactics(tacticsCSV string, limit int) []string {
	tactics := make([]string, 0)
	for _, part := range strings.Split(tacticsCSV, ",") {
		if trimmed := strings.ToLower(strings.TrimSpace(part)); trimmed != "" {
			tactics = append(tactics, trimmed)
		}
	}
	cat := manifest.GetUnifiedCatalog()
	selected := make([]string, 0)
	for _, catalogKey := range sortedCatalogKeys(cat, true) {
		if !manifest.IsNativeCProbe(catalogKey) {
			continue
		}
		entry := cat[catalogKey]
		if len(tactics) == 0 {
			selected = append(selected, catalogKey)
		} else {
			matched := false
			for _, t := range tactics {
				if matchesCatalogTactic(entry, t) ||
					strings.Contains(strings.ToLower(entry.Category), t) {
					matched = true
					break
				}
			}
			if matched {
				selected = append(selected, catalogKey)
			}
		}
		if limit > 0 && len(selected) >= limit {
			break
		}
	}
	return selected
}

func handleCampaignRun(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("campaign_run: %v", modeErr)), nil
	}
	if p := PrincipalFromContext(ctx); p != nil {
		if _, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id")); wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
		if sid := strArg(args, "scope_id"); sid != "" {
			if _, sErr := p.ValidateScope(sid); sErr != nil {
				return errorResult(sErr.Error()), nil
			}
		}
	}

	campaignID, _ := args["campaign_id"].(string)
	if strings.TrimSpace(campaignID) == "" {
		return errorResult("campaign_run: campaign_id is required"), nil
	}

	targetHost, _ := args["target_host"].(string)
	if strings.TrimSpace(targetHost) == "" {
		targetHost = "127.0.0.1"
	}
	tokenStr, _ := args["scope_token"].(string)
	if !useCluster || tokenStr != "" {
		if err := verifyScopeAuthorization(ctx, s, targetHost, tokenStr); err != nil {
			return errorResult(err.Error()), nil
		}
	}

	pluginIDs, err := resolveCampaignPlugins(args["plugins"])
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_run: %v", err)), nil
	}

	paramsJSON, mergedParams, err := mergeProbeRuntimeParams(args, targetHost)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_run: %v", err)), nil
	}
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 30)
	probeLimit := parseTimeoutArg(args["limit"], 10)
	if probeLimit > 300 {
		probeLimit = 300
	}
	probeDelayMs := parseClampedMillisArg(args["probe_delay_ms"], 10000)
	backoff429Ms := parseClampedMillisArg(args["backoff_on_429_ms"], 15000)

	autoDiscover, _ := args["auto_discover"].(bool)
	explicitPaths, pathErr := parseStringArrayArg(args["target_paths"])
	if pathErr != nil {
		return errorResult(fmt.Sprintf("campaign_run: target_paths: %v", pathErr)), nil
	}
	for _, p := range explicitPaths {
		if hasHTTPControlOrSpace(p) {
			return errorResult(fmt.Sprintf("campaign_run: invalid control or whitespace in target_path %q", p)), nil
		}
	}

	var discovered []discoveredEndpoint
	var discoverySummary map[string]any
	if autoDiscover {
		discArgs := resolveAutoDiscoverArgsForCampaign(args, targetHost)
		dOpts, dOptErr := parseDiscoveryOptions(discArgs)
		if dOptErr != nil {
			return errorResult(fmt.Sprintf("campaign_run: %v", dOptErr)), nil
		}
		var dErr error
		if useCluster {
			discoverySummary, discovered, dErr = s.discoverEndpointsViaCluster(ctx, dOpts, discArgs)
		} else {
			discoverySummary, discovered, dErr = discoverTargetEndpoints(ctx, dOpts)
		}
		if dErr != nil {
			return errorResult(fmt.Sprintf("campaign_run: auto_discover failed: %v", dErr)), nil
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, cfg, dbErr := s.getDBPool(poolCtx)
	if dbErr != nil && !errors.Is(dbErr, context.DeadlineExceeded) && strings.Contains(dbErr.Error(), "engineering policy violation") {
		return errorResult(fmt.Sprintf("campaign_run: %v", dbErr)), nil
	}

	type campaignExecItem struct {
		pluginID   string
		targetPath string
	}
	execItems := make([]campaignExecItem, 0)

	if len(pluginIDs) == 0 {
		if len(discovered) > 0 {
			for _, ep := range discovered {
				readOK := endpointSupportsReadMethod(ep)
				addedForEp := 0
				for _, rec := range ep.RecommendedProbes {
					if !readOK && isGetOnlyCampaignProbe(rec) {
						continue
					}
					execItems = append(execItems, campaignExecItem{pluginID: rec, targetPath: ep.Path})
					addedForEp++
					if len(execItems) >= probeLimit {
						break
					}
				}
				if addedForEp == 0 && !readOK && len(execItems) < probeLimit {
					for _, fallback := range []string{
						"plugin-appsec-367-http_keepalive_cl0_connection_desync",
						"plugin-appsec-355-api_mass_assignment_nested_owner",
						"plugin-appsec-261-sqli_unicode_escape_json_waf_bypass",
					} {
						execItems = append(execItems, campaignExecItem{pluginID: fallback, targetPath: ep.Path})
						if len(execItems) >= probeLimit {
							break
						}
					}
				}
				if len(execItems) >= probeLimit {
					break
				}
			}
			for _, item := range execItems {
				pluginIDs = append(pluginIDs, item.pluginID)
			}
		} else if len(explicitPaths) > 0 {
			for _, p := range explicitPaths {
				_, recs := classifyAndRecommendProbes(p)
				for _, rec := range recs {
					execItems = append(execItems, campaignExecItem{pluginID: rec, targetPath: p})
					if len(execItems) >= probeLimit {
						break
					}
				}
				if len(execItems) >= probeLimit {
					break
				}
			}
			for _, item := range execItems {
				pluginIDs = append(pluginIDs, item.pluginID)
			}
		} else if autoDiscover {
			_, recs := classifyAndRecommendProbes("/")
			for _, rec := range recs {
				execItems = append(execItems, campaignExecItem{pluginID: rec, targetPath: "/"})
				pluginIDs = append(pluginIDs, rec)
				if len(execItems) >= probeLimit {
					break
				}
			}
		} else {
			if dbErr != nil {
				return errorResult(fmt.Sprintf("campaign_run: cannot resolve probes when DB is unavailable (%v) and no 'plugins' list was provided", dbErr)), nil
			}
			if !store.IsValidUUID(campaignID) {
				return errorResult("campaign_run: campaign_id must be a valid UUID when resolving from DB"), nil
			}
			camp, campErr := repository.NewCampaignRepository(pool).GetByID(poolCtx, campaignID)
			if campErr != nil {
				return errorResult(fmt.Sprintf("campaign_run: failed loading campaign '%s': %v", campaignID, campErr)), nil
			}
			if p := PrincipalFromContext(ctx); p != nil && p.WorkspaceID != "" && camp.WorkspaceID != p.WorkspaceID {
				return errorResult(fmt.Sprintf("campaign_run: TENANT_ISOLATION_VIOLATION: campaign %q belongs to workspace %q, not %q", campaignID, camp.WorkspaceID, p.WorkspaceID)), nil
			}
			pluginIDs = selectNativeProbesForTactics(camp.MitreProfile, probeLimit)
			if len(pluginIDs) == 0 {
				return errorResult(fmt.Sprintf("campaign_run: no native C probes matched campaign profile '%s'", camp.MitreProfile)), nil
			}
		}
	}

	if len(execItems) == 0 {
		routePool := explicitPaths
		if len(routePool) == 0 && len(discovered) > 0 {
			for _, ep := range discovered {
				routePool = append(routePool, ep.Path)
			}
		}
		_, hasExplicitPath := mergedParams["target_path"]
		for idx, pid := range pluginIDs {
			tp := ""
			if !hasExplicitPath && len(routePool) > 0 {
				tp = routePool[idx%len(routePool)]
			}
			execItems = append(execItems, campaignExecItem{pluginID: pid, targetPath: tp})
		}
	}

	discoveredByPath := make(map[string]discoveredEndpoint, len(discovered))
	for _, ep := range discovered {
		discoveredByPath[ep.Path] = ep
	}

	if useCluster {
		itemOverrides := make([]map[string]string, len(execItems))
		for idx, item := range execItems {
			itemOverrides[idx] = buildCampaignProbeOverrides(mergedParams, item.pluginID, item.targetPath, discoveredByPath)
		}
		clusterRes, cErr := s.runCampaignViaCluster(ctx, campaignID, pluginIDs, targetHost, args, mergedParams, itemOverrides, timeoutSec)
		if cErr != nil {
			return errorResult(cErr.Error()), nil
		}
		if discoverySummary != nil {
			clusterRes["discovery"] = discoverySummary
		}
		return jsonResult(clusterRes), nil
	}

	results := make([]map[string]any, 0, len(execItems))
	succeeded := 0
	failed := 0
	rateLimitedCount := 0
	allClean := true
	anyResidue := false

	for idx, item := range execItems {
		if idx > 0 && probeDelayMs > 0 {
			select {
			case <-ctx.Done():
				return errorResult("campaign_run: context canceled during probe_delay_ms pacing"), nil
			case <-time.After(time.Duration(probeDelayMs) * time.Millisecond):
			}
		}
		pid := item.pluginID
		runParamsJSON := paramsJSON
		if overrides := buildCampaignProbeOverrides(mergedParams, pid, item.targetPath, discoveredByPath); len(overrides) > 0 {
			perProbeMap := make(map[string]any, len(mergedParams)+len(overrides))
			for k, v := range mergedParams {
				perProbeMap[k] = v
			}
			for k, v := range overrides {
				perProbeMap[k] = v
			}
			if pb, mErr := marshalJSONNoEscapeHTML(perProbeMap); mErr == nil {
				runParamsJSON = pb
			}
		}
		persistArgs := map[string]any{"campaign_id": campaignID}
		if runParamsJSON != "" {
			persistArgs["parameters"] = runParamsJSON
		}
		probeRes, execErr := runNativeProbe(ctx, s, pid, targetHost, runParamsJSON, timeoutSec, persistArgs)
		if execErr != nil {
			failed++
			allClean = false
			results = append(results, map[string]any{
				"plugin_id": pid,
				"status":    "ERROR",
				"error":     execErr.Error(),
			})
			continue
		}

		status, _ := probeRes["status"].(string)
		cleanupOK, _ := probeRes["cleanup_success"].(bool)
		residue, _ := probeRes["system_residue_detected"].(bool)
		if strings.EqualFold(status, "SUCCESS") {
			succeeded++
		} else {
			failed++
		}
		if !cleanupOK {
			allClean = false
		}
		if residue {
			anyResidue = true
		}

		entry := map[string]any{
			"plugin_id":               pid,
			"run_id":                  probeRes["run_id"],
			"status":                  status,
			"duration_ms":             probeRes["duration_ms"],
			"cleanup_success":         cleanupOK,
			"system_residue_detected": residue,
		}
		if tel, ok := probeRes["telemetry"]; ok && tel != nil {
			entry["telemetry"] = tel
		}
		results = append(results, entry)

		if isProbeResultRateLimited(probeRes) {
			rateLimitedCount++
			if backoff429Ms > 0 && idx+1 < len(execItems) {
				select {
				case <-ctx.Done():
					return errorResult("campaign_run: context canceled during backoff_on_429_ms"), nil
				case <-time.After(time.Duration(backoff429Ms) * time.Millisecond):
				}
			}
		}
	}

	campaignStatus := "COMPLETED"
	if failed > 0 && succeeded == 0 {
		campaignStatus = "FAILED"
	} else if failed > 0 {
		campaignStatus = "COMPLETED_WITH_FAILURES"
	}

	dbUpdated := false
	var dbRunsCount int64
	if dbErr == nil && store.IsValidUUID(campaignID) {
		dbCampStatus := store.CampaignStatusCompleted
		if campaignStatus == "FAILED" {
			dbCampStatus = store.CampaignStatusAborted
		}
		if _, err := pool.Exec(poolCtx, `UPDATE campaigns SET status = $1, finished_at = NOW() WHERE id = $2`, string(dbCampStatus), campaignID); err == nil {
			_ = pool.QueryRow(poolCtx, `SELECT count(*) FROM validation_runs WHERE campaign_id = $1`, campaignID).Scan(&dbRunsCount)
			dbUpdated = true
		}
	}

	res := map[string]any{
		"campaign_id":             campaignID,
		"target_host":             targetHost,
		"status":                  campaignStatus,
		"executed_probes":         len(results),
		"succeeded":               succeeded,
		"failed":                  failed,
		"rate_limited_count":      rateLimitedCount,
		"runs_in_campaign":        dbRunsCount,
		"cleanup_success":         allClean && !anyResidue,
		"system_residue_detected": anyResidue,
		"results":                 results,
		"db_updated":              dbUpdated,
		"db_port":                 cfg.Port,
		"completed_at":            time.Now().UTC().Format(time.RFC3339),
	}
	if len(mergedParams) > 0 {
		redacted := make(map[string]any, len(mergedParams))
		for k, v := range mergedParams {
			if strings.HasPrefix(k, "auth_token") || strings.HasPrefix(k, "auth_header") || strings.HasPrefix(k, "cookie") {
				redacted[k] = "***REDACTED***"
			} else {
				redacted[k] = v
			}
		}
		res["parameters"] = redacted
	}
	if discoverySummary != nil {
		res["discovery"] = discoverySummary
	}

	return jsonResult(res), nil
}
