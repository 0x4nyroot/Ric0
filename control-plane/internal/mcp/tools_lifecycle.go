package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/webprobe"
)

func handleScopeRevokeToken(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	taskID := strings.TrimSpace(strArg(args, "task_id"))
	if taskID == "" {
		return errorResult("scope_revoke_token: task_id is required"), nil
	}
	scopeID := strings.TrimSpace(strArg(args, "scope_id"))
	if scopeID == "" {
		scopeID = "scope-default"
	}
	reason := strings.TrimSpace(strArg(args, "reason"))
	if reason == "" {
		reason = "operator_revoked_via_mcp"
	}
	revokedBy := strings.TrimSpace(strArg(args, "revoked_by"))
	if revokedBy == "" {
		if p := PrincipalFromContext(ctx); p != nil {
			revokedBy = p.ID
		} else {
			revokedBy = "admin-mcp"
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("scope_revoke_token: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	revRepo := repository.NewScopeRevocationRepository(pool)
	var privKey []byte
	if s.tokenSigner != nil {
		privKey = s.tokenSigner.PrivateKey()
	}
	revSvc, svcErr := scope.NewRevocationService(revRepo, privKey, nil)
	if svcErr != nil {
		return errorResult(fmt.Sprintf("scope_revoke_token: %v", svcErr)), nil
	}

	rev, rErr := revSvc.RevokeTask(poolCtx, taskID, scopeID, reason, revokedBy)
	if rErr != nil {
		return errorResult(fmt.Sprintf("scope_revoke_token: %v", rErr)), nil
	}

	return jsonResult(map[string]any{
		"status":     "REVOKED",
		"task_id":    rev.TaskID,
		"scope_id":   rev.ScopeID,
		"reason":     rev.Reason,
		"revoked_by": rev.RevokedBy,
		"revoked_at": rev.RevokedAt.UTC().Format(time.RFC3339),
		"db_port":    cfg.Port,
	}), nil
}

func handleRunGet(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runID := strings.TrimSpace(strArg(args, "run_id"))
	campaignID := strings.TrimSpace(strArg(args, "campaign_id"))
	if !store.IsValidUUID(runID) && !store.IsValidUUID(campaignID) {
		return errorResult("run_get: valid UUID run_id or campaign_id is required"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("run_get: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	runRepo := repository.NewValidationRunRepository(pool)
	if runID == "" && store.IsValidUUID(campaignID) {
		runs, cErr := runRepo.GetByCampaignID(poolCtx, campaignID)
		if cErr != nil {
			return errorResult(fmt.Sprintf("run_get: campaign lookup failed for %q: %v", campaignID, cErr)), nil
		}
		summaries := make([]map[string]any, 0, len(runs))
		for _, r := range runs {
			summaries = append(summaries, map[string]any{
				"run_id":           r.ID,
				"plugin_id":        r.PluginID,
				"target_id":        r.TargetID,
				"state":            string(r.CurrentState),
				"duration_ms":      r.DurationMs,
				"cleanup_verified": r.CleanupVerified,
				"created_at":       r.CreatedAt.UTC().Format(time.RFC3339),
			})
		}
		return jsonResult(map[string]any{
			"campaign_id": campaignID,
			"count":       len(summaries),
			"runs":        summaries,
			"db_port":     cfg.Port,
		}), nil
	}

	run, err := runRepo.GetByID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("run_get: lookup failed for %q: %v", runID, err)), nil
	}

	artifacts, _ := repository.NewEvidenceArtifactRepository(pool).GetByRunID(poolCtx, runID)
	detections, _ := repository.NewDetectionRepository(pool).GetByRunID(poolCtx, runID)

	artSummaries := make([]map[string]any, 0, len(artifacts))
	for _, a := range artifacts {
		artSummaries = append(artSummaries, map[string]any{
			"id":              a.ID,
			"type":            a.ArtifactType,
			"sha256_digest":   a.SHA256Digest,
			"size_bytes":      a.SizeBytes,
			"storage_backend": a.StorageBackend,
			"object_key":      a.ObjectKey,
			"captured_at":     a.CapturedAt.UTC().Format(time.RFC3339),
		})
	}

	detSummaries := make([]map[string]any, 0, len(detections))
	detectionVerdict := "UNDETECTED"
	for _, d := range detections {
		v := strings.ToUpper(strings.TrimSpace(d.Verdict))
		if v == "BLOCKED" {
			detectionVerdict = "BLOCKED"
		} else if v == "DETECTED" && detectionVerdict != "BLOCKED" {
			detectionVerdict = "DETECTED"
		} else if v == "MISSED" && detectionVerdict == "UNDETECTED" {
			detectionVerdict = "MISSED"
		}
		detSummaries = append(detSummaries, map[string]any{
			"id":           d.ID,
			"source":       d.Source,
			"alert_id":     d.AlertID,
			"verdict":      d.Verdict,
			"severity":     d.Severity,
			"latency_ms":   d.LatencyMs,
			"matched_rule": d.MatchedRule,
			"detected_at":  d.DetectedAt.UTC().Format(time.RFC3339),
		})
	}

	return jsonResult(map[string]any{
		"run_id":            run.ID,
		"campaign_id":       run.CampaignID,
		"target_id":         run.TargetID,
		"plugin_id":         run.PluginID,
		"state":             string(run.CurrentState),
		"duration_ms":       run.DurationMs,
		"cleanup_verified":  run.CleanupVerified,
		"detection_verdict": detectionVerdict,
		"artifacts_count":   len(artSummaries),
		"artifacts":         artSummaries,
		"detections_count":  len(detSummaries),
		"detections":        detSummaries,
		"db_port":           cfg.Port,
	}), nil
}

func handleRunCancel(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	reqID := args["request_id"]
	runID := strings.TrimSpace(strArg(args, "run_id"))
	if reqID == nil && runID == "" {
		return errorResult("run_cancel: either request_id or run_id is required"), nil
	}

	cancelledInflight := false
	if reqID != nil {
		cancelledInflight = s.CancelInflightRequest(reqID)
	}
	if !cancelledInflight && runID != "" {
		cancelledInflight = s.CancelInflightRequest(runID)
	}

	dbUpdated := false
	if store.IsValidUUID(runID) {
		poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
			tag, uErr := pool.Exec(poolCtx,
				`UPDATE validation_runs SET current_state = 'ABORTED', finished_at = NOW() WHERE id = $1 AND current_state IN ('PENDING', 'RUNNING', 'DISPATCHED')`,
				runID,
			)
			if uErr == nil && tag.RowsAffected() > 0 {
				dbUpdated = true
			}
		}
	}

	return jsonResult(map[string]any{
		"cancelled_inflight": cancelledInflight,
		"db_aborted":         dbUpdated,
		"request_id":         reqID,
		"run_id":             runID,
		"reason":             strArg(args, "reason"),
	}), nil
}

func handleCampaignDiff(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	baseID := strings.TrimSpace(strArg(args, "baseline_campaign_id"))
	currID := strings.TrimSpace(strArg(args, "current_campaign_id"))
	if !store.IsValidUUID(baseID) || !store.IsValidUUID(currID) {
		return errorResult("campaign_diff: valid UUID baseline_campaign_id and current_campaign_id are required"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_diff: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	runRepo := repository.NewValidationRunRepository(pool)
	baseRuns, err := runRepo.GetByCampaignID(poolCtx, baseID)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_diff: baseline lookup failed: %v", err)), nil
	}
	currRuns, err := runRepo.GetByCampaignID(poolCtx, currID)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_diff: current lookup failed: %v", err)), nil
	}

	detRepo := repository.NewDetectionRepository(pool)
	type runTelemetry struct {
		verdict      string
		minLatencyMs int64
	}
	resolveTelemetry := func(runID string) runTelemetry {
		recs, dErr := detRepo.GetByRunID(poolCtx, runID)
		if dErr != nil || len(recs) == 0 {
			return runTelemetry{verdict: "UNDETECTED", minLatencyMs: -1}
		}
		v := "UNDETECTED"
		var minLat int64 = -1
		for _, rec := range recs {
			if minLat < 0 || rec.LatencyMs < minLat {
				minLat = rec.LatencyMs
			}
			rv := strings.ToUpper(strings.TrimSpace(rec.Verdict))
			if rv == "BLOCKED" {
				v = "BLOCKED"
			} else if rv == "DETECTED" && v != "BLOCKED" {
				v = "DETECTED"
			} else if rv == "MISSED" && v == "UNDETECTED" {
				v = "MISSED"
			}
		}
		return runTelemetry{verdict: v, minLatencyMs: minLat}
	}

	baseByPlugin := make(map[string]runTelemetry, len(baseRuns))
	for _, r := range baseRuns {
		baseByPlugin[r.PluginID] = resolveTelemetry(r.ID)
	}
	currByPlugin := make(map[string]runTelemetry, len(currRuns))
	for _, r := range currRuns {
		currByPlugin[r.PluginID] = resolveTelemetry(r.ID)
	}

	regressions := make([]map[string]any, 0)
	improvements := make([]map[string]any, 0)
	latencyChanges := make([]map[string]any, 0)
	unchanged := 0
	for pid, ct := range currByPlugin {
		bt, existed := baseByPlugin[pid]
		if !existed {
			continue
		}
		if bt.minLatencyMs >= 0 && ct.minLatencyMs >= 0 && bt.minLatencyMs != ct.minLatencyMs {
			latencyChanges = append(latencyChanges, map[string]any{
				"plugin_id":                 pid,
				"baseline_cldt_latency_ms":  bt.minLatencyMs,
				"current_cldt_latency_ms":   ct.minLatencyMs,
				"cldt_latency_delta_ms":     ct.minLatencyMs - bt.minLatencyMs,
			})
		}
		if bt.verdict == ct.verdict {
			unchanged++
			continue
		}
		entry := map[string]any{
			"plugin_id":        pid,
			"baseline_verdict": bt.verdict,
			"current_verdict":  ct.verdict,
		}
		if (bt.verdict == "BLOCKED" || bt.verdict == "DETECTED") && (ct.verdict == "MISSED" || ct.verdict == "UNDETECTED" || ct.verdict == "") {
			regressions = append(regressions, entry)
		} else {
			improvements = append(improvements, entry)
		}
	}

	return jsonResult(map[string]any{
		"baseline_campaign_id": baseID,
		"current_campaign_id":  currID,
		"baseline_runs_count":  len(baseRuns),
		"current_runs_count":   len(currRuns),
		"unchanged_count":      unchanged,
		"regressions_count":    len(regressions),
		"regressions":          regressions,
		"improvements_count":   len(improvements),
		"improvements":         improvements,
		"latency_changes":      latencyChanges,
		"db_port":              cfg.Port,
	}), nil
}

func handleCampaignPlan(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strings.TrimSpace(strArg(args, "target_host"))
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	targetPort := 80
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("campaign_plan: %v", pErr)), nil
	} else if ok {
		targetPort = p
	}
	if targetPort == 5432 {
		return errorResult("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md"), nil
	}

	tactic := strings.TrimSpace(strArg(args, "tactic"))
	domainFamily := strings.TrimSpace(strArg(args, "domain_family"))
	requestedIDs, err := parseStringArrayArg(args["plugin_ids"])
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_plan: invalid plugin_ids: %v", err)), nil
	}
	targetPaths, err := parseStringArrayArg(args["target_paths"])
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_plan: invalid target_paths: %v", err)), nil
	}

	cat := manifest.GetUnifiedCatalog()
	planned := make([]map[string]any, 0)
	endpointMappings := make([]map[string]any, 0)
	mutationRequired := false

	appendEntry := func(pid string, entry manifest.MitreTechniqueCatalogEntry, route string) {
		tier := entry.SafetyTier
		if tier == "" {
			tier = "safe_readonly"
		}
		needsMut := tier == "controlled_canary_rollback"
		if needsMut {
			mutationRequired = true
		}
		item := map[string]any{
			"plugin_id":           pid,
			"technique_id":        entry.TechniqueID,
			"name":                entry.Name,
			"tactic":              entry.TacticName,
			"safety_tier":         tier,
			"requires_mutation":   needsMut,
			"native_c_probe":      manifest.IsNativeCProbe(pid),
			"privileges_required": entry.PrivilegesRequired,
		}
		if route != "" {
			item["target_path"] = route
		}
		planned = append(planned, item)
	}

	if len(targetPaths) > 0 {
		for _, route := range targetPaths {
			category, recIDs := webprobe.ClassifyAndRecommendProbes(route)
			endpointMappings = append(endpointMappings, map[string]any{
				"target_path":  route,
				"category":     category,
				"probe_ids":    recIDs,
			})
			for _, pid := range recIDs {
				if key, entry, ok := lookupCatalogEntry(pid); ok {
					appendEntry(key, entry, route)
				}
			}
		}
	} else if len(requestedIDs) > 0 {
		for _, rawID := range requestedIDs {
			key, entry, ok := lookupCatalogEntry(rawID)
			if !ok {
				planned = append(planned, map[string]any{
					"plugin_id": rawID,
					"status":    "UNKNOWN_PLUGIN",
				})
				continue
			}
			appendEntry(key, entry, "")
		}
	} else {
		for _, key := range sortedCatalogKeys(cat, true) {
			entry := cat[key]
			if !matchesCatalogTactic(entry, tactic) || !matchesCatalogFilter(entry, domainFamily, "") {
				continue
			}
			appendEntry(key, entry, "")
			if len(planned) >= 15 {
				break
			}
		}
	}

	out := map[string]any{
		"mode":                       "DRY_RUN_PLAN",
		"target_host":                targetHost,
		"target_port":                targetPort,
		"planned_probes_count":       len(planned),
		"requires_controlled_mutate": mutationRequired,
		"planned_probes":             planned,
	}
	if len(endpointMappings) > 0 {
		out["endpoint_mappings"] = endpointMappings
	}
	return jsonResult(out), nil
}

func handleEvidenceExport(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runID := strings.TrimSpace(strArg(args, "run_id"))
	if !store.IsValidUUID(runID) {
		return errorResult("evidence_export: valid UUID run_id is required"), nil
	}
	format := strings.ToLower(strings.TrimSpace(strArg(args, "format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "markdown" && format != "sarif" {
		return errorResult("evidence_export: format must be 'json', 'markdown', or 'sarif'"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	pool, _, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_export: database unavailable: %v", err)), nil
	}

	run, err := repository.NewValidationRunRepository(pool).GetByID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_export: run %q not found: %v", runID, err)), nil
	}
	artifacts, _ := repository.NewEvidenceArtifactRepository(pool).GetByRunID(poolCtx, runID)
	detections, _ := repository.NewDetectionRepository(pool).GetByRunID(poolCtx, runID)

	detectionVerdict := "UNDETECTED"
	for _, d := range detections {
		rv := strings.ToUpper(strings.TrimSpace(d.Verdict))
		if rv == "BLOCKED" {
			detectionVerdict = "BLOCKED"
			break
		}
		if rv == "DETECTED" {
			detectionVerdict = "DETECTED"
		} else if rv == "MISSED" && detectionVerdict == "UNDETECTED" {
			detectionVerdict = "MISSED"
		}
	}

	bundleBytes, _ := json.Marshal(map[string]any{
		"run":        run,
		"artifacts":  artifacts,
		"detections": detections,
	})
	digest := sha256.Sum256(bundleBytes)
	digestHex := hex.EncodeToString(digest[:])

	switch format {
	case "markdown":
		md := fmt.Sprintf("# Rric00 Validation Evidence Export\n\n- **Run ID:** `%s`\n- **Plugin ID:** `%s`\n- **State:** `%s`\n- **Cleanup Verified:** `%v`\n- **Detection Verdict:** `%s`\n- **Artifacts:** %d\n- **Detections:** %d\n- **Bundle SHA-256:** `%s`\n",
			run.ID, run.PluginID, run.CurrentState, run.CleanupVerified, detectionVerdict, len(artifacts), len(detections), digestHex)
		return jsonResult(map[string]any{
			"format":        "markdown",
			"run_id":        run.ID,
			"bundle_sha256": digestHex,
			"content":       md,
		}), nil
	case "sarif":
		sarif := map[string]any{
			"version": "2.1.0",
			"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
			"runs": []map[string]any{
				{
					"tool": map[string]any{
						"driver": map[string]any{
							"name":           "Rric00",
							"informationUri": "https://github.com/rric00",
						},
					},
					"results": []map[string]any{
						{
							"ruleId":  run.PluginID,
							"level":   "note",
							"message": map[string]any{"text": fmt.Sprintf("Run %s state=%s detection_verdict=%s cleanup_verified=%v", run.ID, run.CurrentState, detectionVerdict, run.CleanupVerified)},
						},
					},
				},
			},
		}
		return jsonResult(map[string]any{
			"format":        "sarif",
			"run_id":        run.ID,
			"bundle_sha256": digestHex,
			"sarif":         sarif,
		}), nil
	default:
		return jsonResult(map[string]any{
			"format":        "json",
			"run_id":        run.ID,
			"bundle_sha256": digestHex,
			"run":           run,
			"artifacts":     artifacts,
			"detections":    detections,
		}), nil
	}
}

func handleOASTRegister(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if s.oastSvc == nil {
		return errorResult("oast_register: centralized OAST service not initialized"), nil
	}
	runID := strings.TrimSpace(strArg(args, "run_id"))
	if runID == "" {
		runID = uuid.New().String()
	}
	stepID := strings.TrimSpace(strArg(args, "step_id"))
	if stepID == "" {
		stepID = "step-1"
	}
	playbookRunID := strings.TrimSpace(strArg(args, "playbook_run_id"))

	nonce, err := s.oastSvc.GenerateNonce(runID, stepID, playbookRunID)
	if err != nil {
		return errorResult(fmt.Sprintf("oast_register: %v", err)), nil
	}
	status := s.oastSvc.Status()

	return jsonResult(map[string]any{
		"run_id":            runID,
		"step_id":           stepID,
		"oast_nonce":        nonce,
		"base_domain":       status.BaseDomain,
		"dns_callback_host": fmt.Sprintf("%s.%s", nonce, status.BaseDomain),
		"http_callback_url": fmt.Sprintf("http://%s/oast/%s", status.BaseDomain, nonce),
		"oast_status":       status,
	}), nil
}

func handleTargetUpsert(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	ipStr := strings.TrimSpace(strArg(args, "ip_address"))
	if ipStr == "" {
		return errorResult("target_upsert: ip_address is required"), nil
	}
	if ipStr == "localhost" {
		ipStr = "127.0.0.1"
	}
	parsedIP := net.ParseIP(ipStr)
	if parsedIP == nil {
		return errorResult(fmt.Sprintf("target_upsert: invalid ip_address %q", ipStr)), nil
	}
	tokenStr := strArg(args, "scope_token")
	if err := verifyScopeAuthorization(ctx, s, ipStr, tokenStr); err != nil {
		return errorResult(err.Error()), nil
	}

	hostname := strings.TrimSpace(strArg(args, "hostname"))
	if hostname == "" {
		hostname = ipStr
	}
	osType := strings.TrimSpace(strArg(args, "os_type"))
	if osType == "" {
		osType = "linux"
	}
	arch := strings.TrimSpace(strArg(args, "arch"))
	if arch == "" {
		arch = "amd64"
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("target_upsert: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	scopeID := strings.TrimSpace(strArg(args, "scope_id"))
	if !store.IsValidUUID(scopeID) {
		_ = pool.QueryRow(poolCtx, "SELECT id FROM scopes ORDER BY created_at ASC LIMIT 1").Scan(&scopeID)
	}
	if !store.IsValidUUID(scopeID) {
		return errorResult("target_upsert: no valid scope_id found in database"), nil
	}

	var existingID string
	_ = pool.QueryRow(poolCtx, "SELECT id FROM targets WHERE scope_id = $1 AND ip_address = $2::inet LIMIT 1", scopeID, parsedIP.String()).Scan(&existingID)
	if existingID != "" {
		_, uErr := pool.Exec(poolCtx, "UPDATE targets SET hostname = $1, os_type = $2, arch = $3, last_verified_at = NOW() WHERE id = $4", hostname, osType, arch, existingID)
		if uErr != nil {
			return errorResult(fmt.Sprintf("target_upsert: update failed: %v", uErr)), nil
		}
		return jsonResult(map[string]any{
			"status":     "UPDATED",
			"target_id":  existingID,
			"scope_id":   scopeID,
			"ip_address": parsedIP.String(),
			"hostname":   hostname,
			"os_type":    osType,
			"arch":       arch,
			"db_port":    cfg.Port,
		}), nil
	}

	created, cErr := repository.NewTargetRepository(pool).Create(poolCtx, &store.Target{
		ScopeID:   scopeID,
		IPAddress: parsedIP,
		Hostname:  hostname,
		OSType:    osType,
		Arch:      arch,
	})
	if cErr != nil {
		return errorResult(fmt.Sprintf("target_upsert: create failed: %v", cErr)), nil
	}

	return jsonResult(map[string]any{
		"status":     "CREATED",
		"target_id":  created.ID,
		"scope_id":   created.ScopeID,
		"ip_address": created.IPAddress.String(),
		"hostname":   created.Hostname,
		"os_type":    created.OSType,
		"arch":       created.Arch,
		"db_port":    cfg.Port,
	}), nil
}

func handleTargetList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	limit := 50
	if l, ok := args["limit"].(float64); ok && l > 0 && l <= 500 {
		limit = int(l)
	}
	scopeID := strings.TrimSpace(strArg(args, "scope_id"))

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("target_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	rows, qErr := pool.Query(poolCtx, `
		SELECT id, scope_id, host(ip_address), COALESCE(hostname, ''), os_type, arch, created_at
		FROM targets
		WHERE ($1 = '' OR scope_id::text = $1)
		ORDER BY created_at DESC
		LIMIT $2
	`, scopeID, limit)
	if qErr != nil {
		return errorResult(fmt.Sprintf("target_list: query failed: %v", qErr)), nil
	}
	defer rows.Close()

	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, sid, ip, host, osType, arch string
		var createdAt time.Time
		if sErr := rows.Scan(&id, &sid, &ip, &host, &osType, &arch, &createdAt); sErr != nil {
			return errorResult(fmt.Sprintf("target_list: scan failed: %v", sErr)), nil
		}
		items = append(items, map[string]any{
			"target_id":  id,
			"scope_id":   sid,
			"ip_address": ip,
			"hostname":   host,
			"os_type":    osType,
			"arch":       arch,
			"created_at": createdAt.UTC().Format(time.RFC3339),
		})
	}
	return jsonResult(map[string]any{
		"count":   len(items),
		"db_port": cfg.Port,
		"targets": items,
	}), nil
}
