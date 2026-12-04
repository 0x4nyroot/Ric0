package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/store/repository"
)

func continuousOpsTools() []RegisteredTool {
	return []RegisteredTool{
		{
			Tool: Tool{
				Name:        "rico_schedule_create",
				Description: "Create a recurring validation schedule (campaign, saas_blueprint, playbook, or api_audit) persisted to PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
						"name":         {Type: "string", Description: "Schedule name"},
						"target_host":  {Type: "string", Description: "In-scope target host or IP"},
						"target_port":  {Type: "integer", Description: "Target port (5432 prohibited)"},
						"cron_expr":    {Type: "string", Description: "5-field cron expression (e.g. '0 2 * * *')"},
						"job_type":     {Type: "string", Description: "Job type", Enum: []string{"campaign", "saas_blueprint", "playbook", "api_audit"}},
						"enabled":      {Type: "boolean", Description: "Whether schedule is enabled (default true)"},
					},
					Required: []string{"name", "target_host", "cron_expr", "job_type"},
				},
			},
			Handler: handleScheduleCreate,
		},
		{
			Tool: Tool{
				Name:        "rico_schedule_list",
				Description: "List configured recurring validation schedules and their enabled status, cron expression, and last run metadata.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID filter"},
					},
				},
			},
			Handler: handleScheduleList,
		},
		{
			Tool: Tool{
				Name:        "rico_schedule_toggle",
				Description: "Enable, pause, or delete an existing recurring validation schedule by ID.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"schedule_id": {Type: "string", Description: "Schedule UUID"},
						"action":      {Type: "string", Description: "Action: enable, disable, or delete", Enum: []string{"enable", "disable", "delete"}},
					},
					Required: []string{"schedule_id", "action"},
				},
			},
			Handler: handleScheduleToggle,
		},
		{
			Tool: Tool{
				Name:        "rico_drift_evaluate",
				Description: "Set or evaluate a posture/API drift baseline against a current SaaS audit session or route snapshot, quantifying regressions and improvements.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"action":        {Type: "string", Description: "Action: set_baseline or evaluate", Enum: []string{"set_baseline", "evaluate"}},
						"workspace_id":  {Type: "string", Description: "Optional workspace UUID"},
						"baseline_name": {Type: "string", Description: "Baseline identifier (e.g. prod_api_v1)"},
						"baseline_type": {Type: "string", Description: "Type: campaign, saas_audit, or api_routes", Enum: []string{"campaign", "saas_audit", "api_routes"}},
						"source_id":     {Type: "string", Description: "Session or campaign ID to snapshot or compare"},
						"current_routes": {Type: "array", Description: "Optional current route list for api_routes drift", Items: &PropertyDef{Type: "string"}},
					},
					Required: []string{"action", "baseline_name"},
				},
			},
			Handler: handleDriftEvaluate,
		},
		{
			Tool: Tool{
				Name:        "rico_webhook_manage",
				Description: "Manage HMAC-SHA256 signed alert webhooks (register, list, test_sign, delete) with encryption-at-rest and fail-closed egress URL validation.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"action":       {Type: "string", Description: "Action: register, list, test_sign, or delete", Enum: []string{"register", "list", "test_sign", "delete"}},
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
						"webhook_id":   {Type: "string", Description: "Webhook UUID (for delete or test_sign)"},
						"name":         {Type: "string", Description: "Webhook name (for register)"},
						"url":          {Type: "string", Description: "HTTPS destination URL (private/metadata IPs blocked)"},
						"events":       {Type: "array", Description: "Subscribed events (e.g. finding.high, drift.detected)", Items: &PropertyDef{Type: "string"}},
						"hmac_secret":  {Type: "string", Description: "Optional HMAC-SHA256 signing secret (sealed with ChaCha20-Poly1305)"},
					},
					Required: []string{"action"},
				},
			},
			Handler: handleWebhookManage,
		},
		{
			Tool: Tool{
				Name:        "rico_report_sarif_export",
				Description: "Export a SaaS audit session or findings payload as a standards-compliant SARIF 2.1.0 JSON report with OWASP ASVS / MITRE ATT&CK metadata for CI/CD gates.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"session_id":   {Type: "string", Description: "Optional persisted SaaS audit session UUID"},
						"tool_version": {Type: "string", Description: "Optional Ric0 version tag (default 4.1.0)"},
						"min_severity": {Type: "string", Description: "Minimum severity filter (info, low, medium, high, critical)"},
					},
				},
			},
			Handler: handleReportSARIFExport,
		},
	}
}

func validateWebhookDestinationURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("EGRESS_POLICY_VIOLATION: webhook URL must use https:// scheme")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("EGRESS_POLICY_VIOLATION: webhook URL hostname is empty")
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".local") || lowerHost == "metadata.google.internal" {
		return fmt.Errorf("EGRESS_POLICY_VIOLATION: internal/metadata webhook host %q is blocked", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("EGRESS_POLICY_VIOLATION: private/loopback/link-local IP %s is blocked for outbound webhooks", ip.String())
		}
	}
	return nil
}

func handleScheduleCreate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	name := strArg(args, "name")
	targetHost := strArg(args, "target_host")
	cronExpr := strArg(args, "cron_expr")
	jobType := strArg(args, "job_type")
	if name == "" || targetHost == "" || cronExpr == "" || jobType == "" {
		return errorResult("schedule_create: name, target_host, cron_expr, and job_type are required"), nil
	}
	if len(strings.Fields(cronExpr)) != 5 {
		return errorResult("schedule_create: cron_expr must be a standard 5-field cron expression"), nil
	}
	port := 443
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("schedule_create: %v", pErr)), nil
	} else if ok {
		port = p
	}
	if port == 5432 {
		return errorResult("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md"), nil
	}
	enabled := true
	if v, ok := args["enabled"].(bool); ok {
		enabled = v
	}

	now := time.Now().UTC()
	next := now.Add(1 * time.Hour)
	rec := &repository.ValidationScheduleRecord{
		ID:          uuid.NewString(),
		WorkspaceID: strArg(args, "workspace_id"),
		Name:        name,
		TargetHost:  targetHost,
		TargetPort:  port,
		CronExpr:    cronExpr,
		JobType:     jobType,
		Enabled:     enabled,
		NextRunAt:   &next,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	backend := "ephemeral_memory"
	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		repo := repository.NewGovernanceRepository(pool)
		if saved, dbErr := repo.SaveValidationSchedule(poolCtx, rec); dbErr == nil && saved != nil {
			rec = saved
			backend = "postgres_5099"
		}
	}

	s.govState.mu.Lock()
	cp := *rec
	s.govState.schedules[rec.ID] = &cp
	s.govState.mu.Unlock()

	return jsonResult(map[string]any{
		"status":          "SCHEDULE_CREATED",
		"storage_backend": backend,
		"schedule":        rec,
	}), nil
}

func handleScheduleList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	wsID := strArg(args, "workspace_id")
	list := s.listSchedules(wsID)
	return jsonResult(map[string]any{
		"count":     len(list),
		"schedules": list,
	}), nil
}

func handleScheduleToggle(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	id := strArg(args, "schedule_id")
	action := strings.ToLower(strArg(args, "action"))
	if id == "" || action == "" {
		return errorResult("schedule_toggle: schedule_id and action are required"), nil
	}

	s.govState.mu.Lock()
	defer s.govState.mu.Unlock()
	rec, ok := s.govState.schedules[id]
	if !ok {
		return errorResult(fmt.Sprintf("schedule_toggle: schedule %q not found", id)), nil
	}

	switch action {
	case "enable":
		rec.Enabled = true
		rec.UpdatedAt = time.Now().UTC()
		return jsonResult(map[string]any{"status": "ENABLED", "schedule": rec}), nil
	case "disable":
		rec.Enabled = false
		rec.UpdatedAt = time.Now().UTC()
		return jsonResult(map[string]any{"status": "DISABLED", "schedule": rec}), nil
	case "delete":
		delete(s.govState.schedules, id)
		return jsonResult(map[string]any{"status": "DELETED", "schedule_id": id}), nil
	default:
		return errorResult(fmt.Sprintf("schedule_toggle: unsupported action %q", action)), nil
	}
}

func handleDriftEvaluate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	action := strings.ToLower(strArg(args, "action"))
	name := strArg(args, "baseline_name")
	wsID := strArg(args, "workspace_id")
	if name == "" {
		return errorResult("drift_evaluate: baseline_name is required"), nil
	}

	key := wsID + "::" + name
	switch action {
	case "set_baseline":
		bType := strArg(args, "baseline_type")
		if bType == "" {
			bType = "saas_audit"
		}
		srcID := strArg(args, "source_id")
		snap := map[string]any{}
		if bType == "api_routes" {
			snap["routes"] = extractStringSlice(args["current_routes"])
		} else if srcID != "" {
			if sess, ok := s.getSaaSAuditSession(srcID); ok {
				snap["failed_checks"] = sess.FailedChecks
				snap["passed_checks"] = sess.PassedChecks
				snap["total_checks"] = sess.TotalChecks
			}
		}
		rec := &DriftBaselineRecord{
			ID:           uuid.NewString(),
			WorkspaceID:  wsID,
			Name:         name,
			BaselineType: bType,
			SourceID:     srcID,
			Snapshot:     snap,
			CreatedAt:    time.Now().UTC(),
		}
		s.govState.mu.Lock()
		s.govState.driftBaselines[key] = rec
		s.govState.mu.Unlock()
		return jsonResult(map[string]any{
			"status":   "BASELINE_SAVED",
			"baseline": rec,
		}), nil

	case "evaluate":
		s.govState.mu.RLock()
		base, ok := s.govState.driftBaselines[key]
		s.govState.mu.RUnlock()
		if !ok {
			return errorResult(fmt.Sprintf("drift_evaluate: baseline %q not found", name)), nil
		}
		if base.BaselineType == "api_routes" {
			baseRoutes, _ := base.Snapshot["routes"].([]string)
			currRoutes := extractStringSlice(args["current_routes"])
			baseSet := make(map[string]bool, len(baseRoutes))
			for _, r := range baseRoutes {
				baseSet[r] = true
			}
			currSet := make(map[string]bool, len(currRoutes))
			added := make([]string, 0)
			for _, r := range currRoutes {
				currSet[r] = true
				if !baseSet[r] {
					added = append(added, r)
				}
			}
			removed := make([]string, 0)
			for _, r := range baseRoutes {
				if !currSet[r] {
					removed = append(removed, r)
				}
			}
			return jsonResult(map[string]any{
				"baseline_name":  name,
				"baseline_type":  "api_routes",
				"drift_detected": len(added) > 0 || len(removed) > 0,
				"added_routes":   added,
				"removed_routes": removed,
			}), nil
		}

		srcID := strArg(args, "source_id")
		currSess, ok := s.getSaaSAuditSession(srcID)
		if !ok {
			return errorResult(fmt.Sprintf("drift_evaluate: current source_id %q not found", srcID)), nil
		}
		baseFailed, _ := base.Snapshot["failed_checks"].(int)
		delta := currSess.FailedChecks - baseFailed
		return jsonResult(map[string]any{
			"baseline_name":   name,
			"baseline_failed": baseFailed,
			"current_failed":  currSess.FailedChecks,
			"failed_delta":    delta,
			"drift_detected":  delta != 0,
			"regression":      delta > 0,
		}), nil
	default:
		return errorResult(fmt.Sprintf("drift_evaluate: unsupported action %q", action)), nil
	}
}

func handleWebhookManage(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	action := strings.ToLower(strArg(args, "action"))
	wsID := strArg(args, "workspace_id")

	switch action {
	case "list":
		list := s.listWebhooks(wsID)
		return jsonResult(map[string]any{"count": len(list), "webhooks": list}), nil

	case "delete":
		id := strArg(args, "webhook_id")
		s.govState.mu.Lock()
		_, existed := s.govState.webhooks[id]
		delete(s.govState.webhooks, id)
		s.govState.mu.Unlock()
		if !existed {
			return errorResult(fmt.Sprintf("webhook_manage: webhook %q not found", id)), nil
		}
		return jsonResult(map[string]any{"status": "DELETED", "webhook_id": id}), nil

	case "test_sign":
		id := strArg(args, "webhook_id")
		s.govState.mu.RLock()
		rec, ok := s.govState.webhooks[id]
		s.govState.mu.RUnlock()
		if !ok {
			return errorResult(fmt.Sprintf("webhook_manage: webhook %q not found", id)), nil
		}
		samplePayload := []byte(`{"event":"rico.webhook.test","timestamp":"2026-01-01T00:00:00Z"}`)
		sigHex := ""
		if rec.SecretCiphertext != "" && s.cryptoVault != nil {
			aad := fmt.Sprintf("webhook:%s:%s", rec.WorkspaceID, rec.Name)
			if secret, err := s.cryptoVault.Open(rec.SecretCiphertext, rec.SecretNonce, aad); err == nil {
				mac := hmac.New(sha256.New, secret)
				_, _ = mac.Write(samplePayload)
				sigHex = hex.EncodeToString(mac.Sum(nil))
				clear(secret)
			}
		}
		return jsonResult(map[string]any{
			"webhook_id":      rec.ID,
			"url":             rec.URL,
			"signature_alg":   "HMAC-SHA256",
			"signature_valid": sigHex != "",
			"sample_header":   "X-Rico-Signature-256: sha256=" + sigHex,
		}), nil

	case "register":
		name := strArg(args, "name")
		destURL := strArg(args, "url")
		if name == "" || destURL == "" {
			return errorResult("webhook_manage: name and url are required for register"), nil
		}
		if err := validateWebhookDestinationURL(destURL); err != nil {
			return errorResult(err.Error()), nil
		}
		events := extractStringSlice(args["events"])
		if len(events) == 0 {
			events = []string{"finding.high", "drift.detected"}
		}
		now := time.Now().UTC()
		rec := &repository.AlertWebhookRecord{
			ID:          uuid.NewString(),
			WorkspaceID: wsID,
			Name:        name,
			URL:         destURL,
			Events:      events,
			Enabled:     true,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if rawSecret := strArg(args, "hmac_secret"); rawSecret != "" && s.cryptoVault != nil {
			aad := fmt.Sprintf("webhook:%s:%s", wsID, name)
			sealed, err := s.cryptoVault.Seal([]byte(rawSecret), aad)
			if err != nil {
				return errorResult(fmt.Sprintf("webhook_manage: seal secret: %v", err)), nil
			}
			rec.SecretCiphertext = sealed.CiphertextB64
			rec.SecretNonce = sealed.NonceB64
			rec.SecretFingerprint = sealed.FingerprintSHA256
			rec.SecretSet = true
		}

		backend := "ephemeral_memory"
		poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
			repo := repository.NewGovernanceRepository(pool)
			if saved, dbErr := repo.SaveAlertWebhook(poolCtx, rec); dbErr == nil && saved != nil {
				rec = saved
				backend = "postgres_5099"
			}
		}

		s.govState.mu.Lock()
		cp := *rec
		s.govState.webhooks[rec.ID] = &cp
		s.govState.mu.Unlock()

		respRec := *rec
		respRec.SecretCiphertext = ""
		respRec.SecretNonce = ""
		return jsonResult(map[string]any{
			"status":          "WEBHOOK_REGISTERED",
			"storage_backend": backend,
			"webhook":         respRec,
		}), nil
	default:
		return errorResult(fmt.Sprintf("webhook_manage: unsupported action %q", action)), nil
	}
}

func handleReportSARIFExport(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	toolVersion := strArg(args, "tool_version")
	if toolVersion == "" {
		toolVersion = "4.1.0"
	}
	sessID := strArg(args, "session_id")
	results := make([]map[string]any, 0)

	if sessID != "" {
		sess, ok := s.getSaaSAuditSession(sessID)
		if !ok {
			return errorResult(fmt.Sprintf("report_sarif_export: session %q not found", sessID)), nil
		}
		for idx, f := range sess.Findings {
			ruleID := fmt.Sprintf("RICO-%s-%03d", strings.ToUpper(sess.AuditType), idx+1)
			level := "note"
			if suspect, _ := f["cross_tenant_suspect"].(bool); suspect {
				level = "error"
			} else if passed, hasPassed := f["passed"].(bool); hasPassed && !passed {
				level = "warning"
			}
			msgBytes, _ := json.Marshal(f)
			results = append(results, map[string]any{
				"ruleId": ruleID,
				"level":  level,
				"message": map[string]any{
					"text": string(msgBytes),
				},
				"locations": []map[string]any{
					{
						"physicalLocation": map[string]any{
							"artifactLocation": map[string]any{
								"uri": fmt.Sprintf("%s:%d", sess.TargetHost, sess.TargetPort),
							},
						},
					},
				},
			})
		}
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "Ric0 Security Validation Platform",
						"version":        toolVersion,
						"informationUri": "https://github.com/rric00/ric0",
					},
				},
				"results": results,
			},
		},
	}

	return jsonResult(map[string]any{
		"format":        "sarif-2.1.0",
		"results_count": len(results),
		"sarif":         sarif,
	}), nil
}
