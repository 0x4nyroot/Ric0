package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/playbook"
)

func loadPlaybooksCatalog(projectRoot string) ([]*playbook.Playbook, error) {
	dir := filepath.Join(projectRoot, "playbooks")
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return []*playbook.Playbook{}, nil
	}
	return playbook.LoadPlaybooksFromDir(dir)
}

func handlePlaybookList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	wave, _ := args["wave"].(string)
	domainFamily, _ := args["domain_family"].(string)
	safetyTier, _ := args["safety_tier"].(string)
	search, _ := args["search"].(string)

	pbs, err := loadPlaybooksCatalog(s.projectRoot)
	if err != nil {
		return errorResult(fmt.Sprintf("playbook_list: %v", err)), nil
	}

	items := make([]map[string]any, 0, len(pbs))
	for _, pb := range pbs {
		if wave != "" && !strings.Contains(strings.ToLower(pb.Wave), strings.ToLower(wave)) {
			continue
		}
		if domainFamily != "" && !strings.EqualFold(pb.DomainFamily, domainFamily) {
			continue
		}
		if safetyTier != "" && !strings.EqualFold(pb.SafetyTier, safetyTier) {
			continue
		}
		if search != "" {
			kw := strings.ToLower(search)
			if !strings.Contains(strings.ToLower(pb.PlaybookID), kw) &&
				!strings.Contains(strings.ToLower(pb.Name), kw) {
				continue
			}
		}
		chain := make([]string, 0, len(pb.Nodes))
		for _, n := range pb.Nodes {
			chain = append(chain, fmt.Sprintf("%s(%s)", n.ID, n.ProbeID))
		}
		items = append(items, map[string]any{
			"playbook_id":          pb.PlaybookID,
			"name":                 pb.Name,
			"wave":                 pb.Wave,
			"domain_family":        pb.DomainFamily,
			"safety_tier":          pb.SafetyTier,
			"rollback_policy":      pb.RollbackPolicy,
			"max_duration_seconds": pb.MaxDurationSeconds,
			"node_count":           len(pb.Nodes),
			"node_chain":           chain,
		})
	}

	return jsonResult(map[string]any{
		"playbooks": items,
		"count":     len(items),
	}), nil
}

func handlePlaybookRun(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("playbook_run: %v", modeErr)), nil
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

	pbID := strings.TrimSpace(strArg(args, "playbook_id"))
	if pbID == "" {
		return errorResult("playbook_run: playbook_id is required"), nil
	}

	pbs, err := loadPlaybooksCatalog(s.projectRoot)
	if err != nil {
		return errorResult(fmt.Sprintf("playbook_run: %v", err)), nil
	}
	var targetPB *playbook.Playbook
	for _, pb := range pbs {
		if strings.EqualFold(pb.PlaybookID, pbID) {
			targetPB = pb
			break
		}
	}
	if targetPB == nil {
		return errorResult(fmt.Sprintf("playbook_run: unknown playbook_id %q", pbID)), nil
	}

	targetHost := strings.TrimSpace(strArg(args, "target_host"))
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	targetPort := 80
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("playbook_run: %v", pErr)), nil
	} else if ok {
		targetPort = p
	}
	dryRunOnly, _ := args["dry_run_only"].(bool)
	tokenStr := strArg(args, "scope_token")
	varsMap, _ := args["vars"].(map[string]any)
	apiPrefix := strArg(args, "api_prefix")

	runID := uuid.New().String()
	res, execErr := playbook.Execute(ctx, targetPB, playbook.RunOptions{
		PlaybookRunID: runID,
		TargetHost:    targetHost,
		TargetPort:    targetPort,
		APIprefix:     apiPrefix,
		Vars:          varsMap,
		DryRunOnly:    dryRunOnly,
		ScopeChecker: func(c context.Context, host string, port int, needsMut bool) error {
			if port == 5432 {
				return errors.New("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md")
			}
			if !useCluster || tokenStr != "" {
				verified, vErr := verifyScopeAuthorizationPayload(c, s, host, tokenStr)
				if vErr != nil {
					return vErr
				}
				if needsMut && (verified == nil || !verified.AllowControlledMutation) {
					return errors.New("SCOPE_VIOLATION_MUTATION_DENIED: controlled_canary_rollback playbook requires allow_controlled_mutation=true in signed scope_token")
				}
			}
			return nil
		},
		ProbeExecutor: func(c context.Context, probeID, host string, params map[string]any) (map[string]any, func(context.Context) error, error) {
			if dryRunOnly {
				return map[string]any{
					"verdict":          "DRY_RUN_SIMULATED",
					"cleanup_verified": true,
					"probe_id":         probeID,
				}, nil, nil
			}
			effectivePort := targetPort
			if p, ok, _ := parsePortArg(params["target_port"]); ok {
				effectivePort = p
			}
			// Hybrid Control-Plane Go webprobe / DOM sidecar routing for full TLS/HTTP2 B2B SaaS engines.
			if cpRes, handled, cpErr := dispatchControlPlanePlaybookNode(c, s, probeID, host, effectivePort, params); handled {
				return cpRes, nil, cpErr
			}
			execArgs := map[string]any{
				"plugin_id":   probeID,
				"target_host": host,
				"target_port": effectivePort,
				"parameters":  params,
			}
			if apiPrefix != "" {
				execArgs["api_prefix"] = apiPrefix
			}
			if useCluster {
				for _, ck := range []string{"zone", "slave_id", "scope_id", "workspace_id"} {
					if v := strArg(args, ck); v != "" {
						execArgs[ck] = v
					}
				}
				_, mergedParams, mErr := mergeProbeRuntimeParams(execArgs, host)
				if mErr != nil {
					return nil, nil, mErr
				}
				probeRes, cErr := s.executeProbeViaCluster(c, probeID, host, execArgs, mergedParams, 30)
				return probeRes, nil, cErr
			}
			paramsJSON, _, mErr := mergeProbeRuntimeParams(execArgs, host)
			if mErr != nil {
				return nil, nil, mErr
			}
			probeRes, rErr := runNativeProbe(c, s, probeID, host, paramsJSON, 30, execArgs)
			return probeRes, nil, rErr
		},
	})
	if execErr != nil && res == nil {
		return errorResult(fmt.Sprintf("playbook_run: %v", execErr)), nil
	}
	if execErr != nil {
		return errorResult(fmt.Sprintf("playbook_run (%s): %v", res.Verdict, execErr)), nil
	}
	return jsonResult(res), nil
}

func handleOASTStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if s.oastSvc == nil {
		return errorResult("oast_status: centralized OAST service not initialized"), nil
	}
	runID := strArg(args, "run_id")
	nonce := strArg(args, "oast_nonce")
	proto := strArg(args, "protocol")

	interactions := s.oastSvc.QueryInteractions(runID, nonce, proto)
	return jsonResult(map[string]any{
		"status":       s.oastSvc.Status(),
		"observed":     len(interactions) > 0,
		"count":        len(interactions),
		"interactions": interactions,
	}), nil
}

func callDOMSidecarAudit(ctx context.Context, s *Server, targetHost string, params map[string]any, timeoutSec int) (map[string]any, error) {
	if strings.TrimSpace(s.domSidecarURL) == "" {
		return nil, errors.New("DOM_SIDECAR_UNAVAILABLE: services/dom-sidecar endpoint is not configured (set RICO_DOM_SIDECAR_URL)")
	}
	port := 80
	if p, ok, _ := parsePortArg(params["target_port"]); ok {
		port = p
	}
	if port == 5432 {
		return nil, errors.New("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md")
	}
	useTLS, _ := params["use_tls"].(bool)
	entryPath, _ := params["entry_path"].(string)
	if entryPath == "" {
		entryPath, _ = params["target_path"].(string)
	}
	if entryPath == "" {
		entryPath = "/"
	}
	reqBody := map[string]any{
		"target_host": targetHost,
		"target_port": port,
		"use_tls":     useTLS,
		"strict_tls":  params["strict_tls"],
		"ca_cert_pem": params["ca_cert_pem"],
		"entry_path":  entryPath,
		"auth_token":  params["auth_token"],
		"cookie":      params["cookie"],
		"probe_id":    params["probe_id"],
	}
	if ah, ok := params["allowed_hosts"]; ok && ah != nil {
		reqBody["allowed_hosts"] = ah
	}
	if uh, ok := params["use_headless"]; ok {
		reqBody["use_headless"] = uh
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	endpoint := strings.TrimRight(s.domSidecarURL, "/") + "/v1/audit"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DOM_SIDECAR_UNAVAILABLE: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var decoded map[string]any
	if dErr := json.NewDecoder(resp.Body).Decode(&decoded); dErr != nil {
		return nil, fmt.Errorf("DOM_SIDECAR_ERROR: invalid response JSON: %w", dErr)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("DOM_SIDECAR_REJECTED (%d): %v", resp.StatusCode, decoded["error"])
	}
	decoded["execution_layer"] = "cp_dom_sidecar"
	return decoded, nil
}

func handleDOMAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if p := PrincipalFromContext(ctx); p != nil {
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
	}
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	tokenStr := strArg(args, "scope_token")
	if err := verifyScopeAuthorization(ctx, s, targetHost, tokenStr); err != nil {
		return errorResult(err.Error()), nil
	}

	_, merged, err := mergeProbeRuntimeParams(args, targetHost)
	if err != nil {
		return errorResult(fmt.Sprintf("dom_audit: %v", err)), nil
	}
	if merged == nil {
		merged = make(map[string]any)
	}
	if ep := strArg(args, "entry_path"); ep != "" {
		if hasHTTPControlOrSpace(ep) {
			return errorResult("dom_audit: entry_path contains invalid control or whitespace characters"), nil
		}
		merged["entry_path"] = ep
	}
	if ah := extractStringSlice(args["allowed_hosts"]); len(ah) > 0 {
		merged["allowed_hosts"] = ah
	}
	if uh, ok := args["use_headless"].(bool); ok {
		merged["use_headless"] = uh
	}
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 15)
	res, dErr := callDOMSidecarAudit(ctx, s, targetHost, merged, timeoutSec)
	if dErr != nil {
		return errorResult(dErr.Error()), nil
	}
	persistRunToDB(ctx, s, res, targetHost, "cp-dom-audit", args)
	return jsonResult(res), nil
}
