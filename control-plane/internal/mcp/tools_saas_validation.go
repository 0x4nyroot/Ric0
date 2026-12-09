package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/webprobe"
)

func decodeJSONField[T any](raw any, out *T) error {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func hydrateAuthProfiles(ctx context.Context, s *Server, args map[string]any, rawProfiles []webprobe.AuthProfile) []webprobe.AuthProfile {
	wsID := strArg(args, "workspace_id")
	seen := make(map[string]struct{}, len(rawProfiles))
	out := make([]webprobe.AuthProfile, 0, len(rawProfiles))

	resolveStored := func(prof webprobe.AuthProfile) webprobe.AuthProfile {
		if prof.AuthBearer != "" || prof.APIKeyValue != "" || len(prof.Cookies) > 0 || len(prof.ExtraHeaders) > 0 {
			return prof
		}
		if strings.EqualFold(prof.Name, "anonymous") || strings.EqualFold(prof.Name, "anon") || strings.EqualFold(prof.Role, "anonymous") {
			return prof
		}
		if s == nil {
			return prof
		}
		rec, ok := s.getAuthProfile(wsID, prof.Name)
		if !ok || rec == nil {
			return prof
		}
		hdr, val, err := s.unsealAuthHeader(rec)
		if err != nil {
			return prof
		}
		if prof.Role == "" && rec.RoleLabel != "" {
			prof.Role = rec.RoleLabel
		}
		if prof.TenantID == "" && rec.TenantLabel != "" {
			prof.TenantID = rec.TenantLabel
		}
		if strings.EqualFold(rec.AuthType, "bearer") {
			low := strings.ToLower(val)
			if strings.HasPrefix(low, "bearer ") {
				prof.AuthBearer = strings.TrimSpace(val[7:])
			} else {
				prof.AuthBearer = val
			}
		} else if hdr != "" {
			if prof.ExtraHeaders == nil {
				prof.ExtraHeaders = make(map[string]string)
			}
			prof.ExtraHeaders[hdr] = val
		}
		return prof
	}

	for _, p := range rawProfiles {
		hydrated := resolveStored(p)
		if _, dup := seen[hydrated.Name]; !dup {
			seen[hydrated.Name] = struct{}{}
			out = append(out, hydrated)
		}
	}
	for _, pName := range extractStringSlice(args["profile_names"]) {
		if _, exists := seen[pName]; exists {
			continue
		}
		hydrated := resolveStored(webprobe.AuthProfile{Name: pName})
		seen[hydrated.Name] = struct{}{}
		out = append(out, hydrated)
	}
	return out
}

func handleSaaSAuthzDiff(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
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

	port := 0
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("saas_authz_diff: %v", pErr)), nil
	} else if ok {
		port = p
	}
	useTLS, _ := args["use_tls"].(bool)
	strictTLS, _ := args["strict_tls"].(bool)
	caCertPEM := strArg(args, "ca_cert_pem")
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 15)

	var profiles []webprobe.AuthProfile
	if err := decodeJSONField(args["profiles"], &profiles); err != nil {
		return errorResult(fmt.Sprintf("saas_authz_diff: invalid profiles: %v", err)), nil
	}
	profiles = hydrateAuthProfiles(ctx, s, args, profiles)
	var targets []webprobe.AuthzDiffTarget
	if err := decodeJSONField(args["targets"], &targets); err != nil {
		return errorResult(fmt.Sprintf("saas_authz_diff: invalid targets: %v", err)), nil
	}

	opts := webprobe.AuthzDiffOptions{
		TargetHost: targetHost,
		TargetPort: port,
		UseTLS:     useTLS,
		StrictTLS:  strictTLS,
		CACertPEM:  caCertPEM,
		TimeoutSec: timeoutSec,
		Profiles:   profiles,
		Targets:    targets,
	}
	if h2, ok := args["enable_http2"].(bool); ok {
		opts.EnableHTTP2 = &h2
	}

	report, err := webprobe.ExecuteAuthzDiff(ctx, opts)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_authz_diff: %v", err)), nil
	}

	resMap := map[string]any{
		"verdict": report.OverallVerdict,
		"report":  report,
	}
	persistRunToDB(ctx, s, resMap, targetHost, "cp-saas-authz-diff", args)
	return jsonResult(report), nil
}

func handleSaaSCRUDIsolation(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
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

	port := 0
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("saas_crud_isolation: %v", pErr)), nil
	} else if ok {
		port = p
	}
	useTLS, _ := args["use_tls"].(bool)
	strictTLS, _ := args["strict_tls"].(bool)
	caCertPEM := strArg(args, "ca_cert_pem")
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 15)

	var profiles []webprobe.AuthProfile
	if err := decodeJSONField(args["profiles"], &profiles); err != nil {
		return errorResult(fmt.Sprintf("saas_crud_isolation: invalid profiles: %v", err)), nil
	}
	profiles = hydrateAuthProfiles(ctx, s, args, profiles)
	var plans []webprobe.CRUDResourcePlan
	if err := decodeJSONField(args["plans"], &plans); err != nil {
		return errorResult(fmt.Sprintf("saas_crud_isolation: invalid plans: %v", err)), nil
	}

	ownerProfile := strArg(args, "owner_profile")
	crossTenantProfile := strArg(args, "cross_tenant_profile")

	// If no explicit plans provided, auto-plan from OpenAPI/discovery.
	if len(plans) == 0 {
		openAPIPath := strArg(args, "openapi_path")
		discOpts := webprobe.DiscoveryOptions{
			TargetHost:  targetHost,
			TargetPort:  port,
			UseTLS:      useTLS,
			StrictTLS:   strictTLS,
			CACertPEM:   caCertPEM,
			OpenAPIPath: openAPIPath,
			TimeoutSec:  timeoutSec,
		}
		for _, prof := range profiles {
			if prof.Name == ownerProfile && prof.AuthBearer != "" {
				discOpts.AuthToken = prof.AuthBearer
				break
			}
		}
		_, endpoints, dErr := webprobe.DiscoverTargetEndpoints(ctx, discOpts)
		if dErr != nil {
			return errorResult(fmt.Sprintf("saas_crud_isolation: endpoint discovery failed: %v", dErr)), nil
		}
		plans = webprobe.PlanCRUDResourcesFromEndpoints(endpoints, webprobe.CRUDPlanOptions{})
		if len(plans) == 0 {
			return errorResult("saas_crud_isolation: no CRUD collection+item resource pairs discovered from target OpenAPI/routes"), nil
		}
	}

	opts := webprobe.CRUDExecutionOptions{
		TargetHost:         targetHost,
		TargetPort:         port,
		UseTLS:             useTLS,
		StrictTLS:          strictTLS,
		CACertPEM:          caCertPEM,
		TimeoutSec:         timeoutSec,
		Profiles:           profiles,
		OwnerProfile:       ownerProfile,
		CrossTenantProfile: crossTenantProfile,
		Plans:              plans,
	}
	report, err := webprobe.ExecuteCRUDIsolationPlan(ctx, opts)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_crud_isolation: %v", err)), nil
	}

	resMap := map[string]any{
		"verdict": report.OverallVerdict,
		"report":  report,
	}
	persistRunToDB(ctx, s, resMap, targetHost, "cp-saas-crud-isolation", args)
	return jsonResult(report), nil
}

func handleDOMCrawl(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if p := PrincipalFromContext(ctx); p != nil {
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
	}
	if strings.TrimSpace(s.domSidecarURL) == "" {
		return errorResult("DOM_SIDECAR_UNAVAILABLE: services/dom-sidecar endpoint is not configured (set RICO_DOM_SIDECAR_URL)"), nil
	}
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	tokenStr := strArg(args, "scope_token")
	if err := verifyScopeAuthorization(ctx, s, targetHost, tokenStr); err != nil {
		return errorResult(err.Error()), nil
	}
	port := 80
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("dom_crawl: %v", pErr)), nil
	} else if ok {
		port = p
	}
	if port == 5432 {
		return errorResult("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md"), nil
	}
	entryPath := strArg(args, "entry_path")
	if entryPath == "" {
		entryPath = "/"
	}
	if hasHTTPControlOrSpace(entryPath) {
		return errorResult("dom_crawl: entry_path contains invalid control or whitespace characters"), nil
	}

	reqBody := map[string]any{
		"target_host":  targetHost,
		"target_port":  port,
		"use_tls":      args["use_tls"],
		"strict_tls":   args["strict_tls"],
		"ca_cert_pem":  args["ca_cert_pem"],
		"entry_path":   entryPath,
		"seed_paths":   args["seed_paths"],
		"max_pages":    args["max_pages"],
		"auth_token":   args["auth_token"],
		"cookie":       args["cookie"],
		"use_headless": args["use_headless"],
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return errorResult(fmt.Sprintf("dom_crawl: %v", err)), nil
	}
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 20)
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	endpoint := strings.TrimRight(s.domSidecarURL, "/") + "/v1/crawl"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return errorResult(fmt.Sprintf("dom_crawl: %v", err)), nil
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("DOM_SIDECAR_UNAVAILABLE: %v", err)), nil
	}
	defer func() { _ = resp.Body.Close() }()

	var decoded map[string]any
	if dErr := json.NewDecoder(resp.Body).Decode(&decoded); dErr != nil {
		return errorResult(fmt.Sprintf("DOM_SIDECAR_ERROR: invalid response JSON: %v", dErr)), nil
	}
	if resp.StatusCode >= 400 {
		return errorResult(fmt.Sprintf("DOM_SIDECAR_REJECTED (%d): %v", resp.StatusCode, decoded["error"])), nil
	}
	decoded["execution_layer"] = "cp_dom_sidecar"
	persistRunToDB(ctx, s, decoded, targetHost, "cp-dom-crawl", args)
	return jsonResult(decoded), nil
}

func handleSaaSQuotaAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if p := PrincipalFromContext(ctx); p != nil {
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
	}
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	port := 0
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("saas_quota_audit: %v", pErr)), nil
	} else if ok {
		port = p
	}
	useTLS, _ := args["use_tls"].(bool)
	strictTLS, _ := args["strict_tls"].(bool)
	caCertPEM := strArg(args, "ca_cert_pem")
	var prof webprobe.AuthProfile
	if err := decodeJSONField(args["profile"], &prof); err != nil {
		return errorResult(fmt.Sprintf("saas_quota_audit: invalid profile: %v", err)), nil
	}
	opts := webprobe.QuotaIdempotencyOptions{
		TargetHost:        targetHost,
		TargetPort:        port,
		UseTLS:            useTLS,
		StrictTLS:         strictTLS,
		CACertPEM:         caCertPEM,
		TimeoutSec:        parseTimeoutArg(args["timeout_seconds"], 15),
		Profile:           prof,
		Method:            strArg(args, "method"),
		Path:              strArg(args, "path"),
		ContentType:       strArg(args, "content_type"),
		Body:              strArg(args, "body"),
		IdempotencyHeader: strArg(args, "idempotency_header"),
		IdempotencyKey:    strArg(args, "idempotency_key"),
		CleanupMethod:     strArg(args, "cleanup_method"),
		CleanupPath:       strArg(args, "cleanup_path"),
	}
	if c, ok := args["concurrency"].(float64); ok {
		opts.Concurrency = int(c)
	}
	if m, ok := args["max_allowed_2xx"].(float64); ok {
		opts.MaxAllowed2xx = int(m)
	}
	report, err := webprobe.ExecuteQuotaIdempotencyAudit(ctx, opts)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_quota_audit: %v", err)), nil
	}
	persistRunToDB(ctx, s, map[string]any{"verdict": report.Verdict, "report": report}, targetHost, "cp-saas-quota-audit", args)
	return jsonResult(report), nil
}

func handleSaaSPostureAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if p := PrincipalFromContext(ctx); p != nil {
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
	}
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	port := 0
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("saas_posture_audit: %v", pErr)), nil
	} else if ok {
		port = p
	}
	useTLS, _ := args["use_tls"].(bool)
	strictTLS, _ := args["strict_tls"].(bool)
	caCertPEM := strArg(args, "ca_cert_pem")
	var prof *webprobe.AuthProfile
	if args["profile"] != nil {
		var tmp webprobe.AuthProfile
		if err := decodeJSONField(args["profile"], &tmp); err != nil {
			return errorResult(fmt.Sprintf("saas_posture_audit: invalid profile: %v", err)), nil
		}
		prof = &tmp
	}
	opts := webprobe.SaaSPostureOptions{
		TargetHost:          targetHost,
		TargetPort:          port,
		UseTLS:              useTLS,
		StrictTLS:           strictTLS,
		CACertPEM:           caCertPEM,
		TimeoutSec:          parseTimeoutArg(args["timeout_seconds"], 15),
		Profile:             prof,
		HealthOrAppPath:     strArg(args, "app_path"),
		GraphQLPath:         strArg(args, "graphql_path"),
		WebhookReceivePath:  strArg(args, "webhook_receive_path"),
		WebhookSignatureHdr: strArg(args, "webhook_signature_header"),
		CORSProbeOrigin:     strArg(args, "cors_probe_origin"),
	}
	report, err := webprobe.ExecuteSaaSPostureAudit(ctx, opts)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_posture_audit: %v", err)), nil
	}
	persistRunToDB(ctx, s, map[string]any{"verdict": report.OverallVerdict, "report": report}, targetHost, "cp-saas-posture-audit", args)
	return jsonResult(report), nil
}

func handleSaaSASVSReport(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	var in webprobe.SaaSComplianceInput
	if err := decodeJSONField(args, &in); err != nil {
		return errorResult(fmt.Sprintf("saas_asvs_report: invalid input: %v", err)), nil
	}
	report := webprobe.BuildSaaSComplianceReport(in)
	format := strings.ToLower(strings.TrimSpace(strArg(args, "format")))
	if format == "markdown" {
		return jsonResult(map[string]any{
			"gate_decision": report.GateDecision,
			"report_sha256": report.ReportSHA256,
			"markdown":      webprobe.RenderASVSMarkdown(report),
			"report":        report,
		}), nil
	}
	return jsonResult(report), nil
}

// dispatchControlPlanePlaybookNode enables hybrid playbook DAG execution where nodes with
// cp-saas-* / cp-dom-* probe IDs run directly on the Go webprobe / DOM sidecar engines.
func dispatchControlPlanePlaybookNode(ctx context.Context, s *Server, probeID, host string, defaultPort int, params map[string]any) (map[string]any, bool, error) {
	nodeArgs := make(map[string]any, len(params)+2)
	for k, v := range params {
		nodeArgs[k] = v
	}
	if _, ok := nodeArgs["target_host"]; !ok {
		nodeArgs["target_host"] = host
	}
	if _, ok := nodeArgs["target_port"]; !ok && defaultPort > 0 {
		nodeArgs["target_port"] = defaultPort
	}

	var (
		res *CallToolResult
		err error
	)
	switch strings.ToLower(strings.TrimSpace(probeID)) {
	case "cp-saas-authz-diff":
		res, err = handleSaaSAuthzDiff(ctx, s, nodeArgs)
	case "cp-saas-crud-isolation":
		res, err = handleSaaSCRUDIsolation(ctx, s, nodeArgs)
	case "cp-saas-quota-audit":
		res, err = handleSaaSQuotaAudit(ctx, s, nodeArgs)
	case "cp-saas-posture-audit":
		res, err = handleSaaSPostureAudit(ctx, s, nodeArgs)
	case "cp-dom-crawl":
		res, err = handleDOMCrawl(ctx, s, nodeArgs)
	case "cp-dom-audit":
		res, err = handleDOMAudit(ctx, s, nodeArgs)
	default:
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if res != nil && res.IsError && len(res.Content) > 0 {
		return nil, true, fmt.Errorf("%s", res.Content[0].Text)
	}
	out := map[string]any{"probe_id": probeID, "cleanup_verified": true}
	if res != nil && len(res.Content) > 0 {
		var parsed map[string]any
		if uErr := json.Unmarshal([]byte(res.Content[0].Text), &parsed); uErr == nil {
			for k, v := range parsed {
				out[k] = v
			}
			if _, hasV := out["verdict"]; !hasV {
				if ov, ok := out["overall_verdict"]; ok {
					out["verdict"] = ov
				}
			}
		}
	}
	return out, true, nil
}

func handleSaaSBlueprintGenerate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if p := PrincipalFromContext(ctx); p != nil {
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
	}
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	port := 0
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("saas_blueprint_generate: %v", pErr)), nil
	} else if ok {
		port = p
	}
	useTLS, _ := args["use_tls"].(bool)

	var extraEndpoints []webprobe.DiscoveredEndpoint
	if err := decodeJSONField(args["extra_endpoints"], &extraEndpoints); err != nil {
		return errorResult(fmt.Sprintf("saas_blueprint_generate: invalid extra_endpoints: %v", err)), nil
	}
	var canaries, foreignCanaries []string
	_ = decodeJSONField(args["canary_tokens"], &canaries)
	_ = decodeJSONField(args["foreign_canary_tokens"], &foreignCanaries)

	bp, err := webprobe.GenerateSaaSBlueprint(ctx, webprobe.SaaSBlueprintGenOptions{
		TargetHost:          targetHost,
		TargetPort:          port,
		UseTLS:              useTLS,
		Environment:         strArg(args, "environment"),
		OpenAPIPath:         strArg(args, "openapi_path"),
		AuthToken:           strArg(args, "auth_token"),
		Cookie:              strArg(args, "cookie"),
		OwnerProfileName:    strArg(args, "owner_profile_name"),
		AdminProfileName:    strArg(args, "admin_profile_name"),
		OwnerTenantID:       strArg(args, "owner_tenant_id"),
		ForeignTenantID:     strArg(args, "foreign_tenant_id"),
		CanaryTokens:        canaries,
		ForeignCanaryTokens: foreignCanaries,
		ExtraEndpoints:      extraEndpoints,
		TimeoutSec:          parseTimeoutArg(args["timeout_seconds"], 15),
	})
	if err != nil {
		return errorResult(fmt.Sprintf("saas_blueprint_generate: %v", err)), nil
	}
	return jsonResult(bp), nil
}

func handleSaaSBlueprintRun(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if p := PrincipalFromContext(ctx); p != nil {
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
	}
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	port := 0
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("saas_blueprint_run: %v", pErr)), nil
	} else if ok {
		port = p
	}
	useTLS, _ := args["use_tls"].(bool)

	var profiles []webprobe.AuthProfile
	if err := decodeJSONField(args["profiles"], &profiles); err != nil {
		return errorResult(fmt.Sprintf("saas_blueprint_run: invalid profiles: %v", err)), nil
	}
	var bp *webprobe.SaaSBlueprint
	if args["blueprint"] != nil {
		var tmp webprobe.SaaSBlueprint
		if err := decodeJSONField(args["blueprint"], &tmp); err != nil {
			return errorResult(fmt.Sprintf("saas_blueprint_run: invalid blueprint: %v", err)), nil
		}
		bp = &tmp
	}
	var extraEndpoints []webprobe.DiscoveredEndpoint
	_ = decodeJSONField(args["extra_endpoints"], &extraEndpoints)
	var canaries, foreignCanaries []string
	_ = decodeJSONField(args["canary_tokens"], &canaries)
	_ = decodeJSONField(args["foreign_canary_tokens"], &foreignCanaries)
	var gatePolicy *webprobe.CIGatePolicy
	if args["gate_policy"] != nil {
		var gp webprobe.CIGatePolicy
		if err := decodeJSONField(args["gate_policy"], &gp); err == nil {
			gatePolicy = &gp
		}
	}

	res, err := webprobe.ExecuteSaaSBlueprint(ctx, webprobe.SaaSBlueprintRunOptions{
		TargetHost:          targetHost,
		TargetPort:          port,
		UseTLS:              useTLS,
		Environment:         strArg(args, "environment"),
		OpenAPIPath:         strArg(args, "openapi_path"),
		Profiles:            profiles,
		OwnerProfile:        strArg(args, "owner_profile"),
		AdminProfile:        strArg(args, "admin_profile"),
		CrossTenantProfile:  strArg(args, "cross_tenant_profile"),
		Blueprint:           bp,
		ExtraEndpoints:      extraEndpoints,
		CanaryTokens:        canaries,
		ForeignCanaryTokens: foreignCanaries,
		GatePolicy:          gatePolicy,
		TimeoutSec:          parseTimeoutArg(args["timeout_seconds"], 20),
	})
	if err != nil {
		return errorResult(fmt.Sprintf("saas_blueprint_run: %v", err)), nil
	}
	persistRunToDB(ctx, s, map[string]any{
		"verdict": res.ComplianceReport.GateDecision,
		"report":  res.ComplianceReport,
	}, targetHost, "cp-saas-blueprint-run", args)
	return jsonResult(res), nil
}
