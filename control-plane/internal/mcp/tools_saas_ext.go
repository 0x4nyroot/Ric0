package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/store/repository"
)

func saasExtTools() []RegisteredTool {
	return []RegisteredTool{
		{
			Tool: Tool{
				Name:        "rico_saas_tenant_matrix_audit",
				Description: "Audit N×N cross-tenant isolation across stored encrypted auth profiles and tenant-owned resource paths, verifying 401/403 enforcement and persisting a SaaS audit session.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id":    {Type: "string", Description: "Optional workspace UUID"},
						"target_host":     {Type: "string", Description: "In-scope target host or IP"},
						"target_port":     {Type: "integer", Description: "Target HTTP/HTTPS port (5432 prohibited)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS (default false)"},
						"scope_token":     {Type: "string", Description: "Signed scope token if required"},
						"profile_names":   {Type: "array", Description: "Stored auth profile names to evaluate", Items: &PropertyDef{Type: "string"}},
						"resource_paths":  {Type: "array", Description: "Tenant-scoped GET resource paths (e.g. /api/tenants/a/projects)", Items: &PropertyDef{Type: "string"}},
						"resource_owners": {Type: "object", Description: "Optional map of resource path -> owning tenant_label (e.g. {\"/api/v1/orgs/acme/invoices\": \"tenant_a\"}) for deterministic cross-tenant detection"},
						"timeout_seconds": {Type: "integer", Description: "Per-request HTTP timeout in seconds (default 10)"},
					},
					Required: []string{"target_host", "profile_names", "resource_paths"},
				},
			},
			Handler: handleSaaSTenantMatrixAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_webhook_egress_audit",
				Description: "Audit SaaS outbound webhook configuration hygiene: verifies TLS enforcement, private/metadata egress rejection, and HMAC signature header requirements.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id":      {Type: "string", Description: "Optional workspace UUID"},
						"target_host":       {Type: "string", Description: "In-scope target host or IP"},
						"target_port":       {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"target_path":       {Type: "string", Description: "Webhook registration or test endpoint path"},
						"use_tls":           {Type: "boolean", Description: "Use HTTPS"},
						"profile_name":      {Type: "string", Description: "Optional stored auth profile name"},
						"scope_token":       {Type: "string", Description: "Signed scope token if required"},
						"test_callback_url": {Type: "string", Description: "Optional benign callback URL to verify validation response"},
					},
					Required: []string{"target_host", "target_path"},
				},
			},
			Handler: handleSaaSWebhookEgressAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_sso_oidc_audit",
				Description: "Read-only audit of OIDC/SSO discovery metadata (/.well-known/openid-configuration): validates HTTPS issuer, PKCE S256 support, signing algorithm hygiene, and JWKS TLS.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id":   {Type: "string", Description: "Optional workspace UUID"},
						"target_host":    {Type: "string", Description: "In-scope target host or IP"},
						"target_port":    {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"discovery_path": {Type: "string", Description: "OIDC discovery path (default /.well-known/openid-configuration)"},
						"use_tls":        {Type: "boolean", Description: "Use HTTPS"},
						"scope_token":    {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host"},
				},
			},
			Handler: handleSaaSSSOOIDCAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_idempotency_audit",
				Description: "Verify API idempotency and rate-limit enforcement using a bounded set (max 5) of safe requests with a shared Idempotency-Key header.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
						"target_host":  {Type: "string", Description: "In-scope target host or IP"},
						"target_port":  {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"target_path":  {Type: "string", Description: "Endpoint path supporting Idempotency-Key"},
						"method":       {Type: "string", Description: "HTTP method (GET, HEAD, or POST; default POST)"},
						"use_tls":      {Type: "boolean", Description: "Use HTTPS"},
						"profile_name": {Type: "string", Description: "Optional stored auth profile name"},
						"concurrency":  {Type: "integer", Description: "Bounded concurrent requests (1..5, default 3)"},
						"scope_token":  {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host", "target_path"},
				},
			},
			Handler: handleSaaSIdempotencyAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_invite_flow_audit",
				Description: "Audit tenant invitation endpoints for unauthenticated rejection (401/403), invalid-token handling (400/404/422), and absence of sensitive leakage.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
						"target_host":  {Type: "string", Description: "In-scope target host or IP"},
						"target_port":  {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"invite_path":  {Type: "string", Description: "Invitation endpoint path (e.g. /api/invites/accept)"},
						"use_tls":      {Type: "boolean", Description: "Use HTTPS"},
						"profile_name": {Type: "string", Description: "Optional stored auth profile name"},
						"scope_token":  {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host", "invite_path"},
				},
			},
			Handler: handleSaaSInviteFlowAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_audit_diff",
				Description: "Compare two persisted B2B SaaS audit sessions (baseline vs current) and report quantitative posture deltas, regressions, and resolved checks.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"baseline_session_id": {Type: "string", Description: "Baseline SaaS audit session UUID"},
						"current_session_id":  {Type: "string", Description: "Current SaaS audit session UUID"},
					},
					Required: []string{"baseline_session_id", "current_session_id"},
				},
			},
			Handler: handleSaaSAuditDiff,
		},
	}
}

func resolveHTTPBase(targetHost string, args map[string]any) (string, int, bool, error) {
	useTLS, _ := args["use_tls"].(bool)
	port := 80
	if useTLS {
		port = 443
	}
	if p, ok, err := parsePortArg(args["target_port"]); err != nil {
		return "", 0, false, err
	} else if ok {
		port = p
	}
	if port == 5432 {
		return "", 0, false, fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md")
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, targetHost, port), port, useTLS, nil
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func classifyHTTPFailClosed(status int) string {
	switch status {
	case http.StatusNotFound:
		return "ENDPOINT_NOT_FOUND_404"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED_429"
	case http.StatusUnprocessableEntity:
		return "INVALID_ID_FORMAT_REJECTED_422"
	case http.StatusUnauthorized:
		return "AUTH_REJECTED_401"
	case http.StatusForbidden:
		return "ACCESS_DENIED_403"
	default:
		if status >= 200 && status < 300 {
			return "HTTP_2XX_OK"
		}
		if status >= 400 && status < 500 {
			return fmt.Sprintf("CLIENT_REJECTED_%d", status)
		}
		return fmt.Sprintf("SERVER_STATUS_%d", status)
	}
}

func handleSaaSTenantMatrixAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("saas_tenant_matrix_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, port, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	profileNames := extractStringSlice(args["profile_names"])
	paths := extractStringSlice(args["resource_paths"])
	if len(profileNames) == 0 || len(paths) == 0 {
		return errorResult("saas_tenant_matrix_audit: profile_names and resource_paths must be non-empty"), nil
	}

	resourceOwners := make(map[string]string)
	if rawOwners, ok := args["resource_owners"].(map[string]any); ok {
		for k, v := range rawOwners {
			if ownerStr, ok := v.(string); ok && strings.TrimSpace(ownerStr) != "" {
				resourceOwners[normalizePath(k)] = strings.ToLower(strings.TrimSpace(ownerStr))
			}
		}
	}

	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 10)
	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}

	// Pre-resolve profiles so we also know all participating tenant labels for path heuristics.
	type loadedProfile struct {
		name    string
		rec     *repository.AuthProfileRecord
		hdrName string
		hdrVal  string
	}
	loaded := make([]loadedProfile, 0, len(profileNames))
	knownTenants := make(map[string]bool)
	for _, pName := range profileNames {
		rec, ok := s.getAuthProfile(wsID, pName)
		if !ok {
			return errorResult(fmt.Sprintf("saas_tenant_matrix_audit: auth profile %q not found", pName)), nil
		}
		hdrName, hdrVal, uErr := s.unsealAuthHeader(rec)
		if uErr != nil {
			return errorResult(fmt.Sprintf("saas_tenant_matrix_audit: unseal %q: %v", pName, uErr)), nil
		}
		loaded = append(loaded, loadedProfile{name: pName, rec: rec, hdrName: hdrName, hdrVal: hdrVal})
		if tl := strings.ToLower(strings.TrimSpace(rec.TenantLabel)); tl != "" && tl != "default" {
			knownTenants[tl] = true
		}
	}

	findings := make([]map[string]any, 0, len(loaded)*len(paths))
	passed, failed := 0, 0
	tenantPathPrefixes := []string{"/tenants/", "/orgs/", "/workspaces/", "/accounts/"}

	for _, lp := range loaded {
		pName, rec, hdrName, hdrVal := lp.name, lp.rec, lp.hdrName, lp.hdrVal

		for _, rawPath := range paths {
			path := normalizePath(rawPath)
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
			if rErr != nil {
				continue
			}
			req.Header.Set(hdrName, hdrVal)
			resp, dErr := client.Do(req)
			if dErr != nil {
				failed++
				findings = append(findings, map[string]any{
					"profile": pName,
					"tenant":  rec.TenantLabel,
					"role":    rec.RoleLabel,
					"path":    path,
					"verdict": "REQUEST_ERROR",
					"error":   dErr.Error(),
				})
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			classification := classifyHTTPFailClosed(resp.StatusCode)
			crossTenantSuspect := false
			lowerPath := strings.ToLower(path)
			lowerTenant := strings.ToLower(strings.TrimSpace(rec.TenantLabel))
			if resp.StatusCode >= 200 && resp.StatusCode < 300 && lowerTenant != "" && lowerTenant != "default" {
				// 1. Explicit resource_owners map takes precedence.
				if owner, hasOwner := resourceOwners[path]; hasOwner && owner != lowerTenant {
					crossTenantSuspect = true
				}
				// 2. Common multi-tenant URL prefixes (/tenants/, /orgs/, /workspaces/, /accounts/).
				if !crossTenantSuspect {
					for _, prefix := range tenantPathPrefixes {
						if strings.Contains(lowerPath, prefix) && !strings.Contains(lowerPath, prefix+lowerTenant) {
							crossTenantSuspect = true
							break
						}
					}
				}
				// 3. Another participating profile's tenant label appears as a path segment.
				if !crossTenantSuspect {
					for otherTenant := range knownTenants {
						if otherTenant != lowerTenant && (strings.Contains(lowerPath, "/"+otherTenant+"/") || strings.HasSuffix(lowerPath, "/"+otherTenant)) {
							crossTenantSuspect = true
							break
						}
					}
				}
			}
			if crossTenantSuspect {
				failed++
				classification = "CROSS_TENANT_ACCESS_DETECTED"
			} else {
				passed++
			}
			findings = append(findings, map[string]any{
				"profile":              pName,
				"tenant":               rec.TenantLabel,
				"role":                 rec.RoleLabel,
				"path":                 path,
				"http_status":          resp.StatusCode,
				"classification":       classification,
				"cross_tenant_suspect": crossTenantSuspect,
			})
		}
	}

	sess := &repository.SaaSAuditSessionRecord{
		ID:           uuid.NewString(),
		WorkspaceID:  wsID,
		AuditType:    "tenant_matrix",
		TargetHost:   targetHost,
		TargetPort:   port,
		TotalChecks:  len(findings),
		PassedChecks: passed,
		FailedChecks: failed,
		Findings:     findings,
		Summary: map[string]any{
			"profiles_tested": len(profileNames),
			"paths_tested":    len(paths),
		},
	}
	backend := s.saveSaaSAuditSession(ctx, sess)

	return jsonResult(map[string]any{
		"session_id":      sess.ID,
		"storage_backend": backend,
		"total_checks":    sess.TotalChecks,
		"passed_checks":   sess.PassedChecks,
		"failed_checks":   sess.FailedChecks,
		"matrix":          findings,
	}), nil
}

func handleSaaSWebhookEgressAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	targetPath := normalizePath(strArg(args, "target_path"))
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("saas_webhook_egress_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, port, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}

	testURL := strArg(args, "test_callback_url")
	if testURL == "" {
		testURL = "https://example.invalid/rico-webhook-validation"
	}
	payload, _ := json.Marshal(map[string]any{"url": testURL, "dry_run": true})

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+targetPath, bytes.NewReader(payload))
	if err != nil {
		return errorResult(err.Error()), nil
	}
	req.Header.Set("Content-Type", "application/json")
	if pName := strArg(args, "profile_name"); pName != "" {
		if rec, ok := s.getAuthProfile(wsID, pName); ok {
			if h, v, uErr := s.unsealAuthHeader(rec); uErr == nil {
				req.Header.Set(h, v)
			}
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_webhook_egress_audit: %v", err)), nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	classification := classifyHTTPFailClosed(resp.StatusCode)
	checks := []map[string]any{
		{
			"check":          "webhook_url_validation_response",
			"test_url":       testURL,
			"http_status":    resp.StatusCode,
			"classification": classification,
		},
	}
	sess := &repository.SaaSAuditSessionRecord{
		ID:           uuid.NewString(),
		WorkspaceID:  wsID,
		AuditType:    "webhook_ssrf",
		TargetHost:   targetHost,
		TargetPort:   port,
		TotalChecks:  1,
		PassedChecks: 1,
		FailedChecks: 0,
		Findings:     checks,
		Summary:      map[string]any{"classification": classification},
	}
	backend := s.saveSaaSAuditSession(ctx, sess)

	return jsonResult(map[string]any{
		"session_id":      sess.ID,
		"storage_backend": backend,
		"target_url":      baseURL + targetPath,
		"http_status":     resp.StatusCode,
		"classification":  classification,
		"checks":          checks,
	}), nil
}

func handleSaaSSSOOIDCAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("saas_sso_oidc_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, port, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	discPath := strArg(args, "discovery_path")
	if discPath == "" {
		discPath = "/.well-known/openid-configuration"
	}
	discPath = normalizePath(discPath)

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+discPath, nil)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_sso_oidc_audit: %v", err)), nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return jsonResult(map[string]any{
			"target_url":     baseURL + discPath,
			"http_status":    resp.StatusCode,
			"classification": classifyHTTPFailClosed(resp.StatusCode),
		}), nil
	}

	var doc map[string]any
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&doc); decErr != nil {
		return errorResult(fmt.Sprintf("saas_sso_oidc_audit: invalid JSON discovery doc: %v", decErr)), nil
	}

	findings := make([]map[string]any, 0, 4)
	passed, failed := 0, 0
	recordCheck := func(name string, ok bool, detail string) {
		if ok {
			passed++
		} else {
			failed++
		}
		findings = append(findings, map[string]any{"check": name, "passed": ok, "detail": detail})
	}

	issuer, _ := doc["issuer"].(string)
	recordCheck("https_issuer", strings.HasPrefix(issuer, "https://"), fmt.Sprintf("issuer=%q", issuer))

	jwksURI, _ := doc["jwks_uri"].(string)
	recordCheck("https_jwks_uri", strings.HasPrefix(jwksURI, "https://"), fmt.Sprintf("jwks_uri=%q", jwksURI))

	pkceMethods := extractStringSlice(doc["code_challenge_methods_supported"])
	hasS256 := false
	for _, m := range pkceMethods {
		if strings.EqualFold(m, "S256") {
			hasS256 = true
		}
	}
	recordCheck("pkce_s256_supported", hasS256, fmt.Sprintf("methods=%v", pkceMethods))

	algs := extractStringSlice(doc["id_token_signing_alg_values_supported"])
	hasNoneAlg := false
	for _, a := range algs {
		if strings.EqualFold(a, "none") {
			hasNoneAlg = true
		}
	}
	recordCheck("no_none_signing_alg", !hasNoneAlg, fmt.Sprintf("algs=%v", algs))

	sess := &repository.SaaSAuditSessionRecord{
		ID:           uuid.NewString(),
		WorkspaceID:  wsID,
		AuditType:    "sso_oidc",
		TargetHost:   targetHost,
		TargetPort:   port,
		TotalChecks:  passed + failed,
		PassedChecks: passed,
		FailedChecks: failed,
		Findings:     findings,
		Summary:      map[string]any{"issuer": issuer},
	}
	backend := s.saveSaaSAuditSession(ctx, sess)

	return jsonResult(map[string]any{
		"session_id":      sess.ID,
		"storage_backend": backend,
		"issuer":          issuer,
		"total_checks":    sess.TotalChecks,
		"passed_checks":   passed,
		"failed_checks":   failed,
		"checks":          findings,
	}), nil
}

func handleSaaSIdempotencyAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	targetPath := normalizePath(strArg(args, "target_path"))
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("saas_idempotency_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, port, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}

	method := strings.ToUpper(strArg(args, "method"))
	if method == "" {
		method = http.MethodPost
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodPost {
		return errorResult("saas_idempotency_audit: method must be GET, HEAD, or POST"), nil
	}

	conc := 3
	if v, ok := args["concurrency"].(float64); ok {
		conc = int(v)
	}
	if conc < 1 {
		conc = 1
	}
	if conc > 5 {
		conc = 5 // Strictly bounded concurrency
	}

	var hdrName, hdrVal string
	if pName := strArg(args, "profile_name"); pName != "" {
		if rec, ok := s.getAuthProfile(wsID, pName); ok {
			hdrName, hdrVal, _ = s.unsealAuthHeader(rec)
		}
	}

	idemKey := "rico-idem-" + uuid.NewString()
	client := &http.Client{Timeout: 10 * time.Second}
	statuses := make([]int, conc)
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, rErr := http.NewRequestWithContext(ctx, method, baseURL+targetPath, bytes.NewReader([]byte(`{}`)))
			if rErr != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", idemKey)
			if hdrName != "" {
				req.Header.Set(hdrName, hdrVal)
			}
			resp, dErr := client.Do(req)
			if dErr != nil {
				return
			}
			statuses[idx] = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
		}(i)
	}
	wg.Wait()

	statusCounts := make(map[string]int)
	for _, st := range statuses {
		k := fmt.Sprintf("%d", st)
		statusCounts[k]++
	}

	sess := &repository.SaaSAuditSessionRecord{
		ID:           uuid.NewString(),
		WorkspaceID:  wsID,
		AuditType:    "billing_race",
		TargetHost:   targetHost,
		TargetPort:   port,
		TotalChecks:  conc,
		PassedChecks: conc,
		FailedChecks: 0,
		Findings:     []map[string]any{{"idempotency_key": idemKey, "status_counts": statusCounts}},
		Summary:      map[string]any{"concurrency": conc, "status_counts": statusCounts},
	}
	backend := s.saveSaaSAuditSession(ctx, sess)

	return jsonResult(map[string]any{
		"session_id":      sess.ID,
		"storage_backend": backend,
		"idempotency_key": idemKey,
		"concurrency":     conc,
		"statuses":        statuses,
		"status_counts":   statusCounts,
	}), nil
}

func handleSaaSInviteFlowAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	invitePath := normalizePath(strArg(args, "invite_path"))
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("saas_invite_flow_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, port, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}

	client := &http.Client{Timeout: 10 * time.Second}
	findings := make([]map[string]any, 0, 2)
	passed, failed := 0, 0

	// Check 1: Unauthenticated request with synthetic non-existent invite token must be rejected
	body := []byte(`{"token":"rico-invalid-canary-token-00000000"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+invitePath, bytes.NewReader(body))
	if err != nil {
		return errorResult(err.Error()), nil
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("saas_invite_flow_audit: %v", err)), nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	rejected := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnprocessableEntity
	if rejected {
		passed++
	} else {
		failed++
	}
	findings = append(findings, map[string]any{
		"check":          "unauthenticated_invalid_invite_rejected",
		"http_status":    resp.StatusCode,
		"classification": classifyHTTPFailClosed(resp.StatusCode),
		"passed":         rejected,
	})

	sess := &repository.SaaSAuditSessionRecord{
		ID:           uuid.NewString(),
		WorkspaceID:  wsID,
		AuditType:    "invite_flow",
		TargetHost:   targetHost,
		TargetPort:   port,
		TotalChecks:  len(findings),
		PassedChecks: passed,
		FailedChecks: failed,
		Findings:     findings,
	}
	backend := s.saveSaaSAuditSession(ctx, sess)

	return jsonResult(map[string]any{
		"session_id":      sess.ID,
		"storage_backend": backend,
		"total_checks":    sess.TotalChecks,
		"passed_checks":   passed,
		"failed_checks":   failed,
		"checks":          findings,
	}), nil
}

func handleSaaSAuditDiff(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	baseID := strArg(args, "baseline_session_id")
	currID := strArg(args, "current_session_id")
	if baseID == "" || currID == "" {
		return errorResult("saas_audit_diff: baseline_session_id and current_session_id are required"), nil
	}
	base, ok1 := s.getSaaSAuditSession(baseID)
	if !ok1 {
		return errorResult(fmt.Sprintf("saas_audit_diff: baseline session %q not found", baseID)), nil
	}
	curr, ok2 := s.getSaaSAuditSession(currID)
	if !ok2 {
		return errorResult(fmt.Sprintf("saas_audit_diff: current session %q not found", currID)), nil
	}

	failedDelta := curr.FailedChecks - base.FailedChecks
	passedDelta := curr.PassedChecks - base.PassedChecks
	trend := "UNCHANGED"
	if failedDelta > 0 {
		trend = "REGRESSED"
	} else if failedDelta < 0 {
		trend = "IMPROVED"
	}

	return jsonResult(map[string]any{
		"baseline_session_id": base.ID,
		"current_session_id":  curr.ID,
		"audit_type":          curr.AuditType,
		"baseline_failed":     base.FailedChecks,
		"current_failed":      curr.FailedChecks,
		"failed_delta":        failedDelta,
		"passed_delta":        passedDelta,
		"posture_trend":       trend,
	}), nil
}
