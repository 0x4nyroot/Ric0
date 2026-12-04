package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/store/repository"
)

func governanceTools() []RegisteredTool {
	return []RegisteredTool{
		{
			Tool: Tool{
				Name:        "rico_scope_policy_upsert",
				Description: "Create or update a persistent fail-closed Scope Policy (CIDRs, hosts, ports, execution time window) in PostgreSQL (Port 5099). Strictly prohibits Port 5432.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"policy_id":        {Type: "string", Description: "Optional existing policy UUID to update"},
						"workspace_id":     {Type: "string", Description: "Optional workspace UUID"},
						"name":             {Type: "string", Description: "Human-readable scope policy name"},
						"description":      {Type: "string", Description: "Policy description"},
						"allowed_cidrs":    {Type: "array", Description: "Authorized RFC1918/loopback CIDR blocks", Items: &PropertyDef{Type: "string"}},
						"allowed_hosts":    {Type: "array", Description: "Authorized target hostnames", Items: &PropertyDef{Type: "string"}},
						"allowed_ports":    {Type: "array", Description: "Authorized target ports (5432 strictly prohibited)", Items: &PropertyDef{Type: "integer"}},
						"window_start_rfc": {Type: "string", Description: "Optional RFC3339 execution window start"},
						"window_end_rfc":   {Type: "string", Description: "Optional RFC3339 execution window end"},
						"is_active":        {Type: "boolean", Description: "Whether the policy is active (default true)"},
					},
					Required: []string{"name"},
				},
			},
			Handler: handleScopePolicyUpsert,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_policy_delete",
				Description: "Deactivate/delete a Scope Policy by ID so no further validations can bind to it (fail-closed).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"policy_id": {Type: "string", Description: "Scope Policy UUID to deactivate"},
						"reason":    {Type: "string", Description: "Audit reason for deactivation"},
					},
					Required: []string{"policy_id"},
				},
			},
			Handler: handleScopePolicyDelete,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_key_info",
				Description: "Inspect the active Ed25519 Scope Token signing public key, SHA-256 fingerprint, vault key ID, and fail-closed policy constraints.",
				InputSchema: ToolInputSchema{
					Type:       "object",
					Properties: map[string]PropertyDef{},
				},
			},
			Handler: handleScopeKeyInfo,
		},
		{
			Tool: Tool{
				Name:        "rico_rbac_principal_list",
				Description: "List configured MCP RBAC principals, their roles (viewer/operator/admin), workspace bounds, and zone restrictions (never returns raw tokens).",
				InputSchema: ToolInputSchema{
					Type:       "object",
					Properties: map[string]PropertyDef{},
				},
			},
			Handler: handleRBACPrincipalList,
		},
		{
			Tool: Tool{
				Name:        "rico_rbac_access_check",
				Description: "Perform a side-effect-free RBAC and Scope dry-run check for a given MCP tool name, role, target host, and workspace.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"tool_name":    {Type: "string", Description: "MCP tool name (e.g. rico_saas_tenant_matrix_audit)"},
						"role":         {Type: "string", Description: "Role to evaluate (viewer, operator, admin)"},
						"target_host":  {Type: "string", Description: "Optional target host/IP/CIDR to validate against scope"},
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
					},
					Required: []string{"tool_name"},
				},
			},
			Handler: handleRBACAccessCheck,
		},
		{
			Tool: Tool{
				Name:        "rico_workspace_summary",
				Description: "Summarize workspace governance posture: scope policies, encrypted auth profiles, SaaS audit sessions, schedules, webhooks, and DB Port 5099 status.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID filter"},
					},
				},
			},
			Handler: handleWorkspaceSummary,
		},
		{
			Tool: Tool{
				Name:        "rico_auth_profile_manage",
				Description: "Manage encrypted multi-role HTTP auth profiles (create/list/delete) using ChaCha20-Poly1305 encryption-at-rest. Never returns plaintext credentials.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"action":       {Type: "string", Description: "Action: create, list, or delete", Enum: []string{"create", "list", "delete"}},
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
						"name":         {Type: "string", Description: "Profile name (e.g. tenant_a_admin)"},
						"role_label":   {Type: "string", Description: "RBAC role label (e.g. admin, member, viewer)"},
						"tenant_label": {Type: "string", Description: "Tenant identifier (e.g. tenant_a, tenant_b)"},
						"auth_type":    {Type: "string", Description: "Auth mechanism", Enum: []string{"bearer", "cookie", "api_key", "basic", "custom_header", "oauth2"}},
						"header_name":  {Type: "string", Description: "HTTP header name (default Authorization or Cookie)"},
						"secret_value": {Type: "string", Description: "Raw credential value (sealed immediately with ChaCha20-Poly1305; never echoed back)"},
					},
					Required: []string{"action"},
				},
			},
			Handler: handleAuthProfileManage,
		},
		{
			Tool: Tool{
				Name:        "rico_auth_profile_test",
				Description: "Test a stored encrypted auth profile against an in-scope HTTP endpoint with a single safe GET/HEAD probe to verify authentication status (200/401/403).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"profile_name":    {Type: "string", Description: "Stored auth profile name"},
						"workspace_id":    {Type: "string", Description: "Optional workspace UUID"},
						"target_host":     {Type: "string", Description: "In-scope target host or IP"},
						"target_port":     {Type: "integer", Description: "Target HTTP/HTTPS port (5432 prohibited)"},
						"target_path":     {Type: "string", Description: "Endpoint path to verify (e.g. /api/me)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS (default false)"},
						"scope_token":     {Type: "string", Description: "Ed25519 signed scope token if required"},
						"timeout_seconds": {Type: "integer", Description: "HTTP timeout in seconds (default 10)"},
					},
					Required: []string{"profile_name", "target_host", "target_path"},
				},
			},
			Handler: handleAuthProfileTest,
		},
	}
}

func extractIntSlice(raw any) ([]int, error) {
	if raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("expected array of integers")
	}
	out := make([]int, 0, len(arr))
	for _, item := range arr {
		switch v := item.(type) {
		case float64:
			out = append(out, int(v))
		case int:
			out = append(out, v)
		default:
			return nil, fmt.Errorf("invalid port element %v", item)
		}
	}
	return out, nil
}

func extractStringSlice(raw any) []string {
	if raw == nil {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func handleScopePolicyUpsert(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	name := strArg(args, "name")
	if name == "" {
		return errorResult("scope_policy_upsert: name is required"), nil
	}
	ports, err := extractIntSlice(args["allowed_ports"])
	if err != nil {
		return errorResult(fmt.Sprintf("scope_policy_upsert: invalid allowed_ports: %v", err)), nil
	}
	for _, p := range ports {
		if p == 5432 {
			return errorResult("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md; PostgreSQL must use port 5099"), nil
		}
		if p < 1 || p > 65535 {
			return errorResult(fmt.Sprintf("scope_policy_upsert: port %d out of valid range 1-65535", p)), nil
		}
	}

	cidrs := extractStringSlice(args["allowed_cidrs"])
	for _, c := range cidrs {
		_, ipNet, parseErr := net.ParseCIDR(c)
		if parseErr != nil {
			return errorResult(fmt.Sprintf("scope_policy_upsert: invalid CIDR %q: %v", c, parseErr)), nil
		}
		if !isCIDRWithinAuthorizedBoundaries(ipNet) {
			return errorResult(fmt.Sprintf("SCOPE_VIOLATION: CIDR %q exceeds authorized RFC1918/loopback boundaries", c)), nil
		}
	}

	var winStart, winEnd *time.Time
	if ws := strArg(args, "window_start_rfc"); ws != "" {
		t, pErr := time.Parse(time.RFC3339, ws)
		if pErr != nil {
			return errorResult(fmt.Sprintf("scope_policy_upsert: invalid window_start_rfc: %v", pErr)), nil
		}
		winStart = &t
	}
	if we := strArg(args, "window_end_rfc"); we != "" {
		t, pErr := time.Parse(time.RFC3339, we)
		if pErr != nil {
			return errorResult(fmt.Sprintf("scope_policy_upsert: invalid window_end_rfc: %v", pErr)), nil
		}
		winEnd = &t
	}
	if winStart != nil && winEnd != nil && !winEnd.After(*winStart) {
		return errorResult("scope_policy_upsert: window_end_rfc must be after window_start_rfc"), nil
	}

	isActive := true
	if v, ok := args["is_active"].(bool); ok {
		isActive = v
	}

	createdBy := "mcp"
	if p := PrincipalFromContext(ctx); p != nil && p.ID != "" {
		createdBy = p.ID
	}

	rec := &repository.ScopePolicyRecord{
		ID:              strArg(args, "policy_id"),
		WorkspaceID:     strArg(args, "workspace_id"),
		Name:            name,
		Description:     strArg(args, "description"),
		AllowedCIDRs:    cidrs,
		AllowedHosts:    extractStringSlice(args["allowed_hosts"]),
		AllowedPorts:    ports,
		ProhibitedPorts: []int{5432},
		WindowStart:     winStart,
		WindowEnd:       winEnd,
		IsActive:        isActive,
		CreatedBy:       createdBy,
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}

	backend := s.persistScopePolicy(ctx, rec)
	return jsonResult(map[string]any{
		"status":          "UPSERTED",
		"storage_backend": backend,
		"policy":          rec,
	}), nil
}

func handleScopePolicyDelete(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	id := strArg(args, "policy_id")
	if id == "" {
		return errorResult("scope_policy_delete: policy_id is required"), nil
	}
	reason := strArg(args, "reason")

	backend := "ephemeral_memory"
	found := false

	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		repo := repository.NewGovernanceRepository(pool)
		if ok, dbErr := repo.DeactivateScopePolicy(poolCtx, id); dbErr == nil && ok {
			found = true
			backend = "postgres_5099"
		}
	}

	s.govState.mu.Lock()
	if rec, ok := s.govState.scopePolicies[id]; ok {
		rec.IsActive = false
		rec.UpdatedAt = time.Now().UTC()
		found = true
	}
	s.govState.mu.Unlock()

	if !found {
		return errorResult(fmt.Sprintf("scope_policy_delete: policy_id %q not found", id)), nil
	}
	return jsonResult(map[string]any{
		"status":          "DEACTIVATED",
		"policy_id":       id,
		"reason":          reason,
		"storage_backend": backend,
	}), nil
}

func handleScopeKeyInfo(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	pubHex := ""
	fp := ""
	if s.tokenSigner != nil {
		pub := s.tokenSigner.PublicKey()
		pubHex = hex.EncodeToString(pub)
		sum := sha256.Sum256(pub)
		fp = hex.EncodeToString(sum[:16])
	}
	vaultKeyID := ""
	if s.cryptoVault != nil {
		vaultKeyID = s.cryptoVault.KeyID()
	}
	return jsonResult(map[string]any{
		"signing_algorithm":      "Ed25519",
		"public_key_hex":         pubHex,
		"public_key_fingerprint": fp,
		"vault_encryption":       "ChaCha20-Poly1305",
		"vault_key_id":           vaultKeyID,
		"mandatory_db_port":      5099,
		"prohibited_ports":       []int{5432},
		"policy_mode":            "fail_closed",
	}), nil
}

func handleRBACPrincipalList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	principals := make([]map[string]any, 0)
	if s.authPolicy != nil {
		for _, p := range s.authPolicy.principals {
			principals = append(principals, map[string]any{
				"id":                p.ID,
				"name":              p.Name,
				"role":              p.Role,
				"workspace_id":      p.WorkspaceID,
				"allowed_scope_ids": p.AllowedScopeIDs,
				"allowed_zones":     p.AllowedZones,
			})
		}
	}
	sort.Slice(principals, func(i, j int) bool {
		return fmt.Sprint(principals[i]["id"]) < fmt.Sprint(principals[j]["id"])
	})
	return jsonResult(map[string]any{
		"principals_count": len(principals),
		"principals":       principals,
		"rbac_roles":       []string{RoleViewer, RoleOperator, RoleAdmin},
		"total_mcp_tools":  len(toolRequiredRole),
	}), nil
}

func handleRBACAccessCheck(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	toolName := strArg(args, "tool_name")
	if toolName == "" {
		return errorResult("rbac_access_check: tool_name is required"), nil
	}
	reqRole, known := toolRequiredRole[toolName]
	if !known {
		return jsonResult(map[string]any{
			"tool_name": toolName,
			"allowed":   false,
			"reason":    "UNKNOWN_TOOL_FAIL_CLOSED",
		}), nil
	}

	role := strArg(args, "role")
	if role == "" {
		if p := PrincipalFromContext(ctx); p != nil {
			role = p.Role
		} else {
			role = RoleViewer
		}
	}
	normRole, err := NormalizeRole(role)
	if err != nil {
		return errorResult(fmt.Sprintf("rbac_access_check: %v", err)), nil
	}

	rbacAllowed := roleLevel(normRole) >= roleLevel(reqRole)
	scopeStatus := "NOT_EVALUATED"
	scopeAllowed := true
	if target := strArg(args, "target_host"); target != "" {
		if _, ipNet, cidrErr := net.ParseCIDR(target); cidrErr == nil {
			if isCIDRWithinAuthorizedBoundaries(ipNet) {
				scopeStatus = "PERMITTED_CIDR"
			} else {
				scopeStatus = "RESTRICTED_PUBLIC_CIDR"
				scopeAllowed = false
			}
		} else if ip := net.ParseIP(target); ip != nil {
			priv, loop := isIPAuthorizedPrivateOrLoopback(ip)
			if priv || loop {
				scopeStatus = "PERMITTED_IP"
			} else {
				scopeStatus = "RESTRICTED_PUBLIC_IP"
				scopeAllowed = false
			}
		} else {
			scopeStatus = "HOSTNAME_REQUIRES_SIGNED_SCOPE_TOKEN"
		}
	}

	return jsonResult(map[string]any{
		"tool_name":     toolName,
		"evaluated_role": normRole,
		"required_role": reqRole,
		"rbac_allowed":  rbacAllowed,
		"scope_status":  scopeStatus,
		"scope_allowed": scopeAllowed,
		"allowed":       rbacAllowed && scopeAllowed,
	}), nil
}

func handleWorkspaceSummary(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	wsID := strArg(args, "workspace_id")

	s.govState.mu.RLock()
	activePolicies := 0
	for _, p := range s.govState.scopePolicies {
		if (wsID == "" || p.WorkspaceID == wsID) && p.IsActive {
			activePolicies++
		}
	}
	saasCount := 0
	for _, sess := range s.govState.saasSessions {
		if wsID == "" || sess.WorkspaceID == wsID {
			saasCount++
		}
	}
	s.govState.mu.RUnlock()

	profiles := s.listAuthProfiles(wsID)
	schedules := s.listSchedules(wsID)
	webhooks := s.listWebhooks(wsID)

	dbAvailable := false
	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		dbAvailable = true
	}

	return jsonResult(map[string]any{
		"workspace_id":          wsID,
		"db_port":               5099,
		"db_available":          dbAvailable,
		"active_scope_policies": activePolicies,
		"auth_profiles_count":   len(profiles),
		"saas_audit_sessions":   saasCount,
		"schedules_count":       len(schedules),
		"webhooks_count":        len(webhooks),
		"registered_mcp_tools":  len(s.tools),
		"registered_prompts":    len(s.prompts),
		"registered_resources":  len(s.resources),
	}), nil
}

func handleAuthProfileManage(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	action := strings.ToLower(strArg(args, "action"))
	wsID := strArg(args, "workspace_id")

	switch action {
	case "list":
		profiles := s.listAuthProfiles(wsID)
		return jsonResult(map[string]any{
			"action":        "list",
			"count":         len(profiles),
			"auth_profiles": profiles,
		}), nil
	case "delete":
		name := strArg(args, "name")
		if name == "" {
			return errorResult("auth_profile_manage: name is required for delete"), nil
		}
		if !s.deleteAuthProfile(wsID, name) {
			return errorResult(fmt.Sprintf("auth_profile_manage: profile %q not found", name)), nil
		}
		return jsonResult(map[string]any{
			"action": "delete",
			"name":   name,
			"status": "DELETED",
		}), nil
	case "create":
		name := strArg(args, "name")
		secretVal := strArg(args, "secret_value")
		authType := strings.ToLower(strArg(args, "auth_type"))
		if name == "" || secretVal == "" {
			return errorResult("auth_profile_manage: name and secret_value are required for create"), nil
		}
		if authType == "" {
			authType = "bearer"
		}
		headerName := strArg(args, "header_name")
		if headerName == "" {
			if authType == "cookie" {
				headerName = "Cookie"
			} else if authType == "api_key" {
				headerName = "X-API-Key"
			} else {
				headerName = "Authorization"
			}
		}
		roleLabel := strArg(args, "role_label")
		if roleLabel == "" {
			roleLabel = "user"
		}
		tenantLabel := strArg(args, "tenant_label")
		if tenantLabel == "" {
			tenantLabel = "default"
		}

		aad := fmt.Sprintf("auth_profile:%s:%s:%s", wsID, tenantLabel, name)
		sealed, err := s.cryptoVault.Seal([]byte(secretVal), aad)
		if err != nil {
			return errorResult(fmt.Sprintf("auth_profile_manage: failed to seal credential: %v", err)), nil
		}
		rec := &repository.AuthProfileRecord{
			ID:                uuid.NewString(),
			WorkspaceID:       wsID,
			Name:              name,
			RoleLabel:         roleLabel,
			TenantLabel:       tenantLabel,
			AuthType:          authType,
			HeaderName:        headerName,
			CiphertextB64:     sealed.CiphertextB64,
			NonceB64:          sealed.NonceB64,
			KeyID:             sealed.KeyID,
			FingerprintSHA256: sealed.FingerprintSHA256,
			SecretSet:         true,
		}
		backend := s.persistAuthProfile(ctx, rec)
		// Strip ciphertext before response
		respRec := *rec
		respRec.CiphertextB64 = ""
		respRec.NonceB64 = ""
		return jsonResult(map[string]any{
			"action":          "create",
			"status":          "SEALED_AND_STORED",
			"storage_backend": backend,
			"profile":         respRec,
		}), nil
	default:
		return errorResult(fmt.Sprintf("auth_profile_manage: unsupported action %q (expected create, list, delete)", action)), nil
	}
}

func (s *Server) unsealAuthHeader(rec *repository.AuthProfileRecord) (string, string, error) {
	aad := fmt.Sprintf("auth_profile:%s:%s:%s", rec.WorkspaceID, rec.TenantLabel, rec.Name)
	plain, err := s.cryptoVault.Open(rec.CiphertextB64, rec.NonceB64, aad)
	if err != nil {
		return "", "", err
	}
	val := string(plain)
	clear(plain)
	if rec.AuthType == "bearer" && !strings.HasPrefix(strings.ToLower(val), "bearer ") {
		val = "Bearer " + val
	}
	return rec.HeaderName, val, nil
}

func handleAuthProfileTest(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	profileName := strArg(args, "profile_name")
	wsID := strArg(args, "workspace_id")
	targetHost := strArg(args, "target_host")
	targetPath := strArg(args, "target_path")
	if profileName == "" || targetHost == "" || targetPath == "" {
		return errorResult("auth_profile_test: profile_name, target_host, and target_path are required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	port := 80
	useTLS, _ := args["use_tls"].(bool)
	if useTLS {
		port = 443
	}
	if p, ok, pErr := parsePortArg(args["target_port"]); pErr != nil {
		return errorResult(fmt.Sprintf("auth_profile_test: %v", pErr)), nil
	} else if ok {
		port = p
	}
	if port == 5432 {
		return errorResult("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md"), nil
	}

	rec, ok := s.getAuthProfile(wsID, profileName)
	if !ok {
		return errorResult(fmt.Sprintf("auth_profile_test: profile %q not found", profileName)), nil
	}
	hdrName, hdrVal, err := s.unsealAuthHeader(rec)
	if err != nil {
		return errorResult(fmt.Sprintf("auth_profile_test: failed to unseal profile: %v", err)), nil
	}

	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	if !strings.HasPrefix(targetPath, "/") {
		targetPath = "/" + targetPath
	}
	targetURL := fmt.Sprintf("%s://%s:%d%s", scheme, targetHost, port, targetPath)
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 10)
	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return errorResult(fmt.Sprintf("auth_profile_test: build request: %v", err)), nil
	}
	req.Header.Set(hdrName, hdrVal)

	start := time.Now()
	resp, err := client.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return errorResult(fmt.Sprintf("auth_profile_test: request failed: %v", err)), nil
	}
	defer resp.Body.Close()

	verdict := "AUTH_VERIFIED"
	switch resp.StatusCode {
	case http.StatusNotFound:
		verdict = "ENDPOINT_NOT_FOUND_404"
	case http.StatusTooManyRequests:
		verdict = "RATE_LIMITED_429"
	case http.StatusUnauthorized:
		verdict = "AUTH_REJECTED_401"
	case http.StatusForbidden:
		verdict = "AUTH_FORBIDDEN_403"
	default:
		if resp.StatusCode >= 500 {
			verdict = "TARGET_SERVER_ERROR"
		}
	}

	return jsonResult(map[string]any{
		"profile_name":       rec.Name,
		"tenant_label":       rec.TenantLabel,
		"role_label":         rec.RoleLabel,
		"fingerprint_sha256": rec.FingerprintSHA256,
		"target_url":         targetURL,
		"http_status":        resp.StatusCode,
		"latency_ms":         latencyMs,
		"verdict":            verdict,
	}), nil
}
