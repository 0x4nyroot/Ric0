package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
)

// Canonical MCP RBAC roles ordered from least to most privileged.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

type principalCtxKey struct{}

// AuthPrincipal represents an authenticated MCP caller (LLM agent or operator)
// bound to an RBAC role and optional tenant workspace, scope, and zone limits.
type AuthPrincipal struct {
	ID              string   `json:"id"`
	Name            string   `json:"name,omitempty"`
	Role            string   `json:"role"`
	WorkspaceID     string   `json:"workspace_id,omitempty"`
	AllowedScopeIDs []string `json:"allowed_scope_ids,omitempty"`
	AllowedZones    []string `json:"allowed_zones,omitempty"`
	TokenSHA256     string   `json:"token_sha256,omitempty"`
	// Token may be supplied for programmatic/test configuration; BuildAuthPolicy
	// hashes it into tokenDigest and clears the plaintext copy immediately.
	Token string `json:"token,omitempty"`

	tokenDigest [32]byte
}

type authPolicyFile struct {
	Principals []AuthPrincipal `json:"principals"`
}

// AuthPolicy validates HTTP Bearer credentials and enforces tenant/RBAC rules.
type AuthPolicy struct {
	principals []AuthPrincipal
}

var toolRequiredRole = map[string]string{
	// Discovery, catalog, inspection & verification tools (viewer / recon tier)
	"rico_scope_validate":      RoleViewer,
	"rico_scope_inspect":       RoleViewer,
	"rico_target_discover":     RoleViewer,
	"rico_target_list":         RoleViewer,
	"rico_discover_endpoints":  RoleViewer,
	"rico_recommend_probes":    RoleViewer,
	"rico_plugin_catalog":      RoleViewer,
	"rico_plugin_info":         RoleViewer,
	"rico_plugin_validate":     RoleViewer,
	"rico_evidence_list":       RoleViewer,
	"rico_evidence_verify":     RoleViewer,
	"rico_evidence_export":     RoleViewer,
	"rico_detection_correlate": RoleViewer,
	"rico_runner_status":       RoleViewer,
	"rico_db_status":           RoleViewer,
	"rico_skills_list":         RoleViewer,
	"rico_server_status":       RoleViewer,
	"rico_cluster_status":      RoleViewer,
	"rico_playbook_list":       RoleViewer,
	"rico_oast_status":         RoleViewer,
	"rico_run_get":             RoleViewer,
	"rico_campaign_diff":       RoleViewer,
	"rico_campaign_plan":       RoleViewer,
	"rico_workspace_list":         RoleViewer,
	"rico_scope_list":             RoleViewer,
	"rico_scope_revocations_list": RoleViewer,
	"rico_campaign_list":          RoleViewer,
	"rico_campaign_get":           RoleViewer,
	"rico_run_list":               RoleViewer,
	"rico_ledger_verify":          RoleViewer,
	"rico_ledger_read":            RoleViewer,
	"rico_evidence_dossier":       RoleViewer,
	"rico_detection_providers":    RoleViewer,
	"rico_detection_history":      RoleViewer,
	"rico_oast_interactions":      RoleViewer,
	"rico_playbook_info":          RoleViewer,
	"rico_playbook_validate":      RoleViewer,
	"rico_openapi_inspect":        RoleViewer,
	"rico_saas_asvs_report":       RoleViewer,
	"rico_scope_key_info":         RoleViewer,
	"rico_rbac_access_check":      RoleViewer,
	"rico_workspace_summary":      RoleViewer,
	"rico_saas_audit_diff":        RoleViewer,
	"rico_openapi_synthesize":     RoleViewer,
	"rico_schedule_list":          RoleViewer,
	"rico_drift_evaluate":         RoleViewer,
	"rico_report_sarif_export":     RoleViewer,
	"rico_report_export":           RoleViewer,
	"rico_traffic_import":          RoleViewer,
	"rico_poc_generate":            RoleViewer,
	"rico_perm_graph_analyze":      RoleViewer,
	"rico_finding_recommend_chain": RoleViewer,

	// Active probe & campaign execution tools (operator tier)
	"rico_execute_probe":   RoleOperator,
	"rico_campaign_create": RoleOperator,
	"rico_campaign_run":    RoleOperator,
	"rico_workflow_run":    RoleOperator,
	"rico_playbook_run":    RoleOperator,
	"rico_dom_audit":          RoleOperator,
	"rico_dom_crawl":          RoleOperator,
	"rico_saas_authz_diff":     RoleOperator,
	"rico_saas_crud_isolation": RoleOperator,
	"rico_saas_quota_audit":        RoleOperator,
	"rico_saas_posture_audit":      RoleOperator,
	"rico_saas_blueprint_generate": RoleOperator,
	"rico_saas_blueprint_run":      RoleOperator,
	"rico_run_cancel":         RoleOperator,
	"rico_oast_register":       RoleOperator,
	"rico_oast_listener_start": RoleOperator,
	"rico_oast_listener_stop":  RoleOperator,
	"rico_target_upsert":       RoleOperator,
	"rico_auth_profile_manage":       RoleOperator,
	"rico_auth_profile_test":         RoleOperator,
	"rico_saas_tenant_matrix_audit":  RoleOperator,
	"rico_saas_webhook_egress_audit": RoleOperator,
	"rico_saas_sso_oidc_audit":       RoleOperator,
	"rico_saas_idempotency_audit":    RoleOperator,
	"rico_saas_invite_flow_audit":    RoleOperator,
	"rico_openapi_multipart_audit":   RoleOperator,
	"rico_graphql_audit":             RoleOperator,
	"rico_web_cors_csrf_audit":       RoleOperator,
	"rico_dom_posture_trace":         RoleOperator,
	"rico_schedule_create":           RoleOperator,
	"rico_schedule_toggle":           RoleOperator,
	"rico_finding_retest":            RoleOperator,
	"rico_sdlc_export":               RoleOperator,
	"rico_response_diff_audit":       RoleOperator,
	"rico_active_fuzz_audit":        RoleOperator,
	"rico_auth_session_acquire":     RoleOperator,
	"rico_template_scan":            RoleOperator,
	"rico_template_sync":            RoleOperator,
	"rico_exploit_verify":           RoleOperator,
	"rico_waf_fingerprint":          RoleOperator,
	"rico_dom_exploit":              RoleOperator,
	"rico_autonomous_pentest":       RoleOperator,

	// Cryptographic scope token signing & revocation (admin tier)
	"rico_scope_generate_token": RoleAdmin,
	"rico_scope_revoke_token":   RoleAdmin,
	"rico_workspace_create":     RoleAdmin,
	"rico_scope_policy_upsert":  RoleAdmin,
	"rico_scope_policy_delete":  RoleAdmin,
	"rico_rbac_principal_list":  RoleAdmin,
	"rico_webhook_manage":       RoleAdmin,
}

// NormalizeRole canonicalizes accepted RBAC role names and rejects unknown roles.
func NormalizeRole(role string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RoleAdmin:
		return RoleAdmin, nil
	case RoleOperator:
		return RoleOperator, nil
	case RoleViewer, "recon", "readonly", "read-only":
		return RoleViewer, nil
	default:
		return "", fmt.Errorf("invalid MCP RBAC role %q (expected admin, operator, or viewer)", role)
	}
}

func roleLevel(role string) int {
	switch role {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

func sanitizeStringList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// NewAuthPolicy compiles and validates an immutable set of MCP principals.
func NewAuthPolicy(principals []AuthPrincipal) (*AuthPolicy, error) {
	compiled := make([]AuthPrincipal, 0, len(principals))
	seenIDs := make(map[string]struct{}, len(principals))
	for idx, raw := range principals {
		role, err := NormalizeRole(raw.Role)
		if err != nil {
			return nil, fmt.Errorf("principal[%d]: %w", idx, err)
		}

		id := strings.TrimSpace(raw.ID)
		name := strings.TrimSpace(raw.Name)
		if id == "" {
			id = name
		}
		if id == "" {
			id = fmt.Sprintf("principal-%d", idx+1)
		}
		if _, dup := seenIDs[id]; dup {
			return nil, fmt.Errorf("duplicate MCP principal id %q", id)
		}
		seenIDs[id] = struct{}{}

		var digest [32]byte
		shaHex := strings.ToLower(strings.TrimSpace(raw.TokenSHA256))
		switch {
		case shaHex != "":
			decoded, dErr := hex.DecodeString(shaHex)
			if dErr != nil || len(decoded) != sha256.Size {
				return nil, fmt.Errorf("principal %q: token_sha256 must be a valid 64-character hex SHA-256 digest", id)
			}
			copy(digest[:], decoded)
		case raw.Token != "":
			digest = sha256.Sum256([]byte(raw.Token))
			shaHex = hex.EncodeToString(digest[:])
		default:
			return nil, fmt.Errorf("principal %q: must specify either token_sha256 or token", id)
		}

		compiled = append(compiled, AuthPrincipal{
			ID:              id,
			Name:            name,
			Role:            role,
			WorkspaceID:     strings.TrimSpace(raw.WorkspaceID),
			AllowedScopeIDs: sanitizeStringList(raw.AllowedScopeIDs),
			AllowedZones:    sanitizeStringList(raw.AllowedZones),
			TokenSHA256:     shaHex,
			tokenDigest:     digest,
		})
	}
	return &AuthPolicy{principals: compiled}, nil
}

// LoadAuthPolicyFromFile loads a multi-tenant MCP RBAC configuration JSON file.
func LoadAuthPolicyFromFile(path string) (*AuthPolicy, error) {
	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return nil, errors.New("mcp auth file path is empty")
	}
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, fmt.Errorf("failed reading MCP auth policy file %q: %w", cleaned, err)
	}
	var cfg authPolicyFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed parsing MCP auth policy JSON %q: %w", cleaned, err)
	}
	if len(cfg.Principals) == 0 {
		return nil, fmt.Errorf("MCP auth policy file %q defines zero principals (fail-closed)", cleaned)
	}
	return NewAuthPolicy(cfg.Principals)
}

// BuildAuthPolicy constructs an AuthPolicy from file, explicit principals, and
// optional legacy static BearerToken (mapped to an unrestricted RoleAdmin).
func BuildAuthPolicy(bearerToken, authFile string, inlinePrincipals []AuthPrincipal) (*AuthPolicy, error) {
	var all []AuthPrincipal
	if strings.TrimSpace(authFile) != "" {
		filePolicy, err := LoadAuthPolicyFromFile(authFile)
		if err != nil {
			return nil, err
		}
		all = append(all, filePolicy.principals...)
	}
	if len(inlinePrincipals) > 0 {
		inlinePolicy, err := NewAuthPolicy(inlinePrincipals)
		if err != nil {
			return nil, err
		}
		all = append(all, inlinePolicy.principals...)
	}
	if bearerToken != "" {
		all = append(all, AuthPrincipal{
			ID:    "static-bearer-admin",
			Name:  "Static Admin Bearer Token",
			Role:  RoleAdmin,
			Token: bearerToken,
		})
	}
	if len(all) == 0 {
		return nil, nil
	}
	return NewAuthPolicy(all)
}

// RequiresAuth returns true when at least one authenticated principal is configured.
func (p *AuthPolicy) RequiresAuth() bool {
	return p != nil && len(p.principals) > 0
}

// AuthenticateBearer verifies a Bearer token across all principals in constant time.
func (p *AuthPolicy) AuthenticateBearer(token string) (*AuthPrincipal, bool) {
	if !p.RequiresAuth() || token == "" {
		return nil, false
	}
	candDigest := sha256.Sum256([]byte(token))
	matchedIdx := -1
	for i := range p.principals {
		if subtle.ConstantTimeCompare(p.principals[i].tokenDigest[:], candDigest[:]) == 1 {
			matchedIdx = i
		}
	}
	if matchedIdx < 0 {
		return nil, false
	}
	cp := p.principals[matchedIdx].clone()
	return cp, true
}

func (pr *AuthPrincipal) clone() *AuthPrincipal {
	if pr == nil {
		return nil
	}
	cp := *pr
	if len(pr.AllowedScopeIDs) > 0 {
		cp.AllowedScopeIDs = append([]string(nil), pr.AllowedScopeIDs...)
	}
	if len(pr.AllowedZones) > 0 {
		cp.AllowedZones = append([]string(nil), pr.AllowedZones...)
	}
	return &cp
}

// AllowsTool checks whether the principal's RBAC role permits invoking toolName.
func (pr *AuthPrincipal) AllowsTool(toolName string) error {
	if pr == nil {
		return nil
	}
	required, known := toolRequiredRole[strings.TrimSpace(toolName)]
	if !known {
		required = RoleAdmin
	}
	if roleLevel(pr.Role) < roleLevel(required) {
		return fmt.Errorf(
			"RBAC_DENIED: principal %q (role=%s) is not permitted to invoke tool %q (requires role=%s)",
			pr.ID, pr.Role, toolName, required,
		)
	}
	return nil
}

// ValidateWorkspace validates or pins the workspace_id to the principal's tenant.
func (pr *AuthPrincipal) ValidateWorkspace(requestedWorkspaceID string) (string, error) {
	req := strings.TrimSpace(requestedWorkspaceID)
	if pr == nil || pr.WorkspaceID == "" {
		return req, nil
	}
	if req != "" && req != pr.WorkspaceID {
		return "", fmt.Errorf(
			"TENANT_ISOLATION_VIOLATION: principal %q is bound to workspace %q and cannot access workspace %q",
			pr.ID, pr.WorkspaceID, req,
		)
	}
	return pr.WorkspaceID, nil
}

// AllowsScope returns true if scopeID is permitted for the principal.
func (pr *AuthPrincipal) AllowsScope(scopeID string) bool {
	if pr == nil || len(pr.AllowedScopeIDs) == 0 {
		return true
	}
	target := strings.TrimSpace(scopeID)
	for _, allowed := range pr.AllowedScopeIDs {
		if allowed == target {
			return true
		}
	}
	return false
}

// ValidateScope checks scope authorization or auto-pins when exactly one scope is allowed.
func (pr *AuthPrincipal) ValidateScope(requestedScopeID string) (string, error) {
	req := strings.TrimSpace(requestedScopeID)
	if pr == nil || len(pr.AllowedScopeIDs) == 0 {
		return req, nil
	}
	if req == "" {
		if len(pr.AllowedScopeIDs) == 1 {
			return pr.AllowedScopeIDs[0], nil
		}
		return "", fmt.Errorf(
			"TENANT_ISOLATION_VIOLATION: principal %q must specify an explicit scope_id from its %d authorized scopes",
			pr.ID, len(pr.AllowedScopeIDs),
		)
	}
	if !pr.AllowsScope(req) {
		return "", fmt.Errorf(
			"TENANT_ISOLATION_VIOLATION: principal %q is not authorized for scope_id %q",
			pr.ID, req,
		)
	}
	return req, nil
}

// AllowsZone returns true if zone is permitted for the principal.
func (pr *AuthPrincipal) AllowsZone(zone string) bool {
	if pr == nil || len(pr.AllowedZones) == 0 {
		return true
	}
	target := strings.TrimSpace(zone)
	for _, allowed := range pr.AllowedZones {
		if allowed == target {
			return true
		}
	}
	return false
}

// ValidateZone checks an optional zone filter (used by read/status queries).
func (pr *AuthPrincipal) ValidateZone(requestedZone string) (string, error) {
	req := strings.TrimSpace(requestedZone)
	if pr == nil || len(pr.AllowedZones) == 0 {
		return req, nil
	}
	if req == "" {
		if len(pr.AllowedZones) == 1 {
			return pr.AllowedZones[0], nil
		}
		return "", nil
	}
	if !pr.AllowsZone(req) {
		return "", fmt.Errorf(
			"TENANT_ISOLATION_VIOLATION: principal %q is not authorized for cluster zone %q",
			pr.ID, req,
		)
	}
	return req, nil
}

// ResolveExecutionZone enforces fail-closed zone binding for task/campaign routing.
func (pr *AuthPrincipal) ResolveExecutionZone(requestedZone string) (string, error) {
	req := strings.TrimSpace(requestedZone)
	if pr == nil || len(pr.AllowedZones) == 0 {
		return req, nil
	}
	if req == "" {
		if len(pr.AllowedZones) == 1 {
			return pr.AllowedZones[0], nil
		}
		return "", fmt.Errorf(
			"TENANT_ISOLATION_VIOLATION: principal %q spans %d zones and must specify target 'zone' explicitly",
			pr.ID, len(pr.AllowedZones),
		)
	}
	if !pr.AllowsZone(req) {
		return "", fmt.Errorf(
			"TENANT_ISOLATION_VIOLATION: principal %q is not authorized to execute in zone %q",
			pr.ID, req,
		)
	}
	return req, nil
}

// FilterSlavesByZone returns only slaves operating in zones permitted to the principal.
func (pr *AuthPrincipal) FilterSlavesByZone(slaves []*ricov3.SlaveStatus) []*ricov3.SlaveStatus {
	if pr == nil || len(pr.AllowedZones) == 0 {
		return slaves
	}
	out := make([]*ricov3.SlaveStatus, 0, len(slaves))
	for _, sl := range slaves {
		if pr.AllowsZone(sl.GetZone()) {
			out = append(out, sl)
		}
	}
	return out
}

// ContextWithPrincipal attaches an authenticated MCP principal to ctx.
func ContextWithPrincipal(ctx context.Context, p *AuthPrincipal) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, principalCtxKey{}, p.clone())
}

// PrincipalFromContext extracts the authenticated MCP principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) *AuthPrincipal {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(principalCtxKey{}).(*AuthPrincipal)
	return p
}

// AuthorizeToolCall enforces RBAC permissions for ctx's principal, if authenticated.
func AuthorizeToolCall(ctx context.Context, toolName string) error {
	p := PrincipalFromContext(ctx)
	if p == nil {
		return nil
	}
	return p.AllowsTool(toolName)
}

// AuthorizeResourceRead enforces RBAC permissions for resources/read when authenticated.
func AuthorizeResourceRead(ctx context.Context, uri string) error {
	p := PrincipalFromContext(ctx)
	if p == nil {
		return nil
	}
	if roleLevel(p.Role) < roleLevel(RoleViewer) {
		return fmt.Errorf("RBAC_DENIED: principal %q (role=%s) is not permitted to read resource %q", p.ID, p.Role, uri)
	}
	return nil
}

// AuthorizePromptGet enforces RBAC permissions for prompts/get when authenticated.
func AuthorizePromptGet(ctx context.Context, promptName string) error {
	p := PrincipalFromContext(ctx)
	if p == nil {
		return nil
	}
	if roleLevel(p.Role) < roleLevel(RoleViewer) {
		return fmt.Errorf("RBAC_DENIED: principal %q (role=%s) is not permitted to get prompt %q", p.ID, p.Role, promptName)
	}
	return nil
}
