package mcp

import (
	"context"
	"fmt"
	"strings"
)

// buildLiveContextBanner dynamically injects live MCP governance & catalog context
// into prompts, degrading gracefully if DB is unavailable.
func buildLiveContextBanner(s *Server, workspaceID string) string {
	if s == nil {
		return ""
	}
	profiles := s.listAuthProfiles(workspaceID)
	schedules := s.listSchedules(workspaceID)
	webhooks := s.listWebhooks(workspaceID)
	return fmt.Sprintf(
		"[Live Ric0 MCP Context: tools=%d, prompts=%d, resources=%d, auth_profiles=%d, schedules=%d, webhooks=%d, db_port=5099, policy=fail_closed]\n\n",
		len(s.tools), len(s.prompts), len(s.resources), len(profiles), len(schedules), len(webhooks),
	)
}

func phase5Prompts() []RegisteredPrompt {
	return []RegisteredPrompt{
		{
			Prompt: Prompt{
				Name:        "saas_multitenant_isolation_audit",
				Description: "Context-aware B2B SaaS multi-tenant isolation workflow: auth profiles -> N×N tenant matrix -> CRUD isolation -> ASVS report.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope SaaS target host or IP", Required: true},
					{Name: "workspace_id", Description: "Optional workspace UUID", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, args["workspace_id"])
				host := args["target_host"]
				text := banner + fmt.Sprintf(`Execute a B2B SaaS multi-tenant isolation audit against %s (adhering to GEMINI.md):
1. Call 'rico_scope_validate' on '%s' and 'rico_rbac_access_check' to verify authorization.
2. Call 'rico_auth_profile_manage' (action=list) to confirm encrypted tenant/role profiles exist, and test each with 'rico_auth_profile_test'.
3. Run 'rico_saas_tenant_matrix_audit' across tenant-scoped resource paths to detect cross-tenant access.
4. Run 'rico_saas_crud_isolation' and 'rico_saas_authz_diff' for write/read boundary validation.
5. Generate an OWASP ASVS summary via 'rico_saas_asvs_report' and export CI/CD evidence via 'rico_report_sarif_export'.`, host, host)
				return promptResult("B2B SaaS Multi-Tenant Isolation Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "saas_sso_oidc_security_review",
				Description: "Audit OIDC/SSO discovery metadata, PKCE S256 support, signing algorithms, and HTTPS JWKS configuration.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope identity provider or SaaS host", Required: true},
					{Name: "discovery_path", Description: "Optional OIDC discovery path", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				host := args["target_host"]
				dp := args["discovery_path"]
				if dp == "" {
					dp = "/.well-known/openid-configuration"
				}
				text := banner + fmt.Sprintf(`Perform an OIDC/SSO security posture review on %s%s:
1. Validate scope via 'rico_scope_validate'.
2. Call 'rico_saas_sso_oidc_audit' with target_host='%s', discovery_path='%s'.
3. Verify HTTPS issuer, HTTPS jwks_uri, PKCE S256 support, and rejection of 'none' signing algorithm.
4. Summarize exact pass/fail counts and remediation steps.`, host, dp, host, dp)
				return promptResult("OIDC/SSO Security Posture Review", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "saas_idempotency_and_quota_audit",
				Description: "Verify API quota enforcement and bounded Idempotency-Key handling on transactional SaaS endpoints.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope SaaS target host", Required: true},
					{Name: "target_path", Description: "Transactional endpoint path", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Validate quota and idempotency controls on %s%s:
1. Call 'rico_scope_validate' for '%s'.
2. Call 'rico_saas_quota_audit' to verify plan/seat quota headers and 429 enforcement.
3. Call 'rico_saas_idempotency_audit' (bounded concurrency <= 5) with a shared Idempotency-Key.
4. Report exact HTTP status distributions without conflating 429/404 with vulnerabilities.`, args["target_host"], args["target_path"], args["target_host"])
				return promptResult("SaaS Quota & Idempotency Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "saas_invite_and_rbac_escalation",
				Description: "Validate tenant invitation flows and RBAC role boundaries across member/viewer/admin auth profiles.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope SaaS host", Required: true},
					{Name: "invite_path", Description: "Invitation endpoint path", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Audit tenant invitation & RBAC boundaries on %s%s:
1. Validate scope via 'rico_scope_validate'.
2. Call 'rico_saas_invite_flow_audit' on '%s' to verify unauthenticated and invalid-token rejection (401/403/400/422).
3. Run 'rico_saas_authz_diff' comparing admin vs viewer profiles on invite management endpoints.
4. Report exact verification evidence.`, args["target_host"], args["invite_path"], args["invite_path"])
				return promptResult("Tenant Invite & RBAC Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "saas_webhook_egress_governance",
				Description: "Validate SaaS outbound webhook URL filtering, TLS enforcement, and HMAC signature hygiene.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope SaaS host", Required: true},
					{Name: "target_path", Description: "Webhook configuration endpoint", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Audit SaaS outbound webhook egress controls on %s%s:
1. Validate scope via 'rico_scope_validate'.
2. Call 'rico_saas_webhook_egress_audit' with target_host='%s', target_path='%s'.
3. Inspect OAST status via 'rico_oast_status' if callback correlation is enabled.
4. Document exact HTTP classification and egress policy posture.`, args["target_host"], args["target_path"], args["target_host"], args["target_path"])
				return promptResult("SaaS Webhook Egress Governance", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "scope_rbac_governance_audit",
				Description: "Inspect Ed25519 scope keys, active scope policies, CRL revocations, and MCP RBAC principal boundaries.",
				Arguments: []PromptArgument{
					{Name: "workspace_id", Description: "Optional workspace UUID", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, args["workspace_id"])
				text := banner + `Perform a Ric0 Scope & RBAC Governance Audit:
1. Call 'rico_scope_key_info' to inspect Ed25519 signing fingerprint, ChaCha20-Poly1305 vault key ID, and Port 5099 compliance.
2. Call 'rico_scope_list' and 'rico_scope_revocations_list' to review active authorizations and CRL state.
3. Call 'rico_rbac_principal_list' (admin) and 'rico_workspace_summary' to verify least-privilege bindings.
4. Verify sensitive tools with 'rico_rbac_access_check' (viewer vs admin dry-run).`
				return promptResult("Scope & RBAC Governance Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "openapi_synthesis_and_multipart_audit",
				Description: "Synthesize OpenAPI 3.x request contracts and validate multipart file upload enforcement (415/413/400).",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope API host", Required: true},
					{Name: "upload_path", Description: "Multipart upload endpoint path", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Run OpenAPI contract synthesis & multipart upload validation against %s%s:
1. Call 'rico_scope_validate' on '%s'.
2. Discover OpenAPI specs via 'rico_discover_endpoints' and synthesize contracts via 'rico_openapi_synthesize'.
3. Validate multipart upload content-type and auth enforcement via 'rico_openapi_multipart_audit' on '%s'.
4. Distinguish 404/415/422/429 per GEMINI.md Section 7.3.`, args["target_host"], args["upload_path"], args["target_host"], args["upload_path"])
				return promptResult("OpenAPI Synthesis & Multipart Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "graphql_security_assessment",
				Description: "Audit GraphQL endpoint hardening: introspection restriction, authz boundaries, and fail-closed status classification.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope GraphQL host", Required: true},
					{Name: "graphql_path", Description: "GraphQL path (default /graphql)", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				gp := args["graphql_path"]
				if gp == "" {
					gp = "/graphql"
				}
				text := banner + fmt.Sprintf(`Conduct a GraphQL defensive posture audit on %s%s:
1. Validate scope via 'rico_scope_validate'.
2. Call 'rico_graphql_audit' on target_host='%s', graphql_path='%s'.
3. Verify whether __schema introspection is restricted in production.
4. Report hardening_verdict and remediation guidance.`, args["target_host"], gp, args["target_host"], gp)
				return promptResult("GraphQL Security Assessment", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "web_cors_csrf_headers_audit",
				Description: "Audit HTTP security headers, cookie flags (HttpOnly/Secure/SameSite), and CORS origin reflection policy.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope web host", Required: true},
					{Name: "target_path", Description: "Optional path (default /)", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				tp := args["target_path"]
				if tp == "" {
					tp = "/"
				}
				text := banner + fmt.Sprintf(`Audit Web CORS, Cookie & Security Header posture on %s%s:
1. Call 'rico_scope_validate' for '%s'.
2. Call 'rico_web_cors_csrf_audit' with target_host='%s', target_path='%s'.
3. Flag cors_high_risk (origin reflection + credentials=true), missing HSTS/CSP/X-Content-Type-Options, or cookies lacking HttpOnly/Secure/SameSite.`, args["target_host"], tp, args["target_host"], args["target_host"], tp)
				return promptResult("Web CORS, Cookie & Header Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "spa_dom_posture_audit",
				Description: "Inspect SPA client-side security posture: authenticated route crawl, CSP frame-ancestors, and external script SRI.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope SPA host", Required: true},
					{Name: "target_path", Description: "Entry path (default /)", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				tp := args["target_path"]
				if tp == "" {
					tp = "/"
				}
				text := banner + fmt.Sprintf(`Perform SPA & DOM posture audit on %s%s:
1. Call 'rico_scope_validate' on '%s'.
2. Call 'rico_dom_posture_trace' to inspect CSP directives, frame-ancestors, and external script SRI integrity.
3. If dom-sidecar is configured, run 'rico_dom_crawl' and 'rico_dom_audit' for authenticated SPA route coverage.`, args["target_host"], tp, args["target_host"])
				return promptResult("SPA & DOM Posture Audit", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "auth_profile_onboarding_and_test",
				Description: "Onboard encrypted multi-role/multi-tenant HTTP auth profiles and verify live authentication before SaaS testing.",
				Arguments: []PromptArgument{
					{Name: "workspace_id", Description: "Optional workspace UUID", Required: false},
					{Name: "target_host", Description: "Target API host for verification", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, args["workspace_id"])
				text := banner + fmt.Sprintf(`Onboard and verify encrypted HTTP auth profiles for %s:
1. Call 'rico_auth_profile_manage' (action=create) for each tenant/role pair (credentials are sealed with ChaCha20-Poly1305 and never echoed).
2. Call 'rico_auth_profile_manage' (action=list) to confirm masked SHA-256 fingerprints.
3. Verify each profile against an in-scope identity endpoint using 'rico_auth_profile_test'.`, args["target_host"])
				return promptResult("Encrypted Auth Profile Onboarding", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "continuous_validation_schedule_setup",
				Description: "Configure recurring validation schedules, drift baselines, and HMAC-SHA256 signed alert webhooks.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope target host", Required: true},
					{Name: "cron_expr", Description: "5-field cron expression (e.g. '0 2 * * *')", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				cron := args["cron_expr"]
				if cron == "" {
					cron = "0 2 * * *"
				}
				text := banner + fmt.Sprintf(`Configure continuous security validation for %s (schedule: %s):
1. Call 'rico_scope_policy_upsert' to ensure a valid persistent fail-closed scope policy (Port 5099 compliant).
2. Call 'rico_schedule_create' with cron_expr='%s' and job_type='saas_blueprint' or 'campaign'.
3. Call 'rico_webhook_manage' (action=register) with an HTTPS destination and HMAC-SHA256 secret, then verify via action=test_sign.
4. Set an initial baseline via 'rico_drift_evaluate' (action=set_baseline).`, args["target_host"], cron, cron)
				return promptResult("Continuous Validation Schedule Setup", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "posture_drift_triage",
				Description: "Evaluate API route or SaaS posture drift against a saved baseline and triage regressions.",
				Arguments: []PromptArgument{
					{Name: "baseline_name", Description: "Saved drift baseline name", Required: true},
					{Name: "source_id", Description: "Optional current SaaS session UUID", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Triage security posture drift against baseline '%s':
1. Call 'rico_drift_evaluate' (action=evaluate, baseline_name='%s', source_id='%s').
2. If regression=true, call 'rico_saas_audit_diff' to pinpoint newly failing checks.
3. Export a SARIF 2.1.0 artifact via 'rico_report_sarif_export' for engineering remediation.`, args["baseline_name"], args["baseline_name"], args["source_id"])
				return promptResult("Posture Drift Triage", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "cicd_sarif_security_gate",
				Description: "Run calibrated API/SaaS validation and export a SARIF 2.1.0 report for CI/CD release gating.",
				Arguments: []PromptArgument{
					{Name: "session_id", Description: "Persisted SaaS audit session UUID", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Generate a CI/CD SARIF 2.1.0 security gate report for session '%s':
1. Call 'rico_report_sarif_export' with session_id='%s'.
2. Summarize error/warning/note counts with strict metric accuracy (GEMINI.md Section 2).
3. Recommend pass/fail CI gate decision based on confirmed high-severity isolation findings.`, args["session_id"], args["session_id"])
				return promptResult("CI/CD SARIF Security Gate", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "zero_residue_forensic_certification",
				Description: "Verify WORM audit ledger hash chain, Ed25519 Merkle dossiers, and zero-residue guarantees on PostgreSQL Port 5099.",
				Arguments: []PromptArgument{
					{Name: "run_id", Description: "Validation run UUID to certify", Required: true},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, "")
				text := banner + fmt.Sprintf(`Certify forensic integrity and zero-residue compliance for run '%s':
1. Call 'rico_db_status' to verify PostgreSQL Port 5099 isolation.
2. Call 'rico_ledger_verify' to validate the SHA-256 WORM audit hash chain.
3. Call 'rico_evidence_dossier' and 'rico_evidence_verify' for run_id='%s'.
4. Confirm cleanup_verified=true and 0 leftover artifacts.`, args["run_id"], args["run_id"])
				return promptResult("Zero-Residue Forensic Certification", text), nil
			},
		},
		{
			Prompt: Prompt{
				Name:        "full_b2b_saas_validation_engagement",
				Description: "End-to-end B2B SaaS security validation orchestration: Scope -> Discovery -> Auth Profiles -> Multi-Tenant/API/DOM/SSO -> ASVS & SARIF.",
				Arguments: []PromptArgument{
					{Name: "target_host", Description: "In-scope B2B SaaS target host", Required: true},
					{Name: "workspace_id", Description: "Optional workspace UUID", Required: false},
				},
			},
			Handler: func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
				banner := buildLiveContextBanner(s, args["workspace_id"])
				host := strings.TrimSpace(args["target_host"])
				text := banner + fmt.Sprintf(`Orchestrate a full B2B SaaS Security Validation Engagement against %s:
1. Governance: 'rico_scope_validate' + 'rico_scope_key_info' + 'rico_workspace_summary'.
2. Discovery: 'rico_discover_endpoints' + 'rico_openapi_synthesize'.
3. Auth & Isolation: 'rico_auth_profile_manage' + 'rico_auth_profile_test' + 'rico_saas_tenant_matrix_audit' + 'rico_saas_crud_isolation'.
4. Identity & Web Posture: 'rico_saas_sso_oidc_audit' + 'rico_web_cors_csrf_audit' + 'rico_dom_posture_trace' + 'rico_graphql_audit'.
5. Compliance & Gate: 'rico_saas_asvs_report' + 'rico_report_sarif_export' + 'rico_ledger_verify'.`, host)
				return promptResult("Full B2B SaaS Validation Engagement", text), nil
			},
		},
	}
}

func promptResult(desc, text string) *GetPromptResult {
	return &GetPromptResult{
		Description: desc,
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}
}
