package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func parseHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url %q: %v", rawURL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port %q: %v", u.Port(), err)
	}
	return u.Hostname(), port
}

func TestPhase5_GovernanceScopeRBACAndAuthProfiles(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()
	ctx := context.Background()

	// 1. Port 5432 must be rejected fail-closed
	res5432, err := handleScopePolicyUpsert(ctx, srv, map[string]any{
		"name":          "bad-pg",
		"allowed_ports": []any{float64(5432)},
	})
	if err != nil || !res5432.IsError || !strings.Contains(res5432.Content[0].Text, "SCOPE_VIOLATION") {
		t.Fatalf("expected SCOPE_VIOLATION for port 5432, got err=%v res=%+v", err, res5432)
	}

	// 2. Valid RFC1918 policy upsert + delete
	resUp, err := handleScopePolicyUpsert(ctx, srv, map[string]any{
		"name":          "lab-saas",
		"allowed_cidrs": []any{"10.10.0.0/24"},
		"allowed_ports": []any{float64(8080), float64(5099)},
	})
	if err != nil || resUp.IsError {
		t.Fatalf("expected valid policy upsert, got err=%v res=%+v", err, resUp)
	}
	var upOut struct {
		Policy struct {
			ID string `json:"id"`
		} `json:"policy"`
	}
	_ = json.Unmarshal([]byte(resUp.Content[0].Text), &upOut)
	if upOut.Policy.ID == "" {
		t.Fatalf("expected non-empty policy id")
	}

	resDel, err := handleScopePolicyDelete(ctx, srv, map[string]any{
		"policy_id": upOut.Policy.ID,
		"reason":    "test complete",
	})
	if err != nil || resDel.IsError {
		t.Fatalf("expected policy delete to succeed, got err=%v res=%+v", err, resDel)
	}

	// 3. Scope key info & RBAC access check
	resKey, err := handleScopeKeyInfo(ctx, srv, map[string]any{})
	if err != nil || resKey.IsError || !strings.Contains(resKey.Content[0].Text, "ChaCha20-Poly1305") {
		t.Fatalf("unexpected scope_key_info: err=%v res=%+v", err, resKey)
	}

	resCheck, err := handleRBACAccessCheck(ctx, srv, map[string]any{
		"tool_name":   "rico_scope_policy_upsert",
		"role":        "viewer",
		"target_host": "10.0.0.5",
	})
	if err != nil || resCheck.IsError || !strings.Contains(resCheck.Content[0].Text, `"rbac_allowed": false`) {
		t.Fatalf("expected viewer to be denied admin tool, got %s", resCheck.Content[0].Text)
	}

	// 4. Encrypted Auth Profile create/list must NEVER return plaintext secret
	rawSecret := "super-secret-jwt-token-999"
	resProf, err := handleAuthProfileManage(ctx, srv, map[string]any{
		"action":       "create",
		"name":         "tenant_a_user",
		"tenant_label": "tenant_a",
		"role_label":   "member",
		"auth_type":    "bearer",
		"secret_value": rawSecret,
	})
	if err != nil || resProf.IsError {
		t.Fatalf("create auth profile failed: err=%v res=%+v", err, resProf)
	}
	if strings.Contains(resProf.Content[0].Text, rawSecret) {
		t.Fatalf("plaintext secret leaked in create response!")
	}

	resList, err := handleAuthProfileManage(ctx, srv, map[string]any{"action": "list"})
	if err != nil || resList.IsError || strings.Contains(resList.Content[0].Text, rawSecret) {
		t.Fatalf("plaintext secret leaked or list failed: %+v", resList)
	}

	// 5. Auth Profile live test against httptest server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+rawSecret {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()
	host, port := parseHostPort(t, ts.URL)

	resTest, err := handleAuthProfileTest(ctx, srv, map[string]any{
		"profile_name": "tenant_a_user",
		"target_host":  host,
		"target_port":  float64(port),
		"target_path":  "/api/me",
	})
	if err != nil || resTest.IsError || !strings.Contains(resTest.Content[0].Text, `"AUTH_VERIFIED"`) {
		t.Fatalf("expected AUTH_VERIFIED, got err=%v res=%+v", err, resTest)
	}
}

func TestPhase5_SaaSWebAPIAndContinuousOps(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()
	ctx := context.Background()

	// Seed two tenant profiles
	_, _ = handleAuthProfileManage(ctx, srv, map[string]any{
		"action": "create", "name": "ta", "tenant_label": "tenant_a", "role_label": "user", "auth_type": "bearer", "secret_value": "tok-a",
	})
	_, _ = handleAuthProfileManage(ctx, srv, map[string]any{
		"action": "create", "name": "tb", "tenant_label": "tenant_b", "role_label": "user", "auth_type": "bearer", "secret_value": "tok-b",
	})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tenants/tenant_a/data":
			if r.Header.Get("Authorization") == "Bearer tok-a" {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
		case "/api/tenants/tenant_b/data":
			// Deliberately return 200 to test cross-tenant detection
			w.WriteHeader(http.StatusOK)
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"issuer":"https://auth.example.com","jwks_uri":"https://auth.example.com/jwks","code_challenge_methods_supported":["S256"],"id_token_signing_alg_values_supported":["RS256"]}`))
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"errors":[{"message":"introspection disabled"}]}`))
		case "/upload":
			w.WriteHeader(http.StatusUnsupportedMediaType)
		case "/invites/accept":
			w.WriteHeader(http.StatusUnauthorized)
		case "/idempotent":
			w.WriteHeader(http.StatusOK)
		case "/webhooks/test":
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
		}
	}))
	defer ts.Close()
	host, port := parseHostPort(t, ts.URL)

	// Tenant matrix + diff + SARIF export
	resM1, err := handleSaaSTenantMatrixAudit(ctx, srv, map[string]any{
		"target_host":    host,
		"target_port":    float64(port),
		"profile_names":  []any{"ta", "tb"},
		"resource_paths": []any{"/api/tenants/tenant_a/data", "/api/tenants/tenant_b/data"},
	})
	if err != nil || resM1.IsError || !strings.Contains(resM1.Content[0].Text, "CROSS_TENANT_ACCESS_DETECTED") {
		t.Fatalf("expected cross-tenant detection, got err=%v res=%+v", err, resM1)
	}
	var m1Out struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal([]byte(resM1.Content[0].Text), &m1Out)

	resDiff, err := handleSaaSAuditDiff(ctx, srv, map[string]any{
		"baseline_session_id": m1Out.SessionID,
		"current_session_id":  m1Out.SessionID,
	})
	if err != nil || resDiff.IsError || !strings.Contains(resDiff.Content[0].Text, `"UNCHANGED"`) {
		t.Fatalf("unexpected saas_audit_diff: err=%v res=%+v", err, resDiff)
	}

	resSARIF, err := handleReportSARIFExport(ctx, srv, map[string]any{"session_id": m1Out.SessionID})
	if err != nil || resSARIF.IsError || !strings.Contains(resSARIF.Content[0].Text, `"sarif-2.1.0"`) {
		t.Fatalf("unexpected SARIF export: err=%v res=%+v", err, resSARIF)
	}

	// OIDC, Idempotency, Invite, Webhook egress
	resOIDC, err := handleSaaSSSOOIDCAudit(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port)})
	if err != nil || resOIDC.IsError || !strings.Contains(resOIDC.Content[0].Text, `"passed_checks": 4`) {
		t.Fatalf("unexpected OIDC audit: err=%v res=%+v", err, resOIDC)
	}

	resIdem, err := handleSaaSIdempotencyAudit(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port), "target_path": "/idempotent", "concurrency": float64(10)})
	if err != nil || resIdem.IsError || !strings.Contains(resIdem.Content[0].Text, `"concurrency": 5`) {
		t.Fatalf("expected concurrency clamped to 5, got err=%v res=%+v", err, resIdem)
	}

	resInv, err := handleSaaSInviteFlowAudit(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port), "invite_path": "/invites/accept"})
	if err != nil || resInv.IsError || !strings.Contains(resInv.Content[0].Text, `"passed_checks": 1`) {
		t.Fatalf("unexpected invite audit: err=%v res=%+v", err, resInv)
	}

	// GraphQL, Multipart, CORS/CSRF, DOM posture
	resGQL, err := handleGraphQLAudit(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port)})
	if err != nil || resGQL.IsError || !strings.Contains(resGQL.Content[0].Text, `"INTROSPECTION_RESTRICTED"`) {
		t.Fatalf("unexpected graphql audit: err=%v res=%+v", err, resGQL)
	}

	resMP, err := handleOpenAPIMultipartAudit(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port), "upload_path": "/upload"})
	if err != nil || resMP.IsError || !strings.Contains(resMP.Content[0].Text, `"http_status": 415`) {
		t.Fatalf("unexpected multipart audit: err=%v res=%+v", err, resMP)
	}

	resCORS, err := handleWebCORSCSRFAudit(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port)})
	if err != nil || resCORS.IsError || !strings.Contains(resCORS.Content[0].Text, `"cors_high_risk": false`) {
		t.Fatalf("unexpected cors audit: err=%v res=%+v", err, resCORS)
	}

	resDOM, err := handleDOMPostureTrace(ctx, srv, map[string]any{"target_host": host, "target_port": float64(port)})
	if err != nil || resDOM.IsError || !strings.Contains(resDOM.Content[0].Text, `"csp_frame_ancestors_present": true`) {
		t.Fatalf("unexpected dom posture trace: err=%v res=%+v", err, resDOM)
	}

	// OpenAPI synthesize
	spec := `{"openapi":"3.0.3","paths":{"/api/projects/{id}":{"get":{"summary":"Get project"}}}}`
	resSyn, err := handleOpenAPISynthesize(ctx, srv, map[string]any{"spec_content": spec})
	if err != nil || resSyn.IsError || !strings.Contains(resSyn.Content[0].Text, `"operations_count": 1`) {
		t.Fatalf("unexpected openapi_synthesize: err=%v res=%+v", err, resSyn)
	}

	// Schedules + Drift + Webhook egress block & HMAC signing
	resSched, err := handleScheduleCreate(ctx, srv, map[string]any{
		"name": "nightly-saas", "target_host": "10.0.0.10", "target_port": float64(443), "cron_expr": "0 2 * * *", "job_type": "saas_blueprint",
	})
	if err != nil || resSched.IsError {
		t.Fatalf("schedule_create failed: err=%v res=%+v", err, resSched)
	}

	resWHBad, err := handleWebhookManage(ctx, srv, map[string]any{
		"action": "register", "name": "bad", "url": "https://127.0.0.1/hook",
	})
	if err != nil || !resWHBad.IsError || !strings.Contains(resWHBad.Content[0].Text, "EGRESS_POLICY_VIOLATION") {
		t.Fatalf("expected EGRESS_POLICY_VIOLATION for loopback webhook, got err=%v res=%+v", err, resWHBad)
	}

	resWHGood, err := handleWebhookManage(ctx, srv, map[string]any{
		"action": "register", "name": "siem-hook", "url": "https://hooks.example.com/rico", "hmac_secret": "hmac-key-123",
	})
	if err != nil || resWHGood.IsError || strings.Contains(resWHGood.Content[0].Text, "hmac-key-123") {
		t.Fatalf("webhook register failed or leaked secret: err=%v res=%+v", err, resWHGood)
	}
	var whOut struct {
		Webhook struct {
			ID string `json:"id"`
		} `json:"webhook"`
	}
	_ = json.Unmarshal([]byte(resWHGood.Content[0].Text), &whOut)

	resSig, err := handleWebhookManage(ctx, srv, map[string]any{"action": "test_sign", "webhook_id": whOut.Webhook.ID})
	if err != nil || resSig.IsError || !strings.Contains(resSig.Content[0].Text, `"signature_valid": true`) {
		t.Fatalf("expected valid HMAC signature, got err=%v res=%+v", err, resSig)
	}

	// Drift baseline + evaluate
	_, _ = handleDriftEvaluate(ctx, srv, map[string]any{
		"action": "set_baseline", "baseline_name": "api-v1", "baseline_type": "api_routes", "current_routes": []any{"/api/a", "/api/b"},
	})
	resDrift, err := handleDriftEvaluate(ctx, srv, map[string]any{
		"action": "evaluate", "baseline_name": "api-v1", "current_routes": []any{"/api/a", "/api/c"},
	})
	if err != nil || resDrift.IsError || !strings.Contains(resDrift.Content[0].Text, `"drift_detected": true`) {
		t.Fatalf("expected api route drift, got err=%v res=%+v", err, resDrift)
	}
}

func TestPhase5_Prompts24AndResources37(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()
	ctx := context.Background()

	// Verify 24 prompts
	pResp, err := srv.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":10,"method":"prompts/list"}`))
	if err != nil {
		t.Fatalf("prompts/list failed: %v", err)
	}
	var pOut struct {
		Result PromptsListResult `json:"result"`
	}
	if err := json.Unmarshal(pResp, &pOut); err != nil {
		t.Fatalf("unmarshal prompts/list: %v", err)
	}
	if len(pOut.Result.Prompts) != 24 {
		t.Fatalf("expected 24 prompts, got %d", len(pOut.Result.Prompts))
	}

	// Verify context-aware prompt rendering
	pgResp, err := srv.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":11,"method":"prompts/get","params":{"name":"saas_multitenant_isolation_audit","arguments":{"target_host":"10.0.0.5"}}}`))
	if err != nil || !strings.Contains(string(pgResp), "Live Ric0 MCP Context") {
		t.Fatalf("expected Live Ric0 MCP Context banner in prompt response, got err=%v resp=%s", err, string(pgResp))
	}

	// Verify 37 resources
	rResp, err := srv.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":12,"method":"resources/list"}`))
	if err != nil {
		t.Fatalf("resources/list failed: %v", err)
	}
	var rOut struct {
		Result ResourcesListResult `json:"result"`
	}
	if err := json.Unmarshal(rResp, &rOut); err != nil {
		t.Fatalf("unmarshal resources/list: %v", err)
	}
	if len(rOut.Result.Resources) != 37 {
		t.Fatalf("expected 37 resources, got %d", len(rOut.Result.Resources))
	}

	// Verify dynamic skill resource & RBAC matrix resource
	rrSkill, err := srv.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"rico://skills/saas-multitenant-auditor"}}`))
	if err != nil || !strings.Contains(string(rrSkill), "rric00-saas-multitenant-auditor") {
		t.Fatalf("expected dynamic skill markdown, got err=%v resp=%s", err, string(rrSkill))
	}
	rrRBAC, err := srv.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":14,"method":"resources/read","params":{"uri":"rico://rbac/matrix"}}`))
	if err != nil || !strings.Contains(string(rrRBAC), `\"total_tools\": 101`) {
		t.Fatalf("expected 101 tools in RBAC matrix resource, got err=%v resp=%s", err, string(rrRBAC))
	}
}

func TestPhase5_HardeningUpgrades(t *testing.T) {
	// 1. Strict 5-field cron validation
	if err := validateCronExpr("0 2 * * *"); err != nil {
		t.Fatalf("expected valid cron, got %v", err)
	}
	if err := validateCronExpr("*/15 0-23 1,15 1-12 0-6"); err != nil {
		t.Fatalf("expected valid complex cron, got %v", err)
	}
	if err := validateCronExpr("99 99 99 99 99"); err == nil {
		t.Fatalf("expected out-of-range cron to fail")
	}

	// 2. Resource-owners cross-tenant detection on non-/tenants/ paths & multipart 3-check matrix
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/orgs/acme/invoices":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"org":"acme"}`))
		case "/api/upload":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			bodyBytes, _ := io.ReadAll(r.Body)
			if strings.Contains(string(bodyBytes), ".php") || strings.Contains(string(bodyBytes), "application/x-sh") {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	host, port := parseHostPort(t, ts.URL)

	srv := NewServer(ServerOptions{})
	defer srv.Close()
	ctx := context.Background()

	_, err := handleAuthProfileManage(ctx, srv, map[string]any{
		"action": "create", "name": "beta_member", "auth_type": "bearer",
		"role_label": "member", "tenant_label": "tenant_b", "secret_value": "tok-b",
	})
	if err != nil {
		t.Fatalf("create profile failed: %v", err)
	}

	tmRes, err := handleSaaSTenantMatrixAudit(ctx, srv, map[string]any{
		"target_host":     host,
		"target_port":     float64(port),
		"profile_names":   []any{"beta_member"},
		"resource_paths":  []any{"/api/v1/orgs/acme/invoices"},
		"resource_owners": map[string]any{"/api/v1/orgs/acme/invoices": "tenant_a"},
	})
	if err != nil || tmRes.IsError || !strings.Contains(tmRes.Content[0].Text, "CROSS_TENANT_ACCESS_DETECTED") {
		t.Fatalf("expected resource_owners cross-tenant detection, got err=%v res=%+v", err, tmRes)
	}

	mpRes, err := handleOpenAPIMultipartAudit(ctx, srv, map[string]any{
		"target_host":  host,
		"target_port":  float64(port),
		"upload_path":  "/api/upload",
		"profile_name": "beta_member",
	})
	if err != nil || mpRes.IsError || !strings.Contains(mpRes.Content[0].Text, "unauthenticated_upload_rejected") || !strings.Contains(mpRes.Content[0].Text, "disallowed_content_type_rejected") {
		t.Fatalf("expected 3-check multipart audit output, got err=%v res=%+v", err, mpRes)
	}

	// Hydrate stored encrypted profile via profile_names in rico_saas_authz_diff.
	azRes, err := handleSaaSAuthzDiff(ctx, srv, map[string]any{
		"target_host":   host,
		"target_port":   float64(port),
		"profile_names": []any{"beta_member"},
		"profiles":      []any{map[string]any{"name": "anon", "role": "anonymous"}},
		"targets": []any{
			map[string]any{
				"path":          "/api/v1/orgs/acme/invoices",
				"owner_profile": "beta_member",
			},
		},
	})
	if err != nil || azRes.IsError || !strings.Contains(azRes.Content[0].Text, `"has_bearer": true`) {
		t.Fatalf("expected stored profile hydration with has_bearer=true, got err=%v res=%+v", err, azRes)
	}
}
