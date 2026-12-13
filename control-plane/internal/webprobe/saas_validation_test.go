package webprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func parseHostPortFromURL(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url %q: %v", rawURL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port from %q: %v", rawURL, err)
	}
	return u.Hostname(), port
}

func TestAuthProfileManager_AutoRefreshCookieCSRFAndZeroize(t *testing.T) {
	refreshCalls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/refresh":
			refreshCalls++
			http.SetCookie(w, &http.Cookie{Name: "csrf_tok", Value: "csrf-val-999"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"fresh-jwt-abc","expires_in":120}`))
		case "/api/v1/check":
			if r.Header.Get("Authorization") != "Bearer fresh-jwt-abc" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			if r.Header.Get("X-CSRF-Token") != "csrf-val-999" {
				http.Error(w, "missing csrf", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	mgr, err := NewAuthProfileManager([]AuthProfile{
		{
			Name:           "tenant_a_member",
			TenantID:       "tenant-a",
			Role:           "member",
			CSRFHeader:     "X-CSRF-Token",
			CSRFCookieName: "csrf_tok",
			RefreshSpec: &TokenRefreshSpec{
				Method:            "POST",
				Path:              "/auth/refresh",
				Body:              `{"grant_type":"refresh_token"}`,
				TokenJSONPath:     "access_token",
				ExpiresInJSONPath: "expires_in",
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthProfileManager: %v", err)
	}

	client := NewWebProbeHTTPClient(0, true, nil)
	req, _ := http.NewRequestWithContext(context.Background(), "GET", ts.URL+"/api/v1/check", nil)
	if err := mgr.ApplyToRequest(context.Background(), "tenant_a_member", req, client, ts.URL); err != nil {
		t.Fatalf("ApplyToRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK after refresh + CSRF mirror, got %d", resp.StatusCode)
	}
	if refreshCalls != 1 {
		t.Fatalf("expected 1 refresh call, got %d", refreshCalls)
	}

	// Snapshot must never leak raw bearer token or cookie value.
	snapBytes, _ := json.Marshal(mgr.RedactedSnapshot())
	if strings.Contains(string(snapBytes), "fresh-jwt-abc") || strings.Contains(string(snapBytes), "csrf-val-999") {
		t.Fatalf("RedactedSnapshot leaked raw credentials: %s", string(snapBytes))
	}

	mgr.Zeroize()
	prof, _ := mgr.Get("tenant_a_member")
	if prof.AuthBearer != "" || len(prof.Cookies) != 0 {
		t.Fatalf("Zeroize did not wipe credentials: %+v", prof)
	}
}

func TestExecuteAuthzDiff_SecureSaaS_NoFalsePositivesOverTLS(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/records":
			// Secure backend: ignores X-Tenant-Id header and returns caller's OWN tenant records.
			switch auth {
			case "Bearer tok-tenant-a":
				_, _ = w.Write([]byte(`{"tenant":"tenant-a","records":[{"id":"rec-a-101","secret":"alpha-only"}]}`))
			case "Bearer tok-tenant-b":
				_, _ = w.Write([]byte(`{"tenant":"tenant-b","records":[{"id":"rec-b-202","secret":"beta-only"}]}`))
			default:
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			}
		case "/api/v1/admin/billing":
			if auth == "Bearer tok-tenant-a-admin" {
				_, _ = w.Write([]byte(`{"tenant":"tenant-a","plan":"enterprise"}`))
				return
			}
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	host, port := parseHostPortFromURL(t, ts.URL)
	report, err := ExecuteAuthzDiff(context.Background(), AuthzDiffOptions{
		TargetHost: host,
		TargetPort: port,
		UseTLS:     true,
		Profiles: []AuthProfile{
			{Name: "anonymous", Role: "anonymous"},
			{Name: "tenant_a_member", TenantID: "tenant-a", Role: "member", AuthBearer: "tok-tenant-a"},
			{Name: "tenant_a_admin", TenantID: "tenant-a", Role: "admin", AuthBearer: "tok-tenant-a-admin"},
			{Name: "tenant_b_member", TenantID: "tenant-b", Role: "member", AuthBearer: "tok-tenant-b"},
		},
		Targets: []AuthzDiffTarget{
			{
				Name:                    "Tenant records list",
				Method:                  "GET",
				Path:                    "/api/v1/records",
				OwnerProfile:            "tenant_a_member",
				OwnerTenantID:           "tenant-a",
				CanaryTokens:            []string{"rec-a-101", "alpha-only"},
				ForeignCanaryTokens:     []string{"rec-b-202", "beta-only"},
				MutatingHeaderOverrides: map[string]string{"X-Tenant-Id": "tenant-b", "X-Org-Id": "tenant-b"},
			},
			{
				Name:          "Admin billing",
				Method:        "GET",
				Path:          "/api/v1/admin/billing",
				OwnerProfile:  "tenant_a_admin",
				OwnerTenantID: "tenant-a",
				AllowedRoles:  []string{"admin", "owner"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteAuthzDiff failed: %v", err)
	}
	if report.OverallVerdict != "TENANT_AND_ROLE_ISOLATION_VERIFIED" {
		b, _ := json.MarshalIndent(report, "", "  ")
		t.Fatalf("expected TENANT_AND_ROLE_ISOLATION_VERIFIED, got %s:\n%s", report.OverallVerdict, string(b))
	}
	if report.FindingsCount != 0 {
		t.Fatalf("expected 0 findings on secure SaaS, got %d", report.FindingsCount)
	}
	if report.FalsePositiveGuardsApplied < 3 {
		t.Fatalf("expected >= 3 false-positive guards (tenant B own data + 2 ignored headers), got %d", report.FalsePositiveGuardsApplied)
	}
}

func TestExecuteAuthzDiff_DetectsCrossTenantLeakHeaderOverrideAndBFLA(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/records":
			// Vulnerable: honors spoofed X-Tenant-Id header AND leaks tenant-a data to tenant-b!
			if r.Header.Get("X-Tenant-Id") == "tenant-b" {
				_, _ = w.Write([]byte(`{"tenant":"tenant-b","records":[{"id":"rec-b-202"}]}`))
				return
			}
			if auth == "Bearer tok-tenant-a" || auth == "Bearer tok-tenant-b" {
				_, _ = w.Write([]byte(`{"tenant":"tenant-a","records":[{"id":"rec-a-101"}]}`))
				return
			}
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		case "/api/v1/admin/settings":
			// Vulnerable BFLA: member can access admin endpoint.
			if auth == "Bearer tok-tenant-a-admin" || auth == "Bearer tok-tenant-a" {
				_, _ = w.Write([]byte(`{"tenant":"tenant-a","sso_secret":"configured"}`))
				return
			}
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	host, port := parseHostPortFromURL(t, ts.URL)
	report, err := ExecuteAuthzDiff(context.Background(), AuthzDiffOptions{
		TargetHost: host,
		TargetPort: port,
		Profiles: []AuthProfile{
			{Name: "anonymous", Role: "anonymous"},
			{Name: "tenant_a_member", TenantID: "tenant-a", Role: "member", AuthBearer: "tok-tenant-a"},
			{Name: "tenant_a_admin", TenantID: "tenant-a", Role: "admin", AuthBearer: "tok-tenant-a-admin"},
			{Name: "tenant_b_member", TenantID: "tenant-b", Role: "member", AuthBearer: "tok-tenant-b"},
		},
		Targets: []AuthzDiffTarget{
			{
				Path:                    "/api/v1/records",
				OwnerProfile:            "tenant_a_member",
				OwnerTenantID:           "tenant-a",
				CanaryTokens:            []string{"rec-a-101"},
				ForeignCanaryTokens:     []string{"rec-b-202"},
				MutatingHeaderOverrides: map[string]string{"X-Tenant-Id": "tenant-b"},
			},
			{
				Path:          "/api/v1/admin/settings",
				OwnerProfile:  "tenant_a_admin",
				OwnerTenantID: "tenant-a",
				AllowedRoles:  []string{"admin", "owner"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteAuthzDiff failed: %v", err)
	}
	if report.OverallVerdict != "CONTROL_GAP_CONFIRMED" {
		t.Fatalf("expected CONTROL_GAP_CONFIRMED, got %s", report.OverallVerdict)
	}

	verdicts := map[string]bool{}
	for _, res := range report.Results {
		for _, obs := range res.Observations {
			verdicts[obs.Verdict] = true
		}
	}
	for _, want := range []string{"CROSS_TENANT_DATA_LEAK_CONFIRMED", "TENANT_HEADER_OVERRIDE_CONFIRMED", "BFLA_PRIVILEGE_GAP_CONFIRMED"} {
		if !verdicts[want] {
			t.Errorf("expected verdict %s to be detected, saw %v", want, verdicts)
		}
	}
}

func TestExecuteAuthzDiff_RejectsForbiddenPort5432(t *testing.T) {
	_, err := ExecuteAuthzDiff(context.Background(), AuthzDiffOptions{
		TargetHost: "127.0.0.1",
		TargetPort: 5432,
		Profiles:   []AuthProfile{{Name: "anon", Role: "anonymous"}},
		Targets:    []AuthzDiffTarget{{Path: "/", OwnerProfile: "anon"}},
	})
	if err == nil || !strings.Contains(err.Error(), "SCOPE_VIOLATION") {
		t.Fatalf("expected SCOPE_VIOLATION for port 5432, got %v", err)
	}
}

func TestPlanAndExecuteCRUDIsolation_SecureAndVulnerableWithZeroResidue(t *testing.T) {
	endpoints := []DiscoveredEndpoint{
		{
			Path:         "/api/v1/projects",
			Methods:      []string{"GET", "POST"},
			ContentType:  "application/json",
			BodyTemplate: `{"name":"canary-proj"}`,
		},
		{
			Path:         "/api/v1/projects/{project_id}",
			Methods:      []string{"GET", "PATCH", "DELETE"},
			ContentType:  "application/json",
			BodyTemplate: `{"name":"updated-proj"}`,
		},
	}

	plans := PlanCRUDResourcesFromEndpoints(endpoints, CRUDPlanOptions{})
	if len(plans) != 1 || plans[0].ResourceName != "projects" || plans[0].ParamName != "project_id" {
		t.Fatalf("unexpected CRUD plans: %+v", plans)
	}

	runAgainstBackend := func(t *testing.T, enforceIsolation bool) (*CRUDIsolationReport, int) {
		t.Helper()
		var mu sync.Mutex
		store := map[string]string{} // id -> owner tenant
		seq := 0

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			tenant := ""
			switch r.Header.Get("Authorization") {
			case "Bearer tok-a":
				tenant = "tenant-a"
			case "Bearer tok-b":
				tenant = "tenant-b"
			default:
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}

			mu.Lock()
			defer mu.Unlock()
			if r.URL.Path == "/api/v1/projects" && r.Method == http.MethodPost {
				seq++
				id := fmt.Sprintf("proj-%d", seq)
				store[id] = tenant
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, `{"id":"%s","tenant":"%s"}`, id, tenant)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/v1/projects/") {
				id := strings.TrimPrefix(r.URL.Path, "/api/v1/projects/")
				owner, exists := store[id]
				if !exists {
					http.NotFound(w, r)
					return
				}
				if enforceIsolation && owner != tenant {
					http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
					return
				}
				switch r.Method {
				case http.MethodGet:
					_, _ = fmt.Fprintf(w, `{"id":"%s","tenant":"%s"}`, id, owner)
				case http.MethodPatch:
					_, _ = fmt.Fprintf(w, `{"id":"%s","updated":true}`, id)
				case http.MethodDelete:
					delete(store, id)
					w.WriteHeader(http.StatusNoContent)
				}
				return
			}
			http.NotFound(w, r)
		}))
		defer ts.Close()

		host, port := parseHostPortFromURL(t, ts.URL)
		rep, err := ExecuteCRUDIsolationPlan(context.Background(), CRUDExecutionOptions{
			TargetHost:         host,
			TargetPort:         port,
			OwnerProfile:       "tenant_a",
			CrossTenantProfile: "tenant_b",
			Profiles: []AuthProfile{
				{Name: "tenant_a", TenantID: "tenant-a", Role: "member", AuthBearer: "tok-a"},
				{Name: "tenant_b", TenantID: "tenant-b", Role: "member", AuthBearer: "tok-b"},
			},
			Plans: plans,
		})
		if err != nil {
			t.Fatalf("ExecuteCRUDIsolationPlan: %v", err)
		}
		mu.Lock()
		remaining := len(store)
		mu.Unlock()
		return rep, remaining
	}

	// 1. Secure backend: isolated + zero residue.
	secRep, secLeft := runAgainstBackend(t, true)
	if secRep.OverallVerdict != "TENANT_ISOLATION_VERIFIED" || secRep.FindingsCount != 0 {
		t.Fatalf("expected secure CRUD isolation verified, got %+v", secRep)
	}
	if !secRep.AllCleanupsVerified || secLeft != 0 {
		t.Fatalf("expected zero residue after cleanup, verified=%v remaining=%d", secRep.AllCleanupsVerified, secLeft)
	}

	// 2. Vulnerable backend: detects cross-tenant BOLA on read/update/delete + zero residue.
	vulnRep, vulnLeft := runAgainstBackend(t, false)
	if vulnRep.OverallVerdict != "CROSS_TENANT_BOLA_CONFIRMED" || vulnRep.FindingsCount != 3 {
		t.Fatalf("expected 3 BOLA findings on vulnerable backend, got verdict=%s count=%d", vulnRep.OverallVerdict, vulnRep.FindingsCount)
	}
	if !vulnRep.AllCleanupsVerified || vulnLeft != 0 {
		t.Fatalf("expected cleanup verified even on vulnerable backend, verified=%v remaining=%d", vulnRep.AllCleanupsVerified, vulnLeft)
	}
}

func TestAuthProfile_UnmarshalJSONAliases_And_AuthzDiffBearer(t *testing.T) {
	raw := `[
		{"name":"anon","role":"anonymous"},
		{"name":"user_a","auth_type":"bearer","secret_value":"Bearer tok-a-123","role_label":"member","tenant_label":"tenant_a"}
	]`
	var profiles []AuthProfile
	if err := json.Unmarshal([]byte(raw), &profiles); err != nil {
		t.Fatalf("unmarshal aliases failed: %v", err)
	}
	if len(profiles) != 2 || profiles[1].AuthBearer != "tok-a-123" || profiles[1].Role != "member" || profiles[1].TenantID != "tenant_a" {
		t.Fatalf("unexpected unmarshaled profile: %+v", profiles)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/private" {
			if r.Header.Get("Authorization") != "Bearer tok-a-123" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"owner":"tenant_a","secret":"canary-ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	host, port := parseHostPortFromURL(t, ts.URL)
	rep, err := ExecuteAuthzDiff(context.Background(), AuthzDiffOptions{
		TargetHost: host,
		TargetPort: port,
		Profiles:   profiles,
		Targets: []AuthzDiffTarget{
			{
				Path:         "/api/private",
				OwnerProfile: "user_a",
				AllowedRoles: []string{"member"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteAuthzDiff: %v", err)
	}
	if !rep.Profiles[1].HasBearer {
		t.Fatalf("expected HasBearer=true on user_a profile summary, got %+v", rep.Profiles[1])
	}
	if rep.Results[0].Baseline.HTTPStatus != 200 || rep.Results[0].Observations[0].HTTPStatus != 401 {
		t.Fatalf("expected owner 200 and anon 401, got baseline=%d obs=%d", rep.Results[0].Baseline.HTTPStatus, rep.Results[0].Observations[0].HTTPStatus)
	}
}
