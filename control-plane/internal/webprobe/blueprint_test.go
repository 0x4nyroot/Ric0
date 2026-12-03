package webprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestGenerateAndExecuteSaaSBlueprint_EndToEndOverTLS(t *testing.T) {
	openAPIDoc := `{
		"openapi": "3.0.3",
		"info": {"title": "Acme B2B SaaS", "version": "1.0.0"},
		"paths": {
			"/api/v1/projects": {
				"get": {"responses": {"200": {"description": "ok"}}},
				"post": {
					"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}},
					"responses": {"201": {"description": "created"}}
				}
			},
			"/api/v1/projects/{project_id}": {
				"get": {"responses": {"200": {"description": "ok"}}},
				"patch": {"responses": {"200": {"description": "ok"}}},
				"delete": {"responses": {"204": {"description": "deleted"}}}
			},
			"/api/v1/admin/billing": {
				"get": {"responses": {"200": {"description": "ok"}}}
			},
			"/api/v1/seats": {
				"post": {"responses": {"201": {"description": "created"}}}
			},
			"/graphql": {
				"post": {"responses": {"200": {"description": "ok"}}}
			},
			"/webhooks/billing": {
				"post": {"responses": {"200": {"description": "ok"}}}
			}
		}
	}`

	var mu sync.Mutex
	store := map[string]string{}
	seq := 0
	var seatCalls int32

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/openapi.json" {
			_, _ = w.Write([]byte(openAPIDoc))
			return
		}
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`{"service":"acme-b2b-saas"}`))
			return
		}
		if r.URL.Path == "/graphql" {
			http.Error(w, `{"errors":[{"message":"introspection disabled"}]}`, http.StatusForbidden)
			return
		}
		if r.URL.Path == "/webhooks/billing" {
			http.Error(w, `{"error":"invalid signature"}`, http.StatusUnauthorized)
			return
		}

		auth := r.Header.Get("Authorization")
		tenant := ""
		role := ""
		switch auth {
		case "Bearer tok-a-member":
			tenant, role = "tenant-a", "member"
		case "Bearer tok-a-admin":
			tenant, role = "tenant-a", "admin"
		case "Bearer tok-b-member":
			tenant, role = "tenant-b", "member"
		default:
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		switch {
		case r.URL.Path == "/api/v1/admin/billing":
			if role != "admin" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"tenant":"tenant-a","plan":"enterprise"}`))
		case r.URL.Path == "/api/v1/seats" && r.Method == http.MethodPost:
			if atomic.AddInt32(&seatCalls, 1) == 1 {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"seat":"ok"}`))
				return
			}
			http.Error(w, `{"error":"quota exceeded"}`, http.StatusConflict)
		case r.URL.Path == "/api/v1/projects" && r.Method == http.MethodGet:
			_, _ = fmt.Fprintf(w, `{"tenant":"%s","items":[{"id":"%s-seed"}]}`, tenant, tenant)
		case r.URL.Path == "/api/v1/projects" && r.Method == http.MethodPost:
			mu.Lock()
			seq++
			id := fmt.Sprintf("proj-%d", seq)
			store[id] = tenant
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"id":"%s","tenant":"%s"}`, id, tenant)
		case strings.HasPrefix(r.URL.Path, "/api/v1/projects/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/projects/")
			mu.Lock()
			owner, exists := store[id]
			if !exists {
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			if owner != tenant {
				mu.Unlock()
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			if r.Method == http.MethodDelete {
				delete(store, id)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"id":"%s","tenant":"%s"}`, id, owner)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	host, port := parseHostPortFromURL(t, ts.URL)
	runRes, err := ExecuteSaaSBlueprint(context.Background(), SaaSBlueprintRunOptions{
		TargetHost:         host,
		TargetPort:         port,
		UseTLS:             true,
		Environment:        "staging",
		OpenAPIPath:        "/openapi.json",
		OwnerProfile:       "tenant_a_member",
		AdminProfile:       "tenant_a_admin",
		CrossTenantProfile: "tenant_b_member",
		CanaryTokens:       []string{"tenant-a-seed"},
		ForeignCanaryTokens: []string{"tenant-b-seed"},
		Profiles: []AuthProfile{
			{Name: "anonymous", Role: "anonymous"},
			{Name: "tenant_a_member", TenantID: "tenant-a", Role: "member", AuthBearer: "tok-a-member"},
			{Name: "tenant_a_admin", TenantID: "tenant-a", Role: "admin", AuthBearer: "tok-a-admin"},
			{Name: "tenant_b_member", TenantID: "tenant-b", Role: "member", AuthBearer: "tok-b-member"},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSaaSBlueprint failed: %v", err)
	}
	if runRes.Blueprint == nil || len(runRes.Blueprint.CRUDPlans) != 1 || len(runRes.Blueprint.AuthzDiffTargets) < 2 || len(runRes.Blueprint.QuotaTargets) != 1 {
		t.Fatalf("unexpected synthesized blueprint: %+v", runRes.Blueprint)
	}
	if runRes.ComplianceReport == nil || runRes.ComplianceReport.GateDecision != "PASS" {
		t.Fatalf("expected PASS CI gate on hardened B2B SaaS, got %+v\n%s", runRes.ComplianceReport, runRes.MarkdownReport)
	}
	if !runRes.ComplianceReport.ZeroResidueVerified {
		t.Fatalf("expected zero-residue verified")
	}
	mu.Lock()
	leftover := len(store)
	mu.Unlock()
	if leftover != 0 {
		t.Fatalf("expected 0 leftover records in target store, got %d", leftover)
	}
}
