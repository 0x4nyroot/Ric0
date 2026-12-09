package webprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestExecuteNestedCRUDChains_ThreeLevelLIFOCleanup(t *testing.T) {
	var mu sync.Mutex
	var ops []string
	var deleteOrder []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		ops = append(ops, r.Method+" "+r.URL.Path+" ["+auth+"]")
		if r.Method == http.MethodDelete {
			deleteOrder = append(deleteOrder, r.URL.Path)
		}
		mu.Unlock()

		// Cross-tenant isolation enforced.
		if auth == "Bearer tenant-b" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/orgs":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"org-101"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/orgs/org-101/projects":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"proj-202"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/orgs/org-101/projects/proj-202/tasks":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"task-303"}`))
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	endpoints := []DiscoveredEndpoint{
		{Path: "/api/orgs", Methods: []string{"POST"}},
		{Path: "/api/orgs/{org_id}", Methods: []string{"GET", "DELETE"}},
		{Path: "/api/orgs/{org_id}/projects", Methods: []string{"POST"}},
		{Path: "/api/orgs/{org_id}/projects/{proj_id}", Methods: []string{"GET", "DELETE"}},
		{Path: "/api/orgs/{org_id}/projects/{proj_id}/tasks", Methods: []string{"POST"}},
		{Path: "/api/orgs/{org_id}/projects/{proj_id}/tasks/{task_id}", Methods: []string{"GET", "DELETE"}},
	}

	chains := PlanNestedCRUDChainsFromEndpoints(endpoints, CRUDPlanOptions{})
	if len(chains) != 1 || chains[0].Depth != 3 {
		t.Fatalf("expected 1 chain of depth 3, got %+v", chains)
	}

	report, err := ExecuteNestedCRUDChains(context.Background(), NestedCRUDExecutionOptions{
		TargetHost:         u.Hostname(),
		TargetPort:         port,
		OwnerProfile:       "owner",
		CrossTenantProfile: "attacker",
		Profiles: []AuthProfile{
			{Name: "owner", AuthBearer: "tenant-a"},
			{Name: "attacker", AuthBearer: "tenant-b"},
		},
		Chains: chains,
	})
	if err != nil {
		t.Fatalf("ExecuteNestedCRUDChains failed: %v", err)
	}
	if !report.AllCleanupsVerified {
		t.Fatalf("expected AllCleanupsVerified=true, got false: %+v", report)
	}
	if report.TotalLevelsCreated != 3 {
		t.Fatalf("expected 3 levels created, got %d", report.TotalLevelsCreated)
	}
	if report.OverallVerdict != "NESTED_CHAIN_ISOLATION_VERIFIED" {
		t.Fatalf("unexpected verdict: %s", report.OverallVerdict)
	}

	wantLIFO := []string{
		"/api/orgs/org-101/projects/proj-202/tasks/task-303",
		"/api/orgs/org-101/projects/proj-202",
		"/api/orgs/org-101",
	}
	if len(deleteOrder) != 3 {
		t.Fatalf("expected 3 deletes, got %v", deleteOrder)
	}
	for i := range wantLIFO {
		if deleteOrder[i] != wantLIFO[i] {
			t.Fatalf("LIFO delete order mismatch at %d: got %s, want %s", i, deleteOrder[i], wantLIFO[i])
		}
	}
}

func TestExecuteNestedCRUDChains_PartialFailureStillCleansUpLIFO(t *testing.T) {
	var deleteOrder []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/orgs":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"org-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/orgs/org-1/projects":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid project"}`))
		case r.Method == http.MethodDelete:
			deleteOrder = append(deleteOrder, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	endpoints := []DiscoveredEndpoint{
		{Path: "/api/orgs", Methods: []string{"POST"}},
		{Path: "/api/orgs/{id}", Methods: []string{"DELETE"}},
		{Path: "/api/orgs/{id}/projects", Methods: []string{"POST"}},
		{Path: "/api/orgs/{id}/projects/{pid}", Methods: []string{"DELETE"}},
	}
	chains := PlanNestedCRUDChainsFromEndpoints(endpoints, CRUDPlanOptions{})

	report, err := ExecuteNestedCRUDChains(context.Background(), NestedCRUDExecutionOptions{
		TargetHost:   u.Hostname(),
		TargetPort:   port,
		OwnerProfile: "owner",
		Profiles:     []AuthProfile{{Name: "owner", AuthBearer: "a"}},
		Chains:       chains,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.AllCleanupsVerified {
		t.Fatalf("expected parent cleanup verified even on child failure: %s", mustJSON(report))
	}
	if len(deleteOrder) != 1 || deleteOrder[0] != "/api/orgs/org-1" {
		t.Fatalf("expected parent /api/orgs/org-1 cleaned up, got %v", deleteOrder)
	}
	if !strings.Contains(report.Chains[0].ChainVerdict, "FAILED") {
		t.Fatalf("expected chain verdict failure, got %s", report.Chains[0].ChainVerdict)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
