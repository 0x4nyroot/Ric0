package webprobe

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRecommendFollowUpChain_PrioritizesCriticalAndDeduplicates(t *testing.T) {
	rep := RecommendFollowUpChain(RecommendationChainInput{
		Verdicts:      []string{"CROSS_TENANT_BOLA_CONFIRMED", "DIAGNOSTIC_ERROR_LEAK_CONFIRMED"},
		Categories:    []string{"graphql", "oidc"},
		Fingerprints:  []TechFingerprint{{Name: "Next.js", Evidence: "header:x-powered-by", RecommendedProbes: []string{"plugin-appsec-369-nextjs_middleware_subrequest_bypass"}}},
	})
	if rep.TotalTriggers < 4 {
		t.Fatalf("expected >= 4 recommendations, got %d", rep.TotalTriggers)
	}
	if rep.Recommendations[0].Priority != "critical" {
		t.Fatalf("expected critical priority first, got %+v", rep.Recommendations[0])
	}
	if !rep.RequiresMutationCap {
		t.Fatal("expected RequiresMutationCap=true when BOLA triggers controlled_canary_rollback CRUD check")
	}
	if len(rep.UniqueProbes) < 6 {
		t.Fatalf("expected >= 6 unique probes, got %v", rep.UniqueProbes)
	}
}

func TestParseBurpXML_Base64RedactionAndXXERejection(t *testing.T) {
	reqRaw := "POST /api/v1/orgs/42/projects HTTP/1.1\r\nHost: app.staging.local\r\nAuthorization: Bearer burp_secret_jwt_77\r\nContent-Type: application/json\r\n\r\n{\"name\":\"demo\",\"password\":\"burpPass!\"}"
	respRaw := "HTTP/1.1 201 Created\r\nServer: nginx\r\nSet-Cookie: JSESSIONID=raw_jsess_99; HttpOnly\r\n\r\n{\"id\":\"99\"}"
	burpXML := `<?xml version="1.0"?>
<items burpVersion="2025.1">
  <item>
    <url>https://app.staging.local/api/v1/orgs/42/projects</url>
    <method>POST</method>
    <status>201</status>
    <request base64="true">` + base64.StdEncoding.EncodeToString([]byte(reqRaw)) + `</request>
    <response base64="true">` + base64.StdEncoding.EncodeToString([]byte(respRaw)) + `</response>
  </item>
</items>`

	res, err := ImportTraffic([]byte(burpXML), TrafficImportOptions{Format: "auto"})
	if err != nil {
		t.Fatalf("ImportTraffic(BurpXML) failed: %v", err)
	}
	if res.Format != "burp-xml" {
		t.Fatalf("expected format burp-xml, got %q", res.Format)
	}
	if len(res.Endpoints) != 1 || res.Endpoints[0].Path != "/api/v1/orgs/{id}/projects" {
		t.Fatalf("unexpected Burp endpoints: %+v", res.Endpoints)
	}
	for _, step := range res.WorkflowSteps {
		if strings.Contains(step.Body, "burpPass!") {
			t.Fatalf("password leaked from Burp XML body: %s", step.Body)
		}
		for _, hv := range step.Headers {
			if strings.Contains(hv, "burp_secret_jwt_77") {
				t.Fatalf("bearer leaked from Burp XML header: %+v", step.Headers)
			}
		}
	}

	// XXE / DTD entity declaration must be rejected fail-closed.
	xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><items><item><url>&xxe;</url></item></items>`
	if _, err := ParseBurpXML([]byte(xxe), TrafficImportOptions{}); err == nil || !strings.Contains(err.Error(), "SECURITY_REJECTED") {
		t.Fatalf("expected XXE DTD rejection, got err=%v", err)
	}
}

func TestPlanNestedCRUDChainsFromEndpoints_BuildsLIFOCleanupOrder(t *testing.T) {
	eps := []DiscoveredEndpoint{
		{Path: "/api/orgs", Methods: []string{"GET", "POST"}},
		{Path: "/api/orgs/{org_id}", Methods: []string{"GET", "DELETE"}},
		{Path: "/api/orgs/{org_id}/projects", Methods: []string{"GET", "POST"}},
		{Path: "/api/orgs/{org_id}/projects/{project_id}", Methods: []string{"GET", "PATCH", "DELETE"}},
		{Path: "/api/orgs/{org_id}/projects/{project_id}/tasks", Methods: []string{"GET", "POST"}},
		{Path: "/api/orgs/{org_id}/projects/{project_id}/tasks/{id}", Methods: []string{"GET", "DELETE"}},
	}

	chains := PlanNestedCRUDChainsFromEndpoints(eps, CRUDPlanOptions{})
	if len(chains) != 1 {
		t.Fatalf("expected 1 nested 3-level CRUD chain, got %d: %+v", len(chains), chains)
	}
	ch := chains[0]
	if ch.Depth != 3 || ch.RootResource != "orgs" {
		t.Fatalf("unexpected chain depth/root: %+v", ch)
	}
	// Verify strict LIFO reverse cleanup order: tasks -> projects -> orgs.
	if len(ch.CleanupOrder) != 3 ||
		!strings.HasSuffix(ch.CleanupOrder[0], "/tasks/{id}") ||
		!strings.HasSuffix(ch.CleanupOrder[1], "/projects/{project_id}") ||
		!strings.HasSuffix(ch.CleanupOrder[2], "/orgs/{org_id}") {
		t.Fatalf("expected reverse LIFO cleanup order, got %v", ch.CleanupOrder)
	}
}
