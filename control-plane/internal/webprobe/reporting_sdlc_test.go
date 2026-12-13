package webprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderAutonomousScanHTML_XSSAutoEscapedAndAttested(t *testing.T) {
	rep := &AutonomousScanReport{
		GeneratedAt:         "2026-12-08T12:00:00Z",
		TargetHost:          "127.0.0.1",
		TargetPort:          8080,
		ScanProfile:         "full_exploit",
		DiscoveredEndpoints: 12,
		FindingsCount:       1,
		SeverityCounts:      map[string]int{"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
		OverallVerdict:      "VULNERABILITIES_AND_EXPLOITS_CONFIRMED",
		DurationMs:          320,
		Findings: []UnifiedFinding{
			{
				Source:      "exploit_verify",
				ID:          "sqli:union",
				Title:       "SQLI_CONFIRMED <script>alert(1)</script>",
				Severity:    "critical",
				CWE:         "CWE-89",
				CVSSv4Score: 9.3,
				Method:      "GET",
				URL:         "/api/items?id=1",
				Param:       "id",
				Evidence:    "Extracted version row <b>sqlite</b>",
				Remediation: "Use parameterized queries",
				CurlPoC:     "curl -s 'http://127.0.0.1:8080/api/items?id=1'",
			},
		},
	}

	htmlBytes, err := RenderAutonomousScanHTML(rep, "merkle_root_abc123")
	if err != nil {
		t.Fatalf("RenderAutonomousScanHTML failed: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "merkle_root_abc123") {
		t.Fatalf("expected Merkle digest in HTML report")
	}
	if strings.Contains(htmlStr, "<script>alert(1)</script>") {
		t.Fatalf("raw unescaped <script> tag must not appear in HTML output")
	}
	if !strings.Contains(htmlStr, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped script payload in HTML output")
	}
}

func TestExportFindingsToSDLC_DryRunAndLiveHTTPRoundTrip(t *testing.T) {
	rep := &AutonomousScanReport{
		TargetHost:     "api.staging.local",
		TargetPort:     443,
		FindingsCount:  2,
		SeverityCounts: map[string]int{"critical": 1, "low": 1},
		Findings: []UnifiedFinding{
			{ID: "sqli-1", Title: "SQL Injection", Severity: "critical", CWE: "CWE-89", CVSSv4Score: 9.3, Method: "POST", URL: "/v1/orders", Evidence: "row leaked"},
			{ID: "hdr-1", Title: "Missing HSTS", Severity: "low", CWE: "CWE-319", CVSSv4Score: 3.1, Method: "GET", URL: "/", Evidence: "no header"},
		},
	}

	// Dry-run Linear export filtered to critical+high should include only 1 finding.
	dryRep, err := ExportFindingsToSDLC(context.Background(), rep, SDLCExportOptions{
		Provider:    SDLCLinear,
		TeamID:      "TEAM-SEC",
		MinSeverity: "high",
		DryRun:      true,
	})
	if err != nil {
		t.Fatalf("Linear dry-run failed: %v", err)
	}
	if dryRep.ExportedCount != 1 || dryRep.Tickets[0].Status != "dry_run" {
		t.Fatalf("unexpected Linear dry-run output: %+v", dryRep)
	}

	// Live mock GitHub Issues endpoint test.
	var receivedAuth string
	var receivedTitle string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/app/issues" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		receivedAuth = r.Header.Get("Authorization")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		receivedTitle, _ = body["title"].(string)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":42,"html_url":"https://github.com/acme/app/issues/42"}`))
	}))
	defer ghSrv.Close()

	liveRep, err := ExportFindingsToSDLC(context.Background(), rep, SDLCExportOptions{
		Provider:    SDLCGitHub,
		EndpointURL: ghSrv.URL,
		RepoOwner:   "acme",
		RepoName:    "app",
		Token:       "ghp_test_token",
		MinSeverity: "critical",
	})
	if err != nil {
		t.Fatalf("GitHub live export failed: %v", err)
	}
	if liveRep.ExportedCount != 1 || liveRep.Tickets[0].RemoteID != "#42" || receivedAuth != "Bearer ghp_test_token" {
		t.Fatalf("unexpected GitHub live export response: %+v auth=%s title=%s", liveRep, receivedAuth, receivedTitle)
	}
}

func TestBuildRetestOptionsFromAutonomousReport_RegressionLoop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Remediated endpoint now enforces 403 Forbidden.
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Access Denied"))
	}))
	defer srv.Close()

	var port int
	_, _ = json.Marshal(srv.URL)
	parts := strings.Split(srv.Listener.Addr().String(), ":")
	if len(parts) == 2 {
		for _, ch := range parts[1] {
			port = port*10 + int(ch-'0')
		}
	}

	opts, err := BuildRetestOptionsFromAutonomousReport(&AutonomousScanReport{
		ScanID:      "scan-ret-1",
		TargetHost:  "127.0.0.1",
		TargetPort:  port,
		ScanProfile: "full_exploit",
		Findings: []UnifiedFinding{
			{ID: "admin-exposed", Title: "Unauthenticated Admin", Severity: "high", Method: "GET", URL: "/admin"},
		},
	})
	if err != nil {
		t.Fatalf("BuildRetestOptionsFromAutonomousReport failed: %v", err)
	}
	res, err := ExecuteRetest(context.Background(), opts)
	if err != nil {
		t.Fatalf("ExecuteRetest failed: %v", err)
	}
	if res.FixedCount != 1 || res.OverallVerdict == "" {
		t.Fatalf("expected closed-loop retest FIXED=1, got %+v", res)
	}
}
