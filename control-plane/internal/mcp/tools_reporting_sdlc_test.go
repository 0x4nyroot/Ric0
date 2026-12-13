package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/webprobe"
)

func TestMCP_ReportExport_SDLCExport_AndAutonomousRetest(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	// Remediated target: /admin/debug returns 403 Forbidden.
	remediatedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/debug" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Forbidden"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer remediatedSrv.Close()

	u, _ := url.Parse(remediatedSrv.URL)
	port, _ := strconv.Atoi(u.Port())

	sampleReport := webprobe.AutonomousScanReport{
		GeneratedAt:         "2026-12-08T16:59:00Z",
		TargetHost:          u.Hostname(),
		TargetPort:          port,
		ScanProfile:         "full_exploit",
		ScanID:              "mcp-scan-retest-1",
		DiscoveredEndpoints: 4,
		FindingsCount:       1,
		SeverityCounts:      map[string]int{"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
		OverallVerdict:      "VULNERABILITIES_AND_EXPLOITS_CONFIRMED",
		Findings: []webprobe.UnifiedFinding{
			{
				Source:      "template_engine",
				ID:          "admin-debug-exposed",
				Title:       "Exposed Admin Debug Endpoint <script>alert(1)</script>",
				Verdict:     "EXPOSURE_CONFIRMED",
				Severity:    "high",
				CWE:         "CWE-200",
				CVSSv4Score: 8.2,
				Method:      "GET",
				URL:         "/admin/debug",
				Evidence:    "Debug info leaked",
				Remediation: "Restrict /admin/debug with RBAC",
				CurlPoC:     "curl -s 'http://" + u.Host + "/admin/debug'",
			},
		},
	}

	rawRepBytes, _ := json.Marshal(sampleReport)
	var repObj map[string]any
	_ = json.Unmarshal(rawRepBytes, &repObj)

	// 1. rico_report_export -> HTML + write to temp file
	htmlOutPath := filepath.Join(t.TempDir(), "report.html")
	htmlRes, err := handleReportExport(context.Background(), srv, map[string]any{
		"autonomous_report": repObj,
		"format":            "html",
		"merkle_digest":     "merkle_deadbeef",
		"output_path":       htmlOutPath,
	})
	if err != nil || htmlRes.IsError {
		t.Fatalf("rico_report_export html failed: err=%v res=%+v", err, htmlRes)
	}
	writtenHTML, rErr := os.ReadFile(htmlOutPath)
	if rErr != nil {
		t.Fatalf("expected HTML report written to %s: %v", htmlOutPath, rErr)
	}
	if !strings.Contains(string(writtenHTML), "merkle_deadbeef") || strings.Contains(string(writtenHTML), "<script>alert(1)</script>") {
		t.Fatalf("unexpected rendered HTML output")
	}

	// 2. rico_sdlc_export -> GitHub mock + Jira dry_run
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":107,"html_url":"https://github.com/rric00/demo/issues/107"}`))
	}))
	defer ghMock.Close()

	sdlcRes, err := handleSDLCExport(context.Background(), srv, map[string]any{
		"autonomous_report": repObj,
		"provider":          "github",
		"endpoint_url":      ghMock.URL,
		"repo_owner":        "rric00",
		"repo_name":         "demo",
		"token":             "tok_test",
		"min_severity":      "high",
	})
	if err != nil || sdlcRes.IsError || !strings.Contains(sdlcRes.Content[0].Text, "#107") {
		t.Fatalf("rico_sdlc_export failed: err=%v res=%+v", err, sdlcRes)
	}

	// 3. rico_finding_retest fed directly with autonomous_report JSON (no explicit cases array)
	retRes, err := handleFindingRetest(context.Background(), srv, map[string]any{
		"autonomous_report": repObj,
	})
	if err != nil || retRes.IsError {
		t.Fatalf("rico_finding_retest autonomous_report failed: err=%v res=%+v", err, retRes)
	}
	var retRep webprobe.RetestDeltaReport
	if err := json.Unmarshal([]byte(retRes.Content[0].Text), &retRep); err != nil {
		t.Fatalf("unmarshal retest report: %v", err)
	}
	if retRep.FixedCount != 1 || retRep.TotalCases != 1 {
		t.Fatalf("expected FixedCount=1 from autonomous_report retest, got %+v", retRep)
	}
}
