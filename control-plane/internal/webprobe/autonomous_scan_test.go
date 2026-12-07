package webprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestAutonomousScan_FullExploitAndSARIF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/config":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
		case "/item":
			id := r.URL.Query().Get("id")
			if strings.Contains(id, "UNION SELECT") {
				if strings.Contains(id, "VER=") {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("VER=PostgreSQL 16.2|USR=rico"))
					return
				}
				if strings.Count(id, ",") == 1 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("RIC0_SQLI_9871"))
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"1"}`))
		case "/search":
			q := r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Result: " + q + "</body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	noDisc := false
	rep, err := ExecuteAutonomousScan(context.Background(), AutonomousScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		Profile:         "full_exploit",
		TemplateTags:    []string{"git"},
		SeedPaths:       []string{"/item?id=1", "/search?q=hello"},
		EnableDiscovery: &noDisc,
	})
	if err != nil {
		t.Fatalf("ExecuteAutonomousScan: %v", err)
	}
	if rep.FindingsCount < 3 {
		t.Fatalf("expected >=3 consolidated findings (git + sqli_extract + xss), got %d (%+v)", rep.FindingsCount, rep.Findings)
	}
	if rep.OverallVerdict != "VULNERABILITIES_AND_EXPLOITS_CONFIRMED" {
		t.Fatalf("unexpected verdict: %s", rep.OverallVerdict)
	}

	sarifBytes, sErr := RenderAutonomousScanSARIF(rep)
	if sErr != nil {
		t.Fatalf("RenderAutonomousScanSARIF: %v", sErr)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
}
