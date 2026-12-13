package webprobe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

func TestExecuteBackendAudit_DetectsHygieneGapsWithoutExploits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodTrace:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TRACE OK"))
		case r.Method == http.MethodPost && r.URL.Path == "/api/users":
			body, _ := io.ReadAll(r.Body)
			// Intentionally accepts text/plain (missing 415) and echoes extra fields (CWE-915).
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/api/users":
			lim := r.URL.Query().Get("limit")
			if lim == "999999" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"limit":999999,"items":[]}`))
				return
			}
			if lim == "-1" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`pq: syntax error at or near "-1"`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"limit":20,"items":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteBackendAudit(context.Background(), BackendAuditOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		Endpoints: []DiscoveredEndpoint{
			{
				Path:         "/api/users",
				Methods:      []string{"GET", "POST"},
				QueryParams:  []string{"limit"},
				BodyTemplate: `{"name":"alice"}`,
				ContentType:  "application/json",
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteBackendAudit failed: %v", err)
	}
	if rep.OverallVerdict != "BACKEND_HYGIENE_FINDINGS_DETECTED" {
		t.Fatalf("expected BACKEND_HYGIENE_FINDINGS_DETECTED, got %s", rep.OverallVerdict)
	}

	typesSeen := make(map[string]bool)
	for _, f := range rep.Findings {
		typesSeen[f.CheckType] = true
	}
	for _, want := range []string{"content_type_enforcement", "method_hygiene", "mass_assignment_canary", "pagination_bounds", "response_diff_cwe209"} {
		if !typesSeen[want] {
			raw, _ := json.Marshal(rep.Findings)
			t.Fatalf("expected finding type %q, got findings: %s", want, string(raw))
		}
	}
}
