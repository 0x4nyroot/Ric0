package webprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestExecuteResponseDiffAudit_DetectsDiagnosticLeakAndSeparatesClean422(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("order_id")
		switch {
		case q == "1":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"1","status":"open"}`))
		case q == "not-a-valid-uuid-0000":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"psycopg2.errors.InvalidTextRepresentation: invalid input syntax for type uuid"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":"validation_failed"}`))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteResponseDiffAudit(context.Background(), ResponseDiffOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		Path:            "/api/v1/orders",
		ParamLocation:   "query",
		ParamName:       "order_id",
		BaselineValue:   "1",
		BaselineSamples: 2,
	})
	if err != nil {
		t.Fatalf("ExecuteResponseDiffAudit failed: %v", err)
	}
	if rep.OverallVerdict != "ERROR_HYGIENE_GAPS_DETECTED" {
		t.Fatalf("expected ERROR_HYGIENE_GAPS_DETECTED, got %q", rep.OverallVerdict)
	}
	if rep.FindingsCount != 1 {
		t.Fatalf("expected exactly 1 finding (diagnostic leak on invalid_uuid_format), got %d: %+v", rep.FindingsCount, rep.Observations)
	}
	foundLeak := false
	for _, obs := range rep.Observations {
		if obs.Label == "invalid_uuid_format" {
			foundLeak = true
			if obs.Verdict != "DIAGNOSTIC_ERROR_LEAK_CONFIRMED" || obs.CWE != "CWE-209" || !strings.Contains(obs.CurlPoC, "curl -i -sS") {
				t.Fatalf("unexpected observation for invalid_uuid_format: %+v", obs)
			}
		}
		if obs.Label == "empty_string" && obs.Verdict != "INPUT_VALIDATION_ENFORCED_4XX" {
			t.Fatalf("expected 422 to classify as INPUT_VALIDATION_ENFORCED_4XX, got %+v", obs)
		}
	}
	if !foundLeak {
		t.Fatal("expected invalid_uuid_format observation")
	}
}

func TestExecuteResponseDiffAudit_FailClosedOn404Baseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteResponseDiffAudit(context.Background(), ResponseDiffOptions{
		TargetHost:    u.Hostname(),
		TargetPort:    port,
		Path:          "/api/v1/nonexistent",
		ParamLocation: "query",
		ParamName:     "id",
	})
	if err != nil {
		t.Fatalf("ExecuteResponseDiffAudit returned err: %v", err)
	}
	if rep.OverallVerdict != "ENDPOINT_NOT_FOUND_404" || rep.FindingsCount != 0 {
		t.Fatalf("expected fail-closed ENDPOINT_NOT_FOUND_404 with 0 findings, got verdict=%q findings=%d", rep.OverallVerdict, rep.FindingsCount)
	}
}
