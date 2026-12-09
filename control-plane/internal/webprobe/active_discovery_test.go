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

func TestRunActiveDiscovery_Soft404FilterAndParamDiscovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"openapi":"3.0.0"}`))
		case "/api/items":
			if q := r.URL.Query().Get("filter"); q != "" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"items":[],"applied_filter":"` + q + `","extra":"` + strings.Repeat("x", 100) + `"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			// Soft-404 catch-all returning 200 OK with fixed SPA shell.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Not Found Catchall Shell</body></html>`))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	report, err := RunActiveDiscovery(context.Background(), ActiveDiscoveryOptions{
		DiscoveryOptions: DiscoveryOptions{
			TargetHost:   u.Hostname(),
			TargetPort:   port,
			MaxEndpoints: 20,
		},
		PathCandidates:    []string{"/openapi.json", "/nonexistent-route-a", "/nonexistent-route-b"},
		ProbeParamsOnPath: []string{"/api/items"},
		ParamCandidates:   []string{"unused", "filter"},
		MaxRequestsPerSec: 50,
	})
	if err != nil {
		t.Fatalf("RunActiveDiscovery failed: %v", err)
	}
	if !report.Soft404Calibrated {
		t.Fatalf("expected Soft404Calibrated=true")
	}
	if len(report.Endpoints) != 1 || report.Endpoints[0].Path != "/openapi.json" {
		t.Fatalf("expected only /openapi.json (soft-404 filtered), got %+v", report.Endpoints)
	}
	if len(report.DiscoveredParams) != 1 || report.DiscoveredParams[0].ParamName != "filter" {
		t.Fatalf("expected discovered param 'filter', got %+v", report.DiscoveredParams)
	}
	if report.Verdict != "ACTIVE_DISCOVERY_COMPLETED" {
		t.Fatalf("unexpected verdict: %s", report.Verdict)
	}
}

func TestRunActiveDiscovery_StopsFailClosedOn429(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits >= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	report, err := RunActiveDiscovery(context.Background(), ActiveDiscoveryOptions{
		DiscoveryOptions: DiscoveryOptions{
			TargetHost: u.Hostname(),
			TargetPort: port,
		},
		PathCandidates:    []string{"/a", "/b", "/c", "/d"},
		MaxRequestsPerSec: 50,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.RateLimited429 || report.Verdict != "RATE_LIMITED_429" {
		t.Fatalf("expected RATE_LIMITED_429 fail-closed stop, got %+v", report)
	}
	if hits > 3 {
		t.Fatalf("expected fail-closed stop immediately on 429, got %d hits", hits)
	}
}
