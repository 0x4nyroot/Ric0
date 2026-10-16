package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestProfilingRoutes(t *testing.T) {
	// Case 1: Disabled by default
	os.Unsetenv("RICO_ENABLE_PROFILING")
	mux := http.NewServeMux()
	RegisterProfilingRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when profiling is disabled, got %d", rec.Code)
	}

	// Case 2: Enabled via RICO_ENABLE_PROFILING=true
	t.Setenv("RICO_ENABLE_PROFILING", "true")
	muxEnabled := http.NewServeMux()
	RegisterProfilingRoutes(muxEnabled)

	endpoints := []string{
		"/debug/pprof/",
		"/debug/pprof/goroutine",
		"/debug/pprof/heap",
		"/debug/pprof/allocs",
	}

	for _, ep := range endpoints {
		r := httptest.NewRequest(http.MethodGet, ep, nil)
		w := httptest.NewRecorder()
		muxEnabled.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("expected 200 for profiling endpoint %s, got %d", ep, w.Code)
		}
	}
}
