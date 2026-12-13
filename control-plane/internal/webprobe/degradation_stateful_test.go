package webprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestExecuteWorkflow_Reactive401RefreshCSRFAndETag(t *testing.T) {
	var refreshCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/refresh":
			atomic.AddInt32(&refreshCalls, 1)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh-cookie-1"})
			w.Header().Set("X-CSRF-Token", "csrf-rotated-1")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"fresh-jwt-token","expires_in":600}`))
		case "/api/orders/1":
			if r.Header.Get("Authorization") != "Bearer fresh-jwt-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodGet {
				w.Header().Set("ETag", `"v1-abc"`)
				w.Header().Set("X-CSRF-Token", "csrf-rotated-2")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"1","status":"open"}`))
				return
			}
			if r.Method == http.MethodPatch {
				if r.Header.Get("If-Match") != `"v1-abc"` {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
				if r.Header.Get("X-CSRF-Token") != "csrf-rotated-2" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if c, err := r.Cookie("sid"); err != nil || c.Value != "fresh-cookie-1" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"1","status":"updated"}`))
				return
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// Seed profile with an already-expired bearer token so step 1 hits 401 and triggers reactive refresh.
	prof := AuthProfile{
		Name:       "tenant_a",
		AuthBearer: "stale-token",
		CSRFHeader: "X-CSRF-Token",
		RefreshSpec: &TokenRefreshSpec{
			Method:             http.MethodPost,
			Path:               "/auth/refresh",
			Body:               `{"grant":"refresh"}`,
			TokenJSONPath:      "access_token",
			ExpiresInJSONPath:  "expires_in",
			CSRFHeaderFromResp: "X-CSRF-Token",
		},
	}

	res, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost:     u.Hostname(),
		TargetPort:     port,
		Profiles:       []AuthProfile{prof},
		DefaultProfile: "tenant_a",
		Steps: []WorkflowStepSpec{
			{
				Name:         "read_order",
				Method:       http.MethodGet,
				Path:         "/api/orders/1",
				AssertStatus: []int{200},
			},
			{
				Name:         "update_order_with_etag_and_csrf",
				Method:       http.MethodPatch,
				Path:         "/api/orders/1",
				Body:         `{"status":"updated"}`,
				UseETag:      true,
				AssertStatus: []int{200},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow failed: %v", err)
	}
	if res["verdict"] != "WORKFLOW_VALIDATION_PASSED" || res["status"] != "SUCCESS" {
		t.Fatalf("expected WORKFLOW_VALIDATION_PASSED, got status=%v verdict=%v steps=%+v", res["status"], res["verdict"], res["steps"])
	}
	if atomic.LoadInt32(&refreshCalls) < 1 {
		t.Fatalf("expected refresh endpoint to be called at least once, got %d", refreshCalls)
	}
}

func TestExecuteWorkflow_DegradationKillSwitchHaltsOnConsecutive5xx(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	steps := make([]WorkflowStepSpec, 6)
	for i := range steps {
		steps[i] = WorkflowStepSpec{Name: "step", Method: http.MethodGet, Path: "/health"}
	}

	res, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		DegradationPolicy: &DegradationPolicy{
			Enabled:           true,
			MaxConsecutive5xx: 2,
		},
		Steps: steps,
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow returned unexpected error: %v", err)
	}
	if res["status"] != "DEGRADED" || res["verdict"] != "OPERATIONAL_DEGRADATION_DETECTED" {
		t.Fatalf("expected DEGRADED / OPERATIONAL_DEGRADATION_DETECTED, got status=%v verdict=%v", res["status"], res["verdict"])
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("expected kill-switch to halt after 2 consecutive 503s (not run all 6 steps), got %d hits", hits)
	}
	degRep, ok := res["degradation_report"].(*DegradationReport)
	if !ok || !degRep.Triggered || degRep.Count5xx != 2 || degRep.ErrorRate != 1.0 {
		t.Fatalf("unexpected degradation_report: %+v", res["degradation_report"])
	}
}

func TestDoWithProfile_Reactive401SingleRetry(t *testing.T) {
	var authAttempt int32
	var refreshCount int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/refresh" {
			atomic.AddInt32(&refreshCount, 1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"new-tok","ttl":600}`))
			return
		}
		n := atomic.AddInt32(&authAttempt, 1)
		if n == 1 || r.Header.Get("Authorization") != "Bearer new-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr, err := NewAuthProfileManager([]AuthProfile{{
		Name:       "user1",
		AuthBearer: "already-issued-but-revoked",
		RefreshSpec: &TokenRefreshSpec{
			Path:              "/refresh",
			TokenJSONPath:     "token",
			ExpiresInJSONPath: "ttl",
		},
	}})
	if err != nil {
		t.Fatalf("NewAuthProfileManager: %v", err)
	}
	defer mgr.Zeroize()

	// Pre-mark profile as non-expired so ApplyToRequest uses the stale token first and triggers reactive 401 refresh.
	mgr.mu.Lock()
	mgr.profiles["user1"].expiresAt = time.Now().Add(10 * time.Minute)
	mgr.mu.Unlock()

	client := NewWebProbeHTTPClient(5*time.Second, false, nil)
	resp, refreshed, err := mgr.DoWithProfile(context.Background(), "user1", client, srv.URL, http.MethodGet, "/secret", nil, "", false)
	if err != nil {
		t.Fatalf("DoWithProfile failed: %v", err)
	}
	_ = resp.Body.Close()
	if !refreshed {
		t.Fatal("expected reactive 401 refresh to trigger (refreshed=true)")
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after reactive 401 refresh, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&refreshCount) != 1 {
		t.Fatalf("expected exactly 1 refresh call, got %d", refreshCount)
	}
	if atomic.LoadInt32(&authAttempt) != 2 {
		t.Fatalf("expected 2 target attempts (initial 401 + single retry 200), got %d", authAttempt)
	}
}
