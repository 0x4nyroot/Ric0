package webprobe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPassiveProxyRecorder_CapturesAndRedactsInScopeTraffic(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Add("Set-Cookie", "sid=secret123; HttpOnly")
		if r.URL.Path == "/api/orders" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"ord-1"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)

	recorder, err := NewPassiveProxyRecorder(PassiveProxyOptions{
		ListenAddr:   "127.0.0.1:0",
		AllowedHosts: []string{upURL.Host},
	})
	if err != nil {
		t.Fatalf("NewPassiveProxyRecorder failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := recorder.Start(ctx)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	// 1. In-scope POST with Authorization header (must be redacted in export).
	req1, _ := http.NewRequest(http.MethodPost, upstream.URL+"/api/orders?tenant=acme", strings.NewReader(`{"amount":42,"secret_token":"topsecret"}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Authorization", "Bearer super-secret-jwt-value")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("proxied POST failed: %v", err)
	}
	_, _ = io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp1.StatusCode)
	}

	// 2. Out-of-scope host must fail closed with 403 and NOT be recorded.
	req2, _ := http.NewRequest(http.MethodGet, "http://out-of-scope.example.invalid/admin", nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("out-of-scope request error: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SCOPE_VIOLATION, got %d", resp2.StatusCode)
	}

	if recorder.RecordedCount() != 1 {
		t.Fatalf("expected 1 recorded exchange, got %d", recorder.RecordedCount())
	}

	res, err := recorder.ExportTrafficResult(TrafficImportOptions{})
	if err != nil {
		t.Fatalf("ExportTrafficResult failed: %v", err)
	}
	if res.Format != "passive_proxy" {
		t.Fatalf("expected format passive_proxy, got %s", res.Format)
	}
	if !res.AuthHints.HasBearerAuth {
		t.Fatalf("expected HasBearerAuth=true")
	}
	if len(res.Endpoints) != 1 || res.Endpoints[0].Path != "/api/orders" {
		t.Fatalf("unexpected endpoints: %+v", res.Endpoints)
	}
	// Verify secret values are not leaked in exported workflow step.
	if len(res.WorkflowSteps) > 0 {
		for _, v := range res.WorkflowSteps[0].Headers {
			if strings.Contains(v, "super-secret-jwt-value") {
				t.Fatalf("secret leaked in workflow headers: %s", v)
			}
		}
	}
}
