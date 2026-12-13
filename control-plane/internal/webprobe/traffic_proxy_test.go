package webprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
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

func TestPassiveProxyRecorder_HTTPSMITMCaptureAndCAInit(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "ca.crt")
	keyPath := filepath.Join(tmp, "ca.key")
	certPEM, keyPEM, created, err := LoadOrGenerateMITMCA(certPath, keyPath, "Ric0 Test MITM CA", 30)
	if err != nil || !created {
		t.Fatalf("LoadOrGenerateMITMCA create failed: created=%v err=%v", created, err)
	}
	certPEM2, _, created2, err := LoadOrGenerateMITMCA(certPath, keyPath, "Ric0 Test MITM CA", 30)
	if err != nil || created2 || certPEM2 != certPEM {
		t.Fatalf("expected second LoadOrGenerateMITMCA to reuse existing CA: created2=%v err=%v", created2, err)
	}

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/checkout" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"order_id":"ord-999"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tlsUpstream.Close()

	upURL, _ := url.Parse(tlsUpstream.URL)
	rec, err := NewPassiveProxyRecorder(PassiveProxyOptions{
		ListenAddr:    "127.0.0.1:0",
		AllowedHosts:  []string{upURL.Host},
		EnableMITM:    true,
		MITMCACertPEM: certPEM,
		MITMCAKeyPEM:  keyPEM,
	})
	if err != nil {
		t.Fatalf("NewPassiveProxyRecorder MITM failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, err := rec.Start(ctx)
	if err != nil {
		t.Fatalf("Start MITM proxy failed: %v", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(rec.MITMCACertPEM())) {
		t.Fatalf("failed parsing proxy MITM CA PEM")
	}

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}

	req, _ := http.NewRequest(http.MethodPost, tlsUpstream.URL+"/api/v1/checkout?currency=USD", strings.NewReader(`{"sku":"pro-plan","qty":2}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret-mitm-jwt")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request via MITM proxy failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "ord-999") {
		t.Fatalf("unexpected MITM response status=%d body=%s", resp.StatusCode, string(bodyBytes))
	}

	if rec.RecordedCount() != 1 {
		t.Fatalf("expected 1 HTTPS MITM exchange recorded, got %d", rec.RecordedCount())
	}
	res, err := rec.ExportTrafficResult(TrafficImportOptions{})
	if err != nil {
		t.Fatalf("ExportTrafficResult failed: %v", err)
	}
	if len(res.Endpoints) != 1 || res.Endpoints[0].Path != "/api/v1/checkout" || !res.AuthHints.HasBearerAuth {
		t.Fatalf("expected /api/v1/checkout and HasBearerAuth in MITM export, got %+v", res)
	}
}
