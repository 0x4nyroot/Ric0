package webprobe

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewWebProbeHTTPClientWithTLS_StrictAndCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// 1. Default (StrictTLS=false, CACertPEM="") accepts staging/self-signed cert.
	cDefault, err := NewWebProbeHTTPClientWithTLS(5*time.Second, true, nil, nil)
	if err != nil {
		t.Fatalf("default client init failed: %v", err)
	}
	resp, err := cDefault.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected default staging client to connect to self-signed TLS server: %v", err)
	}
	_ = resp.Body.Close()

	// 2. StrictTLS=true without custom CA rejects self-signed test cert.
	cStrict, err := NewWebProbeHTTPClientWithTLS(5*time.Second, true, nil, &TLSClientOptions{StrictTLS: true})
	if err != nil {
		t.Fatalf("strict client init failed: %v", err)
	}
	if _, err := cStrict.Get(srv.URL); err == nil {
		t.Fatalf("expected StrictTLS=true to reject untrusted self-signed cert")
	}

	// 3. Supplying server's PEM CA certificate verifies and connects cleanly.
	cert := srv.Certificate()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	cCA, err := NewWebProbeHTTPClientWithTLS(5*time.Second, true, nil, &TLSClientOptions{
		StrictTLS: true,
		CACertPEM: caPEM,
	})
	if err != nil {
		t.Fatalf("custom CA client init failed: %v", err)
	}
	respCA, err := cCA.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected custom CA client to trust test server cert: %v", err)
	}
	_ = respCA.Body.Close()
	if respCA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", respCA.StatusCode)
	}

	// 4. Invalid PEM fails closed at client construction.
	if _, err := NewWebProbeHTTPClientWithTLS(5*time.Second, true, nil, &TLSClientOptions{
		CACertPEM: "not-a-valid-pem",
	}); err == nil || !strings.Contains(err.Error(), "INVALID_PARAMETER_REJECTED") {
		t.Fatalf("expected INVALID_PARAMETER_REJECTED for bad PEM, got %v", err)
	}
}

func TestDiscoverTargetEndpoints_StrictTLSRejection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><a href="/api/v1/health">health</a></html>`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// StrictTLS=true without CA must fail TLS handshake instead of silently bypassing.
	if _, _, err := DiscoverTargetEndpoints(context.Background(), DiscoveryOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		UseTLS:     true,
		StrictTLS:  true,
		TimeoutSec: 3,
	}); err == nil {
		t.Fatalf("expected DiscoverTargetEndpoints with StrictTLS=true to fail on untrusted self-signed cert")
	}

	// With custom CACertPEM, discovery succeeds with full X.509 verification.
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	summary, _, err := DiscoverTargetEndpoints(context.Background(), DiscoveryOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		UseTLS:     true,
		StrictTLS:  true,
		CACertPEM:  caPEM,
		TimeoutSec: 3,
	})
	if err != nil {
		t.Fatalf("expected DiscoverTargetEndpoints with CACertPEM to succeed: %v", err)
	}
	if summary["endpoint_count"] == nil || summary["endpoint_count"].(int) == 0 {
		t.Fatalf("expected non-zero endpoint_count in summary, got %v", summary["endpoint_count"])
	}
}

func TestExecuteWorkflow_StrictTLSAndCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	if _, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		UseTLS:     true,
		StrictTLS:  true,
		TimeoutSec: 3,
		Steps: []WorkflowStepSpec{
			{Name: "health", Method: "GET", Path: "/health", AssertStatus: []int{200}},
		},
	}); err != nil {
		// ExecuteWorkflow records transport errors in step results; verify it did not pass.
		t.Fatalf("unexpected top-level error: %v", err)
	}

	resStrict, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		UseTLS:     true,
		StrictTLS:  true,
		TimeoutSec: 3,
		Steps: []WorkflowStepSpec{
			{Name: "health", Method: "GET", Path: "/health", AssertStatus: []int{200}},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow returned unexpected error: %v", err)
	}
	if resStrict["verdict"] == "WORKFLOW_VALIDATION_PASSED" {
		t.Fatalf("expected workflow with StrictTLS=true and untrusted cert to fail, got %v", resStrict["verdict"])
	}

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	resCA, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		UseTLS:     true,
		StrictTLS:  true,
		CACertPEM:  caPEM,
		TimeoutSec: 3,
		Steps: []WorkflowStepSpec{
			{Name: "health", Method: "GET", Path: "/health", AssertStatus: []int{200}},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow with CACertPEM failed: %v", err)
	}
	if resCA["verdict"] != "WORKFLOW_VALIDATION_PASSED" {
		t.Fatalf("expected workflow with CACertPEM to pass, got %v", resCA["verdict"])
	}
}
