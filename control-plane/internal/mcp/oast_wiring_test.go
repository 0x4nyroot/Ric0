package mcp

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/oast"
)

func TestMCP_LiveOASTBrokerAndTLSStandardizedClients(t *testing.T) {
	oastSvc, err := oast.NewService("oast.rico.local", nil)
	if err != nil {
		t.Fatalf("oast.NewService: %v", err)
	}
	oastAddr, err := oastSvc.StartHTTPListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartHTTPListener: %v", err)
	}

	srv := NewServer(ServerOptions{OASTService: oastSvc})
	defer srv.Close()

	// Target triggers an async callback to the real OAST HTTP listener.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ssrf-hook" {
			raw, _ := io.ReadAll(r.Body)
			// Extract http://127.0.0.1:PORT/oast/<nonce>
			idx := strings.Index(string(raw), "http://")
			if idx >= 0 {
				cbURL := strings.Trim(string(raw[idx:]), `"'}`)
				go func(targetCB string) {
					time.Sleep(80 * time.Millisecond)
					resp, gErr := http.Get(targetCB)
					if gErr == nil {
						_ = resp.Body.Close()
					}
				}(cbURL)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer target.Close()

	u, _ := url.Parse(target.URL)
	port, _ := strconv.Atoi(u.Port())

	tplYAML := fmt.Sprintf(`
id: test-live-oast-correlation
info:
  name: Live OAST Service Correlation (%s)
  severity: high
  cwe: CWE-918
http:
  - method: POST
    path: ["/ssrf-hook"]
    body: '{"cb":"{{OASTHTTP}}"}'
    matchers:
      - type: oast_callback
`, oastAddr)

	useEmb := false
	res, err := handleTemplateScan(context.Background(), srv, map[string]any{
		"target_host":      u.Hostname(),
		"target_port":      port,
		"use_embedded":     useEmb,
		"inline_templates": []any{tplYAML},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleTemplateScan failed: err=%v res=%+v", err, res)
	}
	if !strings.Contains(res.Content[0].Text, `"findings_count": 1`) && !strings.Contains(res.Content[0].Text, `"findings_count":1`) {
		t.Fatalf("expected 1 live OAST correlated finding, got: %s", res.Content[0].Text)
	}

	// Verify standardized TLS client in handleGraphQLAudit & handleWebCORSCSRFAudit using httptest TLS server + PEM CA.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("ok"))
	}))
	defer tlsSrv.Close()

	cert := tlsSrv.Certificate()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	tu, _ := url.Parse(tlsSrv.URL)
	tPort, _ := strconv.Atoi(tu.Port())

	gqlRes, err := handleGraphQLAudit(context.Background(), srv, map[string]any{
		"target_host": tu.Hostname(),
		"target_port": tPort,
		"use_tls":     true,
		"strict_tls":  true,
		"ca_cert_pem": caPEM,
	})
	if err != nil || gqlRes.IsError {
		t.Fatalf("handleGraphQLAudit with strict custom CA failed: err=%v res=%+v", err, gqlRes)
	}
	if !strings.Contains(gqlRes.Content[0].Text, "INTROSPECTION_EXPOSED") {
		t.Fatalf("expected INTROSPECTION_EXPOSED, got %s", gqlRes.Content[0].Text)
	}

	corsRes, err := handleWebCORSCSRFAudit(context.Background(), srv, map[string]any{
		"target_host": tu.Hostname(),
		"target_port": tPort,
		"use_tls":     true,
		"strict_tls":  true,
		"ca_cert_pem": caPEM,
	})
	if err != nil || corsRes.IsError {
		t.Fatalf("handleWebCORSCSRFAudit with strict custom CA failed: err=%v res=%+v", err, corsRes)
	}
	if !strings.Contains(corsRes.Content[0].Text, `"cors_high_risk": true`) && !strings.Contains(corsRes.Content[0].Text, `"cors_high_risk":true`) {
		t.Fatalf("expected cors_high_risk true, got %s", corsRes.Content[0].Text)
	}
}
