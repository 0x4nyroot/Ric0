package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/webprobe"
)

func TestMCP_TemplateSyncAndAutomaticScanUse(t *testing.T) {
	t.Setenv("RICO_TEMPLATE_CACHE_DIR", t.TempDir())

	srv := NewServer(ServerOptions{})
	defer srv.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp-cve-probe" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("MCP_AUTO_CVE_CONFIRMED"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer target.Close()

	inlineCVE := `id: cve-mcp-auto-001
info:
  name: MCP Auto-Saved Inline CVE
  severity: high
  cwe: CWE-94
  tags: [mcp-cve, custom]
http:
  - method: GET
    path:
      - "{{BaseURL}}/mcp-cve-probe"
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["MCP_AUTO_CVE_CONFIRMED"]
`

	// 1. Save custom CVE via rico_template_sync (action=save_inline)
	syncRes, err := handleTemplateSync(context.Background(), srv, map[string]any{
		"action":           "save_inline",
		"inline_templates": []any{inlineCVE},
	})
	if err != nil || syncRes.IsError {
		t.Fatalf("rico_template_sync save_inline failed: err=%v res=%+v", err, syncRes)
	}
	var manifest webprobe.TemplateSyncManifest
	if err := json.Unmarshal([]byte(syncRes.Content[0].Text), &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if manifest.SyncedCount != 1 {
		t.Fatalf("expected 1 synced CVE template, got %+v", manifest)
	}

	// 2. Search via rico_template_sync (action=search)
	searchRes, err := handleTemplateSync(context.Background(), srv, map[string]any{
		"action": "search",
		"query":  "cve-mcp-auto-001",
	})
	if err != nil || searchRes.IsError || !strings.Contains(searchRes.Content[0].Text, "cve-mcp-auto-001") {
		t.Fatalf("rico_template_sync search failed: err=%v res=%+v", err, searchRes)
	}

	// 3. Call rico_template_scan WITHOUT inline_templates or template_dirs -> must automatically run cached CVE!
	u, _ := url.Parse(target.URL)
	port, _ := strconv.Atoi(u.Port())
	scanRes, err := handleTemplateScan(context.Background(), srv, map[string]any{
		"target_host":  u.Hostname(),
		"target_port":  port,
		"use_embedded": false,
	})
	if err != nil || scanRes.IsError {
		t.Fatalf("rico_template_scan failed: err=%v res=%+v", err, scanRes)
	}
	var scanRep webprobe.TemplateScanReport
	if err := json.Unmarshal([]byte(scanRes.Content[0].Text), &scanRep); err != nil {
		t.Fatalf("unmarshal scanRep: %v", err)
	}
	if scanRep.FindingsCount != 1 || scanRep.Findings[0].TemplateID != "cve-mcp-auto-001" {
		t.Fatalf("expected cached CVE auto-executed by rico_template_scan, got %+v", scanRep)
	}
}
