package webprobe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
)

func TestSyncTemplatesWithOptions_RemoteArchiveAndAutoUseCached(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("RICO_TEMPLATE_CACHE_DIR", cacheDir)

	cveYAML := `id: cve-2025-99991-demo
info:
  name: Remote Synced Demo CVE
  severity: critical
  cwe: CWE-287
  tags: [cve, auth, remote-sync]
http:
  - method: GET
    path:
      - "{{BaseURL}}/cve-2025-99991-canary"
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["CVE_2025_99991_PWNED"]
`

	var archiveBuf bytes.Buffer
	gz := gzip.NewWriter(&archiveBuf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "http/cves/2025/CVE-2025-99991.yaml", Mode: 0o644, Size: int64(len(cveYAML))})
	_, _ = tw.Write([]byte(cveYAML))
	_ = tw.Close()
	_ = gz.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cves.tar.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(archiveBuf.Bytes())
		case "/cve-2025-99991-canary":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("CVE_2025_99991_PWNED"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	manifest, err := SyncTemplatesWithOptions(context.Background(), TemplateSyncOptions{
		ArchiveURL: srv.URL + "/cves.tar.gz",
	})
	if err != nil {
		t.Fatalf("SyncTemplatesWithOptions failed: %v", err)
	}
	if manifest.SyncedCount != 1 || manifest.AddedCount != 1 {
		t.Fatalf("unexpected sync manifest: %+v", manifest)
	}

	// Search catalog should find both embedded (152) and cached (1) templates.
	cat, err := SearchTemplateCatalog("", "99991", nil, "critical", true)
	if err != nil {
		t.Fatalf("SearchTemplateCatalog failed: %v", err)
	}
	if cat.EmbeddedCount < 150 || cat.CachedCount != 1 || cat.TotalMatched != 1 {
		t.Fatalf("unexpected catalog search result: %+v", cat)
	}

	// ExecuteTemplateScan with NO inline/dir arguments should automatically load cached CVE!
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	useEmb := false
	scanRep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:  u.Hostname(),
		TargetPort:  port,
		UseEmbedded: &useEmb,
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan failed: %v", err)
	}
	if scanRep.TemplatesExecuted != 1 || scanRep.FindingsCount != 1 || scanRep.Findings[0].TemplateID != "cve-2025-99991-demo" {
		t.Fatalf("expected cached CVE auto-executed and matched, got %+v", scanRep)
	}
}

func TestSyncTemplatesWithOptions_RejectsArchiveTraversal(t *testing.T) {
	t.Setenv("RICO_TEMPLATE_CACHE_DIR", t.TempDir())
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	evil := []byte("id: evil\n")
	_ = tw.WriteHeader(&tar.Header{Name: "../../../etc/cron.d/evil.yaml", Mode: 0o644, Size: int64(len(evil))})
	_, _ = tw.Write(evil)
	_ = tw.Close()
	_ = gz.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	if _, err := SyncTemplatesWithOptions(context.Background(), TemplateSyncOptions{ArchiveURL: srv.URL + "/bad.tar.gz"}); err == nil {
		t.Fatal("expected ZipSlip traversal error for archive containing .. path")
	}
	_ = os.ErrNotExist
}

func TestParseHTTPWorkflowTemplates_NucleiCompatibility(t *testing.T) {
	nucleiYAML := `id: CVE-2024-99999
info:
  name: Nuclei Format Compatibility Test
  author:
    - researcher1
    - researcher2
  severity: high
  tags: cve,cve2024,nextjs,auth-bypass
  classification:
    cwe-id: CWE-287
http:
  - method: GET
    path: "{{BaseURL}}/api/check"
    payloads:
      token:
        - abc
        - def
    extractors:
      - type: regex
        name: leaked_token
        group: 1
        regex:
          - "token=([a-z0-9]+)"
          - "secret=([a-z0-9]+)"
      - type: kval
        name: hdr_val
        kval:
          - x_custom_hdr
    matchers:
      - type: status
        status: 200
      - type: word
        words: "ok"
`
	parsed, err := ParseHTTPWorkflowTemplates([]byte(nucleiYAML))
	if err != nil {
		t.Fatalf("ParseHTTPWorkflowTemplates failed on Nuclei syntax: %v", err)
	}
	if len(parsed) != 1 {
		t.Fatalf("expected 1 parsed template, got %d", len(parsed))
	}
	tpl := parsed[0]
	if tpl.Info.Author != "researcher1, researcher2" {
		t.Fatalf("unexpected author: %q", tpl.Info.Author)
	}
	if tpl.Info.CWE != "CWE-287" {
		t.Fatalf("unexpected CWE: %q", tpl.Info.CWE)
	}
	if len(tpl.Info.Tags) != 4 || tpl.Info.Tags[0] != "cve" || tpl.Info.Tags[2] != "nextjs" {
		t.Fatalf("unexpected parsed comma tags: %+v", tpl.Info.Tags)
	}
	step := tpl.effectiveSteps()[0]
	if len(step.Path) != 1 || step.Path[0] != "{{BaseURL}}/api/check" {
		t.Fatalf("unexpected scalar path: %+v", step.Path)
	}
	if len(step.Extractors) != 2 || len(step.Extractors[0].Regexes) != 2 || len(step.Extractors[1].KValKeys) != 1 {
		t.Fatalf("unexpected extractors: %+v", step.Extractors)
	}
	extOut := applyExtractors(step.Extractors, 200, "X-Custom-Hdr: val123\r\n", "secret=xyz987")
	if extOut["leaked_token"] != "xyz987" || extOut["hdr_val"] != "val123" {
		t.Fatalf("unexpected extractor output: %+v", extOut)
	}
}
