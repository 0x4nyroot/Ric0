package webprobe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestTemplateEngine_CookieReuseAndPayloadsAndDSL(t *testing.T) {
	var mu sync.Mutex
	seenCombos := make([]string, 0)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "rico_tpl_sess", Value: "verified_session_42", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("logged-in"))
		case "/check":
			c, err := r.Cookie("rico_tpl_sess")
			if err != nil || c.Value != "verified_session_42" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("missing cookie"))
				return
			}
			user := r.URL.Query().Get("user")
			role := r.URL.Query().Get("role")
			mu.Lock()
			seenCombos = append(seenCombos, user+":"+role)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			token := base64.StdEncoding.EncodeToString([]byte("admin-marker"))
			sum := sha256.Sum256([]byte("secret-digest"))
			_, _ = fmt.Fprintf(w, "user=%s role=%s b64=%s h=%s", user, role, token, hex.EncodeToString(sum[:]))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())

	tplYAML := `
id: cookie-reuse-clusterbomb-dsl
info:
  name: Cookie Reuse + Clusterbomb + Extended DSL
  severity: high
  cwe: CWE-287
  tags: [auth, test]
http:
  - method: GET
    cookie-reuse: true
    path:
      - "{{BaseURL}}/login"
    matchers:
      - type: status
        status: [200]
  - method: GET
    attack: clusterbomb
    payloads:
      user:
        - alice
        - bob
      role:
        - viewer
        - superadmin
    path:
      - "{{BaseURL}}/check?user={{user}}&role={{role}}"
    matchers-condition: and
    matchers:
      - type: dsl
        condition: and
        dsl:
          - "status_code == 200"
          - "duration >= 0"
          - "len(body) > 20"
          - "contains(body, base64('admin-marker'))"
          - "contains(body, sha256('secret-digest'))"
          - "regex('role=superadmin', body)"
`

	useEmb := false
	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		InlineTemplates: []string{tplYAML},
		TemplateIDs:     []string{"cookie-reuse-clusterbomb-dsl"},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan error: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatalf("expected findings with cookie-reuse + clusterbomb + DSL, got 0")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenCombos) != 4 {
		t.Fatalf("expected 4 clusterbomb combinations (2x2), got %d (%v)", len(seenCombos), seenCombos)
	}
}

func TestTemplateEngine_PitchforkAndBasePathsFuzzing(t *testing.T) {
	var seenMu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMu.Lock()
		seen = append(seen, r.URL.RequestURI())
		seenMu.Unlock()
		if r.URL.Path == "/v2/orders" && r.URL.Query().Get("p") == "payload2" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("MATCH_V2_ORDERS"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	tplYAML := `
id: pitchfork-endpoint-fuzz
info:
  name: Pitchfork Endpoint Path Fuzz
  severity: medium
http:
  - method: GET
    attack: pitchfork
    payloads:
      a: [101, 102]
      b: [payload1, payload2]
    path:
      - "{{BaseURL}}{{EndpointPath}}?id={{a}}&p={{b}}"
    matchers:
      - type: word
        words: ["MATCH_V2_ORDERS"]
`
	useEmb := false
	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		InlineTemplates: []string{tplYAML},
		BasePaths:       []string{"/v1/users", "/v2/orders"},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan error: %v", err)
	}
	if len(rep.Findings) != 1 {
		seenMu.Lock()
		defer seenMu.Unlock()
		t.Fatalf("expected 1 finding from endpoint + pitchfork fuzzing, got %d (seen=%v)", len(rep.Findings), seen)
	}
	if !strings.Contains(rep.Findings[0].MatchedURL, "/v2/orders?id=102&p=payload2") {
		t.Fatalf("unexpected matched URL: %s", rep.Findings[0].MatchedURL)
	}
}

func TestValidateAndSyncTemplates(t *testing.T) {
	srcDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "cache")

	validYAML := `id: custom-check
info:
  name: Custom Check
  severity: low
  tags: [custom]
http:
  - method: GET
    path: ["{{BaseURL}}/health"]
    matchers:
      - type: status
        status: [200]
`
	if err := os.WriteFile(filepath.Join(srcDir, "valid.yaml"), []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "broken.yaml"), []byte("not: [valid: yaml"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest, err := ValidateAndSyncTemplates([]string{srcDir}, cacheDir)
	if err != nil {
		t.Fatalf("ValidateAndSyncTemplates failed: %v", err)
	}
	if manifest.SyncedCount != 1 {
		t.Fatalf("expected 1 synced template, got %d", manifest.SyncedCount)
	}
	if len(manifest.Skipped) != 1 {
		t.Fatalf("expected 1 skipped invalid template, got %d", len(manifest.Skipped))
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "manifest.json")); err != nil {
		t.Fatalf("expected manifest.json in cacheDir: %v", err)
	}
}

func TestWAFVendorTampersAndAdaptivePlan(t *testing.T) {
	variants := GenerateTamperPayloads(
		"' UNION SELECT 1,2--",
		"sqli",
		"chunked_transfer",
		"json_unicode_escape",
		"charset_content_type_swap",
		"hpp_duplicate_param",
		"whitespace_comment_obfuscation",
	)
	techs := make(map[string]bool)
	for _, v := range variants {
		techs[v.Technique] = true
	}
	for _, want := range []string{
		"chunked_transfer",
		"json_unicode_escape",
		"charset_content_type_swap",
		"hpp_duplicate_param",
		"whitespace_comment_obfuscation",
	} {
		if !techs[want] {
			t.Fatalf("missing tamper technique %s in %v", want, techs)
		}
	}

	plan := AdaptiveWAFPlan(&WAFFingerprintReport{
		Detected:           true,
		Vendor:             "Cloudflare WAF",
		RecommendedTampers: defaultTampersForVendor("Cloudflare WAF"),
	}, "<script>alert(1)</script>", "xss")
	if len(plan) < 3 {
		t.Fatalf("expected vendor-tailored AdaptiveWAFPlan variants, got %d", len(plan))
	}
}
