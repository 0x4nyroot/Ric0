package webprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTemplateEngine_EmbeddedLoadAndScan(t *testing.T) {
	tpls, err := LoadEmbeddedHTTPTemplates()
	if err != nil {
		t.Fatalf("LoadEmbeddedHTTPTemplates: %v", err)
	}
	if len(tpls) < 40 {
		t.Fatalf("expected >=40 embedded YAML templates, got %d", len(tpls))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/config":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n"))
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"__schema":{"types":[{"name":"User"}]}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:  u.Hostname(),
		TargetPort:  port,
		TemplateIDs: []string{"exposure-git-config", "misconfig-graphql-introspection", "exposure-dotenv-file"},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan: %v", err)
	}
	if rep.TemplatesExecuted != 3 || rep.FindingsCount != 2 {
		t.Fatalf("expected 3 executed & 2 findings, got executed=%d findings=%d (%+v)", rep.TemplatesExecuted, rep.FindingsCount, rep.Findings)
	}
	if rep.Findings[0].CurlPoC == "" || rep.Findings[0].CVSSv4Vector == "" {
		t.Fatalf("expected CurlPoC and CVSSv4Vector populated: %+v", rep.Findings[0])
	}
}

func TestTemplateEngine_ChainedExtractorAndOAST(t *testing.T) {
	var seenToken string
	var oastTriggered bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"session":"tok_chain_777"}}`))
			return
		}
		if r.URL.Path == "/admin/check" && r.Header.Get("X-Session") == "tok_chain_777" {
			seenToken = "tok_chain_777"
			oastTriggered = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	chainedYAML := `
id: test-chained-extractor-oast
info:
  name: Chained JSON Extractor & OAST Test
  severity: high
  cwe: CWE-918
http:
  - method: GET
    path: ["/token"]
    extractors:
      - name: sess_tok
        type: json
        json: data.session
  - method: POST
    path: ["/admin/check"]
    headers:
      X-Session: "{{sess_tok}}"
    body: '{"cb":"{{OASTHTTP}}"}'
    matchers:
      - type: oast_callback
`
	useEmb := false
	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		InlineTemplates: []string{chainedYAML},
		OASTChecker: func(ctx context.Context, nonce string) (bool, string) {
			return oastTriggered, "http_callback:" + nonce
		},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan chained: %v", err)
	}
	if seenToken != "tok_chain_777" || rep.FindingsCount != 1 {
		t.Fatalf("expected chained token + 1 OAST finding, got token=%q findings=%d", seenToken, rep.FindingsCount)
	}
}

func TestExploitVerify_SQLiLFIAndSSTIRCE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/item":
			q := r.URL.Query().Get("id")
			if strings.Contains(q, "UNION SELECT") {
				if strings.Contains(q, "'VER='") || strings.Contains(q, "CONCAT('VER='") {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("Item: VER=PostgreSQL 16.2|USR=appuser"))
					return
				}
				if strings.Count(q, ",") == 2 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("Item: RIC0_SQLI_9871"))
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Item: widget"))
		case "/download":
			f := r.URL.Query().Get("file")
			if strings.Contains(f, "/etc/passwd") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("welcome"))
		case "/render":
			name := r.URL.Query().Get("name")
			if name == "{{1337*7}}" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("Hello 9359"))
				return
			}
			if strings.Contains(name, "popen('id')") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("uid=1000(app) gid=1000(app)"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Hello guest"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// SQLi extract
	sqliRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost: u.Hostname(), TargetPort: port, Path: "/item", ParamName: "id", Vectors: []string{"sqli_extract"},
	})
	if err != nil || sqliRep.ProofsCount != 1 || !strings.Contains(sqliRep.Proofs[0].ExtractedData, "PostgreSQL 16.2") {
		t.Fatalf("unexpected sqli exploit report: err=%v rep=%+v", err, sqliRep)
	}

	// LFI read
	lfiRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost: u.Hostname(), TargetPort: port, Path: "/download", ParamName: "file", BaselineValue: "readme.txt", Vectors: []string{"lfi_read"},
	})
	if err != nil || lfiRep.ProofsCount != 1 || !strings.Contains(lfiRep.Proofs[0].ExtractedData, "root:x:0:0:") {
		t.Fatalf("unexpected lfi exploit report: err=%v rep=%+v", err, lfiRep)
	}

	// SSTI -> RCE proof
	sstiRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost: u.Hostname(), TargetPort: port, Path: "/render", ParamName: "name", BaselineValue: "guest", Vectors: []string{"ssti_rce_proof"},
	})
	if err != nil || sstiRep.ProofsCount != 1 || sstiRep.Proofs[0].Verdict != "SSTI_RCE_CONFIRMED" {
		t.Fatalf("unexpected ssti exploit report: err=%v rep=%+v", err, sstiRep)
	}
}

func TestParamFuzzer_All8Locations(t *testing.T) {
	for _, loc := range SupportedParamLocations {
		p, h, b, err := InjectParamAtLocation("/api/v1/items/{id}", loc, "id", "canary123", `{"nested":{"x":"1"}}`, "")
		if err != nil {
			t.Fatalf("InjectParamAtLocation(%s) error: %v", loc, err)
		}
		if loc == "path_segment" && !strings.Contains(p, "canary123") {
			t.Fatalf("expected path replacement for path_segment, got %s", p)
		}
		if loc == "cookie" && !strings.Contains(h["Cookie"], "id=canary123") {
			t.Fatalf("expected cookie injection, got %v", h)
		}
		if loc == "multipart" && !strings.Contains(b, "canary123") {
			t.Fatalf("expected multipart body, got %s", b)
		}
	}
	leaves := DiscoverJSONLeafPaths(`{"user":{"email":"a@b.c","meta":{"role":"member"}}}`)
	if len(leaves) != 2 {
		t.Fatalf("expected 2 JSON leaf paths, got %v", leaves)
	}
}

func TestEmbeddedTemplatesCatalogScaleAndUniqueIDs(t *testing.T) {
	tpls, err := LoadEmbeddedHTTPTemplates()
	if err != nil {
		t.Fatalf("LoadEmbeddedHTTPTemplates error: %v", err)
	}
	if len(tpls) < 110 {
		t.Fatalf("expected >= 110 embedded templates after expansion, got %d", len(tpls))
	}
	seen := make(map[string]struct{}, len(tpls))
	for _, tpl := range tpls {
		if tpl.ID == "" {
			t.Fatalf("found template with empty ID: %+v", tpl)
		}
		if _, dup := seen[tpl.ID]; dup {
			t.Fatalf("duplicate embedded template ID: %s", tpl.ID)
		}
		seen[tpl.ID] = struct{}{}
	}
}

func TestExploitVerify_TimeBlindSQLi_CRLF_And_HostPoison(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/blind":
			q := r.URL.Query().Get("id")
			if strings.Contains(q, "SLEEP(") {
				time.Sleep(180 * time.Millisecond)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/redirect":
			next := r.URL.Query().Get("next")
			if strings.Contains(next, "X-Rico-CRLF-Canary") {
				w.Header().Set("X-Rico-CRLF-Canary", "crlf_confirmed")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/cache":
			if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("href=https://" + fh + "/app.js"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("href=https://safe.local/app.js"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	blindRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost: u.Hostname(), TargetPort: port, Path: "/blind", ParamName: "id",
		BlindDelayMs: 120, Vectors: []string{"sqli_extract"},
	})
	if err != nil || blindRep.ProofsCount != 1 || blindRep.Proofs[0].Verdict != "SQLI_TIME_BLIND_CONFIRMED" {
		t.Fatalf("expected SQLI_TIME_BLIND_CONFIRMED, got err=%v rep=%+v", err, blindRep)
	}

	crlfRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost: u.Hostname(), TargetPort: port, Path: "/redirect", ParamName: "next",
		BaselineValue: "/home", Vectors: []string{"crlf_inject"},
	})
	if err != nil || crlfRep.ProofsCount != 1 || crlfRep.Proofs[0].Verdict != "CRLF_HEADER_INJECTION_CONFIRMED" {
		t.Fatalf("expected CRLF_HEADER_INJECTION_CONFIRMED, got err=%v rep=%+v", err, crlfRep)
	}

	hostRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost: u.Hostname(), TargetPort: port, Path: "/cache",
		Vectors: []string{"host_cache_poison"},
	})
	if err != nil || hostRep.ProofsCount != 1 || hostRep.Proofs[0].Verdict != "HOST_HEADER_POISONING_CONFIRMED" {
		t.Fatalf("expected HOST_HEADER_POISONING_CONFIRMED, got err=%v rep=%+v", err, hostRep)
	}
}

func TestTemplateEngine_NucleiFlowAndInternalGate_PreventsFalsePositives(t *testing.T) {
	bypassEnabled := false
	var step2Hit bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			if r.Header.Get("X-Middleware-Subrequest") != "" && bypassEnabled {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("secret admin dashboard"))
				return
			}
			w.Header().Set("X-Nextjs-Redirect", "/login")
			w.WriteHeader(http.StatusFound + 5) // 307
		case "/check_private_url":
			// Echoes full URL (including "http") inside 404 JSON, like a generic API router.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"Not found: GET ` + r.URL.String() + `"}`))
		case "/step2-after-gate":
			step2Hit = true
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	useEmb := false
	useCached := false

	// 1. Nuclei CVE-2025-29927 style JS flow + internal:true gate: patched app returns 307 on step 2 -> 0 findings.
	nextjsFlowYAML := `
id: test-cve-2025-29927-flow
info:
  name: Next.js Middleware Bypass Flow Test
  severity: critical
  cwe: CWE-287
flow: |
  let base_check = function () {
    return http(1) && http(2);
  };
  let endpoint_check = function () {
    if (!http(3)) return false;
    for (let endpoint_urls of iterate(template.endpoints)) {
      set("endpoints", endpoint_urls);
      if (!(http(4))) return false;
    }
    return true;
  };
  base_check() || endpoint_check()
http:
  - method: GET
    path: ["/"]
    headers:
      X-Nextjs-Data: "1"
    matchers-condition: and
    matchers:
      - type: status
        status: [307]
        internal: true
      - type: regex
        part: header
        regex: ["(?i)x-nextjs-redirect: .*/login"]
        internal: true
  - method: GET
    path: ["/"]
    headers:
      X-Nextjs-Data: "1"
      X-Middleware-Subrequest: "middleware:middleware"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: status
        status: [307]
        negative: true
  - method: GET
    path: ["/"]
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["secret admin dashboard"]
  - method: GET
    path: ["/"]
    matchers:
      - type: status
        status: [200]
`

	// 2. Nuclei CVE-2024-11238 style boolean flow: http(1) fails (404!=200), so http(2) (status_code==404) must NOT run or match.
	booleanFlowYAML := `
id: test-cve-flow-short-circuit
info:
  name: Multi-Step Flow Gate Short-Circuit
  severity: medium
flow: http(1) && http(2)
http:
  - method: GET
    path: ["/login.jsp"]
    matchers:
      - type: dsl
        dsl: ["status_code == 200"]
        internal: true
  - method: GET
    path: ["/step2-after-gate"]
    matchers:
      - type: dsl
        dsl: ["status_code == 404"]
`

	// 3. Nuclei CVE-2024-24759 style interactsh_protocol matcher: must NOT match "http" in 404 HTTP body.
	interactshYAML := `
id: test-interactsh-protocol-matcher
info:
  name: MindsDB Interactsh Protocol Guard
  severity: high
http:
  - method: GET
    path: ["/check_private_url?url=https://{{interactsh-url}}/"]
    matchers:
      - type: word
        part: interactsh_protocol
        words: ["http"]
`

	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		UseCached:       &useCached,
		InlineTemplates: []string{nextjsFlowYAML, booleanFlowYAML, interactshYAML},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan patched: %v", err)
	}
	if rep.FindingsCount != 0 {
		t.Fatalf("expected 0 findings on patched target, got %d (%+v)", rep.FindingsCount, rep.Findings)
	}
	if step2Hit {
		t.Fatalf("expected http(2) in failed flow http(1)&&http(2) not to execute")
	}

	// Now enable bypass on mock server and confirm CVE-2025-29927 flow reports ONLY the bypass step (not the internal gate).
	bypassEnabled = true
	repVuln, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		UseCached:       &useCached,
		InlineTemplates: []string{nextjsFlowYAML},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan vulnerable: %v", err)
	}
	if repVuln.FindingsCount != 1 || repVuln.Findings[0].HTTPStatus != 200 {
		t.Fatalf("expected exactly 1 finding with HTTP 200 when flow passes, got %+v", repVuln.Findings)
	}

	// Ensure interactsh_request / interactsh_response word matchers do NOT fall back to generic protocol tokens ("http").
	reqMatcher := TemplateMatcher{
		Type:  "word",
		Part:  "interactsh_request",
		Words: []string{"sPassword"},
	}
	if ok, _ := evalSingleMatcher(reqMatcher, 200, "", "", 5, true, "http:/oast/123456"); ok {
		t.Fatalf("expected interactsh_request matcher for 'sPassword' to fail when summary lacks 'sPassword'")
	}
	if ok, _ := evalSingleMatcher(reqMatcher, 200, "", "", 5, true, "http callback contained sPassword=secret"); !ok {
		t.Fatalf("expected interactsh_request matcher for 'sPassword' to pass when summary contains 'sPassword'")
	}
}
