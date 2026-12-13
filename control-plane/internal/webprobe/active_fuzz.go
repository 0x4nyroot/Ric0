package webprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ActiveFuzzOptions configures calibrated, non-destructive multi-vector differential fuzzing.
type ActiveFuzzOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2       *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	Method            string                                                            `json:"method,omitempty"`
	Path              string                                                            `json:"path"`
	ContentType       string                                                            `json:"content_type,omitempty"`
	BaseBody          string                                                            `json:"base_body,omitempty"`
	ParamLocation     string                                                            `json:"param_location,omitempty"` // query, json_body, header
	ParamName         string                                                            `json:"param_name"`
	BaselineValue     string                                                            `json:"baseline_value,omitempty"`
	Vectors           []string                                                          `json:"vectors,omitempty"` // sqli_diff, xss_reflection, ssti_eval, path_traversal, open_redirect, cmd_timing
	AdaptiveWAFTamper bool                                                              `json:"adaptive_waf_tamper,omitempty"`
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	ProfileName       string                                                            `json:"profile_name,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// ActiveFuzzFinding records one confirmed multi-vector differential vulnerability signal.
type ActiveFuzzFinding struct {
	Vector       string  `json:"vector"`
	Label        string  `json:"label"`
	HTTPStatus   int     `json:"http_status"`
	Verdict      string  `json:"verdict"`
	Severity     string  `json:"severity"`
	CWE          string  `json:"cwe"`
	CVSSv4Vector string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64 `json:"cvss_v4_score,omitempty"`
	Evidence     string  `json:"evidence"`
	Remediation  string  `json:"remediation"`
	CurlPoC      string  `json:"curl_poc,omitempty"`
	BodySHA256   string  `json:"body_sha256,omitempty"`
}

// ActiveFuzzReport summarizes calibrated differential fuzzing results.
type ActiveFuzzReport struct {
	GeneratedAt       string              `json:"generated_at"`
	TargetHost        string              `json:"target_host"`
	TargetPort        int                 `json:"target_port"`
	UseTLS            bool                `json:"use_tls"`
	Method            string              `json:"method"`
	Path              string              `json:"path"`
	ParamLocation     string              `json:"param_location"`
	ParamName         string              `json:"param_name"`
	Baseline          ResponseDiffBaseline `json:"baseline"`
	ProbesSent        int                 `json:"probes_sent"`
	FailClosed404     bool                `json:"fail_closed_404"`
	RateLimited429    bool                `json:"rate_limited_429"`
	FindingsCount     int                 `json:"findings_count"`
	Findings          []ActiveFuzzFinding `json:"findings"`
	OverallVerdict    string              `json:"overall_verdict"`
	DegradationReport *DegradationReport  `json:"degradation_report,omitempty"`
	DurationMs        int64               `json:"duration_ms"`
}

var defaultFuzzVectors = []string{
	"sqli_diff",
	"xss_reflection",
	"ssti_eval",
	"path_traversal",
	"open_redirect",
}

// ExecuteActiveFuzzAudit executes calibrated multi-vector differential payload mutations
// against a single parameterized HTTP surface while honoring fail-closed 404/429 and DegradationGuard.
func ExecuteActiveFuzzAudit(ctx context.Context, opts ActiveFuzzOptions) (*ActiveFuzzReport, error) {
	start := time.Now()
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, err
	}
	port := opts.TargetPort
	if port <= 0 {
		if opts.UseTLS {
			port = 443
		} else {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("target_port must be between 1 and 65535")
	}
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}
	reqPath := strings.TrimSpace(opts.Path)
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") || HasHTTPControlOrSpace(reqPath) {
		return nil, fmt.Errorf("invalid target path %q", opts.Path)
	}
	paramName := strings.TrimSpace(opts.ParamName)
	if paramName == "" || HasHTTPControlOrSpace(paramName) {
		return nil, fmt.Errorf("valid param_name is required")
	}
	loc := strings.ToLower(strings.TrimSpace(opts.ParamLocation))
	if loc == "" {
		loc = "query"
	}
	if !IsValidParamLocation(loc) {
		return nil, fmt.Errorf("unsupported param_location %q", opts.ParamLocation)
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		if loc == "json_body" || loc == "form" || loc == "multipart" || loc == "graphql_vars" {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}
	ct := strings.TrimSpace(opts.ContentType)
	if ct == "" && (loc == "json_body" || loc == "graphql_vars") {
		ct = "application/json"
	} else if ct == "" && loc == "form" {
		ct = "application/x-www-form-urlencoded"
	}
	baseVal := opts.BaselineValue
	if baseVal == "" {
		baseVal = "1"
	}

	var mgr *AuthProfileManager
	if len(opts.Profiles) > 0 {
		mgr, err = NewAuthProfileManager(opts.Profiles)
		if err != nil {
			return nil, err
		}
		defer mgr.Zeroize()
		if opts.ProfileName != "" {
			if _, ok := mgr.Get(opts.ProfileName); !ok {
				return nil, fmt.Errorf("auth profile %q not found", opts.ProfileName)
			}
		}
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 60 {
		timeout = 10
	}
	enableHTTP2 := true
	if opts.EnableHTTP2 != nil {
		enableHTTP2 = *opts.EnableHTTP2
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeout)*time.Second,
		enableHTTP2,
		opts.DialContext,
		&TLSClientOptions{
			ServerName: normHost,
			StrictTLS:  opts.StrictTLS,
			CACertPEM:  opts.CACertPEM,
		},
	)
	if err != nil {
		return nil, err
	}
	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(normHost, fmt.Sprintf("%d", port)))
	guard := NewDegradationGuard(opts.DegradationPolicy)

	vectors := opts.Vectors
	if len(vectors) == 0 {
		vectors = defaultFuzzVectors
	}

	report := &ActiveFuzzReport{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		TargetHost:    normHost,
		TargetPort:    port,
		UseTLS:        opts.UseTLS,
		Method:        method,
		Path:          reqPath,
		ParamLocation: loc,
		ParamName:     paramName,
		Findings:      make([]ActiveFuzzFinding, 0),
	}

	type rawResp struct {
		status  int
		headers http.Header
		body    []byte
		latMs   int64
		pocPath string
		pocBody string
	}

	execVariant := func(val string) (*rawResp, error) {
		if guard.Tripped() {
			return nil, fmt.Errorf("degradation guard tripped")
		}
		pocPath, reqHdrs, pocBody, bErr := InjectParamAtLocation(reqPath, loc, paramName, val, opts.BaseBody, ct)
		if bErr != nil {
			return nil, bErr
		}
		var bodyReader io.Reader
		if pocBody != "" {
			bodyReader = strings.NewReader(pocBody)
		}
		req, rErr := http.NewRequestWithContext(ctx, method, baseURL+pocPath, bodyReader)
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("User-Agent", "Ric0-ActiveFuzz/1.0")
		req.Header.Set("Accept", "application/json, text/html, */*")
		for hk, hv := range reqHdrs {
			req.Header.Set(hk, hv)
		}
		t0 := time.Now()
		var resp *http.Response
		var dErr error
		if mgr != nil && opts.ProfileName != "" {
			var bodySnap []byte
			if pocBody != "" {
				bodySnap = []byte(pocBody)
			}
			resp, dErr = mgr.DoRequestWithRecovery(ctx, opts.ProfileName, req, bodySnap, client, client, baseURL)
		} else {
			resp, dErr = client.Do(req)
		}
		latMs := time.Since(t0).Milliseconds()
		report.ProbesSent++
		if dErr != nil {
			guard.Observe(0, latMs, dErr)
			return nil, dErr
		}
		defer func() { _ = resp.Body.Close() }()
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxDiffBodySize))
		guard.Observe(resp.StatusCode, latMs, nil)
		return &rawResp{
			status:  resp.StatusCode,
			headers: resp.Header.Clone(),
			body:    bodyBytes,
			latMs:   latMs,
			pocPath: pocPath,
			pocBody: pocBody,
		}, nil
	}

	// Calibrate baseline with 2 samples.
	var baseResps []*rawResp
	var baseLatencies []int64
	for i := 0; i < 2; i++ {
		r, rErr := execVariant(baseVal)
		if rErr != nil {
			return nil, fmt.Errorf("baseline calibration failed: %w", rErr)
		}
		baseResps = append(baseResps, r)
		baseLatencies = append(baseLatencies, r.latMs)
	}
	base := baseResps[0]
	baseKeys, _, _ := extractJSONStructure(base.body)
	report.Baseline = ResponseDiffBaseline{
		Samples:       len(baseResps),
		HTTPStatus:    base.status,
		MeanBodyBytes: float64(len(base.body)+len(baseResps[1].body)) / 2.0,
		MeanLatencyMs: float64(baseLatencies[0]+baseLatencies[1]) / 2.0,
		JSONKeyCount:  len(baseKeys),
	}

	if base.status == http.StatusNotFound {
		report.FailClosed404 = true
		report.OverallVerdict = "ENDPOINT_NOT_FOUND_404"
		report.DurationMs = time.Since(start).Milliseconds()
		return report, nil
	}
	if base.status == http.StatusTooManyRequests {
		report.RateLimited429 = true
		report.OverallVerdict = "RATE_LIMITED_429"
		report.DurationMs = time.Since(start).Milliseconds()
		return report, nil
	}

	baseStr := string(base.body)
	baseLeaks := make(map[string]bool)
	for _, lk := range detectDiagnosticLeaks(base.body) {
		baseLeaks[lk] = true
	}

	addFinding := func(vec, label string, r *rawResp, verdict, severity, cwe, ev, rem string) {
		sum := sha256.Sum256(r.body)
		pocSpec := HTTPPoCSpec{
			Method:      method,
			Scheme:      scheme,
			TargetHost:  normHost,
			TargetPort:  port,
			Path:        r.pocPath,
			ContentType: ct,
			Body:        r.pocBody,
		}
		pocCurl := BuildRedactedCurlPoC(pocSpec)
		cls := ClassifyFinding(verdict, "", cwe, severity)
		report.Findings = append(report.Findings, ActiveFuzzFinding{
			Vector:       vec,
			Label:        label,
			HTTPStatus:   r.status,
			Verdict:      verdict,
			Severity:     severity,
			CWE:          cwe,
			CVSSv4Vector: cls.CVSSv4Vector,
			CVSSv4Score:  cls.CVSSv4Score,
			Evidence:     ev,
			Remediation:  rem,
			CurlPoC:      pocCurl,
			BodySHA256:   hex.EncodeToString(sum[:]),
		})
		report.FindingsCount++
	}

	vecSet := make(map[string]bool, len(vectors))
	for _, v := range vectors {
		vecSet[strings.ToLower(strings.TrimSpace(v))] = true
	}

	// 1. SQLi Differential (Error signature + Boolean Tautology vs Contradiction)
	if vecSet["sqli_diff"] && !guard.Tripped() {
		if errResp, rErr := execVariant(baseVal + "'"); rErr == nil {
			if errResp.status == http.StatusTooManyRequests {
				report.RateLimited429 = true
			} else if errResp.status != http.StatusNotFound {
				var newLeaks []string
				for _, lk := range detectDiagnosticLeaks(errResp.body) {
					if !baseLeaks[lk] {
						newLeaks = append(newLeaks, lk)
					}
				}
				if len(newLeaks) > 0 {
					addFinding("sqli_diff", "sql_syntax_error_leak", errResp,
						"SQLI_ERROR_DISCLOSURE_CONFIRMED", "HIGH", "CWE-89",
						fmt.Sprintf("Quote probe triggered SQL/DB error signatures absent in baseline: %s", strings.Join(newLeaks, ", ")),
						"Use parameterized prepared statements and suppress internal SQL error messages.")
				} else if errResp.status >= 500 && base.status < 500 {
					addFinding("sqli_diff", "sql_syntax_5xx_crash", errResp,
						"UNHANDLED_SQL_SYNTAX_5XX", "MEDIUM", "CWE-89",
						fmt.Sprintf("Quote probe caused HTTP %d vs baseline HTTP %d", errResp.status, base.status),
						"Use parameterized queries and handle malformed input with 400/422.")
				} else if opts.AdaptiveWAFTamper && IsWAFBlockStatus(errResp.status, string(errResp.body)) {
					for _, tv := range GenerateTamperPayloads(baseVal+"' OR 1=1--", "sqli", "double_url", "unicode_json", "sql_inline_comment") {
						if guard.Tripped() {
							break
						}
						if tResp, tErr := execVariant(tv.Payload); tErr == nil && tResp.status >= 200 && tResp.status < 300 && !IsWAFBlockStatus(tResp.status, string(tResp.body)) {
							if len(detectDiagnosticLeaks(tResp.body)) > len(baseLeaks) || strings.Contains(string(tResp.body), "RIC0") {
								addFinding("sqli_diff", "waf_bypass_"+tv.Technique, tResp,
									"WAF_BYPASS_SQLI_CONFIRMED", "CRITICAL", "CWE-89",
									fmt.Sprintf("WAF blocked raw probe (HTTP %d), bypassed via %s", errResp.status, tv.Technique),
									"Deploy parameterized queries at application tier; do not rely solely on WAF signatures.")
								break
							}
						}
					}
				}
			}
		}

		// Boolean tautology vs contradiction pair
		_, isNum := strconv.Atoi(baseVal)
		truePayload := baseVal + "' AND '1'='1"
		falsePayload := baseVal + "' AND '1'='2"
		if isNum == nil {
			truePayload = baseVal + " AND 1=1"
			falsePayload = baseVal + " AND 1=2"
		}
		trueResp, tErr := execVariant(truePayload)
		falseResp, fErr := execVariant(falsePayload)
		if tErr == nil && fErr == nil &&
			trueResp.status != http.StatusNotFound && falseResp.status != http.StatusNotFound &&
			trueResp.status != http.StatusTooManyRequests && falseResp.status != http.StatusTooManyRequests {
			trueKeys, _, _ := extractJSONStructure(trueResp.body)
			falseKeys, _, _ := extractJSONStructure(falseResp.body)
			simBaseTrue := jaccardSimilarity(baseKeys, trueKeys)
			simTrueFalse := jaccardSimilarity(trueKeys, falseKeys)
			lenDelta := len(trueResp.body) - len(falseResp.body)
			if lenDelta < 0 {
				lenDelta = -lenDelta
			}
			minSigDelta := len(trueResp.body) / 8
			if minSigDelta < 24 {
				minSigDelta = 24
			}
			if trueResp.status == base.status && trueResp.status >= 200 && trueResp.status < 300 &&
				simBaseTrue >= 0.85 &&
				(falseResp.status != trueResp.status || lenDelta >= minSigDelta || simTrueFalse < 0.75) {
				addFinding("sqli_diff", "boolean_tautology_contradiction", falseResp,
					"SQLI_BOOLEAN_DIFFERENTIAL_CONFIRMED", "CRITICAL", "CWE-89",
					fmt.Sprintf("True probe matched baseline (HTTP %d, sim=%.2f) while false probe diverged (HTTP %d, len=%d vs %d, sim=%.2f)",
						trueResp.status, simBaseTrue, falseResp.status, len(falseResp.body), len(trueResp.body), simTrueFalse),
					"Enforce strict parameterized SQL queries / ORM bind parameters.")
			}
		}
	}

	// 2. Reflected XSS Context Probe (Header + Content-Type aware)
	if vecSet["xss_reflection"] && !guard.Tripped() {
		canary := "ricoXss'\"><svg id=rico_canary>"
		if xResp, xErr := execVariant(canary); xErr == nil && xResp.status >= 200 && xResp.status < 300 {
			ctResp := strings.ToLower(xResp.headers.Get("Content-Type"))
			nosniff := strings.EqualFold(strings.TrimSpace(xResp.headers.Get("X-Content-Type-Options")), "nosniff")
			isHTMLContext := strings.Contains(ctResp, "text/html") || strings.Contains(ctResp, "application/xhtml") ||
				strings.Contains(ctResp, "image/svg") || (ctResp == "" && !nosniff)
			xBody := string(xResp.body)
			if isHTMLContext && strings.Contains(xBody, canary) && !strings.Contains(baseStr, canary) {
				addFinding("xss_reflection", "unencoded_html_reflection", xResp,
					"REFLECTED_XSS_CANARY_CONFIRMED", "HIGH", "CWE-79",
					fmt.Sprintf("Unencoded canary %q reflected in %q response", canary, ctResp),
					"Apply context-aware HTML/attribute output encoding, set X-Content-Type-Options: nosniff, and enforce strict CSP.")
			}
		} else if xErr == nil && opts.AdaptiveWAFTamper && IsWAFBlockStatus(xResp.status, string(xResp.body)) {
			for _, tv := range GenerateTamperPayloads(canary, "xss", "double_url", "case_ws_mix") {
				if guard.Tripped() {
					break
				}
				if tResp, tErr := execVariant(tv.Payload); tErr == nil && tResp.status >= 200 && tResp.status < 300 && strings.Contains(string(tResp.body), "ricoXss") {
					addFinding("xss_reflection", "waf_bypass_"+tv.Technique, tResp,
						"WAF_BYPASS_XSS_CONFIRMED", "HIGH", "CWE-79",
						fmt.Sprintf("WAF blocked raw XSS canary (HTTP %d), bypassed via %s", xResp.status, tv.Technique),
						"Enforce context-aware output encoding and strict CSP.")
					break
				}
			}
		}
	}

	// 3. SSTI Differential Arithmetic Probe
	if vecSet["ssti_eval"] && !guard.Tripped() {
		const expectedEval = "9359"
		if !strings.Contains(baseStr, expectedEval) {
			sstiPayloads := []struct {
				label string
				expr  string
			}{
				{"jinja_twig_double_brace", "{{1337*7}}"},
				{"el_spel_dollar_brace", "${1337*7}"},
				{"erb_ejs_percent", "<%= 1337*7 %>"},
				{"ruby_thymeleaf_hash", "#{1337*7}"},
			}
			for _, sp := range sstiPayloads {
				if guard.Tripped() {
					break
				}
				if sResp, sErr := execVariant(sp.expr); sErr == nil && sResp.status >= 200 && sResp.status < 300 {
					sBody := string(sResp.body)
					if strings.Contains(sBody, expectedEval) && !strings.Contains(sBody, sp.expr) {
						addFinding("ssti_eval", sp.label, sResp,
							"SSTI_TEMPLATE_EVALUATION_CONFIRMED", "CRITICAL", "CWE-1336",
							fmt.Sprintf("Template expression %q evaluated to %q in response body", sp.expr, expectedEval),
							"Disable arbitrary template evaluation of user input and use sandboxed logicless templates.")
						break
					}
				}
			}
		}
	}

	// 4. Path Traversal / LFI Differential Probe
	if vecSet["path_traversal"] && !guard.Tripped() {
		travPayloads := []string{
			"../../../../etc/passwd",
			"..%2f..%2f..%2f..%2fetc%2fpasswd",
			"..\\..\\..\\..\\windows\\win.ini",
		}
		for _, tp := range travPayloads {
			if guard.Tripped() {
				break
			}
			if tResp, tErr := execVariant(tp); tErr == nil && tResp.status >= 200 && tResp.status < 300 {
				tBody := string(tResp.body)
				if (strings.Contains(tBody, "root:x:0:0:") && !strings.Contains(baseStr, "root:x:0:0:")) ||
					(strings.Contains(tBody, "[extensions]") && strings.Contains(tBody, "[fonts]") && !strings.Contains(baseStr, "[extensions]")) {
					addFinding("path_traversal", "lfi_os_file_disclosure", tResp,
						"PATH_TRAVERSAL_CONFIRMED", "CRITICAL", "CWE-22",
						fmt.Sprintf("Traversal input %q disclosed OS file signature", tp),
						"Canonicalize file paths and enforce allowlisted root directory containment.")
					break
				}
			}
		}
	}

	// 5. Open Redirect Differential Probe
	if vecSet["open_redirect"] && !guard.Tripped() {
		for _, rp := range []string{"https://untrusted-redirect-canary.invalid/cb", "//untrusted-redirect-canary.invalid/cb"} {
			if guard.Tripped() {
				break
			}
			if rResp, rErr := execVariant(rp); rErr == nil && rResp.status >= 300 && rResp.status < 400 {
				locHdr := strings.TrimSpace(rResp.headers.Get("Location"))
				if u, pErr := url.Parse(locHdr); pErr == nil && strings.EqualFold(u.Hostname(), "untrusted-redirect-canary.invalid") {
					addFinding("open_redirect", "unvalidated_redirect_location", rResp,
						"OPEN_REDIRECT_CONFIRMED", "MEDIUM", "CWE-601",
						fmt.Sprintf("Probe %q produced HTTP %d Location: %s", rp, rResp.status, locHdr),
						"Validate redirect targets against an explicit allowlist of relative paths or trusted origins.")
					break
				}
			}
		}
	}

	// 6. Command Timing Differential (only if explicitly enabled in vectors)
	if vecSet["cmd_timing"] && !guard.Tripped() {
		sort.Slice(baseLatencies, func(i, j int) bool { return baseLatencies[i] < baseLatencies[j] })
		maxBase := baseLatencies[len(baseLatencies)-1]
		if maxBase < 500 {
			if c1, e1 := execVariant(baseVal + ";sleep 2"); e1 == nil && c1.latMs-maxBase >= 1500 {
				if c2, e2 := execVariant(baseVal + ";sleep 2"); e2 == nil && c2.latMs-maxBase >= 1500 {
					addFinding("cmd_timing", "command_sleep_latency_delta", c2,
						"COMMAND_TIMING_ANOMALY_CONFIRMED", "CRITICAL", "CWE-78",
						fmt.Sprintf("Repeated timing anomaly: baseline max=%dms, probe1=%dms, probe2=%dms", maxBase, c1.latMs, c2.latMs),
						"Avoid shell execution on user-controlled values; use parameterized OS APIs.")
				}
			}
		}
	}

	deg := guard.Report()
	report.DegradationReport = deg
	switch {
	case deg != nil && deg.Triggered:
		report.OverallVerdict = "OPERATIONAL_DEGRADATION_ABORTED"
	case report.RateLimited429 && report.FindingsCount == 0:
		report.OverallVerdict = "RATE_LIMITED_429"
	case report.FindingsCount > 0:
		report.OverallVerdict = "DIFFERENTIAL_VULNERABILITIES_CONFIRMED"
	default:
		report.OverallVerdict = "CONTROLS_VERIFIED_SAFE"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}
