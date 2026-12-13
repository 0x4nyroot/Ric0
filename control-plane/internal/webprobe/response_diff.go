package webprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"context"
)

const (
	MaxDiffVariants = 20
	MaxDiffBodySize = 128 * 1024
)

// DiagnosticLeakSignature defines a benign pattern indicating verbose internal error/stacktrace disclosure (CWE-209).
type DiagnosticLeakSignature struct {
	Category string
	Marker   string
}

var diagnosticLeakSignatures = []DiagnosticLeakSignature{
	{Category: "python_traceback", Marker: "traceback (most recent call last)"},
	{Category: "go_panic", Marker: "goroutine "},
	{Category: "java_stacktrace", Marker: "java.lang.nullpointerexception"},
	{Category: "spring_stacktrace", Marker: "at org.springframework."},
	{Category: "sql_error_leak", Marker: "sqlstate["},
	{Category: "postgres_driver_leak", Marker: "psycopg2."},
	{Category: "postgres_syntax_leak", Marker: "pq: syntax error"},
	{Category: "mysql_driver_leak", Marker: "you have an error in your sql syntax"},
	{Category: "oracle_error_leak", Marker: "ora-0"},
	{Category: "prisma_orm_leak", Marker: "prismaclientvalidationerror"},
	{Category: "mongo_driver_leak", Marker: "mongoerror:"},
	{Category: "dotnet_stacktrace", Marker: "system.nullreferenceexception"},
}

// ResponseDiffVariant describes one benign schema/boundary QA input to compare against the calibrated baseline.
type ResponseDiffVariant struct {
	Label       string `json:"label"`
	Value       string `json:"value"`
	ExpectNo5xx bool   `json:"expect_no_5xx,omitempty"`
}

// DefaultBoundaryQAVariants returns strictly benign API schema/boundary QA cases (zero exploit payloads).
func DefaultBoundaryQAVariants() []ResponseDiffVariant {
	return []ResponseDiffVariant{
		{Label: "empty_string", Value: "", ExpectNo5xx: true},
		{Label: "invalid_uuid_format", Value: "not-a-valid-uuid-0000", ExpectNo5xx: true},
		{Label: "negative_boundary_int", Value: "-1", ExpectNo5xx: true},
		{Label: "oversized_string_256", Value: strings.Repeat("a", 256), ExpectNo5xx: true},
		{Label: "unicode_boundary", Value: "rico-qa-\u00e9\u00fc\u00f6-canary", ExpectNo5xx: true},
	}
}

// ResponseDiffOptions configures a baseline-calibrated differential API error-hygiene and schema-stability audit.
type ResponseDiffOptions struct {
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
	BaselineSamples   int                                                               `json:"baseline_samples,omitempty"` // default 2, max 5
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	ProfileName       string                                                            `json:"profile_name,omitempty"`
	Variants          []ResponseDiffVariant                                             `json:"variants,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// ResponseDiffBaseline summarizes the calibrated baseline response statistics.
type ResponseDiffBaseline struct {
	Samples       int     `json:"samples"`
	HTTPStatus    int     `json:"http_status"`
	MeanBodyBytes float64 `json:"mean_body_bytes"`
	StdBodyBytes  float64 `json:"std_body_bytes"`
	MeanLatencyMs float64 `json:"mean_latency_ms"`
	JSONKeyCount  int     `json:"json_key_count"`
}

// ResponseDiffObservation records the differential comparison of a single benign boundary QA variant.
type ResponseDiffObservation struct {
	Label                string   `json:"label"`
	HTTPStatus           int      `json:"http_status"`
	BodyBytes            int      `json:"body_bytes"`
	BodyDeltaBytes       int      `json:"body_delta_bytes"`
	DurationMs           int64    `json:"duration_ms"`
	LatencyDeltaMs       float64  `json:"latency_delta_ms"`
	StructuralSimilarity float64  `json:"structural_similarity"`
	DiagnosticLeaks      []string `json:"diagnostic_leaks,omitempty"`
	BodySHA256           string   `json:"body_sha256,omitempty"`
	Verdict              string   `json:"verdict"`
	CWE                  string   `json:"cwe,omitempty"`
	CVSSv4Vector         string   `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score          float64  `json:"cvss_v4_score,omitempty"`
	Remediation          string   `json:"remediation,omitempty"`
	CurlPoC              string   `json:"curl_poc,omitempty"`
	Reason               string   `json:"reason"`
}

// ResponseDiffReport aggregates baseline statistics and per-variant differential findings.
type ResponseDiffReport struct {
	GeneratedAt        string                    `json:"generated_at"`
	TargetHost         string                    `json:"target_host"`
	TargetPort         int                       `json:"target_port"`
	UseTLS             bool                      `json:"use_tls"`
	Method             string                    `json:"method"`
	Path               string                    `json:"path"`
	ParamLocation      string                    `json:"param_location"`
	ParamName          string                    `json:"param_name"`
	Baseline           ResponseDiffBaseline      `json:"baseline"`
	TotalVariants      int                       `json:"total_variants"`
	FindingsCount      int                       `json:"findings_count"`
	FailClosedCount    int                       `json:"fail_closed_count"`
	OverallVerdict     string                    `json:"overall_verdict"`
	Observations       []ResponseDiffObservation `json:"observations"`
	DegradationReport  *DegradationReport        `json:"degradation_report,omitempty"`
	DurationMs         int64                     `json:"duration_ms"`
	ReportSHA256       string                    `json:"report_sha256"`
}

// ExecuteResponseDiffAudit calibrates baseline response behavior and compares benign schema/boundary QA variants
// to verify error-handling hygiene (no internal stacktrace/DB leakage) and graceful 4xx validation enforcement.
func ExecuteResponseDiffAudit(ctx context.Context, opts ResponseDiffOptions) (*ResponseDiffReport, error) {
	start := time.Now()
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, err
	}
	opts.TargetHost = normHost
	if opts.TargetPort <= 0 {
		if opts.UseTLS {
			opts.TargetPort = 443
		} else {
			opts.TargetPort = 80
		}
	}
	if opts.TargetPort < 1 || opts.TargetPort > 65535 {
		return nil, fmt.Errorf("target_port must be between 1 and 65535")
	}
	if opts.TargetPort == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	opts.Path = strings.TrimSpace(opts.Path)
	if opts.Path == "" || !strings.HasPrefix(opts.Path, "/") || HasHTTPControlOrSpace(opts.Path) {
		return nil, fmt.Errorf("invalid target path %q", opts.Path)
	}
	opts.ParamName = strings.TrimSpace(opts.ParamName)
	if opts.ParamName == "" || HasHTTPControlOrSpace(opts.ParamName) {
		return nil, fmt.Errorf("valid param_name is required")
	}

	loc := strings.ToLower(strings.TrimSpace(opts.ParamLocation))
	if loc == "" {
		loc = "query"
	}
	if loc != "query" && loc != "json_body" && loc != "header" {
		return nil, fmt.Errorf("unsupported param_location %q (expected query, json_body, or header)", opts.ParamLocation)
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		if loc == "json_body" {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}
	ct := strings.TrimSpace(opts.ContentType)
	if ct == "" && loc == "json_body" {
		ct = "application/json"
	}
	baseVal := opts.BaselineValue
	if baseVal == "" {
		baseVal = "1"
	}
	baseSamples := opts.BaselineSamples
	if baseSamples <= 0 {
		baseSamples = 2
	}
	if baseSamples > 5 {
		baseSamples = 5
	}

	variants := opts.Variants
	if len(variants) == 0 {
		variants = DefaultBoundaryQAVariants()
	}
	if len(variants) > MaxDiffVariants {
		return nil, fmt.Errorf("variant count %d exceeds maximum %d", len(variants), MaxDiffVariants)
	}

	var mgr *AuthProfileManager
	if len(opts.Profiles) > 0 {
		mgr, err = NewAuthProfileManager(opts.Profiles)
		if err != nil {
			return nil, err
		}
		defer mgr.Zeroize()
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	if timeoutSec > 60 {
		timeoutSec = 60
	}
	enableHTTP2 := true
	if opts.EnableHTTP2 != nil {
		enableHTTP2 = *opts.EnableHTTP2
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeoutSec)*time.Second,
		enableHTTP2,
		opts.DialContext,
		&TLSClientOptions{
			ServerName: opts.TargetHost,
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
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(opts.TargetHost, fmt.Sprintf("%d", opts.TargetPort)))
	degGuard := NewDegradationGuard(opts.DegradationPolicy)

	sendVariant := func(val string) (int, []byte, int64, string, map[string]string, string, error) {
		reqPath, reqHeaders, reqBody, buildErr := buildDiffRequest(opts.Path, loc, opts.ParamName, val, opts.BaseBody, ct)
		if buildErr != nil {
			return 0, nil, 0, "", nil, "", buildErr
		}
		t0 := time.Now()
		var resp *http.Response
		var reqErr error
		if mgr != nil && strings.TrimSpace(opts.ProfileName) != "" {
			resp, _, reqErr = mgr.DoWithProfile(ctx, strings.TrimSpace(opts.ProfileName), client, baseURL, method, reqPath, reqHeaders, reqBody, false)
		} else {
			var bodyReader io.Reader
			if reqBody != "" {
				bodyReader = strings.NewReader(reqBody)
			}
			req, rErr := http.NewRequestWithContext(ctx, method, baseURL+reqPath, bodyReader)
			if rErr != nil {
				reqErr = rErr
			} else {
				req.Header.Set("User-Agent", "Ric0-ResponseDiff-QA/1.0")
				for hk, hv := range reqHeaders {
					req.Header.Set(hk, hv)
				}
				resp, reqErr = client.Do(req)
			}
		}
		durMs := time.Since(t0).Milliseconds()
		if reqErr != nil {
			return 0, nil, durMs, reqPath, reqHeaders, reqBody, reqErr
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxDiffBodySize))
		_ = resp.Body.Close()
		return resp.StatusCode, bodyBytes, durMs, reqPath, reqHeaders, reqBody, nil
	}

	// Step 1: Calibrate baseline samples.
	baseLens := make([]float64, 0, baseSamples)
	baseLats := make([]float64, 0, baseSamples)
	var baseStatus int
	var baseKeys map[string]struct{}
	baselineLeaks := make(map[string]bool)

	for i := 0; i < baseSamples; i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		st, b, dms, _, _, _, sErr := sendVariant(baseVal)
		degGuard.Observe(st, dms, sErr)
		if sErr != nil {
			return buildFailClosedDiffReport(opts, method, loc, "TARGET_UNREACHABLE", degGuard, start), nil
		}
		if st == http.StatusNotFound {
			return buildFailClosedDiffReport(opts, method, loc, "ENDPOINT_NOT_FOUND_404", degGuard, start), nil
		}
		if st == http.StatusTooManyRequests {
			return buildFailClosedDiffReport(opts, method, loc, "RATE_LIMITED_429", degGuard, start), nil
		}
		baseStatus = st
		baseLens = append(baseLens, float64(len(b)))
		baseLats = append(baseLats, float64(dms))
		if i == 0 {
			baseKeys, _, _ = extractJSONStructure(b)
		}
		for _, leak := range detectDiagnosticLeaks(b) {
			baselineLeaks[leak] = true
		}
	}

	meanLen, stdLen := meanStd(baseLens)
	meanLat, _ := meanStd(baseLats)

	rep := &ResponseDiffReport{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		TargetHost:    opts.TargetHost,
		TargetPort:    opts.TargetPort,
		UseTLS:        opts.UseTLS,
		Method:        method,
		Path:          opts.Path,
		ParamLocation: loc,
		ParamName:     opts.ParamName,
		Baseline: ResponseDiffBaseline{
			Samples:       baseSamples,
			HTTPStatus:    baseStatus,
			MeanBodyBytes: meanLen,
			StdBodyBytes:  stdLen,
			MeanLatencyMs: meanLat,
			JSONKeyCount:  len(baseKeys),
		},
		TotalVariants: len(variants),
		Observations:  make([]ResponseDiffObservation, 0, len(variants)),
	}

	// Step 2: Evaluate each benign boundary variant against baseline.
	for _, v := range variants {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if degGuard.Tripped() {
			rep.FailClosedCount++
			rep.Observations = append(rep.Observations, ResponseDiffObservation{
				Label:   v.Label,
				Verdict: "HALTED_DEGRADATION_KILL_SWITCH",
				Reason:  "halted by operational degradation kill-switch",
			})
			continue
		}

		st, b, dms, reqPath, reqHdrs, reqBody, sErr := sendVariant(v.Value)
		degGuard.Observe(st, dms, sErr)
		if sErr != nil {
			rep.FailClosedCount++
			rep.Observations = append(rep.Observations, ResponseDiffObservation{
				Label:      v.Label,
				DurationMs: dms,
				Verdict:    "TARGET_UNREACHABLE",
				Reason:     sErr.Error(),
			})
			continue
		}

		varKeys, _, _ := extractJSONStructure(b)
		sim := jaccardSimilarity(baseKeys, varKeys)
		deltaBytes := len(b) - int(math.Round(meanLen))
		deltaLat := float64(dms) - meanLat

		// Filter diagnostic leaks to ONLY new leaks not already in baseline.
		newLeaks := make([]string, 0)
		for _, leak := range detectDiagnosticLeaks(b) {
			if !baselineLeaks[leak] {
				newLeaks = append(newLeaks, leak)
			}
		}

		obs := ResponseDiffObservation{
			Label:                v.Label,
			HTTPStatus:           st,
			BodyBytes:            len(b),
			BodyDeltaBytes:       deltaBytes,
			DurationMs:           dms,
			LatencyDeltaMs:       deltaLat,
			StructuralSimilarity: sim,
			DiagnosticLeaks:      newLeaks,
			BodySHA256:           sha256Hex(b),
		}

		pocSpec := HTTPPoCSpec{
			Method:      method,
			Scheme:      scheme,
			TargetHost:  opts.TargetHost,
			TargetPort:  opts.TargetPort,
			Path:        reqPath,
			Headers:     reqHdrs,
			Body:        reqBody,
			ContentType: ct,
		}

		switch {
		case st == http.StatusNotFound:
			obs.Verdict = "ENDPOINT_NOT_FOUND_404"
			obs.Reason = "variant returned HTTP 404 (fail-closed)"
			rep.FailClosedCount++
		case st == http.StatusTooManyRequests:
			obs.Verdict = "RATE_LIMITED_429"
			obs.Reason = "variant rate-limited with HTTP 429 (fail-closed)"
			rep.FailClosedCount++
		case len(newLeaks) > 0:
			obs.Verdict = "DIAGNOSTIC_ERROR_LEAK_CONFIRMED"
			obs.CWE = "CWE-209"
			obs.CVSSv4Vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
			obs.CVSSv4Score = 5.3
			obs.Remediation = "Catch internal database/ORM/runtime exceptions in a global error handler and return a sanitized generic error envelope with a correlation ID instead of raw stack traces."
			obs.CurlPoC = BuildRedactedCurlPoC(pocSpec)
			obs.Reason = fmt.Sprintf("response exposed internal diagnostic signatures (%s) on benign boundary input %q", strings.Join(newLeaks, ", "), v.Label)
			rep.FindingsCount++
		case st >= 500 && st <= 599:
			obs.Verdict = "UNHANDLED_SERVER_ERROR_5XX"
			obs.CWE = "CWE-755"
			obs.CVSSv4Vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N"
			obs.CVSSv4Score = 5.3
			obs.Remediation = "Validate input types, bounds, and formats at the API boundary so malformed values return deterministic HTTP 400/422 responses instead of HTTP 5xx."
			obs.CurlPoC = BuildRedactedCurlPoC(pocSpec)
			obs.Reason = fmt.Sprintf("benign boundary input %q triggered unhandled HTTP %d server error", v.Label, st)
			rep.FindingsCount++
		case st == http.StatusBadRequest || st == http.StatusUnprocessableEntity:
			obs.Verdict = "INPUT_VALIDATION_ENFORCED_4XX"
			obs.Reason = fmt.Sprintf("input cleanly rejected by schema validation with HTTP %d", st)
		default:
			obs.Verdict = "BASELINE_CONSISTENT"
			obs.Reason = fmt.Sprintf("HTTP %d handled gracefully without diagnostic leakage (JSON similarity=%.2f)", st, sim)
		}

		rep.Observations = append(rep.Observations, obs)
	}

	rep.DegradationReport = degGuard.Report()
	rep.DurationMs = time.Since(start).Milliseconds()
	switch {
	case degGuard.Tripped():
		rep.OverallVerdict = "OPERATIONAL_DEGRADATION_DETECTED"
	case rep.FindingsCount > 0:
		rep.OverallVerdict = "ERROR_HYGIENE_GAPS_DETECTED"
	case rep.FailClosedCount == len(rep.Observations):
		rep.OverallVerdict = "FAIL_CLOSED_INCONCLUSIVE"
	default:
		rep.OverallVerdict = "ERROR_HYGIENE_VERIFIED"
	}

	payload, _ := json.Marshal(rep.Observations)
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("%s:%d:%s:%d:", rep.TargetHost, rep.TargetPort, rep.OverallVerdict, rep.FindingsCount)), payload...))
	rep.ReportSHA256 = hex.EncodeToString(sum[:])
	return rep, nil
}

func buildFailClosedDiffReport(opts ResponseDiffOptions, method, loc, verdict string, guard *DegradationGuard, start time.Time) *ResponseDiffReport {
	return &ResponseDiffReport{
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		TargetHost:        opts.TargetHost,
		TargetPort:        opts.TargetPort,
		UseTLS:            opts.UseTLS,
		Method:            method,
		Path:              opts.Path,
		ParamLocation:     loc,
		ParamName:         opts.ParamName,
		OverallVerdict:    verdict,
		FailClosedCount:   1,
		DegradationReport: guard.Report(),
		DurationMs:        time.Since(start).Milliseconds(),
	}
}

func buildDiffRequest(basePath, loc, paramName, value, baseBody, contentType string) (string, map[string]string, string, error) {
	hdrs := make(map[string]string)
	if contentType != "" {
		hdrs["Content-Type"] = contentType
	}
	switch loc {
	case "query":
		u, err := url.Parse("http://localhost" + basePath)
		if err != nil {
			return "", nil, "", err
		}
		q := u.Query()
		q.Set(paramName, value)
		u.RawQuery = q.Encode()
		return u.RequestURI(), hdrs, baseBody, nil
	case "header":
		if HasCRLFOrCtrl(value) {
			return "", nil, "", fmt.Errorf("header variant value contains unsafe control characters")
		}
		hdrs[paramName] = value
		return basePath, hdrs, baseBody, nil
	case "json_body":
		m := make(map[string]any)
		if strings.TrimSpace(baseBody) != "" {
			if err := json.Unmarshal([]byte(baseBody), &m); err != nil {
				return "", nil, "", fmt.Errorf("base_body must be a JSON object when param_location=json_body: %w", err)
			}
		}
		m[paramName] = value
		b, err := json.Marshal(m)
		if err != nil {
			return "", nil, "", err
		}
		hdrs["Content-Type"] = "application/json"
		return basePath, hdrs, string(b), nil
	default:
		return "", nil, "", fmt.Errorf("unsupported param_location %q", loc)
	}
}

func detectDiagnosticLeaks(body []byte) []string {
	low := strings.ToLower(string(body))
	found := make([]string, 0)
	seen := make(map[string]bool)
	for _, sig := range diagnosticLeakSignatures {
		if !seen[sig.Category] && strings.Contains(low, sig.Marker) {
			seen[sig.Category] = true
			found = append(found, sig.Category)
		}
	}
	return found
}

func meanStd(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	var sq float64
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(vals)))
}
