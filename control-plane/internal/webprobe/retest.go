package webprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// RetestCase defines a single previously confirmed finding to re-verify after remediation.
type RetestCase struct {
	FindingID               string            `json:"finding_id"`
	SourceModule            string            `json:"source_module,omitempty"`
	OriginalVerdict         string            `json:"original_verdict"`
	OriginalSeverity        string            `json:"original_severity,omitempty"`
	OWASPRef                string            `json:"owasp_ref,omitempty"`
	Method                  string            `json:"method,omitempty"`
	Path                    string            `json:"path"`
	Headers                 map[string]string `json:"headers,omitempty"`
	Body                    string            `json:"body,omitempty"`
	ContentType             string            `json:"content_type,omitempty"`
	ProfileName             string            `json:"profile_name,omitempty"`
	ExpectedBlockedStatuses []int             `json:"expected_blocked_statuses,omitempty"` // default: [401, 403]
	ForbiddenCanaries       []string          `json:"forbidden_canaries,omitempty"`        // presence in 2xx body => STILL_VULNERABLE
	RequireHeader           string            `json:"require_header,omitempty"`            // posture fix check (e.g. Content-Security-Policy)
}

// RetestOptions configures targeted fix-verification re-testing of previously confirmed findings.
type RetestOptions struct {
	BaselineRunID     string                                                            `json:"baseline_run_id,omitempty"`
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2       *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	Cases             []RetestCase                                                      `json:"cases"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// RetestOutcome records the deterministic fix-verification verdict for a single finding.
type RetestOutcome struct {
	FindingID        string  `json:"finding_id"`
	Method           string  `json:"method"`
	Path             string  `json:"path"`
	OriginalVerdict  string  `json:"original_verdict"`
	RetestHTTPStatus int     `json:"retest_http_status"`
	RetestStatus     string  `json:"retest_status"` // FIXED, STILL_VULNERABLE, INCONCLUSIVE_*
	Reason           string  `json:"reason"`
	BodySHA256       string  `json:"body_sha256,omitempty"`
	DurationMs       int64   `json:"duration_ms"`
	CWE              string  `json:"cwe,omitempty"`
	CVSSv4Vector     string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score      float64 `json:"cvss_v4_score,omitempty"`
	Remediation      string  `json:"remediation,omitempty"`
	CurlPoC          string  `json:"curl_poc,omitempty"`
}

// RetestDeltaReport aggregates fix-verification outcomes with exact GEMINI.md mathematical accounting.
type RetestDeltaReport struct {
	GeneratedAt          string             `json:"generated_at"`
	BaselineRunID        string             `json:"baseline_run_id,omitempty"`
	TargetHost           string             `json:"target_host"`
	TargetPort           int                `json:"target_port"`
	UseTLS               bool               `json:"use_tls"`
	TotalCases           int                `json:"total_cases"`
	EvaluatedCases       int                `json:"evaluated_cases"`
	FixedCount           int                `json:"fixed_count"`
	StillVulnerableCount int                `json:"still_vulnerable_count"`
	InconclusiveCount    int                `json:"inconclusive_count"`
	FixRate              float64            `json:"fix_rate"`
	OverallVerdict       string             `json:"overall_verdict"`
	Outcomes             []RetestOutcome    `json:"outcomes"`
	DegradationReport    *DegradationReport `json:"degradation_report,omitempty"`
	DurationMs           int64              `json:"duration_ms"`
	ReportSHA256         string             `json:"report_sha256"`
}

// ExecuteRetest re-runs only previously confirmed findings against the target to verify remediation.
// Strictly enforces GEMINI.md Section 7.3 fail-closed 404/429 handling so missing routes or rate limits
// are NEVER miscounted as FIXED.
func ExecuteRetest(ctx context.Context, opts RetestOptions) (*RetestDeltaReport, error) {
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
	if len(opts.Cases) == 0 {
		return nil, fmt.Errorf("at least one retest case is required")
	}
	if len(opts.Cases) > MaxAuthzDiffTargets {
		return nil, fmt.Errorf("retest cases %d exceed maximum %d", len(opts.Cases), MaxAuthzDiffTargets)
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

	rep := &RetestDeltaReport{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		BaselineRunID: strings.TrimSpace(opts.BaselineRunID),
		TargetHost:    opts.TargetHost,
		TargetPort:    opts.TargetPort,
		UseTLS:        opts.UseTLS,
		TotalCases:    len(opts.Cases),
		Outcomes:      make([]RetestOutcome, 0, len(opts.Cases)),
	}

	for idx, tc := range opts.Cases {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if degGuard.Tripped() {
			rep.InconclusiveCount++
			rep.Outcomes = append(rep.Outcomes, RetestOutcome{
				FindingID:       retestFindingID(tc, idx),
				Method:          normalizeRetestMethod(tc.Method),
				Path:            tc.Path,
				OriginalVerdict: tc.OriginalVerdict,
				RetestStatus:    "INCONCLUSIVE_DEGRADED",
				Reason:          "halted by operational degradation kill-switch before executing case",
			})
			continue
		}

		fid := retestFindingID(tc, idx)
		method := normalizeRetestMethod(tc.Method)
		reqPath := strings.TrimSpace(tc.Path)
		if reqPath == "" || !strings.HasPrefix(reqPath, "/") || HasHTTPControlOrSpace(reqPath) {
			rep.InconclusiveCount++
			rep.Outcomes = append(rep.Outcomes, RetestOutcome{
				FindingID:       fid,
				Method:          method,
				Path:            tc.Path,
				OriginalVerdict: tc.OriginalVerdict,
				RetestStatus:    "INCONCLUSIVE_INVALID_PATH",
				Reason:          fmt.Sprintf("invalid target path %q", tc.Path),
			})
			continue
		}

		for hk, hv := range tc.Headers {
			if HasHTTPControlOrSpace(hk) || HasCRLFOrCtrl(hv) {
				return nil, fmt.Errorf("retest case %q contains unsafe header %q", fid, hk)
			}
		}

		t0 := time.Now()
		var resp *http.Response
		var reqErr error
		if mgr != nil && strings.TrimSpace(tc.ProfileName) != "" {
			resp, _, reqErr = mgr.DoWithProfile(ctx, strings.TrimSpace(tc.ProfileName), client, baseURL, method, reqPath, tc.Headers, tc.Body, false)
		} else {
			var bodyReader io.Reader
			if tc.Body != "" {
				bodyReader = strings.NewReader(tc.Body)
			}
			req, bErr := http.NewRequestWithContext(ctx, method, baseURL+reqPath, bodyReader)
			if bErr != nil {
				reqErr = bErr
			} else {
				req.Header.Set("User-Agent", "Ric0-Retest-Verifier/1.0")
				if tc.Body != "" && tc.ContentType != "" {
					req.Header.Set("Content-Type", tc.ContentType)
				}
				for hk, hv := range tc.Headers {
					req.Header.Set(hk, hv)
				}
				resp, reqErr = client.Do(req)
			}
		}
		durMs := time.Since(t0).Milliseconds()

		cls := ClassifyFinding(tc.OriginalVerdict, tc.OWASPRef, fid, tc.OriginalSeverity)
		pocSpec := HTTPPoCSpec{
			Method:      method,
			Scheme:      scheme,
			TargetHost:  opts.TargetHost,
			TargetPort:  opts.TargetPort,
			Path:        reqPath,
			Headers:     tc.Headers,
			Body:        tc.Body,
			ContentType: tc.ContentType,
		}

		if reqErr != nil {
			degGuard.Observe(0, durMs, reqErr)
			rep.InconclusiveCount++
			rep.Outcomes = append(rep.Outcomes, RetestOutcome{
				FindingID:       fid,
				Method:          method,
				Path:            reqPath,
				OriginalVerdict: tc.OriginalVerdict,
				RetestStatus:    "INCONCLUSIVE_TARGET_UNREACHABLE",
				Reason:          reqErr.Error(),
				DurationMs:      durMs,
				CWE:             cls.CWE,
				CVSSv4Vector:    cls.CVSSv4Vector,
				CVSSv4Score:     cls.CVSSv4Score,
				Remediation:     cls.Remediation,
				CurlPoC:         BuildRedactedCurlPoC(pocSpec),
			})
			continue
		}

		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		_ = resp.Body.Close()
		degGuard.Observe(resp.StatusCode, durMs, nil)

		status, reason := classifyRetestResponse(tc, resp.StatusCode, resp.Header, bodyBytes)
		switch status {
		case "FIXED":
			rep.FixedCount++
			rep.EvaluatedCases++
		case "STILL_VULNERABLE":
			rep.StillVulnerableCount++
			rep.EvaluatedCases++
		default:
			rep.InconclusiveCount++
		}

		rep.Outcomes = append(rep.Outcomes, RetestOutcome{
			FindingID:        fid,
			Method:           method,
			Path:             reqPath,
			OriginalVerdict:  tc.OriginalVerdict,
			RetestHTTPStatus: resp.StatusCode,
			RetestStatus:     status,
			Reason:           reason,
			BodySHA256:       sha256Hex(bodyBytes),
			DurationMs:       durMs,
			CWE:              cls.CWE,
			CVSSv4Vector:     cls.CVSSv4Vector,
			CVSSv4Score:      cls.CVSSv4Score,
			Remediation:      cls.Remediation,
			CurlPoC:          BuildRedactedCurlPoC(pocSpec),
		})
	}

	// Exact mathematical fix rate over conclusive evaluated cases (GEMINI.md Section 2).
	if rep.EvaluatedCases > 0 {
		rep.FixRate = float64(rep.FixedCount) / float64(rep.EvaluatedCases)
	}
	rep.DegradationReport = degGuard.Report()
	rep.DurationMs = time.Since(start).Milliseconds()

	switch {
	case degGuard.Tripped():
		rep.OverallVerdict = "OPERATIONAL_DEGRADATION_DETECTED"
	case rep.EvaluatedCases == 0:
		rep.OverallVerdict = "INCONCLUSIVE_MANUAL_REVIEW"
	case rep.StillVulnerableCount == 0 && rep.FixedCount > 0 && rep.InconclusiveCount == 0:
		rep.OverallVerdict = "ALL_FINDINGS_FIXED"
	case rep.StillVulnerableCount == 0 && rep.FixedCount > 0:
		rep.OverallVerdict = "PARTIALLY_VERIFIED_FIXED"
	case rep.FixedCount > 0 && rep.StillVulnerableCount > 0:
		rep.OverallVerdict = "PARTIALLY_FIXED"
	default:
		rep.OverallVerdict = "STILL_VULNERABLE"
	}

	payloadBytes, _ := json.Marshal(rep.Outcomes)
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("%s:%d:%s:%d:%d:%d:", rep.TargetHost, rep.TargetPort, rep.OverallVerdict, rep.FixedCount, rep.StillVulnerableCount, rep.InconclusiveCount)), payloadBytes...))
	rep.ReportSHA256 = hex.EncodeToString(sum[:])
	return rep, nil
}

func classifyRetestResponse(tc RetestCase, statusCode int, hdr http.Header, body []byte) (string, string) {
	// Fail-closed 404 / 429 guard per GEMINI.md Section 7.3 BEFORE any FIXED/VULNERABLE judgment.
	if statusCode == http.StatusNotFound {
		return "INCONCLUSIVE_ENDPOINT_NOT_FOUND_404", "endpoint returned HTTP 404 during retest (cannot claim fixed on missing route)"
	}
	if statusCode == http.StatusTooManyRequests {
		return "INCONCLUSIVE_RATE_LIMITED_429", "request was rate-limited with HTTP 429 during retest"
	}
	if statusCode >= 500 && statusCode <= 599 {
		return "INCONCLUSIVE_SERVER_ERROR_5XX", fmt.Sprintf("target returned HTTP %d server error during retest", statusCode)
	}

	// Mode 1: Defensive security header presence verification (posture fixes).
	if reqHdr := strings.TrimSpace(tc.RequireHeader); reqHdr != "" {
		if strings.TrimSpace(hdr.Get(reqHdr)) != "" {
			return "FIXED", fmt.Sprintf("required defensive header %q is now present (HTTP %d)", reqHdr, statusCode)
		}
		return "STILL_VULNERABLE", fmt.Sprintf("required defensive header %q is still missing (HTTP %d)", reqHdr, statusCode)
	}

	// Mode 2: Forbidden canary leak check on 2xx responses.
	if statusCode >= 200 && statusCode < 300 {
		bodyStr := string(body)
		for _, canary := range tc.ForbiddenCanaries {
			if canary != "" && strings.Contains(bodyStr, canary) {
				return "STILL_VULNERABLE", fmt.Sprintf("HTTP %d response still leaks forbidden canary marker", statusCode)
			}
		}
		if len(tc.ForbiddenCanaries) > 0 && len(tc.ExpectedBlockedStatuses) == 0 {
			return "FIXED", fmt.Sprintf("HTTP %d response no longer contains leaked canary markers", statusCode)
		}
		return "STILL_VULNERABLE", fmt.Sprintf("unauthorized/mutated request still succeeded with HTTP %d", statusCode)
	}

	// Mode 3: Defensive rejection check (default 401/403, or caller-specified blocked statuses).
	expected := tc.ExpectedBlockedStatuses
	if len(expected) == 0 {
		expected = []int{http.StatusUnauthorized, http.StatusForbidden}
	}
	for _, want := range expected {
		if statusCode == want {
			return "FIXED", fmt.Sprintf("defensive control now blocks request with HTTP %d", statusCode)
		}
	}
	if statusCode == http.StatusUnprocessableEntity {
		return "FIXED", "input/ID format rejected defensively with HTTP 422"
	}
	return "INCONCLUSIVE_UNEXPECTED_STATUS", fmt.Sprintf("retest returned unexpected HTTP %d (expected defensive block %v)", statusCode, expected)
}

func retestFindingID(tc RetestCase, idx int) string {
	if s := strings.TrimSpace(tc.FindingID); s != "" {
		return s
	}
	return fmt.Sprintf("finding_%03d", idx+1)
}

func normalizeRetestMethod(m string) string {
	m = strings.ToUpper(strings.TrimSpace(m))
	if m == "" {
		return http.MethodGet
	}
	return m
}

// BuildRetestOptionsFromAutonomousReport converts an AutonomousScanReport into targeted fix-verification RetestOptions.
func BuildRetestOptionsFromAutonomousReport(rep *AutonomousScanReport) (RetestOptions, error) {
	if rep == nil || len(rep.Findings) == 0 {
		return RetestOptions{}, fmt.Errorf("autonomous scan report contains no findings to retest")
	}
	cases := make([]RetestCase, 0, len(rep.Findings))
	for idx, f := range rep.Findings {
		id := strings.TrimSpace(f.ID)
		if id == "" {
			id = fmt.Sprintf("auto-%03d", idx+1)
		}
		tc := RetestCase{
			FindingID:        id,
			SourceModule:     f.Source,
			OriginalVerdict:  f.Verdict,
			OriginalSeverity: f.Severity,
			Method:           normalizeRetestMethod(f.Method),
			Path:             f.URL,
		}
		if f.ExtractedData != "" {
			tc.ForbiddenCanaries = []string{f.ExtractedData}
		}
		if tc.OriginalVerdict == "" {
			tc.OriginalVerdict = f.Title
		}
		cases = append(cases, tc)
	}
	return RetestOptions{
		BaselineRunID: rep.ScanID,
		TargetHost:    rep.TargetHost,
		TargetPort:    rep.TargetPort,
		UseTLS:        rep.UseTLS,
		Cases:         cases,
	}, nil
}
