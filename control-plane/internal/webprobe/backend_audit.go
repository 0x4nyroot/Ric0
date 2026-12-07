package webprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// BackendAuditOptions configures the unified, non-exploit web backend security validation suite.
type BackendAuditOptions struct {
	TargetHost                   string                                                            `json:"target_host"`
	TargetPort                   int                                                               `json:"target_port"`
	UseTLS                       bool                                                              `json:"use_tls"`
	StrictTLS                    bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM                    string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2                  *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec                   int                                                               `json:"timeout_seconds,omitempty"`
	Endpoints                    []DiscoveredEndpoint                                              `json:"endpoints"`
	Fingerprints                 []TechFingerprint                                                 `json:"fingerprints,omitempty"`
	Profiles                     []AuthProfile                                                     `json:"profiles,omitempty"`
	PrimaryProfile               string                                                            `json:"primary_profile,omitempty"`
	MaxEndpoints                 int                                                               `json:"max_endpoints,omitempty"`
	EnableResponseDiff           *bool                                                             `json:"enable_response_diff,omitempty"`
	EnableContentTypeEnforcement *bool                                                             `json:"enable_content_type_enforcement,omitempty"`
	EnableMethodHygiene          *bool                                                             `json:"enable_method_hygiene,omitempty"`
	EnableMassAssignmentCanary   *bool                                                             `json:"enable_mass_assignment_canary,omitempty"`
	EnablePaginationBounds       *bool                                                             `json:"enable_pagination_bounds,omitempty"`
	Degradation                  *DegradationPolicy                                                `json:"degradation,omitempty"`
	DialContext                  func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// BackendCheckFinding records one structured backend security validation finding.
type BackendCheckFinding struct {
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method"`
	CheckType  string `json:"check_type"`
	HTTPStatus int    `json:"http_status"`
	Verdict    string `json:"verdict"`
	Severity   string `json:"severity"`
	CWE        string `json:"cwe,omitempty"`
	OWASPRef   string `json:"owasp_ref,omitempty"`
	Reason     string `json:"reason"`
}

// BackendAuditReport aggregates all non-exploit backend security validation checks.
type BackendAuditReport struct {
	TargetBaseURL       string                `json:"target_base_url"`
	EndpointsAudited    int                   `json:"endpoints_audited"`
	ChecksExecuted      int                   `json:"checks_executed"`
	FindingsCount       int                   `json:"findings_count"`
	Findings            []BackendCheckFinding `json:"findings"`
	ResponseDiffReports []ResponseDiffReport  `json:"response_diff_reports,omitempty"`
	Degradation         *DegradationReport    `json:"degradation,omitempty"`
	OverallVerdict      string                `json:"overall_verdict"`
	DurationMs          int64                 `json:"duration_ms"`
}

// ExecuteBackendAudit runs a context-aware, non-exploit web backend security validation suite
// covering Content-Type enforcement, HTTP method hygiene, mass-assignment canary checks,
// pagination/resource-limit boundaries, and CWE-209 differential error hygiene.
func ExecuteBackendAudit(ctx context.Context, opts BackendAuditOptions) (*BackendAuditReport, error) {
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
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	if len(opts.Endpoints) == 0 {
		return nil, fmt.Errorf("at least one DiscoveredEndpoint is required")
	}

	var mgr *AuthProfileManager
	if len(opts.Profiles) > 0 {
		mgr, err = NewAuthProfileManager(opts.Profiles)
		if err != nil {
			return nil, err
		}
		defer mgr.Zeroize()
		if opts.PrimaryProfile != "" {
			if _, ok := mgr.Get(opts.PrimaryProfile); !ok {
				return nil, fmt.Errorf("primary_profile %q not found", opts.PrimaryProfile)
			}
		}
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 {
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
	guard := NewDegradationGuard(opts.Degradation)

	maxEp := opts.MaxEndpoints
	if maxEp <= 0 {
		maxEp = 20
	}
	endpoints := opts.Endpoints
	if len(endpoints) > maxEp {
		endpoints = endpoints[:maxEp]
	}

	doDiff := boolOrDefault(opts.EnableResponseDiff, true)
	doCT := boolOrDefault(opts.EnableContentTypeEnforcement, true)
	doMethods := boolOrDefault(opts.EnableMethodHygiene, true)
	doMassAssign := boolOrDefault(opts.EnableMassAssignmentCanary, true)
	doPagination := boolOrDefault(opts.EnablePaginationBounds, true)

	report := &BackendAuditReport{
		TargetBaseURL: baseURL,
		Findings:      make([]BackendCheckFinding, 0),
	}

	sendReq := func(method, path, contentType, body string, extraHeaders map[string]string) (int, http.Header, []byte, error) {
		if guard.Tripped() {
			return 0, nil, nil, fmt.Errorf("degradation guard tripped")
		}
		var r io.Reader
		if body != "" {
			r = bytes.NewBufferString(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, baseURL+path, r)
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("User-Agent", "Ric0-BackendAudit/1.0")
		req.Header.Set("Accept", "application/json, */*")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		if mgr != nil && opts.PrimaryProfile != "" {
			if err := mgr.ApplyToRequest(ctx, opts.PrimaryProfile, req, client, baseURL); err != nil {
				return 0, nil, nil, err
			}
		}

		t0 := time.Now()
		resp, err := client.Do(req)
		latMs := time.Since(t0).Milliseconds()
		report.ChecksExecuted++
		if err != nil {
			guard.Observe(0, latMs, err)
			return 0, nil, nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, MaxDiffBodySize))
		guard.Observe(resp.StatusCode, latMs, nil)
		return resp.StatusCode, resp.Header, respBody, nil
	}

	for _, ep := range endpoints {
		if ctx.Err() != nil || guard.Tripped() {
			break
		}
		p := strings.TrimSpace(ep.Path)
		if p == "" || HasHTTPControlOrSpace(p) {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		report.EndpointsAudited++

		// 1. Content-Type Enforcement Check on JSON write endpoints (CWE-352 / CWE-436).
		if doCT && (methodInSlice(ep.Methods, http.MethodPost) || methodInSlice(ep.Methods, http.MethodPut) || methodInSlice(ep.Methods, http.MethodPatch)) {
			method := http.MethodPost
			if !methodInSlice(ep.Methods, http.MethodPost) {
				method = ep.Methods[0]
			}
			body := ep.BodyTemplate
			if body == "" {
				body = `{"rico_ct_check":"canary"}`
			}
			st, _, _, err := sendReq(method, p, "text/plain", body, nil)
			if err == nil && st >= 200 && st < 300 {
				report.Findings = append(report.Findings, BackendCheckFinding{
					Endpoint:   p,
					Method:     method,
					CheckType:  "content_type_enforcement",
					HTTPStatus: st,
					Verdict:    "CONTENT_TYPE_NOT_ENFORCED",
					Severity:   "MEDIUM",
					CWE:        "CWE-352",
					OWASPRef:   "ASVS-v4.0-V13.2.2",
					Reason:     fmt.Sprintf("%s %s accepted text/plain Content-Type with HTTP %d instead of rejecting with 415", method, p, st),
				})
				report.FindingsCount++
			}
		}

		// 2. HTTP Method Hygiene: check TRACE method & X-HTTP-Method-Override handling.
		if doMethods && !guard.Tripped() {
			st, _, _, err := sendReq(http.MethodTrace, p, "", "", nil)
			if err == nil && st >= 200 && st < 300 {
				report.Findings = append(report.Findings, BackendCheckFinding{
					Endpoint:   p,
					Method:     http.MethodTrace,
					CheckType:  "method_hygiene",
					HTTPStatus: st,
					Verdict:    "HTTP_TRACE_ENABLED",
					Severity:   "LOW",
					CWE:        "CWE-693",
					OWASPRef:   "ASVS-v4.0-V14.5.1",
					Reason:     fmt.Sprintf("TRACE %s returned HTTP %d", p, st),
				})
				report.FindingsCount++
			}
		}

		// 3. Mass Assignment Benign Canary on JSON write endpoints (CWE-915).
		if doMassAssign && !guard.Tripped() && methodInSlice(ep.Methods, http.MethodPost) {
			canaryKey := "__rico_readonly_canary"
			canaryPayload := map[string]any{canaryKey: "rico_audit_probe"}
			if ep.BodyTemplate != "" {
				var parsed map[string]any
				if json.Unmarshal([]byte(ep.BodyTemplate), &parsed) == nil && parsed != nil {
					parsed[canaryKey] = "rico_audit_probe"
					canaryPayload = parsed
				}
			}
			rawBody, _ := json.Marshal(canaryPayload)
			st, _, respBody, err := sendReq(http.MethodPost, p, "application/json", string(rawBody), nil)
			if err == nil && st >= 200 && st < 300 && strings.Contains(string(respBody), canaryKey) {
				report.Findings = append(report.Findings, BackendCheckFinding{
					Endpoint:   p,
					Method:     http.MethodPost,
					CheckType:  "mass_assignment_canary",
					HTTPStatus: st,
					Verdict:    "UNFILTERED_EXTRA_FIELD_ECHOED",
					Severity:   "MEDIUM",
					CWE:        "CWE-915",
					OWASPRef:   "OWASP-API3:2023-BOPLA",
					Reason:     fmt.Sprintf("POST %s accepted and echoed unschemaed canary field %q (HTTP %d)", p, canaryKey, st),
				})
				report.FindingsCount++
			}
		}

		// 4. Pagination / Resource-Limit Boundary Check (CWE-770) on GET collection endpoints.
		if doPagination && !guard.Tripped() && methodInSlice(ep.Methods, http.MethodGet) {
			for _, qp := range ep.QueryParams {
				lqp := strings.ToLower(qp)
				if lqp == "limit" || lqp == "page_size" || lqp == "per_page" || lqp == "size" {
					sep := "?"
					if strings.Contains(p, "?") {
						sep = "&"
					}
					probePath := p + sep + qp + "=999999"
					st, _, respBody, err := sendReq(http.MethodGet, probePath, "", "", nil)
					if err == nil && st >= 200 && st < 300 {
						// Check if server echoed/honored an unclamped huge limit in JSON metadata.
						if strings.Contains(string(respBody), "999999") {
							report.Findings = append(report.Findings, BackendCheckFinding{
								Endpoint:   probePath,
								Method:     http.MethodGet,
								CheckType:  "pagination_bounds",
								HTTPStatus: st,
								Verdict:    "PAGINATION_LIMIT_UNCLAMPED",
								Severity:   "LOW",
								CWE:        "CWE-770",
								OWASPRef:   "OWASP-API4:2023-URC",
								Reason:     fmt.Sprintf("GET %s honored unclamped %s=999999 without capping or rejecting", p, qp),
							})
							report.FindingsCount++
						}
					}
					break
				}
			}
		}

		// 5. Differential Boundary QA & CWE-209 Error-Hygiene Audit on first query param or body field.
		if doDiff && !guard.Tripped() && (len(ep.QueryParams) > 0 || len(ep.BodyFields) > 0) {
			paramLoc := "query"
			paramName := ""
			method := http.MethodGet
			if len(ep.QueryParams) > 0 {
				paramName = ep.QueryParams[0]
			} else {
				paramLoc = "json_body"
				paramName = ep.BodyFields[0]
				if methodInSlice(ep.Methods, http.MethodPost) {
					method = http.MethodPost
				}
			}
			diffRep, dErr := ExecuteResponseDiffAudit(ctx, ResponseDiffOptions{
				TargetHost:        normHost,
				TargetPort:        port,
				UseTLS:            opts.UseTLS,
				StrictTLS:         opts.StrictTLS,
				CACertPEM:         opts.CACertPEM,
				EnableHTTP2:       opts.EnableHTTP2,
				TimeoutSec:        timeout,
				Method:            method,
				Path:              p,
				ContentType:       ep.ContentType,
				BaseBody:          ep.BodyTemplate,
				ParamLocation:     paramLoc,
				ParamName:         paramName,
				Profiles:          opts.Profiles,
				ProfileName:       opts.PrimaryProfile,
				Variants:          DefaultBoundaryQAVariants(),
				DegradationPolicy: opts.Degradation,
				DialContext:       opts.DialContext,
			})
			if dErr == nil && diffRep != nil {
				report.ResponseDiffReports = append(report.ResponseDiffReports, *diffRep)
				if diffRep.FindingsCount > 0 {
					report.Findings = append(report.Findings, BackendCheckFinding{
						Endpoint:  p,
						Method:    method,
						CheckType: "response_diff_cwe209",
						Verdict:   diffRep.OverallVerdict,
						Severity:  "MEDIUM",
						CWE:       "CWE-209",
						OWASPRef:  "ASVS-v4.0-V7.4.1",
						Reason:    fmt.Sprintf("differential boundary QA detected %d error-hygiene anomalies on %s (%s)", diffRep.FindingsCount, p, paramName),
					})
					report.FindingsCount += diffRep.FindingsCount
				}
			}
		}
	}

	deg := guard.Report()
	report.Degradation = deg
	switch {
	case deg != nil && deg.Triggered:
		report.OverallVerdict = "OPERATIONAL_DEGRADATION_ABORTED"
	case report.FindingsCount > 0:
		report.OverallVerdict = "BACKEND_HYGIENE_FINDINGS_DETECTED"
	default:
		report.OverallVerdict = "BACKEND_HYGIENE_VERIFIED"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func boolOrDefault(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}
