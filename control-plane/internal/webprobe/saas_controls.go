package webprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// QuotaIdempotencyOptions configures a concurrent idempotency / quota lock validation against a real SaaS endpoint.
type QuotaIdempotencyOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2       *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	Profile           AuthProfile                                                       `json:"profile"`
	Method            string                                                            `json:"method,omitempty"`
	Path              string                                                            `json:"path"`
	ContentType       string                                                            `json:"content_type,omitempty"`
	Body              string                                                            `json:"body,omitempty"`
	IdempotencyHeader string                                                            `json:"idempotency_header,omitempty"`
	IdempotencyKey    string                                                            `json:"idempotency_key,omitempty"`
	Concurrency       int                                                               `json:"concurrency,omitempty"`
	MaxAllowed2xx     int                                                               `json:"max_allowed_2xx,omitempty"`
	CleanupMethod     string                                                            `json:"cleanup_method,omitempty"`
	CleanupPath       string                                                            `json:"cleanup_path,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// QuotaIdempotencyReport summarizes concurrent idempotency and quota lock enforcement.
type QuotaIdempotencyReport struct {
	TargetHost        string             `json:"target_host"`
	TargetPort        int                `json:"target_port"`
	Path              string             `json:"path"`
	Concurrency       int                `json:"concurrency"`
	MaxAllowed2xx     int                `json:"max_allowed_2xx"`
	StatusHistogram   map[int]int        `json:"status_histogram"`
	Count2xx          int                `json:"count_2xx"`
	Count409Or429     int                `json:"count_409_or_429"`
	Count401Or403     int                `json:"count_401_or_403"`
	DistinctBodies    int                `json:"distinct_2xx_bodies"`
	CleanupVerified   bool               `json:"cleanup_verified"`
	Verdict           string             `json:"verdict"`
	OWASPRef          string             `json:"owasp_ref"`
	Reason            string             `json:"reason"`
	MinLatencyMs      int64              `json:"min_latency_ms"`
	MaxLatencyMs      int64              `json:"max_latency_ms"`
	LatencySpreadMs   int64              `json:"latency_spread_ms"`
	CurlPoC           string             `json:"curl_poc,omitempty"`
	DegradationReport *DegradationReport `json:"degradation_report,omitempty"`
	DurationMs        int64              `json:"duration_ms"`
}

// ExecuteQuotaIdempotencyAudit sends a synchronized concurrent burst using a real authenticated profile
// to verify idempotency key serialization and quota/seat lock enforcement.
func ExecuteQuotaIdempotencyAudit(ctx context.Context, opts QuotaIdempotencyOptions) (*QuotaIdempotencyReport, error) {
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
	if opts.Method == "" {
		opts.Method = http.MethodPost
	}
	opts.Method = strings.ToUpper(strings.TrimSpace(opts.Method))
	if opts.ContentType == "" {
		opts.ContentType = "application/json"
	}
	if opts.Concurrency < 2 {
		opts.Concurrency = 6
	}
	if opts.Concurrency > 16 {
		opts.Concurrency = 16
	}
	if opts.MaxAllowed2xx <= 0 {
		opts.MaxAllowed2xx = 1
	}
	if opts.IdempotencyHeader != "" && HasHTTPControlOrSpace(opts.IdempotencyHeader) {
		return nil, fmt.Errorf("invalid idempotency_header %q", opts.IdempotencyHeader)
	}
	if opts.IdempotencyKey != "" && HasCRLFOrCtrl(opts.IdempotencyKey) {
		return nil, fmt.Errorf("invalid idempotency_key")
	}

	if opts.Profile.Name == "" {
		opts.Profile.Name = "quota_caller"
	}
	mgr, err := NewAuthProfileManager([]AuthProfile{opts.Profile})
	if err != nil {
		return nil, err
	}
	defer mgr.Zeroize()

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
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

	// Pre-warm auth refresh once before synchronized burst so goroutines release together.
	if opts.Profile.RefreshSpec != nil {
		if rErr := mgr.RefreshProfile(ctx, opts.Profile.Name, client, baseURL); rErr != nil {
			return nil, rErr
		}
	}

	type burstItem struct {
		status   int
		bodyHash string
		isErr    bool
		durMs    int64
		err      error
	}
	results := make([]burstItem, opts.Concurrency)
	startCh := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			tReq := time.Now()
			var bodyReader io.Reader
			if opts.Body != "" {
				bodyReader = bytes.NewBufferString(opts.Body)
			}
			req, rErr := http.NewRequestWithContext(ctx, opts.Method, baseURL+opts.Path, bodyReader)
			if rErr != nil {
				results[idx] = burstItem{durMs: time.Since(tReq).Milliseconds(), err: rErr}
				return
			}
			req.Header.Set("User-Agent", "Ric0-WebProbe-QuotaGuard/1.0")
			req.Header.Set("Accept", "application/json, */*")
			if opts.Body != "" {
				req.Header.Set("Content-Type", opts.ContentType)
			}
			if opts.IdempotencyHeader != "" && opts.IdempotencyKey != "" {
				req.Header.Set(opts.IdempotencyHeader, opts.IdempotencyKey)
			}
			if aErr := mgr.ApplyToRequest(ctx, opts.Profile.Name, req, client, baseURL); aErr != nil {
				results[idx] = burstItem{durMs: time.Since(tReq).Milliseconds(), err: aErr}
				return
			}
			resp, dErr := client.Do(req)
			if dErr != nil {
				results[idx] = burstItem{durMs: time.Since(tReq).Milliseconds(), err: dErr}
				return
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_, _, isErrJSON := extractJSONStructure(b)
			results[idx] = burstItem{
				status:   resp.StatusCode,
				bodyHash: sha256Hex(b),
				isErr:    isErrJSON,
				durMs:    time.Since(tReq).Milliseconds(),
			}
		}(i)
	}
	close(startCh)
	wg.Wait()

	var degGuard *DegradationGuard
	if opts.DegradationPolicy != nil && opts.DegradationPolicy.Enabled {
		degGuard = NewDegradationGuard(opts.DegradationPolicy)
	}

	hist := make(map[int]int)
	distinct2xx := make(map[string]struct{})
	count2xx, count409429, count401403, count404, count422, countReach := 0, 0, 0, 0, 0, 0
	var minLat, maxLat int64 = -1, 0
	for _, r := range results {
		if degGuard != nil {
			degGuard.Observe(r.status, r.durMs, r.err)
		}
		if r.err != nil {
			continue
		}
		if minLat < 0 || r.durMs < minLat {
			minLat = r.durMs
		}
		if r.durMs > maxLat {
			maxLat = r.durMs
		}
		countReach++
		hist[r.status]++
		switch {
		case r.status >= 200 && r.status < 300 && !r.isErr:
			count2xx++
			distinct2xx[r.bodyHash] = struct{}{}
		case r.status == http.StatusConflict || r.status == http.StatusTooManyRequests:
			count409429++
		case r.status == http.StatusUnauthorized || r.status == http.StatusForbidden:
			count401403++
		case r.status == http.StatusNotFound:
			count404++
		case r.status == http.StatusUnprocessableEntity:
			count422++
		}
	}

	cleanupVerified := true
	if opts.CleanupPath != "" && strings.HasPrefix(opts.CleanupPath, "/") && !HasHTTPControlOrSpace(opts.CleanupPath) {
		cMethod := opts.CleanupMethod
		if cMethod == "" {
			cMethod = http.MethodDelete
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, _, cErr := doCRUDRequest(cleanCtx, client, mgr, baseURL, strings.ToUpper(cMethod), opts.CleanupPath, "", "", opts.Profile.Name)
		cancel()
		cleanupVerified = cErr == nil && (st == http.StatusOK || st == http.StatusNoContent || st == http.StatusAccepted || st == http.StatusNotFound)
	}

	if minLat < 0 {
		minLat = 0
	}
	pocHdrs := map[string]string{}
	if opts.IdempotencyHeader != "" && opts.IdempotencyKey != "" {
		pocHdrs[opts.IdempotencyHeader] = opts.IdempotencyKey
	}
	if opts.Profile.AuthBearer != "" {
		pocHdrs["Authorization"] = "Bearer " + opts.Profile.AuthBearer
	}
	rep := &QuotaIdempotencyReport{
		TargetHost:        opts.TargetHost,
		TargetPort:        opts.TargetPort,
		Path:              opts.Path,
		Concurrency:       opts.Concurrency,
		MaxAllowed2xx:     opts.MaxAllowed2xx,
		StatusHistogram:   hist,
		Count2xx:          count2xx,
		Count409Or429:     count409429,
		Count401Or403:     count401403,
		DistinctBodies:    len(distinct2xx),
		CleanupVerified:   cleanupVerified,
		OWASPRef:          "OWASP-API4:2023 / ASVS-v4.0-V11.1",
		MinLatencyMs:      minLat,
		MaxLatencyMs:      maxLat,
		LatencySpreadMs:   maxLat - minLat,
		CurlPoC:           BuildRedactedCurlPoC(HTTPPoCSpec{Method: opts.Method, Scheme: scheme, TargetHost: opts.TargetHost, TargetPort: opts.TargetPort, Path: opts.Path, Headers: pocHdrs, Body: opts.Body, ContentType: opts.ContentType}),
		DegradationReport: degGuard.Report(),
		DurationMs:        time.Since(start).Milliseconds(),
	}

	switch {
	case degGuard != nil && degGuard.Tripped():
		rep.Verdict = "OPERATIONAL_DEGRADATION_DETECTED"
		rep.Reason = degGuard.Report().Reason
	case countReach == 0:
		rep.Verdict = "TARGET_UNREACHABLE"
		rep.Reason = "no concurrent requests reached target"
	case count2xx == 0 && count404 == countReach:
		rep.Verdict = "ENDPOINT_NOT_FOUND_404"
		rep.Reason = "all concurrent requests returned HTTP 404"
	case count2xx == 0 && count422 == countReach:
		rep.Verdict = "INVALID_ID_FORMAT_REJECTED_422"
		rep.Reason = "all concurrent requests rejected with HTTP 422 schema validation"
	case count2xx == 0 && count401403 == countReach:
		rep.Verdict = "AUTH_REQUIRED_401"
		rep.Reason = "all concurrent requests rejected with HTTP 401/403"
	case count2xx > opts.MaxAllowed2xx && (opts.IdempotencyKey == "" || len(distinct2xx) > 1):
		// If same idempotency key returned byte-identical cached response (len(distinct2xx) == 1),
		// that is RFC-compliant idempotent replay caching rather than a double-execution bug!
		rep.Verdict = "QUOTA_OR_IDEMPOTENCY_GAP_CONFIRMED"
		rep.Reason = fmt.Sprintf("%d concurrent 2xx responses (%d distinct bodies) exceeded max_allowed_2xx=%d", count2xx, len(distinct2xx), opts.MaxAllowed2xx)
	case count2xx > opts.MaxAllowed2xx && opts.IdempotencyKey != "" && len(distinct2xx) == 1:
		rep.Verdict = "IDEMPOTENCY_REPLAY_CACHE_VERIFIED"
		rep.Reason = fmt.Sprintf("%d concurrent 2xx responses returned byte-identical cached idempotent response", count2xx)
	default:
		rep.Verdict = "CONTROL_ENFORCED"
		rep.Reason = fmt.Sprintf("concurrent burst constrained to %d 2xx (409/429=%d)", count2xx, count409429)
	}
	return rep, nil
}

// SaaSPostureOptions configures B2B SaaS security header, cookie, CORS, webhook signature, and GraphQL hygiene audits.
type SaaSPostureOptions struct {
	TargetHost            string                                                            `json:"target_host"`
	TargetPort            int                                                               `json:"target_port"`
	UseTLS                bool                                                              `json:"use_tls"`
	StrictTLS             bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM             string                                                            `json:"ca_cert_pem,omitempty"`
	TimeoutSec            int                                                               `json:"timeout_seconds,omitempty"`
	Profile               *AuthProfile                                                      `json:"profile,omitempty"`
	HealthOrAppPath       string                                                            `json:"app_path,omitempty"`
	GraphQLPath           string                                                            `json:"graphql_path,omitempty"`
	WebhookReceivePath    string                                                            `json:"webhook_receive_path,omitempty"`
	WebhookSignatureHdr   string                                                            `json:"webhook_signature_header,omitempty"`
	CORSProbeOrigin       string                                                            `json:"cors_probe_origin,omitempty"`
	DialContext           func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// PostureCheckResult records a single defensive posture check mapped to OWASP ASVS.
type PostureCheckResult struct {
	CheckID    string `json:"check_id"`
	Category   string `json:"category"`
	Path       string `json:"path"`
	HTTPStatus int    `json:"http_status"`
	Verdict    string `json:"verdict"`
	Severity   string `json:"severity"` // info, low, medium, high, critical
	OWASPRef   string `json:"owasp_ref"`
	Reason     string `json:"reason"`
}

// SaaSPostureReport aggregates header, cookie, CORS, GraphQL, and webhook posture validation checks.
type SaaSPostureReport struct {
	TargetHost     string               `json:"target_host"`
	TargetPort     int                  `json:"target_port"`
	UseTLS         bool                 `json:"use_tls"`
	Checks         []PostureCheckResult `json:"checks"`
	TotalChecks    int                  `json:"total_checks"`
	FindingsCount  int                  `json:"findings_count"`
	PassedCount    int                  `json:"passed_count"`
	OverallVerdict string               `json:"overall_verdict"`
	SHA256Digest   string               `json:"sha256_digest"`
	DurationMs     int64                `json:"duration_ms"`
}

// ExecuteSaaSPostureAudit validates HTTP security headers, cookie flags, CORS credentials reflection,
// GraphQL introspection/depth policies, and incoming webhook signature verification.
func ExecuteSaaSPostureAudit(ctx context.Context, opts SaaSPostureOptions) (*SaaSPostureReport, error) {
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
	if opts.HealthOrAppPath == "" {
		opts.HealthOrAppPath = "/"
	}
	if HasHTTPControlOrSpace(opts.HealthOrAppPath) || !strings.HasPrefix(opts.HealthOrAppPath, "/") {
		return nil, fmt.Errorf("invalid app_path %q", opts.HealthOrAppPath)
	}
	if opts.CORSProbeOrigin == "" {
		opts.CORSProbeOrigin = "https://untrusted-origin.example.invalid"
	}

	var mgr *AuthProfileManager
	profName := ""
	if opts.Profile != nil {
		p := *opts.Profile
		if p.Name == "" {
			p.Name = "posture_caller"
		}
		profName = p.Name
		mgr, err = NewAuthProfileManager([]AuthProfile{p})
		if err != nil {
			return nil, err
		}
		defer mgr.Zeroize()
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeoutSec)*time.Second,
		true,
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

	checks := make([]PostureCheckResult, 0, 8)
	addCheck := func(c PostureCheckResult) {
		checks = append(checks, c)
	}

	// 1. Security Headers, Cookie Flags & CORS Reflection check on app_path.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+opts.HealthOrAppPath, nil)
	req.Header.Set("User-Agent", "Ric0-WebProbe-SaaSPosture/1.0")
	req.Header.Set("Origin", opts.CORSProbeOrigin)
	if mgr != nil {
		_ = mgr.ApplyToRequest(ctx, profName, req, client, baseURL)
	}
	if resp, rErr := client.Do(req); rErr == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()

		// 1a. Security Headers (fail-closed on 404/429/5xx per GEMINI.md 7.3 calibration).
		if resp.StatusCode == http.StatusTooManyRequests {
			addCheck(PostureCheckResult{
				CheckID:    "saas_security_headers",
				Category:   "headers",
				Path:       opts.HealthOrAppPath,
				HTTPStatus: resp.StatusCode,
				Verdict:    "INCONCLUSIVE_RATE_LIMITED_429",
				Severity:   "info",
				OWASPRef:   "ASVS-v4.0-V14.4",
				Reason:     "rate-limited (HTTP 429) prior to header inspection; synthetic throttle response excluded",
			})
		} else if resp.StatusCode == http.StatusNotFound || resp.StatusCode >= 500 {
			addCheck(PostureCheckResult{
				CheckID:    "saas_security_headers",
				Category:   "headers",
				Path:       opts.HealthOrAppPath,
				HTTPStatus: resp.StatusCode,
				Verdict:    fmt.Sprintf("INCONCLUSIVE_HTTP_%d", resp.StatusCode),
				Severity:   "info",
				OWASPRef:   "ASVS-v4.0-V14.4",
				Reason:     fmt.Sprintf("endpoint returned HTTP %d; header posture not asserted on error page", resp.StatusCode),
			})
		} else {
			missingHdrs := make([]string, 0, 4)
			if resp.Header.Get("Content-Security-Policy") == "" {
				missingHdrs = append(missingHdrs, "Content-Security-Policy")
			}
			if strings.ToLower(resp.Header.Get("X-Content-Type-Options")) != "nosniff" {
				missingHdrs = append(missingHdrs, "X-Content-Type-Options:nosniff")
			}
			if opts.UseTLS && resp.Header.Get("Strict-Transport-Security") == "" {
				missingHdrs = append(missingHdrs, "Strict-Transport-Security")
			}
			if len(missingHdrs) > 0 {
				addCheck(PostureCheckResult{
					CheckID:    "saas_security_headers",
					Category:   "headers",
					Path:       opts.HealthOrAppPath,
					HTTPStatus: resp.StatusCode,
					Verdict:    "CONTROL_GAP_CONFIRMED",
					Severity:   "medium",
					OWASPRef:   "ASVS-v4.0-V14.4",
					Reason:     "missing recommended security headers: " + strings.Join(missingHdrs, ", "),
				})
			} else {
				addCheck(PostureCheckResult{
					CheckID:    "saas_security_headers",
					Category:   "headers",
					Path:       opts.HealthOrAppPath,
					HTTPStatus: resp.StatusCode,
					Verdict:    "CONTROL_ENFORCED",
					Severity:   "info",
					OWASPRef:   "ASVS-v4.0-V14.4",
					Reason:     "required security headers present",
				})
			}
		}

		// 1b. CORS credential reflection check.
		acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
		if acac && (acao == opts.CORSProbeOrigin || acao == "*") {
			addCheck(PostureCheckResult{
				CheckID:    "saas_cors_credential_reflection",
				Category:   "cors",
				Path:       opts.HealthOrAppPath,
				HTTPStatus: resp.StatusCode,
				Verdict:    "CONTROL_GAP_CONFIRMED",
				Severity:   "high",
				OWASPRef:   "OWASP-API8:2023 / ASVS-v4.0-V14.5",
				Reason:     fmt.Sprintf("reflected untrusted Origin %q with Access-Control-Allow-Credentials: true", acao),
			})
		} else {
			addCheck(PostureCheckResult{
				CheckID:    "saas_cors_credential_reflection",
				Category:   "cors",
				Path:       opts.HealthOrAppPath,
				HTTPStatus: resp.StatusCode,
				Verdict:    "CONTROL_ENFORCED",
				Severity:   "info",
				OWASPRef:   "OWASP-API8:2023 / ASVS-v4.0-V14.5",
				Reason:     "untrusted origin not reflected with credentials",
			})
		}

		// 1c. Cookie attribute hygiene check (if cookies set).
		cookies := resp.Cookies()
		if len(cookies) > 0 {
			weakCookies := make([]string, 0)
			for _, c := range cookies {
				if !c.HttpOnly || (opts.UseTLS && !c.Secure) || c.SameSite == http.SameSiteDefaultMode {
					weakCookies = append(weakCookies, c.Name)
				}
			}
			if len(weakCookies) > 0 {
				addCheck(PostureCheckResult{
					CheckID:    "saas_cookie_hygiene",
					Category:   "session",
					Path:       opts.HealthOrAppPath,
					HTTPStatus: resp.StatusCode,
					Verdict:    "CONTROL_GAP_CONFIRMED",
					Severity:   "medium",
					OWASPRef:   "ASVS-v4.0-V3.4",
					Reason:     "cookies missing HttpOnly/Secure/SameSite attributes: " + strings.Join(weakCookies, ", "),
				})
			} else {
				addCheck(PostureCheckResult{
					CheckID:    "saas_cookie_hygiene",
					Category:   "session",
					Path:       opts.HealthOrAppPath,
					HTTPStatus: resp.StatusCode,
					Verdict:    "CONTROL_ENFORCED",
					Severity:   "info",
					OWASPRef:   "ASVS-v4.0-V3.4",
					Reason:     "all Set-Cookie headers enforce HttpOnly, Secure, and SameSite",
				})
			}
		}
	}

	// 2. Optional GraphQL Introspection Policy Check.
	if opts.GraphQLPath != "" && strings.HasPrefix(opts.GraphQLPath, "/") && !HasHTTPControlOrSpace(opts.GraphQLPath) {
		gqlBody := `{"query":"query RicoIntrospectionCheck { __schema { queryType { name } } }"}`
		gReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+opts.GraphQLPath, bytes.NewBufferString(gqlBody))
		gReq.Header.Set("Content-Type", "application/json")
		gReq.Header.Set("User-Agent", "Ric0-WebProbe-GraphQLHygiene/1.0")
		if mgr != nil {
			_ = mgr.ApplyToRequest(ctx, profName, gReq, client, baseURL)
		}
		if gResp, gErr := client.Do(gReq); gErr == nil {
			gb, _ := io.ReadAll(io.LimitReader(gResp.Body, 64*1024))
			_ = gResp.Body.Close()
			if fc, isFC := classifyFailClosedHTTPStatus(gResp.StatusCode); isFC {
				addCheck(PostureCheckResult{
					CheckID:    "saas_graphql_introspection",
					Category:   "graphql",
					Path:       opts.GraphQLPath,
					HTTPStatus: gResp.StatusCode,
					Verdict:    fc,
					Severity:   "info",
					OWASPRef:   "OWASP-API8:2023 / ASVS-v4.0-V13.4",
					Reason:     fmt.Sprintf("GraphQL endpoint returned fail-closed HTTP %d", gResp.StatusCode),
				})
			} else if gResp.StatusCode >= 200 && gResp.StatusCode < 300 && bytes.Contains(gb, []byte(`"__schema"`)) && bytes.Contains(gb, []byte(`"queryType"`)) {
				addCheck(PostureCheckResult{
					CheckID:    "saas_graphql_introspection",
					Category:   "graphql",
					Path:       opts.GraphQLPath,
					HTTPStatus: gResp.StatusCode,
					Verdict:    "CONTROL_GAP_CONFIRMED",
					Severity:   "medium",
					OWASPRef:   "OWASP-API8:2023 / ASVS-v4.0-V13.4",
					Reason:     "GraphQL __schema introspection is enabled on target endpoint",
				})
			} else {
				addCheck(PostureCheckResult{
					CheckID:    "saas_graphql_introspection",
					Category:   "graphql",
					Path:       opts.GraphQLPath,
					HTTPStatus: gResp.StatusCode,
					Verdict:    "CONTROL_ENFORCED",
					Severity:   "info",
					OWASPRef:   "OWASP-API8:2023 / ASVS-v4.0-V13.4",
					Reason:     "GraphQL introspection disabled or rejected",
				})
			}
		}
	}

	// 3. Optional Incoming Webhook HMAC Signature Enforcement Check.
	if opts.WebhookReceivePath != "" && strings.HasPrefix(opts.WebhookReceivePath, "/") && !HasHTTPControlOrSpace(opts.WebhookReceivePath) {
		sigHdr := opts.WebhookSignatureHdr
		if sigHdr == "" {
			sigHdr = "X-Webhook-Signature"
		}
		whBody := `{"event":"rico.signature.validation","id":"evt_validation_001"}`
		wReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+opts.WebhookReceivePath, bytes.NewBufferString(whBody))
		wReq.Header.Set("Content-Type", "application/json")
		wReq.Header.Set(sigHdr, "sha256=0000000000000000000000000000000000000000000000000000000000000000")
		wReq.Header.Set("User-Agent", "Ric0-WebProbe-WebhookAudit/1.0")
		if wResp, wErr := client.Do(wReq); wErr == nil {
			wb, _ := io.ReadAll(io.LimitReader(wResp.Body, 32*1024))
			_ = wResp.Body.Close()
			_, _, isErrJSON := extractJSONStructure(wb)
			if fc, isFC := classifyFailClosedHTTPStatus(wResp.StatusCode); isFC {
				addCheck(PostureCheckResult{
					CheckID:    "saas_webhook_hmac_verification",
					Category:   "webhook",
					Path:       opts.WebhookReceivePath,
					HTTPStatus: wResp.StatusCode,
					Verdict:    fc,
					Severity:   "info",
					OWASPRef:   "ASVS-v4.0-V13.1",
					Reason:     fmt.Sprintf("webhook receiver returned fail-closed HTTP %d", wResp.StatusCode),
				})
			} else if wResp.StatusCode >= 200 && wResp.StatusCode < 300 && !isErrJSON {
				addCheck(PostureCheckResult{
					CheckID:    "saas_webhook_hmac_verification",
					Category:   "webhook",
					Path:       opts.WebhookReceivePath,
					HTTPStatus: wResp.StatusCode,
					Verdict:    "CONTROL_GAP_CONFIRMED",
					Severity:   "high",
					OWASPRef:   "ASVS-v4.0-V13.1",
					Reason:     fmt.Sprintf("webhook receiver accepted invalid %s signature with HTTP %d", sigHdr, wResp.StatusCode),
				})
			} else {
				addCheck(PostureCheckResult{
					CheckID:    "saas_webhook_hmac_verification",
					Category:   "webhook",
					Path:       opts.WebhookReceivePath,
					HTTPStatus: wResp.StatusCode,
					Verdict:    "CONTROL_ENFORCED",
					Severity:   "info",
					OWASPRef:   "ASVS-v4.0-V13.1",
					Reason:     fmt.Sprintf("invalid webhook signature rejected with HTTP %d", wResp.StatusCode),
				})
			}
		}
	}

	findings, passed := 0, 0
	for _, c := range checks {
		if c.Verdict == "CONTROL_GAP_CONFIRMED" {
			findings++
		} else if c.Verdict == "CONTROL_ENFORCED" {
			passed++
		}
	}
	overall := "CONTROL_ENFORCED"
	if findings > 0 {
		overall = "CONTROL_GAP_CONFIRMED"
	} else if len(checks) == 0 {
		overall = "TARGET_UNREACHABLE"
	}

	rawSum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d:%d", opts.TargetHost, opts.TargetPort, len(checks), findings)))
	return &SaaSPostureReport{
		TargetHost:     opts.TargetHost,
		TargetPort:     opts.TargetPort,
		UseTLS:         opts.UseTLS,
		Checks:         checks,
		TotalChecks:    len(checks),
		FindingsCount:  findings,
		PassedCount:    passed,
		OverallVerdict: overall,
		SHA256Digest:   hex.EncodeToString(rawSum[:]),
		DurationMs:     time.Since(start).Milliseconds(),
	}, nil
}
