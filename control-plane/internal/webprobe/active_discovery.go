package webprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// DefaultActiveDiscoveryPaths is a curated, non-destructive list of API metadata, health,
// and configuration endpoints for authorized asset inventory.
var DefaultActiveDiscoveryPaths = []string{
	"/openapi.json",
	"/swagger.json",
	"/v3/api-docs",
	"/api-docs",
	"/.well-known/openid-configuration",
	"/.well-known/security.txt",
	"/graphql",
	"/health",
	"/healthz",
	"/readyz",
	"/metrics",
	"/actuator/health",
	"/api/v1",
	"/api/v2",
	"/robots.txt",
}

// DefaultActiveParamCandidates is a small benign set of common API query parameter names
// used for differential parameter acceptance discovery.
var DefaultActiveParamCandidates = []string{
	"page",
	"limit",
	"offset",
	"sort",
	"filter",
	"format",
	"fields",
	"include",
	"expand",
	"q",
}

// ActiveDiscoveryOptions configures rate-limited, DegradationGuard-protected active endpoint & parameter discovery.
type ActiveDiscoveryOptions struct {
	DiscoveryOptions
	PathCandidates    []string           `json:"path_candidates,omitempty"`
	ParamCandidates   []string           `json:"param_candidates,omitempty"`
	ProbeParamsOnPath []string           `json:"probe_params_on_path,omitempty"` // paths on which to test ParamCandidates
	MaxRequestsPerSec int                `json:"max_requests_per_sec,omitempty"`
	Degradation       *DegradationPolicy `json:"degradation,omitempty"`
}

// ActiveDiscoveredParam records a query parameter that produced a measurable differential response.
type ActiveDiscoveredParam struct {
	Path         string `json:"path"`
	ParamName    string `json:"param_name"`
	HTTPStatus   int    `json:"http_status"`
	BaselineCode int    `json:"baseline_code"`
	Signal       string `json:"signal"` // status_delta, length_delta, reflected_canary
}

// ActiveDiscoveryReport summarizes rate-limited active endpoint & parameter discovery.
type ActiveDiscoveryReport struct {
	TargetBaseURL     string                  `json:"target_base_url"`
	RequestsSent      int                     `json:"requests_sent"`
	RateLimited429    bool                    `json:"rate_limited_429"`
	Soft404Calibrated bool                    `json:"soft_404_calibrated"`
	Soft404Status     int                     `json:"soft_404_status,omitempty"`
	Soft404Length     int                     `json:"soft_404_length,omitempty"`
	Endpoints         []DiscoveredEndpoint    `json:"endpoints"`
	DiscoveredParams  []ActiveDiscoveredParam `json:"discovered_params,omitempty"`
	Degradation       *DegradationReport      `json:"degradation,omitempty"`
	Verdict           string                  `json:"verdict"`
	DurationMs        int64                   `json:"duration_ms"`
}

// RunActiveDiscovery performs rate-limited, soft-404 calibrated, fail-closed endpoint and parameter discovery.
func RunActiveDiscovery(ctx context.Context, opts ActiveDiscoveryOptions) (*ActiveDiscoveryReport, error) {
	start := time.Now()
	if err := ValidateDiscoveryOptions(&opts.DiscoveryOptions); err != nil {
		return nil, err
	}

	rps := opts.MaxRequestsPerSec
	if rps <= 0 {
		rps = 10
	}
	if rps > 50 {
		rps = 50
	}
	interval := time.Second / time.Duration(rps)

	pathCandidates := opts.PathCandidates
	if len(pathCandidates) == 0 {
		pathCandidates = DefaultActiveDiscoveryPaths
	}
	if len(pathCandidates) > opts.MaxEndpoints {
		pathCandidates = pathCandidates[:opts.MaxEndpoints]
	}

	paramCandidates := opts.ParamCandidates
	if len(paramCandidates) == 0 {
		paramCandidates = DefaultActiveParamCandidates
	}

	client, err := newDiscoveryHTTPClient(opts.DiscoveryOptions)
	if err != nil {
		return nil, err
	}
	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(opts.TargetHost, fmt.Sprintf("%d", opts.TargetPort)))
	guard := NewDegradationGuard(opts.Degradation)

	report := &ActiveDiscoveryReport{
		TargetBaseURL: baseURL,
		Endpoints:     make([]DiscoveredEndpoint, 0),
	}

	doGET := func(reqPath string) (int, []byte, string, error) {
		if guard.Tripped() {
			return 0, nil, "", fmt.Errorf("degradation guard tripped")
		}
		if err := waitPace(ctx, interval); err != nil {
			return 0, nil, "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+reqPath, nil)
		if err != nil {
			return 0, nil, "", err
		}
		req.Header.Set("User-Agent", "Ric0-ActiveDiscovery/1.0")
		if opts.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+opts.AuthToken)
		}
		if opts.AuthHeader != "" {
			if idx := strings.Index(opts.AuthHeader, ":"); idx > 0 {
				req.Header.Set(strings.TrimSpace(opts.AuthHeader[:idx]), strings.TrimSpace(opts.AuthHeader[idx+1:]))
			}
		}
		if opts.Cookie != "" {
			req.Header.Set("Cookie", opts.Cookie)
		}

		t0 := time.Now()
		resp, err := client.Do(req)
		latMs := time.Since(t0).Milliseconds()
		report.RequestsSent++
		if err != nil {
			guard.Observe(0, latMs, err)
			return 0, nil, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxDiscoveryBodyBytes))
		guard.Observe(resp.StatusCode, latMs, nil)
		return resp.StatusCode, body, normalizeContentType(resp.Header.Get("Content-Type")), nil
	}

	// Step 1: Soft-404 baseline calibration using a cryptographic random path.
	var randBuf [6]byte
	_, _ = rand.Read(randBuf[:])
	canaryPath := "/__rico_nonexistent_" + hex.EncodeToString(randBuf[:])
	softStatus, softBody, softCT, softErr := doGET(canaryPath)
	softHash := ""
	if softErr == nil {
		report.Soft404Calibrated = true
		report.Soft404Status = softStatus
		report.Soft404Length = len(softBody)
		softHash = sha256Hex(softBody)
	}

	// Step 2: Rate-limited endpoint probing with fail-closed 404/429 handling.
	seenPaths := make(map[string]bool)
	for _, rawPath := range pathCandidates {
		if ctx.Err() != nil || guard.Tripped() || report.RateLimited429 {
			break
		}
		p := strings.TrimSpace(rawPath)
		if p == "" || HasHTTPControlOrSpace(p) {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if seenPaths[p] {
			continue
		}
		seenPaths[p] = true

		st, body, ct, err := doGET(p)
		if err != nil {
			continue
		}
		if st == http.StatusTooManyRequests {
			report.RateLimited429 = true
			break
		}
		if st == http.StatusNotFound {
			continue
		}
		if report.Soft404Calibrated && st == report.Soft404Status {
			if sha256Hex(body) == softHash || (absInt(len(body)-report.Soft404Length) <= 8 && strings.EqualFold(ct, softCT)) {
				// Matches soft-404 catch-all baseline; skip to avoid false positives.
				continue
			}
		}
		if st >= 200 && st < 400 || st == http.StatusUnauthorized || st == http.StatusForbidden {
			report.Endpoints = append(report.Endpoints, DiscoveredEndpoint{
				Path:              p,
				Methods:           []string{http.MethodGet},
				Sources:           []string{"active_discovery"},
				Category:          categorizeActivePath(p),
				RecommendedProbes: recommendProbesForActivePath(p),
			})
		}
	}

	// Step 3: Benign differential parameter discovery on specified paths.
	for _, targetPath := range opts.ProbeParamsOnPath {
		if ctx.Err() != nil || guard.Tripped() || report.RateLimited429 {
			break
		}
		p := strings.TrimSpace(targetPath)
		if p == "" || HasHTTPControlOrSpace(p) {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}

		baseSt, baseBody, _, bErr := doGET(p)
		if bErr != nil || baseSt == http.StatusNotFound {
			continue
		}
		if baseSt == http.StatusTooManyRequests {
			report.RateLimited429 = true
			break
		}

		for _, param := range paramCandidates {
			if ctx.Err() != nil || guard.Tripped() || report.RateLimited429 {
				break
			}
			cleanParam := strings.TrimSpace(param)
			if cleanParam == "" || HasHTTPControlOrSpace(cleanParam) {
				continue
			}
			canaryVal := "rico_param_canary_1"
			sep := "?"
			if strings.Contains(p, "?") {
				sep = "&"
			}
			probeURL := p + sep + url.QueryEscape(cleanParam) + "=" + canaryVal
			pst, pbody, _, pErr := doGET(probeURL)
			if pErr != nil {
				continue
			}
			if pst == http.StatusTooManyRequests {
				report.RateLimited429 = true
				break
			}

			signal := ""
			switch {
			case pst != baseSt:
				signal = "status_delta"
			case strings.Contains(string(pbody), canaryVal):
				signal = "reflected_canary"
			case absInt(len(pbody)-len(baseBody)) > 64:
				signal = "length_delta"
			}
			if signal != "" {
				report.DiscoveredParams = append(report.DiscoveredParams, ActiveDiscoveredParam{
					Path:         p,
					ParamName:    cleanParam,
					HTTPStatus:   pst,
					BaselineCode: baseSt,
					Signal:       signal,
				})
			}
		}
	}

	sort.Slice(report.Endpoints, func(i, j int) bool {
		return report.Endpoints[i].Path < report.Endpoints[j].Path
	})

	deg := guard.Report()
	report.Degradation = deg
	switch {
	case deg != nil && deg.Triggered:
		report.Verdict = "OPERATIONAL_DEGRADATION_ABORTED"
	case report.RateLimited429:
		report.Verdict = "RATE_LIMITED_429"
	default:
		report.Verdict = "ACTIVE_DISCOVERY_COMPLETED"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func waitPace(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func categorizeActivePath(p string) string {
	lp := strings.ToLower(p)
	switch {
	case strings.Contains(lp, "openapi") || strings.Contains(lp, "swagger") || strings.Contains(lp, "api-docs"):
		return "api_spec"
	case strings.Contains(lp, "openid") || strings.Contains(lp, "auth"):
		return "auth"
	case strings.Contains(lp, "graphql"):
		return "graphql"
	case strings.Contains(lp, "metrics") || strings.Contains(lp, "actuator") || strings.Contains(lp, "health"):
		return "observability"
	default:
		return "endpoint"
	}
}

func recommendProbesForActivePath(p string) []string {
	lp := strings.ToLower(p)
	switch {
	case strings.Contains(lp, "graphql"):
		return []string{"graphql_introspection", "graphql_depth_limit"}
	case strings.Contains(lp, "openid"):
		return []string{"oauth_oidc_discovery"}
	case strings.Contains(lp, "metrics") || strings.Contains(lp, "actuator"):
		return []string{"exposure_audit", "auth_bypass_check"}
	default:
		return []string{"api_schema_audit", "security_headers"}
	}
}
