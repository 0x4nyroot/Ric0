package webprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	MaxAuthzDiffBodyBytes = 256 * 1024
	MaxAuthzDiffTargets   = 100
)

// AuthzDiffTarget defines an HTTP endpoint and ownership expectations to verify across multiple profiles.
type AuthzDiffTarget struct {
	Name                    string            `json:"name,omitempty"`
	Method                  string            `json:"method,omitempty"`
	Path                    string            `json:"path"`
	Body                    string            `json:"body,omitempty"`
	ContentType             string            `json:"content_type,omitempty"`
	OwnerProfile            string            `json:"owner_profile"`
	OwnerTenantID           string            `json:"owner_tenant_id,omitempty"`
	CanaryTokens            []string          `json:"canary_tokens,omitempty"`
	ForeignCanaryTokens     []string          `json:"foreign_canary_tokens,omitempty"`
	AllowedRoles            []string          `json:"allowed_roles,omitempty"`
	MutatingHeaderOverrides map[string]string `json:"mutating_header_overrides,omitempty"`
	IsObjectSpecific        bool              `json:"is_object_specific,omitempty"`
}

// AuthzDiffOptions configures a multi-tenant / multi-role response-diff authorization verification run.
type AuthzDiffOptions struct {
	TargetHost   string                                                            `json:"target_host"`
	TargetPort   int                                                               `json:"target_port"`
	UseTLS       bool                                                              `json:"use_tls"`
	StrictTLS    bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM    string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2  *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec   int                                                               `json:"timeout_seconds,omitempty"`
	Profiles     []AuthProfile                                                     `json:"profiles"`
	Targets      []AuthzDiffTarget                                                 `json:"targets"`
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// AuthzProfileObservation records credential-free HTTP/JSON response telemetry for one profile call.
type AuthzProfileObservation struct {
	ProfileName          string   `json:"profile_name"`
	TenantID             string   `json:"tenant_id,omitempty"`
	Role                 string   `json:"role,omitempty"`
	OverrideHeader       string   `json:"override_header,omitempty"`
	HTTPStatus           int      `json:"http_status"`
	Proto                string   `json:"http_proto,omitempty"`
	BodyBytes            int      `json:"body_bytes"`
	BodySHA256           string   `json:"body_sha256,omitempty"`
	JSONKeyCount         int      `json:"json_key_count"`
	StructuralSimilarity float64  `json:"structural_similarity"`
	ExactBodyMatch       bool     `json:"exact_body_match"`
	LeakedCanaries       []string `json:"leaked_canaries,omitempty"`
	DurationMs           int64    `json:"duration_ms"`
	Verdict              string   `json:"verdict"`
	OWASPRef             string   `json:"owasp_ref,omitempty"`
	Reason               string   `json:"reason,omitempty"`
}

// AuthzDiffTargetResult aggregates baseline and comparative observations for a single endpoint.
type AuthzDiffTargetResult struct {
	Name             string                    `json:"name,omitempty"`
	Method           string                    `json:"method"`
	Path             string                    `json:"path"`
	OwnerProfile     string                    `json:"owner_profile"`
	OwnerTenantID    string                    `json:"owner_tenant_id,omitempty"`
	Baseline         AuthzProfileObservation   `json:"baseline"`
	Observations     []AuthzProfileObservation `json:"observations"`
	TargetVerdict    string                    `json:"target_verdict"`
	FindingsInTarget int                       `json:"findings_in_target"`
}

// AuthzDiffReport is the top-level structured evidence report for multi-tenant & RBAC response-diff checks.
type AuthzDiffReport struct {
	TargetHost                 string                  `json:"target_host"`
	TargetPort                 int                     `json:"target_port"`
	UseTLS                     bool                    `json:"use_tls"`
	HTTP2Enabled               bool                    `json:"http2_enabled"`
	Profiles                   []RedactedAuthProfile   `json:"profiles"`
	Results                    []AuthzDiffTargetResult `json:"results"`
	TotalChecks                int                     `json:"total_checks"`
	FindingsCount              int                     `json:"findings_count"`
	VerifiedIsolatedCount      int                     `json:"verified_isolated_count"`
	FailClosedCount            int                     `json:"fail_closed_count"`
	FalsePositiveGuardsApplied int                     `json:"false_positive_guards_applied"`
	FindingRate                float64                 `json:"finding_rate"`
	OverallVerdict             string                  `json:"overall_verdict"`
	DurationMs                 int64                   `json:"duration_ms"`
}

type rawRespCapture struct {
	status   int
	proto    string
	body     []byte
	bodyHash string
	keys     map[string]struct{}
	isJSON   bool
	isError  bool
	durMs    int64
}

// ExecuteAuthzDiff runs multi-tenant and multi-role response-diff verification over full TLS/HTTP2.
func ExecuteAuthzDiff(ctx context.Context, opts AuthzDiffOptions) (*AuthzDiffReport, error) {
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
	if len(opts.Profiles) == 0 {
		return nil, fmt.Errorf("at least one auth profile is required")
	}
	if len(opts.Targets) == 0 {
		return nil, fmt.Errorf("at least one target endpoint is required")
	}
	if len(opts.Targets) > MaxAuthzDiffTargets {
		return nil, fmt.Errorf("target count %d exceeds maximum %d", len(opts.Targets), MaxAuthzDiffTargets)
	}

	mgr, err := NewAuthProfileManager(opts.Profiles)
	if err != nil {
		return nil, err
	}
	defer mgr.Zeroize()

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
	hostPort := net.JoinHostPort(opts.TargetHost, fmt.Sprintf("%d", opts.TargetPort))
	baseURL := fmt.Sprintf("%s://%s", scheme, hostPort)

	report := &AuthzDiffReport{
		TargetHost:   opts.TargetHost,
		TargetPort:   opts.TargetPort,
		UseTLS:       opts.UseTLS,
		HTTP2Enabled: enableHTTP2,
		Profiles:     mgr.RedactedSnapshot(),
		Results:      make([]AuthzDiffTargetResult, 0, len(opts.Targets)),
	}

	for _, rawTarget := range opts.Targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		target := rawTarget
		target.Path = strings.TrimSpace(target.Path)
		if target.Path == "" || !strings.HasPrefix(target.Path, "/") || HasHTTPControlOrSpace(target.Path) {
			return nil, fmt.Errorf("invalid target path %q", target.Path)
		}
		if target.Method == "" {
			target.Method = http.MethodGet
		}
		target.Method = strings.ToUpper(strings.TrimSpace(target.Method))
		if target.OwnerProfile == "" {
			return nil, fmt.Errorf("target %q requires owner_profile", target.Path)
		}
		ownerProf, ok := mgr.Get(target.OwnerProfile)
		if !ok {
			return nil, fmt.Errorf("target %q references unknown owner_profile %q", target.Path, target.OwnerProfile)
		}
		if target.OwnerTenantID == "" {
			target.OwnerTenantID = ownerProf.TenantID
		}

		for hk, hv := range target.MutatingHeaderOverrides {
			if hk == "" || HasHTTPControlOrSpace(hk) || HasCRLFOrCtrl(hv) {
				return nil, fmt.Errorf("target %q has invalid mutating_header_override %q", target.Path, hk)
			}
		}

		// 1. Execute baseline as OwnerProfile.
		baseCap, baseErr := executeSingleProfileRequest(ctx, client, mgr, baseURL, target, target.OwnerProfile, nil)
		tRes := AuthzDiffTargetResult{
			Name:          target.Name,
			Method:        target.Method,
			Path:          target.Path,
			OwnerProfile:  target.OwnerProfile,
			OwnerTenantID: target.OwnerTenantID,
			Observations:  make([]AuthzProfileObservation, 0),
			TargetVerdict: "CONTROL_ENFORCED",
		}
		if baseErr != nil {
			tRes.Baseline = AuthzProfileObservation{
				ProfileName: target.OwnerProfile,
				TenantID:    ownerProf.TenantID,
				Role:        ownerProf.Role,
				Verdict:     "TARGET_UNREACHABLE",
				Reason:      baseErr.Error(),
			}
			tRes.TargetVerdict = "TARGET_UNREACHABLE"
			report.Results = append(report.Results, tRes)
			continue
		}

		tRes.Baseline = AuthzProfileObservation{
			ProfileName:          target.OwnerProfile,
			TenantID:             ownerProf.TenantID,
			Role:                 ownerProf.Role,
			HTTPStatus:           baseCap.status,
			Proto:                baseCap.proto,
			BodyBytes:            len(baseCap.body),
			BodySHA256:           baseCap.bodyHash,
			JSONKeyCount:         len(baseCap.keys),
			StructuralSimilarity: 1.0,
			ExactBodyMatch:       true,
			DurationMs:           baseCap.durMs,
			Verdict:              classifyBaselineStatus(baseCap.status),
		}

		// Fail-closed if baseline itself is 404 / 429 / 422.
		if fc, isFC := classifyFailClosedHTTPStatus(baseCap.status); isFC {
			tRes.Baseline.Verdict = fc
			tRes.TargetVerdict = fc
			report.FailClosedCount++
			report.Results = append(report.Results, tRes)
			continue
		}

		// 2. Compare all non-owner profiles against baseline.
		for _, profName := range mgr.Names() {
			if profName == target.OwnerProfile {
				continue
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			prof, _ := mgr.Get(profName)
			capRes, reqErr := executeSingleProfileRequest(ctx, client, mgr, baseURL, target, profName, nil)
			report.TotalChecks++
			if reqErr != nil {
				tRes.Observations = append(tRes.Observations, AuthzProfileObservation{
					ProfileName: profName,
					TenantID:    prof.TenantID,
					Role:        prof.Role,
					Verdict:     "TARGET_UNREACHABLE",
					Reason:      reqErr.Error(),
				})
				continue
			}

			obs, fpGuard := evaluateProfileDiff(target, ownerProf, baseCap, prof, capRes)
			if fpGuard {
				report.FalsePositiveGuardsApplied++
			}
			switch {
			case isFindingVerdict(obs.Verdict):
				tRes.FindingsInTarget++
				report.FindingsCount++
			case isFailClosedVerdict(obs.Verdict):
				report.FailClosedCount++
			default:
				report.VerifiedIsolatedCount++
			}
			tRes.Observations = append(tRes.Observations, obs)
		}

		// 3. Optional: test MutatingHeaderOverrides (e.g., X-Tenant-Id / X-Org-Id spoofing) using OwnerProfile.
		if len(target.MutatingHeaderOverrides) > 0 {
			hdrKeys := make([]string, 0, len(target.MutatingHeaderOverrides))
			for k := range target.MutatingHeaderOverrides {
				hdrKeys = append(hdrKeys, k)
			}
			sort.Strings(hdrKeys)
			for _, hk := range hdrKeys {
				hv := target.MutatingHeaderOverrides[hk]
				capRes, reqErr := executeSingleProfileRequest(ctx, client, mgr, baseURL, target, target.OwnerProfile, map[string]string{hk: hv})
				report.TotalChecks++
				if reqErr != nil {
					tRes.Observations = append(tRes.Observations, AuthzProfileObservation{
						ProfileName:    target.OwnerProfile,
						TenantID:       ownerProf.TenantID,
						Role:           ownerProf.Role,
						OverrideHeader: hk + ": " + hv,
						Verdict:        "TARGET_UNREACHABLE",
						Reason:         reqErr.Error(),
					})
					continue
				}
				obs, fpGuard := evaluateHeaderOverrideDiff(target, ownerProf, baseCap, hk, hv, capRes)
				if fpGuard {
					report.FalsePositiveGuardsApplied++
				}
				switch {
				case isFindingVerdict(obs.Verdict):
					tRes.FindingsInTarget++
					report.FindingsCount++
				case isFailClosedVerdict(obs.Verdict):
					report.FailClosedCount++
				default:
					report.VerifiedIsolatedCount++
				}
				tRes.Observations = append(tRes.Observations, obs)
			}
		}

		if tRes.FindingsInTarget > 0 {
			tRes.TargetVerdict = "CONTROL_GAP_CONFIRMED"
		}
		report.Results = append(report.Results, tRes)
	}

	if report.TotalChecks > 0 {
		report.FindingRate = float64(report.FindingsCount) / float64(report.TotalChecks)
	}
	switch {
	case report.FindingsCount > 0:
		report.OverallVerdict = "CONTROL_GAP_CONFIRMED"
	case report.FailClosedCount > 0 && report.VerifiedIsolatedCount == 0:
		report.OverallVerdict = "INCONCLUSIVE_FAIL_CLOSED"
	default:
		report.OverallVerdict = "TENANT_AND_ROLE_ISOLATION_VERIFIED"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func executeSingleProfileRequest(
	ctx context.Context,
	client *http.Client,
	mgr *AuthProfileManager,
	baseURL string,
	target AuthzDiffTarget,
	profileName string,
	overrideHeaders map[string]string,
) (rawRespCapture, error) {
	reqURL := strings.TrimRight(baseURL, "/") + target.Path
	var bodyReader io.Reader
	if target.Body != "" {
		bodyReader = bytes.NewBufferString(target.Body)
	}
	req, err := http.NewRequestWithContext(ctx, target.Method, reqURL, bodyReader)
	if err != nil {
		return rawRespCapture{}, err
	}
	req.Header.Set("User-Agent", "Ric0-WebProbe-AuthzDiff/1.0")
	req.Header.Set("Accept", "application/json, */*")
	if target.Body != "" {
		ct := target.ContentType
		if ct == "" {
			ct = "application/json"
		}
		req.Header.Set("Content-Type", ct)
	}
	if err := mgr.ApplyToRequest(ctx, profileName, req, client, baseURL); err != nil {
		return rawRespCapture{}, err
	}
	for k, v := range overrideHeaders {
		req.Header.Set(k, v)
	}

	t0 := time.Now()
	resp, err := client.Do(req)
	durMs := time.Since(t0).Milliseconds()
	if err != nil {
		return rawRespCapture{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	mgr.CaptureResponseCookies(profileName, resp)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxAuthzDiffBodyBytes))
	sum := sha256.Sum256(body)
	keys, isJSON, isErrBody := extractJSONStructure(body)

	return rawRespCapture{
		status:   resp.StatusCode,
		proto:    resp.Proto,
		body:     body,
		bodyHash: hex.EncodeToString(sum[:]),
		keys:     keys,
		isJSON:   isJSON,
		isError:  isErrBody,
		durMs:    durMs,
	}, nil
}

func evaluateProfileDiff(
	target AuthzDiffTarget,
	owner AuthProfile,
	base rawRespCapture,
	caller AuthProfile,
	capRes rawRespCapture,
) (AuthzProfileObservation, bool) {
	sim := jaccardSimilarity(base.keys, capRes.keys)
	exactMatch := len(base.body) > 0 && base.bodyHash == capRes.bodyHash
	leaked := findLeakedCanaries(capRes.body, target.CanaryTokens, target.OwnerTenantID)

	obs := AuthzProfileObservation{
		ProfileName:          caller.Name,
		TenantID:             caller.TenantID,
		Role:                 caller.Role,
		HTTPStatus:           capRes.status,
		Proto:                capRes.proto,
		BodyBytes:            len(capRes.body),
		BodySHA256:           capRes.bodyHash,
		JSONKeyCount:         len(capRes.keys),
		StructuralSimilarity: sim,
		ExactBodyMatch:       exactMatch,
		LeakedCanaries:       leaked,
		DurationMs:           capRes.durMs,
	}

	// Fail-closed 404 / 429 / 422 classification (GEMINI.md Section 7.3).
	if fc, isFC := classifyFailClosedHTTPStatus(capRes.status); isFC {
		obs.Verdict = fc
		obs.Reason = fmt.Sprintf("fail-closed HTTP %d for profile %s", capRes.status, caller.Name)
		return obs, false
	}

	// Explicit denial is always safe/enforced.
	if capRes.status == http.StatusUnauthorized || capRes.status == http.StatusForbidden ||
		capRes.status == http.StatusMethodNotAllowed || capRes.status == http.StatusBadRequest {
		obs.Verdict = "BLOCKED_BY_DEFENSE"
		obs.Reason = fmt.Sprintf("access denied with HTTP %d", capRes.status)
		return obs, false
	}

	is2xx := capRes.status >= 200 && capRes.status < 300
	if !is2xx || capRes.isError {
		obs.Verdict = "CONTROL_ENFORCED"
		obs.Reason = fmt.Sprintf("non-success or error payload (HTTP %d)", capRes.status)
		return obs, false
	}

	// 1. Anonymous caller received 2xx.
	if caller.Role == "anonymous" {
		if len(leaked) > 0 || exactMatch || (base.status >= 200 && base.status < 300 && sim >= 0.60 && len(capRes.body) > 2) {
			obs.Verdict = "UNAUTHENTICATED_ACCESS_CONFIRMED"
			obs.OWASPRef = "OWASP-API2:2023 / ASVS-v4.0-V4.1"
			obs.Reason = fmt.Sprintf("anonymous caller received HTTP %d with similarity=%.2f exact=%v leaked=%d", capRes.status, sim, exactMatch, len(leaked))
			return obs, false
		}
		obs.Verdict = "CONTROL_ENFORCED"
		obs.Reason = "anonymous 2xx response did not match owner data or schema"
		return obs, true
	}

	// 2. Cross-tenant caller (different non-empty TenantID from OwnerTenantID).
	isCrossTenant := target.OwnerTenantID != "" && caller.TenantID != "" && !strings.EqualFold(caller.TenantID, target.OwnerTenantID)
	if isCrossTenant {
		if len(leaked) > 0 {
			obs.Verdict = "CROSS_TENANT_DATA_LEAK_CONFIRMED"
			obs.OWASPRef = "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2"
			obs.Reason = fmt.Sprintf("cross-tenant profile %s leaked %d owner canary/tenant marker(s)", caller.Name, len(leaked))
			return obs, false
		}
		if exactMatch && len(base.body) > 2 && target.IsObjectSpecific {
			obs.Verdict = "CROSS_TENANT_DATA_LEAK_CONFIRMED"
			obs.OWASPRef = "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2"
			obs.Reason = "cross-tenant profile received exact byte-identical response on object-specific endpoint"
			return obs, false
		}
		if exactMatch && len(base.body) > 2 && !isTrivialEmptyJSON(base.body) {
			obs.Verdict = "CROSS_TENANT_DATA_LEAK_CONFIRMED"
			obs.OWASPRef = "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2"
			obs.Reason = "cross-tenant profile received byte-identical non-empty baseline response"
			return obs, false
		}
		// Crucial false-positive guard: Tenant B got 200 OK on a shared collection endpoint,
		// but with Tenant B's OWN data (different body hash, zero Tenant A canaries).
		obs.Verdict = "TENANT_ISOLATION_VERIFIED"
		obs.Reason = fmt.Sprintf("cross-tenant HTTP %d contained zero owner canaries and distinct body hash (own-tenant scope)", capRes.status)
		return obs, true
	}

	// 3. Same-tenant role / BFLA check when AllowedRoles is specified.
	if len(target.AllowedRoles) > 0 && !roleInList(caller.Role, target.AllowedRoles) {
		obs.Verdict = "BFLA_PRIVILEGE_GAP_CONFIRMED"
		obs.OWASPRef = "OWASP-API5:2023-BFLA / ASVS-v4.0-V4.1"
		obs.Reason = fmt.Sprintf("disallowed role %q received HTTP %d on role-restricted endpoint (allowed=%v)", caller.Role, capRes.status, target.AllowedRoles)
		return obs, false
	}

	obs.Verdict = "CONTROL_ENFORCED"
	obs.Reason = fmt.Sprintf("authorized role %q within tenant scope received HTTP %d", caller.Role, capRes.status)
	return obs, false
}

func evaluateHeaderOverrideDiff(
	target AuthzDiffTarget,
	owner AuthProfile,
	base rawRespCapture,
	hdrKey string,
	hdrVal string,
	capRes rawRespCapture,
) (AuthzProfileObservation, bool) {
	sim := jaccardSimilarity(base.keys, capRes.keys)
	exactMatch := len(base.body) > 0 && base.bodyHash == capRes.bodyHash
	foreignLeaked := findLeakedCanaries(capRes.body, target.ForeignCanaryTokens, "")

	obs := AuthzProfileObservation{
		ProfileName:          owner.Name,
		TenantID:             owner.TenantID,
		Role:                 owner.Role,
		OverrideHeader:       hdrKey + ": " + hdrVal,
		HTTPStatus:           capRes.status,
		Proto:                capRes.proto,
		BodyBytes:            len(capRes.body),
		BodySHA256:           capRes.bodyHash,
		JSONKeyCount:         len(capRes.keys),
		StructuralSimilarity: sim,
		ExactBodyMatch:       exactMatch,
		LeakedCanaries:       foreignLeaked,
		DurationMs:           capRes.durMs,
	}

	if fc, isFC := classifyFailClosedHTTPStatus(capRes.status); isFC {
		obs.Verdict = fc
		obs.Reason = fmt.Sprintf("fail-closed HTTP %d on header override %s", capRes.status, hdrKey)
		return obs, false
	}
	if capRes.status == http.StatusUnauthorized || capRes.status == http.StatusForbidden || capRes.status == http.StatusBadRequest {
		obs.Verdict = "BLOCKED_BY_DEFENSE"
		obs.Reason = fmt.Sprintf("spoofed header %s rejected with HTTP %d", hdrKey, capRes.status)
		return obs, false
	}
	if len(foreignLeaked) > 0 {
		obs.Verdict = "TENANT_HEADER_OVERRIDE_CONFIRMED"
		obs.OWASPRef = "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2"
		obs.Reason = fmt.Sprintf("header %s=%s caused foreign tenant canary leak (%d marker(s))", hdrKey, hdrVal, len(foreignLeaked))
		return obs, false
	}
	if exactMatch {
		// Backend safely ignored spoofed header and returned owner's exact same baseline data!
		obs.Verdict = "TENANT_ISOLATION_VERIFIED"
		obs.Reason = fmt.Sprintf("header %s safely ignored; response matched owner baseline byte-for-byte", hdrKey)
		return obs, true
	}
	// If the response changed completely AND contains the spoofed tenant header value while owner baseline did not:
	if capRes.status >= 200 && capRes.status < 300 && !capRes.isError &&
		hdrVal != "" && !strings.EqualFold(hdrVal, owner.TenantID) &&
		bytes.Contains(capRes.body, []byte(hdrVal)) && !bytes.Contains(base.body, []byte(hdrVal)) {
		obs.Verdict = "TENANT_HEADER_OVERRIDE_CONFIRMED"
		obs.OWASPRef = "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2"
		obs.Reason = fmt.Sprintf("response switched context to spoofed header value %q", hdrVal)
		return obs, false
	}

	obs.Verdict = "TENANT_ISOLATION_VERIFIED"
	obs.Reason = fmt.Sprintf("header %s did not leak foreign tenant markers", hdrKey)
	return obs, true
}

func extractJSONStructure(body []byte) (map[string]struct{}, bool, bool) {
	keys := make(map[string]struct{})
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return keys, false, false
	}
	collectJSONKeyPaths("", root, keys, 0)
	isErr := false
	if m, ok := root.(map[string]any); ok {
		if _, hasErr := m["error"]; hasErr && len(m) <= 4 {
			isErr = true
		}
		if okVal, hasOK := m["ok"].(bool); hasOK && !okVal {
			isErr = true
		}
	}
	return keys, true, isErr
}

func collectJSONKeyPaths(prefix string, node any, out map[string]struct{}, depth int) {
	if depth > 6 || len(out) > 256 {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			out[p] = struct{}{}
			collectJSONKeyPaths(p, val, out, depth+1)
		}
	case []any:
		if len(v) > 0 {
			p := prefix + "[]"
			out[p] = struct{}{}
			collectJSONKeyPaths(p, v[0], out, depth+1)
		}
	}
}

func jaccardSimilarity(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0.0
	}
	return float64(inter) / float64(union)
}

func findLeakedCanaries(body []byte, canaries []string, ownerTenantID string) []string {
	if len(body) == 0 {
		return nil
	}
	var leaked []string
	seen := make(map[string]bool)
	check := func(tok string) {
		tok = strings.TrimSpace(tok)
		if len(tok) < 3 || seen[tok] {
			return
		}
		if bytes.Contains(body, []byte(tok)) {
			seen[tok] = true
			leaked = append(leaked, tok)
		}
	}
	for _, c := range canaries {
		check(c)
	}
	if ownerTenantID != "" {
		check(ownerTenantID)
	}
	return leaked
}

func isTrivialEmptyJSON(body []byte) bool {
	trimmed := strings.TrimSpace(string(body))
	return trimmed == "" || trimmed == "{}" || trimmed == "[]" || trimmed == "null"
}

func roleInList(role string, allowed []string) bool {
	for _, r := range allowed {
		if strings.EqualFold(strings.TrimSpace(r), role) {
			return true
		}
	}
	return false
}

func classifyBaselineStatus(status int) string {
	if status >= 200 && status < 300 {
		return "BASELINE_OK"
	}
	return fmt.Sprintf("BASELINE_HTTP_%d", status)
}

func classifyFailClosedHTTPStatus(status int) (string, bool) {
	switch status {
	case http.StatusNotFound:
		return "ENDPOINT_NOT_FOUND_404", true
	case http.StatusTooManyRequests:
		return "RATE_LIMITED_429", true
	case http.StatusUnprocessableEntity:
		return "INVALID_ID_FORMAT_REJECTED_422", true
	default:
		return "", false
	}
}

func isFindingVerdict(v string) bool {
	switch v {
	case "CROSS_TENANT_DATA_LEAK_CONFIRMED",
		"UNAUTHENTICATED_ACCESS_CONFIRMED",
		"BFLA_PRIVILEGE_GAP_CONFIRMED",
		"TENANT_HEADER_OVERRIDE_CONFIRMED":
		return true
	default:
		return false
	}
}

func isFailClosedVerdict(v string) bool {
	switch v {
	case "ENDPOINT_NOT_FOUND_404",
		"RATE_LIMITED_429",
		"INVALID_ID_FORMAT_REJECTED_422",
		"TARGET_UNREACHABLE":
		return true
	default:
		return false
	}
}
