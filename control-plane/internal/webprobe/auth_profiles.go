package webprobe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TokenRefreshSpec configures automatic session/token acquisition or refresh for a B2B SaaS profile.
type TokenRefreshSpec struct {
	Method             string            `json:"method,omitempty"`
	Path               string            `json:"path"`
	Body               string            `json:"body,omitempty"`
	ContentType        string            `json:"content_type,omitempty"`
	Headers            map[string]string `json:"headers,omitempty"`
	TokenJSONPath      string            `json:"token_json_path,omitempty"`
	ExpiresInJSONPath  string            `json:"expires_in_json_path,omitempty"`
	DefaultTTLSeconds  int               `json:"default_ttl_seconds,omitempty"`
	CSRFHeaderFromResp string            `json:"csrf_header_from_resp,omitempty"`
}

// AuthProfile represents a single B2B SaaS identity/session context (e.g., anonymous, tenant_a_member, tenant_b_admin).
type AuthProfile struct {
	Name           string            `json:"name"`
	TenantID       string            `json:"tenant_id,omitempty"`
	Role           string            `json:"role,omitempty"` // anonymous, readonly, member, billing, admin, owner
	AuthBearer     string            `json:"auth_token,omitempty"`
	APIKeyHeader   string            `json:"api_key_header,omitempty"`
	APIKeyValue    string            `json:"api_key_value,omitempty"`
	Cookies        map[string]string `json:"cookies,omitempty"`
	ExtraHeaders   map[string]string `json:"extra_headers,omitempty"`
	CSRFHeader     string            `json:"csrf_header,omitempty"`
	CSRFCookieName string            `json:"csrf_cookie_name,omitempty"`
	CSRFToken      string            `json:"csrf_token,omitempty"`
	TOTPSecret     string                   `json:"totp_secret,omitempty"`
	RefreshSpec    *TokenRefreshSpec        `json:"refresh_spec,omitempty"`
	BrowserLogin   *BrowserLoginAuthOptions `json:"browser_login,omitempty"`

	expiresAt      time.Time
	lastRecoveryAt time.Time
	etags          map[string]string
}

func stripBearerPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
		return strings.TrimSpace(trimmed[7:])
	}
	return trimmed
}

// UnmarshalJSON accepts both native AuthProfile JSON fields (auth_token, role, tenant_id)
// and stored-profile / MCP alias fields (secret_value, auth_type, header_name, bearer_token, role_label, tenant_label).
func (p *AuthProfile) UnmarshalJSON(data []byte) error {
	type authProfileAlias AuthProfile
	var alias authProfileAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	var extras struct {
		BearerToken string `json:"bearer_token"`
		Token       string `json:"token"`
		RoleLabel   string `json:"role_label"`
		TenantLabel string `json:"tenant_label"`
		AuthType    string `json:"auth_type"`
		HeaderName  string `json:"header_name"`
		SecretValue string `json:"secret_value"`
	}
	if err := json.Unmarshal(data, &extras); err != nil {
		return err
	}

	*p = AuthProfile(alias)
	if p.Role == "" && strings.TrimSpace(extras.RoleLabel) != "" {
		p.Role = extras.RoleLabel
	}
	if p.TenantID == "" && strings.TrimSpace(extras.TenantLabel) != "" {
		p.TenantID = extras.TenantLabel
	}
	if p.AuthBearer == "" {
		switch {
		case strings.TrimSpace(extras.BearerToken) != "":
			p.AuthBearer = stripBearerPrefix(extras.BearerToken)
		case strings.TrimSpace(extras.Token) != "":
			p.AuthBearer = stripBearerPrefix(extras.Token)
		}
	} else {
		p.AuthBearer = stripBearerPrefix(p.AuthBearer)
	}

	if secret := strings.TrimSpace(extras.SecretValue); secret != "" {
		authType := strings.ToLower(strings.TrimSpace(extras.AuthType))
		hdrName := strings.TrimSpace(extras.HeaderName)
		switch authType {
		case "", "bearer":
			if p.AuthBearer == "" {
				p.AuthBearer = stripBearerPrefix(secret)
			}
		case "api_key", "custom_header":
			if hdrName == "" {
				hdrName = "X-API-Key"
			}
			if p.APIKeyHeader == "" {
				p.APIKeyHeader = hdrName
			}
			if p.APIKeyValue == "" {
				p.APIKeyValue = secret
			}
		case "cookie":
			if p.ExtraHeaders == nil {
				p.ExtraHeaders = make(map[string]string)
			}
			if _, exists := p.ExtraHeaders["Cookie"]; !exists {
				p.ExtraHeaders["Cookie"] = secret
			}
		default:
			if hdrName == "" {
				hdrName = "Authorization"
			}
			if p.ExtraHeaders == nil {
				p.ExtraHeaders = make(map[string]string)
			}
			if _, exists := p.ExtraHeaders[hdrName]; !exists {
				p.ExtraHeaders[hdrName] = secret
			}
		}
	}
	return nil
}

// RedactedAuthProfile is a safe-for-evidence summary containing zero raw credentials.
type RedactedAuthProfile struct {
	Name          string   `json:"name"`
	TenantID      string   `json:"tenant_id,omitempty"`
	Role          string   `json:"role,omitempty"`
	HasBearer     bool     `json:"has_bearer"`
	HasAPIKey     bool     `json:"has_api_key"`
	CookieNames   []string `json:"cookie_names,omitempty"`
	HeaderNames   []string `json:"header_names,omitempty"`
	HasCSRF       bool     `json:"has_csrf"`
	AutoRefresh   bool     `json:"auto_refresh"`
	RefreshActive bool     `json:"refresh_active,omitempty"`
}

// AuthProfileManager manages multi-tenant/multi-role B2B SaaS sessions, cookie jars, CSRF tokens, and token refreshes.
type AuthProfileManager struct {
	mu       sync.RWMutex
	profiles map[string]*AuthProfile
	order    []string
}

// NewAuthProfileManager validates and initializes a thread-safe AuthProfileManager.
func NewAuthProfileManager(profiles []AuthProfile) (*AuthProfileManager, error) {
	mgr := &AuthProfileManager{
		profiles: make(map[string]*AuthProfile, len(profiles)),
		order:    make([]string, 0, len(profiles)),
	}
	for _, raw := range profiles {
		p := cloneAuthProfile(raw)
		if err := ValidateAuthProfile(&p); err != nil {
			return nil, err
		}
		if _, exists := mgr.profiles[p.Name]; exists {
			return nil, fmt.Errorf("duplicate auth profile name %q", p.Name)
		}
		mgr.profiles[p.Name] = &p
		mgr.order = append(mgr.order, p.Name)
	}
	return mgr, nil
}

func cloneAuthProfile(in AuthProfile) AuthProfile {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.TenantID = strings.TrimSpace(in.TenantID)
	out.Role = strings.ToLower(strings.TrimSpace(in.Role))
	if out.Role == "" {
		if strings.EqualFold(out.Name, "anonymous") || strings.EqualFold(out.Name, "anon") {
			out.Role = "anonymous"
		} else {
			out.Role = "member"
		}
	}
	if len(in.Cookies) > 0 {
		out.Cookies = make(map[string]string, len(in.Cookies))
		for k, v := range in.Cookies {
			out.Cookies[strings.TrimSpace(k)] = v
		}
	} else {
		out.Cookies = make(map[string]string)
	}
	if len(in.ExtraHeaders) > 0 {
		out.ExtraHeaders = make(map[string]string, len(in.ExtraHeaders))
		for k, v := range in.ExtraHeaders {
			out.ExtraHeaders[strings.TrimSpace(k)] = v
		}
	} else {
		out.ExtraHeaders = make(map[string]string)
	}
	if in.RefreshSpec != nil {
		rs := *in.RefreshSpec
		if len(in.RefreshSpec.Headers) > 0 {
			rs.Headers = make(map[string]string, len(in.RefreshSpec.Headers))
			for k, v := range in.RefreshSpec.Headers {
				rs.Headers[strings.TrimSpace(k)] = v
			}
		}
		out.RefreshSpec = &rs
	}
	if in.BrowserLogin != nil {
		bl := *in.BrowserLogin
		out.BrowserLogin = &bl
	}
	out.etags = make(map[string]string)
	for k, v := range in.etags {
		out.etags[k] = v
	}
	return out
}

// ValidateAuthProfile enforces strict CRLF/header-injection and input sanity rules on a profile.
func ValidateAuthProfile(p *AuthProfile) error {
	if p == nil || p.Name == "" {
		return fmt.Errorf("auth profile name is required")
	}
	if HasHTTPControlOrSpace(p.Name) {
		return fmt.Errorf("auth profile name %q contains invalid characters", p.Name)
	}
	if p.AuthBearer != "" && HasHTTPControlOrSpace(p.AuthBearer) {
		return fmt.Errorf("auth profile %q bearer token contains invalid control or whitespace characters", p.Name)
	}
	if p.APIKeyHeader != "" && HasHTTPControlOrSpace(p.APIKeyHeader) {
		return fmt.Errorf("auth profile %q api_key_header contains invalid characters", p.Name)
	}
	if p.APIKeyValue != "" && HasCRLFOrCtrl(p.APIKeyValue) {
		return fmt.Errorf("auth profile %q api_key_value contains invalid control characters", p.Name)
	}
	if p.CSRFHeader != "" && HasHTTPControlOrSpace(p.CSRFHeader) {
		return fmt.Errorf("auth profile %q csrf_header contains invalid characters", p.Name)
	}
	if p.CSRFCookieName != "" && HasHTTPControlOrSpace(p.CSRFCookieName) {
		return fmt.Errorf("auth profile %q csrf_cookie_name contains invalid characters", p.Name)
	}
	if p.CSRFToken != "" && HasCRLFOrCtrl(p.CSRFToken) {
		return fmt.Errorf("auth profile %q csrf_token contains invalid control characters", p.Name)
	}
	for k, v := range p.Cookies {
		if k == "" || HasHTTPControlOrSpace(k) || HasCRLFOrCtrl(v) {
			return fmt.Errorf("auth profile %q has invalid cookie %q", p.Name, k)
		}
	}
	for k, v := range p.ExtraHeaders {
		if k == "" || HasHTTPControlOrSpace(k) || HasCRLFOrCtrl(v) {
			return fmt.Errorf("auth profile %q has invalid header %q", p.Name, k)
		}
	}
	if p.RefreshSpec != nil {
		rs := p.RefreshSpec
		rs.Path = strings.TrimSpace(rs.Path)
		if rs.Path == "" || !strings.HasPrefix(rs.Path, "/") || HasHTTPControlOrSpace(rs.Path) {
			return fmt.Errorf("auth profile %q refresh_spec.path must be a safe /-prefixed path", p.Name)
		}
		if rs.Method == "" {
			rs.Method = http.MethodPost
		}
		rs.Method = strings.ToUpper(strings.TrimSpace(rs.Method))
		if rs.ContentType == "" {
			rs.ContentType = "application/json"
		}
		for k, v := range rs.Headers {
			if k == "" || HasHTTPControlOrSpace(k) || HasCRLFOrCtrl(v) {
				return fmt.Errorf("auth profile %q refresh_spec has invalid header %q", p.Name, k)
			}
		}
	}
	return nil
}

// BindProfile validates and inserts or updates a profile in the manager thread-safely.
func (m *AuthProfileManager) BindProfile(raw AuthProfile) error {
	p := cloneAuthProfile(raw)
	if err := ValidateAuthProfile(&p); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.profiles[p.Name]; !exists {
		m.order = append(m.order, p.Name)
	}
	m.profiles[p.Name] = &p
	return nil
}

// Get returns a copy of the named profile.
func (m *AuthProfileManager) Get(name string) (AuthProfile, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.profiles[name]
	if !ok {
		return AuthProfile{}, false
	}
	return cloneAuthProfile(*p), true
}

// Names returns profile names in deterministic registration order.
func (m *AuthProfileManager) Names() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.order))
	copy(out, m.order)
	return out
}

// RefreshProfile executes the configured TokenRefreshSpec and updates the profile's token, cookies, and CSRF state.
func (m *AuthProfileManager) RefreshProfile(ctx context.Context, name string, client *http.Client, baseURL string) error {
	m.mu.RLock()
	p, ok := m.profiles[name]
	if !ok {
		m.mu.RUnlock()
		return fmt.Errorf("unknown auth profile %q", name)
	}
	if p.RefreshSpec == nil {
		m.mu.RUnlock()
		return nil
	}
	rs := *p.RefreshSpec
	existingCookies := make(map[string]string, len(p.Cookies))
	for k, v := range p.Cookies {
		existingCookies[k] = v
	}
	m.mu.RUnlock()

	if client == nil {
		return fmt.Errorf("http client is required to refresh auth profile %q", name)
	}

	reqURL := strings.TrimRight(baseURL, "/") + rs.Path
	var bodyReader io.Reader
	if rs.Body != "" {
		bodyReader = bytes.NewBufferString(rs.Body)
	}
	req, err := http.NewRequestWithContext(ctx, rs.Method, reqURL, bodyReader)
	if err != nil {
		return fmt.Errorf("auth profile %q refresh request build: %w", name, err)
	}
	req.Header.Set("User-Agent", "Ric0-WebProbe-AuthManager/1.0")
	req.Header.Set("Accept", "application/json, */*")
	if rs.Body != "" && rs.ContentType != "" {
		req.Header.Set("Content-Type", rs.ContentType)
	}
	for k, v := range rs.Headers {
		req.Header.Set(k, v)
	}
	if len(existingCookies) > 0 {
		req.Header.Set("Cookie", formatCookieJar(existingCookies))
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("auth profile %q refresh request failed: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("auth profile %q refresh returned HTTP %d", name, resp.StatusCode)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	target, exists := m.profiles[name]
	if !exists {
		return fmt.Errorf("auth profile %q removed during refresh", name)
	}

	// Capture rotated Set-Cookie headers.
	for _, sc := range resp.Cookies() {
		if sc.Name != "" && !HasHTTPControlOrSpace(sc.Name) && !HasCRLFOrCtrl(sc.Value) {
			target.Cookies[sc.Name] = sc.Value
		}
	}
	// Capture CSRF header if specified.
	if rs.CSRFHeaderFromResp != "" {
		if hv := strings.TrimSpace(resp.Header.Get(rs.CSRFHeaderFromResp)); hv != "" && !HasCRLFOrCtrl(hv) {
			target.CSRFToken = hv
		}
	}
	// Extract bearer token from JSON path if configured.
	if rs.TokenJSONPath != "" {
		if tok, ok := ExtractJSONDotPath(respBody, rs.TokenJSONPath); ok && tok != "" && !HasHTTPControlOrSpace(tok) {
			target.AuthBearer = tok
		} else {
			return fmt.Errorf("auth profile %q refresh response missing token at JSON path %q", name, rs.TokenJSONPath)
		}
	}
	// Compute expiry.
	ttl := rs.DefaultTTLSeconds
	if ttl <= 0 {
		ttl = 300
	}
	if rs.ExpiresInJSONPath != "" {
		if expStr, ok := ExtractJSONDotPath(respBody, rs.ExpiresInJSONPath); ok {
			if parsed, pErr := strconv.Atoi(strings.TrimSpace(expStr)); pErr == nil && parsed > 0 {
				ttl = parsed
			}
		}
	}
	target.expiresAt = time.Now().Add(time.Duration(ttl) * time.Second)
	return nil
}

// ApplyToRequest ensures the profile is fresh (refreshing if needed) and injects auth headers, cookies, and CSRF tokens.
func (m *AuthProfileManager) ApplyToRequest(ctx context.Context, name string, req *http.Request, client *http.Client, baseURL string) error {
	m.mu.RLock()
	p, ok := m.profiles[name]
	if !ok {
		m.mu.RUnlock()
		return fmt.Errorf("unknown auth profile %q", name)
	}
	needsRefresh := p.RefreshSpec != nil && (p.expiresAt.IsZero() || time.Now().Add(15*time.Second).After(p.expiresAt))
	m.mu.RUnlock()

	if needsRefresh {
		if err := m.RefreshProfile(ctx, name, client, baseURL); err != nil {
			return err
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok = m.profiles[name]
	if !ok {
		return fmt.Errorf("unknown auth profile %q", name)
	}

	if p.AuthBearer != "" {
		req.Header.Set("Authorization", "Bearer "+p.AuthBearer)
	}
	if p.APIKeyHeader != "" && p.APIKeyValue != "" {
		req.Header.Set(p.APIKeyHeader, p.APIKeyValue)
	}
	if len(p.Cookies) > 0 {
		req.Header.Set("Cookie", formatCookieJar(p.Cookies))
	}
	// Inject CSRF token either from explicit CSRFToken or mirrored from CSRFCookieName.
	if p.CSRFHeader != "" {
		csrfVal := p.CSRFToken
		if csrfVal == "" && p.CSRFCookieName != "" {
			csrfVal = p.Cookies[p.CSRFCookieName]
		}
		if csrfVal != "" {
			req.Header.Set(p.CSRFHeader, csrfVal)
		}
	}
	for k, v := range p.ExtraHeaders {
		req.Header.Set(k, v)
	}
	return nil
}

// CaptureResponseCookies updates a profile's cookie jar with any Set-Cookie headers returned by the target.
func (m *AuthProfileManager) CaptureResponseCookies(name string, resp *http.Response) {
	m.CaptureResponseState(name, "", resp)
}

// CaptureResponseState updates a profile's cookie jar, rotated CSRF token, and per-path ETag cache from a target response.
func (m *AuthProfileManager) CaptureResponseState(name string, reqPath string, resp *http.Response) {
	if resp == nil {
		return
	}
	cookies := resp.Cookies()
	etagVal := strings.TrimSpace(resp.Header.Get("ETag"))
	if HasCRLFOrCtrl(etagVal) {
		etagVal = ""
	}
	normPath := strings.SplitN(strings.TrimSpace(reqPath), "?", 2)[0]

	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[name]
	if !ok {
		return
	}
	for _, sc := range cookies {
		if sc.Name != "" && !HasHTTPControlOrSpace(sc.Name) && !HasCRLFOrCtrl(sc.Value) {
			p.Cookies[sc.Name] = sc.Value
		}
	}
	// Capture rotated CSRF response header if configured.
	csrfRespHdr := ""
	if p.RefreshSpec != nil && p.RefreshSpec.CSRFHeaderFromResp != "" {
		csrfRespHdr = p.RefreshSpec.CSRFHeaderFromResp
	} else if p.CSRFHeader != "" {
		csrfRespHdr = p.CSRFHeader
	}
	if csrfRespHdr != "" {
		if hv := strings.TrimSpace(resp.Header.Get(csrfRespHdr)); hv != "" && !HasCRLFOrCtrl(hv) {
			p.CSRFToken = hv
		}
	}
	// Store per-path ETag for optimistic-locking (If-Match) state transitions.
	if normPath != "" && etagVal != "" {
		if p.etags == nil {
			p.etags = make(map[string]string)
		}
		if len(p.etags) < 128 {
			p.etags[normPath] = etagVal
		}
	}
}

// GetETag returns the last captured ETag for a given profile and request path.
func (m *AuthProfileManager) GetETag(name, reqPath string) string {
	normPath := strings.SplitN(strings.TrimSpace(reqPath), "?", 2)[0]
	if normPath == "" {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.profiles[name]
	if !ok || p.etags == nil {
		return ""
	}
	return p.etags[normPath]
}

// DoWithProfile executes an HTTP request with automatic auth/CSRF/cookie/ETag injection, captures rotated
// session state, and performs a bounded single reactive refresh+retry on HTTP 401 when RefreshSpec is configured.
func (m *AuthProfileManager) DoWithProfile(
	ctx context.Context,
	name string,
	client *http.Client,
	baseURL string,
	method string,
	reqPath string,
	headers map[string]string,
	body string,
	useETag bool,
) (*http.Response, bool, error) {
	if client == nil {
		return nil, false, fmt.Errorf("http client is required")
	}

	buildReq := func() (*http.Request, error) {
		var bodyReader io.Reader
		if body != "" {
			bodyReader = bytes.NewBufferString(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+reqPath, bodyReader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Ric0-WebProbe-Stateful/1.0")
		if body != "" && headerLookupCI(headers, "Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if err := m.ApplyToRequest(ctx, name, req, client, baseURL); err != nil {
			return nil, err
		}
		if useETag {
			if etag := m.GetETag(name, reqPath); etag != "" && req.Header.Get("If-Match") == "" {
				req.Header.Set("If-Match", etag)
			}
		}
		for hk, hv := range headers {
			req.Header.Set(hk, hv)
		}
		return req, nil
	}

	req, err := buildReq()
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}

	// Reactive single-retry refresh on HTTP 401 Unauthorized or 302 login redirect.
	refreshed := false
	if IsSessionExpiredResponse(resp) {
		if recovered, rErr := m.RecoverSessionIfNeeded(ctx, name, resp, client, baseURL); recovered && rErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			refreshed = true
			retryReq, bErr := buildReq()
			if bErr != nil {
				return nil, true, bErr
			}
			resp, err = client.Do(retryReq)
			if err != nil {
				return nil, true, err
			}
		}
	}

	m.CaptureResponseState(name, reqPath, resp)
	return resp, refreshed, nil
}

// IsSessionExpiredResponse returns true on HTTP 401 or a 302/303/307 redirect to a login/auth page.
func IsSessionExpiredResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return true
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusTemporaryRedirect {
		loc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Location")))
		if loc != "" && (strings.Contains(loc, "/login") || strings.Contains(loc, "/signin") ||
			strings.Contains(loc, "/auth") || strings.Contains(loc, "/sso") || strings.Contains(loc, "/oauth")) {
			return true
		}
	}
	return false
}

// RecoverSessionIfNeeded refreshes or re-acquires credentials via RefreshSpec or BrowserLogin on session expiry.
func (m *AuthProfileManager) RecoverSessionIfNeeded(ctx context.Context, name string, resp *http.Response, client *http.Client, baseURL string) (bool, error) {
	if !IsSessionExpiredResponse(resp) {
		return false, nil
	}
	m.mu.Lock()
	p, ok := m.profiles[name]
	if !ok {
		m.mu.Unlock()
		return false, fmt.Errorf("unknown auth profile %q", name)
	}
	hasRefresh := p.RefreshSpec != nil
	var browserCfg *BrowserLoginAuthOptions
	if p.BrowserLogin != nil {
		cp := *p.BrowserLogin
		browserCfg = &cp
	}
	recentlyRecovered := !p.lastRecoveryAt.IsZero() && time.Since(p.lastRecoveryAt) < 2*time.Second
	if !hasRefresh && browserCfg == nil {
		m.mu.Unlock()
		return false, nil
	}
	if recentlyRecovered {
		m.mu.Unlock()
		return true, nil
	}
	p.lastRecoveryAt = time.Now()
	m.mu.Unlock()

	if hasRefresh {
		if err := m.RefreshProfile(ctx, name, client, baseURL); err != nil {
			return false, err
		}
		return true, nil
	}
	acq, err := AcquireBrowserAuthProfile(ctx, *browserCfg, m)
	if err != nil || acq == nil {
		return false, err
	}
	m.mu.Lock()
	if cur, exists := m.profiles[name]; exists {
		if acq.Profile.AuthBearer != "" {
			cur.AuthBearer = acq.Profile.AuthBearer
		}
		for k, v := range acq.Profile.Cookies {
			cur.Cookies[k] = v
		}
		if acq.Profile.CSRFToken != "" {
			cur.CSRFToken = acq.Profile.CSRFToken
		}
	}
	m.mu.Unlock()
	return true, nil
}

// DoRequestWithRecovery applies auth profile credentials, executes req via execClient,
// and performs a single mid-scan session recovery + retry if a 401 or login redirect occurs.
func (m *AuthProfileManager) DoRequestWithRecovery(
	ctx context.Context,
	name string,
	req *http.Request,
	bodySnapshot []byte,
	execClient *http.Client,
	refreshClient *http.Client,
	baseURL string,
) (*http.Response, error) {
	if m != nil && name != "" {
		if err := m.ApplyToRequest(ctx, name, req, refreshClient, baseURL); err != nil {
			return nil, err
		}
	}
	resp, err := execClient.Do(req)
	if err != nil {
		return nil, err
	}
	if m != nil && name != "" && IsSessionExpiredResponse(resp) {
		if recovered, rErr := m.RecoverSessionIfNeeded(ctx, name, resp, refreshClient, baseURL); recovered && rErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			retryReq := req.Clone(ctx)
			retryReq.Header = req.Header.Clone()
			if bodySnapshot != nil {
				retryReq.Body = io.NopCloser(bytes.NewReader(bodySnapshot))
				retryReq.ContentLength = int64(len(bodySnapshot))
			}
			if err := m.ApplyToRequest(ctx, name, retryReq, refreshClient, baseURL); err == nil {
				return execClient.Do(retryReq)
			}
		}
	}
	return resp, nil
}

// RedactedSnapshot returns credential-free metadata for signed evidence artifacts.
func (m *AuthProfileManager) RedactedSnapshot() []RedactedAuthProfile {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RedactedAuthProfile, 0, len(m.order))
	for _, name := range m.order {
		p := m.profiles[name]
		cookieNames := make([]string, 0, len(p.Cookies))
		for k := range p.Cookies {
			cookieNames = append(cookieNames, k)
		}
		sort.Strings(cookieNames)
		headerNames := make([]string, 0, len(p.ExtraHeaders))
		for k := range p.ExtraHeaders {
			headerNames = append(headerNames, k)
		}
		sort.Strings(headerNames)
		out = append(out, RedactedAuthProfile{
			Name:          p.Name,
			TenantID:      p.TenantID,
			Role:          p.Role,
			HasBearer:     p.AuthBearer != "",
			HasAPIKey:     p.APIKeyHeader != "" && p.APIKeyValue != "",
			CookieNames:   cookieNames,
			HeaderNames:   headerNames,
			HasCSRF:       p.CSRFHeader != "" && (p.CSRFToken != "" || p.CSRFCookieName != ""),
			AutoRefresh:   p.RefreshSpec != nil,
			RefreshActive: !p.expiresAt.IsZero() && time.Now().Before(p.expiresAt),
		})
	}
	return out
}

// Zeroize clears all sensitive tokens, API keys, cookies, and refresh bodies from memory (GEMINI.md zero-residue).
func (m *AuthProfileManager) Zeroize() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.profiles {
		p.AuthBearer = ""
		p.APIKeyValue = ""
		p.CSRFToken = ""
		p.TOTPSecret = ""
		for k := range p.Cookies {
			delete(p.Cookies, k)
		}
		for k := range p.ExtraHeaders {
			delete(p.ExtraHeaders, k)
		}
		for k := range p.etags {
			delete(p.etags, k)
		}
		if p.RefreshSpec != nil {
			p.RefreshSpec.Body = ""
			for k := range p.RefreshSpec.Headers {
				delete(p.RefreshSpec.Headers, k)
			}
		}
		p.expiresAt = time.Time{}
	}
}

func formatCookieJar(cookies map[string]string) string {
	keys := make([]string, 0, len(cookies))
	for k := range cookies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+cookies[k])
	}
	return strings.Join(parts, "; ")
}

// TLSClientOptions configures optional strict X.509 certificate verification and custom CA roots.
// When StrictTLS is false and CACertPEM is empty, authorized internal/staging targets accept
// self-signed certificates; setting StrictTLS=true or supplying CACertPEM enforces verification.
type TLSClientOptions struct {
	ServerName string `json:"server_name,omitempty"`
	StrictTLS  bool   `json:"strict_tls,omitempty"`
	CACertPEM  string `json:"ca_cert_pem,omitempty"`
}

// NewWebProbeHTTPClientWithTLS builds a full TLS + HTTP/1.1 + HTTP/2 client that never follows redirects automatically.
func NewWebProbeHTTPClientWithTLS(
	timeout time.Duration,
	enableHTTP2 bool,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	tlsOpts *TLSClientOptions,
) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 - default for internal/staging labs unless StrictTLS or CACertPEM is set
		MinVersion:         tls.VersionTLS12,
	}
	if tlsOpts != nil {
		if sn := strings.TrimSpace(tlsOpts.ServerName); sn != "" {
			tlsCfg.ServerName = sn
		}
		if pemStr := strings.TrimSpace(tlsOpts.CACertPEM); pemStr != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(pemStr)) {
				return nil, fmt.Errorf("INVALID_PARAMETER_REJECTED: ca_cert_pem contains no valid PEM certificates")
			}
			tlsCfg.RootCAs = pool
			tlsCfg.InsecureSkipVerify = false
		} else if tlsOpts.StrictTLS {
			tlsCfg.InsecureSkipVerify = false
		}
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     enableHTTP2,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext:           dialContext,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// NewWebProbeHTTPClient builds a full TLS + HTTP/1.1 + HTTP/2 client that never follows redirects automatically.
func NewWebProbeHTTPClient(timeout time.Duration, enableHTTP2 bool, dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	client, _ := NewWebProbeHTTPClientWithTLS(timeout, enableHTTP2, dialContext, nil)
	return client
}
