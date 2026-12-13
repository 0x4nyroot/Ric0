package webprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// BrowserLoginAuthOptions configures interactive browser/OIDC login via DOM Sidecar
// and automatic binding into a Go AuthProfile.
type BrowserLoginAuthOptions struct {
	SidecarURL        string   `json:"sidecar_url"`
	TargetHost        string   `json:"target_host"`
	TargetPort        int      `json:"target_port,omitempty"`
	UseTLS            bool     `json:"use_tls,omitempty"`
	StrictTLS         bool     `json:"strict_tls,omitempty"`
	CACertPEM         string   `json:"ca_cert_pem,omitempty"`
	LoginURL          string   `json:"login_url,omitempty"`
	LoginPath         string   `json:"login_path,omitempty"`
	AllowedHosts      []string `json:"allowed_hosts,omitempty"`
	Username          string   `json:"username,omitempty"`
	Password          string   `json:"password,omitempty"`
	TOTPSecret        string   `json:"totp_secret,omitempty"`
	TOTPCode          string   `json:"totp_code,omitempty"`
	UsernameSelector  string   `json:"username_selector,omitempty"`
	PasswordSelector  string   `json:"password_selector,omitempty"`
	SubmitSelector    string   `json:"submit_selector,omitempty"`
	WaitForURLPattern string   `json:"wait_for_url_pattern,omitempty"`
	UseHeadless       *bool    `json:"use_headless,omitempty"`
	ProfileName       string   `json:"profile_name,omitempty"`
	TenantID          string   `json:"tenant_id,omitempty"`
	Role              string   `json:"role,omitempty"`
	CSRFHeader        string   `json:"csrf_header,omitempty"`
	TimeoutSec        int      `json:"timeout_seconds,omitempty"`
}

// AcquiredAuthSessionResult holds the resulting AuthProfile (for runtime use) and a redacted summary.
type AcquiredAuthSessionResult struct {
	Mode              string              `json:"mode"`
	FinalURL          string              `json:"final_url,omitempty"`
	TokenEndpoint     string              `json:"token_endpoint,omitempty"`
	Profile           AuthProfile         `json:"-"`
	RedactedProfile   RedactedAuthProfile `json:"redacted_profile"`
	StorageKeysFound  []string            `json:"storage_keys_found,omitempty"`
	AutoRefreshBound  bool                `json:"auto_refresh_bound"`
	AuthorizationCode string              `json:"-"`
}

type sidecarBrowserLoginResp struct {
	Status            string            `json:"status"`
	Mode              string            `json:"mode"`
	FinalURL          string            `json:"final_url"`
	BearerToken       string            `json:"bearer_token"`
	IDToken           string            `json:"id_token"`
	AuthorizationCode string            `json:"authorization_code"`
	Cookies           map[string]string `json:"cookies"`
	CSRFToken         string            `json:"csrf_token"`
	CSRFCookieName    string            `json:"csrf_cookie_name"`
	StorageKeysFound  []string          `json:"storage_keys_found"`
	Error             string            `json:"error"`
}

// AcquireBrowserAuthProfile drives interactive browser/OIDC login via services/dom-sidecar
// and returns a validated AuthProfile bound with cookies, bearer token, and CSRF state.
func AcquireBrowserAuthProfile(ctx context.Context, opts BrowserLoginAuthOptions, mgr *AuthProfileManager) (*AcquiredAuthSessionResult, error) {
	sidecarURL := strings.TrimRight(strings.TrimSpace(opts.SidecarURL), "/")
	if sidecarURL == "" {
		return nil, fmt.Errorf("DOM_SIDECAR_UNAVAILABLE: sidecar_url is required")
	}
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
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}
	if opts.LoginPath != "" && HasHTTPControlOrSpace(opts.LoginPath) {
		return nil, fmt.Errorf("invalid login_path")
	}
	if opts.LoginURL != "" && HasCRLFOrCtrl(opts.LoginURL) {
		return nil, fmt.Errorf("invalid login_url")
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 60 {
		timeout = 20
	}

	useHeadless := true
	if opts.UseHeadless != nil {
		useHeadless = *opts.UseHeadless
	}

	totpCode := strings.TrimSpace(opts.TOTPCode)
	if totpCode == "" && strings.TrimSpace(opts.TOTPSecret) != "" {
		generated, gErr := GenerateTOTP(opts.TOTPSecret, time.Now().UTC(), 6, 30, "SHA1")
		if gErr != nil {
			return nil, fmt.Errorf("failed generating TOTP code: %w", gErr)
		}
		totpCode = generated
	}

	reqPayload := map[string]any{
		"target_host":          normHost,
		"target_port":          port,
		"use_tls":              opts.UseTLS,
		"strict_tls":           opts.StrictTLS,
		"ca_cert_pem":          opts.CACertPEM,
		"login_url":            opts.LoginURL,
		"login_path":           opts.LoginPath,
		"allowed_hosts":        opts.AllowedHosts,
		"username":             opts.Username,
		"password":             opts.Password,
		"totp_code":            totpCode,
		"username_selector":    opts.UsernameSelector,
		"password_selector":    opts.PasswordSelector,
		"submit_selector":      opts.SubmitSelector,
		"wait_for_url_pattern": opts.WaitForURLPattern,
		"use_headless":         useHeadless,
		"timeout_ms":           timeout * 1000,
	}
	rawBody, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, sidecarURL+"/v1/auth/browser-login", bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: time.Duration(timeout) * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("browser-login sidecar request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	var parsed sidecarBrowserLoginResp
	if uErr := json.Unmarshal(respBytes, &parsed); uErr != nil {
		return nil, fmt.Errorf("invalid browser-login sidecar JSON: %w", uErr)
	}
	if resp.StatusCode >= 400 || parsed.Error != "" {
		return nil, fmt.Errorf("browser-login rejected (%d): %s", resp.StatusCode, parsed.Error)
	}

	profName := strings.TrimSpace(opts.ProfileName)
	if profName == "" {
		profName = "browser_session"
	}
	csrfHeader := strings.TrimSpace(opts.CSRFHeader)
	if csrfHeader == "" && (parsed.CSRFToken != "" || parsed.CSRFCookieName != "") {
		csrfHeader = "X-CSRF-Token"
	}

	bearer := strings.TrimSpace(parsed.BearerToken)
	if bearer == "" {
		bearer = strings.TrimSpace(parsed.IDToken)
	}

	prof := AuthProfile{
		Name:           profName,
		TenantID:       strings.TrimSpace(opts.TenantID),
		Role:           strings.TrimSpace(opts.Role),
		AuthBearer:     bearer,
		Cookies:        parsed.Cookies,
		CSRFHeader:     csrfHeader,
		CSRFCookieName: parsed.CSRFCookieName,
		CSRFToken:      parsed.CSRFToken,
		TOTPSecret:     strings.TrimSpace(opts.TOTPSecret),
	}
	if err := ValidateAuthProfile(&prof); err != nil {
		return nil, err
	}
	if mgr != nil {
		if err := mgr.BindProfile(prof); err != nil {
			return nil, err
		}
	}

	tmpMgr, _ := NewAuthProfileManager([]AuthProfile{prof})
	var redacted RedactedAuthProfile
	if tmpMgr != nil {
		snaps := tmpMgr.RedactedSnapshot()
		if len(snaps) > 0 {
			redacted = snaps[0]
		}
		tmpMgr.Zeroize()
	}

	return &AcquiredAuthSessionResult{
		Mode:              parsed.Mode,
		FinalURL:          parsed.FinalURL,
		Profile:           prof,
		RedactedProfile:   redacted,
		StorageKeysFound:  parsed.StorageKeysFound,
		AuthorizationCode: parsed.AuthorizationCode,
	}, nil
}

// OAuth2PKCEOptions configures pure-Go OAuth2/OIDC Authorization Code + PKCE S256
// or Client Credentials / Resource Owner token acquisition and AuthProfile binding.
type OAuth2PKCEOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port,omitempty"`
	UseTLS            bool                                                              `json:"use_tls,omitempty"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	GrantType         string                                                            `json:"grant_type,omitempty"` // authorization_code (default), client_credentials, password
	DiscoveryPath     string                                                            `json:"discovery_path,omitempty"`
	AuthorizePath     string                                                            `json:"authorize_path,omitempty"`
	TokenPath         string                                                            `json:"token_path,omitempty"`
	ClientID          string                                                            `json:"client_id"`
	ClientSecret      string                                                            `json:"client_secret,omitempty"`
	RedirectURI       string                                                            `json:"redirect_uri,omitempty"`
	Scope             string                                                            `json:"scope,omitempty"`
	AuthCode          string                                                            `json:"auth_code,omitempty"`
	CodeVerifier      string                                                            `json:"code_verifier,omitempty"`
	SessionCookie     string                                                            `json:"session_cookie,omitempty"`
	ProfileName       string                                                            `json:"profile_name,omitempty"`
	TenantID          string                                                            `json:"tenant_id,omitempty"`
	Role              string                                                            `json:"role,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// AcquireOAuth2PKCEProfile executes OIDC discovery (if needed), PKCE S256 authorization code
// exchange or client credentials grant, and returns a live AuthProfile with RefreshSpec bound.
func AcquireOAuth2PKCEProfile(ctx context.Context, opts OAuth2PKCEOptions, mgr *AuthProfileManager) (*AcquiredAuthSessionResult, error) {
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
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}
	if strings.TrimSpace(opts.ClientID) == "" {
		return nil, fmt.Errorf("client_id is required")
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 60 {
		timeout = 15
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeout)*time.Second,
		true,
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

	authPath := strings.TrimSpace(opts.AuthorizePath)
	tokenPath := strings.TrimSpace(opts.TokenPath)
	if authPath == "" || tokenPath == "" {
		discPath := strings.TrimSpace(opts.DiscoveryPath)
		if discPath == "" {
			discPath = "/.well-known/openid-configuration"
		}
		if dReq, dErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+discPath, nil); dErr == nil {
			if dResp, rErr := client.Do(dReq); rErr == nil {
				dBytes, _ := io.ReadAll(io.LimitReader(dResp.Body, 256*1024))
				_ = dResp.Body.Close()
				if dResp.StatusCode == http.StatusOK {
					var meta struct {
						AuthorizationEndpoint string `json:"authorization_endpoint"`
						TokenEndpoint         string `json:"token_endpoint"`
					}
					if json.Unmarshal(dBytes, &meta) == nil {
						if authPath == "" && meta.AuthorizationEndpoint != "" {
							authPath = extractSameOriginPath(meta.AuthorizationEndpoint)
						}
						if tokenPath == "" && meta.TokenEndpoint != "" {
							tokenPath = extractSameOriginPath(meta.TokenEndpoint)
						}
					}
				}
			}
		}
	}
	if tokenPath == "" {
		tokenPath = "/oauth/token"
	}
	if authPath == "" {
		authPath = "/oauth/authorize"
	}

	grantType := strings.ToLower(strings.TrimSpace(opts.GrantType))
	if grantType == "" {
		grantType = "authorization_code"
	}

	form := url.Values{}
	form.Set("client_id", opts.ClientID)
	if opts.ClientSecret != "" {
		form.Set("client_secret", opts.ClientSecret)
	}
	if opts.Scope != "" {
		form.Set("scope", opts.Scope)
	}

	switch grantType {
	case "client_credentials":
		form.Set("grant_type", "client_credentials")
	case "authorization_code":
		code := strings.TrimSpace(opts.AuthCode)
		verifier := strings.TrimSpace(opts.CodeVerifier)
		redirectURI := strings.TrimSpace(opts.RedirectURI)
		if redirectURI == "" {
			redirectURI = baseURL + "/oauth/callback"
		}
		if code == "" {
			verifier, challenge, state, pErr := generatePKCES256()
			if pErr != nil {
				return nil, pErr
			}
			q := url.Values{}
			q.Set("response_type", "code")
			q.Set("client_id", opts.ClientID)
			q.Set("redirect_uri", redirectURI)
			q.Set("code_challenge", challenge)
			q.Set("code_challenge_method", "S256")
			q.Set("state", state)
			if opts.Scope != "" {
				q.Set("scope", opts.Scope)
			}
			authReq, aErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+authPath+"?"+q.Encode(), nil)
			if aErr != nil {
				return nil, aErr
			}
			if opts.SessionCookie != "" && !HasCRLFOrCtrl(opts.SessionCookie) {
				authReq.Header.Set("Cookie", opts.SessionCookie)
			}
			authResp, aDoErr := client.Do(authReq)
			if aDoErr != nil {
				return nil, fmt.Errorf("oauth2 authorize request failed: %w", aDoErr)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(authResp.Body, 64*1024))
			_ = authResp.Body.Close()

			loc := authResp.Header.Get("Location")
			if loc == "" {
				return nil, fmt.Errorf("oauth2 authorize endpoint returned HTTP %d without redirect Location", authResp.StatusCode)
			}
			parsedLoc, lErr := url.Parse(loc)
			if lErr != nil {
				return nil, fmt.Errorf("invalid authorize redirect Location %q: %w", loc, lErr)
			}
			if gotState := parsedLoc.Query().Get("state"); gotState != "" && gotState != state {
				return nil, fmt.Errorf("oauth2 state mismatch in callback")
			}
			code = parsedLoc.Query().Get("code")
			if code == "" {
				return nil, fmt.Errorf("oauth2 authorize redirect missing authorization code")
			}
			opts.CodeVerifier = verifier
		} else if verifier == "" {
			verifier = opts.CodeVerifier
		}
		form.Set("grant_type", "authorization_code")
		form.Set("code", code)
		form.Set("redirect_uri", redirectURI)
		if opts.CodeVerifier != "" {
			form.Set("code_verifier", opts.CodeVerifier)
		} else if verifier != "" {
			form.Set("code_verifier", verifier)
		}
	default:
		return nil, fmt.Errorf("unsupported grant_type %q", grantType)
	}

	tokReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Accept", "application/json")
	tokResp, err := client.Do(tokReq)
	if err != nil {
		return nil, fmt.Errorf("oauth2 token exchange failed: %w", err)
	}
	defer func() { _ = tokResp.Body.Close() }()

	tokBytes, _ := io.ReadAll(io.LimitReader(tokResp.Body, 256*1024))
	if tokResp.StatusCode < 200 || tokResp.StatusCode >= 300 {
		return nil, fmt.Errorf("oauth2 token endpoint returned HTTP %d", tokResp.StatusCode)
	}

	var tokJSON struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(tokBytes, &tokJSON); err != nil {
		return nil, fmt.Errorf("invalid oauth2 token JSON: %w", err)
	}
	bearer := strings.TrimSpace(tokJSON.AccessToken)
	if bearer == "" {
		bearer = strings.TrimSpace(tokJSON.IDToken)
	}
	if bearer == "" {
		return nil, fmt.Errorf("oauth2 token response missing access_token")
	}

	profName := strings.TrimSpace(opts.ProfileName)
	if profName == "" {
		profName = "oauth2_session"
	}

	var refreshSpec *TokenRefreshSpec
	if tokJSON.RefreshToken != "" && strings.HasPrefix(tokenPath, "/") {
		rfForm := url.Values{}
		rfForm.Set("grant_type", "refresh_token")
		rfForm.Set("refresh_token", tokJSON.RefreshToken)
		rfForm.Set("client_id", opts.ClientID)
		if opts.ClientSecret != "" {
			rfForm.Set("client_secret", opts.ClientSecret)
		}
		ttl := tokJSON.ExpiresIn
		if ttl <= 0 {
			ttl = 300
		}
		refreshSpec = &TokenRefreshSpec{
			Method:            http.MethodPost,
			Path:              tokenPath,
			ContentType:       "application/x-www-form-urlencoded",
			Body:              rfForm.Encode(),
			TokenJSONPath:     "access_token",
			ExpiresInJSONPath: "expires_in",
			DefaultTTLSeconds: ttl,
		}
	}

	ttl := tokJSON.ExpiresIn
	if ttl <= 0 {
		ttl = 300
	}
	prof := AuthProfile{
		Name:        profName,
		TenantID:    strings.TrimSpace(opts.TenantID),
		Role:        strings.TrimSpace(opts.Role),
		AuthBearer:  bearer,
		RefreshSpec: refreshSpec,
		expiresAt:   time.Now().Add(time.Duration(ttl) * time.Second),
	}
	if err := ValidateAuthProfile(&prof); err != nil {
		return nil, err
	}
	if mgr != nil {
		if err := mgr.BindProfile(prof); err != nil {
			return nil, err
		}
	}

	tmpMgr, _ := NewAuthProfileManager([]AuthProfile{prof})
	var redacted RedactedAuthProfile
	if tmpMgr != nil {
		snaps := tmpMgr.RedactedSnapshot()
		if len(snaps) > 0 {
			redacted = snaps[0]
		}
		tmpMgr.Zeroize()
	}

	return &AcquiredAuthSessionResult{
		Mode:             "oauth2_" + grantType,
		TokenEndpoint:    tokenPath,
		Profile:          prof,
		RedactedProfile:  redacted,
		AutoRefreshBound: refreshSpec != nil,
	}, nil
}

func generatePKCES256() (verifier, challenge, state string, err error) {
	vBytes := make([]byte, 32)
	if _, err = rand.Read(vBytes); err != nil {
		return "", "", "", err
	}
	sBytes := make([]byte, 16)
	if _, err = rand.Read(sBytes); err != nil {
		return "", "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(vBytes)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	state = base64.RawURLEncoding.EncodeToString(sBytes)
	return verifier, challenge, state, nil
}

func extractSameOriginPath(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}
