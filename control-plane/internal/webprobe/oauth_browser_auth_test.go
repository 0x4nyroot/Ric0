package webprobe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestAcquireOAuth2PKCEProfile_AndBind(t *testing.T) {
	var seenChallenge string
	var seenMethod string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authorization_endpoint":"https://auth.example/oauth/authorize","token_endpoint":"https://auth.example/oauth/token"}`))
	})
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		seenChallenge = q.Get("code_challenge")
		seenMethod = q.Get("code_challenge_method")
		state := q.Get("state")
		redir := q.Get("redirect_uri")
		http.Redirect(w, r, redir+"?code=authcode_123&state="+url.QueryEscape(state), http.StatusFound)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		grant := r.FormValue("grant_type")
		w.Header().Set("Content-Type", "application/json")
		if grant == "authorization_code" {
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			computed := base64.RawURLEncoding.EncodeToString(sum[:])
			if computed != seenChallenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok_initial_pkce","refresh_token":"rt_001","expires_in":120}`))
			return
		}
		if grant == "refresh_token" && r.FormValue("refresh_token") == "rt_001" {
			_, _ = w.Write([]byte(`{"access_token":"tok_refreshed_pkce","expires_in":300}`))
			return
		}
		http.Error(w, "bad grant", http.StatusBadRequest)
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok_initial_pkce" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	mgr, err := NewAuthProfileManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Zeroize()

	res, err := AcquireOAuth2PKCEProfile(context.Background(), OAuth2PKCEOptions{
		TargetHost:  host,
		TargetPort:  port,
		ClientID:    "rico-cli",
		Scope:       "openid profile",
		ProfileName: "oidc_user",
		TenantID:    "t1",
		Role:        "admin",
	}, mgr)
	if err != nil {
		t.Fatalf("AcquireOAuth2PKCEProfile failed: %v", err)
	}
	if seenMethod != "S256" || seenChallenge == "" {
		t.Fatalf("expected PKCE S256 challenge, got method=%q challenge=%q", seenMethod, seenChallenge)
	}
	if !res.AutoRefreshBound || !res.RedactedProfile.HasBearer {
		t.Fatalf("expected bound bearer + refresh spec: %+v", res.RedactedProfile)
	}
	resp, _, err := mgr.DoWithProfile(context.Background(), "oidc_user", srv.Client(), srv.URL, http.MethodGet, "/api/me", nil, "", false)
	if err != nil {
		t.Fatalf("DoWithProfile failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK using bound PKCE profile, got %d", resp.StatusCode)
	}
}

func TestAcquireBrowserAuthProfile_SidecarIntegration(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/browser-login" {
			http.NotFound(w, r)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status":"SUCCESS",
			"mode":"chrome-cdp",
			"final_url":"http://127.0.0.1:8080/dashboard",
			"bearer_token":"jwt_browser_123",
			"cookies":{"sid":"cookie_abc","XSRF-TOKEN":"csrf_xyz"},
			"csrf_token":"csrf_xyz",
			"csrf_cookie_name":"XSRF-TOKEN",
			"storage_keys_found":["access_token"]
		}`))
	}))
	defer sidecar.Close()

	mgr, _ := NewAuthProfileManager(nil)
	defer mgr.Zeroize()

	res, err := AcquireBrowserAuthProfile(context.Background(), BrowserLoginAuthOptions{
		SidecarURL:  sidecar.URL,
		TargetHost:  "127.0.0.1",
		TargetPort:  8080,
		LoginPath:   "/login",
		Username:    "alice",
		Password:    "pass",
		ProfileName: "browser_alice",
	}, mgr)
	if err != nil {
		t.Fatalf("AcquireBrowserAuthProfile failed: %v", err)
	}
	if res.Mode != "chrome-cdp" || !res.RedactedProfile.HasBearer || !res.RedactedProfile.HasCSRF {
		t.Fatalf("unexpected browser profile result: %+v", res)
	}
	bound, ok := mgr.Get("browser_alice")
	if !ok || bound.AuthBearer != "jwt_browser_123" || bound.Cookies["sid"] != "cookie_abc" {
		t.Fatalf("bound profile mismatch: %+v (ok=%v)", bound, ok)
	}
	if strings.Contains(res.RedactedProfile.Name, "jwt_browser_123") {
		t.Fatalf("redacted profile leaked secret")
	}
}
