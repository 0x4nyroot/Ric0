package webprobe

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMidScanSessionRecovery_LoginRedirectAnd401(t *testing.T) {
	var refreshCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/refresh" && r.Method == http.MethodPost {
			n := refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"access_token":"tok_initial","expires_in":3600}`))
			} else {
				_, _ = w.Write([]byte(`{"access_token":"tok_recovered","expires_in":3600}`))
			}
			return
		}
		if r.URL.Path == "/secret-panel" {
			auth := r.Header.Get("Authorization")
			if auth == "Bearer tok_initial" {
				// Simulate mid-scan session invalidation via 302 -> /login
				w.Header().Set("Location", "/login?expired=1")
				w.WriteHeader(http.StatusFound)
				return
			}
			if auth == "Bearer tok_recovered" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"admin_panel":true,"secret_marker":"RECOVERED_OK"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	useEmb := false

	tplYAML := `
id: test-session-recovery
info:
  name: Mid-Scan Session Recovery Test
  severity: high
  cwe: CWE-200
http:
  - method: GET
    path: ["/secret-panel"]
    redirects: false
    matchers:
      - type: word
        words: ["RECOVERED_OK"]
`
	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		InlineTemplates: []string{tplYAML},
		ProfileName:     "op",
		Profiles: []AuthProfile{
			{
				Name: "op",
				Role: "operator",
				RefreshSpec: &TokenRefreshSpec{
					Method:        http.MethodPost,
					Path:          "/auth/refresh",
					TokenJSONPath: "access_token",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan failed: %v", err)
	}
	if rep.FindingsCount != 1 || refreshCalls.Load() < 2 {
		t.Fatalf("expected 302 /login recovery to re-auth and match finding, got findings=%d refreshes=%d", rep.FindingsCount, refreshCalls.Load())
	}
}

func TestExecuteJWTOAuthAudit_AllVectors(t *testing.T) {
	broker := newMockAsyncOASTBroker("oast.jwt.local")

	hdr := b64URLEncodeJSON(map[string]any{"alg": "HS256", "typ": "JWT"})
	pay := b64URLEncodeJSON(map[string]any{"sub": "alice", "role": "user"})
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(hdr + "." + pay))
	validJWT := hdr + "." + pay + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/me":
			auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			parts := strings.Split(auth, ".")
			if len(parts) != 3 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			hMap := decodeJWTJSONSegment(parts[0])
			if hMap == nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			// Simulate vulnerable JWT verifier: accepts alg:none, kid traversal, and triggers jku fetch!
			if jku, _ := hMap["jku"].(string); strings.Contains(jku, "oast.jwt.local") {
				broker.Record("1234567890abcdef12345678", "http:/oast/jwt_jku")
			}
			if strings.EqualFold(toString(hMap["alg"]), "none") || strings.Contains(toString(hMap["kid"]), "/dev/null") || auth == validJWT {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"user":"alice","ok":true}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"issuer":"http://auth.example.com","id_token_signing_alg_values_supported":["RS256","none"],"code_challenge_methods_supported":["plain"]}`))
			return
		case "/oauth/authorize":
			q := r.URL.Query()
			redir := q.Get("redirect_uri")
			if redir == "" {
				redir = "http://localhost/callback"
			}
			// Vulnerable authorize endpoint: accepts arbitrary redirect_uri, missing state, and plain PKCE
			w.Header().Set("Location", redir+"?code=authcode_123")
			w.WriteHeader(http.StatusFound)
			return
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteJWTOAuthAudit(context.Background(), JWTOAuthAuditOptions{
		TargetHost:         u.Hostname(),
		TargetPort:         port,
		ProtectedPath:      "/api/me",
		AuthJWT:            validJWT,
		OAuthAuthorizePath: "/oauth/authorize",
		OASTBroker:         broker,
		OASTPollWindow:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ExecuteJWTOAuthAudit failed: %v", err)
	}

	gotIDs := make(map[string]bool)
	for _, f := range rep.Findings {
		gotIDs[f.CheckID] = true
	}
	expected := []string{
		"jwt_alg_none",
		"jwt_weak_hmac_secret",
		"jwt_kid_traversal",
		"jwt_jku_x5u_oast",
		"oidc_non_https_issuer",
		"oidc_none_alg_advertised",
		"oidc_pkce_s256_missing",
		"oauth_redirect_uri_bypass",
		"oauth_missing_state",
		"oauth_pkce_downgrade",
	}
	for _, id := range expected {
		if !gotIDs[id] {
			raw, _ := json.MarshalIndent(rep.Findings, "", "  ")
			t.Fatalf("missing expected JWT/OAuth finding %q in:\n%s", id, string(raw))
		}
	}
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}
