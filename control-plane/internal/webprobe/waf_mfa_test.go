package webprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWAF_DetectAndAdaptiveTamperBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQ := r.URL.RawQuery
		if r.URL.Path == "/" && strings.Contains(rawQ, "rico_waf_chk") {
			w.Header().Set("CF-RAY", "8abc1234-IST")
			w.Header().Set("Server", "cloudflare")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Attention Required! | Cloudflare"))
			return
		}
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "<svg") || strings.Contains(q, "'") {
			if strings.Contains(rawQ, "%27") || strings.Contains(q, "<svg") || strings.Contains(q, "'") {
				// Simulate naive WAF blocking single-encoded/raw <svg or quote, but letting double-encoded or case/tab slip through
				if !strings.Contains(rawQ, "%25") && !strings.Contains(q, "<sVg") {
					w.Header().Set("Server", "cloudflare")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte("Cloudflare Ray ID: blocked"))
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Search: " + q + "</body></html>"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := DetectWAFActive(context.Background(), WAFDetectOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
	})
	if err != nil {
		t.Fatalf("DetectWAFActive: %v", err)
	}
	if !rep.Detected || !strings.Contains(rep.Vendor, "Cloudflare") || len(rep.RecommendedTampers) == 0 {
		t.Fatalf("expected Cloudflare detection, got %+v", rep)
	}

	// Verify adaptive tamper retries when raw XSS canary is blocked 403 by WAF
	fuzzRep, err := ExecuteActiveFuzzAudit(context.Background(), ActiveFuzzOptions{
		TargetHost:        u.Hostname(),
		TargetPort:        port,
		Path:              "/search",
		ParamName:         "q",
		BaselineValue:     "hello",
		Vectors:           []string{"xss_reflection"},
		AdaptiveWAFTamper: true,
	})
	if err != nil {
		t.Fatalf("ExecuteActiveFuzzAudit: %v", err)
	}
	if fuzzRep.FindingsCount == 0 || !strings.Contains(fuzzRep.Findings[0].Verdict, "WAF_BYPASS_XSS") {
		t.Fatalf("expected WAF bypass finding, got %+v", fuzzRep)
	}
}

func TestAuthMFA_RFC6238_TOTPVector(t *testing.T) {
	// RFC 6238 Test Vector for SHA1 secret "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
	// At T = 59s -> expected 8-digit TOTP is 94287082, 6-digit is 287082
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code8, err := GenerateTOTP(secret, time.Unix(59, 0).UTC(), 8, 30, "SHA1")
	if err != nil || code8 != "94287082" {
		t.Fatalf("expected RFC 6238 KAT 94287082, got %q (err=%v)", code8, err)
	}
	code6, err := GenerateTOTP(secret, time.Unix(59, 0).UTC(), 6, 30, "SHA1")
	if err != nil || code6 != "287082" {
		t.Fatalf("expected 6-digit 287082, got %q (err=%v)", code6, err)
	}
}
