package main

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/scope"
)

func TestCLI_ScanCommandRegisteredAndExecutesSARIF(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Name() == "scan" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected 'scan' command registered on rootCmd")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	outFile := filepath.Join(t.TempDir(), "out.sarif")
	origHost, origPort, origProf, origTags, origFmt, origOut, origJSON := scanHost, scanPort, scanProfile, scanTags, scanFormat, scanOutPath, jsonOut
	defer func() {
		scanHost, scanPort, scanProfile, scanTags, scanFormat, scanOutPath, jsonOut = origHost, origPort, origProf, origTags, origFmt, origOut, origJSON
	}()

	scanHost = u.Hostname()
	scanPort = port
	scanProfile = "quick"
	scanTags = []string{"git"}
	scanFormat = "sarif"
	scanOutPath = outFile
	jsonOut = true

	if err := handleScanCommand(context.Background()); err != nil {
		t.Fatalf("handleScanCommand: %v", err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read sarif output: %v", err)
	}
	if !strings.Contains(string(b), "exposure-git-head") || !strings.Contains(string(b), `"2.1.0"`) {
		t.Fatalf("unexpected SARIF content: %s", string(b))
	}
}

func TestCLI_ScanScopeEnforcementAndAuthFlags(t *testing.T) {
	// 1. External host without token must fail closed
	if err := verifyCLIScopeAuthorization("8.8.8.8", "", ""); err == nil || !strings.Contains(err.Error(), "SCOPE_VIOLATION") {
		t.Fatalf("expected SCOPE_VIOLATION for external host without token, got: %v", err)
	}

	// 2. Signed Ed25519 token verifies against matching host and rejects mismatched host
	keyPath := filepath.Join(t.TempDir(), "scope.key")
	signer, _, err := scope.LoadOrCreateTokenSigner(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateTokenSigner: %v", err)
	}
	signed, rawClaims, err := signer.IssueToken("task-cli-1", "scope-1", "203.0.113.10", "cli-scan", 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	tokStr := hex.EncodeToString(rawClaims) + "." + hex.EncodeToString(signed.Signature)
	if err := verifyCLIScopeAuthorization("203.0.113.10", tokStr, keyPath); err != nil {
		t.Fatalf("expected valid scope token to pass, got: %v", err)
	}
	if err := verifyCLIScopeAuthorization("203.0.113.99", tokStr, keyPath); err == nil {
		t.Fatalf("expected mismatched target IP to fail")
	}

	// 3. Authenticated CLI scan passes Bearer + Cookie + Header to target
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			if r.Header.Get("Authorization") != "Bearer cli-secret-tok" ||
				!strings.Contains(r.Header.Get("Cookie"), "sid=abc123") ||
				r.Header.Get("X-Tenant") != "acme" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	outFile := filepath.Join(t.TempDir(), "auth-scan.json")
	origHost, origPort, origProf, origTags, origFmt, origOut, origJSON := scanHost, scanPort, scanProfile, scanTags, scanFormat, scanOutPath, jsonOut
	origAuth, origCookies, origHeaders, origConc := scanAuthToken, scanCookies, scanHeaders, scanConcurrency
	defer func() {
		scanHost, scanPort, scanProfile, scanTags, scanFormat, scanOutPath, jsonOut = origHost, origPort, origProf, origTags, origFmt, origOut, origJSON
		scanAuthToken, scanCookies, scanHeaders, scanConcurrency = origAuth, origCookies, origHeaders, origConc
	}()

	scanHost = u.Hostname()
	scanPort = port
	scanProfile = "quick"
	scanTags = []string{"git"}
	scanFormat = "json"
	scanOutPath = outFile
	scanAuthToken = "cli-secret-tok"
	scanCookies = []string{"sid=abc123"}
	scanHeaders = []string{"X-Tenant: acme"}
	scanConcurrency = 4
	jsonOut = true

	if err := handleScanCommand(context.Background()); err != nil {
		t.Fatalf("authenticated handleScanCommand failed: %v", err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read scan output: %v", err)
	}
	if !strings.Contains(string(b), "exposure-git-head") {
		t.Fatalf("expected authenticated scan to detect exposure-git-head, got: %s", string(b))
	}
}
