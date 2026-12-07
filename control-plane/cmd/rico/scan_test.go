package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
