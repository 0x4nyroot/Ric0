package webprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestCheckpointSaveLoadResumeAndSharding(t *testing.T) {
	var hitsMu sync.Mutex
	hits := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsMu.Lock()
		hits[r.URL.Path]++
		hitsMu.Unlock()
		if r.URL.Path == "/.git/config" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
			return
		}
		if r.URL.Path == "/items" {
			id := r.URL.Query().Get("id")
			if id == "1" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":1}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("sqlite3.OperationalError: syntax error near UNION"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cpPath := filepath.Join(t.TempDir(), "scan.checkpoint.json")
	store := NewFileCheckpointStore(cpPath)

	falseVal := false
	trueVal := true
	opts := AutonomousScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		ScanID:          "checkpoint-test-1",
		CheckpointStore: store,
		SeedPaths:       []string{"/items?id=1"},
		TemplateTags:    []string{"git"},
		EnableDiscovery: &falseVal,
		EnableWAFTamper: &trueVal,
		EnableTemplates: &trueVal,
		EnableFuzz:      &falseVal,
		EnableExploit:   &falseVal,
	}

	first, err := ExecuteAutonomousScan(context.Background(), opts)
	if err != nil {
		t.Fatalf("first scan failed: %v", err)
	}
	if first.Resumed {
		t.Fatalf("expected Resumed=false on initial run")
	}
	hitsMu.Lock()
	gitHitsAfterFirst := hits["/.git/config"]
	hitsMu.Unlock()
	if gitHitsAfterFirst == 0 {
		t.Fatalf("expected /.git/config probed during first run")
	}

	// Resume scan: completed phases should not re-hit /.git/config and findings must persist.
	opts.Resume = true
	resumed, err := ExecuteAutonomousScan(context.Background(), opts)
	if err != nil {
		t.Fatalf("resumed scan failed: %v", err)
	}
	if !resumed.Resumed {
		t.Fatalf("expected Resumed=true on second run")
	}
	hitsMu.Lock()
	gitHitsAfterResume := hits["/.git/config"]
	hitsMu.Unlock()
	if gitHitsAfterResume != gitHitsAfterFirst {
		t.Fatalf("expected templates phase skipped on resume (hits=%d vs %d)", gitHitsAfterResume, gitHitsAfterFirst)
	}

	// Deterministic sharding across 3 workers covers all items with zero overlap.
	allParams := []ParamSurfaceTarget{
		{Method: "GET", Path: "/a", ParamName: "id"},
		{Method: "GET", Path: "/b", ParamName: "q"},
		{Method: "POST", Path: "/c", ParamName: "name"},
		{Method: "PUT", Path: "/d", ParamName: "role"},
		{Method: "DELETE", Path: "/e", ParamName: "uid"},
		{Method: "GET", Path: "/f", ParamName: "token"},
	}
	totalSharded := 0
	for s := 0; s < 3; s++ {
		part := ShardParamTargets(allParams, s, 3)
		totalSharded += len(part)
	}
	if totalSharded != len(allParams) {
		t.Fatalf("expected partitioned shards to cover %d targets without overlap, got %d", len(allParams), totalSharded)
	}
}

func TestEvaluateBenchmarkKPI_GatePassAndFail(t *testing.T) {
	pass := EvaluateBenchmarkKPI(BenchmarkGroundTruth{
		ExpectedVulnIDs: []string{"sqli", "lfi", "xss", "git", "graphql"},
		ObservedVulnIDs: []string{"sqli", "lfi", "xss", "git", "graphql"},
		HardenedFPs:     0,
	}, DefaultEnterpriseBenchmarkThresholds())
	if !pass.Passed || pass.Precision != 1.0 || pass.Recall != 1.0 {
		t.Fatalf("expected KPI gate pass, got %+v", pass)
	}

	fail := EvaluateBenchmarkKPI(BenchmarkGroundTruth{
		ExpectedVulnIDs: []string{"sqli", "lfi", "xss", "git", "graphql"},
		ObservedVulnIDs: []string{"sqli", "fp_noise"},
		HardenedFPs:     1,
	}, DefaultEnterpriseBenchmarkThresholds())
	if fail.Passed || len(fail.FailureReasons) < 2 {
		t.Fatalf("expected KPI gate failure for low recall/precision and hardened FP, got %+v", fail)
	}
}
