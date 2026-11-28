package main

import (
	"errors"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

func TestValidateBenchConfig_StrictPort5099(t *testing.T) {
	cfg := BenchConfig{
		Mode:         "wire-memory",
		Agents:       100,
		Workers:      32,
		QueueCap:     500,
		Chunks:       2,
		ChunkBytes:   1024,
		Telemetry:    2,
		PoolMaxConns: 25,
		DBPort:       5432,
	}
	err := validateBenchConfig(cfg)
	if !errors.Is(err, store.ErrInvalidDatabasePort) {
		t.Fatalf("expected ErrInvalidDatabasePort for port 5432, got %v", err)
	}

	cfg.DBPort = 5099
	if err := validateBenchConfig(cfg); err != nil {
		t.Fatalf("expected valid config on port 5099, got %v", err)
	}
}

func TestSummarizeDurations(t *testing.T) {
	samples := []time.Duration{
		5 * time.Millisecond,
		1 * time.Millisecond,
		3 * time.Millisecond,
		4 * time.Millisecond,
		2 * time.Millisecond,
	}
	s := summarizeDurations(samples)
	if s.Samples != 5 || s.MinMs != 1.0 || s.MaxMs != 5.0 || s.MeanMs != 3.0 || s.P50Ms != 3.0 {
		t.Fatalf("unexpected duration summary: %+v", s)
	}
}

func TestRunWireLoadBench_100Agents(t *testing.T) {
	rep, err := runWireLoadBench(BenchConfig{
		Mode:         "wire-memory",
		Agents:       100,
		Workers:      32,
		QueueCap:     500,
		Chunks:       2,
		ChunkBytes:   1024,
		Telemetry:    2,
		PoolMaxConns: 25,
		DBPort:       5099,
	})
	if err != nil {
		t.Fatalf("runWireLoadBench failed: %v", err)
	}
	if rep.ErrorCount != 0 {
		t.Fatalf("expected 0 errors, got %d", rep.ErrorCount)
	}
	if !rep.LedgerBlocksVerified || rep.LedgerTotalBlocks != 101 {
		t.Fatalf("unexpected ledger verification result: verified=%v blocks=%d", rep.LedgerBlocksVerified, rep.LedgerTotalBlocks)
	}
	if rep.ThroughputOpsSec <= 0 {
		t.Fatalf("expected positive throughput, got %v", rep.ThroughputOpsSec)
	}
}
