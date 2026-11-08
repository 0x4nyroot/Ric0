package repository_test

import (
	"context"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

func TestMemoryDetectionRepository_Lifecycle(t *testing.T) {
	repos := store.NewMemoryRepositories()
	ctx := context.Background()

	record := &store.DetectionRecord{
		RunID:        "run-mem-01",
		Source:       "crowdstrike",
		AlertID:      "CS-ALERT-001",
		AlertTitle:   "LSASS Memory Access",
		Severity:     "CRITICAL",
		Verdict:      "BLOCKED",
		DetectedAt:   time.Now(),
		LatencyMs:    320,
		RawTelemetry: []byte(`{"device_id":"host-1"}`),
		MatchedRule:  "Falcon_IOA_LSASS",
	}

	if err := repos.Detections.Create(ctx, record); err != nil {
		t.Fatalf("failed to create detection record: %v", err)
	}

	records, err := repos.Detections.GetByRunID(ctx, "run-mem-01")
	if err != nil {
		t.Fatalf("failed to get detection records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].AlertID != "CS-ALERT-001" {
		t.Errorf("expected CS-ALERT-001, got %s", records[0].AlertID)
	}
	if records[0].Verdict != "BLOCKED" {
		t.Errorf("expected BLOCKED verdict, got %s", records[0].Verdict)
	}

	// Test validation failure
	invalidRec := &store.DetectionRecord{
		RunID: "",
	}
	if err := repos.Detections.Create(ctx, invalidRec); err == nil {
		t.Fatal("expected error on empty RunID, got nil")
	}
}
