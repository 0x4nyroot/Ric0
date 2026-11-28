package detection_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/detection"
)

func TestDetection_ModelsAndHashing(t *testing.T) {
	summary := &detection.CorrelationSummary{
		RunID:              "run-test-1234",
		Verdict:            detection.VerdictDetected,
		TotalAlerts:        1,
		HighestSeverity:    "HIGH",
		FastestDetectionMs: 340,
		ProvidersQueried:   []detection.SourceType{detection.SourceSimulated},
		Records: []detection.DetectionRecord{
			{
				ID:         "rec-1",
				RunID:      "run-test-1234",
				Source:     detection.SourceSimulated,
				AlertID:    "SIM-001",
				Severity:   "HIGH",
				Verdict:    detection.VerdictDetected,
				LatencyMs:  340,
				DetectedAt: time.Now(),
			},
		},
		CorrelatedAt: time.Now(),
	}

	hash := summary.ComputeDossierHash()
	if len(hash) != 64 {
		t.Fatalf("expected 64-char SHA256 hex digest, got %d: %s", len(hash), hash)
	}

	jsonBytes, err := summary.ToJSON()
	if err != nil {
		t.Fatalf("failed to serialize summary: %v", err)
	}
	if len(jsonBytes) == 0 {
		t.Fatal("serialized summary is empty")
	}
}

func TestDetection_SeverityComparison(t *testing.T) {
	tests := []struct {
		high     string
		low      string
		expected bool
	}{
		{"CRITICAL", "HIGH", true},
		{"HIGH", "MEDIUM", true},
		{"MEDIUM", "LOW", true},
		{"LOW", "INFORMATIONAL", true},
		{"INFORMATIONAL", "CRITICAL", false},
		{"UNKNOWN", "LOW", false},
	}

	for _, tc := range tests {
		if res := detection.CompareSeverity(tc.high, tc.low); res != tc.expected {
			t.Errorf("CompareSeverity(%s, %s) expected %v, got %v", tc.high, tc.low, tc.expected, res)
		}
	}
}

func TestDetectionEngine_CorrelateLifecycle(t *testing.T) {
	engine := detection.NewEngine()

	// 1. Verify error on empty engine
	ctx := context.Background()
	now := time.Now()
	query := detection.DetectionQuery{
		RunID:       "run-abc-1",
		TechniqueID: "T1003.001",
		StartTime:   now.Add(-10 * time.Second),
		EndTime:     now,
	}

	_, err := engine.Correlate(ctx, query)
	if !errors.Is(err, detection.ErrNoProvidersConfigured) {
		t.Fatalf("expected ErrNoProvidersConfigured, got: %v", err)
	}

	// 2. Register simulated provider
	sim := detection.NewSimulatedProvider()
	engine.RegisterProvider(sim)

	if len(engine.Providers()) != 1 {
		t.Fatalf("expected 1 registered provider, got %d", len(engine.Providers()))
	}

	pingRes := engine.PingAll(ctx)
	if pingRes[detection.SourceSimulated] != nil {
		t.Fatalf("simulated ping failed: %v", pingRes[detection.SourceSimulated])
	}

	// 3. Test VerdictBlocked for T1003.001 (LSASS dumping)
	summary, err := engine.Correlate(ctx, query)
	if err != nil {
		t.Fatalf("correlate failed: %v", err)
	}

	if summary.Verdict != detection.VerdictBlocked {
		t.Errorf("expected VerdictBlocked, got: %s", summary.Verdict)
	}
	if summary.TotalAlerts != 1 {
		t.Errorf("expected 1 alert, got: %d", summary.TotalAlerts)
	}
	if summary.HighestSeverity != "CRITICAL" {
		t.Errorf("expected CRITICAL severity, got: %s", summary.HighestSeverity)
	}
	if summary.DossierHash == "" {
		t.Error("expected non-empty dossier hash")
	}

	// 4. Test VerdictDetected for T1082 (Discovery)
	queryT1082 := detection.DetectionQuery{
		RunID:       "run-abc-2",
		TechniqueID: "T1082",
		StartTime:   now.Add(-10 * time.Second),
		EndTime:     now,
	}
	summaryT1082, err := engine.Correlate(ctx, queryT1082)
	if err != nil {
		t.Fatalf("correlate T1082 failed: %v", err)
	}
	if summaryT1082.Verdict != detection.VerdictDetected {
		t.Errorf("expected VerdictDetected, got: %s", summaryT1082.Verdict)
	}

	// 5. Test VerdictMissed for unmapped technique
	queryMissed := detection.DetectionQuery{
		RunID:       "run-abc-3",
		TechniqueID: "T9999.001",
		StartTime:   now.Add(-10 * time.Second),
		EndTime:     now,
	}
	summaryMissed, err := engine.Correlate(ctx, queryMissed)
	if err != nil {
		t.Fatalf("correlate missed failed: %v", err)
	}
	if summaryMissed.Verdict != detection.VerdictMissed {
		t.Errorf("expected VerdictMissed, got: %s", summaryMissed.Verdict)
	}
	if summaryMissed.TotalAlerts != 0 {
		t.Errorf("expected 0 alerts, got: %d", summaryMissed.TotalAlerts)
	}
}

func TestDetectionEngine_ValidationFailures(t *testing.T) {
	engine := detection.NewEngine()
	engine.RegisterProvider(detection.NewSimulatedProvider())

	ctx := context.Background()

	// Missing RunID
	_, err := engine.Correlate(ctx, detection.DetectionQuery{
		StartTime: time.Now(),
	})
	if err == nil {
		t.Fatal("expected error for missing RunID, got nil")
	}

	// Missing StartTime
	_, err = engine.Correlate(ctx, detection.DetectionQuery{
		RunID: "run-xyz",
	})
	if err == nil {
		t.Fatal("expected error for missing StartTime, got nil")
	}
}

type deterministicStubProvider struct {
	name  detection.SourceType
	delay time.Duration
	recs  []detection.DetectionRecord
}

func (p *deterministicStubProvider) Name() detection.SourceType { return p.name }
func (p *deterministicStubProvider) Ping(context.Context) error { return nil }
func (p *deterministicStubProvider) QueryDetections(ctx context.Context, _ detection.DetectionQuery) ([]detection.DetectionRecord, error) {
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	out := make([]detection.DetectionRecord, len(p.recs))
	copy(out, p.recs)
	return out, nil
}

func TestDetectionEngine_CorrelateDeterministicOrderingAndHash(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	run := func(delayA, delayB time.Duration) *detection.CorrelationSummary {
		eng := detection.NewEngine()
		eng.RegisterProvider(&deterministicStubProvider{
			name:  detection.SourceCrowdStrike,
			delay: delayA,
			recs: []detection.DetectionRecord{
				{ID: "cs-2", RunID: "run-det-1", Source: detection.SourceCrowdStrike, AlertID: "B-2", Severity: "HIGH", Verdict: detection.VerdictBlocked, LatencyMs: 40, DetectedAt: now},
				{ID: "cs-1", RunID: "run-det-1", Source: detection.SourceCrowdStrike, AlertID: "A-1", Severity: "MEDIUM", Verdict: detection.VerdictDetected, LatencyMs: 20, DetectedAt: now},
			},
		})
		eng.RegisterProvider(&deterministicStubProvider{
			name:  detection.SourceDefenderIdentity,
			delay: delayB,
			recs: []detection.DetectionRecord{
				{ID: "mdi-1", RunID: "run-det-1", Source: detection.SourceDefenderIdentity, AlertID: "Z-1", Severity: "CRITICAL", Verdict: detection.VerdictBlocked, LatencyMs: 15, DetectedAt: now},
			},
		})
		sum, err := eng.Correlate(context.Background(), detection.DetectionQuery{
			RunID:       "run-det-1",
			TechniqueID: "T1558.003",
			StartTime:   now.Add(-time.Minute),
			EndTime:     now,
		})
		if err != nil {
			t.Fatalf("Correlate failed: %v", err)
		}
		return sum
	}

	baseline := run(15*time.Millisecond, 1*time.Millisecond)
	for i := 0; i < 8; i++ {
		var cur *detection.CorrelationSummary
		if i%2 == 0 {
			cur = run(1*time.Millisecond, 15*time.Millisecond)
		} else {
			cur = run(12*time.Millisecond, 2*time.Millisecond)
		}
		if cur.DossierHash != baseline.DossierHash {
			t.Fatalf("iter %d: nondeterministic DossierHash %s != baseline %s", i, cur.DossierHash, baseline.DossierHash)
		}
		if len(cur.ProvidersQueried) != 2 || cur.ProvidersQueried[0] != detection.SourceCrowdStrike || cur.ProvidersQueried[1] != detection.SourceDefenderIdentity {
			t.Fatalf("iter %d: expected sorted ProvidersQueried, got %v", i, cur.ProvidersQueried)
		}
		if len(cur.Records) != 3 || cur.Records[0].AlertID != "A-1" || cur.Records[1].AlertID != "B-2" || cur.Records[2].AlertID != "Z-1" {
			t.Fatalf("iter %d: unexpected record ordering %+v", i, cur.Records)
		}
	}
}
