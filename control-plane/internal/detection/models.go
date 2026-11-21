package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SourceType identifies the telemetry and detection provider.
type SourceType string

const (
	SourceCrowdStrike      SourceType = "crowdstrike"
	SourceDefender         SourceType = "defender"
	SourceDefenderIdentity SourceType = "defender_identity"
	SourceSplunk           SourceType = "splunk"
	SourceSentinel         SourceType = "sentinel"
	SourceWazuh            SourceType = "wazuh"
	SourceSimulated        SourceType = "simulated"
)

// ValidationVerdict represents the closed-loop empirical security control verdict.
type ValidationVerdict string

const (
	// VerdictBlocked indicates that the security control actively prevented the attack
	// (e.g. process terminated, memory quarantined, connection reset).
	VerdictBlocked ValidationVerdict = "BLOCKED"

	// VerdictDetected indicates that the attack generated telemetry or alert in SIEM/EDR,
	// but execution was not actively prevented.
	VerdictDetected ValidationVerdict = "DETECTED"

	// VerdictMissed indicates that the attack executed, but zero alerts or telemetry
	// were observed within the correlation window (Defensive Blindspot).
	VerdictMissed ValidationVerdict = "MISSED"

	// VerdictInconclusive indicates an API error, network timeout, or ambiguous telemetry.
	VerdictInconclusive ValidationVerdict = "INCONCLUSIVE"
)

// DetectionQuery defines the correlation search parameters.
type DetectionQuery struct {
	RunID           string        `json:"run_id"`
	CampaignID      string        `json:"campaign_id,omitempty"`
	TargetIP        string        `json:"target_ip"`
	TargetHost      string        `json:"target_host,omitempty"`
	TechniqueID     string        `json:"technique_id"`
	Tactic          string        `json:"tactic,omitempty"`
	StartTime       time.Time     `json:"start_time"`
	EndTime         time.Time     `json:"end_time"`
	ToleranceWindow time.Duration `json:"tolerance_window"`
}

// WindowStart returns the query search start time (StartTime minus small clock-skew margin).
func (q DetectionQuery) WindowStart() time.Time {
	return q.StartTime.Add(-15 * time.Second)
}

// WindowEnd returns the query search end time (EndTime plus tolerance window for EDR latency).
func (q DetectionQuery) WindowEnd() time.Time {
	tolerance := q.ToleranceWindow
	if tolerance <= 0 {
		tolerance = 2 * time.Minute
	}
	return q.EndTime.Add(tolerance)
}

// DetectionRecord represents a normalized alert/telemetry record from an EDR/SIEM source.
type DetectionRecord struct {
	ID           string            `json:"id"`
	RunID        string            `json:"run_id"`
	Source       SourceType        `json:"source"`
	AlertID      string            `json:"alert_id"`
	AlertTitle   string            `json:"alert_title"`
	Severity     string            `json:"severity"` // "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"
	Verdict      ValidationVerdict `json:"verdict"`
	DetectedAt   time.Time         `json:"detected_at"`
	LatencyMs    int64             `json:"latency_ms"`
	RawTelemetry map[string]any    `json:"raw_telemetry,omitempty"`
	MatchedRule  string            `json:"matched_rule,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// CorrelationSummary encapsulates the aggregated bipartite validation outcome across all providers.
type CorrelationSummary struct {
	RunID              string            `json:"run_id"`
	Verdict            ValidationVerdict `json:"verdict"`
	TotalAlerts        int               `json:"total_alerts"`
	HighestSeverity    string            `json:"highest_severity"`
	FastestDetectionMs int64             `json:"fastest_detection_ms"`
	ProvidersQueried   []SourceType      `json:"providers_queried"`
	Records            []DetectionRecord `json:"records"`
	DossierHash        string            `json:"dossier_hash"`
	CorrelatedAt       time.Time         `json:"correlated_at"`
}

// ComputeDossierHash deterministically computes the SHA-256 digest of the correlation outcome.
func (s *CorrelationSummary) ComputeDossierHash() string {
	h := sha256.New()
	h.Write([]byte(fmt.Sprintf("%s:%s:%d:%d", s.RunID, s.Verdict, s.TotalAlerts, s.FastestDetectionMs)))
	for _, rec := range s.Records {
		h.Write([]byte(fmt.Sprintf(":%s:%s:%s:%s:%d", rec.Source, rec.AlertID, rec.Severity, rec.Verdict, rec.LatencyMs)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ToJSON serializes the summary to formatted JSON.
func (s *CorrelationSummary) ToJSON() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}

var severityWeights = map[string]int{
	"CRITICAL":      5,
	"HIGH":          4,
	"MEDIUM":        3,
	"LOW":           2,
	"INFORMATIONAL": 1,
	"UNKNOWN":       0,
}

// NormalizeSeverity maps arbitrary provider severities to canonical uppercase.
func NormalizeSeverity(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch s {
	case "CRITICAL", "CRIT", "5":
		return "CRITICAL"
	case "HIGH", "4":
		return "HIGH"
	case "MEDIUM", "MED", "3":
		return "MEDIUM"
	case "LOW", "2":
		return "LOW"
	case "INFORMATIONAL", "INFO", "1":
		return "INFORMATIONAL"
	default:
		return "UNKNOWN"
	}
}

// CompareSeverity returns true if a has higher severity rank than b.
func CompareSeverity(a, b string) bool {
	return severityWeights[NormalizeSeverity(a)] > severityWeights[NormalizeSeverity(b)]
}
