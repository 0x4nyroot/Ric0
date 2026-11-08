package detection

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// RuleMatch defines an intentional synthetic rule mapping for testing.
type RuleMatch struct {
	TechniqueID string
	AlertID     string
	AlertTitle  string
	Severity    string
	Verdict     ValidationVerdict
	Delay       time.Duration
	MatchedRule string
}

// SimulatedProvider provides a fully in-memory, deterministic EDR/SIEM provider for tests and air-gapped setups.
type SimulatedProvider struct {
	mu      sync.RWMutex
	rules   map[string]RuleMatch
	pingErr error
}

// NewSimulatedProvider creates a new simulated provider with optional preset rules.
func NewSimulatedProvider() *SimulatedProvider {
	p := &SimulatedProvider{
		rules: make(map[string]RuleMatch),
	}
	// Add canonical MITRE ATT&CK test fixtures
	p.AddRule(RuleMatch{
		TechniqueID: "T1003.001",
		AlertID     : "SIM-CROWD-IOA-001",
		AlertTitle  : "Credential Dumping: LSASS Handle Open With VM_READ Access",
		Severity    : "CRITICAL",
		Verdict     : VerdictBlocked,
		Delay       : 250 * time.Millisecond,
		MatchedRule : "Falcon_IOA_LSASS_Injection_Block",
	})
	p.AddRule(RuleMatch{
		TechniqueID: "T1082",
		AlertID     : "SIM-DEFENDER-002",
		AlertTitle  : "Suspicious System Discovery Command Invocation",
		Severity    : "LOW",
		Verdict     : VerdictDetected,
		Delay       : 1200 * time.Millisecond,
		MatchedRule : "MDE_Discovery_SystemInfo_Audit",
	})
	p.AddRule(RuleMatch{
		TechniqueID: "T1059.001",
		AlertID     : "SIM-SPLUNK-003",
		AlertTitle  : "Encoded PowerShell Script Execution Detected",
		Severity    : "HIGH",
		Verdict     : VerdictDetected,
		Delay       : 3500 * time.Millisecond,
		MatchedRule : "Splunk_Sigma_PowerShell_Obfuscation",
	})
	return p
}

func (p *SimulatedProvider) Name() SourceType {
	return SourceSimulated
}

// AddRule registers a mock rule condition.
func (p *SimulatedProvider) AddRule(rule RuleMatch) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules[strings.ToUpper(rule.TechniqueID)] = rule
}

// SetPingError configures a simulated connectivity error.
func (p *SimulatedProvider) SetPingError(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pingErr = err
}

func (p *SimulatedProvider) Ping(ctx context.Context) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pingErr
}

func (p *SimulatedProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.pingErr != nil {
		return nil, p.pingErr
	}

	normTech := strings.ToUpper(strings.TrimSpace(query.TechniqueID))
	rule, exists := p.rules[normTech]
	if !exists {
		// Zero detection (Missed)
		return nil, nil
	}

	detectedAt := query.StartTime.Add(rule.Delay)
	if detectedAt.After(query.WindowEnd()) || detectedAt.Before(query.WindowStart()) {
		// Outside the correlation window
		return nil, nil
	}

	latency := detectedAt.Sub(query.StartTime).Milliseconds()
	if latency < 0 {
		latency = 0
	}

	record := DetectionRecord{
		ID:          fmt.Sprintf("det-%s-%d", query.RunID, time.Now().UnixNano()),
		RunID:       query.RunID,
		Source:      SourceSimulated,
		AlertID:     rule.AlertID,
		AlertTitle:  rule.AlertTitle,
		Severity:    rule.Severity,
		Verdict:     rule.Verdict,
		DetectedAt:  detectedAt,
		LatencyMs:   latency,
		MatchedRule: rule.MatchedRule,
		RawTelemetry: map[string]any{
			"simulated":   true,
			"target_ip":   query.TargetIP,
			"target_host": query.TargetHost,
			"technique":   query.TechniqueID,
		},
		CreatedAt: time.Now(),
	}

	return []DetectionRecord{record}, nil
}
