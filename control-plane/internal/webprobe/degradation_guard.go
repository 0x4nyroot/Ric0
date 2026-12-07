package webprobe

import (
	"fmt"
	"sync"
)

// DegradationPolicy configures the fail-closed operational safety kill-switch (GEMINI.md Section 2.4).
// If a target exhibits sustained 5xx errors, transport timeouts, or latency spikes, execution halts
// immediately and reports explicit operational degradation instead of continuing or marking success.
type DegradationPolicy struct {
	Enabled             bool    `json:"enabled"`
	MaxAvgLatencyMs     int64   `json:"max_avg_latency_ms,omitempty"`
	MaxSingleLatencyMs  int64   `json:"max_single_latency_ms,omitempty"`
	MaxConsecutive5xx   int     `json:"max_consecutive_5xx,omitempty"`
	MaxErrorRate        float64 `json:"max_error_rate,omitempty"` // 0.0 - 1.0
	MinSamplesForRate   int     `json:"min_samples_for_rate,omitempty"`
}

// DefaultDegradationPolicy returns conservative enterprise-safe degradation thresholds.
func DefaultDegradationPolicy() DegradationPolicy {
	return DegradationPolicy{
		Enabled:            true,
		MaxAvgLatencyMs:    3000,
		MaxSingleLatencyMs: 10000,
		MaxConsecutive5xx:  3,
		MaxErrorRate:       0.50,
		MinSamplesForRate:  4,
	}
}

// DegradationReport captures exact mathematical operational-impact telemetry (GEMINI.md Section 2.4).
type DegradationReport struct {
	Triggered       bool    `json:"triggered"`
	Reason          string  `json:"reason,omitempty"`
	TotalRequests   int     `json:"total_requests"`
	Count5xx        int     `json:"count_5xx"`
	TransportErrors int     `json:"transport_errors"`
	Consecutive5xx  int     `json:"consecutive_5xx"`
	AvgLatencyMs    float64 `json:"avg_latency_ms"`
	MaxLatencyMs    int64   `json:"max_latency_ms"`
	ErrorRate       float64 `json:"error_rate"`
}

// DegradationGuard tracks live target health and trips fail-closed on measurable operational degradation.
type DegradationGuard struct {
	mu              sync.Mutex
	policy          DegradationPolicy
	total           int
	count5xx        int
	transportErrs   int
	consecutive5xx  int
	totalLatencyMs  int64
	maxLatencyMs    int64
	triggered       bool
	triggerReason   string
}

// NewDegradationGuard constructs a thread-safe degradation kill-switch.
func NewDegradationGuard(policy *DegradationPolicy) *DegradationGuard {
	p := DefaultDegradationPolicy()
	if policy != nil {
		p = *policy
		if p.Enabled {
			if p.MaxConsecutive5xx <= 0 {
				p.MaxConsecutive5xx = 3
			}
			if p.MaxErrorRate <= 0 || p.MaxErrorRate > 1.0 {
				p.MaxErrorRate = 0.50
			}
			if p.MinSamplesForRate <= 0 {
				p.MinSamplesForRate = 4
			}
		}
	}
	return &DegradationGuard{policy: p}
}

// Observe records a single target HTTP exchange and returns true if the degradation kill-switch is tripped.
func (g *DegradationGuard) Observe(statusCode int, latencyMs int64, transportErr error) bool {
	if g == nil || !g.policy.Enabled {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	g.total++
	if latencyMs < 0 {
		latencyMs = 0
	}
	g.totalLatencyMs += latencyMs
	if latencyMs > g.maxLatencyMs {
		g.maxLatencyMs = latencyMs
	}

	if transportErr != nil {
		g.transportErrs++
		g.consecutive5xx++
	} else if statusCode >= 500 && statusCode <= 599 {
		g.count5xx++
		g.consecutive5xx++
	} else {
		g.consecutive5xx = 0
	}

	if g.triggered {
		return true
	}

	avgLat := float64(g.totalLatencyMs) / float64(g.total)
	errRate := float64(g.count5xx+g.transportErrs) / float64(g.total)

	switch {
	case g.policy.MaxConsecutive5xx > 0 && g.consecutive5xx >= g.policy.MaxConsecutive5xx:
		g.triggered = true
		g.triggerReason = fmt.Sprintf("consecutive target 5xx/transport failures reached %d (limit=%d)", g.consecutive5xx, g.policy.MaxConsecutive5xx)
	case g.policy.MaxSingleLatencyMs > 0 && latencyMs >= g.policy.MaxSingleLatencyMs:
		g.triggered = true
		g.triggerReason = fmt.Sprintf("single request latency %dms exceeded limit %dms", latencyMs, g.policy.MaxSingleLatencyMs)
	case g.total >= g.policy.MinSamplesForRate && g.policy.MaxAvgLatencyMs > 0 && avgLat > float64(g.policy.MaxAvgLatencyMs):
		g.triggered = true
		g.triggerReason = fmt.Sprintf("rolling average latency %.1fms exceeded limit %dms across %d requests", avgLat, g.policy.MaxAvgLatencyMs, g.total)
	case g.total >= g.policy.MinSamplesForRate && g.policy.MaxErrorRate > 0 && errRate >= g.policy.MaxErrorRate:
		g.triggered = true
		g.triggerReason = fmt.Sprintf("target 5xx/error rate %.1f%% (%d/%d) breached limit %.1f%%", errRate*100, g.count5xx+g.transportErrs, g.total, g.policy.MaxErrorRate*100)
	}
	return g.triggered
}

// Tripped reports whether the kill-switch has been activated.
func (g *DegradationGuard) Tripped() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.triggered
}

// Report returns an immutable snapshot of operational degradation metrics.
func (g *DegradationGuard) Report() *DegradationReport {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var avgLat, errRate float64
	if g.total > 0 {
		avgLat = float64(g.totalLatencyMs) / float64(g.total)
		errRate = float64(g.count5xx+g.transportErrs) / float64(g.total)
	}
	return &DegradationReport{
		Triggered:       g.triggered,
		Reason:          g.triggerReason,
		TotalRequests:   g.total,
		Count5xx:        g.count5xx,
		TransportErrors: g.transportErrs,
		Consecutive5xx:  g.consecutive5xx,
		AvgLatencyMs:    avgLat,
		MaxLatencyMs:    g.maxLatencyMs,
		ErrorRate:       errRate,
	}
}
