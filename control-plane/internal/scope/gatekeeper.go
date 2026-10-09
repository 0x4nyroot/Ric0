package scope

import (
	"fmt"
	"net"
	"time"
)

type ScopePolicy struct {
	ID             string
	AllowedCIDRs   []string
	BlacklistedIPs []string
	WindowStart    time.Time
	WindowEnd      time.Time
}

type Gatekeeper struct{}

func NewGatekeeper() *Gatekeeper {
	return &Gatekeeper{}
}

// Evaluate performs a fail-closed scope validation on target IP and execution time.
func (g *Gatekeeper) Evaluate(policy ScopePolicy, targetIPStr string, now time.Time) error {
	if targetIPStr == "" {
		return fmt.Errorf("SCOPE_VIOLATION: target IP is empty (fail-closed)")
	}

	ip := net.ParseIP(targetIPStr)
	if ip == nil {
		return fmt.Errorf("SCOPE_VIOLATION: invalid IP address '%s'", targetIPStr)
	}

	// 1. Time window evaluation
	if !policy.WindowStart.IsZero() && now.Before(policy.WindowStart) {
		return fmt.Errorf("SCOPE_VIOLATION: execution attempt before authorized window (start=%s, now=%s)",
			policy.WindowStart.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	if !policy.WindowEnd.IsZero() && now.After(policy.WindowEnd) {
		return fmt.Errorf("SCOPE_VIOLATION: execution attempt after authorized window expired (end=%s, now=%s)",
			policy.WindowEnd.Format(time.RFC3339), now.Format(time.RFC3339))
	}

	// 2. Blacklist check (Critical infrastructure protection)
	for _, blk := range policy.BlacklistedIPs {
		blIP := net.ParseIP(blk)
		if blIP != nil && blIP.Equal(ip) {
			return fmt.Errorf("SCOPE_VIOLATION: target IP '%s' is explicitly blacklisted (critical infrastructure)", targetIPStr)
		}
	}

	// 3. Allowed CIDRs whitelist check (Fail-closed: must be inside at least one allowed CIDR)
	if len(policy.AllowedCIDRs) == 0 {
		return fmt.Errorf("SCOPE_VIOLATION: no allowed CIDRs configured for scope (fail-closed)")
	}

	matched := false
	for _, cidrStr := range policy.AllowedCIDRs {
		_, ipNet, err := net.ParseCIDR(cidrStr)
		if err != nil {
			continue
		}
		if ipNet.Contains(ip) {
			matched = true
			break
		}
	}

	if !matched {
		return fmt.Errorf("SCOPE_VIOLATION: target IP '%s' is not within authorized CIDRs", targetIPStr)
	}

	return nil
}
