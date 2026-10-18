package scope

import (
	"testing"
	"time"
)

func TestGatekeeper_Evaluate(t *testing.T) {
	now := time.Date(2026, 10, 9, 14, 0, 0, 0, time.UTC)
	windowStart := time.Date(2026, 10, 9, 9, 0, 0, 0, time.UTC)
	windowEnd := time.Date(2026, 10, 9, 18, 0, 0, 0, time.UTC)

	policy := ScopePolicy{
		ID:             "scope-corp-1",
		AllowedCIDRs:   []string{"10.200.10.0/24", "192.168.1.0/24"},
		BlacklistedIPs: []string{"10.200.10.1", "10.200.10.5"},
		WindowStart:    windowStart,
		WindowEnd:      windowEnd,
	}

	gk := NewGatekeeper()

	// Case 1: Valid in-scope target
	if err := gk.Evaluate(policy, "10.200.10.50", now); err != nil {
		t.Fatalf("expected valid IP to pass, got err: %v", err)
	}

	// Case 2: Out of CIDR target (Fail-closed)
	if err := gk.Evaluate(policy, "10.200.20.50", now); err == nil {
		t.Fatalf("expected out-of-scope IP to be rejected, but it passed")
	}

	// Case 3: Blacklisted IP within allowed CIDR (DC / Gateway protection)
	if err := gk.Evaluate(policy, "10.200.10.5", now); err == nil {
		t.Fatalf("expected blacklisted IP to be rejected, but it passed")
	}

	// Case 4: Time window expired
	expiredTime := time.Date(2026, 10, 9, 19, 0, 0, 0, time.UTC)
	if err := gk.Evaluate(policy, "10.200.10.50", expiredTime); err == nil {
		t.Fatalf("expected expired time window to be rejected, but it passed")
	}

	// Case 5: Empty IP (Fail-closed)
	if err := gk.Evaluate(policy, "", now); err == nil {
		t.Fatalf("expected empty IP to be rejected, but it passed")
	}
}
