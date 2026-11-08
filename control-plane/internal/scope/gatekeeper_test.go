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

func TestGatekeeper_MultiDimensional_Ports_Protocols_Domains(t *testing.T) {
	now := time.Date(2026, 10, 9, 14, 0, 0, 0, time.UTC)
	windowStart := time.Date(2026, 10, 9, 9, 0, 0, 0, time.UTC)
	windowEnd := time.Date(2026, 10, 9, 18, 0, 0, 0, time.UTC)

	p80, _ := ParsePortRange("80")
	p443, _ := ParsePortRange("443")
	p5099, _ := ParsePortRange("5099")
	pRange, _ := ParsePortRange("8000-8080")
	pBlacklist3389, _ := ParsePortRange("3389")
	pBlacklistSMB, _ := ParsePortRange("445")

	policy := ScopePolicy{
		ID:               "scope-enterprise-multidim",
		AllowedCIDRs:     []string{"10.0.0.0/16"},
		BlacklistedIPs:   []string{"10.0.0.1"},
		AllowedPorts:     []PortRange{p80, p443, p5099, pRange},
		BlacklistedPorts: []PortRange{pBlacklist3389, pBlacklistSMB},
		AllowedProtocols: []string{"TCP", "ICMP"},
		AllowedDomains:   []string{"*.corp.internal", "bastion.staging.local"},
		WindowStart:      windowStart,
		WindowEnd:        windowEnd,
	}

	gk := NewGatekeeper()

	// 1. Valid Port 5099 (PostgreSQL policy)
	target1, err := ParseTargetSpecification("10.0.5.10:5099/tcp")
	if err != nil {
		t.Fatalf("failed parsing target1: %v", err)
	}
	if err := gk.EvaluateTarget(policy, target1, now); err != nil {
		t.Fatalf("expected port 5099 TCP to pass, got: %v", err)
	}

	// 2. Blacklisted Port 3389 (RDP) -> Rejected fail-closed
	targetRDP, _ := ParseTargetSpecification("10.0.5.10:3389")
	if err := gk.EvaluateTarget(policy, targetRDP, now); err == nil {
		t.Fatalf("expected blacklisted port 3389 to be rejected, but it passed")
	}

	// 3. Port Not in Allowed Ranges (e.g. 22 SSH) -> Rejected fail-closed
	targetSSH, _ := ParseTargetSpecification("10.0.5.10:22")
	if err := gk.EvaluateTarget(policy, targetSSH, now); err == nil {
		t.Fatalf("expected unauthorized port 22 to be rejected, but it passed")
	}

	// 4. Unauthorized Protocol (UDP when only TCP/ICMP allowed) -> Rejected
	targetUDP, _ := ParseTargetSpecification("10.0.5.10:80/udp")
	if err := gk.EvaluateTarget(policy, targetUDP, now); err == nil {
		t.Fatalf("expected unauthorized protocol UDP to be rejected, but it passed")
	}

	// 5. Valid Domain Wildcard Pattern (*.corp.internal)
	targetDomain, _ := ParseTargetSpecification("api.corp.internal:443")
	if err := gk.EvaluateTarget(policy, targetDomain, now); err != nil {
		t.Fatalf("expected valid domain api.corp.internal to pass, got: %v", err)
	}

	// 6. Unauthorized Domain -> Rejected fail-closed
	targetBadDomain, _ := ParseTargetSpecification("evil.external.com:443")
	if err := gk.EvaluateTarget(policy, targetBadDomain, now); err == nil {
		t.Fatalf("expected unauthorized domain to be rejected, but it passed")
	}
}

func TestParsePortRange_EdgeCases(t *testing.T) {
	// Valid single port
	pr, err := ParsePortRange("5099")
	if err != nil || pr.Start != 5099 || pr.End != 5099 {
		t.Errorf("unexpected port range result: %+v, err: %v", pr, err)
	}

	// Valid range
	prRange, err := ParsePortRange("8000-8080")
	if err != nil || prRange.Start != 8000 || prRange.End != 8080 {
		t.Errorf("unexpected range result: %+v, err: %v", prRange, err)
	}

	// Invalid syntax
	if _, err := ParsePortRange("invalid"); err == nil {
		t.Error("expected error on invalid string")
	}
	if _, err := ParsePortRange("8080-8000"); err == nil {
		t.Error("expected error when start > end")
	}
	if _, err := ParsePortRange("70000"); err == nil {
		t.Error("expected error on port > 65535")
	}
}
