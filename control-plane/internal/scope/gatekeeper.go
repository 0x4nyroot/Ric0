package scope

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// PortRange models a contiguous range of authorized network ports (inclusive).
type PortRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// Contains checks whether a port falls within the port range.
func (pr PortRange) Contains(port uint16) bool {
	return port >= pr.Start && port <= pr.End
}

// ParsePortRange parses a port range string such as "80", "5099", or "8000-8080".
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PortRange{}, fmt.Errorf("empty port range string")
	}

	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		p, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil || p == 0 {
			return PortRange{}, fmt.Errorf("invalid port '%s'", s)
		}
		p16 := uint16(p) // #nosec G115 - ParseUint bitSize=16
		return PortRange{Start: p16, End: p16}, nil
	} else if len(parts) == 2 {
		start, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
		end, err2 := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
		if err1 != nil || err2 != nil || start == 0 || end == 0 || start > end {
			return PortRange{}, fmt.Errorf("invalid port range '%s'", s)
		}
		start16 := uint16(start) // #nosec G115 - ParseUint bitSize=16
		end16 := uint16(end)     // #nosec G115 - ParseUint bitSize=16
		return PortRange{Start: start16, End: end16}, nil
	}

	return PortRange{}, fmt.Errorf("invalid port range syntax '%s'", s)
}

// TargetSpecification models multi-dimensional target coordinates: IP, Port, Protocol, and Domain.
type TargetSpecification struct {
	IP       string `json:"ip"`
	Port     uint16 `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"` // "TCP", "UDP", "ICMP", or ""
	Domain   string `json:"domain,omitempty"`   // FQDN e.g. "api.corp.internal"
}

// ParseTargetSpecification parses target strings such as:
// "10.0.0.1" -> IP only
// "10.0.0.1:5099" -> IP + Port
// "10.0.0.1:443/tcp" -> IP + Port + Protocol
// "api.corp.internal:443" -> Domain + Port
func ParseTargetSpecification(specStr string) (TargetSpecification, error) {
	specStr = strings.TrimSpace(specStr)
	if specStr == "" {
		return TargetSpecification{}, fmt.Errorf("target specification cannot be empty")
	}

	var proto string
	if slashIdx := strings.LastIndex(specStr, "/"); slashIdx != -1 {
		proto = strings.ToUpper(strings.TrimSpace(specStr[slashIdx+1:]))
		specStr = specStr[:slashIdx]
	}

	// Check if host:port
	host, portStr, err := net.SplitHostPort(specStr)
	if err == nil {
		portVal, pErr := strconv.ParseUint(portStr, 10, 16)
		if pErr != nil || portVal == 0 {
			return TargetSpecification{}, fmt.Errorf("invalid port in target specification: '%s'", portStr)
		}

		portU16 := uint16(portVal) // #nosec G115 - ParseUint bitSize=16
		parsedIP := net.ParseIP(host)
		if parsedIP != nil {
			return TargetSpecification{
				IP:       host,
				Port:     portU16,
				Protocol: proto,
			}, nil
		}
		// Host is domain name
		return TargetSpecification{
			Domain:   host,
			Port:     portU16,
			Protocol: proto,
		}, nil
	}

	// No port specified; check if raw IP
	if parsedIP := net.ParseIP(specStr); parsedIP != nil {
		return TargetSpecification{
			IP:       specStr,
			Protocol: proto,
		}, nil
	}

	if isIPv4Candidate(specStr) {
		return TargetSpecification{}, fmt.Errorf("invalid IP address '%s'", specStr)
	}

	// Treat as raw domain
	return TargetSpecification{
		Domain:   specStr,
		Protocol: proto,
	}, nil
}

func isIPv4Candidate(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err != nil {
			return false
		}
	}
	return true
}

// ScopePolicy defines multi-dimensional authorization boundaries for target execution.
type ScopePolicy struct {
	ID               string
	AllowedCIDRs     []string
	BlacklistedIPs   []string
	AllowedPorts     []PortRange
	BlacklistedPorts []PortRange
	AllowedProtocols []string // e.g. ["TCP", "UDP", "ICMP"]
	AllowedDomains   []string // e.g. ["*.corp.internal", "db.local"]
	WindowStart      time.Time
	WindowEnd        time.Time
}

type Gatekeeper struct{}

func NewGatekeeper() *Gatekeeper {
	return &Gatekeeper{}
}

// Evaluate performs a fail-closed scope validation on target IP and execution time.
// Maintained for backward compatibility.
func (g *Gatekeeper) Evaluate(policy ScopePolicy, targetIPStr string, now time.Time) error {
	if targetIPStr == "" {
		return fmt.Errorf("SCOPE_VIOLATION: target IP is empty (fail-closed)")
	}
	ip := net.ParseIP(targetIPStr)
	if ip == nil {
		return fmt.Errorf("SCOPE_VIOLATION: invalid IP address '%s'", targetIPStr)
	}
	return g.EvaluateTarget(policy, TargetSpecification{IP: targetIPStr}, now)
}

// EvaluateTarget performs a comprehensive multi-dimensional fail-closed scope evaluation:
// 1. Time Window validation (WindowStart, WindowEnd).
// 2. IP validations (Blacklist rejection & AllowedCIDRs enclosure).
// 3. Port validations (BlacklistedPorts rejection & AllowedPorts enclosure).
// 4. Protocol validations (AllowedProtocols whitelist).
// 5. Domain pattern validations (Wildcard matching).
func (g *Gatekeeper) EvaluateTarget(policy ScopePolicy, target TargetSpecification, now time.Time) error {
	// 1. Time window evaluation
	if !policy.WindowStart.IsZero() && now.Before(policy.WindowStart) {
		return fmt.Errorf("SCOPE_VIOLATION: execution attempt before authorized window (start=%s, now=%s)",
			policy.WindowStart.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	if !policy.WindowEnd.IsZero() && now.After(policy.WindowEnd) {
		return fmt.Errorf("SCOPE_VIOLATION: execution attempt after authorized window expired (end=%s, now=%s)",
			policy.WindowEnd.Format(time.RFC3339), now.Format(time.RFC3339))
	}

	// 2. IP evaluations (if IP is present)
	if target.IP != "" {
		ip := net.ParseIP(target.IP)
		if ip == nil {
			return fmt.Errorf("SCOPE_VIOLATION: invalid IP address '%s'", target.IP)
		}

		// Blacklist check (Critical infrastructure protection)
		for _, blk := range policy.BlacklistedIPs {
			blIP := net.ParseIP(blk)
			if blIP != nil && blIP.Equal(ip) {
				return fmt.Errorf("SCOPE_VIOLATION: target IP '%s' is explicitly blacklisted (critical infrastructure)", target.IP)
			}
		}

		// Allowed CIDRs whitelist check (Fail-closed: must be inside at least one allowed CIDR)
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
			return fmt.Errorf("SCOPE_VIOLATION: target IP '%s' is not within authorized CIDRs", target.IP)
		}
	} else if target.Domain == "" {
		// Neither IP nor Domain provided
		return fmt.Errorf("SCOPE_VIOLATION: target IP and domain are both empty (fail-closed)")
	}

	// 3. Port evaluation (if Port > 0)
	if target.Port > 0 {
		// Critical Port Blacklist Check (e.g., Active Directory / SCADA protection)
		for _, blkRange := range policy.BlacklistedPorts {
			if blkRange.Contains(target.Port) {
				return fmt.Errorf("SCOPE_VIOLATION: target port %d is explicitly blacklisted (protected infrastructure port range %d-%d)",
					target.Port, blkRange.Start, blkRange.End)
			}
		}

		// Allowed Ports Whitelist Check (if configured)
		if len(policy.AllowedPorts) > 0 {
			portAllowed := false
			for _, allowedRange := range policy.AllowedPorts {
				if allowedRange.Contains(target.Port) {
					portAllowed = true
					break
				}
			}
			if !portAllowed {
				return fmt.Errorf("SCOPE_VIOLATION: target port %d is not within authorized port ranges", target.Port)
			}
		}
	}

	// 4. Protocol evaluation (if Protocol specified and AllowedProtocols configured)
	if target.Protocol != "" && len(policy.AllowedProtocols) > 0 {
		protoAllowed := false
		for _, allowedProto := range policy.AllowedProtocols {
			if strings.EqualFold(allowedProto, target.Protocol) {
				protoAllowed = true
				break
			}
		}
		if !protoAllowed {
			return fmt.Errorf("SCOPE_VIOLATION: protocol '%s' is not within authorized protocols %v", target.Protocol, policy.AllowedProtocols)
		}
	}

	// 5. Domain evaluation (if Domain specified and AllowedDomains configured)
	if target.Domain != "" && len(policy.AllowedDomains) > 0 {
		domainAllowed := false
		for _, allowedDomain := range policy.AllowedDomains {
			if matchesDomainPattern(allowedDomain, target.Domain) {
				domainAllowed = true
				break
			}
		}
		if !domainAllowed {
			return fmt.Errorf("SCOPE_VIOLATION: target domain '%s' is not within authorized domains %v", target.Domain, policy.AllowedDomains)
		}
	}

	return nil
}

// matchesDomainPattern performs domain wildcard matching:
// "*.corp.internal" matches "api.corp.internal" and "sub.api.corp.internal".
// "exact.com" matches "exact.com" case-insensitively.
func matchesDomainPattern(pattern, domain string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	domain = strings.ToLower(strings.TrimSpace(domain))

	if pattern == domain {
		return true
	}

	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // e.g. ".corp.internal"
		return strings.HasSuffix(domain, suffix)
	}

	return false
}
