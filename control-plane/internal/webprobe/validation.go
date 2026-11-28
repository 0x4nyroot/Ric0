package webprobe

import (
	"fmt"
	"net"
	"strings"
)

// HasHTTPControlOrSpace reports whether s contains ASCII space, control bytes (<= 0x20), or DEL (0x7f).
func HasHTTPControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// HasCRLFOrCtrl reports whether s contains CR, LF, DEL, or non-tab ASCII control characters.
func HasCRLFOrCtrl(s string) bool {
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0x7f || (r < 0x20 && r != '\t') {
			return true
		}
	}
	return false
}

// ValidateAndNormalizeTargetHost validates that raw is a bare IPv4/IPv6 literal (optionally
// bracketed IPv6 like "[::1]") or RFC-safe hostname without URL schemes, userinfo ('@'),
// paths, queries, fragments, or embedded ':port'. Returns the canonical unbracketed host.
func ValidateAndNormalizeTargetHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "127.0.0.1", nil
	}
	if HasHTTPControlOrSpace(host) {
		return "", fmt.Errorf("target_host contains invalid control or whitespace characters")
	}
	if strings.Contains(host, "://") {
		return "", fmt.Errorf("target_host must be a bare host or IP without URL scheme")
	}
	if strings.ContainsAny(host, "@/?#\\,;\"'`") {
		return "", fmt.Errorf("target_host contains disallowed URL/SSRF delimiter characters")
	}

	// Handle bracketed IPv6 literals such as "[::1]" cleanly while rejecting malformed brackets or "[::1]:port".
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return "", fmt.Errorf("target_host has mismatched IPv6 brackets")
		}
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		if ip == nil || !strings.Contains(inner, ":") {
			return "", fmt.Errorf("target_host bracketed literal %q is not a valid IPv6 address", host)
		}
		return inner, nil
	}

	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}

	// Reject embedded host:port or malformed IPv6 addresses.
	if strings.Contains(host, ":") {
		return "", fmt.Errorf("target_host must not include embedded :port (use target_port)")
	}
	if len(host) > 253 {
		return "", fmt.Errorf("target_host exceeds maximum DNS length (253)")
	}
	for _, r := range host {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlnum && r != '.' && r != '-' && r != '_' {
			return "", fmt.Errorf("target_host contains disallowed character %q", r)
		}
	}
	return host, nil
}
