package jobqueue

import (
	"net"
	"sync"
	"testing"
	"time"
)

func TestTargetLimiter_IPv4AndIPv6(t *testing.T) {
	limiter := NewTargetLimiter(2.0, 10.0)

	// IPv4 /24 grouping
	ip1 := net.ParseIP("192.168.1.10")
	ip2 := net.ParseIP("192.168.1.20")
	ipOther := net.ParseIP("10.0.0.1")

	if !limiter.Allow(ip1) {
		t.Fatalf("first token should be allowed")
	}
	if !limiter.Allow(ip2) {
		t.Fatalf("second token in same /24 should be allowed (capacity=2)")
	}
	// Third immediate token should be rate limited
	if limiter.Allow(ip1) {
		t.Fatalf("third immediate token should be blocked by rate limit")
	}

	// Other subnet should have independent bucket
	if !limiter.Allow(ipOther) {
		t.Fatalf("independent subnet token should be allowed")
	}

	// IPv6 /64 grouping
	ip6_1 := net.ParseIP("2001:db8:abcd:0012::1")
	ip6_2 := net.ParseIP("2001:db8:abcd:0012::2")
	if !limiter.Allow(ip6_1) {
		t.Fatalf("IPv6 token should be allowed")
	}
	if !limiter.Allow(ip6_2) {
		t.Fatalf("IPv6 token 2 in same /64 should be allowed")
	}
	if limiter.Allow(ip6_1) {
		t.Fatalf("IPv6 token 3 should be rate limited")
	}
}

func TestSubnetKey(t *testing.T) {
	tests := []struct {
		ip       string
		expected string
	}{
		{"192.168.1.55", "192.168.1.0/24"},
		{"10.200.35.1", "10.200.35.0/24"},
		{"2001:db8:85a3::8a2e:370:7334", "2001:db8:85a3::/64"},
		{"::ffff:192.168.10.5", "192.168.10.0/24"}, // IPv4-mapped IPv6
	}

	for _, tc := range tests {
		ip := net.ParseIP(tc.ip)
		key := SubnetKey(ip)
		if key != tc.expected {
			t.Errorf("SubnetKey(%s) = %s; want %s", tc.ip, key, tc.expected)
		}
	}

	if SubnetKey(nil) != "unknown" {
		t.Fatalf("SubnetKey(nil) should return 'unknown'")
	}
}

func TestTargetLimiter_RetryAfter(t *testing.T) {
	// 1 token capacity, 10 tokens per second (0.1s per token)
	limiter := NewTargetLimiter(1.0, 10.0)
	ip := net.ParseIP("172.20.0.10")

	// Initially token is available
	waitBefore := limiter.RetryAfter(ip)
	if waitBefore != 0 {
		t.Fatalf("expected RetryAfter 0 before consumption, got %v", waitBefore)
	}

	if !limiter.Allow(ip) {
		t.Fatalf("first token should be allowed")
	}

	// Immediate RetryAfter should be around 100ms
	waitAfter := limiter.RetryAfter(ip)
	if waitAfter <= 0 || waitAfter > 150*time.Millisecond {
		t.Fatalf("expected RetryAfter between 0 and 150ms, got %v", waitAfter)
	}

	// Sleep for the indicated backoff duration
	time.Sleep(waitAfter)

	// Now token should be available
	if !limiter.Allow(ip) {
		t.Fatalf("token should be allowed after waiting RetryAfter")
	}
}

func TestTargetLimiter_ConcurrentAccess(t *testing.T) {
	limiter := NewTargetLimiter(100.0, 10.0)
	var wg sync.WaitGroup

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := net.ParseIP("172.16.0.5")
			limiter.Allow(ip)
			_ = limiter.RetryAfter(ip)
		}(i)
	}

	wg.Wait()
}
