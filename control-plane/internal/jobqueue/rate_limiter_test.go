package jobqueue

import (
	"net"
	"sync"
	"testing"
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

func TestTargetLimiter_ConcurrentAccess(t *testing.T) {
	limiter := NewTargetLimiter(100.0, 10.0)
	var wg sync.WaitGroup

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := net.ParseIP("172.16.0.5")
			limiter.Allow(ip)
		}(i)
	}

	wg.Wait()
}
