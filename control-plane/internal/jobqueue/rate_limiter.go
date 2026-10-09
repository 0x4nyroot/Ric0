package jobqueue

import (
	"net"
	"sync"
	"time"
)

// TokenBucket implements a thread-safe token bucket rate limiter.
type TokenBucket struct {
	mu           sync.Mutex
	capacity     float64
	tokens       float64
	refillRate   float64 // tokens per second
	lastRefilled time.Time
}

func NewTokenBucket(capacity float64, refillRate float64) *TokenBucket {
	return &TokenBucket{
		capacity:     capacity,
		tokens:       capacity,
		refillRate:   refillRate,
		lastRefilled: time.Now(),
	}
}

func (tb *TokenBucket) Allow() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(tb.lastRefilled).Seconds()
	tb.lastRefilled = now

	tb.tokens += elapsed * tb.refillRate
	if tb.tokens > tb.capacity {
		tb.tokens = tb.capacity
	}

	if tb.tokens >= 1.0 {
		tb.tokens -= 1.0
		return true
	}
	return false
}

type TargetLimiter struct {
	mu         sync.RWMutex
	limiters   map[string]*TokenBucket
	capacity   float64
	refillRate float64
}

func NewTargetLimiter(capacity float64, refillRate float64) *TargetLimiter {
	return &TargetLimiter{
		limiters:   make(map[string]*TokenBucket),
		capacity:   capacity,
		refillRate: refillRate,
	}
}

// SubnetKey computes safe /24 for IPv4 and /64 for IPv6.
func SubnetKey(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

func (tl *TargetLimiter) Allow(ip net.IP) bool {
	key := SubnetKey(ip)

	tl.mu.RLock()
	limiter, exists := tl.limiters[key]
	tl.mu.RUnlock()

	if !exists {
		tl.mu.Lock()
		limiter, exists = tl.limiters[key]
		if !exists {
			limiter = NewTokenBucket(tl.capacity, tl.refillRate)
			tl.limiters[key] = limiter
		}
		tl.mu.Unlock()
	}

	return limiter.Allow()
}
