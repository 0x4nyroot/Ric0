package jobqueue

import (
	"net"
	"sync"
	"time"
)

// TokenBucket implements a thread-safe token bucket rate limiter with backoff calculation.
type TokenBucket struct {
	mu           sync.Mutex
	capacity     float64
	tokens       float64
	refillRate   float64 // tokens per second
	lastRefilled time.Time
}

// NewTokenBucket creates a TokenBucket initialized to maximum capacity.
func NewTokenBucket(capacity float64, refillRate float64) *TokenBucket {
	return &TokenBucket{
		capacity:     capacity,
		tokens:       capacity,
		refillRate:   refillRate,
		lastRefilled: time.Now(),
	}
}

// Allow attempts to consume 1 token. Returns true if granted, false otherwise.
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

// RetryAfter calculates the remaining duration until at least 1 token is refilled.
// Returns 0 if a token is immediately available.
func (tb *TokenBucket) RetryAfter() time.Duration {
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
		return 0
	}

	if tb.refillRate <= 0 {
		return time.Hour
	}

	needed := 1.0 - tb.tokens
	seconds := needed / tb.refillRate
	// Round up to nearest microsecond
	micros := int64(seconds*1e6 + 0.999)
	if micros < 1 {
		micros = 1
	}
	return time.Duration(micros) * time.Microsecond
}

// TargetLimiter enforces per-subnet token bucket rate limits with backoff calculations.
type TargetLimiter struct {
	mu         sync.RWMutex
	limiters   map[string]*TokenBucket
	capacity   float64
	refillRate float64
}

// NewTargetLimiter initializes a TargetLimiter with the specified capacity and refill rate.
func NewTargetLimiter(capacity float64, refillRate float64) *TargetLimiter {
	return &TargetLimiter{
		limiters:   make(map[string]*TokenBucket),
		capacity:   capacity,
		refillRate: refillRate,
	}
}

// SubnetKey computes canonical /24 CIDR for IPv4 and /64 CIDR for IPv6.
// Also handles IPv4-mapped IPv6 addresses safely.
func SubnetKey(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	if len(ip) == net.IPv6len {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return "unknown"
}

// getOrCreate retrieves or allocates a TokenBucket for the given subnet key using double-checked locking.
func (tl *TargetLimiter) getOrCreate(key string) *TokenBucket {
	tl.mu.RLock()
	limiter, exists := tl.limiters[key]
	tl.mu.RUnlock()

	if exists {
		return limiter
	}

	tl.mu.Lock()
	defer tl.mu.Unlock()

	limiter, exists = tl.limiters[key]
	if !exists {
		limiter = NewTokenBucket(tl.capacity, tl.refillRate)
		tl.limiters[key] = limiter
	}
	return limiter
}

// Allow determines if an operation is permitted for the target IP's subnet.
func (tl *TargetLimiter) Allow(ip net.IP) bool {
	key := SubnetKey(ip)
	limiter := tl.getOrCreate(key)
	return limiter.Allow()
}

// RetryAfter calculates the backoff duration until the next token is ready for the target IP's subnet.
func (tl *TargetLimiter) RetryAfter(ip net.IP) time.Duration {
	key := SubnetKey(ip)
	limiter := tl.getOrCreate(key)
	return limiter.RetryAfter()
}
