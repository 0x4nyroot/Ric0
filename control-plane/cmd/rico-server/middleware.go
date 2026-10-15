package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
)

/* ============================================================================
 * 1. TOKEN BUCKET RATE LIMITER MIDDLEWARE
 * ============================================================================ */

// TokenBucket implements a thread-safe token bucket rate limiter.
type TokenBucket struct {
	mu         sync.Mutex
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	lastRefill time.Time
}

// NewTokenBucket creates a new TokenBucket instance.
func NewTokenBucket(rate float64, burst int) *TokenBucket {
	return &TokenBucket{
		tokens:     float64(burst),
		capacity:   float64(burst),
		refillRate: rate,
		lastRefill: time.Now(),
	}
}

// Allow reports whether a single token is available, consuming it if allowed.
func (tb *TokenBucket) Allow() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	tb.lastRefill = now

	// Refill tokens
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

type visitor struct {
	limiter  *TokenBucket
	lastSeen time.Time
}

// IPRateLimiter maintains per-client-IP token bucket instances.
type IPRateLimiter struct {
	mu       sync.RWMutex
	visitors map[string]*visitor
	rate     float64
	burst    int
}

// NewIPRateLimiter creates a per-IP rate limiter with configured rate and burst.
func NewIPRateLimiter(rate float64, burst int) *IPRateLimiter {
	return &IPRateLimiter{
		visitors: make(map[string]*visitor),
		rate:     rate,
		burst:    burst,
	}
}

// GetLimiter retrieves or initializes a token bucket for the specified IP address.
func (rl *IPRateLimiter) GetLimiter(ip string) *TokenBucket {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	v, exists := rl.visitors[ip]
	if !exists {
		v = &visitor{
			limiter:  NewTokenBucket(rl.rate, rl.burst),
			lastSeen: time.Now(),
		}
		rl.visitors[ip] = v
		return v.limiter
	}

	v.lastSeen = time.Now()
	return v.limiter
}

// CleanupStale purges visitors that have been idle longer than olderThan.
func (rl *IPRateLimiter) CleanupStale(olderThan time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	for ip, v := range rl.visitors {
		if now.Sub(v.lastSeen) > olderThan {
			delete(rl.visitors, ip)
		}
	}
}

// RateLimitMiddleware enforces token-bucket rate limiting per IP address.
func RateLimitMiddleware(limiter *IPRateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := ExtractClientIP(r)
			tb := limiter.GetLimiter(ip)

			if !tb.Allow() {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "too many requests, please slow down")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// ExtractClientIP extracts the remote client IP from headers or connection.
func ExtractClientIP(r *http.Request) string {
	xff := r.Header.Get("X-Forwarded-For")
	if xff != "" {
		parts := strings.Split(xff, ",")
		ip := strings.TrimSpace(parts[0])
		if ip != "" && net.ParseIP(ip) != nil {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

/* ============================================================================
 * 2. PANIC RECOVERY MIDDLEWARE
 * ============================================================================ */

// RecoveryMiddleware captures unexpected panics, logs stack traces, and produces HTTP 500 JSON.
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				stack := debug.Stack()
				log.Printf("[PANIC RECOVERED] %v\nStack trace:\n%s", rec, string(stack))
				w.Header().Set("Content-Type", "application/json")
				writeError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "an unexpected internal server error occurred")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

/* ============================================================================
 * 3. WORM AUDIT LOG MIDDLEWARE
 * ============================================================================ */

// ResponseRecorder wraps http.ResponseWriter to capture status code and bytes written.
type ResponseRecorder struct {
	http.ResponseWriter
	StatusCode   int
	BytesWritten int64
}

// WriteHeader records HTTP status code.
func (rec *ResponseRecorder) WriteHeader(status int) {
	rec.StatusCode = status
	rec.ResponseWriter.WriteHeader(status)
}

// Write records the response body length.
func (rec *ResponseRecorder) Write(b []byte) (int, error) {
	n, err := rec.ResponseWriter.Write(b)
	rec.BytesWritten += int64(n)
	return n, err
}

// AuditLogPayload represents a structured entry in the WORM audit ledger format.
type AuditLogPayload struct {
	TimestampMicro int64  `json:"timestamp_micro"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	ClientIP       string `json:"client_ip"`
	StatusCode     int    `json:"status_code"`
	LatencyMs      int64  `json:"latency_ms"`
	BytesWritten   int64  `json:"bytes_written"`
	RequestSHA256  string `json:"request_sha256,omitempty"`
	UserAgent      string `json:"user_agent,omitempty"`
}

// AuditLogMiddleware records each HTTP request in structured audit log format and
// atomically appends to the PostgreSQL 5099 WORM audit ledger if ledgerSvc is provided.
func AuditLogMiddleware(ledgerSvc *evidence.LedgerService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Capture request SHA-256 for audit fidelity (bounded to 10MB to prevent memory exhaustion)
			var reqSHA string
			if r.Body != nil {
				limitedReader := io.LimitReader(r.Body, 10<<20)
				bodyBytes, err := io.ReadAll(limitedReader)
				if err == nil && len(bodyBytes) > 0 {
					sum := sha256.Sum256(bodyBytes)
					reqSHA = hex.EncodeToString(sum[:])
					r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				}
			}

			rec := &ResponseRecorder{
				ResponseWriter: w,
				StatusCode:     http.StatusOK,
			}

			next.ServeHTTP(rec, r)

			duration := time.Since(start)
			clientIP := ExtractClientIP(r)

			payload := AuditLogPayload{
				TimestampMicro: time.Now().UnixMicro(),
				Method:         r.Method,
				Path:           r.URL.Path,
				ClientIP:       clientIP,
				StatusCode:     rec.StatusCode,
				LatencyMs:      duration.Milliseconds(),
				BytesWritten:   rec.BytesWritten,
				RequestSHA256:  reqSHA,
				UserAgent:      r.UserAgent(),
			}

			payloadBytes, _ := json.Marshal(payload)
			log.Printf("[AUDIT] %s %s %d %dms %s\n", payload.Method, payload.Path, payload.StatusCode, payload.LatencyMs, payload.ClientIP)

			if ledgerSvc != nil {
				payloadStr := string(payloadBytes)
				// Record into WORM audit ledger under "system" entity
				_, _ = ledgerSvc.RecordEvent(r.Context(), "", "HTTP_API_ACCESS", reqSHA, &payloadStr)
			}
		})
	}
}

// MiddlewareChain chains multiple HTTP middlewares in order.
func MiddlewareChain(middlewares ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(final http.Handler) http.Handler {
		for i := len(middlewares) - 1; i >= 0; i-- {
			final = middlewares[i](final)
		}
		return final
	}
}
