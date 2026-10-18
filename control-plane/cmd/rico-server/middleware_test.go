package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/store"
)

// mockLedgerRepoForMiddleware provides an in-memory audit ledger repository for testing.
type mockLedgerRepoForMiddleware struct {
	mu     sync.Mutex
	blocks []store.AuditLedgerEntry
}

func newMockLedgerRepoForMiddleware() *mockLedgerRepoForMiddleware {
	return &mockLedgerRepoForMiddleware{
		blocks: make([]store.AuditLedgerEntry, 0),
	}
}

func (m *mockLedgerRepoForMiddleware) AppendBlock(ctx context.Context, entry *store.AuditLedgerEntry) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	seqID := uint64(len(m.blocks) + 1)
	entry.SequenceID = seqID
	if entry.BlockTimestamp.IsZero() {
		entry.BlockTimestamp = time.Now().Truncate(time.Microsecond)
	}
	m.blocks = append(m.blocks, *entry)
	return seqID, nil
}

func (m *mockLedgerRepoForMiddleware) ReadChain(ctx context.Context, fromSeq uint64, limit int) ([]store.AuditLedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	result := make([]store.AuditLedgerEntry, 0)
	for _, b := range m.blocks {
		if b.SequenceID >= fromSeq {
			result = append(result, b)
			if limit > 0 && len(result) >= limit {
				break
			}
		}
	}
	return result, nil
}

func (m *mockLedgerRepoForMiddleware) GetLatestBlock(ctx context.Context) (*store.AuditLedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.blocks) == 0 {
		return nil, store.ErrNotFound
	}
	latest := m.blocks[len(m.blocks)-1]
	return &latest, nil
}

func (m *mockLedgerRepoForMiddleware) CountBlocks(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.blocks)), nil
}

func TestRateLimitMiddleware_AllowAndExceed(t *testing.T) {
	limiter := NewIPRateLimiter(2.0, 3) // 2 req/sec, burst 3
	mw := RateLimitMiddleware(limiter)

	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	handler := mw(dummyHandler)

	// First 3 requests from 10.0.0.1 should succeed
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/api/v1/test", nil)
		req.RemoteAddr = "10.0.0.1:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request #%d expected 200 OK, got %d", i+1, rec.Code)
		}
	}

	// 4th request from 10.0.0.1 should be rate-limited
	{
		req := httptest.NewRequest("GET", "/api/v1/test", nil)
		req.RemoteAddr = "10.0.0.1:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Too Many Requests, got %d", rec.Code)
		}
		if rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("expected Retry-After header '1', got '%s'", rec.Header().Get("Retry-After"))
		}

		var errResp APIErrorResponse
		if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
			t.Fatalf("failed to decode 429 error response: %v", err)
		}
		if errResp.Error != "RATE_LIMIT_EXCEEDED" {
			t.Fatalf("expected error 'RATE_LIMIT_EXCEEDED', got '%s'", errResp.Error)
		}
	}

	// Request from another IP (10.0.0.2) should succeed (IP isolation)
	{
		req := httptest.NewRequest("GET", "/api/v1/test", nil)
		req.RemoteAddr = "10.0.0.2:54321"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request from isolated IP expected 200 OK, got %d", rec.Code)
		}
	}

	// Test X-Forwarded-For parsing
	{
		req := httptest.NewRequest("GET", "/api/v1/test", nil)
		req.Header.Set("X-Forwarded-For", "192.168.10.50, 10.0.0.1")
		ip := ExtractClientIP(req)
		if ip != "192.168.10.50" {
			t.Fatalf("expected extracted IP 192.168.10.50, got '%s'", ip)
		}
	}

	// Test cleanup of stale visitors
	limiter.CleanupStale(0) // Purge everything older than 0
	limiter.mu.RLock()
	count := len(limiter.visitors)
	limiter.mu.RUnlock()
	if count != 0 {
		t.Fatalf("expected 0 visitors after cleanup, got %d", count)
	}
}

func TestRecoveryMiddleware_RecoversPanic(t *testing.T) {
	panicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("critical database connection failure simulation")
	})

	handler := RecoveryMiddleware(panicHandler)

	req := httptest.NewRequest("GET", "/api/v1/panic", nil)
	rec := httptest.NewRecorder()

	// Ensure execution does not crash test process
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500, got %d", rec.Code)
	}

	var errResp APIErrorResponse
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode recovery JSON error: %v", err)
	}
	if errResp.Error != "INTERNAL_SERVER_ERROR" {
		t.Fatalf("expected error 'INTERNAL_SERVER_ERROR', got '%s'", errResp.Error)
	}
}

func TestAuditLogMiddleware_RecordsLogAndLedger(t *testing.T) {
	ledgerRepo := newMockLedgerRepoForMiddleware()
	ledgerSvc := evidence.NewLedgerService(ledgerRepo)

	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom-Header", "true")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"created"}`))
	})

	mw := AuditLogMiddleware(ledgerSvc)
	handler := mw(targetHandler)

	reqBody := `{"action":"start_probe","target":"10.0.0.5"}`
	req := httptest.NewRequest("POST", "/api/v1/validations", bytes.NewBufferString(reqBody))
	req.RemoteAddr = "192.168.1.50:9000"
	req.Header.Set("User-Agent", "Rric00-TestClient/1.0")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected status 201, got %d", rec.Code)
	}

	// Verify block was appended to WORM audit ledger
	ledgerRepo.mu.Lock()
	blockCount := len(ledgerRepo.blocks)
	var accessBlock store.AuditLedgerEntry
	for _, b := range ledgerRepo.blocks {
		if b.EventType == "HTTP_API_ACCESS" {
			accessBlock = b
			break
		}
	}
	ledgerRepo.mu.Unlock()

	if blockCount < 2 { // Genesis + HTTP_API_ACCESS
		t.Fatalf("expected at least 2 ledger blocks, got %d", blockCount)
	}

	if accessBlock.EventType != "HTTP_API_ACCESS" {
		t.Fatalf("expected HTTP_API_ACCESS event in ledger, got '%s'", accessBlock.EventType)
	}

	if accessBlock.PayloadData == nil {
		t.Fatal("expected non-nil PayloadData in ledger block")
	}

	var payload AuditLogPayload
	if err := json.Unmarshal([]byte(*accessBlock.PayloadData), &payload); err != nil {
		t.Fatalf("failed to parse ledger payload JSON: %v", err)
	}

	if payload.Method != "POST" || payload.Path != "/api/v1/validations" {
		t.Fatalf("unexpected method/path in audit payload: %s %s", payload.Method, payload.Path)
	}
	if payload.StatusCode != http.StatusCreated {
		t.Fatalf("expected StatusCode 201, got %d", payload.StatusCode)
	}
	if payload.ClientIP != "192.168.1.50" {
		t.Fatalf("expected ClientIP 192.168.1.50, got %s", payload.ClientIP)
	}
	if payload.RequestSHA256 == "" {
		t.Fatal("expected non-empty RequestSHA256")
	}
}

func TestMiddlewareChain(t *testing.T) {
	var execOrder []string

	mw1 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			execOrder = append(execOrder, "mw1_in")
			next.ServeHTTP(w, r)
			execOrder = append(execOrder, "mw1_out")
		})
	}

	mw2 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			execOrder = append(execOrder, "mw2_in")
			next.ServeHTTP(w, r)
			execOrder = append(execOrder, "mw2_out")
		})
	}

	chain := MiddlewareChain(mw1, mw2)
	finalHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		execOrder = append(execOrder, "handler")
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	chain(finalHandler).ServeHTTP(rec, req)

	expected := []string{"mw1_in", "mw2_in", "handler", "mw2_out", "mw1_out"}
	if fmt.Sprintf("%v", execOrder) != fmt.Sprintf("%v", expected) {
		t.Fatalf("expected execution order %v, got %v", expected, execOrder)
	}
}
