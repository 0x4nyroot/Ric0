package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type mockPinger struct {
	pingFn func(ctx context.Context) error
}

func (m *mockPinger) Ping(ctx context.Context) error {
	if m.pingFn != nil {
		return m.pingFn(ctx)
	}
	return nil
}

type mockVersionChecker struct {
	verFn func() (uint, bool, error)
}

func (m *mockVersionChecker) Version() (uint, bool, error) {
	if m.verFn != nil {
		return m.verFn()
	}
	return 3, false, nil
}

func TestHealthHandler_Healthy(t *testing.T) {
	pinger := &mockPinger{}
	verChecker := &mockVersionChecker{
		verFn: func() (uint, bool, error) {
			return 3, false, nil
		},
	}

	handler := HealthHandler(pinger, verChecker, 5099)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 OK, got %d", rec.Code)
	}

	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/json; charset=utf-8" {
		t.Errorf("expected application/json; charset=utf-8, got %s", contentType)
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}

	if resp.Status != "ok" {
		t.Errorf("expected status 'ok', got '%s'", resp.Status)
	}
	if !resp.DBConnected {
		t.Errorf("expected db_connected to be true")
	}
	if resp.SchemaVersion != 3 {
		t.Errorf("expected schema_version 3, got %d", resp.SchemaVersion)
	}
	if resp.Port != 5099 {
		t.Errorf("expected port 5099, got %d", resp.Port)
	}
	if resp.Error != "" {
		t.Errorf("expected empty error, got '%s'", resp.Error)
	}
}

func TestHealthHandler_DBPingFailure(t *testing.T) {
	pinger := &mockPinger{
		pingFn: func(ctx context.Context) error {
			return errors.New("connection refused on port 5099")
		},
	}
	verChecker := &mockVersionChecker{}

	handler := HealthHandler(pinger, verChecker, 5099)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 Service Unavailable, got %d", rec.Code)
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}

	if resp.Status != "error" {
		t.Errorf("expected status 'error', got '%s'", resp.Status)
	}
	if resp.DBConnected {
		t.Errorf("expected db_connected to be false on ping failure")
	}
	if resp.Error == "" {
		t.Errorf("expected error message in response")
	}
}

func TestHealthHandler_SchemaDirty(t *testing.T) {
	pinger := &mockPinger{}
	verChecker := &mockVersionChecker{
		verFn: func() (uint, bool, error) {
			return 2, true, nil
		},
	}

	handler := HealthHandler(pinger, verChecker, 5099)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 on dirty schema, got %d", rec.Code)
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}

	if resp.Status != "error" {
		t.Errorf("expected status 'error', got '%s'", resp.Status)
	}
	if resp.SchemaVersion != 2 {
		t.Errorf("expected schema_version 2, got %d", resp.SchemaVersion)
	}
	if resp.Error == "" {
		t.Errorf("expected dirty state error in response")
	}
}

func TestHealthHandler_SchemaVersionError(t *testing.T) {
	pinger := &mockPinger{}
	verChecker := &mockVersionChecker{
		verFn: func() (uint, bool, error) {
			return 0, false, errors.New("table schema_migrations does not exist")
		},
	}

	handler := HealthHandler(pinger, verChecker, 5099)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 on schema check error, got %d", rec.Code)
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}

	if resp.Status != "error" {
		t.Errorf("expected status 'error', got '%s'", resp.Status)
	}
}

func TestHealthHandler_NilPinger(t *testing.T) {
	handler := HealthHandler(nil, nil, 5099)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 for nil pinger, got %d", rec.Code)
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}

	if resp.DBConnected {
		t.Errorf("expected db_connected to be false for nil pinger")
	}
}

func TestHealthHandler_MethodNotAllowed(t *testing.T) {
	pinger := &mockPinger{}
	verChecker := &mockVersionChecker{}

	handler := HealthHandler(pinger, verChecker, 5099)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req := httptest.NewRequest(method, "/healthz", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected HTTP 405 Method Not Allowed for %s, got %d", method, rec.Code)
		}
	}
}
