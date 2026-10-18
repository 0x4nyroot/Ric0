package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// HealthResponse represents the JSON payload returned by /healthz.
type HealthResponse struct {
	Status        string `json:"status"`
	DBConnected   bool   `json:"db_connected"`
	SchemaVersion uint   `json:"schema_version"`
	Port          int    `json:"port"`
	Error         string `json:"error,omitempty"`
}

// DBPinger defines the database connectivity probe interface.
type DBPinger interface {
	Ping(ctx context.Context) error
}

// VersionChecker defines the schema version probe interface.
type VersionChecker interface {
	Version() (uint, bool, error)
}

func writeJSON(w http.ResponseWriter, statusCode int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(data)
}

// HealthHandler returns an http.HandlerFunc that performs active health checks.
// It verifies connection pool responsiveness (Ping) and schema version integrity.
func HealthHandler(pinger DBPinger, verChecker VersionChecker, port int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		resp := HealthResponse{
			Status:        "ok",
			DBConnected:   true,
			SchemaVersion: 0,
			Port:          port,
		}

		// 1. Probe database connection pool
		if pinger == nil {
			resp.Status = "error"
			resp.DBConnected = false
			resp.Error = "database connection pool is uninitialized"
			writeJSON(w, http.StatusServiceUnavailable, resp)
			return
		}

		if err := pinger.Ping(ctx); err != nil {
			resp.Status = "error"
			resp.DBConnected = false
			resp.Error = fmt.Sprintf("database ping failed: %v", err)
			writeJSON(w, http.StatusServiceUnavailable, resp)
			return
		}

		// 2. Probe migration schema version and dirty state
		if verChecker != nil {
			version, dirty, err := verChecker.Version()
			if err != nil {
				resp.Status = "error"
				resp.Error = fmt.Sprintf("schema version check failed: %v", err)
				writeJSON(w, http.StatusServiceUnavailable, resp)
				return
			}
			if dirty {
				resp.Status = "error"
				resp.SchemaVersion = version
				resp.Error = fmt.Sprintf("database schema is dirty at version %d", version)
				writeJSON(w, http.StatusServiceUnavailable, resp)
				return
			}
			resp.SchemaVersion = version
		}

		writeJSON(w, http.StatusOK, resp)
	}
}

// devPinger implements DBPinger for ephemeral in-memory development mode.
type devPinger struct{}

func (devPinger) Ping(ctx context.Context) error {
	return nil
}

// devVersionChecker implements VersionChecker for ephemeral in-memory development mode.
type devVersionChecker struct{}

func (devVersionChecker) Version() (uint, bool, error) {
	return 4, false, nil
}

