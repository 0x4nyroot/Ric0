package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestValidateDatabaseDSN_ValidURL5099(t *testing.T) {
	validURLs := []string{
		"postgres://rric00_admin:secret@localhost:5099/rric00_evidence_db",
		"postgresql://rric00_admin:secret@127.0.0.1:5099/rric00_evidence_db?sslmode=disable",
		"postgres://app_user:p%40ssw0rd@10.200.0.5:5099/audit_ledger",
		"postgresql://audit:token@[::1]:5099/evidence",
	}

	for _, dsn := range validURLs {
		t.Run(dsn, func(t *testing.T) {
			if err := ValidateDatabaseDSN(dsn); err != nil {
				t.Fatalf("expected valid DSN for %s, got: %v", dsn, err)
			}
		})
	}
}

func TestValidateDatabaseDSN_ValidKeyValue5099(t *testing.T) {
	validKVs := []string{
		"host=localhost port=5099 user=rric00_admin password=secret dbname=rric00_evidence_db",
		"host=127.0.0.1 port=5099 dbname=db sslmode=disable",
		"port=5099 host=db.internal user=u password=p",
		"  host=10.0.0.1   port=5099   dbname=rric00  ",
	}

	for _, dsn := range validKVs {
		t.Run(dsn, func(t *testing.T) {
			if err := ValidateDatabaseDSN(dsn); err != nil {
				t.Fatalf("expected valid DSN for %s, got: %v", dsn, err)
			}
		})
	}
}

func TestValidateDatabaseDSN_RejectPort5432(t *testing.T) {
	forbiddenDSNs := []string{
		"postgres://user:pass@localhost:5432/rric00_evidence_db",
		"postgresql://rric00_admin:secret@127.0.0.1:5432/rric00_evidence_db?sslmode=disable",
		"host=localhost port=5432 user=rric00_admin dbname=rric00",
		"port=5432 host=10.0.0.1 dbname=rric00",
	}

	for _, dsn := range forbiddenDSNs {
		t.Run(dsn, func(t *testing.T) {
			err := ValidateDatabaseDSN(dsn)
			if err == nil {
				t.Fatalf("expected rejection for standard port 5432 (%s), got nil", dsn)
			}
			if !errors.Is(err, ErrInvalidDatabasePort) {
				t.Fatalf("expected ErrInvalidDatabasePort for %s, got: %v", dsn, err)
			}
		})
	}
}

func TestValidateDatabaseDSN_RejectOtherNon5099Ports(t *testing.T) {
	otherPorts := []string{
		"postgres://user:pass@localhost:5098/db",
		"postgres://user:pass@localhost:5100/db",
		"postgres://user:pass@localhost:8443/db",
		"postgresql://user:pass@localhost:65535/db",
		"host=localhost port=5098 user=rric00 dbname=db",
		"host=127.0.0.1 port=8080 dbname=db",
	}

	for _, dsn := range otherPorts {
		t.Run(dsn, func(t *testing.T) {
			err := ValidateDatabaseDSN(dsn)
			if err == nil {
				t.Fatalf("expected rejection for non-5099 port (%s), got nil", dsn)
			}
			if !errors.Is(err, ErrInvalidDatabasePort) {
				t.Fatalf("expected ErrInvalidDatabasePort for %s, got: %v", dsn, err)
			}
		})
	}
}

func TestValidateDatabaseDSN_RejectMissingPort(t *testing.T) {
	missingPortDSNs := []string{
		"postgres://user:pass@localhost/rric00_evidence_db",
		"postgresql://rric00_admin:secret@127.0.0.1/db?sslmode=disable",
		"postgresql://10.0.0.1/evidence",
		"host=localhost user=rric00_admin password=secret dbname=rric00_evidence_db",
		"host=127.0.0.1 dbname=db sslmode=disable",
	}

	for _, dsn := range missingPortDSNs {
		t.Run(dsn, func(t *testing.T) {
			err := ValidateDatabaseDSN(dsn)
			if err == nil {
				t.Fatalf("expected rejection for missing port (%s), got nil", dsn)
			}
			if !errors.Is(err, ErrMissingDatabasePort) {
				t.Fatalf("expected ErrMissingDatabasePort for %s, got: %v", dsn, err)
			}
		})
	}
}

func TestValidateDatabaseDSN_MalformedInputs(t *testing.T) {
	malformedInputs := []struct {
		name string
		dsn  string
	}{
		{"empty string", ""},
		{"whitespace only", "     \t\n  "},
		{"invalid url characters", "postgres://%gh%&@localhost:5099/db"},
		{"non-numeric port in url", "postgres://user:pass@localhost:invalidport/db"},
		{"non-numeric port in kv", "host=localhost port=notanumber dbname=db"},
	}

	for _, tc := range malformedInputs {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDatabaseDSN(tc.dsn)
			if err == nil {
				t.Fatalf("expected error for malformed input %q, got nil", tc.dsn)
			}
		})
	}
}

func TestNewStrictConnectionPool_PortRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 1. Standard port 5432 must be rejected fail-closed before any network call
	pool, err := NewStrictConnectionPool(ctx, "postgres://user:pass@localhost:5432/db")
	if err == nil {
		if pool != nil {
			pool.Close()
		}
		t.Fatal("expected NewStrictConnectionPool to reject port 5432, got nil error")
	}
	if !errors.Is(err, ErrInvalidDatabasePort) {
		t.Fatalf("expected ErrInvalidDatabasePort, got: %v", err)
	}

	// 2. Missing port must be rejected fail-closed
	pool, err = NewStrictConnectionPool(ctx, "postgres://user:pass@localhost/db")
	if err == nil {
		if pool != nil {
			pool.Close()
		}
		t.Fatal("expected NewStrictConnectionPool to reject missing port, got nil error")
	}
	if !errors.Is(err, ErrMissingDatabasePort) {
		t.Fatalf("expected ErrMissingDatabasePort, got: %v", err)
	}

	// 3. Key-value format with port 5432 must be rejected
	pool, err = NewStrictConnectionPool(ctx, "host=localhost port=5432 dbname=db")
	if err == nil {
		if pool != nil {
			pool.Close()
		}
		t.Fatal("expected NewStrictConnectionPool to reject kv port 5432, got nil error")
	}
	if !errors.Is(err, ErrInvalidDatabasePort) {
		t.Fatalf("expected ErrInvalidDatabasePort, got: %v", err)
	}

	// 4. Empty DSN
	pool, err = NewStrictConnectionPool(ctx, "")
	if err == nil {
		if pool != nil {
			pool.Close()
		}
		t.Fatal("expected error for empty DSN, got nil")
	}
}
