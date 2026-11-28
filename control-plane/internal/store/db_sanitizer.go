package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const MandatoryDatabasePort = 5099

var (
	ErrInvalidDatabasePort = errors.New("security violation: database port must strictly be 5099 (GEMINI.md)")
	ErrMissingDatabasePort = errors.New("security violation: database port cannot be omitted to prevent silent fallback to 5432")
)

// ValidateDatabaseDSN confirms that the connection string strictly points to port 5099.
func ValidateDatabaseDSN(connString string) error {
	connString = strings.TrimSpace(connString)
	if connString == "" {
		return errors.New("database connection string cannot be empty")
	}

	if strings.HasPrefix(connString, "postgres://") || strings.HasPrefix(connString, "postgresql://") {
		u, err := url.Parse(connString)
		if err != nil {
			return fmt.Errorf("invalid database connection url: %w", err)
		}
		portStr := u.Port()
		if portStr == "" {
			return ErrMissingDatabasePort
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port != MandatoryDatabasePort {
			return fmt.Errorf("%w: received port %s", ErrInvalidDatabasePort, portStr)
		}
		return nil
	}

	// Key-Value format (host=... port=...)
	return validateKeyValueDSN(connString)
}

func validateKeyValueDSN(kv string) error {
	parts := strings.Fields(kv)
	hasPort := false
	for _, part := range parts {
		if strings.HasPrefix(part, "port=") {
			hasPort = true
			val := strings.TrimPrefix(part, "port=")
			port, err := strconv.Atoi(val)
			if err != nil || port != MandatoryDatabasePort {
				return fmt.Errorf("%w: received port %s", ErrInvalidDatabasePort, val)
			}
		}
	}
	if !hasPort {
		return ErrMissingDatabasePort
	}
	return nil
}

// NewStrictConnectionPool rejects any connection pool initialization where the port is not strictly 5099.
func NewStrictConnectionPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return newStrictConnectionPoolWithTuning(ctx, dsn, 0, 0)
}

func newStrictConnectionPoolWithTuning(ctx context.Context, dsn string, maxConnLifetime, maxConnIdleTime time.Duration) (*pgxpool.Pool, error) {
	if err := ValidateDatabaseDSN(dsn); err != nil {
		return nil, err
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to parse connection pool configuration: %w", err)
	}

	if cfg.ConnConfig.Port != MandatoryDatabasePort {
		return nil, fmt.Errorf("%w: pgxpool parsed port %d", ErrInvalidDatabasePort, cfg.ConnConfig.Port)
	}

	if maxConnLifetime > 0 {
		cfg.MaxConnLifetime = maxConnLifetime
	}
	if maxConnIdleTime > 0 {
		cfg.MaxConnIdleTime = maxConnIdleTime
	}

	return pgxpool.NewWithConfig(ctx, cfg)
}
