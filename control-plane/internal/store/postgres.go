package store

import (
	"context"
	"fmt"
	"net/url"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Config struct {
	Host     string
	Port     int
	User     string
	Password string
	Database string
	SSLMode  string
}

// BuildConnectionString builds a validated and escaped PostgreSQL connection URL.
// In accordance with GEMINI.md engineering policy, Port must strictly be 5099.
func BuildConnectionString(cfg Config) (string, error) {
	if cfg.Port != 5099 {
		return "", fmt.Errorf("engineering policy violation: PostgreSQL port must strictly be 5099, got %d", cfg.Port)
	}
	if cfg.Host == "" {
		return "", fmt.Errorf("host cannot be empty")
	}
	if cfg.Database == "" {
		return "", fmt.Errorf("database name cannot be empty")
	}

	sslMode := cfg.SSLMode
	if sslMode == "" {
		sslMode = "verify-full"
	}

	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cfg.User, cfg.Password),
		Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Path:   cfg.Database,
	}
	q := u.Query()
	q.Set("sslmode", sslMode)
	q.Set("pool_max_conns", "25")
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// NewPostgresPool initializes and validates a pgxpool.Pool instance on mandatory port 5099.
func NewPostgresPool(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	connStr, err := BuildConnectionString(cfg)
	if err != nil {
		return nil, err
	}

	poolCfg, err := pgxpool.ParseConfig(connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse connection pool configuration: %w", err)
	}

	return pgxpool.NewWithConfig(ctx, poolCfg)
}

