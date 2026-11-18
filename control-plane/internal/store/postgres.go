package store

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Config struct {
	Host                string
	Port                int
	User                string
	Password            string
	Database            string
	SSLMode             string
	PoolMaxConns        int32
	PoolMinConns        int32
	PoolMaxConnLifetime time.Duration
	PoolMaxConnIdleTime time.Duration
}

// PoolStatsSnapshot captures pgxpool connection utilization and contention metrics.
type PoolStatsSnapshot struct {
	MaxConns             int32         `json:"max_conns"`
	TotalConns           int32         `json:"total_conns"`
	AcquiredConns        int32         `json:"acquired_conns"`
	IdleConns            int32         `json:"idle_conns"`
	ConstructingConns    int32         `json:"constructing_conns"`
	AcquireCount         int64         `json:"acquire_count"`
	AcquireDuration      time.Duration `json:"acquire_duration"`
	EmptyAcquireCount    int64         `json:"empty_acquire_count"`
	CanceledAcquireCount int64         `json:"canceled_acquire_count"`
	NewConnsCount        int64         `json:"new_conns_count"`
}

// SnapshotPoolStats extracts an atomic snapshot of pgxpool utilization and wait contention.
func SnapshotPoolStats(pool *pgxpool.Pool) PoolStatsSnapshot {
	if pool == nil {
		return PoolStatsSnapshot{}
	}
	st := pool.Stat()
	return PoolStatsSnapshot{
		MaxConns:             st.MaxConns(),
		TotalConns:           st.TotalConns(),
		AcquiredConns:        st.AcquiredConns(),
		IdleConns:            st.IdleConns(),
		ConstructingConns:    st.ConstructingConns(),
		AcquireCount:         st.AcquireCount(),
		AcquireDuration:      st.AcquireDuration(),
		EmptyAcquireCount:    st.EmptyAcquireCount(),
		CanceledAcquireCount: st.CanceledAcquireCount(),
		NewConnsCount:        st.NewConnsCount(),
	}
}

// BuildConnectionString builds a validated and escaped PostgreSQL connection URL.
// In accordance with GEMINI.md engineering policy, Port must strictly be 5099.
func BuildConnectionString(cfg Config) (string, error) {
	if cfg.Port != MandatoryDatabasePort {
		return "", fmt.Errorf("engineering policy violation: PostgreSQL port must strictly be %d, got %d", MandatoryDatabasePort, cfg.Port)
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

	maxConns := cfg.PoolMaxConns
	if maxConns <= 0 {
		maxConns = DefaultDBPoolMaxConns
	}
	if cfg.PoolMinConns < 0 {
		return "", fmt.Errorf("pool_min_conns cannot be negative, got %d", cfg.PoolMinConns)
	}
	if cfg.PoolMinConns > maxConns {
		return "", fmt.Errorf("pool_min_conns (%d) cannot exceed pool_max_conns (%d)", cfg.PoolMinConns, maxConns)
	}

	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cfg.User, cfg.Password),
		Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Path:   cfg.Database,
	}
	q := u.Query()
	q.Set("sslmode", sslMode)
	q.Set("pool_max_conns", strconv.FormatInt(int64(maxConns), 10))
	if cfg.PoolMinConns > 0 {
		q.Set("pool_min_conns", strconv.FormatInt(int64(cfg.PoolMinConns), 10))
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// NewPostgresPool initializes and validates a pgxpool.Pool instance on mandatory port 5099.
func NewPostgresPool(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	connStr, err := BuildConnectionString(cfg)
	if err != nil {
		return nil, err
	}

	return newStrictConnectionPoolWithTuning(ctx, connStr, cfg.PoolMaxConnLifetime, cfg.PoolMaxConnIdleTime)
}
