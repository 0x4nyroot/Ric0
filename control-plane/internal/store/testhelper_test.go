//go:build integration

package store_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

// findMigrationsDir locates the migrations directory containing up/down SQL scripts.
func findMigrationsDir() string {
	if p := os.Getenv("RICO_MIGRATIONS_PATH"); p != "" {
		return p
	}
	dir, err := os.Getwd()
	if err != nil {
		return "../../../deployments/migrations"
	}
	for {
		candidate := filepath.Join(dir, "deployments", "migrations")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "../../../deployments/migrations"
}

// getTestConfig returns the verified database configuration targeting strictly Port 5099.
func getTestConfig() store.Config {
	host := os.Getenv("RICO_DB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}

	dbName := os.Getenv("RICO_DB_NAME")
	if dbName == "" {
		dbName = "rric00_test_db"
	}

	user := os.Getenv("RICO_DB_USER")
	if user == "" {
		user = "rric00_admin"
	}

	password := os.Getenv("RICO_DB_PASSWORD")
	if password == "" {
		password = "rric00_secure_pass"
	}

	sslMode := os.Getenv("RICO_DB_SSLMODE")
	if sslMode == "" {
		sslMode = "disable"
	}

	return store.Config{
		Host:     host,
		Port:     5099, // Strict policy Port 5099 per GEMINI.md
		User:     user,
		Password: password,
		Database: dbName,
		SSLMode:  sslMode,
	}
}

// SetupTestDB establishes an isolated connection pool to PostgreSQL 16 on port 5099,
// resets the public schema to ensure zero residue from prior test executions,
// runs all schema migrations, and registers clean teardown handlers.
func SetupTestDB(t *testing.T) (*pgxpool.Pool, func()) {
	t.Helper()

	cfg := getTestConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		t.Fatalf("SetupTestDB: failed to connect to PostgreSQL test instance on port 5099: %v", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("SetupTestDB: pool ping failed on port 5099 (is rric00_postgres_test running?): %v", err)
	}

	// Drop and recreate schema public to guarantee clean isolation
	cleanSQL := `
		DROP SCHEMA public CASCADE;
		CREATE SCHEMA public;
		GRANT ALL ON SCHEMA public TO CURRENT_USER;
		GRANT ALL ON SCHEMA public TO public;
	`
	if _, err := pool.Exec(ctx, cleanSQL); err != nil {
		pool.Close()
		t.Fatalf("SetupTestDB: failed to reset public schema: %v", err)
	}

	// Execute migrations using internal/store/migrator.go
	migrationsPath := findMigrationsDir()
	migrator := store.NewMigrator(pool, migrationsPath)
	version, err := migrator.Up()
	if err != nil {
		pool.Close()
		t.Fatalf("SetupTestDB: migration up failed with path '%s': %v", migrationsPath, err)
	}

	ver, dirty, err := migrator.Version()
	if err != nil || dirty || ver == 0 {
		pool.Close()
		t.Fatalf("SetupTestDB: invalid migration state after up: version=%d, dirty=%v, err=%v", ver, dirty, err)
	}
	_ = version

	cleanup := func() {
		pool.Close()
	}

	t.Cleanup(cleanup)

	return pool, cleanup
}

// SetupTestRepos initializes the test DB and constructs the aggregated repository container.
func SetupTestRepos(t *testing.T) (*pgxpool.Pool, *store.Repositories, func()) {
	t.Helper()
	pool, cleanup := SetupTestDB(t)
	repos := repository.NewRepositories(pool)
	return pool, repos, cleanup
}

func TestSetupTestDB(t *testing.T) {
	pool, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	if pool == nil {
		t.Fatal("expected non-nil pool")
	}
	if repos == nil {
		t.Fatal("expected non-nil repositories")
	}

	ctx := context.Background()
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("expected ping to succeed, got %v", err)
	}
}

