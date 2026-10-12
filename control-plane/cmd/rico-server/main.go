package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rric00/control-plane/internal/store"
)

func main() {
	var (
		dbHost         = flag.String("db-host", "127.0.0.1", "PostgreSQL host")
		dbPort         = flag.Int("db-port", 5099, "PostgreSQL port (Policy: Strictly 5099)")
		dbName         = flag.String("db-name", "rric00_evidence_db", "Database name")
		dbUser         = flag.String("db-user", "rric00_admin", "Database user")
		dbPass         = flag.String("db-pass", "rric00_secure_pass", "Database password")
		sslMode        = flag.String("db-sslmode", "verify-full", "PostgreSQL SSL mode")
		migrationsPath = flag.String("migrations-path", "deployments/migrations", "Path to SQL migration files")
		runMigrations  = flag.Bool("migrate", true, "Execute database migrations on startup")
	)
	flag.Parse()

	log.Println("[INFO] Starting Rric00 Control Plane (Evidence-Driven Security Validation Platform)")

	// Enforce GEMINI.md strict Port 5099 policy
	cfg := store.Config{
		Host:     *dbHost,
		Port:     *dbPort,
		User:     *dbUser,
		Password: *dbPass,
		Database: *dbName,
		SSLMode:  *sslMode,
	}

	connStr, err := store.BuildConnectionString(cfg)
	if err != nil {
		log.Fatalf("[FATAL] Configuration error: %v", err)
	}

	fmt.Printf("[INFO] Database target validated on port %d (%s)\n", cfg.Port, connStr)

	// Graceful shutdown context
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Initialize connection pool
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize PostgreSQL pool: %v", err)
	}
	defer pool.Close()

	if *runMigrations {
		log.Printf("[INFO] Applying database migrations from: %s\n", *migrationsPath)
		version, err := store.MigrateUp(pool, *migrationsPath)
		if err != nil {
			log.Printf("[WARN] Migration execution: %v (pool initialized)\n", err)
		} else {
			log.Printf("[INFO] Schema migrations successfully applied. Current version: %d\n", version)
		}
	}

	<-ctx.Done()
	log.Println("[INFO] Received shutdown signal. Closing connection pool and stopping Control Plane gracefully.")
}
