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
		dbHost = flag.String("db-host", "127.0.0.1", "PostgreSQL host")
		dbPort = flag.Int("db-port", 5099, "PostgreSQL port (Policy: Must be 5099)")
		dbName = flag.String("db-name", "rric00_evidence_db", "Database name")
		dbUser = flag.String("db-user", "rric00_admin", "Database user")
		dbPass = flag.String("db-pass", "rric00_secure_pass", "Database password")
	)
	flag.Parse()

	log.Println("[INFO] Starting Rric00 Control Plane (Evidence-Driven Security Validation Platform)")

	// Enforce port 5099 rule
	cfg := store.Config{
		Host:     *dbHost,
		Port:     *dbPort,
		User:     *dbUser,
		Password: *dbPass,
		Database: *dbName,
	}

	connStr, err := store.BuildConnectionString(cfg)
	if err != nil {
		log.Fatalf("[FATAL] Configuration error: %v", err)
	}

	fmt.Printf("[INFO] Database target validated on port %d (%s)\n", cfg.Port, connStr)

	// Graceful shutdown handling
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	<-ctx.Done()
	log.Println("[INFO] Received shutdown signal. Control Plane gracefully stopped.")
}
