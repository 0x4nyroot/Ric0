package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

// RunStartupSelfTest executes the mandatory pre-flight checks before the server accepts traffic.
// As defined in Phase 2 Stage 2.5.6:
// 1. Verifies database connectivity via connection pool ping.
// 2. Asserts active migration schema version and ensures no dirty migration state.
// 3. Ensures the cryptographic genesis block exists in the WORM ledger.
// 4. Verifies unbroken cryptographic continuity of the last 10 ledger blocks.
func RunStartupSelfTest(ctx context.Context, pool *pgxpool.Pool, migrationsPath string, ledgerSvc *evidence.LedgerService) error {
	if pool == nil {
		return fmt.Errorf("startup self-test: connection pool cannot be nil")
	}
	if ledgerSvc == nil {
		return fmt.Errorf("startup self-test: ledger service cannot be nil")
	}

	// 1. Connection pool ping
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("startup self-test: pool ping failed: %w", err)
	}

	// 2. Migration version and dirty state validation
	version, dirty, err := store.MigrateVersion(pool, migrationsPath)
	if err != nil {
		return fmt.Errorf("startup self-test: migration version check failed: %w", err)
	}
	if dirty {
		return fmt.Errorf("startup self-test: database schema is dirty at version %d", version)
	}

	// 3. Genesis block verification / initialization
	_, err = ledgerSvc.EnsureGenesis(ctx)
	if err != nil {
		return fmt.Errorf("startup self-test: genesis block verification failed: %w", err)
	}

	// 4. Inline ledger verification on sliding window
	if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
		return fmt.Errorf("startup self-test: inline ledger verification failed: %w", err)
	}

	return nil
}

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
		httpAddr       = flag.String("http-addr", ":8080", "HTTP server address for healthcheck endpoint")
	)
	flag.Parse()

	log.Println("[INFO] Starting Rric00 Control Plane (Evidence-Driven Security Validation Platform)")

	// 1. Load configuration from environment with defaults, then apply explicit flag overrides
	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		log.Printf("[WARN] Failed to load config from environment: %v; falling back to flag configuration\n", err)
		cfg = store.Config{
			Host:     *dbHost,
			Port:     *dbPort,
			User:     *dbUser,
			Password: *dbPass,
			Database: *dbName,
			SSLMode:  *sslMode,
		}
	}

	// Apply explicit flag overrides
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "db-host":
			cfg.Host = *dbHost
		case "db-port":
			cfg.Port = *dbPort
		case "db-name":
			cfg.Database = *dbName
		case "db-user":
			cfg.User = *dbUser
		case "db-pass":
			cfg.Password = *dbPass
		case "db-sslmode":
			cfg.SSLMode = *sslMode
		}
	})

	// Enforce GEMINI.md strict Port 5099 policy
	if err := store.ValidateConfig(cfg); err != nil {
		log.Fatalf("[FATAL] Engineering policy violation: %v", err)
	}

	connStr, err := store.BuildConnectionString(cfg)
	if err != nil {
		log.Fatalf("[FATAL] Configuration error: %v", err)
	}

	log.Printf("[INFO] Database target validated on port %d (%s)\n", cfg.Port, connStr)

	// Graceful shutdown context
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 2. Initialize PostgreSQL connection pool
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize PostgreSQL pool: %v", err)
	}
	defer pool.Close()

	// 3. Apply migrations if enabled
	migrator := store.NewMigrator(pool, *migrationsPath)
	if *runMigrations {
		log.Printf("[INFO] Applying database migrations from: %s\n", *migrationsPath)
		version, err := migrator.Up()
		if err != nil {
			log.Fatalf("[FATAL] Migration execution failed: %v", err)
		}
		log.Printf("[INFO] Schema migrations successfully applied. Current version: %d\n", version)
	}

	// 4. Initialize repository aggregation (all 7 domain tables)
	repos := repository.NewRepositories(pool)
	log.Println("[INFO] Initialized 7 domain repositories (ACID storage layer)")

	// 5. Initialize WORM Evidence Ledger Service
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)

	// 6. Execute startup self-test (Section 2.5.6)
	log.Println("[INFO] Executing startup self-test sequence...")
	if err := RunStartupSelfTest(ctx, pool, *migrationsPath, ledgerSvc); err != nil {
		log.Fatalf("[FATAL] Startup self-test failed: %v", err)
	}
	log.Println("[INFO] Startup self-test passed: DB pool, migrations, genesis block, and inline ledger integrity verified")

	// 7. Initialize ScopeService and Gatekeeper
	gatekeeper := scope.NewGatekeeper()
	scopeSvc := scope.NewScopeService(repos.Scopes, gatekeeper)
	_ = scopeSvc

	// 8. Mount /healthz endpoint and start HTTP server (Section 2.5.5)
	var httpServer *http.Server
	if *httpAddr != "" {
		mux := http.NewServeMux()
		mux.Handle("/healthz", HealthHandler(pool, migrator, cfg.Port))
		RegisterProfilingRoutes(mux)

		httpServer = &http.Server{
			Addr:              *httpAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}

		go func() {
			log.Printf("[INFO] Healthcheck HTTP server listening on %s (endpoint: /healthz)\n", *httpAddr)
			if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[ERROR] Healthcheck HTTP server error: %v\n", err)
			}
		}()
	}

	log.Println("[INFO] Control Plane services successfully initialized and ready")

	<-ctx.Done()
	log.Println("[INFO] Received shutdown signal. Closing HTTP server and connection pool gracefully.")

	if httpServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("[WARN] Error shutting down HTTP server: %v\n", err)
		}
	}
}
