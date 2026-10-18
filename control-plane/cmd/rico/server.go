package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/pkg/protocol"
	"github.com/spf13/cobra"
)

var (
	serverDBHost     string
	serverDBPort     int
	serverDBName     string
	serverDBUser     string
	serverDBPass     string
	serverDBSSLMode  string
	serverMigrate    bool
	serverMigPath    string
	serverHTTPAddr   string
	serverWireAddr   string
	serverPluginPath string
	serverDevMode    bool
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Manage Control Plane orchestration server",
}

var serverStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start Control Plane with migrations, wire protocol dispatcher and REST API",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runServerStart()
	},
}

func init() {
	serverStartCmd.Flags().StringVar(&serverDBHost, "db-host", "127.0.0.1", "PostgreSQL host")
	serverStartCmd.Flags().IntVar(&serverDBPort, "db-port", 5099, "PostgreSQL port (Strict policy: 5099)")
	serverStartCmd.Flags().StringVar(&serverDBName, "db-name", "rric00_evidence_db", "Database name")
	serverStartCmd.Flags().StringVar(&serverDBUser, "db-user", "rric00_admin", "Database user")
	serverStartCmd.Flags().StringVar(&serverDBPass, "db-pass", "rric00_secure_pass", "Database password")
	serverStartCmd.Flags().StringVar(&serverDBSSLMode, "db-sslmode", "", "PostgreSQL SSL mode (default: smart fallback)")
	serverStartCmd.Flags().BoolVar(&serverMigrate, "migrate", true, "Execute database migrations on startup")
	serverStartCmd.Flags().StringVar(&serverMigPath, "migrations-path", "deployments/migrations", "Path to SQL migration files")
	serverStartCmd.Flags().StringVar(&serverHTTPAddr, "http-addr", ":8080", "HTTP server address for healthcheck and REST API")
	serverStartCmd.Flags().StringVar(&serverWireAddr, "wire-addr", ":8443", "TCP address for Wire Protocol v3 runner connections")
	serverStartCmd.Flags().StringVar(&serverPluginPath, "plugins-path", "plugins", "Path to plugin catalog directory")
	serverStartCmd.Flags().BoolVar(&serverDevMode, "dev", false, "Run in ephemeral zero-DB in-memory development mode")

	serverCmd.AddCommand(serverStartCmd)
	rootCmd.AddCommand(serverCmd)
}

func runServerStart() error {
	if !quiet {
		fmt.Println(banner)
	}
	log.Println("[INFO] Starting Rric00 Control Plane Orchestrator")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		effectiveSSL := serverDBSSLMode
		if effectiveSSL == "" {
			effectiveSSL = store.ResolveDefaultSSLMode(serverDBHost)
		}
		cfg = store.Config{
			Host:     serverDBHost,
			Port:     serverDBPort,
			User:     serverDBUser,
			Password: serverDBPass,
			Database: serverDBName,
			SSLMode:  effectiveSSL,
		}
	} else {
		if serverDBHost != "127.0.0.1" {
			cfg.Host = serverDBHost
		}
		if serverDBPort != 5099 {
			cfg.Port = serverDBPort
		}
		if serverDBSSLMode != "" {
			cfg.SSLMode = serverDBSSLMode
		}
	}

	if err := store.ValidateConfig(cfg); err != nil {
		return fmt.Errorf("configuration policy error: %w", err)
	}

	log.Printf("[INFO] Target database configured on port %d (host: %s, sslmode: %s)\n", cfg.Port, cfg.Host, cfg.SSLMode)

	// 1. Connect to PostgreSQL
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed initializing database pool: %w", err)
	}
	defer pool.Close()

	// 2. Automated migrations
	migrator := store.NewMigrator(pool, serverMigPath)
	if serverMigrate {
		log.Printf("[INFO] Executing schema migrations from '%s'...\n", serverMigPath)
		version, err := migrator.Up()
		if err != nil {
			return fmt.Errorf("migration execution failed: %w", err)
		}
		log.Printf("[INFO] Schema migrations successfully applied. Active version: %d\n", version)
	}

	// 3. Domain Repositories and WORM Ledger
	repos := repository.NewRepositories(pool)
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)

	// 4. Pre-flight self-test
	log.Println("[INFO] Running pre-flight startup self-test sequence...")
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("startup self-test failed: ping error: %w", err)
	}
	ver, dirty, err := store.MigrateVersion(pool, serverMigPath)
	if err != nil {
		return fmt.Errorf("startup self-test failed: migration version error: %w", err)
	}
	if dirty {
		return fmt.Errorf("startup self-test failed: schema is dirty at version %d", ver)
	}
	if _, err := ledgerSvc.EnsureGenesis(ctx); err != nil {
		return fmt.Errorf("startup self-test failed: genesis block error: %w", err)
	}
	if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
		return fmt.Errorf("startup self-test failed: inline ledger verification error: %w", err)
	}
	log.Println("[INFO] Startup self-test passed: WORM ledger genesis and continuity verified")

	// 5. Wire Protocol Dispatcher & Orchestrator
	gatekeeper := scope.NewGatekeeper()
	scopeSvc := scope.NewScopeService(repos.Scopes, gatekeeper)
	tokenSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		return fmt.Errorf("failed generating token signer: %w", err)
	}

	jobQueue := jobqueue.NewPriorityJobQueue(1000)
	_, privKey, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		return fmt.Errorf("failed generating wire key: %w", err)
	}

	dispatcher, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:    serverWireAddr,
		MasterPrivKey: privKey,
	})
	if err != nil {
		return fmt.Errorf("failed initializing wire dispatcher: %w", err)
	}

	evidenceIngester := evidence.NewEvidenceIngester(repos.Evidence, ledgerSvc)
	lifecycleMgr := orchestrator.NewSessionLifecycleManager(repos.ValidationRuns, evidenceIngester)

	_, err = orchestrator.NewOrchestrator(orchestrator.OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  tokenSigner,
		JobQueue:     jobQueue,
		RunRepo:      repos.ValidationRuns,
		Dispatcher:   dispatcher,
		LifecycleMgr: lifecycleMgr,
	})
	if err != nil {
		return fmt.Errorf("failed initializing orchestrator: %w", err)
	}

	// 6. Plugin Catalog Discovery
	pluginReg := pluginengine.NewPluginRegistry()
	loader := pluginengine.NewFilesystemLoader(serverPluginPath)
	if count, err := loader.Load(pluginReg); err != nil {
		log.Printf("[WARN] Failed loading plugins from '%s': %v\n", serverPluginPath, err)
	} else {
		log.Printf("[INFO] Loaded %d plugins into catalog registry from '%s'\n", count, serverPluginPath)
	}

	// 7. Start Wire Protocol TCP listener
	if serverWireAddr != "" {
		if err := dispatcher.Start(); err != nil {
			log.Printf("[WARN] Wire Protocol dispatcher failed to listen on %s: %v\n", serverWireAddr, err)
		} else {
			log.Printf("[INFO] Wire Protocol v3 TCP server listening on %s\n", serverWireAddr)
		}
	}

	// 8. Start Healthcheck HTTP server
	var httpServer *http.Server
	if serverHTTPAddr != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if err := pool.Ping(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprintf(w, `{"status":"error","db_connected":false,"port":%d}`, cfg.Port)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, `{"status":"ok","db_connected":true,"schema_version":%d,"port":%d}`, ver, cfg.Port)
		})

		httpServer = &http.Server{
			Addr:              serverHTTPAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}

		go func() {
			log.Printf("[INFO] HTTP health server listening on %s (endpoint: /healthz)\n", serverHTTPAddr)
			if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[ERROR] HTTP server error: %v\n", err)
			}
		}()
	}

	log.Println("[INFO] Control Plane services successfully initialized and ready")

	<-ctx.Done()
	log.Println("[INFO] Shutdown signal received. Terminating services gracefully...")

	if dispatcher != nil {
		_ = dispatcher.Stop()
	}
	if httpServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}

	return nil
}

// Ensure unused import warning prevention for pgxpool if referenced
var _ = (*pgxpool.Pool)(nil)
