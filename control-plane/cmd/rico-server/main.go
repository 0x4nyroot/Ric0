package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/pkg/protocol"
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
		dbHost          = flag.String("db-host", "127.0.0.1", "PostgreSQL host")
		dbPort          = flag.Int("db-port", 5099, "PostgreSQL port (Policy: Strictly 5099)")
		dbName          = flag.String("db-name", "rric00_evidence_db", "Database name")
		dbUser          = flag.String("db-user", "rric00_admin", "Database user")
		dbPass          = flag.String("db-pass", "rric00_secure_pass", "Database password")
		sslMode         = flag.String("db-sslmode", "", "PostgreSQL SSL mode (default: smart fallback based on host)")
		dbPoolMaxConns  = flag.Int("db-pool-max-conns", 0, "PostgreSQL max pool connections (0 = env/default 25)")
		dbPoolMinConns  = flag.Int("db-pool-min-conns", 0, "PostgreSQL min idle pool connections")
		workerPoolSize  = flag.Int("worker-pool-size", 16, "Bounded worker pool concurrency")
		jobQueueCap     = flag.Int("job-queue-capacity", 1000, "PriorityJobQueue bounded capacity")
		migrationsPath  = flag.String("migrations-path", "deployments/migrations", "Path to SQL migration files")
		runMigrations  = flag.Bool("migrate", true, "Execute database migrations on startup")
		httpAddr       = flag.String("http-addr", ":8080", "HTTP server address for healthcheck and REST API")
		pluginsPath    = flag.String("plugins-path", "plugins", "Path to plugin catalog directory")
		wireAddr       = flag.String("wire-addr", ":8443", "TCP address for Wire Protocol v3 runner connections")
		devMode        = flag.Bool("dev", false, "Run in ephemeral in-memory development mode without PostgreSQL")
		role           = flag.String("role", "standalone", "Control plane cluster role: standalone, master, or slave")
		grpcAddr       = flag.String("grpc-addr", "", "Master Cluster mTLS gRPC listen address (defaults to :9443 when --role master)")
		masterID       = flag.String("master-id", "", "Master Control Plane node identifier")
		masterAddr     = flag.String("master-addr", "127.0.0.1:9443", "Master gRPC mTLS address (used when --role slave)")
		zone           = flag.String("zone", "dmz-a", "Regional Slave zone identifier (used when --role slave)")
		slaveID        = flag.String("slave-id", "", "Slave Control Plane identifier (used when --role slave)")
		wsReverse      = flag.Bool("ws-reverse", false, "Enable WebSocket reverse gateway in slave mode")
		wsAddr         = flag.String("ws-addr", ":8444", "WebSocket reverse gateway listen address")
		mtlsCA         = flag.String("mtls-ca", "", "Path to cluster CA certificate PEM (or RICO_MTLS_CA)")
		mtlsCert       = flag.String("mtls-cert", "", "Path to node mTLS certificate PEM (or RICO_MTLS_CERT)")
		mtlsKey        = flag.String("mtls-key", "", "Path to node mTLS private key PEM (or RICO_MTLS_KEY)")
		mtlsSrvName    = flag.String("mtls-server-name", "", "Expected Master gRPC TLS server name")
		mtlsAutoDir    = flag.String("mtls-auto-gen-dir", "", "Optional dev directory to auto-generate mTLS PKI")
		scopeKeyFile   = flag.String("scope-key-file", "", "Persistent Ed25519 master scope signing key path (or RICO_SCOPE_KEY_FILE)")
		syncScopeKeys  = flag.Bool("sync-scope-keys", true, "Synchronize Master Ed25519 public key into scopes.signing_pubkey on boot")
	)
	flag.Parse()

	normalizedRole := strings.ToLower(strings.TrimSpace(*role))
	if normalizedRole == "" {
		normalizedRole = "standalone"
	}
	if normalizedRole != "standalone" && normalizedRole != "master" && normalizedRole != "slave" {
		log.Fatalf("[FATAL] invalid --role %q (expected standalone, master, or slave)", *role)
	}

	log.Println("[INFO] Starting Rric00 Control Plane (Evidence-Driven Security Validation Platform)")

	// Graceful shutdown context
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if normalizedRole == "slave" {
		tlsCfg := cluster.ResolveTLSConfig(*mtlsCA, *mtlsCert, *mtlsKey, *mtlsSrvName)
		tlsCfg, err := cluster.ResolveOrInitDevPKI(tlsCfg, *mtlsAutoDir, "slave")
		if err != nil {
			log.Fatalf("[FATAL] Slave mTLS configuration failed (fail-closed): %v", err)
		}
		node, err := cluster.NewSlaveNode(cluster.SlaveConfig{
			SlaveID:                *slaveID,
			Zone:                   *zone,
			MasterAddr:             *masterAddr,
			TLS:                    tlsCfg,
			WireListenAddr:         *wireAddr,
			EnableWebSocketGateway: *wsReverse,
			WebSocketListenAddr:    *wsAddr,
		})
		if err != nil {
			log.Fatalf("[FATAL] Failed to initialize Slave Control Plane: %v", err)
		}
		if err := node.Start(); err != nil {
			log.Fatalf("[FATAL] Failed to start Slave Control Plane: %v", err)
		}
		log.Printf("[INFO] Regional Slave Control Plane started (zone=%s, wire_addr=%s, wire_pubkey=%s, master=%s)\n",
			*zone, node.WireListenAddr(), node.WirePubKeyHex(), *masterAddr)
		<-ctx.Done()
		log.Println("[INFO] Shutdown signal received. Stopping Slave Control Plane cleanly.")
		if err := node.Stop(); err != nil {
			log.Printf("[WARN] Error stopping Slave Control Plane: %v\n", err)
		}
		return
	}

	var (
		repos      *store.Repositories
		ledgerSvc  *evidence.LedgerService
		pinger     DBPinger
		verCheck   VersionChecker
		activePort int
	)

	if *devMode {
		log.Println("[WARN] ================================================================")
		log.Println("[WARN] RUNNING IN EPHEMERAL IN-MEMORY DEV MODE (ZERO PERSISTENCE)")
		log.Println("[WARN] Database target: in-memory simulated storage (Port 5099 bypassed)")
		log.Println("[WARN] ================================================================")

		repos = store.NewMemoryRepositories()
		ledgerSvc = evidence.NewLedgerService(repos.AuditLedger)

		if _, err := ledgerSvc.EnsureGenesis(ctx); err != nil {
			log.Fatalf("[FATAL] In-memory genesis initialization failed: %v", err)
		}
		if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
			log.Fatalf("[FATAL] In-memory ledger verification failed: %v", err)
		}
		log.Println("[INFO] In-memory dev mode: genesis block and WORM ledger verified")

		pinger = devPinger{}
		verCheck = devVersionChecker{}
		activePort = 5099
	} else {
		// 1. Load configuration from environment with defaults, then apply explicit flag overrides
		cfg, err := store.LoadConfigFromEnv()
		if err != nil {
			log.Printf("[WARN] Failed to load config from environment: %v; falling back to flag configuration\n", err)
			effectiveSSL := *sslMode
			if effectiveSSL == "" {
				effectiveSSL = store.ResolveDefaultSSLMode(*dbHost)
			}
			cfg = store.Config{
				Host:     *dbHost,
				Port:     *dbPort,
				User:     *dbUser,
				Password: *dbPass,
				Database: *dbName,
				SSLMode:  effectiveSSL,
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
			case "db-pool-max-conns":
				if *dbPoolMaxConns <= 0 || *dbPoolMaxConns > math.MaxInt32 {
					log.Fatalf("[FATAL] Invalid --db-pool-max-conns value: %d", *dbPoolMaxConns)
				}
				cfg.PoolMaxConns = int32(*dbPoolMaxConns) // #nosec G115 - bounds checked against [1, math.MaxInt32]
			case "db-pool-min-conns":
				if *dbPoolMinConns < 0 || *dbPoolMinConns > math.MaxInt32 {
					log.Fatalf("[FATAL] Invalid --db-pool-min-conns value: %d", *dbPoolMinConns)
				}
				cfg.PoolMinConns = int32(*dbPoolMinConns) // #nosec G115 - bounds checked against [0, math.MaxInt32]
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
		repos = repository.NewRepositories(pool)
		log.Println("[INFO] Initialized 7 domain repositories (ACID storage layer)")

		// 5. Initialize WORM Evidence Ledger Service
		ledgerSvc = evidence.NewLedgerService(repos.AuditLedger)

		// 6. Execute startup self-test (Section 2.5.6)
		log.Println("[INFO] Executing startup self-test sequence...")
		if err := RunStartupSelfTest(ctx, pool, *migrationsPath, ledgerSvc); err != nil {
			log.Fatalf("[FATAL] Startup self-test failed: %v", err)
		}
		log.Println("[INFO] Startup self-test passed: DB pool, migrations, genesis block, and inline ledger integrity verified")

		pinger = pool
		verCheck = migrator
		activePort = cfg.Port
	}

	// 7. Initialize ScopeService, TokenSigner, JobQueue, Dispatcher and Orchestrator
	gatekeeper := scope.NewGatekeeper()
	scopeSvc := scope.NewScopeService(repos.Scopes, gatekeeper)

	tokenSigner, keySrc, err := scope.ResolveTokenSigner(*scopeKeyFile, *devMode)
	if err != nil {
		log.Fatalf("[FATAL] Failed to resolve cryptographic scope token signer: %v", err)
	}
	log.Printf("[INFO] Master scope Ed25519 signing key loaded (%s) pubkey=%s\n", keySrc, tokenSigner.PublicKeyHex())
	if *syncScopeKeys && repos.Scopes != nil {
		if updated, syncErr := scopeSvc.SyncSigningPubkeys(ctx, tokenSigner.PublicKeyHex()); syncErr != nil {
			log.Printf("[WARN] Failed synchronizing scopes.signing_pubkey: %v\n", syncErr)
		} else if updated > 0 {
			log.Printf("[INFO] Synchronized scopes.signing_pubkey across %d existing scope(s)\n", updated)
		}
	}

	jobQueue := jobqueue.NewPriorityJobQueue(*jobQueueCap)

	pubKey, privKey, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		log.Fatalf("[FATAL] Failed to generate master Ed25519 wire key: %v", err)
	}
	log.Printf("[INFO] Master Ed25519 wire public key: %x\n", pubKey)

	dispatcher, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:    *wireAddr,
		MasterPrivKey: privKey,
	})
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize wire dispatcher: %v", err)
	}

	evidenceIngester := evidence.NewEvidenceIngester(repos.Evidence, ledgerSvc)
	lifecycleMgr := orchestrator.NewSessionLifecycleManager(repos.ValidationRuns, evidenceIngester)

	orch, err := orchestrator.NewOrchestrator(orchestrator.OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  tokenSigner,
		JobQueue:     jobQueue,
		RunRepo:      repos.ValidationRuns,
		Dispatcher:   dispatcher,
		LifecycleMgr: lifecycleMgr,
	})
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize validation orchestrator: %v", err)
	}

	var masterSrv *cluster.MasterServer
	effectiveGRPCAddr := strings.TrimSpace(*grpcAddr)
	if normalizedRole == "master" && effectiveGRPCAddr == "" {
		effectiveGRPCAddr = ":9443"
	}
	if normalizedRole == "master" || effectiveGRPCAddr != "" {
		tlsCfg := cluster.ResolveTLSConfig(*mtlsCA, *mtlsCert, *mtlsKey, *mtlsSrvName)
		tlsCfg, err := cluster.ResolveOrInitDevPKI(tlsCfg, *mtlsAutoDir, "master")
		if err != nil {
			log.Fatalf("[FATAL] Master mTLS configuration failed (fail-closed): %v", err)
		}
		masterSrv, err = cluster.NewMasterServer(cluster.MasterConfig{
			MasterID:         *masterID,
			ListenAddr:       effectiveGRPCAddr,
			TLS:              tlsCfg,
			Repos:            repos,
			ScopeSvc:         scopeSvc,
			LedgerSvc:        ledgerSvc,
			EvidenceIngester: evidenceIngester,
			TokenSigner:      tokenSigner,
			ScopeKeyFile:     *scopeKeyFile,
			SyncScopeKeys:    *syncScopeKeys,
			DBPort:           activePort,
			CheckDB: func(c context.Context) bool {
				return pinger == nil || pinger.Ping(c) == nil
			},
		})
		if err != nil {
			log.Fatalf("[FATAL] Failed to initialize Master cluster gRPC server: %v", err)
		}
		if err := masterSrv.Start(); err != nil {
			log.Fatalf("[FATAL] Failed to start Master cluster gRPC server: %v", err)
		}
		log.Printf("[INFO] Master Control Plane gRPC mTLS cluster listening on %s (scope_pubkey=%x)\n",
			masterSrv.Addr(), masterSrv.TokenSigner().PublicKey())
	}

	// 8. Initialize Bounded WorkerPool with Subnet Rate Limiting (Connecting Queue to Orchestrator)
	rateLimiter := jobqueue.NewTargetLimiter(50.0, 10.0) // 50 burst capacity, 10 tokens/sec refill
	workerPool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: *workerPoolSize,
		Queue:      jobQueue,
		Limiter:    rateLimiter,
		Handler:    orch,
		MaxBackoff: 500 * time.Millisecond,
	})
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize worker pool: %v", err)
	}
	workerPool.Start()
	log.Printf("[INFO] Worker pool initialized and started (%d concurrency workers, queue_cap=%d)\n", *workerPoolSize, *jobQueueCap)

	// 9. Discover and catalog plugins
	pluginReg := pluginengine.NewPluginRegistry()
	loader := pluginengine.NewFilesystemLoader(*pluginsPath)
	if count, err := loader.Load(pluginReg); err != nil {
		log.Printf("[WARN] Failed loading plugins from '%s': %v\n", *pluginsPath, err)
	} else {
		log.Printf("[INFO] Loaded %d plugins into catalog registry from '%s'\n", count, *pluginsPath)
	}

	// 10. Initialize Plugin Validation Pipeline (Bundler + TokenBinder + Pipeline)
	bundler := pluginengine.NewPluginBundler()
	tokenBinder, err := pluginengine.NewPluginTokenBinder(tokenSigner)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize plugin token binder: %v", err)
	}
	pluginPipeline, err := orchestrator.NewPluginValidationPipeline(orchestrator.PluginPipelineConfig{
		Registry:     pluginReg,
		Bundler:      bundler,
		TokenBinder:  tokenBinder,
		Orchestrator: orch,
	})
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize plugin validation pipeline: %v", err)
	}
	log.Println("[INFO] Plugin validation pipeline initialized (in-memory bundling & token binding ready)")

	// 11. Start Wire Protocol v3 TCP Dispatcher
	if *wireAddr != "" {
		if err := dispatcher.Start(); err != nil {
			log.Printf("[WARN] Wire Protocol dispatcher failed to listen on %s: %v\n", *wireAddr, err)
		} else {
			log.Printf("[INFO] Wire Protocol v3 TCP server listening on %s\n", *wireAddr)
		}
	}

	// 12. Mount /healthz, REST APIs, and start HTTP server
	var httpServer *http.Server
	if *httpAddr != "" {
		mux := http.NewServeMux()
		healthH := HealthHandler(pinger, verCheck, activePort)
		mux.Handle("/healthz", healthH)
		mux.Handle("/health", healthH)
		RegisterProfilingRoutes(mux)

		validationAPI := NewValidationAPI(orch, repos.ValidationRuns, repos.Evidence, pluginPipeline)
		validationAPI.RegisterRoutes(mux)

		pluginAPI := NewPluginAPI(pluginReg, pluginPipeline)
		pluginAPI.RegisterRoutes(mux)

		detEngine, detErrs := detection.NewEngineFromEnv()
		for _, detErr := range detErrs {
			log.Printf("[WARN] Detection provider initialization: %v\n", detErr)
		}
		if len(detEngine.Providers()) > 0 {
			log.Printf("[INFO] Closed-loop detection providers registered: %v\n", detEngine.Providers())
		} else {
			log.Printf("[INFO] No closed-loop detection providers configured (fail-closed; set RICO_DETECTION_PROVIDER or provider credentials)\n")
		}
		detectionAPI := NewDetectionAPI(detEngine, repos.Detections)
		detectionAPI.RegisterRoutes(mux)

		httpServer = &http.Server{
			Addr:              *httpAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}

		go func() {
			log.Printf("[INFO] HTTP server listening on %s (endpoints: /healthz, /api/v1/...)\n", *httpAddr)
			if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[ERROR] HTTP server error: %v\n", err)
			}
		}()
	}

	log.Println("[INFO] Control Plane services successfully initialized and ready")

	<-ctx.Done()
	log.Println("[INFO] Received shutdown signal. Closing services gracefully.")

	if masterSrv != nil {
		masterSrv.Stop()
	}

	if dispatcher != nil {
		_ = dispatcher.Stop()
	}

	if workerPool != nil {
		workerPool.Stop()
		log.Println("[INFO] Worker pool successfully drained and stopped")
	}

	if httpServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("[WARN] Error shutting down HTTP server: %v\n", err)
		}
	}
}
