package e2e

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/statemachine"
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
		return "../../deployments/migrations"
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
	return "../../deployments/migrations"
}

func resolveE2EPostgresConfig(ctx context.Context) (store.Config, error) {
	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		return store.Config{}, err
	}
	if explicit := os.Getenv("RICO_E2E_DB_NAME"); explicit != "" {
		cfg.Database = explicit
		return cfg, nil
	}
	// Isolate tests/e2e from internal/store's SetupTestDB (DROP SCHEMA public CASCADE)
	// when both packages run concurrently under go test without -p 1.
	if cfg.Database == "rric00_test_db" {
		candidate := cfg
		candidate.Database = "rric00_evidence_db"
		if p, perr := store.NewPostgresPool(ctx, candidate); perr == nil {
			pingErr := p.Ping(ctx)
			p.Close()
			if pingErr == nil {
				return candidate, nil
			}
		}
	}
	return cfg, nil
}

func TestResolveE2EPostgresConfig_FailClosedPort5432AndOverride(t *testing.T) {
	t.Run("rejects_port_5432_fail_closed", func(t *testing.T) {
		t.Setenv("RICO_DB_PORT", "5432")
		if _, err := resolveE2EPostgresConfig(context.Background()); err == nil {
			t.Fatal("expected resolveE2EPostgresConfig to fail closed when RICO_DB_PORT=5432")
		}
	})

	t.Run("respects_explicit_e2e_db_override_on_port_5099", func(t *testing.T) {
		t.Setenv("RICO_DB_PORT", "5099")
		t.Setenv("RICO_DB_NAME", "rric00_test_db")
		t.Setenv("RICO_E2E_DB_NAME", "rric00_custom_e2e_db")
		cfg, err := resolveE2EPostgresConfig(context.Background())
		if err != nil {
			t.Fatalf("resolveE2EPostgresConfig failed: %v", err)
		}
		if cfg.Port != 5099 || cfg.Database != "rric00_custom_e2e_db" {
			t.Fatalf("expected port 5099 and db rric00_custom_e2e_db, got port=%d db=%s", cfg.Port, cfg.Database)
		}
	})
}

func TestPhysicalPostgres_EndToEndLifecycle_Port5099(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Strict GEMINI.md Port 5099 Configuration
	cfg, err := resolveE2EPostgresConfig(ctx)
	if err != nil {
		t.Fatalf("resolveE2EPostgresConfig failed: %v", err)
	}

	if err := store.ValidateConfig(cfg); err != nil {
		t.Fatalf("config validation failed: %v", err)
	}

	// 2. Connect to live PostgreSQL pool
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		t.Skipf("skipping live PostgreSQL test: port 5099 unreachable (%v)", err)
		return
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		t.Skipf("skipping live PostgreSQL test: ping failed on port 5099 (%v)", err)
		return
	}

	// 2.5 Ensure database migrations are applied
	migrationsPath := findMigrationsDir()
	migrator := store.NewMigrator(pool, migrationsPath)
	if _, err := migrator.Up(); err != nil {
		t.Fatalf("live PostgreSQL migration up failed with path '%s': %v", migrationsPath, err)
	}

	// 3. Initialize real domain repositories
	repos := repository.NewRepositories(pool)
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)

	// 4. Ensure Genesis block and verify inline
	_, err = ledgerSvc.EnsureGenesis(ctx)
	if err != nil {
		t.Fatalf("live PostgreSQL Genesis initialization failed: %v", err)
	}

	firstBlocks, err := repos.AuditLedger.ReadChain(ctx, 1, 1)
	if err != nil || len(firstBlocks) == 0 {
		t.Fatalf("failed reading genesis block: %v", err)
	}
	if firstBlocks[0].PrevBlockHash != evidence.GenesisHash {
		t.Fatalf("genesis prev_block_hash must be zeroes, got: %s", firstBlocks[0].PrevBlockHash)
	}

	if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
		t.Fatalf("live PostgreSQL inline verification failed: %v", err)
	}

	// 5. Create real Workspace and Scope in PostgreSQL
	wsName := fmt.Sprintf("Physical Test Lab %d", time.Now().UnixNano())
	ws, err := repos.Workspaces.Create(ctx, wsName, "Security Corp")
	if err != nil {
		t.Fatalf("failed to create real workspace: %v", err)
	}
	defer func() { _ = repos.Workspaces.Delete(ctx, ws.ID) }()

	now := time.Now().UTC()
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Live Scope 5099",
		AllowedCIDRs:   []string{"127.0.0.0/8"},
		BlacklistedIPs: []string{},
		WindowStart:    now.Add(-1 * time.Hour),
		WindowEnd:      now.Add(1 * time.Hour),
		SigningPubkey:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("failed to create real scope: %v", err)
	}

	// 6. Create Target, Campaign, and Validation Run
	target, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   sc.ID,
		IPAddress: net.ParseIP("127.0.0.1"),
		Hostname:  "localhost-5099",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("failed to create real target: %v", err)
	}

	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Physical Live Campaign",
		MitreProfile: "T1082",
	})
	if err != nil {
		t.Fatalf("failed to create real campaign: %v", err)
	}

	run, err := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1082_system_info",
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		t.Fatalf("failed to create real validation run: %v", err)
	}

	// 7. Update FSM State in live PostgreSQL
	fsmPath := []struct {
		from statemachine.State
		to   statemachine.State
	}{
		{statemachine.StatePending, statemachine.StateScopeValidating},
		{statemachine.StateScopeValidating, statemachine.StateQueued},
		{statemachine.StateQueued, statemachine.StateDispatched},
		{statemachine.StateDispatched, statemachine.StateRunning},
	}
	for _, tr := range fsmPath {
		if err := repos.ValidationRuns.UpdateState(ctx, run.ID, tr.from, tr.to); err != nil {
			t.Fatalf("failed transition %s -> %s: %v", tr.from, tr.to, err)
		}
	}

	// 8. Ingest real evidence artifact and append to WORM ledger
	stdoutOutput := "Linux 6.14.0 AMD Ryzen Live PostgreSQL 5099 Verification"
	sha256Digest := "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f"

	artModel := &store.EvidenceArtifact{
		RunID:        run.ID,
		ArtifactType: "stdout",
		SHA256Digest: sha256Digest,
	}
	artModel.SetWORMDefaults("rric00-evidence-vault", fmt.Sprintf("runs/%s/stdout_%d.bin", run.ID, time.Now().UnixNano()), "e2e-etag-5099", int64(len(stdoutOutput)), 365)

	art, err := repos.Evidence.Create(ctx, artModel)
	if err != nil {
		t.Fatalf("failed to create real evidence artifact: %v", err)
	}
	if art.ID == "" {
		t.Fatal("expected non-empty UUID for evidence artifact")
	}

	// Append block to WORM audit ledger in PostgreSQL
	block, err := ledgerSvc.RecordEvent(ctx, run.ID, "PHYSICAL_EVIDENCE_RECORDED", sha256Digest, &stdoutOutput)
	if err != nil {
		t.Fatalf("failed to append ledger block in PostgreSQL: %v", err)
	}
	if block.SequenceID == 0 {
		t.Fatal("expected non-zero sequence ID from PostgreSQL sequence")
	}

	// 9. Complete run in live PostgreSQL through FSM
	completionPath := []struct {
		from statemachine.State
		to   statemachine.State
	}{
		{statemachine.StateRunning, statemachine.StateEvidenceCollected},
		{statemachine.StateEvidenceCollected, statemachine.StateCleanupOrdered},
		{statemachine.StateCleanupOrdered, statemachine.StateCompleted},
	}
	for _, tr := range completionPath {
		if err := repos.ValidationRuns.UpdateState(ctx, run.ID, tr.from, tr.to); err != nil {
			t.Fatalf("failed completion transition %s -> %s: %v", tr.from, tr.to, err)
		}
	}

	// 10. Verify full cryptographic continuity on PostgreSQL 5099
	if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
		t.Fatalf("live PostgreSQL sliding-window verification failed: %v", err)
	}

	if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		t.Fatalf("live PostgreSQL full chain verification failed: %v", err)
	}

	t.Logf("✓ Live PostgreSQL (Port 5099) E2E verification successfully passed (Block #%d verified)", block.SequenceID)
}
