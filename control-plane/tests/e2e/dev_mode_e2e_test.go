package e2e

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

func TestDevMode_EndToEndExecution_ZeroDB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Initialize In-Memory Repositories (Pure Zero-DB Mode)
	repos := store.NewMemoryRepositories()

	// 2. Initialize and verify WORM Ledger Genesis Block in-memory
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
	genesis, err := ledgerSvc.EnsureGenesis(ctx)
	if err != nil {
		t.Fatalf("failed to ensure genesis block in dev mode: %v", err)
	}
	if genesis.PrevBlockHash != evidence.GenesisHash {
		t.Fatalf("genesis prev_block_hash expected zeroes, got %s", genesis.PrevBlockHash)
	}
	if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
		t.Fatalf("in-memory genesis inline verification failed: %v", err)
	}

	// 3. Create Scope and Workspace in-memory
	ws, err := repos.Workspaces.Create(ctx, "Zero-DB Dev Workspace", "Local Dev Corp")
	if err != nil {
		t.Fatalf("failed to create dev workspace: %v", err)
	}

	now := time.Now().UTC()
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Loopback Dev Scope",
		AllowedCIDRs:   []string{"127.0.0.0/8"},
		BlacklistedIPs: []string{},
		WindowStart:    now.Add(-1 * time.Hour),
		WindowEnd:      now.Add(1 * time.Hour),
		SigningPubkey:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("failed to create dev scope: %v", err)
	}

	// 4. Create Target and Campaign in-memory
	target, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   sc.ID,
		IPAddress: net.ParseIP("127.0.0.1"),
		Hostname:  "localhost",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("failed to create dev target: %v", err)
	}

	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Dev Mode Smoke Campaign",
		MitreProfile: "T1082",
	})
	if err != nil {
		t.Fatalf("failed to create dev campaign: %v", err)
	}

	// 5. Create Validation Run in-memory
	run, err := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1082_system_info",
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		t.Fatalf("failed to create dev validation run: %v", err)
	}

	// 6. Setup ScopeService, TokenSigner and PriorityJobQueue
	gatekeeper := scope.NewGatekeeper()
	scopeSvc := scope.NewScopeService(repos.Scopes, gatekeeper)
	tokenSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed to generate dev token signer: %v", err)
	}
	jq := jobqueue.NewPriorityJobQueue(100)

	// Validate target in scope
	if err := scopeSvc.EvaluateTarget(ctx, sc.ID, "127.0.0.1", time.Now().UTC()); err != nil {
		t.Fatalf("scope evaluation failed: %v", err)
	}

	// Issue signed cryptographic scope token
	token, rawJSON, err := tokenSigner.IssueToken(run.ID, sc.ID, "127.0.0.1", "t1082_system_info", 1*time.Hour)
	if err != nil {
		t.Fatalf("token signer failed: %v", err)
	}
	if token == nil || len(rawJSON) == 0 {
		t.Fatal("expected valid signed scope token and raw JSON")
	}

	// 7. Verify FSM State Transitions with In-Memory Repository
	fsmTransitions := []struct {
		from statemachine.State
		to   statemachine.State
	}{
		{statemachine.StatePending, statemachine.StateScopeValidating},
		{statemachine.StateScopeValidating, statemachine.StateQueued},
		{statemachine.StateQueued, statemachine.StateDispatched},
		{statemachine.StateDispatched, statemachine.StateRunning},
		{statemachine.StateRunning, statemachine.StateEvidenceCollected},
		{statemachine.StateEvidenceCollected, statemachine.StateCleanupOrdered},
		{statemachine.StateCleanupOrdered, statemachine.StateCompleted},
	}

	for _, tr := range fsmTransitions {
		if err := repos.ValidationRuns.UpdateState(ctx, run.ID, tr.from, tr.to); err != nil {
			t.Fatalf("state transition %s -> %s failed: %v", tr.from, tr.to, err)
		}
	}

	// 8. Ingest evidence into in-memory store and WORM audit ledger
	ingester := evidence.NewEvidenceIngester(repos.Evidence, ledgerSvc)

	sha256Digest := "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f"
	stdoutPayload := "Linux 6.14.0 x86_64 in-memory zero-db verification"

	_, err = repos.Evidence.Create(ctx, &store.EvidenceArtifact{
		RunID:        run.ID,
		ArtifactType: "stdout",
		RawOutput:    stdoutPayload,
		SHA256Digest: sha256Digest,
	})
	if err != nil {
		t.Fatalf("failed creating evidence artifact: %v", err)
	}

	// Record lifecycle and evidence events into in-memory WORM ledger
	_, err = ingester.RecordLifecycleEvent(ctx, run.ID, "EVIDENCE_COLLECTED", sha256Digest, &stdoutPayload)
	if err != nil {
		t.Fatalf("failed recording ledger event: %v", err)
	}

	_, err = ingester.RecordCleanupVerified(ctx, run.ID, true)
	if err != nil {
		t.Fatalf("failed recording cleanup in ledger: %v", err)
	}

	_, err = ingester.RecordRunCompleted(ctx, run.ID, 120)
	if err != nil {
		t.Fatalf("failed recording run completed in ledger: %v", err)
	}

	// 9. Assert In-Memory Storage Integrity
	finalState, err := repos.ValidationRuns.GetState(ctx, run.ID)
	if err != nil || finalState != statemachine.StateCompleted {
		t.Fatalf("expected final run state COMPLETED, got %s (err: %v)", finalState, err)
	}

	evList, err := repos.Evidence.GetByRunID(ctx, run.ID)
	if err != nil || len(evList) != 1 {
		t.Fatalf("expected 1 evidence artifact in memory, got %d (err: %v)", len(evList), err)
	}
	if evList[0].SHA256Digest != sha256Digest {
		t.Fatalf("evidence digest mismatch: got %s, want %s", evList[0].SHA256Digest, sha256Digest)
	}

	// 10. Assert WORM Ledger Cryptographic Continuity in Memory
	blocks, err := repos.AuditLedger.ReadChain(ctx, 1, 100)
	if err != nil {
		t.Fatalf("failed reading audit ledger chain: %v", err)
	}
	if len(blocks) < 4 { // Genesis + Evidence + Cleanup + Completed
		t.Fatalf("expected at least 4 ledger blocks, got %d", len(blocks))
	}

	// Inline verify last sliding window
	if err := ledgerSvc.InlineVerify(ctx, 10); err != nil {
		t.Fatalf("in-memory ledger sliding window verification failed: %v", err)
	}

	// Full chain mathematical verification from genesis block #1
	if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		t.Fatalf("in-memory ledger full chain verification failed: %v", err)
	}

	_ = jq
	t.Logf("✓ Zero-DB In-Memory Mode E2E verification passed successfully (%d WORM blocks verified)", len(blocks))
}
