package store

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
)

func TestMemoryStore_AllRepositories(t *testing.T) {
	ctx := context.Background()
	repos := NewMemoryRepositories()

	// 1. Workspace
	ws, err := repos.Workspaces.Create(ctx, "Finance Lab", "Acme Corp")
	if err != nil {
		t.Fatalf("Workspace.Create failed: %v", err)
	}
	if ws.ID == "" || ws.Name != "Finance Lab" {
		t.Errorf("unexpected workspace: %+v", ws)
	}

	wsGet, err := repos.Workspaces.GetByID(ctx, ws.ID)
	if err != nil || wsGet.ID != ws.ID {
		t.Errorf("Workspace.GetByID failed: %v", err)
	}

	wsByName, err := repos.Workspaces.GetByName(ctx, "Finance Lab")
	if err != nil || wsByName.ID != ws.ID {
		t.Errorf("Workspace.GetByName failed: %v", err)
	}

	// 2. Scope
	now := time.Now().UTC()
	sc, err := repos.Scopes.Create(ctx, &Scope{
		WorkspaceID:    ws.ID,
		Name:           "Core Subnet",
		AllowedCIDRs:   []string{"10.0.0.0/24"},
		BlacklistedIPs: []string{"10.0.0.1"},
		WindowStart:    now.Add(-time.Hour),
		WindowEnd:      now.Add(time.Hour),
		SigningPubkey:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("Scope.Create failed: %v", err)
	}
	scopes, err := repos.Scopes.GetByWorkspaceID(ctx, ws.ID)
	if err != nil || len(scopes) != 1 {
		t.Errorf("Scope.GetByWorkspaceID failed: %v", err)
	}

	// 3. Target
	target, err := repos.Targets.Create(ctx, &Target{
		ScopeID:   sc.ID,
		IPAddress: net.ParseIP("10.0.0.50"),
		Hostname:  "app-server-01",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("Target.Create failed: %v", err)
	}
	if err := repos.Targets.UpdateLastVerified(ctx, target.ID, time.Now().UTC()); err != nil {
		t.Errorf("Target.UpdateLastVerified failed: %v", err)
	}

	// 4. Campaign
	camp, err := repos.Campaigns.Create(ctx, &Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Q4 Validation",
		MitreProfile: "T1082",
	})
	if err != nil {
		t.Fatalf("Campaign.Create failed: %v", err)
	}
	if err := repos.Campaigns.SetStarted(ctx, camp.ID, time.Now().UTC()); err != nil {
		t.Errorf("Campaign.SetStarted failed: %v", err)
	}

	// 5. Validation Run
	run, err := repos.ValidationRuns.Create(ctx, &ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1082_system_info",
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		t.Fatalf("ValidationRun.Create failed: %v", err)
	}

	state, err := repos.ValidationRuns.GetState(ctx, run.ID)
	if err != nil || state != statemachine.StatePending {
		t.Errorf("ValidationRun.GetState expected %s, got %s (err: %v)", statemachine.StatePending, state, err)
	}

	err = repos.ValidationRuns.UpdateState(ctx, run.ID, statemachine.StatePending, statemachine.StateRunning)
	if err != nil {
		t.Errorf("ValidationRun.UpdateState failed: %v", err)
	}

	// 6. Evidence Artifact
	hex64 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	art, err := repos.Evidence.Create(ctx, &EvidenceArtifact{
		RunID:        run.ID,
		ArtifactType: "stdout",
		RawOutput:    "kernel 6.1.0",
		SHA256Digest: hex64,
	})
	if err != nil {
		t.Fatalf("Evidence.Create failed: %v", err)
	}
	count, err := repos.Evidence.CountByRunID(ctx, run.ID)
	if err != nil || count != 1 {
		t.Errorf("Evidence.CountByRunID expected 1, got %d", count)
	}
	artsBySHA, err := repos.Evidence.GetBySHA256(ctx, hex64)
	if err != nil || len(artsBySHA) != 1 || artsBySHA[0].ID != art.ID {
		t.Errorf("Evidence.GetBySHA256 failed: %v", err)
	}

	// 7. Audit Ledger
	blockHash := "1111111111111111111111111111111111111111111111111111111111111111"
	seq, err := repos.AuditLedger.AppendBlock(ctx, &AuditLedgerEntry{
		EventType:        "TEST_EVENT",
		PrevBlockHash:    "0000000000000000000000000000000000000000000000000000000000000000",
		CurrentBlockHash: blockHash,
	})
	if err != nil || seq != 1 {
		t.Fatalf("AuditLedger.AppendBlock failed: seq=%d, err=%v", seq, err)
	}

	latest, err := repos.AuditLedger.GetLatestBlock(ctx)
	if err != nil || latest.CurrentBlockHash != blockHash {
		t.Errorf("AuditLedger.GetLatestBlock failed: %v", err)
	}

	blocks, err := repos.AuditLedger.ReadChain(ctx, 1, 10)
	if err != nil || len(blocks) != 1 {
		t.Errorf("AuditLedger.ReadChain failed: %v", err)
	}

	// 8. Plugin
	plugin := &Plugin{
		ID:                 "t1082",
		Name:               "System Info Discovery",
		Version:            "1.0.0",
		Category:           "discovery",
		MitreTactic:        "Discovery",
		MitreTechniqueID:   "T1082",
		PrivilegesRequired: "unprivileged",
		Reversibility:      "fully_reversible",
		ImpactLevel:        "informational",
		ManifestYAML:       "id: t1082",
		SHA256Checksum:     hex64,
		IsActive:           true,
	}
	if err := repos.Plugins.UpsertPlugin(ctx, plugin); err != nil {
		t.Fatalf("Plugin.UpsertPlugin failed: %v", err)
	}
	plugins, err := repos.Plugins.ListPlugins(ctx, true)
	if err != nil || len(plugins) != 1 {
		t.Errorf("Plugin.ListPlugins expected 1 active plugin, got %d", len(plugins))
	}
}
