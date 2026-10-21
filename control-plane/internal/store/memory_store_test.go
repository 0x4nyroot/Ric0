package store

import (
	"context"
	"errors"
	"net"
	"strings"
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

func TestMemoryStore_WORMEmulation(t *testing.T) {
	ctx := context.Background()
	repos := NewMemoryRepositories()
	hex64 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	art, err := repos.Evidence.Create(ctx, &EvidenceArtifact{
		RunID:        "run-dev-001",
		ArtifactType: "audit_log",
		SHA256Digest: hex64,
	})
	if err != nil {
		t.Fatalf("Evidence.Create failed: %v", err)
	}

	// Verify WORM emulation defaults
	if art.StorageBackend != "memory_dev" {
		t.Errorf("expected storage_backend memory_dev, got %s", art.StorageBackend)
	}
	if art.BucketName != "dev-memory-vault" {
		t.Errorf("expected bucket dev-memory-vault, got %s", art.BucketName)
	}
	if !strings.HasPrefix(art.ObjectKey, "runs/run-dev-001/audit_log_") {
		t.Errorf("unexpected emulated object key: %s", art.ObjectKey)
	}
	if art.WORMLockMode != "COMPLIANCE" {
		t.Errorf("expected lock mode COMPLIANCE, got %s", art.WORMLockMode)
	}
	if art.WORMRetentionUntil.Before(time.Now()) {
		t.Errorf("expected future retention date, got %v", art.WORMRetentionUntil)
	}
	if !strings.HasPrefix(art.S3ETag, "dev-etag-") {
		t.Errorf("expected dev-etag prefix, got %s", art.S3ETag)
	}
}

func TestMemoryStore_WORMDuplicateObjectKey(t *testing.T) {
	ctx := context.Background()
	repos := NewMemoryRepositories()
	hex64 := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	art1 := &EvidenceArtifact{
		RunID:          "run-dev-002",
		ArtifactType:   "pcap",
		BucketName:     "dev-memory-vault",
		ObjectKey:      "fixed/path/traffic.pcap",
		StorageBackend: "memory_dev",
		SHA256Digest:   hex64,
	}

	if _, err := repos.Evidence.Create(ctx, art1); err != nil {
		t.Fatalf("first artifact creation failed: %v", err)
	}

	// Second artifact with same bucket and object key must fail with ErrDuplicateKey
	art2 := &EvidenceArtifact{
		RunID:          "run-dev-003",
		ArtifactType:   "pcap",
		BucketName:     "dev-memory-vault",
		ObjectKey:      "fixed/path/traffic.pcap",
		StorageBackend: "memory_dev",
		SHA256Digest:   hex64,
	}

	_, err := repos.Evidence.Create(ctx, art2)
	if err == nil {
		t.Fatal("expected ErrDuplicateKey for duplicate object key, got nil")
	}
	if !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected error wrapping ErrDuplicateKey, got: %v", err)
	}
}

func TestMemoryStore_ScopeRevocations(t *testing.T) {
	ctx := context.Background()
	repos := NewMemoryRepositories()

	rev := &ScopeRevocation{
		TaskID:    "task-rev-001",
		ScopeID:   "scope-alpha",
		Reason:    "Operator manual emergency killswitch",
		RevokedBy: "sec-admin",
		RevokedAt: time.Now().UTC(),
	}

	// 1. Initial check: not revoked
	isRev, err := repos.ScopeRevocations.IsTaskRevoked(ctx, "task-rev-001")
	if err != nil {
		t.Fatalf("IsTaskRevoked failed: %v", err)
	}
	if isRev {
		t.Fatalf("expected task not to be revoked initially")
	}

	// 2. Create revocation
	if err := repos.ScopeRevocations.CreateRevocation(ctx, rev); err != nil {
		t.Fatalf("CreateRevocation failed: %v", err)
	}

	// 3. Duplicate revocation check
	if err := repos.ScopeRevocations.CreateRevocation(ctx, rev); err == nil {
		t.Fatalf("expected duplicate revocation error, got nil")
	} else if !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected ErrDuplicateKey, got: %v", err)
	}

	// 4. Verify IsTaskRevoked returns true
	isRev, err = repos.ScopeRevocations.IsTaskRevoked(ctx, "task-rev-001")
	if err != nil || !isRev {
		t.Fatalf("expected task to be revoked, isRev=%v, err=%v", isRev, err)
	}

	// 5. GetRevocationByTaskID
	fetched, err := repos.ScopeRevocations.GetRevocationByTaskID(ctx, "task-rev-001")
	if err != nil {
		t.Fatalf("GetRevocationByTaskID failed: %v", err)
	}
	if fetched.TaskID != "task-rev-001" || fetched.Reason != rev.Reason {
		t.Errorf("mismatched fetched revocation: %+v", fetched)
	}

	// 6. ListRecentRevocations
	list, err := repos.ScopeRevocations.ListRecentRevocations(ctx, 10)
	if err != nil {
		t.Fatalf("ListRecentRevocations failed: %v", err)
	}
	if len(list) != 1 || list[0].TaskID != "task-rev-001" {
		t.Errorf("unexpected revocation list: %+v", list)
	}
}
