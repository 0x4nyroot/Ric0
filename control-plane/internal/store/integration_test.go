//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

func TestIntegration_WorkspaceCRUDAndConstraints(t *testing.T) {
	_, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	// 1. Create Workspace
	wsName := "sec-ops-enterprise"
	clientOrg := "Acme Corp Cyber Defense"
	ws, err := repos.Workspaces.Create(ctx, wsName, clientOrg)
	if err != nil {
		t.Fatalf("failed to create workspace: %v", err)
	}
	if ws.ID == "" || ws.Name != wsName || ws.ClientOrganization != clientOrg {
		t.Fatalf("unexpected workspace properties: %+v", ws)
	}

	// 2. GetByID
	fetched, err := repos.Workspaces.GetByID(ctx, ws.ID)
	if err != nil {
		t.Fatalf("failed to get workspace by ID: %v", err)
	}
	if fetched.ID != ws.ID || fetched.Name != wsName {
		t.Fatalf("GetByID mismatch: got %+v, want %+v", fetched, ws)
	}

	// 3. GetByName
	byName, err := repos.Workspaces.GetByName(ctx, wsName)
	if err != nil {
		t.Fatalf("failed to get workspace by Name: %v", err)
	}
	if byName.ID != ws.ID {
		t.Fatalf("GetByName mismatch ID: got %s, want %s", byName.ID, ws.ID)
	}

	// 4. List (includes Migration 011 seeded Default Workspace plus the newly created workspace)
	list, err := repos.Workspaces.List(ctx)
	if err != nil {
		t.Fatalf("failed to list workspaces: %v", err)
	}
	foundWS := false
	for _, item := range list {
		if item.ID == ws.ID {
			foundWS = true
			break
		}
	}
	if !foundWS || len(list) < 1 {
		t.Fatalf("expected created workspace %s in list results: %+v", ws.ID, list)
	}

	// 5. Duplicate key 23505 rejection (UNIQUE name constraint)
	_, err = repos.Workspaces.Create(ctx, wsName, "Another Org")
	if err == nil {
		t.Fatal("expected duplicate key error for duplicate workspace name, got nil")
	}
	if !errors.Is(err, store.ErrDuplicateKey) {
		t.Fatalf("expected ErrDuplicateKey, got %v", err)
	}

	// 6. Foreign key 23503 RESTRICT verification
	// Create Scope and Target to lock the workspace via target RESTRICT
	scope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Core Network Scope",
		AllowedCIDRs:   []string{"10.0.0.0/8"},
		BlacklistedIPs: []string{"10.0.0.1"},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-dummy-pubkey-key1",
	})
	if err != nil {
		t.Fatalf("failed to create scope for cascade test: %v", err)
	}

	target, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: net.ParseIP("10.0.0.50"),
		Hostname:  "bastion.internal",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("failed to create target: %v", err)
	}

	// Deleting scope directly must fail with RESTRICT (23503) because Target references it with ON DELETE RESTRICT
	err = repos.Scopes.Delete(ctx, scope.ID)
	if err == nil {
		t.Fatal("expected ErrForeignKeyViolation when deleting scope with dependent target, got nil")
	}
	if !errors.Is(err, store.ErrForeignKeyViolation) {
		t.Fatalf("expected ErrForeignKeyViolation, got %v", err)
	}

	// Clean up Target first to satisfy RESTRICT
	if err := repos.Targets.Delete(ctx, target.ID); err != nil {
		t.Fatalf("failed to delete target: %v", err)
	}

	// Now deleting scope succeeds
	if err := repos.Scopes.Delete(ctx, scope.ID); err != nil {
		t.Fatalf("failed to delete scope: %v", err)
	}

	// Delete Workspace
	if err := repos.Workspaces.Delete(ctx, ws.ID); err != nil {
		t.Fatalf("failed to delete workspace: %v", err)
	}

	// Verify not found after delete
	_, err = repos.Workspaces.GetByID(ctx, ws.ID)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after deletion, got %v", err)
	}
}

func TestIntegration_ScopeFidelityAndConstraints(t *testing.T) {
	_, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, err := repos.Workspaces.Create(ctx, "scope-testing-ws", "Acme Security")
	if err != nil {
		t.Fatalf("failed to create workspace: %v", err)
	}

	// 1. JSONB marshaling and unmarshaling
	allowed := []string{"192.168.1.0/24", "10.0.0.0/16", "2001:db8::/32"}
	blacklisted := []string{"192.168.1.1", "10.0.0.254", "2001:db8::1"}
	now := time.Now().UTC().Truncate(time.Microsecond)
	start := now
	end := now.Add(2 * time.Hour)

	scope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Perimeter Validation Scope",
		AllowedCIDRs:   allowed,
		BlacklistedIPs: blacklisted,
		WindowStart:    start,
		WindowEnd:      end,
		SigningPubkey:  "ed25519-prod-signer-abc",
	})
	if err != nil {
		t.Fatalf("failed to create scope: %v", err)
	}

	fetched, err := repos.Scopes.GetByID(ctx, scope.ID)
	if err != nil {
		t.Fatalf("failed to query scope: %v", err)
	}

	if len(fetched.AllowedCIDRs) != len(allowed) {
		t.Fatalf("allowed_cidrs length mismatch: got %d, want %d", len(fetched.AllowedCIDRs), len(allowed))
	}
	for i, c := range allowed {
		if fetched.AllowedCIDRs[i] != c {
			t.Errorf("allowed_cidrs[%d] mismatch: got %s, want %s", i, fetched.AllowedCIDRs[i], c)
		}
	}

	if len(fetched.BlacklistedIPs) != len(blacklisted) {
		t.Fatalf("blacklisted_ips length mismatch: got %d, want %d", len(fetched.BlacklistedIPs), len(blacklisted))
	}
	for i, b := range blacklisted {
		if fetched.BlacklistedIPs[i] != b {
			t.Errorf("blacklisted_ips[%d] mismatch: got %s, want %s", i, fetched.BlacklistedIPs[i], b)
		}
	}

	// 2. Time window constraint: window_end <= window_start rejected by validation and DB constraint
	invalidScope := &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Invalid Window Scope",
		AllowedCIDRs:   []string{"10.0.0.0/24"},
		BlacklistedIPs: []string{},
		WindowStart:    end,
		WindowEnd:      start, // inverted window
		SigningPubkey:  "ed25519-dummy",
	}
	_, err = repos.Scopes.Create(ctx, invalidScope)
	if err == nil {
		t.Fatal("expected error on inverted time window, got nil")
	}
	if !errors.Is(err, store.ErrValidation) {
		t.Fatalf("expected ErrValidation for inverted time window, got %v", err)
	}

	// 3. Foreign key restriction: non-existent workspace ID rejected with 23503
	nonExistentWS := "00000000-0000-0000-0000-000000000099"
	_, err = repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    nonExistentWS,
		Name:           "Orphan Scope",
		AllowedCIDRs:   []string{"10.0.0.0/24"},
		BlacklistedIPs: []string{},
		WindowStart:    start,
		WindowEnd:      end,
		SigningPubkey:  "ed25519-dummy",
	})
	if err == nil {
		t.Fatal("expected ErrForeignKeyViolation for non-existent workspace, got nil")
	}
	if !errors.Is(err, store.ErrForeignKeyViolation) {
		t.Fatalf("expected ErrForeignKeyViolation, got %v", err)
	}

	// 4. GetByWorkspaceID
	scopes, err := repos.Scopes.GetByWorkspaceID(ctx, ws.ID)
	if err != nil {
		t.Fatalf("failed to query scopes by workspace ID: %v", err)
	}
	if len(scopes) != 1 || scopes[0].ID != scope.ID {
		t.Fatalf("unexpected scopes returned: %+v", scopes)
	}
}

func TestIntegration_TargetINETAndForeignKeyConstraints(t *testing.T) {
	pool, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, err := repos.Workspaces.Create(ctx, "target-testing-ws", "Acme Security")
	if err != nil {
		t.Fatalf("failed to create workspace: %v", err)
	}

	scope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Target Scope",
		AllowedCIDRs:   []string{"10.0.0.0/8", "2001:db8::/32"},
		BlacklistedIPs: []string{},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-dummy",
	})
	if err != nil {
		t.Fatalf("failed to create scope: %v", err)
	}

	// 1. INET net.IP conversion round-trip for IPv4 and IPv6
	ipv4 := net.ParseIP("10.200.1.42")
	targetV4, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: ipv4,
		Hostname:  "srv-prod-01.corp",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("failed to create IPv4 target: %v", err)
	}

	fetchedV4, err := repos.Targets.GetByID(ctx, targetV4.ID)
	if err != nil {
		t.Fatalf("failed to get IPv4 target: %v", err)
	}
	if !fetchedV4.IPAddress.Equal(ipv4) {
		t.Fatalf("IPv4 round-trip mismatch: got %v, want %v", fetchedV4.IPAddress, ipv4)
	}

	ipv6 := net.ParseIP("2001:db8:85a3::8a2e:370:7334")
	targetV6, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: ipv6,
		Hostname:  "srv-ipv6-edge.corp",
		OSType:    "linux",
		Arch:      "arm64",
	})
	if err != nil {
		t.Fatalf("failed to create IPv6 target: %v", err)
	}

	fetchedV6, err := repos.Targets.GetByID(ctx, targetV6.ID)
	if err != nil {
		t.Fatalf("failed to get IPv6 target: %v", err)
	}
	if !fetchedV6.IPAddress.Equal(ipv6) {
		t.Fatalf("IPv6 round-trip mismatch: got %v, want %v", fetchedV6.IPAddress, ipv6)
	}

	// 2. CIDR /32 IP round-trip verification
	cidrIP, _, err := net.ParseCIDR("10.200.1.99/32")
	if err != nil {
		t.Fatalf("failed to parse CIDR /32: %v", err)
	}
	targetCIDR, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: cidrIP,
		Hostname:  "srv-cidr32.corp",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("failed to create CIDR /32 target: %v", err)
	}
	fetchedCIDR, err := repos.Targets.GetByID(ctx, targetCIDR.ID)
	if err != nil {
		t.Fatalf("failed to get CIDR /32 target: %v", err)
	}
	if !fetchedCIDR.IPAddress.Equal(cidrIP) {
		t.Fatalf("CIDR /32 round-trip mismatch: got %v, want %v", fetchedCIDR.IPAddress, cidrIP)
	}

	// 3. Raw CIDR suffixed INET scanning verification
	var rawTargetID string
	err = pool.QueryRow(ctx, `
		INSERT INTO targets (scope_id, ip_address, hostname, os_type, arch)
		VALUES ($1, '10.200.1.100/32'::inet, 'srv-raw-cidr.corp', 'linux', 'x86_64')
		RETURNING id;
	`, scope.ID).Scan(&rawTargetID)
	if err != nil {
		t.Fatalf("failed to raw insert CIDR target: %v", err)
	}

	fetchedRaw, err := repos.Targets.GetByID(ctx, rawTargetID)
	if err != nil {
		t.Fatalf("failed to scan raw CIDR target: %v", err)
	}
	expectedRawIP := net.ParseIP("10.200.1.100")
	if !fetchedRaw.IPAddress.Equal(expectedRawIP) {
		t.Fatalf("raw CIDR scanned IP mismatch: got %v, want %v", fetchedRaw.IPAddress, expectedRawIP)
	}

	// 4. GetByScopeID verification: should return all 4 targets for scope
	scopeTargets, err := repos.Targets.GetByScopeID(ctx, scope.ID)
	if err != nil {
		t.Fatalf("failed to get targets by scope ID: %v", err)
	}
	if len(scopeTargets) != 4 {
		t.Fatalf("GetByScopeID count mismatch: got %d, want 4", len(scopeTargets))
	}

	// 5. UpdateLastVerified timestamp update
	verifiedTime := time.Now().UTC().Truncate(time.Microsecond)
	if err := repos.Targets.UpdateLastVerified(ctx, targetV4.ID, verifiedTime); err != nil {
		t.Fatalf("failed to update last_verified_at: %v", err)
	}

	updatedV4, err := repos.Targets.GetByID(ctx, targetV4.ID)
	if err != nil {
		t.Fatalf("failed to fetch updated target: %v", err)
	}
	if updatedV4.LastVerifiedAt == nil || !updatedV4.LastVerifiedAt.Equal(verifiedTime) {
		t.Fatalf("last_verified_at mismatch: got %v, want %v", updatedV4.LastVerifiedAt, verifiedTime)
	}

	// 6. Foreign key RESTRICT: Target referenced by ValidationRun cannot be deleted
	campaign, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Campaign Alpha",
		MitreProfile: "Discovery-T1082",
		Status:       store.CampaignStatusCreated,
	})
	if err != nil {
		t.Fatalf("failed to create campaign: %v", err)
	}

	run, err := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   campaign.ID,
		TargetID:     targetV4.ID,
		PluginID:     "t1082_system_info",
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		t.Fatalf("failed to create validation run: %v", err)
	}

	// Attempting to delete targetV4 must fail with 23503 RESTRICT
	err = repos.Targets.Delete(ctx, targetV4.ID)
	if err == nil {
		t.Fatal("expected ErrForeignKeyViolation when deleting active target, got nil")
	}
	if !errors.Is(err, store.ErrForeignKeyViolation) {
		t.Fatalf("expected ErrForeignKeyViolation, got %v", err)
	}

	// Delete validation run, then delete targets succeed
	if err := repos.ValidationRuns.Delete(ctx, run.ID); err != nil {
		t.Fatalf("failed to delete validation run: %v", err)
	}
	if err := repos.Targets.Delete(ctx, targetV4.ID); err != nil {
		t.Fatalf("failed to delete target after removing reference: %v", err)
	}
	if err := repos.Targets.Delete(ctx, targetV6.ID); err != nil {
		t.Fatalf("failed to delete targetV6: %v", err)
	}
	if err := repos.Targets.Delete(ctx, targetCIDR.ID); err != nil {
		t.Fatalf("failed to delete targetCIDR: %v", err)
	}
	if err := repos.Targets.Delete(ctx, rawTargetID); err != nil {
		t.Fatalf("failed to delete rawTargetID: %v", err)
	}
}

func TestIntegration_CampaignLifecycleAndConstraints(t *testing.T) {
	pool, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, err := repos.Workspaces.Create(ctx, "campaign-test-ws", "Enterprise Corp")
	if err != nil {
		t.Fatalf("failed to create workspace: %v", err)
	}

	// 1. Create Campaign
	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Q4 Perimeter Audit",
		MitreProfile: "Initial-Access-T1190",
		Status:       store.CampaignStatusCreated,
	})
	if err != nil {
		t.Fatalf("failed to create campaign: %v", err)
	}
	if camp.Status != store.CampaignStatusCreated {
		t.Fatalf("expected status CREATED, got %s", camp.Status)
	}
	if camp.StartedAt != nil || camp.FinishedAt != nil {
		t.Fatalf("expected nil timestamps on creation, got started=%v, finished=%v", camp.StartedAt, camp.FinishedAt)
	}

	// 2. Status lifecycle updates & automatic timestamp setting
	// Transition to ACTIVE sets started_at automatically
	if err := repos.Campaigns.UpdateStatus(ctx, camp.ID, store.CampaignStatusActive); err != nil {
		t.Fatalf("failed to update status to ACTIVE: %v", err)
	}
	activeCamp, err := repos.Campaigns.GetByID(ctx, camp.ID)
	if err != nil {
		t.Fatalf("failed to get campaign: %v", err)
	}
	if activeCamp.Status != store.CampaignStatusActive {
		t.Fatalf("expected status ACTIVE, got %s", activeCamp.Status)
	}
	if activeCamp.StartedAt == nil {
		t.Fatal("expected started_at to be populated on transition to ACTIVE")
	}

	// Transition to PAUSED
	if err := repos.Campaigns.UpdateStatus(ctx, camp.ID, store.CampaignStatusPaused); err != nil {
		t.Fatalf("failed to update status to PAUSED: %v", err)
	}

	// Transition to COMPLETED sets finished_at automatically
	if err := repos.Campaigns.UpdateStatus(ctx, camp.ID, store.CampaignStatusCompleted); err != nil {
		t.Fatalf("failed to update status to COMPLETED: %v", err)
	}
	completedCamp, err := repos.Campaigns.GetByID(ctx, camp.ID)
	if err != nil {
		t.Fatalf("failed to get campaign: %v", err)
	}
	if completedCamp.Status != store.CampaignStatusCompleted {
		t.Fatalf("expected status COMPLETED, got %s", completedCamp.Status)
	}
	if completedCamp.FinishedAt == nil {
		t.Fatal("expected finished_at to be populated on transition to COMPLETED")
	}

	// 3. CHECK constraint validation: invalid status rejected by DB constraint
	_, rawErr := pool.Exec(ctx, "UPDATE campaigns SET status = 'INVALID_STATUS' WHERE id = $1", camp.ID)
	if rawErr == nil {
		t.Fatal("expected database CHECK constraint violation for invalid campaign status, got nil")
	}

	// 4. GetByWorkspaceID retrieval
	camps, err := repos.Campaigns.GetByWorkspaceID(ctx, ws.ID)
	if err != nil {
		t.Fatalf("failed to get campaigns by workspace ID: %v", err)
	}
	if len(camps) != 1 || camps[0].ID != camp.ID {
		t.Fatalf("unexpected campaigns returned: %+v", camps)
	}

	// 5. Explicit SetStarted and SetFinished updates
	customStart := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Microsecond)
	if err := repos.Campaigns.SetStarted(ctx, camp.ID, customStart); err != nil {
		t.Fatalf("failed to execute SetStarted: %v", err)
	}
	campStarted, err := repos.Campaigns.GetByID(ctx, camp.ID)
	if err != nil {
		t.Fatalf("failed to get campaign after SetStarted: %v", err)
	}
	if campStarted.Status != store.CampaignStatusActive || campStarted.StartedAt == nil || !campStarted.StartedAt.Equal(customStart) {
		t.Fatalf("SetStarted mismatch: got status=%s, startedAt=%v, want %v",
			campStarted.Status, campStarted.StartedAt, customStart)
	}

	customFinish := time.Now().UTC().Truncate(time.Microsecond)
	if err := repos.Campaigns.SetFinished(ctx, camp.ID, customFinish); err != nil {
		t.Fatalf("failed to execute SetFinished: %v", err)
	}
	campFinished, err := repos.Campaigns.GetByID(ctx, camp.ID)
	if err != nil {
		t.Fatalf("failed to get campaign after SetFinished: %v", err)
	}
	if campFinished.Status != store.CampaignStatusCompleted || campFinished.FinishedAt == nil || !campFinished.FinishedAt.Equal(customFinish) {
		t.Fatalf("SetFinished mismatch: got status=%s, finishedAt=%v, want %v",
			campFinished.Status, campFinished.FinishedAt, customFinish)
	}

	// 6. Delete campaign and verify ErrNotFound
	if err := repos.Campaigns.Delete(ctx, camp.ID); err != nil {
		t.Fatalf("failed to delete campaign: %v", err)
	}
	_, err = repos.Campaigns.GetByID(ctx, camp.ID)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after campaign deletion, got %v", err)
	}
}

func TestIntegration_ValidationRunPessimisticLockAndStateTransitions(t *testing.T) {
	pool, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, err := repos.Workspaces.Create(ctx, "run-test-ws", "Security Lab")
	if err != nil {
		t.Fatalf("failed to create workspace: %v", err)
	}

	scope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Validation Run Scope",
		AllowedCIDRs:   []string{"172.16.0.0/16"},
		BlacklistedIPs: []string{},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-test-key",
	})
	if err != nil {
		t.Fatalf("failed to create scope: %v", err)
	}

	target, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: net.ParseIP("172.16.10.5"),
		Hostname:  "app-server-01",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	if err != nil {
		t.Fatalf("failed to create target: %v", err)
	}

	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Credential Access Audit",
		MitreProfile: "T1003",
		Status:       store.CampaignStatusActive,
	})
	if err != nil {
		t.Fatalf("failed to create campaign: %v", err)
	}

	// 1. Create Validation Run (initial state: STATE_PENDING)
	run, err := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1003_os_credential_dumping",
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		t.Fatalf("failed to create validation run: %v", err)
	}
	if run.CurrentState != statemachine.StatePending {
		t.Fatalf("expected StatePending, got %s", run.CurrentState)
	}

	// 2. Invalid state transition rejection (memory-level FSM validation)
	// Direct jump from STATE_PENDING to STATE_COMPLETED violates FSM invariants
	err = repos.ValidationRuns.UpdateState(ctx, run.ID, statemachine.StatePending, statemachine.StateCompleted)
	if err == nil {
		t.Fatal("expected ErrInvalidState on illegal transition from PENDING to COMPLETED, got nil")
	}
	if !errors.Is(err, store.ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}

	// Verify state in DB remains STATE_PENDING
	dbState, err := repos.ValidationRuns.GetState(ctx, run.ID)
	if err != nil {
		t.Fatalf("failed to get state: %v", err)
	}
	if dbState != statemachine.StatePending {
		t.Fatalf("state in DB was corrupted: got %s, want %s", dbState, statemachine.StatePending)
	}

	// 3. State drift rollback: expected state does not match database state
	// Expected STATE_RUNNING while DB is actually STATE_PENDING
	err = repos.ValidationRuns.UpdateState(ctx, run.ID, statemachine.StateRunning, statemachine.StateEvidenceCollected)
	if err == nil {
		t.Fatal("expected ErrStateConflict on state drift, got nil")
	}
	if !errors.Is(err, store.ErrStateConflict) {
		t.Fatalf("expected ErrStateConflict, got %v", err)
	}

	// 4. Follow legitimate FSM lifecycle under SELECT FOR UPDATE transaction
	transitions := []struct {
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

	for _, tr := range transitions {
		if err := repos.ValidationRuns.UpdateState(ctx, run.ID, tr.from, tr.to); err != nil {
			t.Fatalf("failed transition from %s to %s: %v", tr.from, tr.to, err)
		}
		cur, err := repos.ValidationRuns.GetState(ctx, run.ID)
		if err != nil {
			t.Fatalf("failed to query state after transition: %v", err)
		}
		if cur != tr.to {
			t.Fatalf("state mismatch: got %s, want %s", cur, tr.to)
		}
	}

	// 5. Terminal state timestamp verification: finished_at must be populated on STATE_COMPLETED
	completedRun, err := repos.ValidationRuns.GetByID(ctx, run.ID)
	if err != nil {
		t.Fatalf("failed to fetch completed run: %v", err)
	}
	if completedRun.FinishedAt == nil {
		t.Fatal("expected finished_at to be populated upon entering STATE_COMPLETED")
	}

	// 6. SetCleanupVerified, SetError, SetFinished helpers
	if err := repos.ValidationRuns.SetCleanupVerified(ctx, run.ID, true); err != nil {
		t.Fatalf("failed to set cleanup verified: %v", err)
	}
	if err := repos.ValidationRuns.SetError(ctx, run.ID, "Warning: probe encountered rate limit"); err != nil {
		t.Fatalf("failed to set error message: %v", err)
	}
	finishTime := time.Now().UTC().Truncate(time.Microsecond)
	if err := repos.ValidationRuns.SetFinished(ctx, run.ID, finishTime, 1420); err != nil {
		t.Fatalf("failed to set finished details: %v", err)
	}

	refreshed, err := repos.ValidationRuns.GetByID(ctx, run.ID)
	if err != nil {
		t.Fatalf("failed to get refreshed run: %v", err)
	}
	if !refreshed.CleanupVerified {
		t.Fatal("expected cleanup_verified to be true")
	}
	if refreshed.ErrorMessage == nil || *refreshed.ErrorMessage != "Warning: probe encountered rate limit" {
		t.Fatalf("unexpected error_message: %v", refreshed.ErrorMessage)
	}
	if refreshed.DurationMs != 1420 {
		t.Fatalf("unexpected duration_ms: got %d, want 1420", refreshed.DurationMs)
	}

	// 7. GetByCampaignID verification
	runs, err := repos.ValidationRuns.GetByCampaignID(ctx, camp.ID)
	if err != nil {
		t.Fatalf("failed to get validation runs by campaign ID: %v", err)
	}
	if len(runs) != 1 || runs[0].ID != run.ID {
		t.Fatalf("unexpected validation runs for campaign: %+v", runs)
	}

	// 8. Empirical SELECT FOR UPDATE pessimistic concurrency contention & state drift
	runLock, err := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1003_pessimistic_lock_verification",
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		t.Fatalf("failed to create run for pessimistic lock test: %v", err)
	}

	// Step A: Transaction 1 begins and acquires an exclusive row lock
	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin tx1: %v", err)
	}

	var lockedState string
	err = tx1.QueryRow(ctx, "SELECT current_state FROM validation_runs WHERE id = $1 FOR UPDATE", runLock.ID).Scan(&lockedState)
	if err != nil {
		_ = tx1.Rollback(ctx)
		t.Fatalf("failed to acquire pessimistic lock in tx1: %v", err)
	}
	if lockedState != string(statemachine.StatePending) {
		_ = tx1.Rollback(ctx)
		t.Fatalf("locked state mismatch: got %s, want %s", lockedState, statemachine.StatePending)
	}

	// Step B: Concurrent caller attempts UpdateState while tx1 holds lock.
	// Must block until context timeout expires.
	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer timeoutCancel()

	timeoutErr := repos.ValidationRuns.UpdateState(timeoutCtx, runLock.ID, statemachine.StatePending, statemachine.StateScopeValidating)
	if timeoutErr == nil {
		_ = tx1.Rollback(ctx)
		t.Fatal("expected timeout error while row is locked by tx1, got nil")
	}
	if !errors.Is(timeoutErr, context.DeadlineExceeded) && !strings.Contains(timeoutErr.Error(), "context deadline exceeded") {
		_ = tx1.Rollback(ctx)
		t.Fatalf("expected context.DeadlineExceeded, got %v", timeoutErr)
	}

	// Step C: tx1 mutates state out-of-band to STATE_RUNNING and commits
	_, err = tx1.Exec(ctx, "UPDATE validation_runs SET current_state = 'STATE_RUNNING' WHERE id = $1", runLock.ID)
	if err != nil {
		_ = tx1.Rollback(ctx)
		t.Fatalf("failed to mutate state in tx1: %v", err)
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatalf("failed to commit tx1: %v", err)
	}

	// Step D: Lock is now released; competing caller attempts expected STATE_PENDING transition.
	// Since tx1 changed state to STATE_RUNNING, UpdateState must detect state drift and reject with ErrStateConflict.
	driftErr := repos.ValidationRuns.UpdateState(ctx, runLock.ID, statemachine.StatePending, statemachine.StateScopeValidating)
	if driftErr == nil {
		t.Fatal("expected ErrStateConflict on drifted state after tx1 commit, got nil")
	}
	if !errors.Is(driftErr, store.ErrStateConflict) {
		t.Fatalf("expected ErrStateConflict, got %v", driftErr)
	}

	// Step E: Valid transition from drifted state STATE_RUNNING -> STATE_EVIDENCE_COLLECTED succeeds
	if err := repos.ValidationRuns.UpdateState(ctx, runLock.ID, statemachine.StateRunning, statemachine.StateEvidenceCollected); err != nil {
		t.Fatalf("failed valid transition after state drift resolution: %v", err)
	}

	finalState, err := repos.ValidationRuns.GetState(ctx, runLock.ID)
	if err != nil {
		t.Fatalf("failed to query final state: %v", err)
	}
	if finalState != statemachine.StateEvidenceCollected {
		t.Fatalf("final state mismatch: got %s, want %s", finalState, statemachine.StateEvidenceCollected)
	}
}

func TestIntegration_EvidenceArtifactAndIndexLookup(t *testing.T) {
	_, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, _ := repos.Workspaces.Create(ctx, "evidence-test-ws", "Forensic Lab")
	scope, _ := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Evidence Scope",
		AllowedCIDRs:   []string{"10.0.0.0/8"},
		BlacklistedIPs: []string{},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-key",
	})
	target, _ := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: net.ParseIP("10.0.1.20"),
		Hostname:  "db-node",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	camp, _ := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Artifact Verification",
		MitreProfile: "T1082",
		Status:       store.CampaignStatusActive,
	})
	run, _ := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1082_system_info",
		CurrentState: statemachine.StateEvidenceCollected,
	})

	// 1. Create Evidence Artifact with structured JSON metadata
	sha256 := "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
	metadata := map[string]any{
		"kernel_version": "6.8.0-45-generic",
		"hostname":       "db-node",
		"uptime_seconds": float64(86400),
		"users_logged":   []any{"root", "secops"},
	}
	metaBytes, err := json.Marshal(metadata)
	if err != nil {
		t.Fatalf("failed to marshal metadata: %v", err)
	}

	artifact, err := repos.Evidence.Create(ctx, &store.EvidenceArtifact{
		RunID:        run.ID,
		ArtifactType: "system_telemetry",
		RawOutput:    "Linux db-node 6.8.0-45-generic x86_64",
		SHA256Digest: sha256,
		Metadata:     json.RawMessage(metaBytes),
	})
	if err != nil {
		t.Fatalf("failed to create evidence artifact: %v", err)
	}

	// 2. Query by ID
	fetched, err := repos.Evidence.GetByID(ctx, artifact.ID)
	if err != nil {
		t.Fatalf("failed to get evidence by ID: %v", err)
	}
	if fetched.SHA256Digest != sha256 {
		t.Fatalf("sha256 mismatch: got %s, want %s", fetched.SHA256Digest, sha256)
	}

	// 3. SHA-256 digest lookup using PostgreSQL idx_evidence_sha256 index
	matches, err := repos.Evidence.GetBySHA256(ctx, sha256)
	if err != nil {
		t.Fatalf("failed to query evidence by sha256 index: %v", err)
	}
	if len(matches) != 1 || matches[0].ID != artifact.ID {
		t.Fatalf("unexpected matches for sha256: %+v", matches)
	}

	// 4. JSONB metadata round-trip verification
	var decodedMeta map[string]any
	if err := json.Unmarshal(fetched.Metadata, &decodedMeta); err != nil {
		t.Fatalf("failed to unmarshal retrieved metadata JSONB: %v", err)
	}
	if decodedMeta["kernel_version"] != "6.8.0-45-generic" {
		t.Errorf("metadata property mismatch: got %v", decodedMeta["kernel_version"])
	}
	if decodedMeta["uptime_seconds"] != float64(86400) {
		t.Errorf("metadata property uptime mismatch: got %v", decodedMeta["uptime_seconds"])
	}

	// 5. CountByRunID
	count, err := repos.Evidence.CountByRunID(ctx, run.ID)
	if err != nil {
		t.Fatalf("failed to count artifacts: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected count 1, got %d", count)
	}

	// 6. CHECK constraint chk_evidence_sha256_len (length must strictly be 64)
	shortDigest := "abcdef123456"
	_, err = repos.Evidence.Create(ctx, &store.EvidenceArtifact{
		RunID:        run.ID,
		ArtifactType: "short_hash_test",
		SHA256Digest: shortDigest,
	})
	if err == nil {
		t.Fatal("expected validation/constraint error on short sha256 digest, got nil")
	}
	if !errors.Is(err, store.ErrValidation) {
		t.Fatalf("expected ErrValidation, got %v", err)
	}
}

func TestIntegration_AuditLedgerAppendAndAdvisoryLock(t *testing.T) {
	_, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, _ := repos.Workspaces.Create(ctx, "ledger-test-ws", "Auditing Dept")
	scope, _ := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Ledger Scope",
		AllowedCIDRs:   []string{"10.0.0.0/8"},
		BlacklistedIPs: []string{},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-key",
	})
	target, _ := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scope.ID,
		IPAddress: net.ParseIP("10.0.5.1"),
		Hostname:  "ledger-host",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	camp, _ := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Audit Campaign",
		MitreProfile: "T1001",
		Status:       store.CampaignStatusActive,
	})
	run, _ := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1001_data_obfuscation",
		CurrentState: statemachine.StateCompleted,
	})

	// 1. Genesis block
	genesisPrev := "0000000000000000000000000000000000000000000000000000000000000000"
	genesisCurr := "1111111111111111111111111111111111111111111111111111111111111111"
	genesisSeq, err := repos.AuditLedger.AppendBlock(ctx, &store.AuditLedgerEntry{
		EventType:        "GENESIS",
		PrevBlockHash:    genesisPrev,
		CurrentBlockHash: genesisCurr,
	})
	if err != nil {
		t.Fatalf("failed to append genesis block: %v", err)
	}
	if genesisSeq != 1 {
		t.Fatalf("expected genesis sequence_id 1, got %d", genesisSeq)
	}

	// 2. Append sequential blocks with advisory xact lock CTE
	block2Prev := genesisCurr
	block2Curr := "2222222222222222222222222222222222222222222222222222222222222222"
	artifactSHA := "3333333333333333333333333333333333333333333333333333333333333333"
	payload := `{"action":"validation_completed","exit_code":0}`

	seq2, err := repos.AuditLedger.AppendBlock(ctx, &store.AuditLedgerEntry{
		RunID:            &run.ID,
		EventType:        "VALIDATION_COMPLETED",
		PrevBlockHash:    block2Prev,
		CurrentBlockHash: block2Curr,
		ArtifactSHA:      artifactSHA,
		PayloadData:      &payload,
	})
	if err != nil {
		t.Fatalf("failed to append block 2: %v", err)
	}
	if seq2 != 2 {
		t.Fatalf("expected sequence_id 2, got %d", seq2)
	}

	// 3. ReadChain
	chain, err := repos.AuditLedger.ReadChain(ctx, 1, 10)
	if err != nil {
		t.Fatalf("failed to read chain: %v", err)
	}
	if len(chain) != 2 {
		t.Fatalf("expected chain length 2, got %d", len(chain))
	}
	if chain[0].CurrentBlockHash != chain[1].PrevBlockHash {
		t.Fatalf("chain hash discontinuity: block1.curr=%s, block2.prev=%s",
			chain[0].CurrentBlockHash, chain[1].PrevBlockHash)
	}

	// 4. GetLatestBlock
	latest, err := repos.AuditLedger.GetLatestBlock(ctx)
	if err != nil {
		t.Fatalf("failed to get latest block: %v", err)
	}
	if latest.SequenceID != 2 || latest.CurrentBlockHash != block2Curr {
		t.Fatalf("unexpected latest block: %+v", latest)
	}

	// 5. CountBlocks
	count, err := repos.AuditLedger.CountBlocks(ctx)
	if err != nil {
		t.Fatalf("failed to count blocks: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected count 2, got %d", count)
	}
}
