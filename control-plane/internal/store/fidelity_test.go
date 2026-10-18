//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

// TestIntegration_JSONBRoundTripFidelity verifies strict bidirectional serialization fidelity
// between Go types ([]string, complex map/slice structures) and PostgreSQL JSONB columns.
// Specifically targets Task 2.6.4 requirements.
func TestIntegration_JSONBRoundTripFidelity(t *testing.T) {
	_, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, err := repos.Workspaces.Create(ctx, "jsonb-fidelity-ws", "Fidelity Testing Corp")
	if err != nil {
		t.Fatalf("failed to create workspace: %v", err)
	}

	// 1. Edge Case: Scope with empty slices and special characters in metadata
	now := time.Now().UTC().Truncate(time.Microsecond)
	scopeEmpty, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Empty Lists Scope",
		AllowedCIDRs:   []string{"10.0.0.0/24"},
		BlacklistedIPs: []string{},
		WindowStart:    now,
		WindowEnd:      now.Add(2 * time.Hour),
		SigningPubkey:  "ed25519-empty-scope-pubkey",
	})
	if err != nil {
		t.Fatalf("failed to create scope with empty blacklist: %v", err)
	}

	fetchedEmpty, err := repos.Scopes.GetByID(ctx, scopeEmpty.ID)
	if err != nil {
		t.Fatalf("failed to get empty scope: %v", err)
	}
	if len(fetchedEmpty.BlacklistedIPs) != 0 {
		t.Fatalf("expected empty blacklisted_ips slice, got %v", fetchedEmpty.BlacklistedIPs)
	}

	// 2. Comprehensive CIDR collection across multiple prefix boundaries
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"192.168.1.0/24",
		"192.168.1.128/25",
		"192.168.1.192/26",
		"192.168.1.240/28",
		"192.168.1.252/30",
		"192.168.1.254/32",
		"2001:db8::/32",
		"2001:db8:abcd::/48",
		"2001:db8:abcd:0012::/64",
		"fe80::/10",
		"::1/128",
	}

	blacklists := []string{
		"10.0.0.1",
		"172.16.0.254",
		"192.168.1.1",
		"192.168.1.254",
		"2001:db8::1",
		"2001:db8:abcd::1",
		"fe80::1",
		"::1",
	}

	scopeMulti, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Multi-Subnet CIDR Scope",
		AllowedCIDRs:   cidrs,
		BlacklistedIPs: blacklists,
		WindowStart:    now,
		WindowEnd:      now.Add(12 * time.Hour),
		SigningPubkey:  "ed25519-multi-subnet-key",
	})
	if err != nil {
		t.Fatalf("failed to create multi-subnet scope: %v", err)
	}

	fetchedMulti, err := repos.Scopes.GetByID(ctx, scopeMulti.ID)
	if err != nil {
		t.Fatalf("failed to get multi-subnet scope: %v", err)
	}

	if len(fetchedMulti.AllowedCIDRs) != len(cidrs) {
		t.Fatalf("allowed_cidrs count mismatch: got %d, want %d", len(fetchedMulti.AllowedCIDRs), len(cidrs))
	}
	for i, c := range cidrs {
		if fetchedMulti.AllowedCIDRs[i] != c {
			t.Errorf("allowed_cidrs[%d] mismatch: got %s, want %s", i, fetchedMulti.AllowedCIDRs[i], c)
		}
	}

	if len(fetchedMulti.BlacklistedIPs) != len(blacklists) {
		t.Fatalf("blacklisted_ips count mismatch: got %d, want %d", len(fetchedMulti.BlacklistedIPs), len(blacklists))
	}
	for i, b := range blacklists {
		if fetchedMulti.BlacklistedIPs[i] != b {
			t.Errorf("blacklisted_ips[%d] mismatch: got %s, want %s", i, fetchedMulti.BlacklistedIPs[i], b)
		}
	}

	// 3. Complex JSON Metadata in Evidence Artifact
	target, _ := repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scopeMulti.ID,
		IPAddress: net.ParseIP("192.168.1.50"),
		Hostname:  "evidence-host",
		OSType:    "linux",
		Arch:      "x86_64",
	})
	camp, _ := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Fidelity Campaign",
		MitreProfile: "T1082",
		Status:       store.CampaignStatusActive,
	})
	run, _ := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   camp.ID,
		TargetID:     target.ID,
		PluginID:     "t1082_system_info",
		CurrentState: statemachine.StateEvidenceCollected,
	})

	complexStructure := map[string]any{
		"execution_context": map[string]any{
			"uid":      float64(0),
			"gid":      float64(0),
			"username": "root",
			"groups":   []any{"root", "wheel", "sudo"},
			"env_clean": true,
		},
		"process_tree": []any{
			map[string]any{"pid": float64(1), "cmd": "/sbin/init", "threads": float64(1)},
			map[string]any{"pid": float64(420), "cmd": "/usr/sbin/sshd -D", "threads": float64(4)},
			map[string]any{"pid": float64(1337), "cmd": "rico-runner --ephemeral", "threads": float64(2)},
		},
		"telemetry_metrics": map[string]any{
			"cpu_usage_pct":     4.25,
			"memory_arena_used": float64(1048576),
			"zero_residue":      true,
			"null_field":        nil,
			"special_symbols":   "🛡️ Turkish: şçöğüIİ / Math: ∑∏∫ / Quotes: \"'` / Backslash: \\n\\t",
		},
	}

	rawMetaBytes, err := json.Marshal(complexStructure)
	if err != nil {
		t.Fatalf("failed to marshal complex metadata: %v", err)
	}

	shaDigest := strings.Repeat("e", 64)
	artifact, err := repos.Evidence.Create(ctx, &store.EvidenceArtifact{
		RunID:        run.ID,
		ArtifactType: "deep_forensic_evidence",
		RawOutput:    "Comprehensive diagnostic output stream...",
		SHA256Digest: shaDigest,
		Metadata:     json.RawMessage(rawMetaBytes),
	})
	if err != nil {
		t.Fatalf("failed to create evidence artifact with complex metadata: %v", err)
	}

	retrieved, err := repos.Evidence.GetByID(ctx, artifact.ID)
	if err != nil {
		t.Fatalf("failed to get evidence artifact: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(retrieved.Metadata, &parsed); err != nil {
		t.Fatalf("failed to unmarshal retrieved metadata JSON: %v", err)
	}

	// Verify deep nesting and special unicode characters
	execCtx := parsed["execution_context"].(map[string]any)
	if execCtx["username"] != "root" || execCtx["env_clean"] != true {
		t.Errorf("execution_context mismatch: %+v", execCtx)
	}

	metrics := parsed["telemetry_metrics"].(map[string]any)
	if metrics["zero_residue"] != true {
		t.Errorf("zero_residue mismatch: %v", metrics["zero_residue"])
	}
	if metrics["special_symbols"] != "🛡️ Turkish: şçöğüIİ / Math: ∑∏∫ / Quotes: \"'` / Backslash: \\n\\t" {
		t.Errorf("unicode symbols corrupted: %v", metrics["special_symbols"])
	}
	if metrics["null_field"] != nil {
		t.Errorf("null_field expected nil, got %v", metrics["null_field"])
	}
}

// TestIntegration_INETRoundTripFidelity tests PostgreSQL INET conversion accuracy
// across diverse IPv4, IPv6, loopback, private, and boundary network addresses.
// Specifically targets Task 2.6.5 requirements.
func TestIntegration_INETRoundTripFidelity(t *testing.T) {
	_, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	ws, _ := repos.Workspaces.Create(ctx, "inet-fidelity-ws", "Network Fidelity Lab")
	scope, _ := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "INET Scope",
		AllowedCIDRs:   []string{"0.0.0.0/0", "::/0"},
		BlacklistedIPs: []string{},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-inet-pubkey",
	})

	testIPs := []struct {
		desc  string
		ipStr string
	}{
		{"IPv4 Loopback", "127.0.0.1"},
		{"IPv4 Private Class A", "10.0.0.1"},
		{"IPv4 Private Class B", "172.16.0.1"},
		{"IPv4 Private Class C", "192.168.1.1"},
		{"IPv4 Public DNS", "8.8.8.8"},
		{"IPv4 Public Cloudflare", "1.1.1.1"},
		{"IPv4 Zero Host", "0.0.0.0"},
		{"IPv4 Broadcast", "255.255.255.255"},
		{"IPv4 High Boundary", "198.51.100.254"},
		{"IPv6 Loopback", "::1"},
		{"IPv6 Unspecified", "::"},
		{"IPv6 Documentation Prefix", "2001:db8::1"},
		{"IPv6 Full Hex", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"},
		{"IPv6 Compressed Zeroes", "2001:db8::8a2e:370:7334"},
		{"IPv6 Link Local", "fe80::1"},
		{"IPv6 Multicast", "ff02::1"},
		{"IPv6 Unique Local", "fc00::1"},
	}

	for i, tc := range testIPs {
		t.Run(tc.desc, func(t *testing.T) {
			parsedIP := net.ParseIP(tc.ipStr)
			if parsedIP == nil {
				t.Fatalf("failed to parse test IP '%s'", tc.ipStr)
			}

			hostname := fmt.Sprintf("target-%d.node", i)
			created, err := repos.Targets.Create(ctx, &store.Target{
				ScopeID:   scope.ID,
				IPAddress: parsedIP,
				Hostname:  hostname,
				OSType:    "linux",
				Arch:      "x86_64",
			})
			if err != nil {
				t.Fatalf("[%s] failed to insert target with IP '%s': %v", tc.desc, tc.ipStr, err)
			}

			fetched, err := repos.Targets.GetByID(ctx, created.ID)
			if err != nil {
				t.Fatalf("[%s] failed to get target by ID: %v", tc.desc, err)
			}

			if !fetched.IPAddress.Equal(parsedIP) {
				t.Fatalf("[%s] IP inequality: got %v (%s), want %v (%s)",
					tc.desc, fetched.IPAddress, fetched.IPAddress.String(), parsedIP, tc.ipStr)
			}

			// Clean up to keep table small
			if err := repos.Targets.Delete(ctx, created.ID); err != nil {
				t.Fatalf("[%s] failed to delete target: %v", tc.desc, err)
			}
		})
	}
}
