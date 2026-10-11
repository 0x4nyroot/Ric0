package store

import (
	"net"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
)

func TestIsValidUUID(t *testing.T) {
	valid := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	invalid := "not-a-valid-uuid"

	if !IsValidUUID(valid) {
		t.Errorf("expected valid UUID to pass")
	}
	if IsValidUUID(invalid) {
		t.Errorf("expected invalid UUID to fail")
	}
}

func TestWorkspace_Validate(t *testing.T) {
	wsValid := Workspace{Name: "Production DC", ClientOrganization: "SecOps Inc"}
	if err := wsValid.Validate(); err != nil {
		t.Fatalf("expected valid workspace, got: %v", err)
	}

	wsNoName := Workspace{ClientOrganization: "SecOps Inc"}
	if err := wsNoName.Validate(); err == nil {
		t.Errorf("expected error for empty name")
	}

	wsNoOrg := Workspace{Name: "Production DC"}
	if err := wsNoOrg.Validate(); err == nil {
		t.Errorf("expected error for empty organization")
	}
}

func TestScope_Validate(t *testing.T) {
	t0 := time.Now()
	t1 := t0.Add(2 * time.Hour)

	validScope := Scope{
		Name:           "Authorized DC Scopes",
		AllowedCIDRs:   []string{"10.200.10.0/24"},
		BlacklistedIPs: []string{"10.200.10.1"},
		WindowStart:    t0,
		WindowEnd:      t1,
	}
	if err := validScope.Validate(); err != nil {
		t.Fatalf("expected valid scope, got: %v", err)
	}

	// Empty allowed CIDRs
	noCIDRs := validScope
	noCIDRs.AllowedCIDRs = nil
	if err := noCIDRs.Validate(); err == nil {
		t.Errorf("expected error for empty CIDRs")
	}

	// Invalid CIDR format
	badCIDR := validScope
	badCIDR.AllowedCIDRs = []string{"invalid-cidr"}
	if err := badCIDR.Validate(); err == nil {
		t.Errorf("expected error for invalid CIDR")
	}

	// Invalid Blacklisted IP
	badIP := validScope
	badIP.BlacklistedIPs = []string{"not-an-ip"}
	if err := badIP.Validate(); err == nil {
		t.Errorf("expected error for invalid blacklisted IP")
	}

	// Inverted time window
	invertedTime := validScope
	invertedTime.WindowStart = t1
	invertedTime.WindowEnd = t0
	if err := invertedTime.Validate(); err == nil {
		t.Errorf("expected error for inverted time window")
	}
}

func TestTarget_Validate(t *testing.T) {
	validTarget := Target{
		IPAddress: net.ParseIP("10.200.10.50"),
		Hostname:  "app-server-01",
		OSType:    "linux",
		Arch:      "x86_64",
	}
	if err := validTarget.Validate(); err != nil {
		t.Fatalf("expected valid target, got: %v", err)
	}

	nilIP := Target{Hostname: "app-server-01"}
	if err := nilIP.Validate(); err == nil {
		t.Errorf("expected error for nil IP address")
	}
}

func TestCampaign_Validate(t *testing.T) {
	validCamp := Campaign{Name: "Q4 Validation", Status: CampaignStatusActive}
	if err := validCamp.Validate(); err != nil {
		t.Fatalf("expected valid campaign, got: %v", err)
	}

	badStatus := Campaign{Name: "Q4 Validation", Status: "UNKNOWN_STATUS"}
	if err := badStatus.Validate(); err == nil {
		t.Errorf("expected error for invalid campaign status")
	}

	emptyName := Campaign{Status: CampaignStatusCreated}
	if err := emptyName.Validate(); err == nil {
		t.Errorf("expected error for empty campaign name")
	}
}

func TestEvidenceArtifact_Validate(t *testing.T) {
	sha256Digest := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	validEvidence := EvidenceArtifact{
		ArtifactType: "stdout",
		SHA256Digest: sha256Digest,
	}
	if err := validEvidence.Validate(); err != nil {
		t.Fatalf("expected valid evidence artifact, got: %v", err)
	}

	shortDigest := EvidenceArtifact{
		ArtifactType: "stdout",
		SHA256Digest: "tooshort",
	}
	if err := shortDigest.Validate(); err == nil {
		t.Errorf("expected error for invalid sha256 length")
	}

	noType := EvidenceArtifact{
		ArtifactType: "",
		SHA256Digest: sha256Digest,
	}
	if err := noType.Validate(); err == nil {
		t.Errorf("expected error for empty artifact type")
	}
}

func TestValidationRun_FSMIntegration(t *testing.T) {
	run := ValidationRun{
		ID:           "test-run-1",
		CurrentState: statemachine.StatePending,
	}
	if run.CurrentState != statemachine.StatePending {
		t.Errorf("expected StatePending, got %s", run.CurrentState)
	}
}
