package store

import (
	"encoding/json"
	"net"
	"strings"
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
		SigningPubkey:  "ed25519-valid-public-key",
	}
	if err := validScope.Validate(); err != nil {
		t.Fatalf("expected valid scope, got: %v", err)
	}

	// Empty signing pubkey
	noPubkey := validScope
	noPubkey.SigningPubkey = ""
	if err := noPubkey.Validate(); err == nil {
		t.Errorf("expected error for empty signing pubkey")
	}

	// Zero window start
	zeroStart := validScope
	zeroStart.WindowStart = time.Time{}
	if err := zeroStart.Validate(); err == nil {
		t.Errorf("expected error for zero window start")
	}

	// Scope name too long
	longScopeName := validScope
	longScopeName.Name = string(make([]byte, 129))
	if err := longScopeName.Validate(); err == nil {
		t.Errorf("expected error for scope name exceeding 128 chars")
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

	emptyIP := Target{IPAddress: net.IP{}, Hostname: "app-server-01"}
	if err := emptyIP.Validate(); err == nil {
		t.Errorf("expected error for empty net.IP{}")
	}

	longHost := validTarget
	longHost.Hostname = string(make([]byte, 257))
	if err := longHost.Validate(); err == nil {
		t.Errorf("expected error for hostname exceeding 256 chars")
	}

	longOS := validTarget
	longOS.OSType = string(make([]byte, 65))
	if err := longOS.Validate(); err == nil {
		t.Errorf("expected error for os_type exceeding 64 chars")
	}

	longArch := validTarget
	longArch.Arch = string(make([]byte, 33))
	if err := longArch.Validate(); err == nil {
		t.Errorf("expected error for arch exceeding 32 chars")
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

	longName := validCamp
	longName.Name = string(make([]byte, 129))
	if err := longName.Validate(); err == nil {
		t.Errorf("expected error for campaign name exceeding 128 chars")
	}

	longMitre := validCamp
	longMitre.MitreProfile = string(make([]byte, 129))
	if err := longMitre.Validate(); err == nil {
		t.Errorf("expected error for mitre_profile exceeding 128 chars")
	}
}

func TestValidationRun_Validate(t *testing.T) {
	validRun := ValidationRun{
		PluginID:     "plugin-t1082",
		CurrentState: statemachine.StatePending,
		DurationMs:   100,
	}
	if err := validRun.Validate(); err != nil {
		t.Fatalf("expected valid run, got: %v", err)
	}

	noPlugin := validRun
	noPlugin.PluginID = ""
	if err := noPlugin.Validate(); err == nil {
		t.Errorf("expected error for empty plugin_id")
	}

	longPlugin := validRun
	longPlugin.PluginID = string(make([]byte, 129))
	if err := longPlugin.Validate(); err == nil {
		t.Errorf("expected error for plugin_id exceeding 128 chars")
	}

	negDuration := validRun
	negDuration.DurationMs = -5
	if err := negDuration.Validate(); err == nil {
		t.Errorf("expected error for negative duration")
	}

	badState := validRun
	badState.CurrentState = "INVALID_STATE_XYZ"
	if err := badState.Validate(); err == nil {
		t.Errorf("expected error for invalid current_state")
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

	nonHexDigest := EvidenceArtifact{
		ArtifactType: "stdout",
		SHA256Digest: "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
	}
	if err := nonHexDigest.Validate(); err == nil {
		t.Errorf("expected error for non-hex sha256 digest")
	}

	noType := EvidenceArtifact{
		ArtifactType: "",
		SHA256Digest: sha256Digest,
	}
	if err := noType.Validate(); err == nil {
		t.Errorf("expected error for empty artifact type")
	}

	longType := validEvidence
	longType.ArtifactType = string(make([]byte, 65))
	if err := longType.Validate(); err == nil {
		t.Errorf("expected error for artifact_type exceeding 64 chars")
	}

	badMeta := validEvidence
	badMeta.Metadata = []byte("{invalid-json")
	if err := badMeta.Validate(); err == nil {
		t.Errorf("expected error for invalid JSON metadata")
	}
}

func TestEvidenceArtifact_WORMValidation(t *testing.T) {
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// 1. Valid S3 WORM artifact
	art := EvidenceArtifact{
		RunID:              "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
		ArtifactType:       "stdout",
		SHA256Digest:       sha,
		StorageBackend:     "s3_worm",
		BucketName:         "rric00-evidence-vault",
		ObjectKey:          "runs/run-1/stdout_20261020.bin",
		SizeBytes:          1024,
		S3ETag:             "mock-etag-1234",
		WORMLockMode:       "COMPLIANCE",
		WORMRetentionUntil: time.Now().Add(365 * 24 * time.Hour),
	}
	if err := art.Validate(); err != nil {
		t.Fatalf("expected valid WORM artifact, got: %v", err)
	}

	// 2. Unsupported storage backend
	badBackend := art
	badBackend.StorageBackend = "ftp_server"
	if err := badBackend.Validate(); err == nil || !strings.Contains(err.Error(), "unsupported storage_backend") {
		t.Fatalf("expected error for unsupported storage_backend, got: %v", err)
	}

	// 3. S3 WORM missing bucket
	noBucket := art
	noBucket.BucketName = ""
	if err := noBucket.Validate(); err == nil || !strings.Contains(err.Error(), "bucket_name cannot be empty") {
		t.Fatalf("expected error for empty bucket_name, got: %v", err)
	}

	// 4. S3 WORM missing object key
	noKey := art
	noKey.ObjectKey = ""
	if err := noKey.Validate(); err == nil || !strings.Contains(err.Error(), "object_key cannot be empty") {
		t.Fatalf("expected error for empty object_key, got: %v", err)
	}

	// 5. Non-compliance lock mode rejected
	badMode := art
	badMode.WORMLockMode = "GOVERNANCE"
	if err := badMode.Validate(); err == nil || !strings.Contains(err.Error(), "strictly be COMPLIANCE") {
		t.Fatalf("expected error for GOVERNANCE lock mode, got: %v", err)
	}

	// 6. Negative size rejected
	negSize := art
	negSize.SizeBytes = -1
	if err := negSize.Validate(); err == nil || !strings.Contains(err.Error(), "size_bytes cannot be negative") {
		t.Fatalf("expected error for negative size_bytes, got: %v", err)
	}

	// 7. SetWORMDefaults helper
	uninit := EvidenceArtifact{
		RunID:        "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
		ArtifactType: "pcap",
		SHA256Digest: sha,
	}
	uninit.SetWORMDefaults("custom-vault", "runs/1/pcap.bin", "etag-abc", 2048, 90)
	if uninit.StorageBackend != "s3_worm" || uninit.WORMLockMode != "COMPLIANCE" {
		t.Fatalf("SetWORMDefaults failed to set defaults: %+v", uninit)
	}
	if uninit.SizeBytes != 2048 || uninit.S3ETag != "etag-abc" {
		t.Fatalf("SetWORMDefaults failed to set size or etag")
	}

	// 8. JSON Roundtrip
	jsonBytes, err := json.Marshal(art)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded EvidenceArtifact
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if decoded.ObjectKey != art.ObjectKey || decoded.WORMLockMode != "COMPLIANCE" || decoded.SizeBytes != 1024 {
		t.Fatalf("JSON roundtrip lost WORM fields: %+v", decoded)
	}
}

func TestPlugin_ValidateIDBounds(t *testing.T) {
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	p := Plugin{
		ID:                 "plugin-weblogic-001-checkout_price_integrity",
		Name:               "Checkout Price Integrity",
		Version:            "1.0.0",
		Category:           "Web Business Logic",
		MitreTactic:        "TA0001",
		MitreTechniqueID:   "T1190",
		PrivilegesRequired: "user",
		Reversibility:      "full",
		ImpactLevel:        "low",
		SHA256Checksum:     sha,
		SchemaVersion:      "3.1",
		DomainFamily:       "weblogic",
		ExecutionLayer:     "native_c_probe",
		SafetyTier:         "controlled_canary_rollback",
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("expected valid 128-char compatible plugin, got: %v", err)
	}

	p.ID = strings.Repeat("a", 65)
	if err := p.Validate(); err != nil {
		t.Fatalf("expected 65-char plugin ID to be accepted per Migration 014, got: %v", err)
	}

	p.ID = strings.Repeat("a", 129)
	if err := p.Validate(); err == nil {
		t.Fatal("expected error for plugin ID exceeding 128 characters")
	}
}
