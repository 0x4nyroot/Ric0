package evidence

import (
	"context"
	"testing"
)

func TestPluginEvidenceIngester_Success(t *testing.T) {
	repo := newMockEvidenceArtifactRepo()
	ingester := NewPluginEvidenceIngester(repo, nil)

	rawJSON := []byte(`{
		"plugin_id": "plugin-mitre-t1082-sysinfo",
		"status": "SUCCESS",
		"start_time": 1000.0,
		"end_time": 1000.5,
		"duration_ms": 500.0,
		"cleanup_success": true,
		"system_residue_detected": false,
		"message": "",
		"evidence": [
			{
				"artifact_type": "stdout",
				"identifier": "uname_enumeration",
				"sha256": "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f",
				"data": {
					"output": "Linux 6.14.0 x86_64"
				}
			},
			{
				"artifact_type": "file_digest",
				"identifier": "os_release",
				"sha256": "adf9b086d00509187f87ae72d4b385a0de7a8463e87b4f96d2761ed9b64585f3",
				"data": {
					"path": "/etc/os-release"
				}
			}
		]
	}`)

	summary, err := ingester.IngestPluginValidationResult(context.Background(), "run-01", rawJSON)
	if err != nil {
		t.Fatalf("expected successful ingestion, got: %v", err)
	}

	if summary.TotalArtifacts != 2 {
		t.Fatalf("expected 2 artifacts, got: %d", summary.TotalArtifacts)
	}
	if summary.PluginID != "plugin-mitre-t1082-sysinfo" {
		t.Fatalf("unexpected plugin ID: %s", summary.PluginID)
	}
	if !summary.CleanupSuccess {
		t.Fatalf("expected cleanup_success=true")
	}

	// Verify items stored in repo
	stored, err := repo.GetByRunID(context.Background(), "run-01")
	if err != nil {
		t.Fatalf("failed fetching stored artifacts: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("expected 2 stored entities, got %d", len(stored))
	}
}

func TestPluginEvidenceIngester_MalformedJSON(t *testing.T) {
	repo := newMockEvidenceArtifactRepo()
	ingester := NewPluginEvidenceIngester(repo, nil)

	_, err := ingester.IngestPluginValidationResult(context.Background(), "run-02", []byte(`{not-json`))
	if err == nil {
		t.Fatalf("expected error for malformed json, got nil")
	}
}

func TestPluginEvidenceIngester_NilPayload(t *testing.T) {
	repo := newMockEvidenceArtifactRepo()
	ingester := NewPluginEvidenceIngester(repo, nil)

	_, err := ingester.IngestPluginValidationResult(context.Background(), "run-03", nil)
	if err == nil {
		t.Fatalf("expected error for nil payload, got nil")
	}
}
