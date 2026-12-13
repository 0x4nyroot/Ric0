package permgraph

import "testing"

func TestIngestProbeResults_BuildsAndAnalyzesMultiDomainGraph(t *testing.T) {
	probeResults := []map[string]any{
		{
			"plugin_id":   "plugin-ad-012-adcs_esc1_audit",
			"target_host": "dc01.corp.local",
			"telemetry": map[string]any{
				"verdict":   "CONTROL_GAP_CONFIRMED",
				"principal": "ad:user/svc-build",
				"template":  "ad:tpl/CorpUserAuth",
			},
		},
		{
			"plugin_id":   "plugin-k8s-004-rbac_clusterrole_audit",
			"target_host": "k8s-prod-01",
			"telemetry": map[string]any{
				"verdict":         "VULNERABLE",
				"namespace":       "payments",
				"service_account": "k8s:sa/payments/deployer",
			},
		},
		{
			// Enforced / safe probe MUST NOT create any escalation edge!
			"plugin_id":   "plugin-cloud-001-aws_imdsv2_enforcement",
			"target_host": "app-01",
			"telemetry": map[string]any{
				"verdict": "CONTROL_ENFORCED",
			},
		},
		{
			// Fail-closed 404 MUST NOT create any escalation edge!
			"plugin_id":   "plugin-k8s-011-secret_mount_audit",
			"target_host": "k8s-prod-01",
			"telemetry": map[string]any{
				"verdict": "ENDPOINT_NOT_FOUND_404",
			},
		},
	}

	graphIn := IngestProbeResults("ws-prod", probeResults)
	if len(graphIn.Edges) != 4 {
		t.Fatalf("expected exactly 4 edges from 2 actionable probes (ignoring enforced & 404), got %d: %+v", len(graphIn.Edges), graphIn.Edges)
	}

	rep, err := AnalyzeGraph(graphIn)
	if err != nil {
		t.Fatalf("AnalyzeGraph on ingested probes failed: %v", err)
	}
	if rep.OverallVerdict != "OVERPRIVILEGED_PATHS_DETECTED" || rep.PathsFound != 2 {
		t.Fatalf("expected 2 paths (AD ESC1 + K8s RBAC), got verdict=%q paths=%d", rep.OverallVerdict, rep.PathsFound)
	}
}
