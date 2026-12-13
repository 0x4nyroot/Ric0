package permgraph

import (
	"strings"
	"testing"
)

func TestAnalyzeGraph_FindsHybridK8sCloudAndADChokePoints(t *testing.T) {
	in := GraphInput{
		WorkspaceID: "ws-enterprise-01",
		Nodes: []Node{
			{ID: "k8s:sa/ci-builder", Kind: "service_account", Domain: "k8s", IsEntryPoint: true},
			{ID: "k8s:sa/dev-pod", Kind: "service_account", Domain: "k8s", IsEntryPoint: true},
			{ID: "k8s:role/deploy-admin", Kind: "role", Domain: "k8s"},
			{ID: "k8s:secret/aws-oidc-role", Kind: "secret", Domain: "k8s"},
			{ID: "cloud:iam/prod-admin", Kind: "cloud_role", Domain: "cloud", IsPrivileged: true},
			{ID: "ad:user/helpdesk", Kind: "user", Domain: "ad", IsEntryPoint: true},
			{ID: "ad:tpl/user-cert-esc1", Kind: "cert_template", Domain: "ad"},
			{ID: "ad:group/domain-admins", Kind: "group", Domain: "ad", IsPrivileged: true},
		},
		Edges: []Edge{
			{From: "k8s:sa/ci-builder", To: "k8s:role/deploy-admin", Relation: "HAS_RBAC_BINDING", EvidenceProbeID: "plugin-k8s-004-rbac_clusterrole_audit"},
			{From: "k8s:sa/dev-pod", To: "k8s:role/deploy-admin", Relation: "HAS_RBAC_BINDING", EvidenceProbeID: "plugin-k8s-004-rbac_clusterrole_audit"},
			{From: "k8s:role/deploy-admin", To: "k8s:secret/aws-oidc-role", Relation: "MOUNTS_SECRET", EvidenceProbeID: "plugin-k8s-011-secret_mount_audit"},
			{From: "k8s:secret/aws-oidc-role", To: "cloud:iam/prod-admin", Relation: "ASSUME_ROLE", EvidenceProbeID: "plugin-cloud-009-iam_trust_audit"},
			{From: "ad:user/helpdesk", To: "ad:tpl/user-cert-esc1", Relation: "ENROLL_ESC1", EvidenceProbeID: "plugin-ad-012-adcs_esc1_audit"},
			{From: "ad:tpl/user-cert-esc1", To: "ad:group/domain-admins", Relation: "CAN_IMPERSONATE", EvidenceProbeID: "plugin-ad-012-adcs_esc1_audit"},
		},
	}

	rep, err := AnalyzeGraph(in)
	if err != nil {
		t.Fatalf("AnalyzeGraph failed: %v", err)
	}
	if rep.OverallVerdict != "OVERPRIVILEGED_PATHS_DETECTED" {
		t.Fatalf("expected OVERPRIVILEGED_PATHS_DETECTED, got %q", rep.OverallVerdict)
	}
	if rep.PathsFound != 3 {
		t.Fatalf("expected 3 shortest paths (2 K8s->Cloud + 1 AD->DomainAdmin), got %d", rep.PathsFound)
	}
	if rep.ShortestHopCount != 2 {
		t.Fatalf("expected shortest hop count 2 (AD ESC1 path), got %d", rep.ShortestHopCount)
	}
	if len(rep.TopChokePoints) == 0 || rep.TopChokePoints[0].PathsEliminated != 2 {
		t.Fatalf("expected top remediation choke point to eliminate 2 paths, got %+v", rep.TopChokePoints)
	}
	if !strings.Contains(rep.MermaidDiagram, "flowchart LR") || !strings.Contains(rep.MermaidDiagram, "ASSUME_ROLE") {
		t.Fatalf("unexpected Mermaid diagram:\n%s", rep.MermaidDiagram)
	}
	if rep.ReportSHA256 == "" {
		t.Fatal("expected non-empty ReportSHA256")
	}
}

func TestAnalyzeGraph_IsolatedReturnsNoEscalationPath(t *testing.T) {
	rep, err := AnalyzeGraph(GraphInput{
		Nodes: []Node{
			{ID: "k8s:sa/readonly", Kind: "service_account", Domain: "k8s", IsEntryPoint: true},
			{ID: "k8s:cm/app-config", Kind: "configmap", Domain: "k8s"},
			{ID: "k8s:cluster-admin", Kind: "cluster_admin", Domain: "k8s", IsPrivileged: true},
		},
		Edges: []Edge{
			{From: "k8s:sa/readonly", To: "k8s:cm/app-config", Relation: "READ_CONFIGMAP"},
		},
	})
	if err != nil {
		t.Fatalf("AnalyzeGraph failed: %v", err)
	}
	if rep.OverallVerdict != "ISOLATED_NO_ESCALATION_PATH" || rep.PathsFound != 0 {
		t.Fatalf("expected ISOLATED_NO_ESCALATION_PATH with 0 paths, got verdict=%q paths=%d", rep.OverallVerdict, rep.PathsFound)
	}
}

func TestAnalyzeGraph_RejectsUnknownEdgeNode(t *testing.T) {
	_, err := AnalyzeGraph(GraphInput{
		Nodes: []Node{{ID: "a", Kind: "user", Domain: "ad", IsEntryPoint: true}},
		Edges: []Edge{{From: "a", To: "missing", Relation: "MEMBER_OF"}},
	})
	if err == nil {
		t.Fatal("expected error for edge pointing to unknown node")
	}
}
