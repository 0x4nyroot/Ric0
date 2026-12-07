package permgraph

import (
	"fmt"
	"sort"
	"strings"
)

// IngestProbeResults converts raw Ric0 AD, Kubernetes, and Cloud validation probe output maps
// (from rico_execute_probe / rico_campaign_run / evidence dossiers) into a deduplicated GraphInput.
// Only confirmed misconfiguration/exposure verdicts generate permission edges; enforced or fail-closed
// (404/429) probe outputs are safely ignored.
func IngestProbeResults(workspaceID string, probeResults []map[string]any) GraphInput {
	nodeMap := make(map[string]Node)
	edgeMap := make(map[string]Edge)

	addNode := func(n Node) {
		n.ID = strings.TrimSpace(n.ID)
		if n.ID == "" {
			return
		}
		if existing, ok := nodeMap[n.ID]; ok {
			existing.IsEntryPoint = existing.IsEntryPoint || n.IsEntryPoint
			existing.IsPrivileged = existing.IsPrivileged || n.IsPrivileged
			nodeMap[n.ID] = existing
			return
		}
		nodeMap[n.ID] = n
	}

	addEdge := func(e Edge) {
		e.From = strings.TrimSpace(e.From)
		e.To = strings.TrimSpace(e.To)
		e.Relation = strings.ToUpper(strings.TrimSpace(e.Relation))
		if e.From == "" || e.To == "" || e.Relation == "" {
			return
		}
		k := edgeKey(e)
		if _, exists := edgeMap[k]; !exists {
			edgeMap[k] = e
		}
	}

	for _, res := range probeResults {
		if res == nil {
			continue
		}
		pluginID := strings.ToLower(strings.TrimSpace(stringField(res, "plugin_id")))
		if pluginID == "" {
			continue
		}
		verdict := extractProbeVerdict(res)
		if !isActionableExposureVerdict(verdict) {
			continue
		}

		targetHost := strings.TrimSpace(stringField(res, "target_host"))
		if targetHost == "" {
			targetHost = "target"
		}
		tel, _ := res["telemetry"].(map[string]any)

		// Explicit structured edges in telemetry (if a probe emits them directly).
		if rawFrom := stringField(tel, "source_principal"); rawFrom != "" {
			rawTo := stringField(tel, "target_resource")
			rawRel := stringField(tel, "relation")
			if rawTo != "" && rawRel != "" {
				dom := inferDomainFromPlugin(pluginID)
				addNode(Node{ID: rawFrom, Kind: inferKindOrDefault(stringField(tel, "source_kind"), "principal"), Domain: dom, IsEntryPoint: true})
				addNode(Node{ID: rawTo, Kind: inferKindOrDefault(stringField(tel, "target_kind"), "resource"), Domain: dom, IsPrivileged: boolField(tel, "target_privileged")})
				addEdge(Edge{From: rawFrom, To: rawTo, Relation: rawRel, EvidenceProbeID: pluginID})
				continue
			}
		}

		switch {
		// Active Directory probes (plugin-ad-*)
		case strings.Contains(pluginID, "ad_") || strings.Contains(pluginID, "plugin-ad-"):
			src := firstNonEmpty(stringField(tel, "principal"), stringField(tel, "account"), "ad:user/authenticated-users@"+targetHost)
			domAdmin := "ad:group/domain-admins@" + targetHost
			addNode(Node{ID: src, Kind: "user", Domain: "ad", IsEntryPoint: true})
			addNode(Node{ID: domAdmin, Kind: "group", Domain: "ad", IsPrivileged: true})

			switch {
			case strings.Contains(pluginID, "adcs") || strings.Contains(pluginID, "esc"):
				tpl := firstNonEmpty(stringField(tel, "template"), "ad:tpl/vulnerable-esc@"+targetHost)
				addNode(Node{ID: tpl, Kind: "cert_template", Domain: "ad"})
				addEdge(Edge{From: src, To: tpl, Relation: "ENROLL_ESC1", EvidenceProbeID: pluginID})
				addEdge(Edge{From: tpl, To: domAdmin, Relation: "CAN_IMPERSONATE", EvidenceProbeID: pluginID})
			case strings.Contains(pluginID, "delegation") || strings.Contains(pluginID, "rbcd"):
				svc := firstNonEmpty(stringField(tel, "service_account"), "ad:computer/"+targetHost)
				rel := "CONSTRAINED_DELEGATION"
				if strings.Contains(pluginID, "unconstrained") {
					rel = "UNCONSTRAINED_DELEGATION"
				} else if strings.Contains(pluginID, "rbcd") {
					rel = "RBCD"
				}
				addNode(Node{ID: svc, Kind: "computer", Domain: "ad"})
				addEdge(Edge{From: src, To: svc, Relation: rel, EvidenceProbeID: pluginID})
				addEdge(Edge{From: svc, To: domAdmin, Relation: "CAN_IMPERSONATE", EvidenceProbeID: pluginID})
			case strings.Contains(pluginID, "acl") || strings.Contains(pluginID, "dacl") || strings.Contains(pluginID, "gpo"):
				obj := firstNonEmpty(stringField(tel, "object_dn"), "ad:gpo/default-domain-policy@"+targetHost)
				addNode(Node{ID: obj, Kind: "gpo", Domain: "ad"})
				addEdge(Edge{From: src, To: obj, Relation: "WRITE_DACL", EvidenceProbeID: pluginID})
				addEdge(Edge{From: obj, To: domAdmin, Relation: "GENERIC_ALL", EvidenceProbeID: pluginID})
			default:
				addEdge(Edge{From: src, To: domAdmin, Relation: "AD_PRIVILEGE_EXPOSURE", EvidenceProbeID: pluginID})
			}

		// Kubernetes probes (plugin-k8s-*)
		case strings.Contains(pluginID, "k8s_") || strings.Contains(pluginID, "plugin-k8s-"):
			ns := firstNonEmpty(stringField(tel, "namespace"), "default")
			sa := firstNonEmpty(stringField(tel, "service_account"), fmt.Sprintf("k8s:sa/%s/workload@%s", ns, targetHost))
			clusterAdmin := "k8s:role/cluster-admin@" + targetHost
			addNode(Node{ID: sa, Kind: "service_account", Domain: "k8s", IsEntryPoint: true})
			addNode(Node{ID: clusterAdmin, Kind: "cluster_admin", Domain: "k8s", IsPrivileged: true})

			switch {
			case strings.Contains(pluginID, "rbac") || strings.Contains(pluginID, "clusterrole") || strings.Contains(pluginID, "impersonat"):
				role := firstNonEmpty(stringField(tel, "role"), fmt.Sprintf("k8s:role/%s/elevated", ns))
				addNode(Node{ID: role, Kind: "role", Domain: "k8s"})
				addEdge(Edge{From: sa, To: role, Relation: "HAS_RBAC_BINDING", EvidenceProbeID: pluginID})
				addEdge(Edge{From: role, To: clusterAdmin, Relation: "CAN_IMPERSONATE", EvidenceProbeID: pluginID})
			case strings.Contains(pluginID, "hostpath") || strings.Contains(pluginID, "privileged") || strings.Contains(pluginID, "psa"):
				nodeObj := "k8s:node/" + targetHost
				addNode(Node{ID: nodeObj, Kind: "pod", Domain: "k8s"})
				addEdge(Edge{From: sa, To: nodeObj, Relation: "CAN_CREATE_POD_HOSTPATH", EvidenceProbeID: pluginID})
				addEdge(Edge{From: nodeObj, To: clusterAdmin, Relation: "NODE_KUBELET_CREDS", EvidenceProbeID: pluginID})
			case strings.Contains(pluginID, "secret"):
				sec := firstNonEmpty(stringField(tel, "secret"), fmt.Sprintf("k8s:secret/%s/cluster-token", ns))
				addNode(Node{ID: sec, Kind: "secret", Domain: "k8s"})
				addEdge(Edge{From: sa, To: sec, Relation: "MOUNTS_SECRET", EvidenceProbeID: pluginID})
				addEdge(Edge{From: sec, To: clusterAdmin, Relation: "ASSUME_ROLE", EvidenceProbeID: pluginID})
			default:
				addEdge(Edge{From: sa, To: clusterAdmin, Relation: "K8S_BOUNDARY_EXPOSURE", EvidenceProbeID: pluginID})
			}

		// Cloud IAM / Metadata probes (plugin-cloud-*)
		case strings.Contains(pluginID, "cloud_") || strings.Contains(pluginID, "plugin-cloud-"):
			src := firstNonEmpty(stringField(tel, "principal"), "cloud:workload/"+targetHost)
			priv := firstNonEmpty(stringField(tel, "target_role"), "cloud:iam/admin-role@"+targetHost)
			addNode(Node{ID: src, Kind: "cloud_role", Domain: "cloud", IsEntryPoint: true})
			addNode(Node{ID: priv, Kind: "cloud_role", Domain: "cloud", IsPrivileged: true})

			switch {
			case strings.Contains(pluginID, "imds") || strings.Contains(pluginID, "metadata"):
				imds := "cloud:metadata/instance-profile@" + targetHost
				addNode(Node{ID: imds, Kind: "secret", Domain: "cloud"})
				addEdge(Edge{From: src, To: imds, Relation: "IMDS_METADATA_READ", EvidenceProbeID: pluginID})
				addEdge(Edge{From: imds, To: priv, Relation: "ASSUME_ROLE", EvidenceProbeID: pluginID})
			case strings.Contains(pluginID, "iam") || strings.Contains(pluginID, "trust") || strings.Contains(pluginID, "assume"):
				addEdge(Edge{From: src, To: priv, Relation: "ASSUME_ROLE", EvidenceProbeID: pluginID})
			default:
				addEdge(Edge{From: src, To: priv, Relation: "CLOUD_POLICY_EXPOSURE", EvidenceProbeID: pluginID})
			}
		}
	}

	nodes := make([]Node, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	edges := make([]Edge, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		return edges[i].Relation < edges[j].Relation
	})

	return GraphInput{
		WorkspaceID: workspaceID,
		Nodes:       nodes,
		Edges:       edges,
	}
}

func extractProbeVerdict(res map[string]any) string {
	if v := strings.TrimSpace(stringField(res, "verdict")); v != "" {
		return strings.ToUpper(v)
	}
	if tel, ok := res["telemetry"].(map[string]any); ok {
		if v := strings.TrimSpace(stringField(tel, "verdict")); v != "" {
			return strings.ToUpper(v)
		}
	}
	return ""
}

func isActionableExposureVerdict(verdict string) bool {
	if verdict == "" {
		return false
	}
	// Fail-closed exclusions: enforced controls and 404/429/unreachable never create escalation edges.
	for _, safeTok := range []string{"CONTROL_ENFORCED", "BLOCKED", "DENIED", "ENDPOINT_NOT_FOUND", "RATE_LIMITED", "TARGET_UNREACHABLE", "ISOLATED", "SAFE", "REJECTED"} {
		if strings.Contains(verdict, safeTok) {
			return false
		}
	}
	for _, expTok := range []string{"VULNERABLE", "EXPOSED", "GAP_CONFIRMED", "CONFIRMED", "MISCONFIG", "ALLOWED", "BYPASS", "PERMISSIVE"} {
		if strings.Contains(verdict, expTok) {
			return true
		}
	}
	return false
}

func inferDomainFromPlugin(pid string) string {
	switch {
	case strings.Contains(pid, "ad"):
		return "ad"
	case strings.Contains(pid, "k8s"):
		return "k8s"
	case strings.Contains(pid, "cloud"):
		return "cloud"
	default:
		return "hybrid"
	}
}

func inferKindOrDefault(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
