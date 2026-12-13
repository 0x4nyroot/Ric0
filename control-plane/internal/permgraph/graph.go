package permgraph

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	MaxGraphNodes   = 2000
	MaxGraphEdges   = 10000
	MaxPathDepth    = 12
	MaxReturnedPath = 100
)

// Node represents an identity, role, workload, or high-value resource observed in read-only posture telemetry.
type Node struct {
	ID           string            `json:"id"`
	Label        string            `json:"label,omitempty"`
	Kind         string            `json:"kind"`   // user, group, service_account, role, pod, secret, cert_template, gpo, cloud_role, bucket, cluster_admin
	Domain       string            `json:"domain"` // ad, k8s, cloud, hybrid
	IsEntryPoint bool              `json:"is_entry_point,omitempty"`
	IsPrivileged bool              `json:"is_privileged,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// Edge represents a read-only observed permission, membership, delegation, or trust relationship.
type Edge struct {
	From            string `json:"from"`
	To              string `json:"to"`
	Relation        string `json:"relation"` // MEMBER_OF, HAS_RBAC_BINDING, MOUNTS_SECRET, CAN_IMPERSONATE, ENROLL_TEMPLATE, WRITE_DACL, ASSUME_ROLE, etc.
	Weight          int    `json:"weight,omitempty"`
	EvidenceProbeID string `json:"evidence_probe_id,omitempty"`
	Remediation     string `json:"remediation,omitempty"`
}

// GraphInput bundles nodes and edges collected from read-only AD, Kubernetes, or Cloud posture checks.
type GraphInput struct {
	WorkspaceID string `json:"workspace_id,omitempty"`
	Nodes       []Node `json:"nodes"`
	Edges       []Edge `json:"edges"`
	MaxDepth    int    `json:"max_depth,omitempty"`
	MaxPaths    int    `json:"max_paths,omitempty"`
}

// EscalationPath describes a shortest read-only permission chain from an entry-point identity to a privileged asset.
type EscalationPath struct {
	SourceID        string   `json:"source_id"`
	TargetID        string   `json:"target_id"`
	HopCount        int      `json:"hop_count"`
	TotalWeight     int      `json:"total_weight"`
	NodeSequence    []string `json:"node_sequence"`
	Relations       []string `json:"relations"`
	DomainsCrossed  []string `json:"domains_crossed"`
	EvidenceProbes  []string `json:"evidence_probes,omitempty"`
	Severity        string   `json:"severity"` // critical, high, medium
}

// RemediationChokePoint ranks a single permission edge by how many privilege-escalation paths it eliminates if removed.
type RemediationChokePoint struct {
	From              string  `json:"from"`
	To                string  `json:"to"`
	Relation          string  `json:"relation"`
	PathsEliminated   int     `json:"paths_eliminated"`
	PathCoverageRatio float64 `json:"path_coverage_ratio"`
	Remediation       string  `json:"remediation"`
}

// AnalysisReport summarizes read-only blast-radius and shortest privilege-escalation paths with remediation priorities.
type AnalysisReport struct {
	GeneratedAt          string                  `json:"generated_at"`
	WorkspaceID          string                  `json:"workspace_id,omitempty"`
	NodeCount            int                     `json:"node_count"`
	EdgeCount            int                     `json:"edge_count"`
	EntryPointCount      int                     `json:"entry_point_count"`
	PrivilegedTargetCount int                    `json:"privileged_target_count"`
	PathsFound           int                     `json:"paths_found"`
	ShortestHopCount     int                     `json:"shortest_hop_count,omitempty"`
	OverallVerdict       string                  `json:"overall_verdict"` // ISOLATED_NO_ESCALATION_PATH, OVERPRIVILEGED_PATHS_DETECTED
	Paths                []EscalationPath        `json:"paths"`
	TopChokePoints       []RemediationChokePoint `json:"top_choke_points,omitempty"`
	MermaidDiagram       string                  `json:"mermaid_diagram"`
	ReportSHA256         string                  `json:"report_sha256"`
}

// AnalyzeGraph performs deterministic, read-only shortest-path and remediation choke-point analysis over IAM/RBAC/AD graphs.
func AnalyzeGraph(in GraphInput) (*AnalysisReport, error) {
	if len(in.Nodes) == 0 {
		return nil, fmt.Errorf("permgraph: at least one node is required")
	}
	if len(in.Nodes) > MaxGraphNodes {
		return nil, fmt.Errorf("permgraph: node count %d exceeds limit %d", len(in.Nodes), MaxGraphNodes)
	}
	if len(in.Edges) > MaxGraphEdges {
		return nil, fmt.Errorf("permgraph: edge count %d exceeds limit %d", len(in.Edges), MaxGraphEdges)
	}

	maxDepth := in.MaxDepth
	if maxDepth <= 0 || maxDepth > MaxPathDepth {
		maxDepth = MaxPathDepth
	}
	maxPaths := in.MaxPaths
	if maxPaths <= 0 || maxPaths > MaxReturnedPath {
		maxPaths = MaxReturnedPath
	}

	nodesByID := make(map[string]Node, len(in.Nodes))
	entryIDs := make([]string, 0)
	privIDs := make([]string, 0)

	for _, raw := range in.Nodes {
		n := raw
		n.ID = strings.TrimSpace(n.ID)
		if n.ID == "" {
			return nil, fmt.Errorf("permgraph: node id cannot be empty")
		}
		if n.Label == "" {
			n.Label = n.ID
		}
		if n.Domain == "" {
			n.Domain = "hybrid"
		}
		if _, dup := nodesByID[n.ID]; dup {
			return nil, fmt.Errorf("permgraph: duplicate node id %q", n.ID)
		}
		nodesByID[n.ID] = n
		if n.IsEntryPoint && !n.IsPrivileged {
			entryIDs = append(entryIDs, n.ID)
		}
		if n.IsPrivileged {
			privIDs = append(privIDs, n.ID)
		}
	}
	sort.Strings(entryIDs)
	sort.Strings(privIDs)

	adj := make(map[string][]Edge, len(in.Nodes))
	validEdges := make([]Edge, 0, len(in.Edges))
	for _, raw := range in.Edges {
		e := raw
		e.From = strings.TrimSpace(e.From)
		e.To = strings.TrimSpace(e.To)
		e.Relation = strings.ToUpper(strings.TrimSpace(e.Relation))
		if e.From == "" || e.To == "" || e.Relation == "" {
			return nil, fmt.Errorf("permgraph: edge from, to, and relation are required")
		}
		if _, ok := nodesByID[e.From]; !ok {
			return nil, fmt.Errorf("permgraph: edge references unknown source node %q", e.From)
		}
		if _, ok := nodesByID[e.To]; !ok {
			return nil, fmt.Errorf("permgraph: edge references unknown target node %q", e.To)
		}
		if e.Weight <= 0 {
			e.Weight = 1
		}
		if e.Remediation == "" {
			e.Remediation = defaultEdgeRemediation(e.Relation, e.From, e.To)
		}
		adj[e.From] = append(adj[e.From], e)
		validEdges = append(validEdges, e)
	}
	for k := range adj {
		sort.Slice(adj[k], func(i, j int) bool {
			if adj[k][i].To != adj[k][j].To {
				return adj[k][i].To < adj[k][j].To
			}
			return adj[k][i].Relation < adj[k][j].Relation
		})
	}

	// Shortest-hop BFS from each non-privileged entry point to every reachable privileged target.
	paths := make([]EscalationPath, 0)
	edgeHitCounts := make(map[string]int)
	edgeCatalog := make(map[string]Edge)

	for _, src := range entryIDs {
		parentEdge := make(map[string]Edge)
		depth := make(map[string]int)
		depth[src] = 0
		queue := []string{src}

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			curDepth := depth[cur]
			if curDepth >= maxDepth {
				continue
			}
			for _, e := range adj[cur] {
				if _, visited := depth[e.To]; visited {
					continue
				}
				depth[e.To] = curDepth + 1
				parentEdge[e.To] = e
				if !nodesByID[e.To].IsPrivileged {
					queue = append(queue, e.To)
				}
			}
		}

		for _, dst := range privIDs {
			if _, reachable := parentEdge[dst]; !reachable {
				continue
			}
			// Reconstruct path from dst back to src.
			var revEdges []Edge
			cur := dst
			for cur != src {
				pe := parentEdge[cur]
				revEdges = append(revEdges, pe)
				cur = pe.From
			}
			// Reverse to src -> dst.
			nodeSeq := make([]string, 0, len(revEdges)+1)
			nodeSeq = append(nodeSeq, src)
			rels := make([]string, 0, len(revEdges))
			probesSet := make(map[string]struct{})
			domainsSet := map[string]struct{}{nodesByID[src].Domain: {}}
			totalW := 0

			for i := len(revEdges) - 1; i >= 0; i-- {
				e := revEdges[i]
				nodeSeq = append(nodeSeq, e.To)
				rels = append(rels, e.Relation)
				totalW += e.Weight
				domainsSet[nodesByID[e.To].Domain] = struct{}{}
				if e.EvidenceProbeID != "" {
					probesSet[e.EvidenceProbeID] = struct{}{}
				}
				ek := edgeKey(e)
				edgeHitCounts[ek]++
				edgeCatalog[ek] = e
			}

			sev := "high"
			if len(rels) <= 2 {
				sev = "critical"
			} else if len(rels) >= 5 {
				sev = "medium"
			}

			paths = append(paths, EscalationPath{
				SourceID:       src,
				TargetID:       dst,
				HopCount:       len(rels),
				TotalWeight:    totalW,
				NodeSequence:   nodeSeq,
				Relations:      rels,
				DomainsCrossed: sortedKeys(domainsSet),
				EvidenceProbes: sortedKeys(probesSet),
				Severity:       sev,
			})
		}
	}

	sort.Slice(paths, func(i, j int) bool {
		if paths[i].HopCount != paths[j].HopCount {
			return paths[i].HopCount < paths[j].HopCount
		}
		if paths[i].SourceID != paths[j].SourceID {
			return paths[i].SourceID < paths[j].SourceID
		}
		return paths[i].TargetID < paths[j].TargetID
	})

	totalFound := len(paths)
	if len(paths) > maxPaths {
		paths = paths[:maxPaths]
	}

	shortestHop := 0
	if len(paths) > 0 {
		shortestHop = paths[0].HopCount
	}

	// Rank remediation choke points by how many paths each edge participates in.
	chokes := make([]RemediationChokePoint, 0, len(edgeHitCounts))
	if totalFound > 0 {
		for ek, hits := range edgeHitCounts {
			e := edgeCatalog[ek]
			chokes = append(chokes, RemediationChokePoint{
				From:              e.From,
				To:                e.To,
				Relation:          e.Relation,
				PathsEliminated:   hits,
				PathCoverageRatio: float64(hits) / float64(totalFound),
				Remediation:       e.Remediation,
			})
		}
		sort.Slice(chokes, func(i, j int) bool {
			if chokes[i].PathsEliminated != chokes[j].PathsEliminated {
				return chokes[i].PathsEliminated > chokes[j].PathsEliminated
			}
			if chokes[i].From != chokes[j].From {
				return chokes[i].From < chokes[j].From
			}
			return chokes[i].To < chokes[j].To
		})
		if len(chokes) > 10 {
			chokes = chokes[:10]
		}
	}

	verdict := "ISOLATED_NO_ESCALATION_PATH"
	if totalFound > 0 {
		verdict = "OVERPRIVILEGED_PATHS_DETECTED"
	}

	rep := &AnalysisReport{
		GeneratedAt:           time.Now().UTC().Format(time.RFC3339),
		WorkspaceID:           strings.TrimSpace(in.WorkspaceID),
		NodeCount:             len(nodesByID),
		EdgeCount:             len(validEdges),
		EntryPointCount:       len(entryIDs),
		PrivilegedTargetCount: len(privIDs),
		PathsFound:            totalFound,
		ShortestHopCount:      shortestHop,
		OverallVerdict:        verdict,
		Paths:                 paths,
		TopChokePoints:        chokes,
		MermaidDiagram:        renderMermaid(nodesByID, validEdges, paths),
	}

	payload, _ := json.Marshal(rep.Paths)
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("%s:%d:%d:%d:", rep.OverallVerdict, rep.NodeCount, rep.EdgeCount, rep.PathsFound)), payload...))
	rep.ReportSHA256 = hex.EncodeToString(sum[:])
	return rep, nil
}

func renderMermaid(nodes map[string]Node, edges []Edge, paths []EscalationPath) string {
	var sb strings.Builder
	sb.WriteString("flowchart LR\n")

	// Collect nodes/edges appearing in discovered escalation paths (or all edges if no escalation paths).
	activeNodes := make(map[string]bool)
	activeEdges := make(map[string]bool)
	for _, p := range paths {
		for _, nid := range p.NodeSequence {
			activeNodes[nid] = true
		}
		for i := 0; i < len(p.Relations); i++ {
			activeEdges[p.NodeSequence[i]+"|"+p.Relations[i]+"|"+p.NodeSequence[i+1]] = true
		}
	}

	sortedNodeIDs := make([]string, 0, len(nodes))
	for id := range nodes {
		if len(paths) == 0 || activeNodes[id] {
			sortedNodeIDs = append(sortedNodeIDs, id)
		}
	}
	sort.Strings(sortedNodeIDs)

	alias := make(map[string]string, len(sortedNodeIDs))
	for idx, id := range sortedNodeIDs {
		a := fmt.Sprintf("N%d", idx+1)
		alias[id] = a
		n := nodes[id]
		tag := n.Kind
		if n.IsPrivileged {
			tag += " / PRIVILEGED"
		} else if n.IsEntryPoint {
			tag += " / ENTRY"
		}
		label := strings.ReplaceAll(fmt.Sprintf("%s (%s)", n.Label, tag), `"`, `'`)
		fmt.Fprintf(&sb, "  %s[\"%s\"]\n", a, label)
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
	for _, e := range edges {
		aFrom, ok1 := alias[e.From]
		aTo, ok2 := alias[e.To]
		if !ok1 || !ok2 {
			continue
		}
		if len(paths) > 0 && !activeEdges[edgeKey(e)] {
			continue
		}
		rel := strings.ReplaceAll(e.Relation, `"`, `'`)
		fmt.Fprintf(&sb, "  %s -->|\"%s\"| %s\n", aFrom, rel, aTo)
	}
	return sb.String()
}

func edgeKey(e Edge) string {
	return e.From + "|" + e.Relation + "|" + e.To
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func defaultEdgeRemediation(relation, from, to string) string {
	switch strings.ToUpper(relation) {
	case "ENROLL_ESC1", "ENROLL_TEMPLATE":
		return fmt.Sprintf("Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or require Manager Approval on certificate template %q and restrict enrollment ACL for %q.", to, from)
	case "WRITE_DACL", "GENERIC_ALL", "GENERIC_WRITE", "WRITE_OWNER":
		return fmt.Sprintf("Remove overly permissive ACL %s granted to %q on object %q following least-privilege tiering.", relation, from, to)
	case "CONSTRAINED_DELEGATION", "UNCONSTRAINED_DELEGATION", "RBCD":
		return fmt.Sprintf("Audit and restrict Kerberos delegation (%s) from %q to %q; mark sensitive accounts as 'Account is sensitive and cannot be delegated'.", relation, from, to)
	case "HAS_RBAC_BINDING", "CLUSTER_ROLE_BINDING":
		return fmt.Sprintf("Replace broad Kubernetes ClusterRoleBinding from %q to %q with namespace-scoped RoleBinding granting minimal verbs.", from, to)
	case "CAN_CREATE_POD_HOSTPATH", "MOUNTS_SECRET":
		return fmt.Sprintf("Enforce Kubernetes Pod Security Admission ('restricted' profile) and revoke secret/hostPath access from %q to %q.", from, to)
	case "ASSUME_ROLE", "CROSS_ACCOUNT_TRUST":
		return fmt.Sprintf("Scope IAM trust policy on %q to require explicit Principal ARN, ExternalId/session tags, and least-privilege condition keys for %q.", to, from)
	default:
		return fmt.Sprintf("Review and restrict %s permission from %q to %q to enforce least-privilege isolation.", relation, from, to)
	}
}
