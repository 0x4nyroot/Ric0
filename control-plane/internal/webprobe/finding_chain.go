package webprobe

import (
	"sort"
	"strings"
)

// FollowUpRecommendation maps a confirmed finding, stack fingerprint, or route category to
// deterministic, zero-residue follow-up Ric0 validation probes and DAG playbooks.
type FollowUpRecommendation struct {
	TriggerSignal     string   `json:"trigger_signal"`
	Priority          string   `json:"priority"` // critical, high, medium
	RecommendedProbes []string `json:"recommended_probes"`
	RecommendedTools  []string `json:"recommended_tools,omitempty"`
	Playbooks         []string `json:"playbooks,omitempty"`
	SafetyTier        string   `json:"safety_tier"` // safe_readonly, controlled_canary_rollback
	Rationale         string   `json:"rationale"`
}

// RecommendationChainInput bundles observed verdicts, stack fingerprints, and endpoint categories
// to compute a deterministic next-step defensive validation plan.
type RecommendationChainInput struct {
	Verdicts      []string          `json:"verdicts,omitempty"`
	Fingerprints  []TechFingerprint `json:"fingerprints,omitempty"`
	Categories    []string          `json:"categories,omitempty"`
	FindingChecks []string          `json:"finding_checks,omitempty"`
}

// RecommendationChainReport summarizes deduplicated, prioritized follow-up validation recommendations.
type RecommendationChainReport struct {
	TotalTriggers       int                      `json:"total_triggers"`
	Recommendations     []FollowUpRecommendation `json:"recommendations"`
	UniqueProbes        []string                 `json:"unique_probes"`
	UniquePlaybooks     []string                 `json:"unique_playbooks,omitempty"`
	RequiresMutationCap bool                     `json:"requires_mutation_cap"`
}

// RecommendFollowUpChain deterministically maps confirmed findings, passive fingerprints, and route
// categories to prioritized zero-residue follow-up Ric0 validation probes, MCP tools, and playbooks.
func RecommendFollowUpChain(in RecommendationChainInput) *RecommendationChainReport {
	recs := make([]FollowUpRecommendation, 0)
	seenKey := make(map[string]bool)

	addRec := func(r FollowUpRecommendation) {
		k := r.TriggerSignal + "|" + r.Priority
		if seenKey[k] {
			return
		}
		seenKey[k] = true
		recs = append(recs, r)
	}

	// 1. Verdict & Finding-driven follow-up chains.
	allSignals := make([]string, 0, len(in.Verdicts)+len(in.FindingChecks))
	allSignals = append(allSignals, in.Verdicts...)
	allSignals = append(allSignals, in.FindingChecks...)
	for _, raw := range allSignals {
		sig := strings.ToUpper(strings.TrimSpace(raw))
		if sig == "" {
			continue
		}
		switch {
		case strings.Contains(sig, "CROSS_TENANT") || strings.Contains(sig, "BOLA") || strings.Contains(sig, "IDOR"):
			addRec(FollowUpRecommendation{
				TriggerSignal:     raw,
				Priority:          "critical",
				RecommendedProbes: []string{"plugin-appsec-032-bola_numeric_id_sweep", "plugin-appsec-363-diff_graphql_alias_authz_oracle"},
				RecommendedTools:  []string{"rico_saas_crud_isolation", "rico_saas_tenant_matrix_audit"},
				Playbooks:         []string{"playbook_001_oidc_to_bola"},
				SafetyTier:        "controlled_canary_rollback",
				Rationale:         "Object-level isolation gap observed; validate full Create->CrossTenant(R/U/D)->Delete lifecycle and N×N tenant matrix with mandatory LIFO cleanup.",
			})
		case strings.Contains(sig, "BFLA") || strings.Contains(sig, "PRIVILEGE") || strings.Contains(sig, "RBAC"):
			addRec(FollowUpRecommendation{
				TriggerSignal:     raw,
				Priority:          "critical",
				RecommendedProbes: []string{"plugin-appsec-026-jwt_none_alg", "plugin-appsec-028-jwt_alg_confusion_hs256"},
				RecommendedTools:  []string{"rico_saas_authz_diff", "rico_saas_invite_flow_audit"},
				SafetyTier:        "safe_readonly",
				Rationale:         "Function-level authorization weakness detected; verify JWT claim enforcement, role boundaries across admin routes, and invite role-downgrade controls.",
			})
		case strings.Contains(sig, "DIAGNOSTIC_ERROR_LEAK") || strings.Contains(sig, "CWE-209") || strings.Contains(sig, "5XX"):
			addRec(FollowUpRecommendation{
				TriggerSignal:     raw,
				Priority:          "high",
				RecommendedProbes: []string{"plugin-appsec-001-waf_sqli_unicode_bypass", "plugin-appsec-045-nosql_operator_injection", "plugin-appsec-055-ssti_template_canary"},
				RecommendedTools:  []string{"rico_response_diff_audit"},
				SafetyTier:        "safe_readonly",
				Rationale:         "Verbose internal database/ORM/runtime error disclosure indicates weak input validation boundaries; verify parameterized query and WAF enforcement.",
			})
		case strings.Contains(sig, "CORS") || strings.Contains(sig, "CSP") || strings.Contains(sig, "POSTMESSAGE") || strings.Contains(sig, "DOM"):
			addRec(FollowUpRecommendation{
				TriggerSignal:     raw,
				Priority:          "high",
				RecommendedProbes: []string{"plugin-client-004-dom_postmessage_origin_verify", "plugin-client-016-csp_base_uri_enforcement_audit", "plugin-client-020-cors_preflight_credentials_matrix"},
				RecommendedTools:  []string{"rico_web_cors_csrf_audit", "rico_dom_posture_trace", "rico_dom_audit"},
				SafetyTier:        "safe_readonly",
				Rationale:         "Client-side boundary gap observed; run CDP scope-locked DOM inspection and verify CORS/CSP/CSRF header enforcement.",
			})
		case strings.Contains(sig, "QUOTA") || strings.Contains(sig, "IDEMPOTENCY") || strings.Contains(sig, "RACE"):
			addRec(FollowUpRecommendation{
				TriggerSignal:     raw,
				Priority:          "high",
				RecommendedProbes: []string{"plugin-appsec-091-rate_limit_header_bypass"},
				RecommendedTools:  []string{"rico_saas_idempotency_audit", "rico_saas_quota_audit"},
				SafetyTier:        "controlled_canary_rollback",
				Rationale:         "Concurrency or quota serialization gap observed; verify Idempotency-Key deduplication and transactional locks under bounded concurrency.",
			})
		case strings.Contains(sig, "ADCS") || strings.Contains(sig, "ESC1") || strings.Contains(sig, "KERBEROS") || strings.Contains(sig, "K8S_RBAC"):
			addRec(FollowUpRecommendation{
				TriggerSignal:     raw,
				Priority:          "critical",
				RecommendedProbes: []string{"plugin-ad-012-adcs_esc1_audit", "plugin-k8s-004-rbac_clusterrole_audit"},
				RecommendedTools:  []string{"rico_perm_graph_analyze"},
				SafetyTier:        "safe_readonly",
				Rationale:         "Identity/infrastructure boundary exposure observed; aggregate read-only observations into permgraph to identify shortest escalation paths and minimum-cut choke points.",
			})
		}
	}

	// 2. Passive stack/WAF fingerprint-driven follow-up chains.
	for _, fp := range in.Fingerprints {
		if len(fp.RecommendedProbes) == 0 {
			continue
		}
		addRec(FollowUpRecommendation{
			TriggerSignal:     "fingerprint:" + fp.Name,
			Priority:          "medium",
			RecommendedProbes: append([]string(nil), fp.RecommendedProbes...),
			SafetyTier:        "safe_readonly",
			Rationale:         "Context-aware probes selected from passively fingerprinted stack (" + fp.Name + " via " + fp.Evidence + ").",
		})
	}

	// 3. Discovered route category-driven follow-up chains.
	for _, rawCat := range in.Categories {
		cat := strings.ToLower(strings.TrimSpace(rawCat))
		switch cat {
		case "graphql":
			addRec(FollowUpRecommendation{
				TriggerSignal:     "category:graphql",
				Priority:          "high",
				RecommendedProbes: []string{"plugin-appsec-076-graphql_introspection", "plugin-appsec-291-graphql_fragment_cycle_dos", "plugin-appsec-363-diff_graphql_alias_authz_oracle"},
				RecommendedTools:  []string{"rico_graphql_audit"},
				SafetyTier:        "safe_readonly",
				Rationale:         "GraphQL surface discovered; verify introspection lock, depth/cycle limits, and resolver-level authorization.",
			})
		case "auth", "oidc", "sso":
			addRec(FollowUpRecommendation{
				TriggerSignal:     "category:" + cat,
				Priority:          "high",
				RecommendedProbes: []string{"plugin-appsec-026-jwt_none_alg", "plugin-appsec-028-jwt_alg_confusion_hs256"},
				RecommendedTools:  []string{"rico_saas_sso_oidc_audit"},
				Playbooks:         []string{"playbook_001_oidc_to_bola"},
				SafetyTier:        "safe_readonly",
				Rationale:         "Authentication/OIDC surface discovered; verify PKCE S256, JWKS HTTPS hygiene, and JWT signature enforcement.",
			})
		case "webhook":
			addRec(FollowUpRecommendation{
				TriggerSignal:     "category:webhook",
				Priority:          "high",
				RecommendedProbes: []string{"plugin-appsec-070-ssrf_metadata_redirect_guard"},
				RecommendedTools:  []string{"rico_saas_webhook_egress_audit"},
				SafetyTier:        "safe_readonly",
				Rationale:         "Webhook surface discovered; verify outbound egress IP filtering and inbound HMAC-SHA256 signature verification.",
			})
		}
	}

	// Deterministic priority sort: critical -> high -> medium.
	prioRank := map[string]int{"critical": 0, "high": 1, "medium": 2}
	sort.Slice(recs, func(i, j int) bool {
		if prioRank[recs[i].Priority] != prioRank[recs[j].Priority] {
			return prioRank[recs[i].Priority] < prioRank[recs[j].Priority]
		}
		return recs[i].TriggerSignal < recs[j].TriggerSignal
	})

	probeSet := make(map[string]struct{})
	pbSet := make(map[string]struct{})
	needsMutation := false
	for _, r := range recs {
		if r.SafetyTier == "controlled_canary_rollback" {
			needsMutation = true
		}
		for _, p := range r.RecommendedProbes {
			probeSet[p] = struct{}{}
		}
		for _, pb := range r.Playbooks {
			pbSet[pb] = struct{}{}
		}
	}

	return &RecommendationChainReport{
		TotalTriggers:       len(recs),
		Recommendations:     recs,
		UniqueProbes:        sortedSetKeys(probeSet),
		UniquePlaybooks:     sortedSetKeys(pbSet),
		RequiresMutationCap: needsMutation,
	}
}
