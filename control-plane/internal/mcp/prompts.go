package mcp

import (
	"context"
	"fmt"
)

// PromptHandler generates prompt messages.
type PromptHandler func(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error)

// RegisteredPrompt wraps Prompt metadata with message generator.
type RegisteredPrompt struct {
	Prompt  Prompt
	Handler PromptHandler
}

// BuiltinPrompts returns all prompt workflows exposed by Rico MCP.
func BuiltinPrompts() []RegisteredPrompt {
	base := []RegisteredPrompt{
		{
			Prompt: Prompt{
				Name:        "security_posture_validation",
				Description: "Step-by-step purple-team validation workflow: scope validation -> target discovery -> probe recommendation -> probe execution -> zero-residue audit -> evidence ledger inspection.",
				Arguments: []PromptArgument{
					{
						Name:        "target",
						Description: "Target IP or hostname to validate",
						Required:    true,
					},
					{
						Name:        "tactic",
						Description: "Target MITRE ATT&CK tactic (e.g. discovery, privilege_escalation)",
						Required:    false,
					},
				},
			},
			Handler: handlePromptSecurityValidation,
		},
		{
			Prompt: Prompt{
				Name:        "author_c_probe",
				Description: "Guide the LLM in authoring a new pure C validation probe adhering strictly to rico_probe.h, 5-phase lifecycle, bounded memory arena, and zero residue.",
				Arguments: []PromptArgument{
					{
						Name:        "technique_id",
						Description: "MITRE ATT&CK technique ID (e.g. T1082, T1057)",
						Required:    true,
					},
					{
						Name:        "name",
						Description: "Human-readable name of the validation probe",
						Required:    true,
					},
				},
			},
			Handler: handlePromptAuthorCProbe,
		},
		{
			Prompt: Prompt{
				Name:        "recommend_probes",
				Description: "Analyze target environment telemetry and recommend optimal atomic C validation probes from the catalog.",
				Arguments: []PromptArgument{
					{
						Name:        "target_os",
						Description: "Target operating system (linux, windows, macos)",
						Required:    true,
					},
					{
						Name:        "privilege",
						Description: "Target privilege level (unprivileged, elevated)",
						Required:    false,
					},
				},
			},
			Handler: handlePromptRecommendProbes,
		},
		{
			Prompt: Prompt{
				Name:        "correlate_siem_detection",
				Description: "Review executed probe evidence artifacts against SIEM/EDR logs to evaluate detection coverage, latency (CLDT), and fidelity.",
				Arguments: []PromptArgument{
					{
						Name:        "run_id",
						Description: "Validation run UUID",
						Required:    true,
					},
				},
			},
			Handler: handlePromptCorrelateDetection,
		},
		{
			Prompt: Prompt{
				Name:        "playbook_dag_orchestration",
				Description: "Orchestrate a multi-step Attack-Path DAG playbook: scope validation -> playbook inspection -> OAST nonce registration -> playbook_run -> rollback & zero-residue audit.",
				Arguments: []PromptArgument{
					{
						Name:        "target",
						Description: "Target IP or hostname",
						Required:    true,
					},
					{
						Name:        "playbook_id",
						Description: "Playbook ID (e.g. playbook_001_oidc_to_bola)",
						Required:    false,
					},
				},
			},
			Handler: handlePromptPlaybookDAGOrchestration,
		},
		{
			Prompt: Prompt{
				Name:        "campaign_regression_audit",
				Description: "Compare baseline and current validation campaigns using rico_campaign_diff to quantify posture improvements, regressions, and cleanup fidelity.",
				Arguments: []PromptArgument{
					{
						Name:        "baseline_campaign_id",
						Description: "Baseline campaign UUID",
						Required:    true,
					},
					{
						Name:        "current_campaign_id",
						Description: "Current campaign UUID",
						Required:    true,
					},
				},
			},
			Handler: handlePromptCampaignRegressionAudit,
		},
		{
			Prompt: Prompt{
				Name:        "appsec_openapi_validation",
				Description: "End-to-end AppSec/API validation workflow: endpoint discovery -> OpenAPI schema inspection -> DOM audit -> campaign_plan -> calibrated campaign_run.",
				Arguments: []PromptArgument{
					{
						Name:        "target_host",
						Description: "Target host or IP",
						Required:    true,
					},
					{
						Name:        "target_port",
						Description: "Target HTTP/HTTPS port (e.g. 3000, 8080, 443)",
						Required:    false,
					},
				},
			},
			Handler: handlePromptAppSecOpenAPIValidation,
		},
		{
			Prompt: Prompt{
				Name:        "author_dag_playbook",
				Description: "Guide authoring a new multi-step Attack-Path DAG playbook YAML with evidence binding, when-conditions, and LIFO rollback.",
				Arguments: []PromptArgument{
					{
						Name:        "domain_family",
						Description: "Target domain family (appsec, ad, cloud, k8s, net, cicd, proto)",
						Required:    true,
					},
					{
						Name:        "goal",
						Description: "Security validation chain objective",
						Required:    true,
					},
				},
			},
			Handler: handlePromptAuthorDAGPlaybook,
		},
	}
	return append(base, phase5Prompts()...)
}

func handlePromptSecurityValidation(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	target := args["target"]
	tactic := args["tactic"]
	if tactic == "" {
		tactic = "discovery"
	}

	text := fmt.Sprintf(`You are acting as the autonomous intelligence and recommendation layer for Rric00 (Rico) — Evidence-Driven Security Validation Platform.

Target: %s
Focus Tactic: %s

Please execute the following validation procedure strictly adhering to GEMINI.md:
1. Validate scope: Call 'rico_scope_validate' with target='%s'. If out-of-scope, HALT immediately with a SCOPE_VIOLATION report.
2. Target Discovery: Call 'rico_target_discover' to determine OS, architecture, and privilege level.
3. Recommend Probes: Call 'rico_recommend_probes' with target OS and tactic='%s' to select candidate pure C probes.
4. Execute Selected Probe: Call 'rico_execute_probe' for the chosen technique. Ensure cleanup succeeds and zero system residue is detected.
5. Inspect Evidence Ledger: Call 'rico_evidence_list' to verify the cryptographic SHA-256 artifacts recorded into the immutable ledger.
6. Summarize: Present an objective, evidence-based security posture report with exact metrics (zero marketing fluff).`, target, tactic, target, tactic)

	return &GetPromptResult{
		Description: "Autonomous security posture validation workflow",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptAuthorCProbe(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	techID := args["technique_id"]
	name := args["name"]

	text := fmt.Sprintf(`You are a native C validation probe developer for Rric00.
Author a new validation probe for MITRE ATT&CK technique: %s (%s).

Strict Requirements per GEMINI.md & plugins/sdk/c/include/rico_probe.h:
1. Pure C (Zero external interpreters, no Python dependency on target).
2. Must implement the 5-phase lifecycle:
   - pre_check: check OS compatibility, prerequisites
   - execute: atomic bounded test (write canary / check config)
   - gather_evidence: produce typed evidence with SHA-256 digest
   - cleanup: LIFO rollback of any modified state/files
   - verify_zero_residue: audit host to guarantee 0 lingering files, procs, or keys
3. Bounded memory: Use bounded arena buffers, max 8 artifacts, max 4096B payload.
4. Never call raw shell commands (no system(), popen(), /bin/sh).
5. Provide both plugin.yaml (Schema 3.0) and plugin.c adhering to rico_probe_def_t.`, techID, name)

	return &GetPromptResult{
		Description: "Pure C Probe Development Guide",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptRecommendProbes(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	targetOS := args["target_os"]
	privilege := args["privilege"]

	text := fmt.Sprintf(`As the Rric00 recommendation intelligence layer, evaluate candidate validation probes for:
Target OS: %s
Privilege Level: %s

1. Call 'rico_recommend_probes' with target_os='%s' and privilege='%s'.
2. Select 3-5 probes with read_only or full reversibility.
3. Formulate a sequential validation campaign plan that tests defensive controls without operational disruption.`, targetOS, privilege, targetOS, privilege)

	return &GetPromptResult{
		Description: "Target-Aware Probe Recommendation Analysis",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptCorrelateDetection(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	runID := args["run_id"]

	text := fmt.Sprintf(`Analyze the closed-loop detection outcome for validation run '%s':
1. Call 'rico_detection_correlate' with run_id='%s'.
2. Evaluate Closed-Loop Detection Time (CLDT latency in ms).
3. Confirm whether the security control (EDR/SIEM) blocked or alerted on the specific atomic probe canary.
4. If undetected, pinpoint the telemetry gap in SIEM rule coverage.`, runID, runID)

	return &GetPromptResult{
		Description: "Closed-Loop SIEM Detection Analysis",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptPlaybookDAGOrchestration(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	target := args["target"]
	pbID := args["playbook_id"]
	if pbID == "" {
		pbID = "<select via rico_playbook_list>"
	}

	text := fmt.Sprintf(`Execute an Attack-Path DAG Playbook validation against target '%s':
1. Validate scope: Call 'rico_scope_validate' with target='%s'. Halt immediately on SCOPE_VIOLATION.
2. Select & inspect playbook: If playbook_id is not fixed, call 'rico_playbook_list'; then call 'rico_playbook_info' for '%s' to inspect nodes, when-conditions, and rollback_policy.
3. OAST setup (if SSRF/async nodes exist): Call 'rico_oast_register' to allocate a single-use nonce and callback URL.
4. Execute DAG: Call 'rico_playbook_run' with playbook_id='%s' and target_host='%s'.
5. Verify OAST & Ledger: Call 'rico_oast_interactions' (if applicable) and 'rico_ledger_verify' to confirm cryptographic evidence integrity and zero-residue LIFO rollback.`, target, target, pbID, pbID, target)

	return &GetPromptResult{
		Description: "Attack-Path DAG Playbook Orchestration",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptCampaignRegressionAudit(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	baseline := args["baseline_campaign_id"]
	current := args["current_campaign_id"]

	text := fmt.Sprintf(`Perform a security posture regression audit between baseline campaign '%s' and current campaign '%s':
1. Call 'rico_campaign_get' on both '%s' and '%s' to inspect run counts, state distributions, and cleanup_verified_runs.
2. Call 'rico_campaign_diff' with baseline_campaign_id='%s' and current_campaign_id='%s'.
3. For any regressed or newly vulnerable runs, call 'rico_run_get' and 'rico_evidence_dossier' to inspect Merkle-verified evidence.
4. Summarize exact deltas using empirical counts and percentages only (no marketing fluff per GEMINI.md).`, baseline, current, baseline, current, baseline, current)

	return &GetPromptResult{
		Description: "Campaign Posture Regression Audit",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptAppSecOpenAPIValidation(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	host := args["target_host"]
	port := args["target_port"]
	if port == "" {
		port = "8080"
	}

	text := fmt.Sprintf(`Execute calibrated AppSec & OpenAPI validation against %s:%s adhering strictly to GEMINI.md Section 7.3:
1. Validate scope with 'rico_scope_validate'.
2. Call 'rico_discover_endpoints' on target_host='%s', target_port=%s to collect OpenAPI/Swagger routes and concrete paths.
3. If OpenAPI JSON/YAML is available, call 'rico_openapi_inspect' to extract body/query schemas and recommended probes.
4. Run 'rico_dom_audit' for client-side/SPA sink inspection if a web UI is served.
5. Call 'rico_campaign_plan' with discovered target_paths to calibrate api_prefix and target_path (never hardcode /api/v1/...).
6. Execute via 'rico_campaign_run' and distinguish ENDPOINT_NOT_FOUND_404, RATE_LIMITED_429, and 422 validation rejections from true findings.`, host, port, host, port)

	return &GetPromptResult{
		Description: "Calibrated AppSec & OpenAPI Validation Workflow",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}

func handlePromptAuthorDAGPlaybook(ctx context.Context, s *Server, args map[string]string) (*GetPromptResult, error) {
	domain := args["domain_family"]
	goal := args["goal"]

	text := fmt.Sprintf(`Author a new Rric00 Attack-Path DAG Playbook for domain_family='%s' achieving: %s.
Requirements:
1. Adhere to playbooks/playbook_001..050 schema (schema_version, playbook_id, name, wave, domain_family, safety_tier, max_duration_seconds, rollback_policy: lifo, nodes).
2. Ensure every probe_id exists in 'rico_plugin_catalog'.
3. Use depends_on for acyclic DAG ordering, when-conditions for conditional branching, and {{nodes.<id>.evidence.<field>}} for evidence binding.
4. Call 'rico_playbook_validate' with your YAML draft to verify parse, schema, and acyclic topological order before saving.`, domain, goal)

	return &GetPromptResult{
		Description: "Attack-Path DAG Playbook Authoring Guide",
		Messages: []PromptMessage{
			{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: text},
			},
		},
	}, nil
}
