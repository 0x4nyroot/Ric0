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
	return []RegisteredPrompt{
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
	}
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
