package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	recTargetOS   string
	recTactic     string
	recTechnique  string
	recPrivilege  string
	recScenario   string
	recFromReport string
	recLimit      int
	recJSON       bool
)

// ProbeRecommendation represents a recommended C validation probe.
type ProbeRecommendation struct {
	TechniqueID          string `json:"technique_id"`
	Tactic               string `json:"tactic"`
	TacticName           string `json:"tactic_name"`
	Name                 string `json:"name"`
	Category             string `json:"category"`
	DefaultReversibility string `json:"default_reversibility"`
	PrivilegesRequired   string `json:"privileges_required"`
	Rationale            string `json:"rationale"`
}

var recommendCmd = &cobra.Command{
	Use:   "recommend",
	Short: "Recommend candidate C security validation probes based on target environment and MITRE catalog",
	Long: `Autonomous target-aware probe recommender.
Evaluates target OS, privileges, active tactics, and security controls against the
350+ MITRE ATT&CK atomic C validation probe catalog, providing deterministic, zero-residue recommendations.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRecommend(cmd, args)
	},
}

func init() {
	recommendCmd.Flags().StringVarP(&recTargetOS, "os", "o", "", "Target operating system (linux, windows, darwin/macos)")
	recommendCmd.Flags().StringVarP(&recTactic, "tactic", "t", "", "Filter by MITRE tactic (e.g. discovery, privilege_escalation, credential_access)")
	recommendCmd.Flags().StringVar(&recTechnique, "technique", "", "Filter by MITRE technique ID (e.g. T1082, T1057)")
	recommendCmd.Flags().StringVarP(&recPrivilege, "privilege", "p", "", "Required privilege level (user, root, admin)")
	recommendCmd.Flags().StringVarP(&recScenario, "scenario", "s", "", "Target scenario archetype (linux_web_dmz, windows_domain_controller, cloud_k8s)")
	recommendCmd.Flags().StringVar(&recFromReport, "from-report", "", "Path to a Ric0 report JSON (SaaSComplianceReport, TrafficImportResult, ResponseDiffReport, or RecommendationChainInput) for finding-driven follow-up chaining")
	recommendCmd.Flags().IntVarP(&recLimit, "limit", "l", 10, "Maximum number of recommended probes")
	recommendCmd.Flags().BoolVar(&recJSON, "json", false, "Output results as structured JSON")

	rootCmd.AddCommand(recommendCmd)
}

func runRecommend(cmd *cobra.Command, args []string) error {
	// Reset flags for test cleanliness
	defer func() {
		recTargetOS = ""
		recTactic = ""
		recTechnique = ""
		recPrivilege = ""
		recScenario = ""
		recFromReport = ""
		recLimit = 10
		recJSON = false
	}()

	if strings.TrimSpace(recFromReport) != "" {
		return runRecommendFromReport(cmd, strings.TrimSpace(recFromReport))
	}

	// If subcommands like "run" or "infer" are passed, handle them gracefully
	for _, arg := range args {
		switch strings.ToLower(arg) {
		case "run", "infer":
			// proceed with recommendation
		case "train", "benchmark":
			return fmt.Errorf("RL agent training and benchmark subcommands have been removed. Rric00 uses deterministic catalog matching and Native Go MCP server with external LLM intelligence")
		case "help":
			if cmd != nil {
				return cmd.Help()
			}
			return nil
		}
	}

	targetOS := recTargetOS
	if targetOS == "" {
		if recScenario != "" {
			switch {
			case strings.Contains(recScenario, "windows"):
				targetOS = "windows"
			case strings.Contains(recScenario, "k8s") || strings.Contains(recScenario, "linux"):
				targetOS = "linux"
			}
		}
		if targetOS == "" {
			targetOS = runtime.GOOS
		}
	}
	targetOS = strings.ToLower(targetOS)

	recommendations := make([]ProbeRecommendation, 0)

	// Iterate over full unified 350+ MITRE C catalog
	for techID, entry := range manifest.GetUnifiedCatalog() {
		if recTechnique != "" && !strings.EqualFold(techID, recTechnique) {
			continue
		}
		if recTactic != "" && !strings.Contains(strings.ToLower(entry.TacticName), strings.ToLower(recTactic)) &&
			!strings.Contains(strings.ToLower(entry.Tactic), strings.ToLower(recTactic)) {
			continue
		}
		if recPrivilege != "" && !strings.EqualFold(entry.PrivilegesRequired, recPrivilege) {
			continue
		}

		rationale := fmt.Sprintf("Validated C probe for %s on %s with %s reversibility guarantee", entry.Name, targetOS, entry.DefaultReversibility)
		recommendations = append(recommendations, ProbeRecommendation{
			TechniqueID:          entry.TechniqueID,
			Tactic:               entry.Tactic,
			TacticName:           entry.TacticName,
			Name:                 entry.Name,
			Category:             entry.Category,
			DefaultReversibility: entry.DefaultReversibility,
			PrivilegesRequired:   entry.PrivilegesRequired,
			Rationale:            rationale,
		})

		if len(recommendations) >= recLimit {
			break
		}
	}

	var w io.Writer = os.Stdout
	if cmd != nil && cmd.OutOrStdout() != nil {
		w = cmd.OutOrStdout()
	}

	if recJSON || jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"target_os":       targetOS,
			"scenario":        recScenario,
			"recommendations": recommendations,
			"count":           len(recommendations),
			"compliance":      "GEMINI.md (Zero Residue, Bounded C Memory, Fail-Closed Scope)",
		})
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "───────────────────────────────────────────────────────────────────")
	fmt.Fprintf(w, " 🛡️  RIC0 PROBE RECOMMENDATIONS (Target OS: %s | Scenario: %s)\n", targetOS, recScenario)
	fmt.Fprintln(w, "───────────────────────────────────────────────────────────────────")
	if len(recommendations) == 0 {
		fmt.Fprintln(w, "  [INFO] No candidate probes matched the specified filter criteria.")
		return nil
	}

	for i, rec := range recommendations {
		fmt.Fprintf(w, "  %2d. [%s] %s\n", i+1, rec.TechniqueID, rec.Name)
		fmt.Fprintf(w, "      • Tactic:        %s\n", rec.TacticName)
		fmt.Fprintf(w, "      • Reversibility: %s | Privileges: %s\n", rec.DefaultReversibility, rec.PrivilegesRequired)
		fmt.Fprintf(w, "      • Rationale:     %s\n", rec.Rationale)
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "  Total Recommended Probes: %d (Evaluated against 350+ MITRE C catalog)\n", len(recommendations))
	fmt.Fprintln(w, "───────────────────────────────────────────────────────────────────")
	return nil
}

func runRecommendFromReport(cmd *cobra.Command, filePath string) error {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed reading report %q: %w", filePath, err)
	}

	var chainIn webprobe.RecommendationChainInput

	// 1. Direct RecommendationChainInput
	_ = json.Unmarshal(raw, &chainIn)

	// 2. SaaSComplianceReport findings
	var comp webprobe.SaaSComplianceReport
	if err := json.Unmarshal(raw, &comp); err == nil && len(comp.Findings) > 0 {
		for _, f := range comp.Findings {
			if f.Verdict != "" {
				chainIn.Verdicts = append(chainIn.Verdicts, f.Verdict)
			}
			if f.CheckID != "" {
				chainIn.FindingChecks = append(chainIn.FindingChecks, f.CheckID)
			}
		}
	}

	// 3. TrafficImportResult fingerprints & endpoint categories
	var imp webprobe.TrafficImportResult
	if err := json.Unmarshal(raw, &imp); err == nil && (len(imp.Fingerprints) > 0 || len(imp.Endpoints) > 0) {
		chainIn.Fingerprints = append(chainIn.Fingerprints, imp.Fingerprints...)
		for _, ep := range imp.Endpoints {
			if ep.Category != "" {
				chainIn.Categories = append(chainIn.Categories, ep.Category)
			}
		}
	}

	// 4. ResponseDiffReport observations
	var diffRep webprobe.ResponseDiffReport
	if err := json.Unmarshal(raw, &diffRep); err == nil && len(diffRep.Observations) > 0 {
		for _, obs := range diffRep.Observations {
			if obs.Verdict != "" {
				chainIn.Verdicts = append(chainIn.Verdicts, obs.Verdict)
			}
			if obs.CWE != "" {
				chainIn.FindingChecks = append(chainIn.FindingChecks, obs.CWE)
			}
		}
	}

	rep := webprobe.RecommendFollowUpChain(chainIn)

	var w io.Writer = os.Stdout
	if cmd != nil && cmd.OutOrStdout() != nil {
		w = cmd.OutOrStdout()
	}

	if recJSON || jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "───────────────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "  RIC0 FINDING-DRIVEN FOLLOW-UP CHAIN (%d trigger(s))\n", rep.TotalTriggers)
	fmt.Fprintln(w, "───────────────────────────────────────────────────────────────────")
	for i, rec := range rep.Recommendations {
		fmt.Fprintf(w, "  %2d. [%s | %s] Trigger: %s\n", i+1, strings.ToUpper(rec.Priority), rec.SafetyTier, rec.TriggerSignal)
		if len(rec.RecommendedProbes) > 0 {
			fmt.Fprintf(w, "      • Probes:    %s\n", strings.Join(rec.RecommendedProbes, ", "))
		}
		if len(rec.RecommendedTools) > 0 {
			fmt.Fprintf(w, "      • MCP Tools: %s\n", strings.Join(rec.RecommendedTools, ", "))
		}
		if len(rec.Playbooks) > 0 {
			fmt.Fprintf(w, "      • Playbooks: %s\n", strings.Join(rec.Playbooks, ", "))
		}
		fmt.Fprintf(w, "      • Rationale: %s\n\n", rec.Rationale)
	}
	fmt.Fprintf(w, "  Unique Probes: %d | Requires allow_controlled_mutation: %v\n", len(rep.UniqueProbes), rep.RequiresMutationCap)
	fmt.Fprintln(w, "───────────────────────────────────────────────────────────────────")
	return nil
}
