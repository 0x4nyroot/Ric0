package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/rric00/control-plane/internal/permgraph"
	"github.com/spf13/cobra"
)

var (
	graphFilePath string
	graphOutPath  string
	graphMermaid  bool
	graphMaxDepth int
)

var graphCmd = &cobra.Command{
	Use:   "graph",
	Short: "Analyze read-only AD, Kubernetes, and Cloud IAM permission graphs for escalation paths and choke points",
	Long: `Consume read-only identity, RBAC, ACL, and delegation telemetry JSON and compute:
  - Shortest over-privileged escalation paths from entry-point identities to privileged assets
  - Top remediation choke points (single permission edges whose removal breaks the most paths)
  - Mermaid flowchart export for executive and architecture reports

Performs 100% offline, read-only graph analysis with zero exploitation and zero target residue.`,
	Example: `  rico graph --file ad_k8s_posture.json
  rico graph --file posture.json --mermaid --out paths.mmd
  rico graph --file posture.json --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleGraphCommand(args)
	},
}

func init() {
	graphCmd.Flags().StringVarP(&graphFilePath, "file", "f", "", "Path to permission graph JSON file (required)")
	graphCmd.Flags().StringVar(&graphOutPath, "out", "", "Optional output file path (JSON or Mermaid)")
	graphCmd.Flags().BoolVar(&graphMermaid, "mermaid", false, "Output Mermaid flowchart diagram instead of table summary")
	graphCmd.Flags().IntVar(&graphMaxDepth, "max-depth", 12, "Maximum path traversal hop depth (1-12)")

	rootCmd.AddCommand(graphCmd)
}

func handleGraphCommand(args []string) error {
	filePath := strings.TrimSpace(graphFilePath)
	if filePath == "" && len(args) > 0 {
		filePath = strings.TrimSpace(args[0])
	}
	if filePath == "" {
		return fmt.Errorf("graph input file is required (use --file <path> or 'rico graph <path>')")
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed reading %q: %w", filePath, err)
	}

	var in permgraph.GraphInput
	if err := json.Unmarshal(raw, &in); err != nil || len(in.Nodes) == 0 {
		// Fallback: accept raw array of Ric0 AD/K8s/Cloud probe result maps.
		var rawProbes []map[string]any
		if pErr := json.Unmarshal(raw, &rawProbes); pErr == nil && len(rawProbes) > 0 {
			in = permgraph.IngestProbeResults("", rawProbes)
		} else if err != nil {
			return fmt.Errorf("invalid permission graph JSON: %w", err)
		}
	}
	if graphMaxDepth > 0 {
		in.MaxDepth = graphMaxDepth
	}

	rep, err := permgraph.AnalyzeGraph(in)
	if err != nil {
		return err
	}

	if graphMermaid {
		if graphOutPath != "" {
			if err := os.WriteFile(graphOutPath, []byte(rep.MermaidDiagram), 0600); err != nil {
				return fmt.Errorf("failed writing Mermaid diagram to %q: %w", graphOutPath, err)
			}
		}
		fmt.Print(rep.MermaidDiagram)
		return nil
	}

	encoded, _ := json.MarshalIndent(rep, "", "  ")
	if graphOutPath != "" {
		if err := os.WriteFile(graphOutPath, encoded, 0600); err != nil {
			return fmt.Errorf("failed writing analysis report to %q: %w", graphOutPath, err)
		}
	}
	if jsonOut {
		fmt.Println(string(encoded))
		return nil
	}

	fmt.Println()
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  RIC0 READ-ONLY PERMISSION GRAPH ANALYSIS (%s)\n", rep.OverallVerdict)
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  • Nodes / Edges:      %d nodes, %d edges\n", rep.NodeCount, rep.EdgeCount)
	fmt.Printf("  • Entry / Privileged: %d entry points -> %d privileged targets\n", rep.EntryPointCount, rep.PrivilegedTargetCount)
	fmt.Printf("  • Paths Found:        %d (shortest: %d hops)\n", rep.PathsFound, rep.ShortestHopCount)
	fmt.Printf("  • Evidence Digest:    %s\n", rep.ReportSHA256)

	if len(rep.TopChokePoints) > 0 {
		fmt.Println("\n  Top Remediation Choke Points (Minimum-Cut Priority):")
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "  PATHS CUT\tCOVERAGE\tEDGE\tREMEDIATION")
		for _, cp := range rep.TopChokePoints {
			rem := cp.Remediation
			if len(rem) > 64 {
				rem = rem[:61] + "..."
			}
			fmt.Fprintf(w, "  %d\t%.0f%%\t%s -[%s]-> %s\t%s\n",
				cp.PathsEliminated, cp.PathCoverageRatio*100, cp.From, cp.Relation, cp.To, rem)
		}
		_ = w.Flush()
	}

	if len(rep.Paths) > 0 {
		fmt.Println("\n  Shortest Escalation Paths:")
		for i, p := range rep.Paths {
			if i >= 10 {
				fmt.Printf("    ... and %d more path(s) (use --json for full list)\n", len(rep.Paths)-10)
				break
			}
			fmt.Printf("    [%s] (%d hops) %s\n", strings.ToUpper(p.Severity), p.HopCount, strings.Join(p.NodeSequence, " -> "))
		}
	}
	fmt.Println("──────────────────────────────────────────────────────────────")
	return nil
}
