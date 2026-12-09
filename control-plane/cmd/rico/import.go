package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	importFilePath   string
	importFormat     string
	importHostFilter string
	importOutPath    string
	importMaxEPs     int
	importNoCRUD     bool
)

var importCmd = &cobra.Command{
	Use:   "import",
	Short: "Import HAR 1.2 or Postman v2.1 traffic into a redacted security validation inventory",
	Long: `Parse browser/Burp/mitmproxy HAR 1.2 archives or Postman Collection v2.1 JSON files offline
to extract deduplicated API routes, passive tech/WAF fingerprints, redacted auth hints,
replayable workflow steps, and stateful CRUD isolation plans with zero raw secret retention.`,
	Example: `  rico import --file traffic.har --host api.staging.internal
  rico import --file collection.postman_collection.json --out inventory.json
  rico import --file capture.har --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleImportCommand(args)
	},
}

func init() {
	importCmd.Flags().StringVarP(&importFilePath, "file", "f", "", "Path to HAR 1.2 (.har), Postman v2.1 (.json), or Burp XML (.xml) file (required)")
	importCmd.Flags().StringVar(&importFormat, "format", "auto", "Input format: auto, har, postman, or burp")
	importCmd.Flags().StringVar(&importHostFilter, "host", "", "Optional hostname filter to exclude third-party traffic")
	importCmd.Flags().StringVar(&importOutPath, "out", "", "Optional output path to save structured JSON inventory")
	importCmd.Flags().IntVar(&importMaxEPs, "max-endpoints", 200, "Maximum deduplicated endpoints to extract (max 500)")
	importCmd.Flags().BoolVar(&importNoCRUD, "no-crud", false, "Skip automatic stateful CRUD isolation plan synthesis")

	rootCmd.AddCommand(importCmd)
}

func handleImportCommand(args []string) error {
	filePath := strings.TrimSpace(importFilePath)
	if filePath == "" && len(args) > 0 {
		filePath = strings.TrimSpace(args[0])
	}
	if filePath == "" {
		return fmt.Errorf("input file is required (use --file <path> or 'rico import <path>')")
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed reading %q: %w", filePath, err)
	}

	includeCRUD := !importNoCRUD
	res, err := webprobe.ImportTraffic(raw, webprobe.TrafficImportOptions{
		Format:           importFormat,
		HostFilter:       importHostFilter,
		MaxEndpoints:     importMaxEPs,
		IncludeCRUDPlans: &includeCRUD,
	})
	if err != nil {
		return fmt.Errorf("traffic import failed: %w", err)
	}

	encoded, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal import inventory: %w", err)
	}

	if importOutPath != "" {
		if err := os.WriteFile(importOutPath, encoded, 0600); err != nil {
			return fmt.Errorf("failed writing inventory to %q: %w", importOutPath, err)
		}
		if !jsonOut {
			fmt.Printf("Saved redacted validation inventory to %s (%d bytes)\n", importOutPath, len(encoded))
		}
	}

	if jsonOut {
		fmt.Println(string(encoded))
		return nil
	}

	fmt.Println()
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  TRAFFIC IMPORT INVENTORY (%s)\n", res.Format)
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  • Source SHA-256:     %s\n", res.ImportSHA256[:16]+"...")
	fmt.Printf("  • Entries Parsed:     %d (filtered: %d)\n", res.EntriesParsed, res.EntriesFiltered)
	if len(res.ObservedHosts) > 0 {
		fmt.Printf("  • Observed Hosts:     %s\n", strings.Join(res.ObservedHosts, ", "))
	}
	fmt.Printf("  • Endpoints:          %d\n", len(res.Endpoints))
	fmt.Printf("  • Workflow Steps:     %d (secrets redacted)\n", len(res.WorkflowSteps))
	fmt.Printf("  • CRUD Plans:         %d\n", len(res.CRUDPlans))
	fmt.Printf("  • Recommended Probes: %d\n", len(res.RecommendedProbes))

	if len(res.Fingerprints) > 0 {
		fmt.Println("\n  Passive Stack & WAF Fingerprints:")
		for _, fp := range res.Fingerprints {
			fmt.Printf("    - [%s] %s (%s, %s)\n", strings.ToUpper(fp.Category), fp.Name, fp.Confidence, fp.Evidence)
		}
	}

	if len(res.Endpoints) > 0 {
		fmt.Println()
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "  METHODS\tCATEGORY\tPATH\tFIELDS")
		for _, ep := range res.Endpoints {
			fields := append([]string{}, ep.QueryParams...)
			fields = append(fields, ep.BodyFields...)
			fieldStr := strings.Join(fields, ",")
			if len(fieldStr) > 36 {
				fieldStr = fieldStr[:33] + "..."
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", strings.Join(ep.Methods, ","), ep.Category, ep.Path, fieldStr)
		}
		_ = w.Flush()
	}
	fmt.Println("──────────────────────────────────────────────────────────────")
	return nil
}
