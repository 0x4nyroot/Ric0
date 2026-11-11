package main

import (
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/spf13/cobra"
)

var pluginCmd = &cobra.Command{
	Use:                "plugin [subcommand]",
	Short:              "Manage and validate security validation plugins and catalog",
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPluginCommand(args)
	},
}

func init() {
	rootCmd.AddCommand(pluginCmd)
}

func runPluginCommand(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printPluginHelp()
		return nil
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "list":
		return handlePluginList(subArgs)
	case "validate":
		return handlePluginValidate(subArgs)
	default:
		return fmt.Errorf("unknown plugin subcommand '%s'. Run 'rico plugin help' for usage", subcmd)
	}
}

func printPluginHelp() {
	fmt.Println(`Usage:
  rico plugin <subcommand> [flags]

Subcommands:
  list                 Scan and list registered plugins in the catalog
  validate <path>      Validate a plugin.yaml manifest against strict JSON schema and rules`)
}

func handlePluginList(args []string) error {
	root := findProjectRoot()
	pluginsDir := filepath.Join(root, "plugins")

	reg := pluginengine.NewPluginRegistry()
	loader := pluginengine.NewFilesystemLoader(pluginsDir)

	count, err := loader.Load(reg)
	if err != nil {
		fmt.Printf("[WARN] Warnings encountered while scanning '%s': %v\n", pluginsDir, err)
	}

	plugins := reg.List()
	if len(plugins) == 0 {
		fmt.Println("[INFO] No plugins found in catalog.")
		return nil
	}

	summaryOnly := false
	for _, arg := range args {
		if arg == "--summary" || arg == "-s" {
			summaryOnly = true
		}
	}

	phase14ACount := 0
	phase14BCount := 0
	phase16Count := 0
	phase17Count := 0
	appsecCount := 0
	baselineCount := 0

	for _, p := range plugins {
		tech := p.Manifest.MitreAttack.TechniqueID
		if p.Manifest.MitreAttack.SubtechniqueID != nil && *p.Manifest.MitreAttack.SubtechniqueID != "" {
			tech = *p.Manifest.MitreAttack.SubtechniqueID
		}
		if manifest.IsAppSecProbe(p.Manifest.Metadata.ID) {
			appsecCount++
		} else if manifest.IsPhase17Plugin(p.Manifest.Metadata.ID) {
			phase17Count++
		} else if manifest.IsPhase16Technique(tech) {
			phase16Count++
		} else if manifest.IsPhase14BTechnique(tech) {
			phase14BCount++
		} else if manifest.IsPhase14ATechnique(tech) {
			phase14ACount++
		} else {
			baselineCount++
		}
	}

	if summaryOnly {
		fmt.Printf("[INFO] Unified Plugin Catalog: %d total plugins (Baseline: %d, Phase 14A: %d, Phase 14B: %d, Phase 16: %d, Phase 17: %d, AppSec100: %d)\n",
			count, baselineCount, phase14ACount, phase14BCount, phase16Count, phase17Count, appsecCount)
		return nil
	}

	fmt.Printf("[INFO] Loaded %d security validation plugin(s) from '%s':\n\n", count, pluginsDir)

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "PLUGIN ID\tMITRE TECHNIQUE\tTACTIC\tPRIVILEGES\tIMPACT\tNAME")
	fmt.Fprintln(w, "---------\t---------------\t------\t----------\t------\t----")

	for _, p := range plugins {
		m := p.Manifest
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			m.Metadata.ID,
			m.MitreAttack.TechniqueID,
			m.MitreAttack.Tactic,
			m.Requirements.PrivilegesRequired,
			m.SafetyContract.ImpactLevel,
			m.Metadata.Name,
		)
	}
	_ = w.Flush()
	fmt.Println()
	fmt.Printf("[SUMMARY] Unified Catalog: %d total plugins (Baseline: %d, Phase 14A: %d, Phase 14B: %d, Phase 16: %d, Phase 17: %d, AppSec100: %d) strictly verified.\n",
		count, baselineCount, phase14ACount, phase14BCount, phase16Count, phase17Count, appsecCount)
	return nil
}

// UnifiedCatalogStats summarizes plugin catalog counts across phases.
type UnifiedCatalogStats struct {
	Total    int
	Baseline int
	Phase14A int
	Phase14B int
	Phase16  int
	Phase17  int
	AppSec   int
}

// GetUnifiedCatalogStats scans the plugins directory and computes phase statistics.
func GetUnifiedCatalogStats(pluginsDir string) (UnifiedCatalogStats, error) {
	reg := pluginengine.NewPluginRegistry()
	loader := pluginengine.NewFilesystemLoader(pluginsDir)

	count, err := loader.Load(reg)
	if err != nil && count == 0 {
		return UnifiedCatalogStats{}, err
	}

	stats := UnifiedCatalogStats{Total: count}
	for _, p := range reg.List() {
		tech := p.Manifest.MitreAttack.TechniqueID
		if p.Manifest.MitreAttack.SubtechniqueID != nil && *p.Manifest.MitreAttack.SubtechniqueID != "" {
			tech = *p.Manifest.MitreAttack.SubtechniqueID
		}
		if manifest.IsAppSecProbe(p.Manifest.Metadata.ID) {
			stats.AppSec++
		} else if manifest.IsPhase17Plugin(p.Manifest.Metadata.ID) {
			stats.Phase17++
		} else if manifest.IsPhase16Technique(tech) {
			stats.Phase16++
		} else if manifest.IsPhase14BTechnique(tech) {
			stats.Phase14B++
		} else if manifest.IsPhase14ATechnique(tech) {
			stats.Phase14A++
		} else {
			stats.Baseline++
		}
	}
	return stats, nil
}

func handlePluginValidate(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: rico plugin validate [--manifest] <path/to/plugin.yaml>")
	}

	path := args[0]
	if (path == "--manifest" || path == "-m") && len(args) > 1 {
		path = args[1]
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read file '%s': %w", path, err)
	}

	m, err := manifest.ValidateYAML(data)
	if err != nil {
		fmt.Printf("[FAIL] Plugin manifest validation failed for '%s':\n  -> %v\n", path, err)
		return err
	}

	fmt.Printf("[PASS] Manifest '%s' is strictly valid!\n", path)
	fmt.Printf("       ID:           %s\n", m.Metadata.ID)
	fmt.Printf("       Name:         %s (v%s)\n", m.Metadata.Name, m.Metadata.Version)
	fmt.Printf("       MITRE:        %s (%s)\n", m.MitreAttack.TechniqueID, m.MitreAttack.Tactic)
	fmt.Printf("       Cleanup:      %t (mandatory zero-residue check)\n", m.Cleanup.Mandatory)
	fmt.Printf("       Impact Level: %s\n", m.SafetyContract.ImpactLevel)
	return nil
}
