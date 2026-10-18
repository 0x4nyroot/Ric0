package main

import (
	"fmt"
	"os"

	"github.com/rric00/control-plane/internal/cli"
	"github.com/spf13/cobra"
)

var (
	testPluginID   string
	testParamsJSON string
	testTimeout    int
	testPluginsDir string
	testSDKDir     string
)

var testCmd = &cobra.Command{
	Use:   "test",
	Short: "Execute and manage security validation plugin tests",
}

var testRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Execute an atomic MITRE ATT&CK validation plugin with automated cleanup and evidence collection",
	Example: `  rico test run --plugin t1082
  rico test run -p t1057 --json
  rico test run -p t1016 --params '{"inspect_interfaces":true}'`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if testPluginID == "" {
			if len(args) > 0 {
				testPluginID = args[0]
			} else {
				return fmt.Errorf("plugin identifier is required (use --plugin <id> or 'rico test run <id>')")
			}
		}

		res, err := cli.RunPlugin(cli.PluginRunnerConfig{
			PluginID:       testPluginID,
			PluginsRoot:    testPluginsDir,
			SDKPath:        testSDKDir,
			ParamsJSON:     testParamsJSON,
			TimeoutSeconds: testTimeout,
		})
		if err != nil {
			return fmt.Errorf("plugin run error: %w", err)
		}

		if jsonOut {
			fmt.Println(res.RawJSON)
			return nil
		}

		// Human-friendly operator report
		fmt.Println()
		fmt.Println("──────────────────────────────────────────────────────────────")
		fmt.Printf(" 🛡️  SECURITY VALIDATION RESULT: %s\n", res.PluginID)
		fmt.Println("──────────────────────────────────────────────────────────────")
		fmt.Printf("  • Name:            %s\n", res.PluginName)
		fmt.Printf("  • MITRE Technique: %s\n", res.TechniqueID)
		if res.Status == "SUCCESS" {
			fmt.Printf("  • Status:          \033[1;32m[%s]\033[0m\n", res.Status)
		} else {
			fmt.Printf("  • Status:          \033[1;31m[%s]\033[0m\n", res.Status)
		}
		fmt.Printf("  • Execution Time:  %.2f ms\n", res.DurationMS)

		// Zero Residue & Cleanup
		if res.CleanupSuccess && !res.SystemResidueDetected {
			fmt.Printf("  • System Residue:  \033[1;32mCLEAN (Zero-Residue Verified)\033[0m\n")
		} else {
			fmt.Printf("  • System Residue:  \033[1;31mWARNING: Residue or Cleanup Issue Detected\033[0m\n")
		}

		// Evidence Envelope
		fmt.Printf("\n 📦 Captured Evidence Envelope (%d artifact(s)):\n", len(res.Evidence))
		if len(res.Evidence) == 0 {
			fmt.Println("    (No cryptographic artifacts produced)")
		} else {
			for i, ev := range res.Evidence {
				fmt.Printf("    [%d] %-14s %s\n", i+1, fmt.Sprintf("<%s>", ev.ArtifactType), ev.Identifier)
				fmt.Printf("        SHA-256: %s\n", ev.SHA256)
			}
		}

		// Telemetry
		if res.Telemetry != nil {
			fmt.Printf("\n 📊 Host Telemetry & Resource Impact:\n")
			fmt.Printf("    • Context Switches: %d\n", res.Telemetry.TotalContextSwitches)
			fmt.Printf("    • RSS Delta:        %d bytes\n", res.Telemetry.RSSDeltaBytes)
		}
		fmt.Println("──────────────────────────────────────────────────────────────")
		fmt.Println()

		if res.Status != "SUCCESS" {
			os.Exit(1)
		}

		return nil
	},
}

func init() {
	testRunCmd.Flags().StringVarP(&testPluginID, "plugin", "p", "", "Target plugin identifier (e.g. t1082, t1057, t1016)")
	testRunCmd.Flags().StringVar(&testParamsJSON, "params", "{}", "Plugin input parameters as JSON string")
	testRunCmd.Flags().IntVar(&testTimeout, "timeout", 30, "Watchdog execution timeout in seconds")
	testRunCmd.Flags().StringVar(&testPluginsDir, "plugins-dir", "plugins", "Path to plugin catalog directory")
	testRunCmd.Flags().StringVar(&testSDKDir, "sdk-dir", "plugins/sdk/python", "Path to rico_validation_sdk directory")

	testCmd.AddCommand(testRunCmd)
	rootCmd.AddCommand(testCmd)
}
