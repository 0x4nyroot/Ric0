package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

const (
	banner = `
  ____       _      ___   ___  
 |  _ \ _ __(_) ___/ _ \ / _ \ 
 | |_) | '__| |/ __| | | | | | |
 |  _ <| |  | | (__| |_| | |_| |
 |_| \_\_|  |_|\___|\___/ \___/ 
 ──────────────────────────────────────────────────────────
 Rric00 (Rico) — Evidence-Driven Security Validation Platform
 Unified Operator CLI
 ──────────────────────────────────────────────────────────`
)

var (
	cfgFile string
	verbose bool
	quiet   bool
	jsonOut bool

	rootCmd = &cobra.Command{
		Use:   "rico",
		Short: "Rric00 (Rico) — Evidence-Driven Security Validation Platform CLI",
		Long: fmt.Sprintf("%s\n\nUnified command-line interface for orchestrating atomic security validation runs,\nmanaging ephemeral runners, executing MITRE ATT&CK plugins, and inspecting evidence ledgers.", banner),
		SilenceUsage: true,
	}
)

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is .env / environment variables)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose diagnostic output")
	rootCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "suppress non-essential console banners and logs")
	rootCmd.PersistentFlags().BoolVar(&jsonOut, "json", false, "format output as structured JSON")

	rootCmd.AddCommand(versionCmd)
}

// Execute runs the root CLI command.
func Execute() error {
	return rootCmd.Execute()
}
