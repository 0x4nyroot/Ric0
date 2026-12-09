package main

import (
	"fmt"

	"github.com/rric00/control-plane/internal/mcp"
	"github.com/spf13/cobra"
)

const (
	banner = `
  ____  _       ___  
 |  _ \(_) ___ / _ \ 
 | |_) | |/ __| | | |
 |  _ <| | (__| |_| |
 |_| \_\_|\___|\___/ 
 ──────────────────────────────────────────────────────────
 Ric0 — Evidence-Driven Security Validation Platform
 Unified Operator CLI
 ──────────────────────────────────────────────────────────`
)

const (
	groupValidation = "validation"
	groupSecurity   = "security"
	groupCluster    = "cluster"
	groupAI         = "ai"
)

var (
	cfgFile string
	verbose bool
	quiet   bool
	jsonOut bool

	rootCmd = &cobra.Command{
		Use:   "rico",
		Short: "Ric0 — Evidence-Driven Security Validation Platform CLI",
		Long: fmt.Sprintf(`%s

Unified command-line interface for deterministic, zero-residue security validation.

Choose your operating mode:
  1. Direct CLI         Run atomic probes, manage scopes, and inspect WORM evidence locally
  2. AI Agent (MCP)     Expose %d tools, %d resources, and %d prompts to Claude / Gemini / Cursor
  3. Standalone Server  Run the Control Plane API + Wire v3 runner listener on a single host
  4. Master / Slave     Orchestrate distributed multi-zone validation over mTLS gRPC`,
			banner, len(mcp.BuiltinTools()), len(mcp.BuiltinResources()), len(mcp.BuiltinPrompts())),
		Example: `  # 0. Check local readiness & print MCP config snippet
  rico doctor
  rico doctor --mcp-config

  # 1. Direct CLI validation
  rico plugin list --tactic discovery
  rico scope create --name "staging" --cidr "192.0.2.0/24" --window-hours 24
  rico test run --plugin <PLUGIN_ID> --target 192.0.2.10
  rico evidence list

  # 2. AI Agent / MCP integration (stdio or HTTP/SSE)
  rico mcp info
  rico mcp serve
  rico mcp serve --transport http --http-addr 127.0.0.1:8090

  # 3. Standalone Control Plane (zero-DB dev mode or PostgreSQL Port 5099)
  rico server start --dev
  rico db up && rico db migrate && rico server start

  # 4. Distributed Master / Slave cluster (mTLS gRPC)
  rico cluster pki init --out .rric00/pki
  rico server start --role master --grpc-addr :9443 --mtls-auto-gen-dir .rric00/pki
  rico slave start --master-addr 127.0.0.1:9443 --zone dmz-a --mtls-auto-gen-dir .rric00/pki`,
		SilenceUsage: true,
	}
)

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is .env / environment variables)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose diagnostic output")
	rootCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "suppress non-essential console banners and logs")
	rootCmd.PersistentFlags().BoolVar(&jsonOut, "json", false, "format output as structured JSON")

	rootCmd.AddGroup(
		&cobra.Group{ID: groupValidation, Title: "Core Validation & Probes:"},
		&cobra.Group{ID: groupSecurity, Title: "Scope, Forensics & Detection:"},
		&cobra.Group{ID: groupCluster, Title: "Control Plane & Master/Slave Cluster:"},
		&cobra.Group{ID: groupAI, Title: "AI Agent Integration (MCP):"},
	)

	testCmd.GroupID = groupValidation
	pluginCmd.GroupID = groupValidation
	recommendCmd.GroupID = groupValidation
	runnerCmd.GroupID = groupValidation
	campaignCmd.GroupID = groupValidation
	importCmd.GroupID = groupValidation
	retestCmd.GroupID = groupValidation
	graphCmd.GroupID = groupValidation
	templatesCmd.GroupID = groupValidation

	scopeCmd.GroupID = groupSecurity
	evidenceCmd.GroupID = groupSecurity
	detectionCmd.GroupID = groupSecurity
	dbCmd.GroupID = groupSecurity

	serverCmd.GroupID = groupCluster
	clusterCmd.GroupID = groupCluster
	slaveCmd.GroupID = groupCluster

	mcpCmd.GroupID = groupAI

	rootCmd.AddCommand(versionCmd)
}

// Execute runs the root CLI command.
func Execute() error {
	return rootCmd.Execute()
}
