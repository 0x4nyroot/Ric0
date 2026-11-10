package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rric00/control-plane/internal/mcp"
	"github.com/spf13/cobra"
)

var (
	mcpStdio   bool
	mcpVerbose bool
)

var mcpCmd = &cobra.Command{
	Use:   "mcp [subcommand]",
	Short: "Native Go Model Context Protocol (MCP) server for external LLM integration",
	Long: `Native Go Model Context Protocol (MCP) Server (Protocol Version 2024-11-05).
Exposes the complete suite of Rric00 commands, MITRE ATT&CK C probe catalogs, fail-closed
scope enforcement, ephemeral runner lifecycle, and WORM evidence ledger inspection directly
to external AI models (Antigravity, Gemini CLI, Claude Code, Cursor, Windsurf).

The external LLM acts as the autonomous intelligence and recommendation layer, eliminating
internal RL agent dependencies while ensuring strict GEMINI.md compliance (Port 5099,
fail-closed scope, zero residue).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMCPServer(cmd, cmd.Context(), args)
	},
}

func init() {
	mcpCmd.Flags().BoolVar(&mcpStdio, "stdio", true, "Run MCP server in standard input/output transport mode")
	mcpCmd.Flags().BoolVarP(&mcpVerbose, "verbose", "v", false, "Enable verbose MCP debug logging to stderr")

	rootCmd.AddCommand(mcpCmd)
}

func runMCPServer(cmd *cobra.Command, ctx context.Context, args []string) error {
	if len(args) > 0 {
		sub := args[0]
		switch sub {
		case "serve", "run", "start":
			// Proceed to serve
		case "help":
			if cmd != nil {
				return cmd.Help()
			}
			return nil
		case "info", "capabilities":
			return printMCPInfo()
		default:
			return fmt.Errorf("unknown mcp subcommand '%s'. Run 'rico mcp --help' for usage", sub)
		}
	}

	root := findProjectRoot()

	logger := log.New(os.Stderr, "[RICO-MCP] ", log.LstdFlags)

	server := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot: root,
		Logger:      logger,
	})

	sigCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if mcpStdio {
		return server.ServeStdio(sigCtx, os.Stdin, os.Stdout)
	}

	return fmt.Errorf("transport mode not supported: only stdio is currently enabled")
}

func printMCPInfo() error {
	fmt.Println()
	fmt.Println("───────────────────────────────────────────────────────────────────")
	fmt.Println(" 🛡️  RRIC00 NATIVE GO MODEL CONTEXT PROTOCOL (MCP) SERVER")
	fmt.Println("───────────────────────────────────────────────────────────────────")
	fmt.Println("  • Protocol Version:   2024-11-05")
	fmt.Println("  • Transport:          Standard I/O (stdio) JSON-RPC 2.0")
	fmt.Println("  • Target Models:      Claude Code, Gemini CLI, Antigravity, Cursor")
	fmt.Println("  • Intelligence Model: External LLM Recommender & Orchestrator")
	fmt.Println("  • Architecture:       Pure Native Go Control Plane & Pure C Probes")
	fmt.Println("  • Mandatory Port:     PostgreSQL 5099 (Strict GEMINI.md Compliance)")
	fmt.Println("───────────────────────────────────────────────────────────────────")
	tools := mcp.BuiltinTools()
	fmt.Printf(" Available Tools (%d):\n", len(tools))
	for i, t := range tools {
		fmt.Printf("   %2d. %-28s %s\n", i+1, t.Tool.Name, t.Tool.Description)
	}
	fmt.Println()
	resources := mcp.BuiltinResources()
	fmt.Printf(" Available Resources (%d):\n", len(resources))
	for i, r := range resources {
		fmt.Printf("   %2d. %-32s %s\n", i+1, r.Resource.URI, r.Resource.Name)
	}
	fmt.Println()
	prompts := mcp.BuiltinPrompts()
	fmt.Printf(" Available Prompts (%d):\n", len(prompts))
	for i, p := range prompts {
		fmt.Printf("   %2d. %-28s %s\n", i+1, p.Prompt.Name, p.Prompt.Description)
	}
	fmt.Println("───────────────────────────────────────────────────────────────────")
	return nil
}
