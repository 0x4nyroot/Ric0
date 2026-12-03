package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/mcp"
	"github.com/spf13/cobra"
)

var (
	mcpStdio          bool
	mcpVerbose        bool
	mcpTransport      string
	mcpHTTPAddr       string
	mcpBearerToken    string
	mcpAuthFile       string
	mcpMasterGRPC     string
	mcpMTLSCA         string
	mcpMTLSCert       string
	mcpMTLSKey        string
	mcpMTLSServerName string
)

var mcpCmd = &cobra.Command{
	Use:   "mcp [serve|info]",
	Short: "Native Go Model Context Protocol (MCP) server for external LLM integration",
	Long: fmt.Sprintf(`Native Go Model Context Protocol (MCP) Server (Protocol Version 2024-11-05).
Exposes the complete suite of Ric0 commands, MITRE ATT&CK C probe catalogs, fail-closed
scope enforcement, ephemeral runner lifecycle, and WORM evidence ledger inspection directly
to external AI models (Antigravity, Gemini CLI, Claude Code, Cursor, Windsurf).

Subcommands:
  serve   Start the MCP server (default if omitted; aliases: run, start)
  info    Print all exposed MCP tools (%d), resources (%d), and prompts (%d) (alias: capabilities)

Supports both local stdio transport and concurrent Streamable HTTP/SSE for Agentic Swarms
routing into a Master/Slave Control Plane over mTLS gRPC.`,
		len(mcp.BuiltinTools()), len(mcp.BuiltinResources()), len(mcp.BuiltinPrompts())),
	Example: `  # Inspect all available MCP tools, resources, and prompts
  rico mcp info

  # Start MCP server over stdio (for Claude Code, Gemini CLI, Antigravity, Cursor)
  rico mcp serve

  # Start Streamable HTTP/SSE server for multi-agent swarms
  rico mcp serve --transport http --http-addr 127.0.0.1:8090 --mcp-token "$RICO_MCP_TOKEN"

  # Route MCP tool calls into a Master Control Plane over mTLS gRPC
  rico mcp serve \
    --master-grpc 127.0.0.1:9443 \
    --mtls-ca .rric00/pki/ca.crt \
    --mtls-cert .rric00/pki/mcp.crt \
    --mtls-key .rric00/pki/mcp.key`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMCPServer(cmd, cmd.Context(), args)
	},
}

func init() {
	mcpCmd.Flags().BoolVar(&mcpStdio, "stdio", true, "Run MCP server in standard input/output transport mode")
	mcpCmd.Flags().BoolVarP(&mcpVerbose, "verbose", "v", false, "Enable verbose MCP debug logging to stderr")
	mcpCmd.Flags().StringVar(&mcpTransport, "transport", "stdio", "MCP transport mode: stdio, http, or both")
	mcpCmd.Flags().StringVar(&mcpHTTPAddr, "http-addr", "127.0.0.1:8090", "Listen address for Streamable HTTP/SSE transport")
	mcpCmd.Flags().StringVar(&mcpBearerToken, "mcp-token", "", "Optional Bearer token for HTTP/SSE transport (or RICO_MCP_TOKEN)")
	mcpCmd.Flags().StringVar(&mcpAuthFile, "mcp-auth-file", "", "Path to multi-tenant MCP RBAC JSON policy file (or RICO_MCP_AUTH_FILE)")
	mcpCmd.Flags().StringVar(&mcpMasterGRPC, "master-grpc", "", "Master Control Plane gRPC mTLS address (e.g. 127.0.0.1:9443)")
	mcpCmd.Flags().StringVar(&mcpMTLSCA, "mtls-ca", "", "Path to cluster CA certificate PEM (or RICO_MTLS_CA)")
	mcpCmd.Flags().StringVar(&mcpMTLSCert, "mtls-cert", "", "Path to MCP client certificate PEM (or RICO_MTLS_CERT)")
	mcpCmd.Flags().StringVar(&mcpMTLSKey, "mtls-key", "", "Path to MCP client private key PEM (or RICO_MTLS_KEY)")
	mcpCmd.Flags().StringVar(&mcpMTLSServerName, "mtls-server-name", "", "Expected Master gRPC TLS server name (or RICO_MTLS_SERVER_NAME)")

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

	masterAddr := mcpMasterGRPC
	if masterAddr == "" {
		masterAddr = os.Getenv("RICO_MASTER_GRPC_ADDR")
	}
	bearer := mcpBearerToken
	if bearer == "" {
		bearer = os.Getenv("RICO_MCP_TOKEN")
	}
	authFile := mcpAuthFile
	if authFile == "" {
		authFile = os.Getenv("RICO_MCP_AUTH_FILE")
	}
	if authFile != "" {
		if _, err := mcp.LoadAuthPolicyFromFile(authFile); err != nil {
			return fmt.Errorf("invalid --mcp-auth-file %q: %w", authFile, err)
		}
	}
	tlsCfg := cluster.ResolveTLSConfig(mcpMTLSCA, mcpMTLSCert, mcpMTLSKey, mcpMTLSServerName)

	server := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot:    root,
		Logger:         logger,
		MasterGRPCAddr: masterAddr,
		ClusterTLS:     tlsCfg,
	})
	defer server.Close()

	sigCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	mode := mcpTransport
	if mode == "stdio" && !mcpStdio {
		mode = "http"
	}

	return server.ServeTransport(sigCtx, mode, mcpHTTPAddr, mcp.HTTPTransportOptions{
		BearerToken: bearer,
		AuthFile:    authFile,
		Logger:      logger,
	}, os.Stdin, os.Stdout)
}

func printMCPInfo() error {
	fmt.Println()
	fmt.Println("───────────────────────────────────────────────────────────────────")
	fmt.Println(" 🛡️  RIC0 NATIVE GO MODEL CONTEXT PROTOCOL (MCP) SERVER")
	fmt.Println("───────────────────────────────────────────────────────────────────")
	fmt.Println("  • Protocol Version:   2024-11-05")
	fmt.Println("  • Transport:          stdio JSON-RPC 2.0 & Streamable HTTP/SSE")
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
