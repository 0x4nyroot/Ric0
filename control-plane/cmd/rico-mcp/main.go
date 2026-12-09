package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/mcp"
)

var (
	versionFlag        = flag.Bool("version", false, "Print rico-mcp version and exit")
	infoFlag           = flag.Bool("info", false, "Display MCP server capabilities and exit")
	rootDirFlag        = flag.String("root", "", "Path to project root directory")
	transportFlag      = flag.String("transport", "stdio", "MCP transport mode: stdio, http, or both")
	httpAddrFlag       = flag.String("http-addr", "127.0.0.1:8090", "Listen address for Streamable HTTP/SSE transport")
	mcpTokenFlag       = flag.String("mcp-token", "", "Optional Bearer token for HTTP/SSE transport (or RICO_MCP_TOKEN)")
	mcpAuthFileFlag    = flag.String("mcp-auth-file", "", "Path to multi-tenant MCP RBAC JSON policy file (or RICO_MCP_AUTH_FILE)")
	masterGRPCFlag     = flag.String("master-grpc", "", "Master Control Plane gRPC mTLS address (e.g. 127.0.0.1:9443)")
	mtlsCAFlag         = flag.String("mtls-ca", "", "Path to cluster CA certificate PEM (or RICO_MTLS_CA)")
	mtlsCertFlag       = flag.String("mtls-cert", "", "Path to MCP client certificate PEM (or RICO_MTLS_CERT)")
	mtlsKeyFlag        = flag.String("mtls-key", "", "Path to MCP client private key PEM (or RICO_MTLS_KEY)")
	mtlsServerNameFlag = flag.String("mtls-server-name", "", "Expected Master gRPC TLS server name (or RICO_MTLS_SERVER_NAME)")
)

func main() {
	flag.Parse()

	if *versionFlag {
		fmt.Printf("rico-mcp version 4.1.2 (MCP Protocol: %s)\n", mcp.ProtocolVersion)
		os.Exit(0)
	}

	root := *rootDirFlag
	if root == "" {
		root = findProjectRoot()
	}

	logger := log.New(os.Stderr, "[RICO-MCP] ", log.LstdFlags)

	masterAddr := *masterGRPCFlag
	if masterAddr == "" {
		masterAddr = os.Getenv("RICO_MASTER_GRPC_ADDR")
	}
	mcpToken := *mcpTokenFlag
	if mcpToken == "" {
		mcpToken = os.Getenv("RICO_MCP_TOKEN")
	}
	mcpAuthFile := *mcpAuthFileFlag
	if mcpAuthFile == "" {
		mcpAuthFile = os.Getenv("RICO_MCP_AUTH_FILE")
	}
	if mcpAuthFile != "" {
		if _, err := mcp.LoadAuthPolicyFromFile(mcpAuthFile); err != nil {
			logger.Fatalf("Invalid MCP RBAC auth file %q: %v\n", mcpAuthFile, err)
		}
	}
	tlsCfg := cluster.ResolveTLSConfig(*mtlsCAFlag, *mtlsCertFlag, *mtlsKeyFlag, *mtlsServerNameFlag)

	server := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot:    root,
		Logger:         logger,
		MasterGRPCAddr: masterAddr,
		ClusterTLS:     tlsCfg,
	})
	defer server.Close()

	if *infoFlag {
		fmt.Printf("Rric00 Native Go MCP Server (Protocol %s)\n", mcp.ProtocolVersion)
		fmt.Printf("Registered Tools: %d\n", len(mcp.BuiltinTools()))
		fmt.Printf("Registered Resources: %d\n", len(mcp.BuiltinResources()))
		fmt.Printf("Registered Prompts: %d\n", len(mcp.BuiltinPrompts()))
		fmt.Printf("Master Cluster Target: %s\n", masterAddr)
		os.Exit(0)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := server.ServeTransport(ctx, *transportFlag, *httpAddrFlag, mcp.HTTPTransportOptions{
		BearerToken: mcpToken,
		AuthFile:    mcpAuthFile,
		Logger:      logger,
	}, os.Stdin, os.Stdout); err != nil {
		logger.Fatalf("MCP Server terminated with error: %v\n", err)
	}
}

var systemDataDirs = []string{
	"/usr/share/ric0",
	"/usr/local/share/ric0",
}

func isProjectRootDir(dir string) bool {
	if info, err := os.Stat(filepath.Join(dir, "plugins")); err == nil && info.IsDir() {
		if _, err := os.Stat(filepath.Join(dir, "Makefile")); err == nil {
			return true
		}
		if pbInfo, err := os.Stat(filepath.Join(dir, "playbooks")); err == nil && pbInfo.IsDir() {
			return true
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "GEMINI.md")); err == nil {
		return true
	}
	return false
}

func findProjectRoot() string {
	if root := os.Getenv("RICO_ROOT"); root != "" {
		return root
	}

	if dir, err := os.Getwd(); err == nil {
		for {
			if isProjectRootDir(dir) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	for _, sysDir := range systemDataDirs {
		if info, err := os.Stat(filepath.Join(sysDir, "plugins")); err == nil && info.IsDir() {
			return sysDir
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		userDir := filepath.Join(home, ".local", "share", "ric0")
		if info, err := os.Stat(filepath.Join(userDir, "plugins")); err == nil && info.IsDir() {
			return userDir
		}
	}

	return "."
}
