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

	"github.com/rric00/control-plane/internal/mcp"
)

var (
	versionFlag = flag.Bool("version", false, "Print rico-mcp version and exit")
	infoFlag    = flag.Bool("info", false, "Display MCP server capabilities and exit")
	rootDirFlag = flag.String("root", "", "Path to project root directory")
)

func main() {
	flag.Parse()

	if *versionFlag {
		fmt.Printf("rico-mcp version 3.0.0 (MCP Protocol: %s)\n", mcp.ProtocolVersion)
		os.Exit(0)
	}

	root := *rootDirFlag
	if root == "" {
		root = findProjectRoot()
	}

	logger := log.New(os.Stderr, "[RICO-MCP] ", log.LstdFlags)

	server := mcp.NewServer(mcp.ServerOptions{
		ProjectRoot: root,
		Logger:      logger,
	})

	if *infoFlag {
		fmt.Printf("Rric00 Native Go MCP Server (Protocol %s)\n", mcp.ProtocolVersion)
		fmt.Printf("Registered Tools: %d\n", len(mcp.BuiltinTools()))
		fmt.Printf("Registered Resources: %d\n", len(mcp.BuiltinResources()))
		fmt.Printf("Registered Prompts: %d\n", len(mcp.BuiltinPrompts()))
		os.Exit(0)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := server.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
		logger.Fatalf("MCP Server terminated with error: %v\n", err)
	}
}

func findProjectRoot() string {
	if root := os.Getenv("RICO_ROOT"); root != "" {
		return root
	}

	dir, err := os.Getwd()
	if err != nil {
		return "."
	}

	for {
		if _, err := os.Stat(filepath.Join(dir, "GEMINI.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}

	return "."
}
