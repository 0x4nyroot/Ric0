package mcp

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"gopkg.in/yaml.v3"
)

func handleRunnerStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runSelfTest, _ := args["run_self_test"].(bool)

	runnerBin := filepath.Join(s.projectRoot, "bin", "rico-runner")
	if _, err := os.Stat(runnerBin); err != nil {
		runnerBin = filepath.Join(s.projectRoot, "runner", "bin", "rico-runner")
	}

	binFound := false
	if _, err := os.Stat(runnerBin); err == nil {
		binFound = true
	} else if lookedUp, err := exec.LookPath("rico-runner"); err == nil {
		runnerBin = lookedUp
		binFound = true
	}

	// Check PID file
	pidFile := filepath.Join(s.projectRoot, ".rico-runner.pid")
	daemonRunning := false
	pid := 0
	if data, err := os.ReadFile(pidFile); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && p > 0 {
			pid = p
			daemonRunning = true
		}
	}

	selfTestResult := "NOT_RUN"
	if runSelfTest && binFound {
		cmd := exec.CommandContext(ctx, runnerBin, "--self-test")
		if err := cmd.Run(); err == nil {
			selfTestResult = "PASSED_ZERO_RESIDUE"
		} else {
			selfTestResult = fmt.Sprintf("FAILED: %v", err)
		}
	}

	return jsonResult(map[string]any{
		"runner_binary_found": binFound,
		"runner_binary_path":  runnerBin,
		"daemon_active":       daemonRunning,
		"daemon_pid":          pid,
		"self_test_status":    selfTestResult,
		"architecture":        "Ephemeral C Runner (Bounded Arena, Zero External Runtime)",
	}), nil
}

func handleDBStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	timeoutSec := 3
	if t, ok := args["timeout_seconds"].(float64); ok && t > 0 {
		timeoutSec = int(t)
	}

	ctxTimeout, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cfg, cfgErr := store.LoadConfigFromEnv()
	configuredPort := cfg.Port
	if configuredPort == 0 {
		if envPort, convErr := strconv.Atoi(os.Getenv("RICO_DB_PORT")); convErr == nil {
			configuredPort = envPort
		}
	}

	portCompliance := (cfgErr == nil && cfg.Port == store.DefaultDBPort)
	status := "CONNECTED"
	message := "PostgreSQL (Port 5099) connected and ACID storage ready"
	connected := true

	if cfgErr != nil {
		status = "POLICY_VIOLATION"
		connected = false
		message = fmt.Sprintf("Database configuration rejected (fail-closed Port 5099 rule): %v", cfgErr)
	} else {
		pool, _, poolErr := s.getDBPool(ctxTimeout)
		if poolErr != nil {
			status = "DISCONNECTED"
			connected = false
			message = fmt.Sprintf("PostgreSQL (Port %d) connection failed: %v", cfg.Port, poolErr)
		} else if pingErr := pool.Ping(ctxTimeout); pingErr != nil {
			status = "PING_FAILED"
			connected = false
			message = fmt.Sprintf("PostgreSQL (Port %d) ping failed: %v", cfg.Port, pingErr)
		}
	}

	return jsonResult(map[string]any{
		"connected":       connected,
		"status":          status,
		"configured_port": configuredPort,
		"port_compliance": portCompliance,
		"policy_rule":     "GEMINI.md strictly requires port 5099 (never 5432)",
		"database_name":   cfg.Database,
		"message":         message,
	}), nil
}

func handleSkillsList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	skillsYAMLPath := filepath.Join(s.projectRoot, "skills", "skills.yaml")
	data, err := os.ReadFile(skillsYAMLPath)
	if err != nil {
		return errorResult(fmt.Sprintf("failed reading skills.yaml: %v", err)), nil
	}

	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return errorResult(fmt.Sprintf("failed parsing skills.yaml: %v", err)), nil
	}

	filterName, _ := args["skill_name"].(string)
	if filterName != "" {
		if skillsList, ok := parsed["skills"].([]any); ok {
			var filtered []any
			for _, item := range skillsList {
				if m, ok := item.(map[string]any); ok {
					if name, ok := m["name"].(string); ok && strings.EqualFold(name, filterName) {
						filtered = append(filtered, m)
					}
				}
			}
			parsed["skills"] = filtered
		}
	}

	return jsonResult(parsed), nil
}

func handleServerStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	checkListener := true
	if cl, ok := args["check_listener"].(bool); ok {
		checkListener = cl
	}

	serverPort := 8443
	listenerActive := false
	if checkListener {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", serverPort), 500*time.Millisecond)
		if err == nil {
			listenerActive = true
			_ = conn.Close()
		}
	}

	var pubKeyHex string
	if s.tokenSigner != nil {
		pubKeyHex = hex.EncodeToString(s.tokenSigner.PublicKey())
	}

	return jsonResult(map[string]any{
		"server_role":               "Control Plane Wire Protocol v3 Engine",
		"wire_port":                 serverPort,
		"listener_active":           listenerActive,
		"master_cluster_configured": s.HasMasterCluster(),
		"protocol_version":          "v3",
		"encryption":                "X25519 + ChaCha20-Poly1305 (RFC 8439) with Ed25519 Mutually Authenticated Handshake",
		"master_public_key":         pubKeyHex,
		"postgres_port":             5099,
		"postgres_compliance":       "STRICT (Port 5099 mandatory per GEMINI.md)",
		"scope_policy":              "FAIL_CLOSED",
		"zero_residue_enforced":     true,
	}), nil
}

func handleClusterStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if !s.HasMasterCluster() {
		return errorResult("cluster_status: Master gRPC cluster is not configured (set --master-grpc with mTLS certificates)"), nil
	}
	zone := strArg(args, "zone")
	res, err := s.fetchClusterStatus(ctx, zone)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	return jsonResult(res), nil
}
