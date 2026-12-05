package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/scope"
)

func locateRunnerBinary(projectRoot string) (string, error) {
	candidates := []string{
		filepath.Join(projectRoot, "bin", "rico-runner"),
		filepath.Join(projectRoot, "runner", "bin", "rico-runner"),
	}
	var bestPath string
	var bestModTime int64 = -1
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		mt := info.ModTime().UnixNano()
		if bestPath == "" || mt > bestModTime {
			bestPath = p
			bestModTime = mt
		}
	}
	if bestPath != "" {
		return bestPath, nil
	}
	if lookedUp, err := exec.LookPath("rico-runner"); err == nil {
		return lookedUp, nil
	}
	return "", errors.New("Ephemeral C runner binary not found. Build with 'make -C runner all' or install the ric0 package")
}

type labContainerTarget struct {
	ContainerName string
	UserSpec      string
	IsWindowsWine bool
}

func labContainerDefByName(name string) *labContainerTarget {
	switch strings.TrimPrefix(strings.TrimSpace(name), "/") {
	case "rico_lab_target_linux_standard":
		return &labContainerTarget{ContainerName: "rico_lab_target_linux_standard"}
	case "rico_lab_target_linux_hardened":
		return &labContainerTarget{ContainerName: "rico_lab_target_linux_hardened", UserSpec: "65534:65534"}
	case "rico_lab_target_windows_wine":
		return &labContainerTarget{ContainerName: "rico_lab_target_windows_wine", IsWindowsWine: true}
	case "rico_lab_control_plane":
		return &labContainerTarget{ContainerName: "rico_lab_control_plane"}
	default:
		return nil
	}
}

func resolveLabTargetContainer(targetHost string, cleanPluginID string, persistArgs map[string]any) *labContainerTarget {
	if rawFlag := strings.ToLower(strings.TrimSpace(os.Getenv("RICO_MCP_DOCKER_LAB"))); rawFlag == "false" || rawFlag == "0" || rawFlag == "off" || rawFlag == "disabled" {
		return nil
	}

	host := strings.ToLower(strings.TrimSpace(targetHost))
	if host == "" || host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "0.0.0.0" {
		return nil
	}
	lowerID := strings.ToLower(cleanPluginID)
	if strings.HasPrefix(lowerID, "appsec_") || strings.Contains(lowerID, "plugin-appsec-") ||
		strings.HasPrefix(lowerID, "weblogic_") || strings.Contains(lowerID, "plugin-weblogic-") ||
		strings.HasPrefix(lowerID, "client_") || strings.Contains(lowerID, "plugin-client-") ||
		strings.HasPrefix(lowerID, "ad_") || strings.Contains(lowerID, "plugin-ad-") ||
		strings.HasPrefix(lowerID, "net_") || strings.Contains(lowerID, "plugin-net-") ||
		strings.HasPrefix(lowerID, "cloud_") || strings.Contains(lowerID, "plugin-cloud-") ||
		strings.HasPrefix(lowerID, "k8s_") || strings.Contains(lowerID, "plugin-k8s-") ||
		strings.HasPrefix(lowerID, "cicd_") || strings.Contains(lowerID, "plugin-cicd-") ||
		strings.HasPrefix(lowerID, "proto_") || strings.Contains(lowerID, "plugin-proto-") {
		return nil
	}
	if persistArgs != nil {
		if _, ok, _ := parsePortArg(persistArgs["target_port"]); ok {
			return nil
		}
	}

	if _, err := exec.LookPath("docker"); err != nil {
		return nil
	}

	if customMap := parseLabTargetMapEnv(os.Getenv("RICO_MCP_DOCKER_LAB_MAP")); len(customMap) > 0 {
		target := customMap[host]
		if target == nil || target.ContainerName == "" {
			return nil
		}
		chkCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(chkCtx, "docker", "inspect", "-f", "{{.State.Running}}", target.ContainerName).Output()
		if err != nil || strings.TrimSpace(string(out)) != "true" {
			return nil
		}
		return target
	}

	if target := labContainerDefByName(host); target != nil {
		chkCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(chkCtx, "docker", "inspect", "-f", "{{.State.Running}}", target.ContainerName).Output()
		if err != nil || strings.TrimSpace(string(out)) != "true" {
			return nil
		}
		return target
	}

	if net.ParseIP(host) == nil {
		return nil
	}

	// Dynamically resolve live Docker container IPs on the lab bridge network so
	// container restarts/rebuilds that reassign 172.38.0.x still route accurately.
	chkCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, _ := exec.CommandContext(
		chkCtx,
		"docker", "inspect", "-f",
		"{{.Name}}|{{.State.Running}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
		"rico_lab_target_linux_standard",
		"rico_lab_target_linux_hardened",
		"rico_lab_target_windows_wine",
		"rico_lab_control_plane",
	).Output()
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) != 3 || strings.TrimSpace(parts[1]) != "true" {
			continue
		}
		for _, ip := range strings.Fields(parts[2]) {
			if strings.EqualFold(ip, host) {
				return labContainerDefByName(parts[0])
			}
		}
	}
	return nil
}

// parseLabTargetMapEnv parses entries formatted as "host=container[:user[:wine]],...".
func parseLabTargetMapEnv(raw string) map[string]*labContainerTarget {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	out := make(map[string]*labContainerTarget)
	for _, entry := range strings.Split(trimmed, ",") {
		host, spec, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(host))
		parts := strings.Split(strings.TrimSpace(spec), ":")
		if h == "" || len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
			continue
		}
		t := &labContainerTarget{ContainerName: strings.TrimSpace(parts[0])}
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			p1 := strings.TrimSpace(parts[1])
			if strings.EqualFold(p1, "wine") {
				t.IsWindowsWine = true
			} else if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
				t.UserSpec = p1 + ":" + strings.TrimSpace(parts[2])
			} else {
				t.UserSpec = p1
			}
		}
		if len(parts) >= 4 && strings.EqualFold(strings.TrimSpace(parts[3]), "wine") {
			t.IsWindowsWine = true
		}
		out[h] = t
	}
	return out
}

func extractJSONPayload(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	start := strings.Index(trimmed, "{")
	end := strings.LastIndex(trimmed, "}")
	if start >= 0 && end > start {
		return []byte(trimmed[start : end+1])
	}
	return raw
}

func runNativeProbe(ctx context.Context, s *Server, cleanPluginID, targetHost, paramsJSON string, timeoutSec int, persistArgs map[string]any) (map[string]any, error) {
	execArgs := []string{"--probe", cleanPluginID}
	if paramsJSON != "" {
		execArgs = append(execArgs, "--params", paramsJSON)
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if timeoutSec > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		defer cancel()
	}

	var cmd *exec.Cmd
	executionLocation := "local_host"
	if containerTarget := resolveLabTargetContainer(targetHost, cleanPluginID, persistArgs); containerTarget != nil {
		dockerArgs := []string{"exec"}
		if containerTarget.UserSpec != "" {
			dockerArgs = append(dockerArgs, "-u", containerTarget.UserSpec)
		}
		if containerTarget.IsWindowsWine {
			dockerArgs = append(dockerArgs, "-e", "WINEDEBUG=-all", containerTarget.ContainerName, "wine", "/tmp/rico_runner.exe")
			executionLocation = fmt.Sprintf("container:%s:wine (%s)", containerTarget.ContainerName, targetHost)
		} else {
			dockerArgs = append(dockerArgs, containerTarget.ContainerName, "/usr/local/bin/rico-runner")
			executionLocation = fmt.Sprintf("container:%s (%s)", containerTarget.ContainerName, targetHost)
		}
		dockerArgs = append(dockerArgs, execArgs...)
		cmd = exec.CommandContext(runCtx, "docker", dockerArgs...)
	} else {
		runnerBin, err := locateRunnerBinary(s.projectRoot)
		if err != nil {
			return nil, err
		}
		cmd = exec.CommandContext(runCtx, runnerBin, execArgs...)
	}

	out, cmdErr := cmd.CombinedOutput()
	if cmdErr != nil && len(out) == 0 {
		return nil, fmt.Errorf("C runner process failed: %w", cmdErr)
	}

	var probeResult map[string]any
	if err := json.Unmarshal(extractJSONPayload(out), &probeResult); err != nil {
		return nil, fmt.Errorf("C runner probe execution failed: %s", string(out))
	}

	runID := uuid.New().String()
	probeResult["target_host"] = targetHost
	probeResult["execution_location"] = executionLocation
	probeResult["run_id"] = runID
	probeResult["execution_model"] = "In-Situ Bounded Memory Arena (Zero-Residue Verified)"
	if cmdErr != nil {
		probeResult["runner_exit_error"] = cmdErr.Error()
	}

	persistRunToDB(ctx, s, probeResult, targetHost, cleanPluginID, persistArgs)
	return probeResult, nil
}

func handleExecuteProbe(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("execute_probe: %v", modeErr)), nil
	}
	if p := PrincipalFromContext(ctx); p != nil {
		if _, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id")); wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
		if sid := strArg(args, "scope_id"); sid != "" {
			if _, sErr := p.ValidateScope(sid); sErr != nil {
				return errorResult(sErr.Error()), nil
			}
		}
	}

	pluginID, _ := args["plugin_id"].(string)
	cleanPluginID, err := validateProbeID(pluginID)
	if err != nil {
		return errorResult(fmt.Sprintf("execute_probe: %v", err)), nil
	}

	targetHost, _ := args["target_host"].(string)
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}

	tokenStr, _ := args["scope_token"].(string)
	var verifiedPayload *scope.ScopeTokenPayload
	if !useCluster || tokenStr != "" {
		verifiedPayload, err = verifyScopeAuthorizationPayload(ctx, s, targetHost, tokenStr)
		if err != nil {
			return errorResult(err.Error()), nil
		}
	}

	_, catEntry, foundInCatalog := lookupCatalogEntry(cleanPluginID)
	if foundInCatalog && catEntry.SafetyTier == "controlled_canary_rollback" {
		if verifiedPayload == nil || !verifiedPayload.AllowControlledMutation {
			return errorResult(fmt.Sprintf("SCOPE_VIOLATION_MUTATION_DENIED: plugin '%s' has safety_tier='controlled_canary_rollback' and requires a signed scope_token with allow_controlled_mutation=true", cleanPluginID)), nil
		}
	}

	paramsJSON, mergedParams, err := mergeProbeRuntimeParams(args, targetHost)
	if err != nil {
		return errorResult(fmt.Sprintf("execute_probe: %v", err)), nil
	}

	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 30)

	if foundInCatalog && catEntry.ExecutionLayer == "cp_dom_sidecar" {
		if mergedParams == nil {
			mergedParams = make(map[string]any)
		}
		mergedParams["probe_id"] = cleanPluginID
		domRes, dErr := callDOMSidecarAudit(ctx, s, targetHost, mergedParams, timeoutSec)
		if dErr != nil {
			return errorResult(dErr.Error()), nil
		}
		domRes["plugin_id"] = cleanPluginID
		return jsonResult(domRes), nil
	}

	if useCluster {
		probeResult, cErr := s.executeProbeViaCluster(ctx, cleanPluginID, targetHost, args, mergedParams, timeoutSec)
		if cErr != nil {
			return errorResult(cErr.Error()), nil
		}
		return jsonResult(probeResult), nil
	}

	probeResult, err := runNativeProbe(ctx, s, cleanPluginID, targetHost, paramsJSON, timeoutSec, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}

	return jsonResult(probeResult), nil
}
