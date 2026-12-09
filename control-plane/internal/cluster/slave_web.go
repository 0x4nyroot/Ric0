package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/webprobe"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"github.com/rric00/control-plane/pkg/protocol"
)

const (
	// PluginIDDiscoverEndpoints routes passive web/OpenAPI endpoint discovery to a remote Slave Control Plane.
	PluginIDDiscoverEndpoints = "mcp-discover-endpoints"
	// PluginIDWorkflowRun routes stateful multi-step HTTP/TLS validation workflows to a remote Slave Control Plane.
	PluginIDWorkflowRun = "mcp-workflow-run"
	// PluginIDAutonomousScan routes a sharded autonomous web/API scan to a remote Slave Control Plane.
	PluginIDAutonomousScan = "mcp-autonomous-scan"

	// CapabilitySlaveHTTPRelay advertises Slave-side HTTP/TLS discovery and workflow execution capability.
	CapabilitySlaveHTTPRelay = "slave-http-relay"

	// ParamDiscoveryOptionsJSON carries JSON-encoded webprobe.DiscoveryOptions over Master<->Slave mTLS gRPC.
	ParamDiscoveryOptionsJSON = "__rico_discovery_options_json"
	// ParamWorkflowOptionsJSON carries JSON-encoded webprobe.WorkflowOptions over Master<->Slave mTLS gRPC.
	ParamWorkflowOptionsJSON = "__rico_workflow_options_json"
	// ParamAutonomousScanOptionsJSON carries JSON-encoded webprobe.AutonomousScanOptions over Master<->Slave mTLS gRPC.
	ParamAutonomousScanOptionsJSON = "__rico_autonomous_scan_options_json"
	// ParamCampaignItemParamsJSON carries per-plugin parameter override maps aligned with RemoteCampaignRequest.PluginIds.
	ParamCampaignItemParamsJSON = "__rico_campaign_item_params_json"

	maxDiscoveryOptionsJSONBytes      = 64 * 1024
	maxWorkflowOptionsJSONBytes       = 256 * 1024
	maxAutonomousScanOptionsJSONBytes = 512 * 1024
)

// IsSlaveLocalTaskPlugin reports whether pluginID executes directly inside the regional Slave
// Control Plane (rather than requiring an attached Pure C Runner).
func IsSlaveLocalTaskPlugin(pluginID string) bool {
	switch strings.TrimSpace(pluginID) {
	case PluginIDDiscoverEndpoints, PluginIDWorkflowRun, PluginIDAutonomousScan:
		return true
	default:
		return false
	}
}

// computeSlaveWebTargetBinding computes the canonical SHA-256 hex digest binding a Master Ed25519
// scope token to the exact authorized host and port for Slave-side HTTP discovery/workflows.
func computeSlaveWebTargetBinding(normHost string, port int) string {
	canonical := strings.ToLower(strings.TrimSpace(normHost)) + ":" + strconv.Itoa(port)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// resolveEffectiveSlaveWebPort enforces identical fail-closed port resolution on Master and Slave
// and rejects conflicting port specifications between serialized options JSON and top-level params.
func resolveEffectiveSlaveWebPort(jsonPort int, useTLS bool, params map[string]string) (int, error) {
	paramPort := 0
	if params != nil {
		if pStr := strings.TrimSpace(params["target_port"]); pStr != "" {
			p, convErr := strconv.Atoi(pStr)
			if convErr != nil || p < 1 || p > 65535 {
				return 0, fmt.Errorf("SCOPE_VIOLATION: invalid target_port %q", pStr)
			}
			paramPort = p
		}
		if strings.EqualFold(strings.TrimSpace(params["use_tls"]), "true") {
			useTLS = true
		}
	}
	if jsonPort < 0 || jsonPort > 65535 {
		return 0, fmt.Errorf("SCOPE_VIOLATION: target_port %d out of range [1..65535]", jsonPort)
	}
	if jsonPort > 0 && paramPort > 0 && jsonPort != paramPort {
		return 0, fmt.Errorf("SCOPE_VIOLATION: target_port mismatch between options JSON (%d) and request parameter (%d)", jsonPort, paramPort)
	}

	effectivePort := jsonPort
	if effectivePort == 0 {
		effectivePort = paramPort
	}
	if effectivePort == 0 {
		if useTLS {
			effectivePort = 443
		} else {
			effectivePort = 80
		}
	}
	if effectivePort < 1 || effectivePort > 65535 {
		return 0, fmt.Errorf("SCOPE_VIOLATION: target_port %d out of range [1..65535]", effectivePort)
	}
	if effectivePort == 5432 {
		return 0, fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	return effectivePort, nil
}

// validateSlaveWebTaskTarget verifies fail-closed consistency between RemoteTaskRequest.TargetHost
// and any serialized webprobe options JSON before Master evaluates scope or signs a scope token.
func validateSlaveWebTaskTarget(pluginID, targetHost string, params map[string]string) (normHost string, effectivePort int, scopeTargetStr string, targetIPForDB string, err error) {
	rawHost := strings.TrimSpace(targetHost)
	if rawHost == "" {
		return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: %s requires non-empty target_host", pluginID)
	}
	normHost, err = webprobe.ValidateAndNormalizeTargetHost(rawHost)
	if err != nil {
		return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: %w", err)
	}

	jsonPort := 0
	useTLS := false

	switch strings.TrimSpace(pluginID) {
	case PluginIDDiscoverEndpoints:
		if raw := strings.TrimSpace(params[ParamDiscoveryOptionsJSON]); raw != "" {
			if len(raw) > maxDiscoveryOptionsJSONBytes {
				return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: %s exceeds maximum size (%d bytes)", ParamDiscoveryOptionsJSON, maxDiscoveryOptionsJSONBytes)
			}
			var opts webprobe.DiscoveryOptions
			if uErr := json.Unmarshal([]byte(raw), &opts); uErr != nil {
				return "", 0, "", "", fmt.Errorf("invalid %s payload: %w", ParamDiscoveryOptionsJSON, uErr)
			}
			if optRaw := strings.TrimSpace(opts.TargetHost); optRaw != "" {
				optNorm, hErr := webprobe.ValidateAndNormalizeTargetHost(optRaw)
				if hErr != nil {
					return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: discovery options %w", hErr)
				}
				if !strings.EqualFold(optNorm, normHost) {
					return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: discovery options target_host %q does not match authorized target_host %q", optNorm, normHost)
				}
			}
			jsonPort = opts.TargetPort
			useTLS = opts.UseTLS
		}
	case PluginIDWorkflowRun:
		if raw := strings.TrimSpace(params[ParamWorkflowOptionsJSON]); raw != "" {
			if len(raw) > maxWorkflowOptionsJSONBytes {
				return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: %s exceeds maximum size (%d bytes)", ParamWorkflowOptionsJSON, maxWorkflowOptionsJSONBytes)
			}
			var opts webprobe.WorkflowOptions
			if uErr := json.Unmarshal([]byte(raw), &opts); uErr != nil {
				return "", 0, "", "", fmt.Errorf("invalid %s payload: %w", ParamWorkflowOptionsJSON, uErr)
			}
			if optRaw := strings.TrimSpace(opts.TargetHost); optRaw != "" {
				optNorm, hErr := webprobe.ValidateAndNormalizeTargetHost(optRaw)
				if hErr != nil {
					return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: workflow options %w", hErr)
				}
				if !strings.EqualFold(optNorm, normHost) {
					return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: workflow options target_host %q does not match authorized target_host %q", optNorm, normHost)
				}
			}
			jsonPort = opts.TargetPort
			useTLS = opts.UseTLS
		}
	case PluginIDAutonomousScan:
		if raw := strings.TrimSpace(params[ParamAutonomousScanOptionsJSON]); raw != "" {
			if len(raw) > maxAutonomousScanOptionsJSONBytes {
				return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: %s exceeds maximum size (%d bytes)", ParamAutonomousScanOptionsJSON, maxAutonomousScanOptionsJSONBytes)
			}
			var opts webprobe.AutonomousScanOptions
			if uErr := json.Unmarshal([]byte(raw), &opts); uErr != nil {
				return "", 0, "", "", fmt.Errorf("invalid %s payload: %w", ParamAutonomousScanOptionsJSON, uErr)
			}
			if optRaw := strings.TrimSpace(opts.TargetHost); optRaw != "" {
				optNorm, hErr := webprobe.ValidateAndNormalizeTargetHost(optRaw)
				if hErr != nil {
					return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: autonomous scan options %w", hErr)
				}
				if !strings.EqualFold(optNorm, normHost) {
					return "", 0, "", "", fmt.Errorf("SCOPE_VIOLATION: autonomous scan target_host %q does not match authorized target_host %q", optNorm, normHost)
				}
			}
			jsonPort = opts.TargetPort
			useTLS = opts.UseTLS
		}
	}

	effectivePort, err = resolveEffectiveSlaveWebPort(jsonPort, useTLS, params)
	if err != nil {
		return "", 0, "", "", err
	}

	scopeHost := normHost
	if strings.EqualFold(scopeHost, "localhost") {
		scopeHost = "127.0.0.1"
	}
	if ip := net.ParseIP(scopeHost); ip != nil {
		targetIPForDB = ip.String()
	}
	scopeTargetStr = net.JoinHostPort(scopeHost, strconv.Itoa(effectivePort))
	return normHost, effectivePort, scopeTargetStr, targetIPForDB, nil
}

func (s *SlaveNode) verifyMasterScopeTokenForOrder(order *ricov3.ExecuteTaskOrder, normHost string, effectivePort int) error {
	s.mu.RLock()
	pub := append([]byte(nil), s.masterScopePub...)
	s.mu.RUnlock()

	if len(pub) != ed25519.PublicKeySize {
		return errors.New("SCOPE_VIOLATION: slave missing Master Ed25519 scope verification key")
	}
	if len(order.GetSignedScopeToken()) == 0 {
		return errors.New("SCOPE_VIOLATION: ExecuteTaskOrder missing Master signed scope token")
	}

	var signed scope.SignedScopeToken
	if err := json.Unmarshal(order.GetSignedScopeToken(), &signed); err != nil {
		return fmt.Errorf("SCOPE_VIOLATION: malformed signed scope token JSON: %w", err)
	}
	verifier, err := scope.NewTokenVerifier(ed25519.PublicKey(pub))
	if err != nil {
		return fmt.Errorf("SCOPE_VIOLATION: invalid Master scope public key: %w", err)
	}
	payload, err := verifier.VerifyToken(signed.RawJSON, signed.Signature)
	if err != nil {
		return err
	}
	if payload.TaskID != order.GetTaskId() {
		return fmt.Errorf("SCOPE_VIOLATION: token task_id %q does not match order task_id %q", payload.TaskID, order.GetTaskId())
	}
	if payload.ScopeID != order.GetScopeId() {
		return fmt.Errorf("SCOPE_VIOLATION: token scope_id %q does not match order scope_id %q", payload.ScopeID, order.GetScopeId())
	}
	if payload.PluginID != order.GetPluginId() {
		return fmt.Errorf("SCOPE_VIOLATION: token plugin_id %q does not match order plugin_id %q", payload.PluginID, order.GetPluginId())
	}
	if reqRunnerIP := strings.TrimSpace(order.GetRunnerTargetIp()); reqRunnerIP != "" {
		tokIP := net.ParseIP(payload.TargetIP)
		ordIP := net.ParseIP(reqRunnerIP)
		if tokIP == nil || ordIP == nil || !tokIP.Equal(ordIP) {
			return fmt.Errorf("SCOPE_VIOLATION: token target_ip %q does not match order runner_target_ip %q", payload.TargetIP, reqRunnerIP)
		}
	}
	if hostIP := net.ParseIP(strings.TrimSpace(normHost)); hostIP != nil {
		tokIP := net.ParseIP(payload.TargetIP)
		if tokIP == nil || !tokIP.Equal(hostIP) {
			return fmt.Errorf("SCOPE_VIOLATION: token target_ip %q does not match authorized target IP %q", payload.TargetIP, normHost)
		}
	}
	expectedBinding := computeSlaveWebTargetBinding(normHost, effectivePort)
	if payload.BundleSHA256 == "" || !strings.EqualFold(payload.BundleSHA256, expectedBinding) {
		return fmt.Errorf("SCOPE_VIOLATION: token target host:port binding mismatch for %s:%d", normHost, effectivePort)
	}
	return nil
}

func decodeDiscoveryOptionsForOrder(order *ricov3.ExecuteTaskOrder) (webprobe.DiscoveryOptions, error) {
	params := order.GetParameters()
	var opts webprobe.DiscoveryOptions
	if raw := strings.TrimSpace(params[ParamDiscoveryOptionsJSON]); raw != "" {
		if len(raw) > maxDiscoveryOptionsJSONBytes {
			return opts, fmt.Errorf("SCOPE_VIOLATION: discovery options JSON exceeds %d bytes", maxDiscoveryOptionsJSONBytes)
		}
		if err := json.Unmarshal([]byte(raw), &opts); err != nil {
			return opts, fmt.Errorf("malformed discovery options JSON: %w", err)
		}
	} else {
		opts.TargetHost = strings.TrimSpace(order.GetTargetHost())
		opts.UseTLS = strings.EqualFold(strings.TrimSpace(params["use_tls"]), "true")
		opts.OpenAPIPath = strings.TrimSpace(params["openapi_path"])
		opts.AuthToken = strings.TrimSpace(params["auth_token"])
		opts.AuthHeader = strings.TrimSpace(params["auth_header"])
		opts.Cookie = strings.TrimSpace(params["cookie"])
		if m, err := strconv.Atoi(strings.TrimSpace(params["max_endpoints"])); err == nil && m > 0 {
			opts.MaxEndpoints = m
		}
		if t, err := strconv.Atoi(strings.TrimSpace(params["timeout_seconds"])); err == nil && t > 0 {
			opts.TimeoutSec = t
		}
	}

	rawAuthHost := strings.TrimSpace(order.GetTargetHost())
	if rawAuthHost == "" {
		return opts, errors.New("SCOPE_VIOLATION: order missing target_host")
	}
	authorizedHost, err := webprobe.ValidateAndNormalizeTargetHost(rawAuthHost)
	if err != nil {
		return opts, fmt.Errorf("SCOPE_VIOLATION: %w", err)
	}
	if optRaw := strings.TrimSpace(opts.TargetHost); optRaw != "" {
		optNorm, hErr := webprobe.ValidateAndNormalizeTargetHost(optRaw)
		if hErr != nil {
			return opts, fmt.Errorf("SCOPE_VIOLATION: discovery %w", hErr)
		}
		if !strings.EqualFold(optNorm, authorizedHost) {
			return opts, fmt.Errorf("SCOPE_VIOLATION: discovery target_host %q mismatches authorized host %q", optNorm, authorizedHost)
		}
	}
	opts.TargetHost = authorizedHost

	effectivePort, pErr := resolveEffectiveSlaveWebPort(opts.TargetPort, opts.UseTLS, params)
	if pErr != nil {
		return opts, pErr
	}
	opts.TargetPort = effectivePort
	if !opts.UseTLS && (effectivePort == 443 || effectivePort == 8443) && strings.TrimSpace(params[ParamDiscoveryOptionsJSON]) == "" && strings.TrimSpace(params["use_tls"]) == "" {
		opts.UseTLS = true
	}
	if err := webprobe.ValidateDiscoveryOptions(&opts); err != nil {
		return opts, err
	}
	return opts, nil
}

func decodeWorkflowOptionsForOrder(order *ricov3.ExecuteTaskOrder) (webprobe.WorkflowOptions, error) {
	params := order.GetParameters()
	raw := strings.TrimSpace(params[ParamWorkflowOptionsJSON])
	if raw == "" {
		return webprobe.WorkflowOptions{}, errors.New("missing serialized workflow options payload")
	}
	if len(raw) > maxWorkflowOptionsJSONBytes {
		return webprobe.WorkflowOptions{}, fmt.Errorf("SCOPE_VIOLATION: workflow options JSON exceeds %d bytes", maxWorkflowOptionsJSONBytes)
	}
	var opts webprobe.WorkflowOptions
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, fmt.Errorf("malformed workflow options JSON: %w", err)
	}

	rawAuthHost := strings.TrimSpace(order.GetTargetHost())
	if rawAuthHost == "" {
		return opts, errors.New("SCOPE_VIOLATION: order missing target_host")
	}
	authorizedHost, err := webprobe.ValidateAndNormalizeTargetHost(rawAuthHost)
	if err != nil {
		return opts, fmt.Errorf("SCOPE_VIOLATION: %w", err)
	}
	if optRaw := strings.TrimSpace(opts.TargetHost); optRaw != "" {
		optNorm, hErr := webprobe.ValidateAndNormalizeTargetHost(optRaw)
		if hErr != nil {
			return opts, fmt.Errorf("SCOPE_VIOLATION: workflow %w", hErr)
		}
		if !strings.EqualFold(optNorm, authorizedHost) {
			return opts, fmt.Errorf("SCOPE_VIOLATION: workflow target_host %q mismatches authorized host %q", optNorm, authorizedHost)
		}
	}
	opts.TargetHost = authorizedHost

	effectivePort, pErr := resolveEffectiveSlaveWebPort(opts.TargetPort, opts.UseTLS, params)
	if pErr != nil {
		return opts, pErr
	}
	opts.TargetPort = effectivePort
	if err := webprobe.ValidateWorkflowOptions(&opts); err != nil {
		return opts, err
	}
	return opts, nil
}

func decodeAutonomousScanOptionsForOrder(order *ricov3.ExecuteTaskOrder) (webprobe.AutonomousScanOptions, error) {
	params := order.GetParameters()
	raw := strings.TrimSpace(params[ParamAutonomousScanOptionsJSON])
	if raw == "" {
		return webprobe.AutonomousScanOptions{}, errors.New("missing serialized autonomous scan options payload")
	}
	if len(raw) > maxAutonomousScanOptionsJSONBytes {
		return webprobe.AutonomousScanOptions{}, fmt.Errorf("SCOPE_VIOLATION: autonomous scan options JSON exceeds %d bytes", maxAutonomousScanOptionsJSONBytes)
	}
	var opts webprobe.AutonomousScanOptions
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, fmt.Errorf("malformed autonomous scan options JSON: %w", err)
	}

	rawAuthHost := strings.TrimSpace(order.GetTargetHost())
	if rawAuthHost == "" {
		return opts, errors.New("SCOPE_VIOLATION: order missing target_host")
	}
	authorizedHost, err := webprobe.ValidateAndNormalizeTargetHost(rawAuthHost)
	if err != nil {
		return opts, fmt.Errorf("SCOPE_VIOLATION: %w", err)
	}
	if optRaw := strings.TrimSpace(opts.TargetHost); optRaw != "" {
		optNorm, hErr := webprobe.ValidateAndNormalizeTargetHost(optRaw)
		if hErr != nil {
			return opts, fmt.Errorf("SCOPE_VIOLATION: autonomous scan %w", hErr)
		}
		if !strings.EqualFold(optNorm, authorizedHost) {
			return opts, fmt.Errorf("SCOPE_VIOLATION: autonomous scan target_host %q mismatches authorized host %q", optNorm, authorizedHost)
		}
	}
	opts.TargetHost = authorizedHost

	effectivePort, pErr := resolveEffectiveSlaveWebPort(opts.TargetPort, opts.UseTLS, params)
	if pErr != nil {
		return opts, pErr
	}
	opts.TargetPort = effectivePort
	return opts, nil
}

func (s *SlaveNode) executeSlaveWebTask(ctx context.Context, sendEnv func(*ricov3.SlaveEnvelope) error, order *ricov3.ExecuteTaskOrder) {
	start := time.Now()
	taskID := order.GetTaskId()
	result := &ricov3.TaskEvidenceResult{
		TaskId:          taskID,
		SlaveId:         s.cfg.SlaveID,
		RunnerSessionId: CapabilitySlaveHTTPRelay,
		RunnerIp:        order.GetRunnerTargetIp(),
	}
	defer func() {
		result.DurationMs = time.Since(start).Milliseconds()
		_ = sendEnv(&ricov3.SlaveEnvelope{
			Body: &ricov3.SlaveEnvelope_TaskResult{TaskResult: result},
		})
	}()

	if s.isTaskRevoked(taskID) {
		result.ErrorMessage = "SCOPE_VIOLATION: task already revoked prior to execution"
		return
	}

	var (
		discOpts      webprobe.DiscoveryOptions
		wfOpts        webprobe.WorkflowOptions
		autoOpts      webprobe.AutonomousScanOptions
		normHost      string
		effectivePort int
	)
	pluginID := strings.TrimSpace(order.GetPluginId())
	switch pluginID {
	case PluginIDDiscoverEndpoints:
		var err error
		discOpts, err = decodeDiscoveryOptionsForOrder(order)
		if err != nil {
			result.ErrorMessage = err.Error()
			return
		}
		normHost = discOpts.TargetHost
		effectivePort = discOpts.TargetPort
	case PluginIDWorkflowRun:
		var err error
		wfOpts, err = decodeWorkflowOptionsForOrder(order)
		if err != nil {
			result.ErrorMessage = err.Error()
			return
		}
		normHost = wfOpts.TargetHost
		effectivePort = wfOpts.TargetPort
	case PluginIDAutonomousScan:
		var err error
		autoOpts, err = decodeAutonomousScanOptionsForOrder(order)
		if err != nil {
			result.ErrorMessage = err.Error()
			return
		}
		normHost = autoOpts.TargetHost
		effectivePort = autoOpts.TargetPort
	default:
		result.ErrorMessage = fmt.Sprintf("unsupported slave-local plugin %q", order.GetPluginId())
		return
	}

	if err := s.verifyMasterScopeTokenForOrder(order, normHost, effectivePort); err != nil {
		result.ErrorMessage = err.Error()
		return
	}

	timeout := time.Duration(order.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	taskCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Register cancel handle atomically with revocation check so emergency RevokeTaskOrder aborts in-flight HTTP tasks immediately.
	s.mu.Lock()
	if _, revoked := s.revokedTasks[taskID]; revoked {
		s.mu.Unlock()
		result.ErrorMessage = "SCOPE_VIOLATION: task already revoked prior to execution"
		return
	}
	s.slaveTaskCancels[taskID] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.slaveTaskCancels, taskID)
		s.mu.Unlock()
	}()

	s.activeTasks.Add(1)
	s.triggerTopologyNotify()
	defer func() {
		s.activeTasks.Add(-1)
		s.triggerTopologyNotify()
	}()

	_ = sendEnv(&ricov3.SlaveEnvelope{
		Body: &ricov3.SlaveEnvelope_TaskStatus{
			TaskStatus: &ricov3.TaskStatusUpdate{
				TaskId:          taskID,
				SlaveId:         s.cfg.SlaveID,
				RunnerSessionId: CapabilitySlaveHTTPRelay,
				State:           "RUNNING",
				TimestampUnix:   time.Now().Unix(),
			},
		},
	})

	var payloadObj map[string]any
	var execOK bool

	switch pluginID {
	case PluginIDDiscoverEndpoints:
		if s.cfg.HTTPDialContext != nil {
			discOpts.DialContext = s.cfg.HTTPDialContext
		}
		summary, _, dErr := webprobe.DiscoverTargetEndpoints(taskCtx, discOpts)
		if dErr != nil {
			if s.isTaskRevoked(taskID) {
				result.ErrorMessage = "SCOPE_VIOLATION: task revoked during execution"
				return
			}
			result.ErrorMessage = fmt.Sprintf("slave %s discovery failed: %v", s.cfg.SlaveID, dErr)
			return
		}
		if s.isTaskRevoked(taskID) {
			result.ErrorMessage = "SCOPE_VIOLATION: task revoked during execution"
			return
		}
		summary["slave_id"] = s.cfg.SlaveID
		summary["zone"] = s.cfg.Zone
		payloadObj = summary
		execOK = true

	case PluginIDWorkflowRun:
		if s.cfg.HTTPDialContext != nil {
			wfOpts.DialContext = s.cfg.HTTPDialContext
		}
		wfRes, wfErr := webprobe.ExecuteWorkflow(taskCtx, wfOpts)
		if wfErr != nil {
			if s.isTaskRevoked(taskID) {
				result.ErrorMessage = "SCOPE_VIOLATION: task revoked during execution"
				return
			}
			result.ErrorMessage = fmt.Sprintf("slave %s workflow failed: %v", s.cfg.SlaveID, wfErr)
			return
		}
		if s.isTaskRevoked(taskID) {
			result.ErrorMessage = "SCOPE_VIOLATION: task revoked during execution"
			return
		}
		wfRes["slave_id"] = s.cfg.SlaveID
		wfRes["zone"] = s.cfg.Zone
		payloadObj = wfRes
		statusStr, _ := wfRes["status"].(string)
		execOK = strings.EqualFold(statusStr, "SUCCESS")

	case PluginIDAutonomousScan:
		if s.cfg.HTTPDialContext != nil {
			autoOpts.DialContext = s.cfg.HTTPDialContext
		}
		autoRep, aErr := webprobe.ExecuteAutonomousScan(taskCtx, autoOpts)
		if aErr != nil {
			if s.isTaskRevoked(taskID) {
				result.ErrorMessage = "SCOPE_VIOLATION: task revoked during execution"
				return
			}
			result.ErrorMessage = fmt.Sprintf("slave %s autonomous scan failed: %v", s.cfg.SlaveID, aErr)
			return
		}
		if s.isTaskRevoked(taskID) {
			result.ErrorMessage = "SCOPE_VIOLATION: task revoked during execution"
			return
		}
		rawRep, mErr := json.Marshal(autoRep)
		if mErr != nil {
			result.ErrorMessage = fmt.Sprintf("marshal autonomous scan report: %v", mErr)
			return
		}
		var obj map[string]any
		_ = json.Unmarshal(rawRep, &obj)
		obj["slave_id"] = s.cfg.SlaveID
		obj["zone"] = s.cfg.Zone
		payloadObj = obj
		execOK = true
	}

	evBytes, err := json.Marshal(payloadObj)
	if err != nil {
		result.ErrorMessage = fmt.Sprintf("failed encoding slave web task evidence JSON: %v", err)
		return
	}

	sum := sha256.Sum256(evBytes)
	shaHex := hex.EncodeToString(sum[:])

	var attPub, attSig []byte
	if len(s.wirePriv) == ed25519.PrivateKeySize {
		if sig, sErr := protocol.SignEvidenceAttestation(s.wirePriv, taskID, 0, shaHex); sErr == nil {
			attPub = append([]byte(nil), s.wirePubKey...)
			attSig = sig
		}
	}

	result.Success = execOK
	result.CleanupSuccessful = true
	result.ResidualZero = true
	result.EvidenceJson = evBytes
	result.Sha256Checksum = shaHex
	result.AttestationPublicKey = attPub
	result.AttestationSignature = attSig
	if !execOK {
		if verdict, ok := payloadObj["verdict"].(string); ok && verdict != "" {
			result.ErrorMessage = verdict
		}
	}
}

// SlaveHTTPDialer is an optional net.Dialer-compatible function type for custom Slave egress routing.
type SlaveHTTPDialer = func(ctx context.Context, network, addr string) (net.Conn, error)
