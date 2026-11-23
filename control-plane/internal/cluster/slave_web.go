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
	"github.com/rric00/control-plane/pkg/protocol"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
)

const (
	// PluginIDDiscoverEndpoints routes passive web/OpenAPI endpoint discovery to a remote Slave Control Plane.
	PluginIDDiscoverEndpoints = "mcp-discover-endpoints"
	// PluginIDWorkflowRun routes stateful multi-step HTTP/TLS validation workflows to a remote Slave Control Plane.
	PluginIDWorkflowRun = "mcp-workflow-run"

	// ParamDiscoveryOptionsJSON carries JSON-encoded webprobe.DiscoveryOptions over Master<->Slave mTLS gRPC.
	ParamDiscoveryOptionsJSON = "__rico_discovery_options_json"
	// ParamWorkflowOptionsJSON carries JSON-encoded webprobe.WorkflowOptions over Master<->Slave mTLS gRPC.
	ParamWorkflowOptionsJSON = "__rico_workflow_options_json"
)

// IsSlaveLocalTaskPlugin reports whether pluginID executes directly inside the regional Slave
// Control Plane (rather than requiring an attached Pure C Runner).
func IsSlaveLocalTaskPlugin(pluginID string) bool {
	switch strings.TrimSpace(pluginID) {
	case PluginIDDiscoverEndpoints, PluginIDWorkflowRun:
		return true
	default:
		return false
	}
}

// validateSlaveWebTaskTarget verifies fail-closed consistency between RemoteTaskRequest.TargetHost
// and any serialized webprobe options JSON before Master evaluates scope or signs a scope token.
func validateSlaveWebTaskTarget(pluginID, targetHost string, params map[string]string) (scopeTargetStr string, targetIPForDB string, err error) {
	host := strings.TrimSpace(targetHost)
	if host == "" {
		return "", "", fmt.Errorf("SCOPE_VIOLATION: %s requires non-empty target_host", pluginID)
	}
	if webprobe.HasHTTPControlOrSpace(host) {
		return "", "", fmt.Errorf("SCOPE_VIOLATION: target_host contains invalid control or whitespace characters")
	}

	effectivePort := 0
	useTLS := false

	switch strings.TrimSpace(pluginID) {
	case PluginIDDiscoverEndpoints:
		if raw := strings.TrimSpace(params[ParamDiscoveryOptionsJSON]); raw != "" {
			var opts webprobe.DiscoveryOptions
			if uErr := json.Unmarshal([]byte(raw), &opts); uErr != nil {
				return "", "", fmt.Errorf("invalid %s payload: %w", ParamDiscoveryOptionsJSON, uErr)
			}
			if optHost := strings.TrimSpace(opts.TargetHost); optHost != "" && !strings.EqualFold(optHost, host) {
				return "", "", fmt.Errorf("SCOPE_VIOLATION: discovery options target_host %q does not match authorized target_host %q", optHost, host)
			}
			effectivePort = opts.TargetPort
			useTLS = opts.UseTLS
		}
	case PluginIDWorkflowRun:
		if raw := strings.TrimSpace(params[ParamWorkflowOptionsJSON]); raw != "" {
			var opts webprobe.WorkflowOptions
			if uErr := json.Unmarshal([]byte(raw), &opts); uErr != nil {
				return "", "", fmt.Errorf("invalid %s payload: %w", ParamWorkflowOptionsJSON, uErr)
			}
			if optHost := strings.TrimSpace(opts.TargetHost); optHost != "" && !strings.EqualFold(optHost, host) {
				return "", "", fmt.Errorf("SCOPE_VIOLATION: workflow options target_host %q does not match authorized target_host %q", optHost, host)
			}
			effectivePort = opts.TargetPort
			useTLS = opts.UseTLS
		}
	}

	if effectivePort == 0 && params != nil {
		if pStr := strings.TrimSpace(params["target_port"]); pStr != "" {
			p, convErr := strconv.Atoi(pStr)
			if convErr != nil || p < 1 || p > 65535 {
				return "", "", fmt.Errorf("SCOPE_VIOLATION: invalid target_port %q", pStr)
			}
			effectivePort = p
		}
		if strings.EqualFold(strings.TrimSpace(params["use_tls"]), "true") {
			useTLS = true
		}
	}
	if effectivePort == 0 {
		if useTLS {
			effectivePort = 443
		} else {
			effectivePort = 80
		}
	}
	if effectivePort < 1 || effectivePort > 65535 {
		return "", "", fmt.Errorf("SCOPE_VIOLATION: target_port %d out of range [1..65535]", effectivePort)
	}
	if effectivePort == 5432 {
		return "", "", fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}

	normParams := make(map[string]string, len(params)+1)
	for k, v := range params {
		normParams[k] = v
	}
	normParams["target_port"] = strconv.Itoa(effectivePort)
	specStr, ipOnly := normalizeScopeTarget(host, normParams)
	return specStr, ipOnly, nil
}

func (s *SlaveNode) verifyMasterScopeTokenForOrder(order *ricov3.ExecuteTaskOrder) error {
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
	return nil
}

func decodeDiscoveryOptionsForOrder(order *ricov3.ExecuteTaskOrder) (webprobe.DiscoveryOptions, error) {
	params := order.GetParameters()
	var opts webprobe.DiscoveryOptions
	if raw := strings.TrimSpace(params[ParamDiscoveryOptionsJSON]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &opts); err != nil {
			return opts, fmt.Errorf("malformed discovery options JSON: %w", err)
		}
	} else {
		opts.TargetHost = strings.TrimSpace(order.GetTargetHost())
		if p, err := strconv.Atoi(strings.TrimSpace(params["target_port"])); err == nil && p > 0 {
			opts.TargetPort = p
		}
		opts.UseTLS = strings.EqualFold(strings.TrimSpace(params["use_tls"]), "true") || opts.TargetPort == 443 || opts.TargetPort == 8443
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

	authorizedHost := strings.TrimSpace(order.GetTargetHost())
	if authorizedHost == "" {
		return opts, errors.New("SCOPE_VIOLATION: order missing target_host")
	}
	if opts.TargetHost != "" && !strings.EqualFold(strings.TrimSpace(opts.TargetHost), authorizedHost) {
		return opts, fmt.Errorf("SCOPE_VIOLATION: discovery target_host %q mismatches authorized host %q", opts.TargetHost, authorizedHost)
	}
	opts.TargetHost = authorizedHost
	if opts.TargetPort == 5432 {
		return opts, errors.New("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md")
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
	var opts webprobe.WorkflowOptions
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, fmt.Errorf("malformed workflow options JSON: %w", err)
	}

	authorizedHost := strings.TrimSpace(order.GetTargetHost())
	if authorizedHost == "" {
		return opts, errors.New("SCOPE_VIOLATION: order missing target_host")
	}
	if opts.TargetHost != "" && !strings.EqualFold(strings.TrimSpace(opts.TargetHost), authorizedHost) {
		return opts, fmt.Errorf("SCOPE_VIOLATION: workflow target_host %q mismatches authorized host %q", opts.TargetHost, authorizedHost)
	}
	opts.TargetHost = authorizedHost
	if opts.TargetPort == 5432 {
		return opts, errors.New("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md")
	}
	if err := webprobe.ValidateWorkflowOptions(&opts); err != nil {
		return opts, err
	}
	return opts, nil
}

func (s *SlaveNode) executeSlaveWebTask(ctx context.Context, sendEnv func(*ricov3.SlaveEnvelope) error, order *ricov3.ExecuteTaskOrder) {
	start := time.Now()
	taskID := order.GetTaskId()
	result := &ricov3.TaskEvidenceResult{
		TaskId:          taskID,
		SlaveId:         s.cfg.SlaveID,
		RunnerSessionId: "slave-http-relay",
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
	if err := s.verifyMasterScopeTokenForOrder(order); err != nil {
		result.ErrorMessage = err.Error()
		return
	}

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
				RunnerSessionId: "slave-http-relay",
				State:           "RUNNING",
				TimestampUnix:   time.Now().Unix(),
			},
		},
	})

	timeout := time.Duration(order.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	taskCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var payloadObj map[string]any
	var execOK bool

	switch strings.TrimSpace(order.GetPluginId()) {
	case PluginIDDiscoverEndpoints:
		opts, err := decodeDiscoveryOptionsForOrder(order)
		if err != nil {
			result.ErrorMessage = err.Error()
			return
		}
		if s.cfg.HTTPDialContext != nil {
			opts.DialContext = s.cfg.HTTPDialContext
		}
		summary, _, dErr := webprobe.DiscoverTargetEndpoints(taskCtx, opts)
		if dErr != nil {
			result.ErrorMessage = fmt.Sprintf("slave %s discovery failed: %v", s.cfg.SlaveID, dErr)
			return
		}
		summary["slave_id"] = s.cfg.SlaveID
		summary["zone"] = s.cfg.Zone
		payloadObj = summary
		execOK = true

	case PluginIDWorkflowRun:
		opts, err := decodeWorkflowOptionsForOrder(order)
		if err != nil {
			result.ErrorMessage = err.Error()
			return
		}
		if s.cfg.HTTPDialContext != nil {
			opts.DialContext = s.cfg.HTTPDialContext
		}
		wfRes, wfErr := webprobe.ExecuteWorkflow(taskCtx, opts)
		if wfErr != nil {
			result.ErrorMessage = fmt.Sprintf("slave %s workflow failed: %v", s.cfg.SlaveID, wfErr)
			return
		}
		wfRes["slave_id"] = s.cfg.SlaveID
		wfRes["zone"] = s.cfg.Zone
		payloadObj = wfRes
		statusStr, _ := wfRes["status"].(string)
		execOK = strings.EqualFold(statusStr, "SUCCESS")

	default:
		result.ErrorMessage = fmt.Sprintf("unsupported slave-local plugin %q", order.GetPluginId())
		return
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
