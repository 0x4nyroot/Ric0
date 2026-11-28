package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/webprobe"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

// HasMasterCluster reports whether this MCP server is configured to dispatch tasks
// over mTLS gRPC to a Master Control Plane cluster.
func (s *Server) HasMasterCluster() bool {
	s.clusterMu.Lock()
	defer s.clusterMu.Unlock()
	return s.clusterClient != nil || strings.TrimSpace(s.masterGRPCAddr) != ""
}

func (s *Server) getClusterClient() (ricov3.MasterClusterServiceClient, error) {
	s.clusterMu.Lock()
	defer s.clusterMu.Unlock()

	if s.clusterClient != nil {
		return s.clusterClient, nil
	}
	addr := strings.TrimSpace(s.masterGRPCAddr)
	if addr == "" {
		return nil, errors.New("master gRPC cluster address not configured (--master-grpc)")
	}

	creds, err := cluster.LoadClientTLSCredentials(s.clusterTLS)
	if err != nil {
		return nil, fmt.Errorf("failed loading Master gRPC mTLS client credentials (fail-closed): %w", err)
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("failed creating Master gRPC client for '%s': %w", addr, err)
	}
	s.clusterConn = conn
	s.clusterClient = ricov3.NewMasterClusterServiceClient(conn)
	return s.clusterClient, nil
}

func shouldRouteToCluster(s *Server, args map[string]any) (bool, error) {
	mode := strings.ToLower(strings.TrimSpace(strArg(args, "execution_mode")))
	zone := strings.TrimSpace(strArg(args, "zone"))
	slaveID := strings.TrimSpace(strArg(args, "slave_id"))
	runnerIP := strings.TrimSpace(strArg(args, "runner_target_ip"))
	hasRemoteSelector := zone != "" || slaveID != "" || runnerIP != ""

	switch mode {
	case "local":
		if hasRemoteSelector {
			return false, errors.New("cannot specify zone, slave_id, or runner_target_ip when execution_mode=local")
		}
		return false, nil
	case "remote":
		if !s.HasMasterCluster() {
			return false, errors.New("execution_mode=remote requested but Master gRPC cluster is not configured (fail-closed)")
		}
		return true, nil
	case "", "auto":
		if hasRemoteSelector {
			if !s.HasMasterCluster() {
				return false, errors.New("remote zone/slave_id/runner_target_ip routing requested but Master gRPC cluster is not configured (fail-closed)")
			}
			return true, nil
		}
		return s.HasMasterCluster(), nil
	default:
		return false, fmt.Errorf("invalid execution_mode %q (expected auto, local, or remote)", mode)
	}
}

func (s *Server) resolveClusterScopeID(ctx context.Context, args map[string]any, tokenStr string) (string, error) {
	p := PrincipalFromContext(ctx)
	workspaceID, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
	if wsErr != nil {
		return "", wsErr
	}

	if sid := strings.TrimSpace(strArg(args, "scope_id")); sid != "" {
		return p.ValidateScope(sid)
	}

	if sid := extractScopeIDFromToken(tokenStr); sid != "" {
		return p.ValidateScope(sid)
	}

	if p != nil && len(p.AllowedScopeIDs) > 0 {
		return p.ValidateScope("")
	}

	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		var dbScopeID string
		var qErr error
		if workspaceID != "" {
			qErr = pool.QueryRow(
				poolCtx,
				`SELECT id FROM scopes WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1`,
				workspaceID,
			).Scan(&dbScopeID)
		} else {
			qErr = pool.QueryRow(
				poolCtx,
				`SELECT id FROM scopes ORDER BY created_at DESC LIMIT 1`,
			).Scan(&dbScopeID)
		}
		if qErr == nil && dbScopeID != "" {
			return p.ValidateScope(dbScopeID)
		}
	}

	return "", errors.New("SCOPE_VIOLATION: remote cluster execution requires 'scope_id' (or a scope policy row in PostgreSQL 5099)")
}

func extractScopeIDFromToken(tokenStr string) string {
	tokenStr = strings.TrimSpace(tokenStr)
	if tokenStr == "" {
		return ""
	}
	var rawBytes []byte
	if strings.Contains(tokenStr, ".") {
		parts := strings.Split(tokenStr, ".")
		if len(parts) == 2 {
			rawBytes, _ = hex.DecodeString(parts[0])
		}
	} else if strings.HasPrefix(tokenStr, "{") {
		var tokMap map[string]any
		if json.Unmarshal([]byte(tokenStr), &tokMap) == nil {
			if cj, ok := tokMap["claims_json"].(string); ok {
				rawBytes = []byte(cj)
			}
		}
	}
	if len(rawBytes) == 0 {
		return ""
	}
	var payload scope.ScopeTokenPayload
	if err := json.Unmarshal(rawBytes, &payload); err == nil {
		return strings.TrimSpace(payload.ScopeID)
	}
	return ""
}

func (s *Server) executeProbeViaCluster(
	ctx context.Context,
	pluginID string,
	targetHost string,
	args map[string]any,
	mergedParams map[string]any,
	timeoutSec int,
) (map[string]any, error) {
	client, err := s.getClusterClient()
	if err != nil {
		return nil, err
	}

	p := PrincipalFromContext(ctx)
	workspaceID, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
	if wsErr != nil {
		return nil, wsErr
	}
	zone, zoneErr := p.ResolveExecutionZone(strArg(args, "zone"))
	if zoneErr != nil {
		return nil, zoneErr
	}

	tokenStr := strArg(args, "scope_token")
	scopeID, err := s.resolveClusterScopeID(ctx, args, tokenStr)
	if err != nil {
		return nil, err
	}

	termAfterRun, _ := args["terminate_after_run"].(bool)
	req := &ricov3.RemoteTaskRequest{
		CampaignId:        strArg(args, "campaign_id"),
		ScopeId:           scopeID,
		WorkspaceId:       workspaceID,
		PluginId:          pluginID,
		TargetHost:        targetHost,
		RunnerTargetIp:    strArg(args, "runner_target_ip"),
		SlaveId:           strArg(args, "slave_id"),
		Zone:              zone,
		Parameters:        stringifyParamMap(mergedParams, args),
		TimeoutSeconds:    int64(timeoutSec),
		TerminateAfterRun: termAfterRun,
		SignedScopeToken:  tokenStr,
	}

	resp, err := client.ExecuteRemoteTask(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("cluster ExecuteRemoteTask failed: %w", err)
	}

	return formatRemoteTaskResponse(pluginID, targetHost, resp), nil
}

func attachClusterProvenance(out map[string]any, resp *ricov3.RemoteTaskResponse) {
	out["execution_mode"] = "remote_cluster"
	out["run_id"] = resp.GetRunId()
	out["task_id"] = resp.GetTaskId()
	out["slave_id"] = resp.GetSlaveId()
	out["zone"] = resp.GetZone()
	out["attestation_verified"] = resp.GetAttestationVerified()
	out["sha256_checksum"] = resp.GetSha256Checksum()
	out["ledger_block_hash"] = resp.GetLedgerBlockHash()
	out["db_persisted"] = resp.GetDbPersisted()
	out["cluster_duration_ms"] = resp.GetDurationMs()
}

func (s *Server) discoverEndpointsViaCluster(
	ctx context.Context,
	opts webprobe.DiscoveryOptions,
	args map[string]any,
) (map[string]any, []discoveredEndpoint, error) {
	client, err := s.getClusterClient()
	if err != nil {
		return nil, nil, err
	}

	p := PrincipalFromContext(ctx)
	workspaceID, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
	if wsErr != nil {
		return nil, nil, wsErr
	}
	zone, zoneErr := p.ResolveExecutionZone(strArg(args, "zone"))
	if zoneErr != nil {
		return nil, nil, zoneErr
	}

	tokenStr := strArg(args, "scope_token")
	scopeID, err := s.resolveClusterScopeID(ctx, args, tokenStr)
	if err != nil {
		return nil, nil, err
	}

	optsBytes, err := json.Marshal(opts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed encoding discovery options for cluster dispatch: %w", err)
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	rpcTimeout := int64(timeoutSec*3 + 15)
	if rpcTimeout < 30 {
		rpcTimeout = 30
	}

	req := &ricov3.RemoteTaskRequest{
		CampaignId:       strArg(args, "campaign_id"),
		ScopeId:          scopeID,
		WorkspaceId:      workspaceID,
		PluginId:         cluster.PluginIDDiscoverEndpoints,
		TargetHost:       opts.TargetHost,
		SlaveId:          strArg(args, "slave_id"),
		Zone:             zone,
		TimeoutSeconds:   rpcTimeout,
		SignedScopeToken: tokenStr,
		Parameters: map[string]string{
			cluster.ParamDiscoveryOptionsJSON: string(optsBytes),
			"target_port":                     strconv.Itoa(opts.TargetPort),
			"use_tls":                         strconv.FormatBool(opts.UseTLS),
		},
	}

	resp, err := client.ExecuteRemoteTask(ctx, req)
	if err != nil {
		return nil, nil, fmt.Errorf("cluster ExecuteRemoteTask(%s) failed: %w", cluster.PluginIDDiscoverEndpoints, err)
	}
	if !resp.GetSuccess() || len(resp.GetEvidenceJson()) == 0 {
		msg := strings.TrimSpace(resp.GetErrorMessage())
		if msg == "" {
			msg = "remote Slave endpoint discovery failed with empty evidence"
		}
		return nil, nil, errors.New(msg)
	}

	var summary map[string]any
	if err := json.Unmarshal(resp.GetEvidenceJson(), &summary); err != nil {
		return nil, nil, fmt.Errorf("failed decoding remote Slave discovery JSON: %w", err)
	}
	attachClusterProvenance(summary, resp)

	var endpoints []discoveredEndpoint
	if rawEps, ok := summary["discovered_endpoints"]; ok && rawEps != nil {
		if epBytes, mErr := json.Marshal(rawEps); mErr == nil {
			_ = json.Unmarshal(epBytes, &endpoints)
		}
	}
	return summary, endpoints, nil
}

func (s *Server) runWorkflowViaCluster(
	ctx context.Context,
	opts webprobe.WorkflowOptions,
	args map[string]any,
) (map[string]any, error) {
	client, err := s.getClusterClient()
	if err != nil {
		return nil, err
	}

	p := PrincipalFromContext(ctx)
	workspaceID, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
	if wsErr != nil {
		return nil, wsErr
	}
	zone, zoneErr := p.ResolveExecutionZone(strArg(args, "zone"))
	if zoneErr != nil {
		return nil, zoneErr
	}

	tokenStr := strArg(args, "scope_token")
	scopeID, err := s.resolveClusterScopeID(ctx, args, tokenStr)
	if err != nil {
		return nil, err
	}

	optsBytes, err := json.Marshal(opts)
	if err != nil {
		return nil, fmt.Errorf("failed encoding workflow options for cluster dispatch: %w", err)
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	rpcTimeout := int64(timeoutSec*len(opts.Steps) + 15)
	if rpcTimeout < 30 {
		rpcTimeout = 30
	}
	if rpcTimeout > 300 {
		rpcTimeout = 300
	}

	req := &ricov3.RemoteTaskRequest{
		CampaignId:       strArg(args, "campaign_id"),
		ScopeId:          scopeID,
		WorkspaceId:      workspaceID,
		PluginId:         cluster.PluginIDWorkflowRun,
		TargetHost:       opts.TargetHost,
		SlaveId:          strArg(args, "slave_id"),
		Zone:             zone,
		TimeoutSeconds:   rpcTimeout,
		SignedScopeToken: tokenStr,
		Parameters: map[string]string{
			cluster.ParamWorkflowOptionsJSON: string(optsBytes),
			"target_port":                    strconv.Itoa(opts.TargetPort),
			"use_tls":                        strconv.FormatBool(opts.UseTLS),
		},
	}

	resp, err := client.ExecuteRemoteTask(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("cluster ExecuteRemoteTask(%s) failed: %w", cluster.PluginIDWorkflowRun, err)
	}
	if len(resp.GetEvidenceJson()) == 0 {
		msg := strings.TrimSpace(resp.GetErrorMessage())
		if msg == "" {
			msg = "remote Slave workflow execution failed with empty evidence"
		}
		return nil, errors.New(msg)
	}

	var wfResult map[string]any
	if err := json.Unmarshal(resp.GetEvidenceJson(), &wfResult); err != nil {
		return nil, fmt.Errorf("failed decoding remote Slave workflow JSON: %w", err)
	}
	attachClusterProvenance(wfResult, resp)
	return wfResult, nil
}

func (s *Server) runCampaignViaCluster(
	ctx context.Context,
	campaignID string,
	pluginIDs []string,
	targetHost string,
	args map[string]any,
	mergedParams map[string]any,
	itemParamOverrides []map[string]string,
	timeoutSec int,
) (map[string]any, error) {
	client, err := s.getClusterClient()
	if err != nil {
		return nil, err
	}

	p := PrincipalFromContext(ctx)
	workspaceID, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
	if wsErr != nil {
		return nil, wsErr
	}

	scopeID, err := s.resolveClusterScopeID(ctx, args, strArg(args, "scope_token"))
	if err != nil {
		return nil, err
	}

	targets := parseCampaignClusterTargets(args, targetHost)
	for _, tgt := range targets {
		resolvedZone, zErr := p.ResolveExecutionZone(tgt.Zone)
		if zErr != nil {
			return nil, zErr
		}
		tgt.Zone = resolvedZone
	}
	concVal := parseTimeoutArg(args["max_concurrency"], 8)
	if concVal > math.MaxInt32 {
		concVal = math.MaxInt32
	}
	conc := int32(concVal) // #nosec G115 - clamped to [1, math.MaxInt32]
	termAfterRun, _ := args["terminate_after_run"].(bool)

	var campUUID string
	if isValidUUIDSimple(campaignID) {
		campUUID = campaignID
	}

	reqParams := stringifyParamMap(mergedParams, args)
	if len(itemParamOverrides) > 0 {
		hasNonEmpty := false
		for _, ov := range itemParamOverrides {
			if len(ov) > 0 {
				hasNonEmpty = true
				break
			}
		}
		if hasNonEmpty {
			if ovBytes, mErr := json.Marshal(itemParamOverrides); mErr == nil {
				reqParams[cluster.ParamCampaignItemParamsJSON] = string(ovBytes)
			}
		}
	}

	resp, err := client.RunRemoteCampaign(ctx, &ricov3.RemoteCampaignRequest{
		CampaignId:        campUUID,
		Name:              campaignID,
		ScopeId:           scopeID,
		WorkspaceId:       workspaceID,
		PluginIds:         pluginIDs,
		Targets:           targets,
		Parameters:        reqParams,
		MaxConcurrency:    conc,
		TimeoutSeconds:    int64(timeoutSec),
		TerminateAfterRun: termAfterRun,
	})
	if err != nil {
		return nil, fmt.Errorf("cluster RunRemoteCampaign failed: %w", err)
	}

	results := make([]map[string]any, 0, len(resp.GetResults()))
	allClean := true
	anyResidue := false
	for _, r := range resp.GetResults() {
		if !r.GetCleanupSuccessful() {
			allClean = false
		}
		if !r.GetResidualZero() {
			anyResidue = true
		}
		entry := formatRemoteTaskResponse("", "", r)
		results = append(results, entry)
	}

	return map[string]any{
		"execution_mode":          "remote_cluster",
		"campaign_id":             resp.GetCampaignId(),
		"scope_id":                scopeID,
		"status":                  resp.GetStatus(),
		"total_runs":              resp.GetTotalRuns(),
		"succeeded":               resp.GetCompletedRuns(),
		"failed":                  resp.GetFailedRuns(),
		"scope_violations":        resp.GetScopeViolations(),
		"slave_distribution":      resp.GetSlaveDistribution(),
		"cleanup_success":         allClean && !anyResidue,
		"system_residue_detected": anyResidue,
		"duration_ms":             resp.GetDurationMs(),
		"results":                 results,
		"completed_at":            time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (s *Server) fetchClusterStatus(ctx context.Context, zone string) (map[string]any, error) {
	p := PrincipalFromContext(ctx)
	validatedZone, zoneErr := p.ValidateZone(zone)
	if zoneErr != nil {
		return nil, zoneErr
	}

	client, err := s.getClusterClient()
	if err != nil {
		return nil, err
	}

	st, err := client.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{Zone: validatedZone})
	if err != nil {
		return nil, fmt.Errorf("cluster GetClusterStatus failed: %w", err)
	}

	visibleSlaves := p.FilterSlavesByZone(st.GetSlaves())
	slavesOut := make([]map[string]any, 0, len(visibleSlaves))
	healthySlaves := int32(0)
	totalRunners := int32(0)
	for _, sl := range visibleSlaves {
		if sl.GetHealthy() {
			healthySlaves++
		}
		runnersOut := make([]map[string]any, 0, len(sl.GetRunners()))
		for _, rn := range sl.GetRunners() {
			totalRunners++
			runnersOut = append(runnersOut, map[string]any{
				"session_id":        rn.GetSessionId(),
				"runner_ip":         rn.GetRunnerIp(),
				"remote_addr":       rn.GetRemoteAddr(),
				"local_ips":         rn.GetLocalIps(),
				"nat_detected":      rn.GetNatDetected(),
				"busy":              rn.GetBusy(),
				"last_rtt_micros":   rn.GetLastRttMicros(),
				"scope_verify_mode": rn.GetScopeVerifyMode(),
			})
		}
		slavesOut = append(slavesOut, map[string]any{
			"slave_id":         sl.GetSlaveId(),
			"zone":             sl.GetZone(),
			"region":           sl.GetRegion(),
			"wire_listen_addr": sl.GetWireListenAddr(),
			"healthy":          sl.GetHealthy(),
			"active_tasks":     sl.GetActiveTasks(),
			"capabilities":     sl.GetCapabilities(),
			"runners":          runnersOut,
		})
	}

	totalSlaves := len(visibleSlaves)
	if totalSlaves > math.MaxInt32 {
		totalSlaves = math.MaxInt32
	}
	totalSlaves32 := int32(totalSlaves) // #nosec G115 - clamped to [0, math.MaxInt32]
	return map[string]any{
		"master_id":               st.GetMasterId(),
		"master_scope_pubkey_hex": st.GetMasterScopePubkeyHex(),
		"mandatory_db_port":       st.GetMandatoryDbPort(),
		"db_connected":            st.GetDbConnected(),
		"worm_chain_tip":          st.GetWormChainTip(),
		"total_slaves":            totalSlaves32,
		"healthy_slaves":          healthySlaves,
		"total_runners":           totalRunners,
		"slaves":                  slavesOut,
	}, nil
}

func formatRemoteTaskResponse(pluginID, targetHost string, r *ricov3.RemoteTaskResponse) map[string]any {
	statusLabel := "FAILED"
	if r.GetSuccess() {
		statusLabel = "SUCCESS"
	} else if strings.Contains(r.GetErrorMessage(), "SCOPE_VIOLATION") {
		statusLabel = "SCOPE_VIOLATION"
	}

	out := map[string]any{
		"execution_mode":          "remote_cluster",
		"run_id":                  r.GetRunId(),
		"task_id":                 r.GetTaskId(),
		"slave_id":                r.GetSlaveId(),
		"zone":                    r.GetZone(),
		"runner_session_id":       r.GetRunnerSessionId(),
		"runner_ip":               r.GetRunnerIp(),
		"fsm_state":               r.GetState(),
		"status":                  statusLabel,
		"cleanup_success":         r.GetCleanupSuccessful(),
		"system_residue_detected": !r.GetResidualZero(),
		"attestation_verified":    r.GetAttestationVerified(),
		"sha256_checksum":         r.GetSha256Checksum(),
		"ledger_block_hash":       r.GetLedgerBlockHash(),
		"db_persisted":            r.GetDbPersisted(),
		"duration_ms":             r.GetDurationMs(),
	}
	if pluginID != "" {
		out["plugin_id"] = pluginID
	}
	if targetHost != "" {
		out["target_host"] = targetHost
	}
	if r.GetErrorMessage() != "" {
		out["error"] = r.GetErrorMessage()
	}
	if len(r.GetEvidenceJson()) > 0 {
		var parsed any
		if json.Unmarshal(r.GetEvidenceJson(), &parsed) == nil {
			out["evidence"] = parsed
		} else {
			out["evidence_raw"] = string(r.GetEvidenceJson())
		}
	}
	return out
}

func parseCampaignClusterTargets(args map[string]any, fallbackHost string) []*ricov3.CampaignTargetSpec {
	defaultZone := strArg(args, "zone")
	defaultSlave := strArg(args, "slave_id")
	defaultRunnerIP := strArg(args, "runner_target_ip")

	if rawArr, ok := args["targets"].([]any); ok && len(rawArr) > 0 {
		out := make([]*ricov3.CampaignTargetSpec, 0, len(rawArr))
		for idx, item := range rawArr {
			switch v := item.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					out = append(out, &ricov3.CampaignTargetSpec{
						TargetId:       fmt.Sprintf("target-%d", idx+1),
						TargetHost:     strings.TrimSpace(v),
						RunnerTargetIp: defaultRunnerIP,
						Zone:           defaultZone,
						SlaveId:        defaultSlave,
					})
				}
			case map[string]any:
				th := strArg(v, "target_host")
				if th == "" {
					th = fallbackHost
				}
				ri := strArg(v, "runner_target_ip")
				if ri == "" {
					ri = defaultRunnerIP
				}
				z := strArg(v, "zone")
				if z == "" {
					z = defaultZone
				}
				sid := strArg(v, "slave_id")
				if sid == "" {
					sid = defaultSlave
				}
				out = append(out, &ricov3.CampaignTargetSpec{
					TargetId:       fmt.Sprintf("target-%d", idx+1),
					TargetHost:     th,
					RunnerTargetIp: ri,
					Zone:           z,
					SlaveId:        sid,
				})
			}
		}
		if len(out) > 0 {
			return out
		}
	}

	return []*ricov3.CampaignTargetSpec{
		{
			TargetId:       "target-1",
			TargetHost:     fallbackHost,
			RunnerTargetIp: defaultRunnerIP,
			Zone:           defaultZone,
			SlaveId:        defaultSlave,
		},
	}
}

func stringifyParamMap(mergedParams map[string]any, args map[string]any) map[string]string {
	out := make(map[string]string, len(mergedParams)+4)
	for k, v := range mergedParams {
		switch val := v.(type) {
		case string:
			out[k] = val
		case int:
			out[k] = strconv.Itoa(val)
		case int64:
			out[k] = strconv.FormatInt(val, 10)
		case float64:
			if val == float64(int64(val)) {
				out[k] = strconv.FormatInt(int64(val), 10)
			} else {
				out[k] = strconv.FormatFloat(val, 'f', -1, 64)
			}
		case bool:
			out[k] = strconv.FormatBool(val)
		default:
			if b, err := json.Marshal(val); err == nil {
				out[k] = string(b)
			}
		}
	}
	for _, key := range []string{"target_path", "api_prefix"} {
		if _, exists := out[key]; !exists {
			if val := strArg(args, key); val != "" {
				out[key] = val
			}
		}
	}
	return out
}

func strArg(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func isValidUUIDSimple(s string) bool {
	return len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-'
}
