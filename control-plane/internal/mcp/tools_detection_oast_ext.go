package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func handleDetectionProviders(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	ping, _ := args["ping"].(bool)

	eng, initErrs := s.getDetectionEngine()
	providers := eng.Providers()
	providerNames := make([]string, 0, len(providers))
	for _, p := range providers {
		providerNames = append(providerNames, string(p))
	}

	initErrStrings := make([]string, 0, len(initErrs))
	for _, e := range initErrs {
		if e != nil {
			initErrStrings = append(initErrStrings, e.Error())
		}
	}

	out := map[string]any{
		"providers":          providerNames,
		"provider_count":     len(providerNames),
		"init_warnings":      initErrStrings,
		"ping_requested":     ping,
	}

	if ping && len(providers) > 0 {
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		pingRes := eng.PingAll(pingCtx)
		health := make(map[string]any, len(pingRes))
		for src, err := range pingRes {
			if err != nil {
				health[string(src)] = map[string]any{
					"healthy": false,
					"error":   err.Error(),
				}
			} else {
				health[string(src)] = map[string]any{
					"healthy": true,
				}
			}
		}
		out["health"] = health
	}

	return jsonResult(out), nil
}

func handleDetectionHistory(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runID := strings.TrimSpace(strArg(args, "run_id"))
	if !store.IsValidUUID(runID) {
		return errorResult("detection_history: valid UUID run_id is required"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_history: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	detRepo := repository.NewDetectionRepository(pool)
	records, err := detRepo.GetByRunID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_history: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"run_id":  runID,
		"records": records,
		"count":   len(records),
		"db_port": cfg.Port,
	}), nil
}

func handleOASTInteractions(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if s.oastSvc == nil {
		return errorResult("oast_interactions: OAST service not initialized"), nil
	}

	runID := strings.TrimSpace(strArg(args, "run_id"))
	nonce := strings.TrimSpace(strArg(args, "nonce"))
	protocol := strings.ToLower(strings.TrimSpace(strArg(args, "protocol")))
	if protocol != "" && protocol != "http" && protocol != "dns" && protocol != "smtp" {
		return errorResult("oast_interactions: protocol must be 'http', 'dns', or 'smtp'"), nil
	}

	interactions := s.oastSvc.QueryInteractions(runID, nonce, protocol)
	return jsonResult(map[string]any{
		"run_id":       runID,
		"nonce":        nonce,
		"protocol":     protocol,
		"interactions": interactions,
		"count":        len(interactions),
		"oast_status":  s.oastSvc.Status(),
	}), nil
}

func handleOASTListenerStart(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if s.oastSvc == nil {
		return errorResult("oast_listener_start: OAST service not initialized"), nil
	}

	protocol := strings.ToLower(strings.TrimSpace(strArg(args, "protocol")))
	addr := strings.TrimSpace(strArg(args, "listen_addr"))
	if protocol == "" {
		protocol = "http"
	}
	if addr == "" {
		addr = "127.0.0.1:0"
	}

	var bound string
	var err error
	switch protocol {
	case "http":
		bound, err = s.oastSvc.StartHTTPListener(addr)
	case "dns":
		bound, err = s.oastSvc.StartDNSListener(addr)
	case "smtp":
		bound, err = s.oastSvc.StartSMTPListener(addr)
	default:
		return errorResult("oast_listener_start: protocol must be 'http', 'dns', or 'smtp'"), nil
	}
	if err != nil {
		return errorResult(fmt.Sprintf("oast_listener_start (%s): %v", protocol, err)), nil
	}

	return jsonResult(map[string]any{
		"status":      "STARTED",
		"protocol":    protocol,
		"bound_addr":  bound,
		"oast_status": s.oastSvc.Status(),
	}), nil
}

func handleOASTListenerStop(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if s.oastSvc == nil {
		return errorResult("oast_listener_stop: OAST service not initialized"), nil
	}

	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := s.oastSvc.Stop(stopCtx); err != nil {
		return errorResult(fmt.Sprintf("oast_listener_stop: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"status":      "STOPPED",
		"oast_status": s.oastSvc.Status(),
	}), nil
}
