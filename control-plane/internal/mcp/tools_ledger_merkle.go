package mcp

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func handleLedgerVerify(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	mode := strings.ToLower(strings.TrimSpace(strArg(args, "mode")))
	if mode == "" {
		mode = "inline"
	}
	if mode != "inline" && mode != "full" {
		return errorResult("ledger_verify: mode must be 'inline' or 'full'"), nil
	}

	windowSize := 100
	if rawW, ok := args["window_size"].(float64); ok && int(rawW) > 0 {
		windowSize = int(rawW)
		if windowSize > 5000 {
			windowSize = 5000
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("ledger_verify: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	ledgerRepo := repository.NewAuditLedgerRepository(pool)
	ledgerSvc := evidence.NewLedgerService(ledgerRepo)

	totalBlocks, cErr := ledgerRepo.CountBlocks(poolCtx)
	if cErr != nil {
		return errorResult(fmt.Sprintf("ledger_verify: count blocks failed: %v", cErr)), nil
	}

	var vErr error
	if mode == "full" {
		vErr = ledgerSvc.VerifyFullChain(poolCtx, windowSize)
	} else {
		vErr = ledgerSvc.InlineVerify(poolCtx, windowSize)
	}
	if vErr != nil {
		return jsonResult(map[string]any{
			"verified":     false,
			"mode":         mode,
			"window_size":  windowSize,
			"total_blocks": totalBlocks,
			"error":        vErr.Error(),
			"db_port":      cfg.Port,
		}), nil
	}

	return jsonResult(map[string]any{
		"verified":     true,
		"mode":         mode,
		"window_size":  windowSize,
		"total_blocks": totalBlocks,
		"db_port":      cfg.Port,
	}), nil
}

func handleLedgerRead(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	fromSeq := uint64(0)
	if rawSeq, ok := args["from_seq"].(float64); ok && rawSeq >= 0 {
		fromSeq = uint64(rawSeq)
	}
	limit := 25
	if rawLimit, ok := args["limit"].(float64); ok && int(rawLimit) > 0 {
		limit = int(rawLimit)
		if limit > 500 {
			limit = 500
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("ledger_read: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	ledgerRepo := repository.NewAuditLedgerRepository(pool)
	totalBlocks, _ := ledgerRepo.CountBlocks(poolCtx)
	latest, _ := ledgerRepo.GetLatestBlock(poolCtx)
	entries, err := ledgerRepo.ReadChain(poolCtx, fromSeq, limit)
	if err != nil {
		return errorResult(fmt.Sprintf("ledger_read: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"from_seq":     fromSeq,
		"limit":        limit,
		"total_blocks": totalBlocks,
		"latest_block": latest,
		"entries":      entries,
		"count":        len(entries),
		"db_port":      cfg.Port,
	}), nil
}

func handleEvidenceDossier(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runID := strings.TrimSpace(strArg(args, "run_id"))
	if !store.IsValidUUID(runID) {
		return errorResult("evidence_dossier: valid UUID run_id is required"), nil
	}
	campaignID := strings.TrimSpace(strArg(args, "campaign_id"))

	poolCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_dossier: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	if campaignID == "" {
		runRepo := repository.NewValidationRunRepository(pool)
		if run, rErr := runRepo.GetByID(poolCtx, runID); rErr == nil && run != nil {
			campaignID = run.CampaignID
		}
	}

	evRepo := repository.NewEvidenceArtifactRepository(pool)
	artifacts, err := evRepo.GetByRunID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_dossier: %v", err)), nil
	}
	if len(artifacts) == 0 {
		return errorResult(fmt.Sprintf("evidence_dossier: no artifacts found for run_id %s", runID)), nil
	}

	var privKey ed25519.PrivateKey
	if s.tokenSigner != nil {
		privKey = ed25519.PrivateKey(s.tokenSigner.PrivateKey())
	}

	dossier, err := evidence.GenerateEvidenceDossier(runID, campaignID, artifacts, privKey)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_dossier: %v", err)), nil
	}

	verified, vErr := evidence.VerifyEvidenceDossier(dossier)
	out := map[string]any{
		"dossier":            dossier,
		"dossier_verified":   verified,
		"signed_with_ed25519": len(privKey) == ed25519.PrivateKeySize,
		"db_port":            cfg.Port,
	}
	if vErr != nil {
		out["verification_error"] = vErr.Error()
	}

	return jsonResult(out), nil
}
