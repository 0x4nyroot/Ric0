package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func handleEvidenceList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	limit := 20
	if l, ok := args["limit"].(float64); ok && l > 0 && l <= 500 {
		limit = int(l)
	}
	runID, _ := args["run_id"].(string)
	pluginID, _ := args["plugin_id"].(string)

	if runID != "" && !store.IsValidUUID(runID) {
		return errorResult("evidence_list: run_id must be a valid UUID"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	var blockCount int64
	if err := pool.QueryRow(poolCtx, "SELECT count(*) FROM audit_ledger").Scan(&blockCount); err != nil {
		return errorResult(fmt.Sprintf("evidence_list: failed counting audit_ledger blocks: %v", err)), nil
	}

	query := `
		SELECT sequence_id, run_id, event_type, prev_block_hash, current_block_hash,
		       artifact_sha, attestation_public_key, attestation_signature, block_timestamp
		FROM audit_ledger
		WHERE ($1 = '' OR run_id::text = $1)
		  AND ($2 = '' OR event_type LIKE '%' || $2 || '%')
		ORDER BY sequence_id DESC
		LIMIT $3
	`
	rows, err := pool.Query(poolCtx, query, runID, pluginID, limit)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_list: query failed: %v", err)), nil
	}
	defer rows.Close()

	entries := make([]map[string]any, 0)
	for rows.Next() {
		var (
			seqID                                                uint64
			rowRunID                                             *string
			eventType, prevHash, curHash, artSHA, pubKey, sigHex string
			ts                                                   time.Time
		)
		if err := rows.Scan(&seqID, &rowRunID, &eventType, &prevHash, &curHash, &artSHA, &pubKey, &sigHex, &ts); err != nil {
			return errorResult(fmt.Sprintf("evidence_list: row scan failed: %v", err)), nil
		}
		artSHA = strings.TrimSpace(artSHA)
		item := map[string]any{
			"sequence_id":        seqID,
			"event_type":         eventType,
			"prev_block_hash":    prevHash,
			"current_block_hash": curHash,
			"artifact_sha":       artSHA,
			"attested":           pubKey != "" && sigHex != "" && scope.VerifyDigestAttestation(artSHA, pubKey, sigHex),
			"block_timestamp":    ts.UTC().Format(time.RFC3339Nano),
		}
		if rowRunID != nil {
			item["run_id"] = *rowRunID
		}
		entries = append(entries, item)
	}
	if err := rows.Err(); err != nil {
		return errorResult(fmt.Sprintf("evidence_list: rows error: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"status":        "CONNECTED",
		"db_port":       cfg.Port,
		"ledger_blocks": blockCount,
		"count":         len(entries),
		"limit":         limit,
		"entries":       entries,
	}), nil
}

func handleEvidenceVerify(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	dossierPath, _ := args["dossier_path"].(string)

	if strings.TrimSpace(dossierPath) != "" {
		raw, err := os.ReadFile(dossierPath)
		if err != nil {
			return errorResult(fmt.Sprintf("evidence_verify: failed reading dossier '%s': %v", dossierPath, err)), nil
		}

		var dossier evidence.EvidenceDossier
		if err := json.Unmarshal(raw, &dossier); err != nil {
			return errorResult(fmt.Sprintf("evidence_verify: invalid JSON dossier: %v", err)), nil
		}

		verified, verifyErr := evidence.VerifyEvidenceDossier(&dossier)
		if !verified || verifyErr != nil {
			errMsg := "Merkle dossier verification failed"
			if verifyErr != nil {
				errMsg = verifyErr.Error()
			}
			res := jsonResult(map[string]any{
				"verified":        false,
				"merkle_root":     dossier.MerkleRoot,
				"total_artifacts": dossier.TotalArtifacts,
				"total_leaves":    len(dossier.Leaves),
				"signature_valid": false,
				"verdict":         "TAMPER_DETECTED",
				"error":           errMsg,
			})
			res.IsError = true
			return res, nil
		}

		return jsonResult(map[string]any{
			"verified":        true,
			"merkle_root":     dossier.MerkleRoot,
			"total_artifacts": dossier.TotalArtifacts,
			"total_leaves":    len(dossier.Leaves),
			"signature_valid": true,
			"leaf_mutations":  0,
			"verdict":         "TAMPER_FREE",
		}), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_verify: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	auditRepo := repository.NewAuditLedgerRepository(pool)
	ledgerSvc := evidence.NewLedgerService(auditRepo)

	totalBlocks, err := auditRepo.CountBlocks(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_verify: failed counting ledger blocks: %v", err)), nil
	}
	if totalBlocks == 0 {
		res := jsonResult(map[string]any{
			"verified":      false,
			"ledger_blocks": 0,
			"db_port":       cfg.Port,
			"verdict":       "EMPTY_LEDGER",
			"error":         "audit_ledger is empty (genesis block missing)",
		})
		res.IsError = true
		return res, nil
	}

	if err := ledgerSvc.VerifyFullChain(poolCtx, 1000); err != nil {
		res := jsonResult(map[string]any{
			"verified":      false,
			"ledger_blocks": totalBlocks,
			"db_port":       cfg.Port,
			"verdict":       "TAMPER_DETECTED",
			"error":         err.Error(),
		})
		res.IsError = true
		return res, nil
	}

	rawRunID, _ := args["run_id"].(string)
	runID := strings.TrimSpace(rawRunID)
	if runID != "" && !store.IsValidUUID(runID) {
		return errorResult("evidence_verify: run_id must be a valid UUID"), nil
	}

	// Verify Ed25519 attestations (scoped to run_id if provided, otherwise full ledger)
	attestedCount := 0
	invalidAttestations := 0
	runBlocks := 0
	var fromSeq uint64 = 1
	for {
		batch, err := auditRepo.ReadChain(poolCtx, fromSeq, 1000)
		if err != nil {
			return errorResult(fmt.Sprintf("evidence_verify: failed reading chain: %v", err)), nil
		}
		if len(batch) == 0 {
			break
		}
		for _, entry := range batch {
			if runID != "" {
				if entry.RunID == nil || *entry.RunID != runID {
					fromSeq = entry.SequenceID + 1
					continue
				}
				runBlocks++
			}
			if entry.AttestationPublicKey != "" || entry.AttestationSignature != "" {
				attestedCount++
				if entry.ArtifactSHA == "" || !scope.VerifyDigestAttestation(entry.ArtifactSHA, entry.AttestationPublicKey, entry.AttestationSignature) {
					invalidAttestations++
				}
			}
			fromSeq = entry.SequenceID + 1
		}
		if len(batch) < 1000 {
			break
		}
	}

	if runID != "" && runBlocks == 0 {
		res := jsonResult(map[string]any{
			"verified":      false,
			"run_id":        runID,
			"ledger_blocks": totalBlocks,
			"db_port":       cfg.Port,
			"verdict":       "RUN_NOT_FOUND_IN_LEDGER",
		})
		res.IsError = true
		return res, nil
	}

	if invalidAttestations > 0 {
		out := map[string]any{
			"verified":             false,
			"ledger_blocks":        totalBlocks,
			"attested_blocks":      attestedCount,
			"invalid_attestations": invalidAttestations,
			"db_port":              cfg.Port,
			"verdict":              "ATTESTATION_TAMPERED",
		}
		if runID != "" {
			out["run_id"] = runID
			out["run_blocks"] = runBlocks
		}
		res := jsonResult(out)
		res.IsError = true
		return res, nil
	}

	out := map[string]any{
		"verified":        true,
		"ledger_blocks":   totalBlocks,
		"attested_blocks": attestedCount,
		"db_port":         cfg.Port,
		"hash_chain":      "SHA-256 Chained Blocks + Ed25519 Attestations Verified",
		"verdict":         "AUTHENTIC",
	}
	if runID != "" {
		out["run_id"] = runID
		out["run_blocks"] = runBlocks
		out["hash_chain"] = "SHA-256 Full Chain + Scoped Ed25519 Attestation Verified"
	}
	return jsonResult(out), nil
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "INFO", "INFORMATIONAL":
		return 1
	default:
		return 0
	}
}

func (s *Server) getDetectionEngine() (*detection.Engine, []error) {
	s.detectionMu.Lock()
	defer s.detectionMu.Unlock()

	if s.detectionEngine != nil && len(s.detectionEngine.Providers()) > 0 {
		return s.detectionEngine, nil
	}
	eng, errs := detection.NewEngineFromEnv()
	return eng, errs
}

func handleDetectionCorrelate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runID, _ := args["run_id"].(string)
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return errorResult("detection_correlate: run_id is required"), nil
	}
	if !store.IsValidUUID(runID) {
		return errorResult("detection_correlate: run_id must be a valid UUID"), nil
	}

	windowSec := 120
	if w, ok := args["window_seconds"].(float64); ok && w > 0 {
		windowSec = int(w)
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_correlate: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	runRepo := repository.NewValidationRunRepository(pool)
	run, err := runRepo.GetByID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_correlate: validation run '%s' lookup failed: %v", runID, err)), nil
	}

	detRepo := repository.NewDetectionRepository(pool)
	records, err := detRepo.GetByRunID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_correlate: query detection_records failed: %v", err)), nil
	}

	// Query external SIEM/EDR providers when configured via ServerOptions or RICO_* env vars.
	var queriedProviders []string
	var extDossierHash string
	var correlateWarnings []string
	if eng, initErrs := s.getDetectionEngine(); eng != nil && len(eng.Providers()) > 0 {
		for _, ie := range initErrs {
			if ie != nil {
				correlateWarnings = append(correlateWarnings, ie.Error())
			}
		}
		for _, p := range eng.Providers() {
			queriedProviders = append(queriedProviders, string(p))
		}
		sort.Strings(queriedProviders)

		targetIP, _ := args["target_ip"].(string)
		targetHost, _ := args["target_host"].(string)
		if targetIP == "" && run.TargetID != "" {
			_ = pool.QueryRow(poolCtx, `SELECT ip_address, COALESCE(hostname, '') FROM targets WHERE id = $1`, run.TargetID).Scan(&targetIP, &targetHost)
		}
		techniqueID, _ := args["technique_id"].(string)
		if techniqueID == "" && run.PluginID != "" {
			_ = pool.QueryRow(poolCtx, `SELECT mitre_technique_id FROM plugins WHERE id = $1`, run.PluginID).Scan(&techniqueID)
		}
		if techniqueID == "" {
			techniqueID = run.PluginID
		}

		query := detection.DetectionQuery{
			RunID:           runID,
			CampaignID:      run.CampaignID,
			TargetIP:        targetIP,
			TargetHost:      targetHost,
			TechniqueID:     techniqueID,
			StartTime:       run.CreatedAt,
			EndTime:         time.Now().UTC(),
			ToleranceWindow: time.Duration(windowSec) * time.Second,
		}
		summary, cErr := eng.Correlate(ctx, query)
		if cErr != nil {
			correlateWarnings = append(correlateWarnings, cErr.Error())
		}
		if cErr == nil && summary != nil {
			extDossierHash = summary.DossierHash
			existingKeys := make(map[string]struct{}, len(records))
			for _, ex := range records {
				existingKeys[ex.Source+"|"+ex.AlertID] = struct{}{}
			}
			var toInsert []store.DetectionRecord
			for _, rec := range summary.Records {
				key := string(rec.Source) + "|" + rec.AlertID
				if _, dup := existingKeys[key]; dup {
					continue
				}
				existingKeys[key] = struct{}{}
				rawJSON, _ := json.Marshal(rec.RawTelemetry)
				if len(rawJSON) == 0 || string(rawJSON) == "null" {
					rawJSON = []byte("{}")
				}
				recID := rec.ID
				if !store.IsValidUUID(recID) {
					recID = uuid.New().String()
				}
				stRec := store.DetectionRecord{
					ID:           recID,
					RunID:        runID,
					Source:       string(rec.Source),
					AlertID:      rec.AlertID,
					AlertTitle:   rec.AlertTitle,
					Severity:     rec.Severity,
					Verdict:      string(rec.Verdict),
					DetectedAt:   rec.DetectedAt,
					LatencyMs:    rec.LatencyMs,
					RawTelemetry: rawJSON,
					MatchedRule:  rec.MatchedRule,
					CreatedAt:    rec.CreatedAt,
				}
				toInsert = append(toInsert, stRec)
				records = append(records, stRec)
			}
			if len(toInsert) > 0 {
				_ = detRepo.CreateBatch(poolCtx, toInsert)
			}
		}
	}

	windowEnd := run.CreatedAt.Add(time.Duration(windowSec) * time.Second)
	matched := make([]store.DetectionRecord, 0, len(records))
	var minLatency int64 = -1
	highestSev := "NONE"
	ruleSet := make(map[string]struct{})
	sourceSet := make(map[string]struct{})
	hasBlocked := false
	hasDetected := false
	hasMissed := false
	hasExternalTelemetry := false
	externalAlertCount := 0

	for _, rec := range records {
		if rec.DetectedAt.After(windowEnd) {
			continue
		}
		matched = append(matched, rec)
		if minLatency < 0 || rec.LatencyMs < minLatency {
			minLatency = rec.LatencyMs
		}
		if severityRank(rec.Severity) > severityRank(highestSev) {
			highestSev = strings.ToUpper(rec.Severity)
		}
		if rec.MatchedRule != "" {
			ruleSet[rec.MatchedRule] = struct{}{}
		}
		if rec.Source != "" {
			sourceSet[rec.Source] = struct{}{}
			if rec.Source != "rico_in_situ_telemetry" {
				hasExternalTelemetry = true
				externalAlertCount++
			}
		}
		switch strings.ToUpper(strings.TrimSpace(rec.Verdict)) {
		case "BLOCKED":
			hasBlocked = true
		case "DETECTED":
			hasDetected = true
		case "MISSED":
			hasMissed = true
		}
	}

	rules := make([]string, 0, len(ruleSet))
	for r := range ruleSet {
		rules = append(rules, r)
	}
	sort.Strings(rules)

	sources := make([]string, 0, len(sourceSet))
	for src := range sourceSet {
		sources = append(sources, src)
	}
	sort.Strings(sources)

	finalVerdict := "UNDETECTED"
	switch {
	case hasBlocked:
		finalVerdict = "BLOCKED"
	case hasDetected:
		finalVerdict = "DETECTED"
	case hasMissed || len(queriedProviders) > 0:
		finalVerdict = "MISSED"
	}

	dossierHash := extDossierHash
	if dossierHash == "" && len(matched) > 0 {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%d", runID, finalVerdict, len(matched), minLatency)))
		dossierHash = hex.EncodeToString(sum[:])
	}

	correlatedAt := time.Now().UTC()
	if updErr := detRepo.UpdateRunDetectionVerdict(poolCtx, runID, finalVerdict, dossierHash, correlatedAt); updErr != nil {
		return errorResult(fmt.Sprintf("detection_correlate: failed persisting verdict: %v", updErr)), nil
	}

	correlation := map[string]any{
		"run_id":                      runID,
		"window_seconds":              windowSec,
		"final_verdict":               finalVerdict,
		"total_alerts":                len(matched),
		"external_alerts":             externalAlertCount,
		"has_external_siem_telemetry": hasExternalTelemetry,
		"external_providers_queried":  queriedProviders,
		"highest_severity":            highestSev,
		"matched_rules":               rules,
		"sources":                     sources,
		"dossier_hash":                dossierHash,
		"db_port":                     cfg.Port,
		"timestamp":                   correlatedAt.Format(time.RFC3339),
	}
	if minLatency >= 0 {
		correlation["cldt_latency_ms"] = minLatency
	}
	if len(correlateWarnings) > 0 {
		correlation["provider_warnings"] = correlateWarnings
	}

	return jsonResult(correlation), nil
}
