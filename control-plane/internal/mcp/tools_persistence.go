package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/store/worm"
)

// RedactSensitiveMap returns a shallow-copied map with credential/token fields masked.
func RedactSensitiveMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		low := strings.ToLower(strings.TrimSpace(k))
		if strings.Contains(low, "token") || strings.Contains(low, "cookie") ||
			strings.Contains(low, "auth_header") || strings.Contains(low, "password") ||
			strings.Contains(low, "secret") || strings.Contains(low, "api_key") {
			out[k] = "[REDACTED]"
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			out[k] = RedactSensitiveMap(sub)
			continue
		}
		out[k] = v
	}
	return out
}

func mapRunnerStatusToState(status string) statemachine.State {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "SUCCESS":
		return statemachine.StateCompleted
	case "TIMEOUT":
		return statemachine.StateTimeout
	case "FAILED":
		return statemachine.StateFailed
	default:
		return statemachine.StateError
	}
}

func persistRunToDB(ctx context.Context, s *Server, probeResult map[string]any, targetHost string, pluginID string, args map[string]any) {
	poolCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		s.logger.Printf("[WARN] MCP DB persistence skipped: %v\n", err)
		probeResult["db_persisted"] = false
		probeResult["db_port"] = cfg.Port
		probeResult["db_error"] = err.Error()
		return
	}
	probeResult["db_port"] = cfg.Port

	if s.tokenSigner == nil {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = "Ed25519 master token signer unavailable for ledger attestation"
		return
	}

	tx, err := pool.Begin(poolCtx)
	if err != nil {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = err.Error()
		return
	}
	defer func() {
		_ = tx.Rollback(poolCtx)
	}()

	campaignRepo := repository.NewCampaignRepository(tx)
	runRepo := repository.NewValidationRunRepository(tx)
	evidenceRepo := repository.NewEvidenceArtifactRepository(tx)
	ledgerSvc := evidence.NewLedgerService(repository.NewAuditLedgerRepository(tx))

	// 1. Resolve or create campaign
	campaignID, _ := args["campaign_id"].(string)
	if campaignID == "" {
		_ = tx.QueryRow(poolCtx, "SELECT id FROM campaigns WHERE status = 'ACTIVE' ORDER BY created_at DESC LIMIT 1").Scan(&campaignID)
	}
	if campaignID == "" {
		const defaultWorkspaceID = "00000000-0000-0000-0000-000000000001"
		now := time.Now().UTC()
		createdCamp, createErr := campaignRepo.Create(poolCtx, &store.Campaign{
			WorkspaceID:  defaultWorkspaceID,
			Name:         "MCP Interactive Security Validation Campaign",
			MitreProfile: "Automated MCP Probing",
			Status:       store.CampaignStatusActive,
			StartedAt:    &now,
		})
		if createErr == nil && createdCamp != nil {
			campaignID = createdCamp.ID
		} else {
			_ = tx.QueryRow(poolCtx, "SELECT id FROM campaigns ORDER BY created_at DESC LIMIT 1").Scan(&campaignID)
		}
	}

	if campaignID == "" {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = "no valid workspace/campaign found in database"
		return
	}

	// 2. Resolve or upsert target_id (never silently cross-contaminate onto an unrelated target)
	normIP := strings.TrimSpace(targetHost)
	if normIP == "" || normIP == "localhost" {
		normIP = "127.0.0.1"
	}
	var targetID string
	err = tx.QueryRow(poolCtx, "SELECT id FROM targets WHERE ip_address = $1::inet OR hostname = $2 LIMIT 1", normIP, targetHost).Scan(&targetID)
	if err != nil || targetID == "" {
		parsedIP := net.ParseIP(normIP)
		if parsedIP != nil {
			var scopeUUID string
			if sid, ok := args["scope_id"].(string); ok && store.IsValidUUID(sid) {
				scopeUUID = sid
			} else {
				_ = tx.QueryRow(poolCtx, "SELECT id FROM scopes ORDER BY created_at ASC LIMIT 1").Scan(&scopeUUID)
			}
			if scopeUUID != "" {
				createdTarget, tErr := repository.NewTargetRepository(tx).Create(poolCtx, &store.Target{
					ScopeID:   scopeUUID,
					IPAddress: parsedIP,
					Hostname:  targetHost,
					OSType:    "linux",
					Arch:      "amd64",
				})
				if tErr == nil && createdTarget != nil {
					targetID = createdTarget.ID
				}
			}
		}
	}
	if targetID == "" {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = fmt.Sprintf("no target/scope record found for host %q", targetHost)
		return
	}

	durMs := 0
	if dur, ok := probeResult["duration_ms"].(float64); ok && dur >= 0 {
		durMs = int(dur)
	}

	runnerStatus, _ := probeResult["status"].(string)
	runState := mapRunnerStatusToState(runnerStatus)
	cleanupOK, _ := probeResult["cleanup_success"].(bool)
	residueDetected, _ := probeResult["system_residue_detected"].(bool)
	cleanupVerified := cleanupOK && !residueDetected

	var errMsg *string
	if runState != statemachine.StateCompleted {
		if msg, ok := probeResult["message"].(string); ok && msg != "" {
			errMsg = &msg
		}
	}

	finishedAt := time.Now().UTC()
	createdRun, err := runRepo.Create(poolCtx, &store.ValidationRun{
		CampaignID:      campaignID,
		TargetID:        targetID,
		PluginID:        pluginID,
		CurrentState:    runState,
		DurationMs:      durMs,
		CleanupVerified: cleanupVerified,
		ErrorMessage:    errMsg,
		FinishedAt:      &finishedAt,
	})
	if err != nil {
		s.logger.Printf("[WARN] MCP DB validation_runs insert error: %v\n", err)
		probeResult["db_persisted"] = false
		probeResult["db_error"] = err.Error()
		return
	}

	runUUID := createdRun.ID

	// 3. Process Evidence Artifacts & Record Attested WORM Audit Ledger Blocks Transactionally
	evidenceList, _ := probeResult["evidence"].([]any)
	if len(evidenceList) == 0 {
		telemetryBytes, _ := json.Marshal(probeResult["telemetry"])
		if len(telemetryBytes) == 0 {
			telemetryBytes = []byte("{}")
		}
		sum := sha256.Sum256(telemetryBytes)
		evidenceList = []any{
			map[string]any{
				"artifact_type": "probe_telemetry",
				"sha256":        hex.EncodeToString(sum[:]),
				"data":          probeResult["telemetry"],
			},
		}
	}

	for idx, ev := range evidenceList {
		evMap, ok := ev.(map[string]any)
		if !ok {
			continue
		}
		artType, _ := evMap["artifact_type"].(string)
		if artType == "" {
			artType = "probe_evidence"
		}
		if len(artType) > 64 {
			artType = artType[:64]
		}

		metaBytes, err := json.Marshal(evMap["data"])
		if err != nil || len(metaBytes) == 0 {
			metaBytes = []byte("{}")
		}

		// Compute SHA-256 over the exact canonicalized JSON bytes streamed to WORM storage.
		// Retain any C-runner attestation digest separately if it differs due to JSON key ordering.
		streamSum := sha256.Sum256(metaBytes)
		streamDigest := hex.EncodeToString(streamSum[:])
		shaDigest, _ := evMap["sha256"].(string)
		if rawDigest, decErr := hex.DecodeString(shaDigest); decErr != nil || len(rawDigest) != 32 {
			shaDigest = streamDigest
		} else {
			shaDigest = hex.EncodeToString(rawDigest)
		}

		objKey := fmt.Sprintf("evidence/%s/%s/%02d_%s.json", campaignID, runUUID, idx, artType)
		storageBackend := "memory_dev"
		bucketName := store.DefaultS3Bucket
		if b := strings.TrimSpace(os.Getenv("RICO_S3_BUCKET")); b != "" {
			bucketName = b
		}
		s3ETag := streamDigest
		sizeBytes := int64(len(metaBytes))

		if ingester := s.getWORMIngester(poolCtx); ingester != nil {
			upRes, upErr := ingester.IngestEvidenceStream(poolCtx, runUUID, artType, bytes.NewReader(metaBytes), streamDigest)
			if upErr == nil && upRes != nil {
				storageBackend = "s3_worm"
				bucketName = upRes.BucketName
				objKey = upRes.ObjectKey
				if upRes.ETag != "" {
					s3ETag = upRes.ETag
				}
				sizeBytes = upRes.Size
				probeResult["worm_storage"] = "s3_worm"
				probeResult["worm_bucket"] = bucketName
				probeResult["worm_object_key"] = objKey
				probeResult["worm_etag"] = s3ETag
			} else if upErr != nil {
				s.logger.Printf("[WARN] MCP WORM upload failed for run %s: %v\n", runUUID, upErr)
				probeResult["worm_upload_error"] = upErr.Error()
				if strings.EqualFold(strings.TrimSpace(os.Getenv("RICO_WORM_STRICT")), "true") {
					probeResult["db_persisted"] = false
					probeResult["db_error"] = fmt.Sprintf("WORM strict upload failed: %v", upErr)
					return
				}
			}
		}

		artifact := &store.EvidenceArtifact{
			RunID:          runUUID,
			ArtifactType:   artType,
			StorageBackend: storageBackend,
			BucketName:     bucketName,
			ObjectKey:      objKey,
			ContentType:    "application/json",
			SizeBytes:      sizeBytes,
			S3ETag:         s3ETag,
			WORMLockMode:   "COMPLIANCE",
			SHA256Digest:   shaDigest,
			Metadata:       json.RawMessage(metaBytes),
		}
		if _, err := evidenceRepo.Create(poolCtx, artifact); err != nil {
			probeResult["db_persisted"] = false
			probeResult["db_error"] = err.Error()
			return
		}

		pubKeyHex, sigHex, err := s.tokenSigner.AttestDigest(shaDigest)
		if err != nil {
			probeResult["db_persisted"] = false
			probeResult["db_error"] = err.Error()
			return
		}

		eventType := fmt.Sprintf("PROBE:%s", pluginID)
		if len(eventType) > 64 {
			eventType = eventType[:64]
		}
		payloadStr := string(metaBytes)
		if _, err := ledgerSvc.RecordAttestedEvent(poolCtx, runUUID, eventType, shaDigest, &payloadStr, pubKeyHex, sigHex); err != nil {
			probeResult["db_persisted"] = false
			probeResult["db_error"] = err.Error()
			return
		}
	}

	// 4. Closed-Loop Bipartite Detection Correlation (detection_records + validation_runs)
	detRepo := repository.NewDetectionRepository(tx)
	rawVerdict, detVerdict, detSeverity := classifyClosedLoopTelemetryVerdict(probeResult)
	telemetryJSON, err := json.Marshal(probeResult["telemetry"])
	if err != nil || len(telemetryJSON) == 0 || string(telemetryJSON) == "null" {
		telemetryJSON = []byte("{}")
	}
	shortRun := runUUID
	if len(shortRun) > 8 {
		shortRun = shortRun[:8]
	}
	alertID := fmt.Sprintf("DET-%s-%s", pluginID, shortRun)
	if len(alertID) > 128 {
		alertID = alertID[:128]
	}
	matchedRule := fmt.Sprintf("rico.control.%s.%s", strings.ToLower(pluginID), strings.ToLower(rawVerdict))
	detRec := &store.DetectionRecord{
		RunID:        runUUID,
		Source:       "rico_in_situ_telemetry",
		AlertID:      alertID,
		AlertTitle:   fmt.Sprintf("[%s] Closed-Loop Security Control Evaluation (%s)", pluginID, rawVerdict),
		Severity:     detSeverity,
		Verdict:      detVerdict,
		DetectedAt:   finishedAt,
		LatencyMs:    int64(durMs),
		RawTelemetry: telemetryJSON,
		MatchedRule:  matchedRule,
	}
	if err := detRepo.Create(poolCtx, detRec); err == nil {
		dossierInput := fmt.Sprintf("%s:%s:1:%d:rico_in_situ_telemetry:%s:%s:%s:%d",
			runUUID, detVerdict, durMs, alertID, detSeverity, detVerdict, durMs)
		dossierSum := sha256.Sum256([]byte(dossierInput))
		dossierHash := hex.EncodeToString(dossierSum[:])
		if err := detRepo.UpdateRunDetectionVerdict(poolCtx, runUUID, detVerdict, dossierHash, finishedAt); err == nil {
			probeResult["detection_verdict"] = detVerdict
			probeResult["detection_dossier_hash"] = dossierHash
		}
	}

	if err := tx.Commit(poolCtx); err != nil {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = err.Error()
		return
	}

	probeResult["db_persisted"] = true
	probeResult["db_run_id"] = runUUID
	probeResult["run_id"] = runUUID
	probeResult["db_campaign_id"] = campaignID
}

func classifyClosedLoopTelemetryVerdict(probeResult map[string]any) (rawVerdict string, detVerdict string, severity string) {
	rawVerdict = "OBSERVED"
	if telMap, ok := probeResult["telemetry"].(map[string]any); ok {
		if v, ok := telMap["verdict"].(string); ok && strings.TrimSpace(v) != "" {
			rawVerdict = strings.TrimSpace(v)
		}
	}
	upper := strings.ToUpper(rawVerdict)
	switch {
	case strings.Contains(upper, "PROTECTED"),
		strings.Contains(upper, "BLOCKED"),
		strings.Contains(upper, "REJECTED"),
		strings.Contains(upper, "HARDENED"),
		strings.Contains(upper, "ENFORCED"),
		strings.Contains(upper, "RATE_LIMITED"),
		strings.Contains(upper, "SANITIZED"),
		strings.Contains(upper, "ISOLATED"),
		strings.Contains(upper, "DISABLED"),
		strings.Contains(upper, "LOCKED"),
		strings.Contains(upper, "READ_ONLY"),
		strings.Contains(upper, "FILTERED"):
		return rawVerdict, "BLOCKED", "MEDIUM"
	case strings.Contains(upper, "WRITABLE"),
		strings.Contains(upper, "EXPOSED"),
		strings.Contains(upper, "VULNERABLE"),
		strings.Contains(upper, "ACCEPTED"),
		strings.Contains(upper, "ALLOWED"),
		strings.Contains(upper, "BYPASSED"),
		strings.Contains(upper, "WEAK"),
		strings.Contains(upper, "PERMISSIVE"),
		strings.Contains(upper, "SPOOFABLE"):
		return rawVerdict, "MISSED", "HIGH"
	default:
		return rawVerdict, "DETECTED", "INFORMATIONAL"
	}
}

func (s *Server) getWORMIngester(ctx context.Context) *evidence.StreamingIngester {
	s.wormMu.Lock()
	defer s.wormMu.Unlock()

	if s.wormIngester != nil {
		if !s.wormBucketReady && s.wormStorage != nil {
			bCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := s.wormStorage.EnsureBucket(bCtx); err != nil {
				s.logger.Printf("[WARN] WORM EnsureBucket failed: %v\n", err)
			} else {
				s.wormBucketReady = true
			}
		}
		return s.wormIngester
	}

	if strings.TrimSpace(os.Getenv("RICO_S3_ENDPOINT")) == "" {
		return nil
	}
	cfg, err := store.LoadWORMConfigFromEnv()
	if err != nil {
		s.logger.Printf("[WARN] WORM env config invalid: %v\n", err)
		return nil
	}
	wClient, err := worm.NewWORMClient(cfg.ToWORMClientConfig())
	if err != nil {
		s.logger.Printf("[WARN] WORM client init failed: %v\n", err)
		return nil
	}
	bCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := wClient.EnsureBucket(bCtx); err != nil {
		s.logger.Printf("[WARN] WORM EnsureBucket(%s) failed: %v\n", cfg.Bucket, err)
	} else {
		s.wormBucketReady = true
	}
	s.wormStorage = wClient
	s.wormIngester = evidence.NewStreamingIngester(wClient, evidence.WORMStorageConfig{
		BucketName:    cfg.Bucket,
		Endpoint:      cfg.Endpoint,
		UseSSL:        cfg.UseSSL,
		RetentionDays: cfg.RetentionDays,
	})
	return s.wormIngester
}
