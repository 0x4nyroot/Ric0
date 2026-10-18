package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

func TestE2E_PluginExecution_LiveTCP_WithWORMChaining(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Setup in-memory WORM ledger and evidence repositories
	ledgerRepo := newMemoryAuditLedgerRepo()
	ledgerSvc := evidence.NewLedgerService(ledgerRepo)
	if _, err := ledgerSvc.EnsureGenesis(ctx); err != nil {
		t.Fatalf("failed ensuring ledger genesis: %v", err)
	}

	evRepo := newMockEvidenceArtifactRepo()
	pluginEvidenceIngester := evidence.NewPluginEvidenceIngester(evRepo, ledgerSvc)

	// 2. Setup Orchestrator, Registry, Bundler, and Token Binder
	orch, scopeRepo, _ := setupTestOrchestrator(t)
	scopeRepo.scopes["scope-e2e-01"] = &store.Scope{
		ID:           "scope-e2e-01",
		AllowedCIDRs: []string{"192.168.1.0/24"},
	}

	reg := pluginengine.NewPluginRegistry()
	bundler := pluginengine.NewPluginBundler()
	binder, err := pluginengine.NewPluginTokenBinder(orch.tokenSigner)
	if err != nil {
		t.Fatalf("failed creating token binder: %v", err)
	}

	// 3. Register real T1082 plugin from plugins/discovery/t1082_system_info
	projectRoot, _ := filepath.Abs("../../../")
	t1082Dir := filepath.Join(projectRoot, "plugins", "discovery", "t1082_system_info")
	yamlPath := filepath.Join(t1082Dir, "plugin.yaml")
	pyPath := filepath.Join(t1082Dir, "plugin.py")

	yamlBytes, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatalf("failed reading real T1082 yaml: %v", err)
	}
	m, err := manifest.ParseYAMLStrict(yamlBytes)
	if err != nil {
		t.Fatalf("failed parsing real T1082 manifest: %v", err)
	}

	if err := reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m,
		Dir:      t1082Dir,
		PyPath:   pyPath,
		YamlPath: yamlPath,
		Checksum: "4444555566667777888899990000111144445555666677778888999900001111",
	}); err != nil {
		t.Fatalf("failed registering T1082 plugin: %v", err)
	}

	pipeline, err := NewPluginValidationPipeline(PluginPipelineConfig{
		Registry:     reg,
		Bundler:      bundler,
		TokenBinder:  binder,
		Orchestrator: orch,
	})
	if err != nil {
		t.Fatalf("failed creating pipeline: %v", err)
	}

	// 4. Create live TCP wire session representing active C Runner connection
	targetIP := "192.168.1.75"
	session, clientCodec, sessionKey, cleanupSession := createLiveTCPSessionPair(t, targetIP)
	defer cleanupSession()

	orch.dispatcher.RegisterSession(session)

	// 5. Client runner mock loop in background
	go func() {
		frame, err := clientCodec.ReadFrame()
		if err != nil {
			return
		}
		if frame.Header.FrameType != protocol.FrameTaskAssign {
			return
		}

		// Decrypt payload
		decrypted, err := protocol.DecryptPayload(sessionKey, frame.Header.Nonce[:], frame.Payload, frame.Tag, nil)
		if err != nil {
			return
		}

		assignPayload, err := protocol.DecodeJSON[protocol.TaskAssignPayload](decrypted)
		if err != nil {
			return
		}

		// Send TASK_ACK (ACCEPTED)
		taskAck := &protocol.TaskAckPayload{
			TaskID: assignPayload.TaskID,
			Status: "ACCEPTED",
		}
		ackBytes, _ := protocol.EncodeJSON(taskAck)
		nonceAck := protocol.ConstructRFC8439Nonce(uint32(frame.Header.StreamID), true, 1)
		cipherAck, tagAck, err := protocol.EncryptPayload(sessionKey, nonceAck[:], ackBytes, nil)
		if err != nil {
			return
		}
		frameAck := protocol.NewEncryptedFrame(protocol.FrameTaskAck, frame.Header.StreamID, 1, nonceAck, cipherAck, tagAck, 0)
		_ = clientCodec.WriteFrame(frameAck)

		// Send realistic Python ValidationResult evidence
		simulatedEvidenceJSON := []byte(`{
			"plugin_id": "plugin-mitre-t1082-sysinfo",
			"status": "SUCCESS",
			"start_time": 100.0,
			"end_time": 100.2,
			"duration_ms": 200.0,
			"cleanup_success": true,
			"system_residue_detected": false,
			"message": "",
			"evidence": [
				{
					"artifact_type": "stdout",
					"identifier": "uname_enumeration",
					"sha256": "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f",
					"data": {"output": "Linux 6.14.0 x86_64"}
				}
			]
		}`)

		// Ingest evidence into plugin ingester & WORM ledger
		_, _ = pluginEvidenceIngester.IngestPluginValidationResult(ctx, assignPayload.TaskID, simulatedEvidenceJSON)
	}()

	// 6. Dispatch plugin validation via pipeline
	req := PluginValidationRequest{
		CampaignID: "camp-e2e-01",
		TargetID:   "target-e2e-01",
		ScopeID:    "scope-e2e-01",
		TargetIP:   targetIP,
		PluginID:   "plugin-mitre-t1082-sysinfo",
		Priority:   jobqueue.PriorityHigh,
		Parameters: map[string]interface{}{"inspect_cpu_info": true},
		Timeout:    10 * time.Second,
	}

	result, err := pipeline.PrepareAndDispatch(ctx, req)
	if err != nil {
		t.Fatalf("failed preparing and dispatching plugin: %v", err)
	}

	if result.CurrentState != statemachine.StateQueued {
		t.Fatalf("expected state QUEUED, got: %v", result.CurrentState)
	}
	if len(result.BundleSHA256) != 64 {
		t.Fatalf("expected 64-char bundle hash, got: %s", result.BundleSHA256)
	}

	// 7. Execute staged job via Orchestrator Worker Execution
	job, err := orch.queue.Pop(ctx)
	if err != nil {
		t.Fatalf("failed popping staged job: %v", err)
	}

	if err := orch.ExecuteJob(ctx, job); err != nil {
		t.Fatalf("failed executing job over live TCP: %v", err)
	}

	// 8. Verify WORM audit ledger integrity
	time.Sleep(50 * time.Millisecond)
	count, err := ledgerRepo.CountBlocks(ctx)
	if err != nil {
		t.Fatalf("failed counting ledger blocks: %v", err)
	}
	if count < 2 {
		t.Fatalf("expected at least 2 ledger blocks (Genesis + Evidence), got: %d", count)
	}

	// Verify cryptographic hash chaining
	if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		t.Fatalf("WORM ledger chain invalid: %v", err)
	}
}
