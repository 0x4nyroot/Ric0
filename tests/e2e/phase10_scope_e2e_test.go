package e2e

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/pkg/protocol"
)

// TestPhase10_E2E_ScopeEnforcementAndRevocation verifies end-to-end:
// 1. Host NIC IP mismatch fail-closed rejection over live Wire Protocol v3 TCP session.
// 2. In-band FRAME_SCOPE_REVOKE (0x1F) dispatch, FRAME_SCOPE_REVOKE_ACK (0x1E) confirmation,
//    and zero-residue clean termination of the C Ephemeral Runner.
func TestPhase10_E2E_ScopeEnforcementAndRevocation(t *testing.T) {
	// 1. Ensure C runner binary is built
	runnerBinPath := filepath.Join("..", "..", "..", "runner", "bin", "rico-runner")
	if _, err := os.Stat(runnerBinPath); os.IsNotExist(err) {
		cmd := exec.Command("make", "-C", filepath.Join("..", "..", "..", "runner"), "bin/rico-runner")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("skipping Phase 10 E2E test: unable to compile C runner: %v\nOutput: %s", err, string(out))
			return
		}
	}

	// 2. Generate Master Ed25519 Keypair
	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed to generate master Ed25519 keypair: %v", err)
	}
	masterPubHex := hex.EncodeToString(masterPub)

	signer, err := scope.NewTokenSigner(masterPriv)
	if err != nil {
		t.Fatalf("failed to create TokenSigner: %v", err)
	}

	// 3. Start Control Plane Wire Dispatcher
	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 5 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create WireDispatcher: %v", err)
	}

	sessionEstablished := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstablished <- s
	}, nil)

	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start WireDispatcher: %v", err)
	}
	defer disp.Stop()

	tcpPort := disp.Addr().(*net.TCPAddr).Port

	// 4. Start C Ephemeral Runner in network mode
	runnerCmd := exec.Command(runnerBinPath,
		"--server", "127.0.0.1",
		"--port", fmt.Sprintf("%d", tcpPort),
		"--stream-id", "1",
		"--cp-key", masterPubHex,
		"--timeout", "15",
	)

	var outputBuf []byte
	var cmdErr error
	cmdDone := make(chan struct{})

	go func() {
		defer close(cmdDone)
		outputBuf, cmdErr = runnerCmd.CombinedOutput()
	}()

	var session *orchestrator.WireSession
	select {
	case session = <-sessionEstablished:
		t.Logf("✓ [E2E PHASE 10] Wire session established with C Ephemeral Runner")
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for C runner session. Runner output: %s", string(outputBuf))
	}

	// =========================================================================
	// TEST 1: Host NIC IP Mismatch Fail-Closed Rejection
	// =========================================================================
	t.Run("HostNIC_Mismatch_Rejection", func(t *testing.T) {
		mismatchIP := "198.51.100.99" // RFC 5737 TEST-NET-2 not on host
		signedToken, _, err := signer.IssueToken(
			"task-mismatch-e2e-001",
			"scope-e2e-mismatch",
			mismatchIP,
			"plugin-security-audit",
			5*time.Minute,
		)
		if err != nil {
			t.Fatalf("failed to issue scope token: %v", err)
		}

		tokenBytes, err := json.Marshal(signedToken)
		if err != nil {
			t.Fatalf("failed to marshal signed token: %v", err)
		}

		task := &protocol.TaskAssignPayload{
			TaskID:           "task-mismatch-e2e-001",
			ScopeID:          "scope-e2e-mismatch",
			PluginID:         "plugin-security-audit",
			PayloadType:      "script",
			PayloadData:      []byte("echo 'should not execute'"),
			TimeoutSeconds:   10,
			SignedScopeToken: tokenBytes,
		}

		if err := session.SendTaskAssign(task); err != nil {
			t.Fatalf("failed to send task assign: %v", err)
		}

		// Runner must reply with TASK_ACK status REJECTED
		ack, err := session.ReceiveTaskAck()
		if err != nil {
			t.Fatalf("failed to receive task ack: %v", err)
		}

		if ack.Status != "REJECTED" {
			t.Fatalf("expected task ack status REJECTED, got: %s", ack.Status)
		}
		if !strings.Contains(ack.ErrorMessage, "target IP does not match local interface") {
			t.Fatalf("expected error message to mention interface mismatch, got: %s", ack.ErrorMessage)
		}
		t.Logf("✓ [E2E PHASE 10] Host NIC mismatch properly rejected fail-closed: %s", ack.ErrorMessage)
	})

	// =========================================================================
	// TEST 2: In-Band FRAME_SCOPE_REVOKE Killswitch & Zero-Residue Termination
	// =========================================================================
	t.Run("InBand_ScopeRevocation_Killswitch", func(t *testing.T) {
		revokePayload := &protocol.ScopeRevokePayload{
			TaskID:    "task-mismatch-e2e-001",
			ScopeID:   "scope-e2e-mismatch",
			Reason:    "Operator emergency in-band revocation test",
			RevokedAt: time.Now().UnixMicro(),
		}

		// Send encrypted FRAME_SCOPE_REVOKE (0x1F)
		if err := session.SendScopeRevoke(revokePayload); err != nil {
			t.Fatalf("failed to dispatch FRAME_SCOPE_REVOKE: %v", err)
		}

		// Runner must respond with FRAME_SCOPE_REVOKE_ACK (0x1E)
		revokeAck, err := session.ReceiveScopeRevokeAck()
		if err != nil {
			t.Fatalf("failed to receive scope revoke ack: %v", err)
		}

		if revokeAck.Status != "REVOKED" {
			t.Fatalf("expected revoke ack status REVOKED, got: %s", revokeAck.Status)
		}
		if !revokeAck.ResidualZero {
			t.Fatalf("expected residual_zero to be true, got false")
		}
		t.Logf("✓ [E2E PHASE 10] Runner confirmed scope revocation with residual_zero=%v", revokeAck.ResidualZero)

		// Wait for runner to terminate
		select {
		case <-cmdDone:
			t.Logf("✓ [E2E PHASE 10] Runner process terminated cleanly upon scope revocation (cmdErr: %v)", cmdErr)
		case <-time.After(5 * time.Second):
			_ = runnerCmd.Process.Kill()
			t.Fatalf("runner did not exit within timeout after scope revocation")
		}
	})
}
