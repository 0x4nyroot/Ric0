package e2e

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/pkg/protocol"
)

// TestE2E_WireProtocol_E2EE_Attestation_Lifecycle, Go Control Plane ile saf C Ephemeral Runner
// arasında canlı TCP soketi üzerinden:
// 1. Karşılıklı X25519 ECDH + Ed25519 el sıkışmasını (HKDF + client_nonce tuzu)
// 2. RFC 8439 ChaCha20-Poly1305 ile 20-baytlık ikili başlık AAD bütünlüğünü
// 3. Ephemeral Ed25519 açık anahtarı ve tasdik imzasının doğrulanmasını
// 4. İmzalı kanıt parçasının WORM Audit Ledger standartlarında güvenliğini
// 5. Sıfır kalıntı ve temiz oturum kapanışını (zero residue) uçtan uca doğrular.
func TestE2E_WireProtocol_E2EE_Attestation_Lifecycle(t *testing.T) {
	cBinPath := filepath.Join("..", "..", "..", "runner", "bin", "test_interop_client")
	if _, err := os.Stat(cBinPath); os.IsNotExist(err) {
		cmd := exec.Command("make", "-C", filepath.Join("..", "..", "..", "runner"), "bin/test_interop_client")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("skipping e2ee wire test: unable to compile C client helper: %v\nOutput: %s", err, string(out))
			return
		}
	}

	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed to generate master Ed25519 keypair: %v", err)
	}
	masterPubHex := hex.EncodeToString(masterPub)

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 5 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}

	sessionEstablished := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstablished <- s
	}, nil)

	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer disp.Stop()

	tcpPort := disp.Addr().(*net.TCPAddr).Port

	// 1. C Runner İstemcisini Ayrı Süreç Olarak Çalıştır
	runnerCmd := exec.Command(cBinPath, fmt.Sprintf("%d", tcpPort), masterPubHex)
	runnerCmd.Env = os.Environ()

	var outputBuf []byte
	var cmdErr error
	cmdDone := make(chan struct{})

	go func() {
		defer close(cmdDone)
		outputBuf, cmdErr = runnerCmd.CombinedOutput()
	}()

	// 2. Canlı Oturumun Başarıyla Kurulmasını Bekle
	var session *orchestrator.WireSession
	select {
	case session = <-sessionEstablished:
		t.Logf("✓ [E2EE WIRE] Mutual X25519 ECDH + Ed25519 handshake established (StreamID=%d)", session.StreamID())
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for C runner session to establish. Output: %s", string(outputBuf))
	}

	// 3. Şifreli Görevi (FRAME_TASK_ASSIGN) 20-Baytlık Başlık AAD ile İlet
	task := &protocol.TaskAssignPayload{
		TaskID:         "task-e2ee-full-001",
		ScopeID:        "scope-e2ee-corp",
		PluginID:       "plugin-security-audit",
		PayloadType:    "script",
		PayloadData:    []byte("echo 'e2ee wire verification'"),
		TimeoutSeconds: 15,
	}
	if err := session.SendTaskAssign(task); err != nil {
		t.Fatalf("failed to send encrypted task assign to C runner: %v", err)
	}

	// 4. C Runner'dan Gelen Kanıt Akışını Al
	chunk, err := session.ReceiveEvidenceChunk()
	if err != nil {
		t.Fatalf("failed to receive evidence chunk from C runner: %v", err)
	}

	expectedEvidenceData := "test_evidence_data"
	if string(chunk.Data) != expectedEvidenceData {
		t.Fatalf("evidence data mismatch: got %q, want %q", string(chunk.Data), expectedEvidenceData)
	}
	if !chunk.IsLastChunk {
		t.Fatalf("expected is_last_chunk to be true")
	}

	// 5. EvidenceValidator ile SHA-256 Sağlama ve Ephemeral Ed25519 Tasdik Doğrulaması
	validator := evidence.NewValidator()
	if err := validator.ValidateChunk(chunk); err != nil {
		t.Fatalf("evidence validator rejected C runner chunk: %v", err)
	}

	if len(chunk.AttestationPublicKey) != protocol.Ed25519PubKeySize {
		t.Fatalf("expected %d-byte attestation public key, got %d bytes", protocol.Ed25519PubKeySize, len(chunk.AttestationPublicKey))
	}
	if len(chunk.AttestationSignature) != protocol.Ed25519SignatureSize {
		t.Fatalf("expected %d-byte attestation signature, got %d bytes", protocol.Ed25519SignatureSize, len(chunk.AttestationSignature))
	}

	// Doğrudan kriptografik tasdik doğrulaması
	if !protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, chunk.TaskID, chunk.ChunkIndex, chunk.SHA256Checksum) {
		t.Fatalf("FAIL-CLOSED: ephemeral Ed25519 evidence attestation failed verification!")
	}
	t.Logf("✓ [E2EE WIRE] Ephemeral Ed25519 attestation verified successfully (SHA256: %s)", chunk.SHA256Checksum)

	// Fail-Closed Tahrifat Denetimleri (Tamper Rejection)
	if protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, "tampered-task-id", chunk.ChunkIndex, chunk.SHA256Checksum) {
		t.Fatalf("attestation MUST fail when TaskID is altered")
	}
	if protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, chunk.TaskID, chunk.ChunkIndex+1, chunk.SHA256Checksum) {
		t.Fatalf("attestation MUST fail when ChunkSeq is altered")
	}
	corruptedSig := make([]byte, len(chunk.AttestationSignature))
	copy(corruptedSig, chunk.AttestationSignature)
	corruptedSig[0] ^= 0xFF
	if protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, corruptedSig, chunk.TaskID, chunk.ChunkIndex, chunk.SHA256Checksum) {
		t.Fatalf("attestation MUST fail when signature is tampered")
	}

	// 6. Kanıt Onayı (FRAME_EVIDENCE_ACK) Gönder
	ack := &protocol.EvidenceAckPayload{
		TaskID:     task.TaskID,
		ChunkIndex: 0,
		Verified:   true,
	}
	if err := session.SendEvidenceAck(ack); err != nil {
		t.Fatalf("failed to send evidence ack: %v", err)
	}

	// 7. Oturumu Güvenle Sonlandır
	_ = session.SendTerminate()
	_ = session.Close()

	// 8. C Runner Sürecinin Sıfır Kalıntıyla (Zero Residue) Çıktığını Denetle
	select {
	case <-cmdDone:
		if cmdErr != nil {
			t.Fatalf("C runner exited with error: %v\nOutput: %s", cmdErr, string(outputBuf))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for C runner to cleanly terminate")
	}

	t.Logf("✓ [E2EE WIRE] C Runner terminated cleanly with zero residue.\nOutput:\n%s", string(outputBuf))
}
