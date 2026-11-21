package e2e

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/pkg/protocol"
)

func generateMasterKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("failed to generate Ed25519 master key: %v", err)
	}
	return pub, priv
}

// TestInterop_Loopback_GoServer_GoClient, canlı TCP döngüsünde tam el sıkışma,
// şifreli görev aktarımı ve kanıt doğrulamasını uçtan uca test eder.
func TestInterop_Loopback_GoServer_GoClient(t *testing.T) {
	masterPub, masterPriv := generateMasterKey(t)

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 3 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}

	establishedChan := make(chan *orchestrator.WireSession, 1)
	closedChan := make(chan *orchestrator.WireSession, 1)

	disp.SetHooks(
		func(s *orchestrator.WireSession) { establishedChan <- s },
		func(s *orchestrator.WireSession) { closedChan <- s },
	)

	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer disp.Stop()

	serverAddr := disp.Addr().String()

	// 1. Go İstemcisi TCP Bağlantısı
	conn, err := net.DialTimeout("tcp", serverAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("client connection failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)
	clientSession, err := protocol.NewClientHandshakeSession(masterPub)
	if err != nil {
		t.Fatalf("failed to create client handshake session: %v", err)
	}

	// 2. FRAME_HANDSHAKE_INIT
	initFrame, err := clientSession.BuildInitFrame(1)
	if err != nil {
		t.Fatalf("failed to build init frame: %v", err)
	}
	if err := codec.WriteFrame(initFrame); err != nil {
		t.Fatalf("failed to write init frame: %v", err)
	}

	// 3. FRAME_HANDSHAKE_RESP
	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("failed to read resp frame: %v", err)
	}
	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("failed to handle resp frame: %v", err)
	}

	// 4. FRAME_SESSION_ESTABLISHED
	estabFrame, err := clientSession.BuildEstablishedFrame(1)
	if err != nil {
		t.Fatalf("failed to build established frame: %v", err)
	}
	if err := codec.WriteFrame(estabFrame); err != nil {
		t.Fatalf("failed to write established frame: %v", err)
	}

	// 5. Sunucunun Oturumu Kabulü
	var serverSession *orchestrator.WireSession
	select {
	case serverSession = <-establishedChan:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server session establishment")
	}

	if disp.ActiveSessionCount() != 1 {
		t.Fatalf("expected 1 active session, got %d", disp.ActiveSessionCount())
	}

	// 6. Sunucu -> Görev Dağıtımı (FRAME_TASK_ASSIGN)
	task := &protocol.TaskAssignPayload{
		TaskID:         "task-interop-audit-01",
		ScopeID:        "scope-dev",
		PluginID:       "probe-linux-privesc",
		PayloadType:    "script",
		PayloadData:    []byte("id && uname -a"),
		TimeoutSeconds: 30,
	}
	if err := serverSession.SendTaskAssign(task); err != nil {
		t.Fatalf("failed to send task assign: %v", err)
	}

	// 7. İstemci Görevi Alır ve Çözer
	clientTaskFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("failed to read task frame: %v", err)
	}
	decryptedTask, err := protocol.DecryptFrame(clientTaskFrame, clientSession.SessionKey())
	if err != nil {
		t.Fatalf("failed to decrypt task payload: %v", err)
	}
	decodedTask, err := protocol.DecodeJSON[protocol.TaskAssignPayload](decryptedTask)
	if err != nil {
		t.Fatalf("failed to decode task json: %v", err)
	}
	if decodedTask.TaskID != task.TaskID {
		t.Fatalf("task id mismatch: got %s, want %s", decodedTask.TaskID, task.TaskID)
	}

	// 8. İstemci -> Kanıt Akışı (FRAME_EVIDENCE_STREAM)
	evidenceData := []byte("uid=0(root) gid=0(root) groups=0(root)")
	chunk := &protocol.EvidenceChunkPayload{
		TaskID:      task.TaskID,
		ChunkIndex:  0,
		TotalChunks: 1,
		IsLastChunk: true,
		Data:        evidenceData,
	}
	evidenceFrame, err := protocol.BuildEvidenceChunkFrame(1, 10, chunk, clientSession.SessionKey())
	if err != nil {
		t.Fatalf("failed to build evidence frame: %v", err)
	}
	if err := codec.WriteFrame(evidenceFrame); err != nil {
		t.Fatalf("failed to write evidence frame: %v", err)
	}

	// 9. Sunucu Kanıtı Alır ve Doğrular
	receivedChunk, err := serverSession.ReceiveEvidenceChunk()
	if err != nil {
		t.Fatalf("server failed to receive evidence chunk: %v", err)
	}
	if string(receivedChunk.Data) != string(evidenceData) {
		t.Fatalf("evidence data mismatch: got %s, want %s", string(receivedChunk.Data), string(evidenceData))
	}

	// 10. Sunucu -> Kanıt Onayı (FRAME_EVIDENCE_ACK)
	ack := &protocol.EvidenceAckPayload{
		TaskID:     task.TaskID,
		ChunkIndex: 0,
		Verified:   true,
	}
	if err := serverSession.SendEvidenceAck(ack); err != nil {
		t.Fatalf("failed to send evidence ack: %v", err)
	}

	// 11. Kapanış ve Temiz Çıkış
	if err := serverSession.SendTerminate(); err != nil {
		t.Fatalf("failed to send terminate: %v", err)
	}
	serverSession.Close()

	select {
	case <-closedChan:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for session close hook")
	}

	if disp.ActiveSessionCount() != 0 {
		t.Fatalf("expected 0 active sessions after close, got %d", disp.ActiveSessionCount())
	}
}

// TestInterop_ConcurrentStress_GoClients, birden fazla istemcinin aynı anda
// TCP üzerinden el sıkışıp şifreli çerçeveler aktarmasını data race ve deadlock olmaksızın test eder.
func TestInterop_ConcurrentStress_GoClients(t *testing.T) {
	masterPub, masterPriv := generateMasterKey(t)

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 5 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}
	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer disp.Stop()

	serverAddr := disp.Addr().String()
	const numClients = 20
	var wg sync.WaitGroup
	wg.Add(numClients)

	for i := 0; i < numClients; i++ {
		go func(clientID int) {
			defer wg.Done()

			conn, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
			if err != nil {
				t.Errorf("client %d connect error: %v", clientID, err)
				return
			}
			defer conn.Close()

			codec := protocol.NewStreamCodec(conn)
			clientSession, err := protocol.NewClientHandshakeSession(masterPub)
			if err != nil {
				t.Errorf("client %d session error: %v", clientID, err)
				return
			}

			streamID := uint16(clientID + 1)
			initFrame, err := clientSession.BuildInitFrame(streamID)
			if err != nil {
				t.Errorf("client %d init frame error: %v", clientID, err)
				return
			}
			if err := codec.WriteFrame(initFrame); err != nil {
				t.Errorf("client %d write init error: %v", clientID, err)
				return
			}

			respFrame, err := codec.ReadFrame()
			if err != nil {
				t.Errorf("client %d read resp error: %v", clientID, err)
				return
			}
			if err := clientSession.HandleResp(respFrame); err != nil {
				t.Errorf("client %d handle resp error: %v", clientID, err)
				return
			}

			estabFrame, err := clientSession.BuildEstablishedFrame(streamID)
			if err != nil {
				t.Errorf("client %d estab frame error: %v", clientID, err)
				return
			}
			if err := codec.WriteFrame(estabFrame); err != nil {
				t.Errorf("client %d write estab error: %v", clientID, err)
				return
			}

			// Şifreli echo/heartbeat alışverişi
			nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, 1)
			pingFrame := protocol.NewEncryptedFrame(protocol.FrameHeartbeat, streamID, 1, nonce, nil, nil, 0)
			if err := protocol.EncryptFrame(pingFrame, []byte("PING"), clientSession.SessionKey()); err != nil {
				t.Errorf("client %d encrypt error: %v", clientID, err)
				return
			}
			if err := codec.WriteFrame(pingFrame); err != nil {
				t.Errorf("client %d write ping error: %v", clientID, err)
				return
			}
		}(i)
	}

	wg.Wait()
}

// TestInterop_AntiReplay_TCP, ağ üzerinden yakalanan bir çerçevenin ikinci kez
// enjekte edilmesi durumunda anti-replay mekanizmasının fail-closed düşürdüğünü doğrular.
func TestInterop_AntiReplay_TCP(t *testing.T) {
	masterPub, masterPriv := generateMasterKey(t)

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 3 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}

	sessionChan := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) { sessionChan <- s }, nil)

	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer disp.Stop()

	conn, err := net.Dial("tcp", disp.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)
	clientSession, _ := protocol.NewClientHandshakeSession(masterPub)
	initFrame, _ := clientSession.BuildInitFrame(5)
	_ = codec.WriteFrame(initFrame)
	respFrame, _ := codec.ReadFrame()
	_ = clientSession.HandleResp(respFrame)
	estabFrame, _ := clientSession.BuildEstablishedFrame(5)
	_ = codec.WriteFrame(estabFrame)

	serverSession := <-sessionChan

	// 1. Geçerli şifreli çerçeve gönderimi (Seq=10)
	nonce := protocol.ConstructRFC8439Nonce(5, true, 10)
	frame := protocol.NewEncryptedFrame(protocol.FrameHeartbeat, 5, 10, nonce, nil, nil, 0)
	if err := protocol.EncryptFrame(frame, []byte("TEST_PAYLOAD"), clientSession.SessionKey()); err != nil {
		t.Fatalf("encrypt frame error: %v", err)
	}

	if err := codec.WriteFrame(frame); err != nil {
		t.Fatalf("write frame error: %v", err)
	}

	_, plain1, err := serverSession.ReceiveEncrypted()
	if err != nil {
		t.Fatalf("server receive error: %v", err)
	}
	if string(plain1) != "TEST_PAYLOAD" {
		t.Fatalf("unexpected plaintext: %s", string(plain1))
	}

	// 2. Replay Saldırısı: Birebir aynı çerçeveyi tekrar gönder
	if err := codec.WriteFrame(frame); err != nil {
		t.Fatalf("write replay frame error: %v", err)
	}

	_, _, err = serverSession.ReceiveEncrypted()
	if err == nil {
		t.Fatal("expected replay attack rejection, but frame was accepted")
	}
}

// TestInterop_MITM_TamperedSignatureRejection, aradaki saldırganın sunucu imzasını
// tahrif etmesi halinde istemcinin fail-closed olarak bağlantıyı reddettiğini kanıtlar.
func TestInterop_MITM_TamperedSignatureRejection(t *testing.T) {
	masterPub, masterPriv := generateMasterKey(t)

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 3 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}
	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer disp.Stop()

	conn, err := net.Dial("tcp", disp.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)
	clientSession, _ := protocol.NewClientHandshakeSession(masterPub)
	initFrame, _ := clientSession.BuildInitFrame(1)
	_ = codec.WriteFrame(initFrame)

	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("read resp frame error: %v", err)
	}

	// MITM Saldırganı: İmzayı tahrif et (son baytı değiştir)
	respFrame.Payload[len(respFrame.Payload)-1] ^= 0xFF

	err = clientSession.HandleResp(respFrame)
	if err == nil {
		t.Fatal("expected fail-closed signature verification error, but verification succeeded")
	}
	if clientSession.State() != protocol.StateFailed {
		t.Fatalf("expected state FAILED, got %s", clientSession.State())
	}
}

// TestInterop_EmergencyAbort_Broadcast, acil durum anında tüm bağlı oturumlara
// eşzamanlı olarak FRAME_ABORT_EMERGENCY yayınlandığını doğrular.
func TestInterop_EmergencyAbort_Broadcast(t *testing.T) {
	masterPub, masterPriv := generateMasterKey(t)

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    masterPriv,
		HandshakeTimeout: 3 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}
	if err := disp.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer disp.Stop()

	const numClients = 3
	var conns []net.Conn
	var codecs []*protocol.StreamCodec

	for i := 0; i < numClients; i++ {
		c, err := net.Dial("tcp", disp.Addr().String())
		if err != nil {
			t.Fatalf("dial error: %v", err)
		}
		conns = append(conns, c)
		cdc := protocol.NewStreamCodec(c)
		codecs = append(codecs, cdc)

		sess, _ := protocol.NewClientHandshakeSession(masterPub)
		initF, _ := sess.BuildInitFrame(uint16(i + 1))
		_ = cdc.WriteFrame(initF)
		respF, _ := cdc.ReadFrame()
		_ = sess.HandleResp(respF)
		estF, _ := sess.BuildEstablishedFrame(uint16(i + 1))
		_ = cdc.WriteFrame(estF)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	// Oturumların bağlanması için kısa bekleme
	time.Sleep(100 * time.Millisecond)
	if disp.ActiveSessionCount() != numClients {
		t.Fatalf("expected %d sessions, got %d", numClients, disp.ActiveSessionCount())
	}

	// Acil Durum Killswitch Yayını
	disp.BroadcastAbortEmergency()

	// Her istemcinin FRAME_ABORT_EMERGENCY çerçevesini aldığını doğrula
	for i := 0; i < numClients; i++ {
		frame, err := codecs[i].ReadFrame()
		if err != nil {
			t.Fatalf("client %d failed to read emergency frame: %v", i, err)
		}
		if frame.Header.FrameType != protocol.FrameAbortEmergency {
			t.Fatalf("client %d expected FRAME_ABORT_EMERGENCY (0x0F), got 0x%02X", i, frame.Header.FrameType)
		}
		if (frame.Header.Flags & protocol.FlagEmergencyAbort) == 0 {
			t.Fatalf("client %d expected FlagEmergencyAbort flag set", i)
		}
	}
}

// TestInterop_LiveTCP_CrossLanguage_CRunner, Go Control Plane sunucusu ile
// saf C dilinde yazılmış Ephemeral Runner istemcisinin canlı TCP soketi üzerinden
// uçtan uca haberleştiğini, karşılıklı X25519/Ed25519 el sıkışmasını tamamladığını
// ve şifreli kanıt alışverişini sıfır hata ile gerçekleştirdiğini ampirik olarak kanıtlar.
func TestInterop_LiveTCP_CrossLanguage_CRunner(t *testing.T) {
	// 1. C Runner interop ikili dosyasının varlığını kontrol et
	cBinPath := filepath.Join("..", "..", "..", "runner", "bin", "test_interop_client")
	if _, err := os.Stat(cBinPath); os.IsNotExist(err) {
		// Bulunamazsa derlemeyi dene
		cmd := exec.Command("make", "-C", filepath.Join("..", "..", "..", "runner"), "bin/test_interop_client")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("skipping cross-language test: unable to compile C client helper: %v\nOutput: %s", err, string(out))
			return
		}
	}

	masterPub, masterPriv := generateMasterKey(t)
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

	// 2. C Runner İstemcisini Ayrı Süreçte Başlat
	runnerCmd := exec.Command(cBinPath, fmt.Sprintf("%d", tcpPort), masterPubHex)
	runnerCmd.Env = os.Environ()

	var outputBuf []byte
	var cmdErr error
	cmdDone := make(chan struct{})

	go func() {
		defer close(cmdDone)
		outputBuf, cmdErr = runnerCmd.CombinedOutput()
	}()

	// 3. Sunucu Tarafında Oturumun Açılmasını Bekle
	var session *orchestrator.WireSession
	select {
	case session = <-sessionEstablished:
		t.Logf("✓ C Runner successfully connected and authenticated via X25519 + Ed25519 handshake (StreamID=%d)", session.StreamID())
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for C runner session to establish. Output: %s", string(outputBuf))
	}

	// 4. C Runner'a Şifreli Görev Gönder
	task := &protocol.TaskAssignPayload{
		TaskID:         "task-interop-001",
		ScopeID:        "scope-interop",
		PluginID:       "plugin-audit-01",
		PayloadType:    "script",
		PayloadData:    []byte("echo 'interop ok'"),
		TimeoutSeconds: 15,
	}
	if err := session.SendTaskAssign(task); err != nil {
		t.Fatalf("failed to send task assign to C runner: %v", err)
	}

	// 5. C Runner'dan Şifreli Kanıtı Oku ve SHA-256 Sağlamasını Doğrula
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
	t.Logf("✓ Received cryptographically verified evidence chunk from C runner (SHA256: %s)", chunk.SHA256Checksum)

	// 5.b Ephemeral Ed25519 Kanıt Tasdik İmzasını (Attestation) Doğrula
	if len(chunk.AttestationPublicKey) != protocol.Ed25519PubKeySize {
		t.Fatalf("expected 32-byte attestation public key, got %d bytes", len(chunk.AttestationPublicKey))
	}
	if len(chunk.AttestationSignature) != protocol.Ed25519SignatureSize {
		t.Fatalf("expected 64-byte attestation signature, got %d bytes", len(chunk.AttestationSignature))
	}
	if !protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, chunk.TaskID, chunk.ChunkIndex, chunk.SHA256Checksum) {
		t.Fatalf("ephemeral Ed25519 evidence attestation signature failed verification!")
	}
	if protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, "task-tampered", chunk.ChunkIndex, chunk.SHA256Checksum) {
		t.Fatalf("attestation must fail when task_id is tampered")
	}
	if protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, chunk.TaskID, chunk.ChunkIndex+1, chunk.SHA256Checksum) {
		t.Fatalf("attestation must fail when chunk_index is tampered")
	}
	t.Logf("✓ Verified ephemeral Ed25519 attestation signature from C runner!")

	// 6. Kanıt Onayı Gönder ve Oturumu Kapat
	ack := &protocol.EvidenceAckPayload{
		TaskID:     task.TaskID,
		ChunkIndex: 0,
		Verified:   true,
	}
	if err := session.SendEvidenceAck(ack); err != nil {
		t.Fatalf("failed to send evidence ack: %v", err)
	}

	_ = session.SendTerminate()
	_ = session.Close()

	// 7. C Runner Sürecinin Başarıyla ve Sıfır Kalıntıyla Çıkışını Doğrula
	select {
	case <-cmdDone:
		if cmdErr != nil {
			t.Fatalf("C runner process exited with error: %v\nOutput:\n%s", cmdErr, string(outputBuf))
		}
	case <-time.After(5 * time.Second):
		_ = runnerCmd.Process.Kill()
		t.Fatalf("C runner process hung after session termination\nOutput:\n%s", string(outputBuf))
	}

	t.Logf("✓ C Runner output:\n%s", string(outputBuf))
	t.Logf("✓ Cross-language Go Control Plane <-> C Ephemeral Runner TCP interop 100%% verified.")
}

// TestInterop_LiveWebSocket_CRunner_EndToEnd validates live cross-language execution of
// bin/rico-runner --websocket (direct and chained behind an authenticated HTTP CONNECT proxy,
// in both CLI flag orderings) against Go's ReverseConnectionGateway + WireDispatcher.
func TestInterop_LiveWebSocket_CRunner_EndToEnd(t *testing.T) {
	runnerBinPath := filepath.Join("..", "..", "..", "runner", "bin", "rico-runner")
	if _, err := os.Stat(runnerBinPath); os.IsNotExist(err) {
		cmd := exec.Command("make", "-C", filepath.Join("..", "..", "..", "runner"), "bin/rico-runner")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("unable to compile C runner binary: %v\nOutput: %s", err, string(out))
		}
	}

	subtests := []struct {
		name           string
		useProxy       bool
		wsBeforeProxy  bool
		streamID       uint32
		taskID         string
	}{
		{
			name:     "Direct_WebSocket",
			useProxy: false,
			streamID: 17,
			taskID:   "task-ws-direct-01",
		},
		{
			name:          "ProxyFirst_Then_WebSocket",
			useProxy:      true,
			wsBeforeProxy: false,
			streamID:      18,
			taskID:        "task-ws-proxy-first-02",
		},
		{
			name:          "WebSocketFirst_Then_Proxy",
			useProxy:      true,
			wsBeforeProxy: true,
			streamID:      19,
			taskID:        "task-ws-flag-order-03",
		},
	}

	for _, tc := range subtests {
		t.Run(tc.name, func(t *testing.T) {
			masterPub, masterPriv := generateMasterKey(t)
			masterPubHex := hex.EncodeToString(masterPub)

			signer, err := scope.NewTokenSigner(masterPriv)
			if err != nil {
				t.Fatalf("failed to create TokenSigner: %v", err)
			}

			disp, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
				ListenAddr:       "127.0.0.1:0",
				MasterPrivKey:    masterPriv,
				HandshakeTimeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatalf("failed to create dispatcher: %v", err)
			}
			sessionEstablished := make(chan *orchestrator.WireSession, 1)
			disp.SetHooks(func(s *orchestrator.WireSession) {
				select {
				case sessionEstablished <- s:
				default:
				}
			}, nil)
			if err := disp.Start(); err != nil {
				t.Fatalf("failed to start dispatcher: %v", err)
			}
			defer disp.Stop()

			gateway, err := orchestrator.NewReverseConnectionGateway(orchestrator.ReverseGatewayConfig{
				ListenAddr: "127.0.0.1:0",
				Mode:       orchestrator.ReverseModeWebSocket,
				WSPath:     "/wire/v3",
			}, disp)
			if err != nil {
				t.Fatalf("failed to create WebSocket reverse gateway: %v", err)
			}
			if err := gateway.Start(); err != nil {
				t.Fatalf("failed to start WebSocket reverse gateway: %v", err)
			}
			defer gateway.Close()

			_, gwPort, err := net.SplitHostPort(gateway.Addr().String())
			if err != nil {
				t.Fatalf("invalid gateway addr %s: %v", gateway.Addr().String(), err)
			}

			args := []string{
				"--server", "127.0.0.1",
				"--port", gwPort,
				"--stream-id", fmt.Sprintf("%d", tc.streamID),
				"--cp-key", masterPubHex,
				"--scope-key", masterPubHex,
				"--ws-path", "/wire/v3",
				"--timeout", "10",
			}

			if tc.useProxy {
				proxy, err := protocol.NewHTTPConnectProxySimulator("127.0.0.1:0", "dmz_runner", "corp_secret")
				if err != nil {
					t.Fatalf("failed to start proxy simulator: %v", err)
				}
				defer proxy.Close()
				_, proxyPort, err := net.SplitHostPort(proxy.Addr().String())
				if err != nil {
					t.Fatalf("invalid proxy addr: %v", err)
				}
				proxyArgs := []string{"--proxy-host", "127.0.0.1", "--proxy-port", proxyPort, "--proxy-auth", "dmz_runner:corp_secret"}
				if tc.wsBeforeProxy {
					args = append(args, "--websocket")
					args = append(args, proxyArgs...)
				} else {
					args = append(args, proxyArgs...)
					args = append(args, "--websocket")
				}
			} else {
				args = append(args, "--websocket")
			}

			runnerCmd := exec.Command(runnerBinPath, args...)
			runnerCmd.Env = os.Environ()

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
			case <-time.After(5 * time.Second):
				_ = runnerCmd.Process.Kill()
				<-cmdDone
				t.Fatalf("timed out waiting for C runner WebSocket session (mode=%s): %s", tc.name, string(outputBuf))
			}

			signedToken, _, err := signer.IssueToken(
				tc.taskID,
				"scope-ws-e2e",
				"127.0.0.1",
				"plugin-mitre-t1082-sysinfo",
				5*time.Minute,
			)
			if err != nil {
				t.Fatalf("failed to issue scope token: %v", err)
			}
			tokenBytes, err := json.Marshal(signedToken)
			if err != nil {
				t.Fatalf("failed to marshal scope token: %v", err)
			}

			task := &protocol.TaskAssignPayload{
				TaskID:           tc.taskID,
				ScopeID:          "scope-ws-e2e",
				PluginID:         "plugin-mitre-t1082-sysinfo",
				PayloadType:      "native",
				TimeoutSeconds:   10,
				SignedScopeToken: tokenBytes,
			}
			if err := session.SendTaskAssign(task); err != nil {
				t.Fatalf("SendTaskAssign over WebSocket failed: %v", err)
			}

			taskAck, err := session.ReceiveTaskAck()
			if err != nil {
				t.Fatalf("ReceiveTaskAck over WebSocket failed: %v", err)
			}
			if taskAck.Status != "ACCEPTED" {
				t.Fatalf("expected ACCEPTED TaskAck, got %s (%s)", taskAck.Status, taskAck.ErrorMessage)
			}

			chunk, err := session.ReceiveEvidenceChunk()
			if err != nil {
				t.Fatalf("ReceiveEvidenceChunk over WebSocket failed: %v", err)
			}
			if len(chunk.Data) == 0 || !strings.Contains(string(chunk.Data), "plugin-mitre-t1082-sysinfo") {
				t.Fatalf("unexpected evidence payload over WebSocket: %q", string(chunk.Data))
			}
			if !chunk.IsLastChunk {
				t.Fatalf("expected IsLastChunk=true")
			}
			if !protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, chunk.TaskID, chunk.ChunkIndex, chunk.SHA256Checksum) {
				t.Fatalf("evidence attestation verification failed over WebSocket")
			}

			if err := session.SendCleanupOrder(); err != nil {
				t.Fatalf("SendCleanupOrder over WebSocket failed: %v", err)
			}
			cleanAck, err := session.ReceiveCleanupAck()
			if err != nil {
				t.Fatalf("ReceiveCleanupAck over WebSocket failed: %v", err)
			}
			if !cleanAck.Success || !cleanAck.ResidualZero {
				t.Fatalf("expected zero-residue CleanupAck, got %+v", cleanAck)
			}

			_ = session.SendTerminate()
			_ = session.Close()

			select {
			case <-cmdDone:
				if cmdErr != nil {
					t.Fatalf("rico-runner --websocket exited with error: %v\nOutput:\n%s", cmdErr, string(outputBuf))
				}
			case <-time.After(5 * time.Second):
				_ = runnerCmd.Process.Kill()
				<-cmdDone
				t.Fatalf("rico-runner --websocket hung after FRAME_TERMINATE\nOutput:\n%s", string(outputBuf))
			}
		})
	}
}
