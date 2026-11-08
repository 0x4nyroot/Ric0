package orchestrator_test

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/pkg/protocol"
)

// TestWireDispatcher_StartAndStop, TCP dinleyicisinin dinamik portta (:0)
// başlatılıp temiz biçimde durdurulduğunu doğrular.
func TestWireDispatcher_StartAndStop(t *testing.T) {
	_, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate master key: %v", err)
	}

	cfg := orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 2 * time.Second,
	}

	disp, err := orchestrator.NewWireDispatcher(cfg)
	if err != nil {
		t.Fatalf("NewWireDispatcher failed: %v", err)
	}

	if err := disp.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	addr := disp.Addr()
	if addr == nil {
		t.Fatalf("Dispatcher Addr should not be nil")
	}

	if disp.ActiveSessionCount() != 0 {
		t.Errorf("Expected 0 active sessions, got %d", disp.ActiveSessionCount())
	}

	if err := disp.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
}

// TestWireDispatcher_FullHandshakeAndTaskDispatch, bir istemcinin TCP üzerinden
// bağlanıp el sıkışmayı tamamladığını, sunucunun şifreli görev atadığını ve
// iki yönlü ChaCha20-Poly1305 iletişimini doğrular.
func TestWireDispatcher_FullHandshakeAndTaskDispatch(t *testing.T) {
	pub, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate master key: %v", err)
	}

	disp, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWireDispatcher failed: %v", err)
	}

	sessionEstChan := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstChan <- s
	}, nil)

	if err := disp.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer disp.Stop()

	// 1. İstemci TCP Soketi Aç
	conn, err := net.Dial("tcp", disp.Addr().String())
	if err != nil {
		t.Fatalf("Client Dial failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)
	clientSession, err := protocol.NewClientHandshakeSession(pub)
	if err != nil {
		t.Fatalf("NewClientHandshakeSession failed: %v", err)
	}

	// 2. İstemci: FRAME_HANDSHAKE_INIT Gönder
	initFrame, err := clientSession.BuildInitFrame(10)
	if err != nil {
		t.Fatalf("BuildInitFrame failed: %v", err)
	}
	if err := codec.WriteFrame(initFrame); err != nil {
		t.Fatalf("WriteFrame INIT failed: %v", err)
	}

	// 3. İstemci: FRAME_HANDSHAKE_RESP Oku ve Doğrula
	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame RESP failed: %v", err)
	}
	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("Client HandleResp failed: %v", err)
	}

	// 4. İstemci: FRAME_SESSION_ESTABLISHED Gönder
	estabFrame, err := clientSession.BuildEstablishedFrame(10)
	if err != nil {
		t.Fatalf("BuildEstablishedFrame failed: %v", err)
	}
	if err := codec.WriteFrame(estabFrame); err != nil {
		t.Fatalf("WriteFrame ESTABLISHED failed: %v", err)
	}

	// 5. Sunucunun oturumu başarıyla kaydettiğini bekle
	var serverSession *orchestrator.WireSession
	select {
	case serverSession = <-sessionEstChan:
	case <-time.After(2 * time.Second):
		t.Fatalf("Timed out waiting for server session establishment")
	}

	if disp.ActiveSessionCount() != 1 {
		t.Errorf("Expected 1 active session, got %d", disp.ActiveSessionCount())
	}

	// 6. Sunucu -> İstemci: Şifreli Görev Gönder (`FRAME_TASK_ASSIGN`)
	taskPayload := []byte("TASK_VALIDATE_MITRE_T1082_SYSINFO")
	if err := serverSession.SendTask(taskPayload); err != nil {
		t.Fatalf("SendTask failed: %v", err)
	}

	// 7. İstemci: Şifreli Görevi Al ve Çöz
	taskFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("Client failed to read task frame: %v", err)
	}
	if taskFrame.Header.FrameType != protocol.FrameTaskAssign {
		t.Errorf("FrameType mismatch: got %v, want %v", taskFrame.Header.FrameType, protocol.FrameTaskAssign)
	}

	decryptedTask, err := protocol.DecryptFrame(taskFrame, clientSession.SessionKey())
	if err != nil {
		t.Fatalf("Client failed to decrypt task: %v", err)
	}
	if !bytes.Equal(decryptedTask, taskPayload) {
		t.Fatalf("Decrypted task payload mismatch: got %q, want %q", decryptedTask, taskPayload)
	}

	// 8. İstemci -> Sunucu: Şifreli ACK Gönder (`FRAME_TASK_ACK`)
	ackNonce := protocol.ConstructRFC8439Nonce(10, true, 1)
	ackPlaintext := []byte("ACK_TASK_RECEIVED_AND_VALIDATED")
	ackFrame := protocol.NewEncryptedFrame(protocol.FrameTaskAck, 10, 1, ackNonce, nil, nil, 0)
	if err := protocol.EncryptFrame(ackFrame, ackPlaintext, clientSession.SessionKey()); err != nil {
		t.Fatalf("Client failed to encrypt ACK: %v", err)
	}
	if err := codec.WriteFrame(ackFrame); err != nil {
		t.Fatalf("Client failed to write ACK frame: %v", err)
	}

	// 9. Sunucu: Şifreli ACK'yi Al ve Doğrula
	receivedFrame, receivedPlaintext, err := serverSession.ReceiveEncrypted()
	if err != nil {
		t.Fatalf("Server ReceiveEncrypted failed: %v", err)
	}
	if receivedFrame.Header.FrameType != protocol.FrameTaskAck {
		t.Errorf("Received frame type mismatch: got %v, want %v", receivedFrame.Header.FrameType, protocol.FrameTaskAck)
	}
	if !bytes.Equal(receivedPlaintext, ackPlaintext) {
		t.Fatalf("Server decrypted plaintext mismatch: got %q, want %q", receivedPlaintext, ackPlaintext)
	}
}

// TestWireDispatcher_RejectTamperedHandshake, sahte el sıkışma yükü gönderen
// istemcilerin sunucu tarafından derhal kapatıldığını doğrular.
func TestWireDispatcher_RejectTamperedHandshake(t *testing.T) {
	_, priv, _ := protocol.GenerateEd25519KeyPair()

	disp, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWireDispatcher failed: %v", err)
	}
	_ = disp.Start()
	defer disp.Stop()

	conn, err := net.Dial("tcp", disp.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)

	// Geçersiz/bozuk INIT çerçevesi (10 bayt yük)
	corruptFrame := protocol.NewPlainFrame(protocol.FrameHandshakeInit, 1, 0, make([]byte, 10), 0)
	_ = codec.WriteFrame(corruptFrame)

	// Sunucu bağlantıyı kapatmalıdır
	_, err = codec.ReadFrame()
	if err == nil {
		t.Errorf("Expected error/closure from server on corrupt handshake")
	}

	if disp.ActiveSessionCount() != 0 {
		t.Errorf("No session should be registered for failed handshake")
	}
}

// TestWireDispatcher_BroadcastAbortEmergency, acil killswitch çağrıldığında
// tüm aktif oturumlara FRAME_ABORT_EMERGENCY sinyalinin gittiğini doğrular.
func TestWireDispatcher_BroadcastAbortEmergency(t *testing.T) {
	pub, priv, _ := protocol.GenerateEd25519KeyPair()
	disp, _ := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:    "127.0.0.1:0",
		MasterPrivKey: priv,
	})
	_ = disp.Start()
	defer disp.Stop()

	// 2 İstemci Bağla
	var wg sync.WaitGroup
	abortReceived := make(chan struct{}, 2)

	for i := 1; i <= 2; i++ {
		wg.Add(1)
		go func(streamID uint16) {
			defer wg.Done()
			conn, err := net.Dial("tcp", disp.Addr().String())
			if err != nil {
				return
			}
			defer conn.Close()

			codec := protocol.NewStreamCodec(conn)
			client, _ := protocol.NewClientHandshakeSession(pub)
			initFrame, _ := client.BuildInitFrame(streamID)
			_ = codec.WriteFrame(initFrame)

			respFrame, _ := codec.ReadFrame()
			_ = client.HandleResp(respFrame)

			estabFrame, _ := client.BuildEstablishedFrame(streamID)
			_ = codec.WriteFrame(estabFrame)

			// Acil durum çerçevesini bekle
			f, err := codec.ReadFrame()
			if err == nil && f.Header.FrameType == protocol.FrameAbortEmergency {
				abortReceived <- struct{}{}
			}
		}(uint16(i))
	}

	// Oturumların bağlanmasını bekle
	time.Sleep(100 * time.Millisecond)

	// Acil killswitch yayını yap
	disp.BroadcastAbortEmergency()

	wg.Wait()
	close(abortReceived)

	count := 0
	for range abortReceived {
		count++
	}
	if count != 2 {
		t.Fatalf("Expected 2 emergency aborts received, got %d", count)
	}
}

// TestWireSession_AntiReplayDetection, aynı sıra numarasının (sequence number)
// tekrar gelmesi durumunda paket reddedildiğini doğrular.
func TestWireSession_AntiReplayDetection(t *testing.T) {
	pub, priv, _ := protocol.GenerateEd25519KeyPair()
	disp, _ := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:    "127.0.0.1:0",
		MasterPrivKey: priv,
	})

	sessionReady := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionReady <- s
	}, nil)

	_ = disp.Start()
	defer disp.Stop()

	conn, _ := net.Dial("tcp", disp.Addr().String())
	defer conn.Close()
	codec := protocol.NewStreamCodec(conn)
	client, _ := protocol.NewClientHandshakeSession(pub)

	initFrame, _ := client.BuildInitFrame(1)
	_ = codec.WriteFrame(initFrame)
	respFrame, _ := codec.ReadFrame()
	_ = client.HandleResp(respFrame)
	estabFrame, _ := client.BuildEstablishedFrame(1)
	_ = codec.WriteFrame(estabFrame)

	serverSession := <-sessionReady

	// İstemci: Sıra numarası 42 ile bir paket gönder
	nonce := protocol.ConstructRFC8439Nonce(1, true, 42)
	frame := protocol.NewEncryptedFrame(protocol.FrameHeartbeat, 1, 42, nonce, nil, nil, 0)
	if err := protocol.EncryptFrame(frame, []byte("PING"), client.SessionKey()); err != nil {
		t.Fatalf("EncryptFrame failed: %v", err)
	}
	_ = codec.WriteFrame(frame)

	// Sunucu: İlk paketi kabul eder
	_, _, err := serverSession.ReceiveEncrypted()
	if err != nil {
		t.Fatalf("First packet receive failed: %v", err)
	}

	// İstemci: Birebir aynı paketi tekrar gönderir (Replay Saldırısı)
	_ = codec.WriteFrame(frame)

	// Sunucu: İkinci paketi anti-replay koruması ile reddetmelidir
	_, _, err = serverSession.ReceiveEncrypted()
	if !errors.Is(err, orchestrator.ErrReplayAttackDetected) {
		t.Fatalf("Expected ErrReplayAttackDetected on replayed packet, got %v", err)
	}
}

// TestWireSession_TypedEventLifecycleAndEvidenceFidelity, görev atama, kanıt akışı (SHA-256 doğrulama),
// kanıt ACK, acil killswitch gerekçesi ve temizlik emri döngüsünü tam olarak test eder.
func TestWireSession_TypedEventLifecycleAndEvidenceFidelity(t *testing.T) {
	pub, priv, _ := protocol.GenerateEd25519KeyPair()
	disp, _ := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:    "127.0.0.1:0",
		MasterPrivKey: priv,
	})

	sessionReady := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionReady <- s
	}, nil)

	_ = disp.Start()
	defer disp.Stop()

	conn, _ := net.Dial("tcp", disp.Addr().String())
	defer conn.Close()
	codec := protocol.NewStreamCodec(conn)
	client, _ := protocol.NewClientHandshakeSession(pub)

	initFrame, _ := client.BuildInitFrame(1)
	_ = codec.WriteFrame(initFrame)
	respFrame, _ := codec.ReadFrame()
	_ = client.HandleResp(respFrame)
	estabFrame, _ := client.BuildEstablishedFrame(1)
	_ = codec.WriteFrame(estabFrame)

	serverSession := <-sessionReady

	// 1. Görev Gönderimi (SendTaskAssign)
	task := &protocol.TaskAssignPayload{
		TaskID:         "task-test-42",
		ScopeID:        "scope-dev",
		PluginID:       "t1082",
		PayloadType:    "script",
		PayloadData:    []byte("id -u"),
		TimeoutSeconds: 15,
	}
	if err := serverSession.SendTaskAssign(task); err != nil {
		t.Fatalf("SendTaskAssign failed: %v", err)
	}

	taskFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("Client read task frame failed: %v", err)
	}
	decryptedTaskData, err := protocol.DecryptFrame(taskFrame, client.SessionKey())
	if err != nil {
		t.Fatalf("Client decrypt task frame failed: %v", err)
	}
	decodedTask, _ := protocol.DecodeJSON[protocol.TaskAssignPayload](decryptedTaskData)
	if decodedTask.TaskID != task.TaskID {
		t.Fatalf("TaskID mismatch: %s", decodedTask.TaskID)
	}

	// 2. Meşru Kanıt Akışı ve SHA-256 Sağlama Doğrulaması (Evidence Fidelity)
	evidenceData := []byte("0 (root)")
	validChunk := &protocol.EvidenceChunkPayload{
		TaskID:      task.TaskID,
		ChunkIndex:  1,
		TotalChunks: 1,
		IsLastChunk: true,
		Data:        evidenceData,
	}
	evidenceFrame, err := protocol.BuildEvidenceChunkFrame(1, 10, validChunk, client.SessionKey())
	if err != nil {
		t.Fatalf("BuildEvidenceChunkFrame failed: %v", err)
	}
	_ = codec.WriteFrame(evidenceFrame)

	// Sunucu kanıtı alır ve SHA-256'yı doğrular
	receivedChunk, err := serverSession.ReceiveEvidenceChunk()
	if err != nil {
		t.Fatalf("ReceiveEvidenceChunk failed: %v", err)
	}
	if !bytes.Equal(receivedChunk.Data, evidenceData) {
		t.Fatalf("Received evidence data mismatch")
	}

	// Sunucu Evidence ACK iletir
	ack := &protocol.EvidenceAckPayload{
		TaskID:        task.TaskID,
		ChunkIndex:    1,
		Verified:      true,
		LedgerEntryID: "ledger-block-101",
	}
	if err := serverSession.SendEvidenceAck(ack); err != nil {
		t.Fatalf("SendEvidenceAck failed: %v", err)
	}

	ackFrame, _ := codec.ReadFrame()
	decryptedAckData, err := protocol.DecryptFrame(ackFrame, client.SessionKey())
	if err != nil {
		t.Fatalf("Client decrypt ACK frame failed: %v", err)
	}
	decodedAck, _ := protocol.DecodeJSON[protocol.EvidenceAckPayload](decryptedAckData)
	if !decodedAck.Verified || decodedAck.LedgerEntryID != "ledger-block-101" {
		t.Fatalf("Evidence ACK verification failed")
	}

	// 3. Tahrif Edilmiş Kanıt: Sunucu ErrEvidenceChecksumMismatch ile reddetmelidir
	corruptChunk := &protocol.EvidenceChunkPayload{
		TaskID:         task.TaskID,
		ChunkIndex:     2,
		Data:           []byte("real data"),
		SHA256Checksum: "0000000000000000000000000000000000000000000000000000000000000000",
	}
	corruptBytes, _ := protocol.EncodeJSON(corruptChunk)
	nonce := protocol.ConstructRFC8439Nonce(1, true, 11)
	badEvidenceFrame := protocol.NewEncryptedFrame(protocol.FrameEvidenceStream, 1, 11, nonce, nil, nil, 0)
	_ = protocol.EncryptFrame(badEvidenceFrame, corruptBytes, client.SessionKey())
	_ = codec.WriteFrame(badEvidenceFrame)

	_, err = serverSession.ReceiveEvidenceChunk()
	if !errors.Is(err, protocol.ErrEvidenceChecksumMismatch) {
		t.Fatalf("Expected ErrEvidenceChecksumMismatch for corrupted evidence, got %v", err)
	}

	// 4. Gerekçeli Acil Durum Killswitch (SendAbortEmergencyWithReason)
	reason := "SCOPE_TIME_WINDOW_EXPIRED"
	if err := serverSession.SendAbortEmergencyWithReason(reason); err != nil {
		t.Fatalf("SendAbortEmergencyWithReason failed: %v", err)
	}

	abortFrame, _ := codec.ReadFrame()
	if (abortFrame.Header.Flags & protocol.FlagEmergencyAbort) == 0 {
		t.Errorf("FlagEmergencyAbort must be set")
	}
	decryptedAbortData, err := protocol.DecryptFrame(abortFrame, client.SessionKey())
	if err != nil {
		t.Fatalf("Client decrypt abort frame failed: %v", err)
	}
	decodedAbort, _ := protocol.DecodeJSON[protocol.EmergencyAbortPayload](decryptedAbortData)
	if decodedAbort.Reason != reason {
		t.Fatalf("Abort reason mismatch: got %q, want %q", decodedAbort.Reason, reason)
	}

	// 5. Temizlik Emri (SendCleanupOrderPayload)
	cleanupOrder := &protocol.CleanupOrderPayload{TaskID: task.TaskID, Force: true}
	if err := serverSession.SendCleanupOrderPayload(cleanupOrder); err != nil {
		t.Fatalf("SendCleanupOrderPayload failed: %v", err)
	}
	cleanupFrame, _ := codec.ReadFrame()
	decryptedCleanupData, err := protocol.DecryptFrame(cleanupFrame, client.SessionKey())
	if err != nil {
		t.Fatalf("Client decrypt cleanup frame failed: %v", err)
	}
	decodedCleanup, _ := protocol.DecodeJSON[protocol.CleanupOrderPayload](decryptedCleanupData)
	if !decodedCleanup.Force || decodedCleanup.TaskID != task.TaskID {
		t.Fatalf("Cleanup order mismatch")
	}
}

// TestWireSession_RejectUnencryptedFrame, kurulmuş bir WireSession üzerinde
// bayrağında FlagEncrypted bulunmayan şifresiz paketlerin fail-closed prensibiyle
// derhal reddedildiğini (şifreleme düşürme koruması) doğrular.
func TestWireSession_RejectUnencryptedFrame(t *testing.T) {
	pub, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate master key: %v", err)
	}

	disp, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWireDispatcher failed: %v", err)
	}

	sessionEstChan := make(chan *orchestrator.WireSession, 1)
	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstChan <- s
	}, nil)

	if err := disp.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer disp.Stop()

	conn, err := net.Dial("tcp", disp.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)
	client, err := protocol.NewClientHandshakeSession(pub)
	if err != nil {
		t.Fatalf("NewClientHandshakeSession failed: %v", err)
	}

	initFrame, _ := client.BuildInitFrame(1)
	_ = codec.WriteFrame(initFrame)
	respFrame, _ := codec.ReadFrame()
	_ = client.HandleResp(respFrame)
	estabFrame, _ := client.BuildEstablishedFrame(1)
	_ = codec.WriteFrame(estabFrame)

	serverSession := <-sessionEstChan

	// Şifresiz sahte paket gönder
	unencryptedFrame := protocol.NewPlainFrame(protocol.FrameHeartbeat, 1, 10, []byte("ping"), 0)
	if err := codec.WriteFrame(unencryptedFrame); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	_, _, err = serverSession.ReceiveEncrypted()
	if err == nil {
		t.Fatalf("Expected unencrypted frame to be rejected on established session, got nil error")
	}
}

func TestWireSession_Heartbeat_EndToEnd(t *testing.T) {
	pub, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair failed: %v", err)
	}

	sessionEstChan := make(chan *orchestrator.WireSession, 1)

	disp, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 2 * time.Second,
		Heartbeat: orchestrator.HeartbeatConfig{
			Enabled:  false, // manually driven in test
			Interval: 1 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("NewWireDispatcher failed: %v", err)
	}

	disp.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstChan <- s
	}, nil)

	if err := disp.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer disp.Stop()

	conn, err := net.Dial("tcp", disp.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	codec := protocol.NewStreamCodec(conn)
	client, err := protocol.NewClientHandshakeSession(pub)
	if err != nil {
		t.Fatalf("NewClientHandshakeSession failed: %v", err)
	}

	initFrame, _ := client.BuildInitFrame(1)
	_ = codec.WriteFrame(initFrame)
	respFrame, _ := codec.ReadFrame()
	_ = client.HandleResp(respFrame)
	estabFrame, _ := client.BuildEstablishedFrame(1)
	_ = codec.WriteFrame(estabFrame)

	serverSession := <-sessionEstChan

	// 1. Server sends encrypted heartbeat
	if err := serverSession.SendHeartbeat(); err != nil {
		t.Fatalf("SendHeartbeat failed: %v", err)
	}

	// 2. Client receives and decrypts heartbeat
	pingFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("Client failed reading ping frame: %v", err)
	}
	if pingFrame.Header.FrameType != protocol.FrameHeartbeat {
		t.Fatalf("Expected FrameHeartbeat, got 0x%02X", pingFrame.Header.FrameType)
	}

	aad := pingFrame.Header.SerializeAAD()
	pingPlain, err := protocol.DecryptPayload(client.SessionKey(), pingFrame.Header.Nonce[:], pingFrame.Payload, pingFrame.Tag[:], aad)
	if err != nil {
		t.Fatalf("Client failed decrypting heartbeat ping: %v", err)
	}

	// 3. Client echoes back FRAME_HEARTBEAT_ACK
	ackNonce := protocol.ConstructRFC8439Nonce(1, true, 42)
	ackHdr := protocol.Header{
		Magic:          protocol.Magic,
		Version:        protocol.Version,
		FrameType:      protocol.FrameHeartbeatAck,
		Flags:          protocol.FlagEncrypted,
		StreamID:       1,
		SequenceNumber: 42,
		Nonce:          ackNonce,
		PayloadLength:  uint32(len(pingPlain)),
	}
	ackAAD := ackHdr.SerializeAAD()
	ackCipher, ackTag, err := protocol.EncryptPayload(client.SessionKey(), ackNonce[:], pingPlain, ackAAD)
	if err != nil {
		t.Fatalf("Client failed encrypting heartbeat ack: %v", err)
	}
	ackFrame := protocol.NewEncryptedFrame(protocol.FrameHeartbeatAck, 1, 42, ackNonce, ackCipher, ackTag, protocol.FlagEncrypted)
	if err := codec.WriteFrame(ackFrame); err != nil {
		t.Fatalf("Client failed writing ack frame: %v", err)
	}

	// 4. Server receives ack, computes RTT and updates metrics
	rtt, err := serverSession.ReceiveHeartbeatAck()
	if err != nil {
		t.Fatalf("ReceiveHeartbeatAck failed: %v", err)
	}

	if serverSession.MissedHeartbeats() != 0 {
		t.Errorf("Expected 0 missed heartbeats, got %d", serverSession.MissedHeartbeats())
	}
	if rtt < 0 {
		t.Errorf("Expected positive RTT, got %v", rtt)
	}
	if serverSession.LastRTT() < 0 {
		t.Errorf("Expected positive LastRTT(), got %v", serverSession.LastRTT())
	}
	if serverSession.LastHeartbeat().IsZero() {
		t.Error("Expected non-zero LastHeartbeat()")
	}
}

