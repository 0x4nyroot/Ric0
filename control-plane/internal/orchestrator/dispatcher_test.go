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

	decryptedTask, err := protocol.DecryptPayload(clientSession.SessionKey(), taskFrame.Header.Nonce[:], taskFrame.Payload, taskFrame.Tag, nil)
	if err != nil {
		t.Fatalf("Client failed to decrypt task: %v", err)
	}
	if !bytes.Equal(decryptedTask, taskPayload) {
		t.Fatalf("Decrypted task payload mismatch: got %q, want %q", decryptedTask, taskPayload)
	}

	// 8. İstemci -> Sunucu: Şifreli ACK Gönder (`FRAME_TASK_ACK`)
	ackNonce := protocol.ConstructRFC8439Nonce(10, true, 1)
	ackPlaintext := []byte("ACK_TASK_RECEIVED_AND_VALIDATED")
	ackCipher, ackTag, err := protocol.EncryptPayload(clientSession.SessionKey(), ackNonce[:], ackPlaintext, nil)
	if err != nil {
		t.Fatalf("Client failed to encrypt ACK: %v", err)
	}
	ackFrame := protocol.NewEncryptedFrame(protocol.FrameTaskAck, 10, 1, ackNonce, ackCipher, ackTag, 0)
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
	cipher, tag, _ := protocol.EncryptPayload(client.SessionKey(), nonce[:], []byte("PING"), nil)
	frame := protocol.NewEncryptedFrame(protocol.FrameHeartbeat, 1, 42, nonce, cipher, tag, 0)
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
