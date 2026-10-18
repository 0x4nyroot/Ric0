package protocol_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

// TestHandshake_Success, Control Plane (Server) ve Runner (Client) el sıkışma FSM'sinin
// başarıyla tamamlandığını, karşılıklı kimlik doğrulamasının (PFS + Ed25519) sağlandığını
// ve her iki uçta da birebir aynı simetrik SessionKey'in türetildiğini ampirik olarak kanıtlar.
func TestHandshake_Success(t *testing.T) {
	// 1. Control Plane Master Kimlik Anahtarı
	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate master Ed25519 pair: %v", err)
	}

	// 2. Oturum Nesneleri
	serverSession, err := protocol.NewServerHandshakeSession(masterPriv)
	if err != nil {
		t.Fatalf("Failed to create server handshake session: %v", err)
	}

	clientSession, err := protocol.NewClientHandshakeSession(masterPub)
	if err != nil {
		t.Fatalf("Failed to create client handshake session: %v", err)
	}

	if serverSession.State() != protocol.StateAwaitingInit {
		t.Fatalf("Initial server state mismatch: %s", serverSession.State())
	}

	// 3. Adım 1: İstemci -> FRAME_HANDSHAKE_INIT
	initFrame, err := clientSession.BuildInitFrame(1)
	if err != nil {
		t.Fatalf("Failed to build init frame: %v", err)
	}
	if initFrame.Header.FrameType != protocol.FrameHandshakeInit {
		t.Fatalf("Init frame type mismatch: %v", initFrame.Header.FrameType)
	}
	if len(initFrame.Payload) != protocol.HandshakeInitPayloadSize {
		t.Fatalf("Init payload size mismatch: %d", len(initFrame.Payload))
	}

	// 4. Adım 2: Sunucu FRAME_HANDSHAKE_INIT'i işler -> FRAME_HANDSHAKE_RESP döner
	respFrame, err := serverSession.HandleInit(initFrame)
	if err != nil {
		t.Fatalf("Server HandleInit failed: %v", err)
	}
	if respFrame.Header.FrameType != protocol.FrameHandshakeResp {
		t.Fatalf("Resp frame type mismatch: %v", respFrame.Header.FrameType)
	}
	if len(respFrame.Payload) != protocol.HandshakeRespPayloadSize {
		t.Fatalf("Resp payload size mismatch: %d", len(respFrame.Payload))
	}
	if serverSession.State() != protocol.StateAwaitingEstablished {
		t.Fatalf("Server state after init mismatch: %s", serverSession.State())
	}

	// 5. Adım 3: İstemci FRAME_HANDSHAKE_RESP'i doğrular ve FRAME_SESSION_ESTABLISHED üretir
	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("Client HandleResp failed: %v", err)
	}
	estabFrame, err := clientSession.BuildEstablishedFrame(1)
	if err != nil {
		t.Fatalf("Failed to build established frame: %v", err)
	}
	if estabFrame.Header.FrameType != protocol.FrameSessionEstablished {
		t.Fatalf("Established frame type mismatch: %v", estabFrame.Header.FrameType)
	}

	// 6. Adım 4: Sunucu FRAME_SESSION_ESTABLISHED'i çözer ve onaylar
	if err := serverSession.HandleEstablished(estabFrame); err != nil {
		t.Fatalf("Server HandleEstablished failed: %v", err)
	}

	// 7. Nihai Durum ve Simetrik Anahtar Tutarlılığı
	if serverSession.State() != protocol.StateEstablished {
		t.Errorf("Server final state must be ESTABLISHED, got %s", serverSession.State())
	}
	if clientSession.State() != protocol.StateEstablished {
		t.Errorf("Client final state must be ESTABLISHED, got %s", clientSession.State())
	}

	serverKey := serverSession.SessionKey()
	clientKey := clientSession.SessionKey()

	if len(serverKey) != protocol.SessionKeySize {
		t.Fatalf("Server session key length mismatch: %d", len(serverKey))
	}
	if !bytes.Equal(serverKey, clientKey) {
		t.Fatalf("Session keys do not match!\nServer: %x\nClient: %x", serverKey, clientKey)
	}
}

// TestHandshake_MITM_TamperedSignature, ağdaki bir saldırganın FRAME_HANDSHAKE_RESP içindeki
// sunucu imzasını tahrif etmesi durumunda istemcinin fail-closed reddettiğini doğrular.
func TestHandshake_MITM_TamperedSignature(t *testing.T) {
	masterPub, masterPriv, _ := protocol.GenerateEd25519KeyPair()
	serverSession, _ := protocol.NewServerHandshakeSession(masterPriv)
	clientSession, _ := protocol.NewClientHandshakeSession(masterPub)

	initFrame, _ := clientSession.BuildInitFrame(1)
	respFrame, _ := serverSession.HandleInit(initFrame)

	// Saldırgan: İmzayı tahrif et (son baytı ters çevir)
	respFrame.Payload[len(respFrame.Payload)-1] ^= 0xFF

	err := clientSession.HandleResp(respFrame)
	if !errors.Is(err, protocol.ErrSignatureVerification) {
		t.Fatalf("Expected ErrSignatureVerification on tampered signature, got %v", err)
	}
	if clientSession.State() != protocol.StateFailed {
		t.Errorf("Client state should be FAILED, got %s", clientSession.State())
	}
}

// TestHandshake_MITM_TamperedServerPub, saldırganın sunucu açık anahtarını değiştirmesi
// durumunda imza doğrulamasının fail-closed çökmesini test eder.
func TestHandshake_MITM_TamperedServerPub(t *testing.T) {
	masterPub, masterPriv, _ := protocol.GenerateEd25519KeyPair()
	serverSession, _ := protocol.NewServerHandshakeSession(masterPriv)
	clientSession, _ := protocol.NewClientHandshakeSession(masterPub)

	initFrame, _ := clientSession.BuildInitFrame(1)
	respFrame, _ := serverSession.HandleInit(initFrame)

	// Saldırgan: Sunucu açık anahtarını tahrif et
	respFrame.Payload[0] ^= 0xFF

	err := clientSession.HandleResp(respFrame)
	if !errors.Is(err, protocol.ErrSignatureVerification) {
		t.Fatalf("Expected ErrSignatureVerification on tampered server pub, got %v", err)
	}
}

// TestHandshake_TamperedEstablishedFrame, oturum tamamlama çerçevesi bozulduğunda
// sunucunun el sıkışmayı iptal ettiğini (StateFailed) doğrular.
func TestHandshake_TamperedEstablishedFrame(t *testing.T) {
	masterPub, masterPriv, _ := protocol.GenerateEd25519KeyPair()
	serverSession, _ := protocol.NewServerHandshakeSession(masterPriv)
	clientSession, _ := protocol.NewClientHandshakeSession(masterPub)

	initFrame, _ := clientSession.BuildInitFrame(1)
	respFrame, _ := serverSession.HandleInit(initFrame)
	_ = clientSession.HandleResp(respFrame)
	estabFrame, _ := clientSession.BuildEstablishedFrame(1)

	// Saldırgan: Şifreli yükü tahrif et
	estabFrame.Payload[0] ^= 0x01

	err := serverSession.HandleEstablished(estabFrame)
	if err == nil {
		t.Fatalf("Server should reject corrupted established frame")
	}
	if serverSession.State() != protocol.StateFailed {
		t.Errorf("Server state should be FAILED, got %s", serverSession.State())
	}
}

// TestHandshake_InvalidPayloadLengths, geçersiz boyuttaki paketlerin reddedildiğini test eder.
func TestHandshake_InvalidPayloadLengths(t *testing.T) {
	_, masterPriv, _ := protocol.GenerateEd25519KeyPair()
	serverSession, _ := protocol.NewServerHandshakeSession(masterPriv)

	// Yetersiz init yükü
	badInit := protocol.NewPlainFrame(protocol.FrameHandshakeInit, 1, 0, make([]byte, 20), 0)
	if _, err := serverSession.HandleInit(badInit); !errors.Is(err, protocol.ErrInvalidInitPayload) {
		t.Errorf("Expected ErrInvalidInitPayload, got %v", err)
	}
}
