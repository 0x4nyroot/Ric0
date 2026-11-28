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

// TestHandshake_HKDFSalt_ClientNonceBinding, HKDF-SHA256 oturum anahtarının client_nonce tuzuna
// kriptografik olarak bağlandığını (RFC 5869) ve tuzsuz türetimden farklı bir anahtar ürettiğini doğrular.
func TestHandshake_HKDFSalt_ClientNonceBinding(t *testing.T) {
	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair failed: %v", err)
	}

	serverSession, err := protocol.NewServerHandshakeSession(masterPriv)
	if err != nil {
		t.Fatalf("NewServerHandshakeSession failed: %v", err)
	}
	clientSession, err := protocol.NewClientHandshakeSession(masterPub)
	if err != nil {
		t.Fatalf("NewClientHandshakeSession failed: %v", err)
	}

	initFrame, err := clientSession.BuildInitFrame(1)
	if err != nil {
		t.Fatalf("BuildInitFrame failed: %v", err)
	}
	respFrame, err := serverSession.HandleInit(initFrame)
	if err != nil {
		t.Fatalf("HandleInit failed: %v", err)
	}
	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("HandleResp failed: %v", err)
	}
	estabFrame, err := clientSession.BuildEstablishedFrame(1)
	if err != nil {
		t.Fatalf("BuildEstablishedFrame failed: %v", err)
	}
	if err := serverSession.HandleEstablished(estabFrame); err != nil {
		t.Fatalf("HandleEstablished failed: %v", err)
	}

	derivedKeyWithSalt := serverSession.SessionKey()

	// client_nonce (initFrame.Payload[32:48]) tuz olarak kullanılmadığında üretilen anahtar
	// bu anahtardan kesinlikle farklı olmalıdır (RFC 5869 salt izolasyonu).
	clientNonce := initFrame.Payload[protocol.X25519KeySize : protocol.X25519KeySize+protocol.ClientNonceSize]
	keyWithoutSalt, err := protocol.DeriveSessionKey(serverSession.SharedSecret(), nil, protocol.WireProtocolHKDFInfo)
	if err != nil {
		t.Fatalf("DeriveSessionKey without salt failed: %v", err)
	}

	if bytes.Equal(derivedKeyWithSalt, keyWithoutSalt) {
		t.Fatalf("Session key must NOT equal key derived with nil salt; client_nonce binding failed")
	}

	// Aynı ortak sır ve aynı client_nonce ile türetilen bağımsız anahtar birebir eşleşmelidir
	expectedKey, err := protocol.DeriveSessionKey(serverSession.SharedSecret(), clientNonce, protocol.WireProtocolHKDFInfo)
	if err != nil {
		t.Fatalf("DeriveSessionKey expected failed: %v", err)
	}
	if !bytes.Equal(derivedKeyWithSalt, expectedKey) {
		t.Fatalf("Session key mismatch against independent HKDF derivation with client_nonce salt")
	}
}

// TestHandshake_DirectionalSessionKeys, istemciden sunucuya (C2S) ve sunucudan istemciye (S2C)
// yönlü anahtarların bağımsız olarak türetildiğini, karşılıklı eşleştiğini ve reflection
// ataklarına karşı birbirlerinden kesinlikle farklı olduğunu doğrular.
func TestHandshake_DirectionalSessionKeys(t *testing.T) {
	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair failed: %v", err)
	}

	serverSession, err := protocol.NewServerHandshakeSession(masterPriv)
	if err != nil {
		t.Fatalf("NewServerHandshakeSession failed: %v", err)
	}
	clientSession, err := protocol.NewClientHandshakeSession(masterPub)
	if err != nil {
		t.Fatalf("NewClientHandshakeSession failed: %v", err)
	}

	initFrame, err := clientSession.BuildInitFrame(1)
	if err != nil {
		t.Fatalf("BuildInitFrame failed: %v", err)
	}
	respFrame, err := serverSession.HandleInit(initFrame)
	if err != nil {
		t.Fatalf("HandleInit failed: %v", err)
	}
	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("HandleResp failed: %v", err)
	}

	serverC2S := serverSession.KeyC2S()
	serverS2C := serverSession.KeyS2C()
	clientC2S := clientSession.KeyC2S()
	clientS2C := clientSession.KeyS2C()

	// 1. Anahtar boyutları 32 bayt olmalıdır
	if len(serverC2S) != protocol.SessionKeySize || len(serverS2C) != protocol.SessionKeySize {
		t.Fatalf("Server directional key sizes invalid: C2S=%d, S2C=%d", len(serverC2S), len(serverS2C))
	}
	if len(clientC2S) != protocol.SessionKeySize || len(clientS2C) != protocol.SessionKeySize {
		t.Fatalf("Client directional key sizes invalid: C2S=%d, S2C=%d", len(clientC2S), len(clientS2C))
	}

	// 2. Karşılıklı uçlar birebir aynı C2S ve S2C anahtarlarına ulaşmalıdır
	if !bytes.Equal(serverC2S, clientC2S) {
		t.Fatalf("C2S key mismatch between server and client")
	}
	if !bytes.Equal(serverS2C, clientS2C) {
		t.Fatalf("S2C key mismatch between server and client")
	}

	// 3. Yönlü anahtarlar birbirinden kesinlikle farklı olmalıdır (Anti-Reflection)
	if bytes.Equal(serverC2S, serverS2C) {
		t.Fatalf("C2S and S2C keys must be strictly independent (reflection risk!)")
	}

	// 4. Yönlü anahtarlar ana oturum anahtarından da farklı olmalıdır
	if bytes.Equal(serverC2S, serverSession.SessionKey()) || bytes.Equal(serverS2C, serverSession.SessionKey()) {
		t.Fatalf("Directional keys must differ from generic SessionKey")
	}
}

func TestHandshake_NATLocalIPsMetadata(t *testing.T) {
	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}

	serverSession, _ := protocol.NewServerHandshakeSession(masterPriv)
	clientSession, _ := protocol.NewClientHandshakeSession(masterPub)

	initFrame, _ := clientSession.BuildInitFrame(7)
	respFrame, _ := serverSession.HandleInit(initFrame)
	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("HandleResp: %v", err)
	}

	estabFrame, err := clientSession.BuildEstablishedFrameWithLocalIPs(7, []string{"127.0.0.1", "10.42.0.15", "not-an-ip", "10.42.0.15"})
	if err != nil {
		t.Fatalf("BuildEstablishedFrameWithLocalIPs: %v", err)
	}
	if err := serverSession.HandleEstablished(estabFrame); err != nil {
		t.Fatalf("HandleEstablished: %v", err)
	}
	locs := serverSession.ClientLocalIPs()
	if len(locs) != 2 || locs[0] != "127.0.0.1" || locs[1] != "10.42.0.15" {
		t.Fatalf("expected deduplicated valid local_ips [127.0.0.1 10.42.0.15], got %v", locs)
	}
}
