package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

/* ============================================================================
 * EL SIKIŞMA BOYUT VE PROTOKOL SABİTLERİ (CONSTANTS)
 * ============================================================================ */

const (
	// HandshakeInitPayloadSize: client_pub (32B) + client_nonce (12B) = 44 bayt.
	ClientNonceSize          = AEADNonceSize
	HandshakeInitPayloadSize = X25519KeySize + ClientNonceSize

	// HandshakeRespPayloadSize: server_pub (32B) + ed25519_signature (64B) = 96 bayt.
	HandshakeRespPayloadSize = X25519KeySize + Ed25519SignatureSize

	// EstablishedToken: Oturum açılış teyidi için kullanılan şifreli yük metni.
	EstablishedToken = "RICO_V3_SESSION_ESTABLISHED_OK"
)

/* ============================================================================
 * EL SIKIŞMA DURUMU VE HATALARI (STATES & ERRORS)
 * ============================================================================ */

type HandshakeState int

const (
	StateUninitialized HandshakeState = iota
	StateAwaitingInit
	StateAwaitingEstablished
	StateEstablished
	StateFailed
)

func (s HandshakeState) String() string {
	switch s {
	case StateUninitialized:
		return "UNINITIALIZED"
	case StateAwaitingInit:
		return "AWAITING_INIT"
	case StateAwaitingEstablished:
		return "AWAITING_ESTABLISHED"
	case StateEstablished:
		return "ESTABLISHED"
	case StateFailed:
		return "FAILED"
	default:
		return "UNKNOWN"
	}
}

var (
	ErrInvalidHandshakeState = errors.New("handshake: invalid session state for operation")
	ErrInvalidInitPayload    = errors.New("handshake: invalid FRAME_HANDSHAKE_INIT payload length (expected 44 bytes)")
	ErrInvalidRespPayload    = errors.New("handshake: invalid FRAME_HANDSHAKE_RESP payload length (expected 96 bytes)")
	ErrSignatureVerification = errors.New("handshake: master Ed25519 signature verification failed (MITM detected)")
	ErrSessionTokenMismatch  = errors.New("handshake: established confirmation token mismatch")
)

/* ============================================================================
 * SUNUCU EL SIKIŞMA OTURUMU (SERVER HANDSHAKE SESSION)
 * ============================================================================ */

// ServerHandshakeSession, Control Plane tarafında bağlanan bir Runner ile
// karşılıklı kimlik doğrulama ve anahtar değişimi sürecini yönetir.
type ServerHandshakeSession struct {
	masterPrivKey ed25519.PrivateKey
	masterPubKey  ed25519.PublicKey
	state         HandshakeState

	serverPrivKey *ecdh.PrivateKey
	serverPubKey  []byte
	clientPubKey  []byte
	clientNonce   [AEADNonceSize]byte

	sharedSecret   []byte
	sessionKey     []byte
	keyC2S         []byte
	keyS2C         []byte
	clientLocalIPs []string
}

// NewServerHandshakeSession, verilen Ed25519 master gizli anahtarı ile yeni bir sunucu oturumu başlatır.
func NewServerHandshakeSession(masterPriv ed25519.PrivateKey) (*ServerHandshakeSession, error) {
	if len(masterPriv) != Ed25519PrivKeySize {
		return nil, fmt.Errorf("%w: master private key must be 64 bytes", ErrInvalidKeyLength)
	}

	pub, ok := masterPriv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: invalid public key type", ErrInvalidPublicKey)
	}
	return &ServerHandshakeSession{
		masterPrivKey: masterPriv,
		masterPubKey:  pub,
		state:         StateAwaitingInit,
	}, nil
}

// State, oturumun mevcut el sıkışma aşamasını döner.
func (s *ServerHandshakeSession) State() HandshakeState {
	return s.state
}

// SessionKey, el sıkışma başarıyla tamamlandığında türetilen 32-baytlık oturum anahtarını döner.
func (s *ServerHandshakeSession) SessionKey() []byte {
	return s.sessionKey
}

// KeyC2S, istemciden sunucuya (Runner -> Control Plane) yönlü 32-baytlık simetrik şifreleme anahtarını döner.
func (s *ServerHandshakeSession) KeyC2S() []byte {
	return s.keyC2S
}

// KeyS2C, sunucudan istemciye (Control Plane -> Runner) yönlü 32-baytlık simetrik şifreleme anahtarını döner.
func (s *ServerHandshakeSession) KeyS2C() []byte {
	return s.keyS2C
}

// SharedSecret, türetilen ECDH ortak sırrını döner (doğrulama ve test amaçlı).
func (s *ServerHandshakeSession) SharedSecret() []byte {
	return s.sharedSecret
}

// HandleInit, Runner'dan gelen FRAME_HANDSHAKE_INIT çerçevesini işler:
// 1. client_pub (32B) ve client_nonce (12B) ayrıştırılır.
// 2. Geçici X25519 sunucu anahtar çifti üretilir.
// 3. Ortak sır (Shared Secret) ve el sıkışma özeti (HandshakeHash) hesaplanır.
// 4. HandshakeHash, Control Plane Master Ed25519 anahtarı ile imzalanır.
// 5. HKDF ile 32-baytlık SessionKey türetilir.
// 6. FRAME_HANDSHAKE_RESP çerçevesi üretilerek geri döndürülür.
func (s *ServerHandshakeSession) HandleInit(initFrame *Frame) (*Frame, error) {
	if s.state != StateAwaitingInit {
		s.state = StateFailed
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrInvalidHandshakeState, StateAwaitingInit, s.state)
	}
	if initFrame == nil || initFrame.Header == nil {
		s.state = StateFailed
		return nil, ErrNilFrame
	}
	if initFrame.Header.FrameType != FrameHandshakeInit {
		s.state = StateFailed
		return nil, fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_HANDSHAKE_INIT)", initFrame.Header.FrameType)
	}
	if len(initFrame.Payload) != HandshakeInitPayloadSize {
		s.state = StateFailed
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidInitPayload, len(initFrame.Payload))
	}

	// 1. İstemci Açık Anahtarı ve Nonce Ayrıştırma
	s.clientPubKey = make([]byte, X25519KeySize)
	copy(s.clientPubKey, initFrame.Payload[0:X25519KeySize])
	copy(s.clientNonce[:], initFrame.Payload[X25519KeySize:HandshakeInitPayloadSize])

	// 2. Geçici Sunucu X25519 Anahtar Çifti Üretimi
	serverPriv, serverPub, err := GenerateX25519KeyPair()
	if err != nil {
		s.state = StateFailed
		return nil, fmt.Errorf("failed to generate server ephemeral key: %w", err)
	}
	s.serverPrivKey = serverPriv
	s.serverPubKey = serverPub

	// 3. Ortak Sır Hesaplama (ECDH)
	shared, err := DeriveSharedSecret(s.serverPrivKey, s.clientPubKey)
	if err != nil {
		s.state = StateFailed
		return nil, fmt.Errorf("failed to derive shared secret: %w", err)
	}
	s.sharedSecret = shared

	// 4. El Sıkışma Özeti ve Ed25519 İmzası
	handshakeHash, err := ComputeHandshakeHash(s.clientPubKey, s.serverPubKey, s.clientNonce[:])
	if err != nil {
		s.state = StateFailed
		return nil, fmt.Errorf("failed to compute handshake hash: %w", err)
	}

	sig, err := SignPayload(s.masterPrivKey, handshakeHash[:])
	if err != nil {
		s.state = StateFailed
		return nil, fmt.Errorf("failed to sign handshake hash: %w", err)
	}

	// 5. Simetrik Oturum Anahtarları Türetimi (HKDF-SHA256, RFC 5869: salt=client_nonce)
	sessionKey, err := DeriveSessionKey(s.sharedSecret, s.clientNonce[:], WireProtocolHKDFInfo)
	if err != nil {
		s.state = StateFailed
		return nil, fmt.Errorf("failed to derive session key: %w", err)
	}
	s.sessionKey = sessionKey

	keyC2S, keyS2C, err := DeriveDirectionalSessionKeys(s.sharedSecret, s.clientNonce[:])
	if err != nil {
		s.state = StateFailed
		return nil, fmt.Errorf("failed to derive directional keys: %w", err)
	}
	s.keyC2S = keyC2S
	s.keyS2C = keyS2C

	// 6. FRAME_HANDSHAKE_RESP Çerçevesi Hazırlama (server_pub || sig)
	respPayload := make([]byte, HandshakeRespPayloadSize)
	copy(respPayload[0:X25519KeySize], s.serverPubKey)
	copy(respPayload[X25519KeySize:HandshakeRespPayloadSize], sig)

	respFrame := NewPlainFrame(FrameHandshakeResp, initFrame.Header.StreamID, 0, respPayload, 0)
	s.state = StateAwaitingEstablished
	return respFrame, nil
}

// HandleEstablished, Runner'dan gelen şifreli FRAME_SESSION_ESTABLISHED çerçevesini işler.
// Yük çözümlenir, teyit tokenı doğrulanır ve oturum StateEstablished durumuna geçirilir.
func (s *ServerHandshakeSession) HandleEstablished(estabFrame *Frame) error {
	if s.state != StateAwaitingEstablished {
		s.state = StateFailed
		return fmt.Errorf("%w: expected %s, got %s", ErrInvalidHandshakeState, StateAwaitingEstablished, s.state)
	}
	if estabFrame == nil || estabFrame.Header == nil {
		s.state = StateFailed
		return ErrNilFrame
	}
	if estabFrame.Header.FrameType != FrameSessionEstablished {
		s.state = StateFailed
		return fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_SESSION_ESTABLISHED)", estabFrame.Header.FrameType)
	}
	if (estabFrame.Header.Flags & FlagEncrypted) == 0 {
		s.state = StateFailed
		return errors.New("FRAME_SESSION_ESTABLISHED must be encrypted")
	}

	// Oturum anahtarı ile şifreli yükü çöz (20-baytlık AAD bütünlük doğrulaması)
	decrypted, err := DecryptFrame(estabFrame, s.sessionKey)
	if err != nil {
		s.state = StateFailed
		return fmt.Errorf("failed to decrypt established frame: %w", err)
	}

	tokStr := string(bytes.TrimRight(decrypted, "\x00"))
	s.clientLocalIPs = nil
	switch {
	case tokStr == EstablishedToken || tokStr == "RICO_SESSION_OK_V3":
		// Legacy fixed-token session establishment without local interface metadata
	case strings.HasPrefix(tokStr, "RICO_SESSION_OK_V3|"):
		metaJSON := strings.TrimPrefix(tokStr, "RICO_SESSION_OK_V3|")
		var meta struct {
			LocalIPs []string `json:"local_ips"`
		}
		if err := json.Unmarshal([]byte(metaJSON), &meta); err != nil {
			s.state = StateFailed
			return fmt.Errorf("%w: malformed session metadata JSON: %v", ErrSessionTokenMismatch, err)
		}
		seen := make(map[string]struct{}, len(meta.LocalIPs))
		for _, rawIP := range meta.LocalIPs {
			parsed := net.ParseIP(strings.TrimSpace(rawIP))
			if parsed == nil {
				continue
			}
			canon := parsed.String()
			if _, ok := seen[canon]; ok {
				continue
			}
			seen[canon] = struct{}{}
			s.clientLocalIPs = append(s.clientLocalIPs, canon)
		}
	default:
		s.state = StateFailed
		return fmt.Errorf("%w: got %q, want %q", ErrSessionTokenMismatch, string(decrypted), EstablishedToken)
	}

	s.state = StateEstablished
	return nil
}

// ClientLocalIPs returns the validated list of local interface IPs reported by the Runner
// inside the encrypted FRAME_SESSION_ESTABLISHED payload (supporting NAT traversal).
func (s *ServerHandshakeSession) ClientLocalIPs() []string {
	if len(s.clientLocalIPs) == 0 {
		return nil
	}
	out := make([]string, len(s.clientLocalIPs))
	copy(out, s.clientLocalIPs)
	return out
}

/* ============================================================================
 * İSTEMCİ EL SIKIŞMA OTURUMU (CLIENT HANDSHAKE SESSION — TEST & PROTOKOL EŞİ)
 * ============================================================================ */

// ClientHandshakeSession, Runner (veya test istemcisi) tarafındaki el sıkışma sürecini modeller.
type ClientHandshakeSession struct {
	masterPubKey  ed25519.PublicKey
	state         HandshakeState

	clientPrivKey *ecdh.PrivateKey
	clientPubKey  []byte
	clientNonce   [AEADNonceSize]byte

	serverPubKey  []byte
	sharedSecret  []byte
	sessionKey    []byte
	keyC2S        []byte
	keyS2C        []byte
}

// NewClientHandshakeSession, beklenen Control Plane Master açık anahtarı ile istemci oturumu başlatır.
func NewClientHandshakeSession(masterPub ed25519.PublicKey) (*ClientHandshakeSession, error) {
	if len(masterPub) != Ed25519PubKeySize {
		return nil, fmt.Errorf("%w: master public key must be 32 bytes", ErrInvalidPublicKey)
	}

	clientPriv, clientPub, err := GenerateX25519KeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate client ephemeral key: %w", err)
	}

	nonceBytes, err := GenerateRandomBytes(AEADNonceSize)
	if err != nil {
		return nil, err
	}
	var nonce [AEADNonceSize]byte
	copy(nonce[:], nonceBytes)

	return &ClientHandshakeSession{
		masterPubKey:  masterPub,
		state:         StateUninitialized,
		clientPrivKey: clientPriv,
		clientPubKey:  clientPub,
		clientNonce:   nonce,
	}, nil
}

// State, istemcinin mevcut el sıkışma durumunu döner.
func (c *ClientHandshakeSession) State() HandshakeState {
	return c.state
}

// SessionKey, türetilen simetrik oturum anahtarını döner.
func (c *ClientHandshakeSession) SessionKey() []byte {
	return c.sessionKey
}

// KeyC2S, istemciden sunucuya (Runner -> Control Plane) yönlü 32-baytlık simetrik şifreleme anahtarını döner.
func (c *ClientHandshakeSession) KeyC2S() []byte {
	return c.keyC2S
}

// KeyS2C, sunucudan istemciye (Control Plane -> Runner) yönlü 32-baytlık simetrik şifreleme anahtarını döner.
func (c *ClientHandshakeSession) KeyS2C() []byte {
	return c.keyS2C
}

// SharedSecret, türetilen ECDH ortak sırrını döner (doğrulama ve test amaçlı).
func (c *ClientHandshakeSession) SharedSecret() []byte {
	return c.sharedSecret
}

// BuildInitFrame, el sıkışmayı başlatan FRAME_HANDSHAKE_INIT çerçevesini üretir.
func (c *ClientHandshakeSession) BuildInitFrame(streamID uint16) (*Frame, error) {
	payload := make([]byte, HandshakeInitPayloadSize)
	copy(payload[0:X25519KeySize], c.clientPubKey)
	copy(payload[X25519KeySize:HandshakeInitPayloadSize], c.clientNonce[:])

	frame := NewPlainFrame(FrameHandshakeInit, streamID, 0, payload, 0)
	c.state = StateAwaitingInit
	return frame, nil
}

// HandleResp, sunucudan gelen FRAME_HANDSHAKE_RESP çerçevesini doğrular:
// 1. server_pub (32B) ve imza (64B) ayrıştırılır.
// 2. HandshakeHash hesaplanır ve Master Ed25519 açık anahtarıyla doğrulanır (Fail-Closed).
// 3. Doğrulama başarılıysa X25519 ortak sır ve HKDF SessionKey türetilir.
func (c *ClientHandshakeSession) HandleResp(respFrame *Frame) error {
	if respFrame == nil || respFrame.Header == nil {
		c.state = StateFailed
		return ErrNilFrame
	}
	if respFrame.Header.FrameType != FrameHandshakeResp {
		c.state = StateFailed
		return fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_HANDSHAKE_RESP)", respFrame.Header.FrameType)
	}
	if len(respFrame.Payload) != HandshakeRespPayloadSize {
		c.state = StateFailed
		return fmt.Errorf("%w: got %d bytes", ErrInvalidRespPayload, len(respFrame.Payload))
	}

	serverPub := respFrame.Payload[0:X25519KeySize]
	sig := respFrame.Payload[X25519KeySize:HandshakeRespPayloadSize]

	// El sıkışma özetini doğrula
	handshakeHash, err := ComputeHandshakeHash(c.clientPubKey, serverPub, c.clientNonce[:])
	if err != nil {
		c.state = StateFailed
		return err
	}

	if !VerifySignature(c.masterPubKey, handshakeHash[:], sig) {
		c.state = StateFailed
		return ErrSignatureVerification
	}

	c.serverPubKey = make([]byte, X25519KeySize)
	copy(c.serverPubKey, serverPub)

	// Ortak sır ve oturum anahtarı türetimi
	shared, err := DeriveSharedSecret(c.clientPrivKey, c.serverPubKey)
	if err != nil {
		c.state = StateFailed
		return err
	}
	c.sharedSecret = shared

	sessionKey, err := DeriveSessionKey(c.sharedSecret, c.clientNonce[:], WireProtocolHKDFInfo)
	if err != nil {
		c.state = StateFailed
		return err
	}
	c.sessionKey = sessionKey

	keyC2S, keyS2C, err := DeriveDirectionalSessionKeys(c.sharedSecret, c.clientNonce[:])
	if err != nil {
		c.state = StateFailed
		return err
	}
	c.keyC2S = keyC2S
	c.keyS2C = keyS2C

	c.state = StateAwaitingEstablished
	return nil
}

// BuildEstablishedFrame, el sıkışmayı tamamlayan şifreli FRAME_SESSION_ESTABLISHED çerçevesini üretir.
func (c *ClientHandshakeSession) BuildEstablishedFrame(streamID uint16) (*Frame, error) {
	return c.BuildEstablishedFrameWithLocalIPs(streamID, nil)
}

// BuildEstablishedFrameWithLocalIPs encrypts FRAME_SESSION_ESTABLISHED optionally embedding
// the Runner's local interface IPs so Slave/Master Control Planes can handle SNAT/NAT safely.
func (c *ClientHandshakeSession) BuildEstablishedFrameWithLocalIPs(streamID uint16, localIPs []string) (*Frame, error) {
	if c.state != StateAwaitingEstablished {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrInvalidHandshakeState, StateAwaitingEstablished, c.state)
	}

	payload := []byte(EstablishedToken)
	if len(localIPs) > 0 {
		encoded, err := json.Marshal(struct {
			LocalIPs []string `json:"local_ips"`
		}{LocalIPs: localIPs})
		if err != nil {
			return nil, fmt.Errorf("failed marshaling session metadata: %w", err)
		}
		payload = append([]byte("RICO_SESSION_OK_V3|"), encoded...)
	}

	nonce := ConstructRFC8439Nonce(uint32(streamID), true, 0)
	frame := NewEncryptedFrame(FrameSessionEstablished, streamID, 0, nonce, nil, nil, 0)
	if err := EncryptFrame(frame, payload, c.sessionKey); err != nil {
		c.state = StateFailed
		return nil, fmt.Errorf("failed to encrypt established token: %w", err)
	}

	c.state = StateEstablished
	return frame, nil
}
