package protocol

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

/* ============================================================================
 * KRİPTOGRAFİK BOYUT VE PROTOKOL SABİTLERİ (CONSTANTS)
 * ============================================================================ */

const (
	// SessionKeySize: ChaCha20-Poly1305 için 32-baytlık (256-bit) simetrik oturum anahtarı boyutu.
	SessionKeySize = 32

	// X25519KeySize: RFC 7748 Curve25519 açık ve gizli anahtar boyutu (32 bayt).
	X25519KeySize = 32

	// Ed25519PubKeySize: RFC 8032 Ed25519 açık anahtar boyutu (32 bayt).
	Ed25519PubKeySize = 32

	// Ed25519PrivKeySize: RFC 8032 Ed25519 gizli anahtar boyutu (64 bayt).
	Ed25519PrivKeySize = 64

	// Ed25519SignatureSize: RFC 8032 Ed25519 imza boyutu (64 bayt).
	Ed25519SignatureSize = 64

	// AEADNonceSize: RFC 8439 ChaCha20-Poly1305 AEAD nonce uzunluğu (12 bayt / 96-bit).
	AEADNonceSize = 12

	// AEADTagSize: Poly1305 mesaj doğrulama kodu (MAC tag) uzunluğu (16 bayt / 128-bit).
	AEADTagSize = 16

	// WireProtocolHKDFInfo: RFC 5869 anahtar türetiminde kullanılan standart bağlam etiketi (Info).
	WireProtocolHKDFInfo = "rico-v3-wire-key"

	// HKDFInfoClientToServer: İstemciden sunucuya (C2S / Runner -> Control Plane) bağımsız yön anahtarı info etiketi.
	HKDFInfoClientToServer = "rric00-v3-c2s-cipher"

	// HKDFInfoServerToClient: Sunucudan istemciye (S2C / Control Plane -> Runner) bağımsız yön anahtarı info etiketi.
	HKDFInfoServerToClient = "rric00-v3-s2c-cipher"
)

/* ============================================================================
 * HATA TANIMLARI (ERRORS)
 * ============================================================================ */

var (
	ErrInvalidKeyLength      = errors.New("crypto: invalid key length")
	ErrInvalidNonceLength    = errors.New("crypto: invalid nonce length (must be 12 bytes)")
	ErrInvalidTagLength      = errors.New("crypto: invalid AEAD tag length (must be 16 bytes)")
	ErrInvalidPublicKey      = errors.New("crypto: invalid public key bytes")
	ErrInvalidSignature      = errors.New("crypto: invalid signature length or format")
	ErrAuthenticationFailed  = errors.New("crypto: AEAD message authentication failed (corrupt ciphertext or tag)")
	ErrNilPrivateKey         = errors.New("crypto: private key must not be nil")
	ErrLowOrderPointRejected = errors.New("crypto: low-order point rejected during ECDH exchange")
	ErrUnencryptedFrame      = errors.New("crypto: frame does not have FlagEncrypted set")
)

/* ============================================================================
 * X25519 GEÇİCİ ANAHTAR DEĞİŞİMİ (EPHEMERAL ECDH - RFC 7748)
 * ============================================================================ */

// GenerateX25519KeyPair, RFC 7748 Curve25519 üzerinde rastgele güvenli bir geçici (ephemeral)
// gizli anahtar ve 32-baytlık ham açık anahtar üretir.
func GenerateX25519KeyPair() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate X25519 keypair: %w", err)
	}
	return priv, priv.PublicKey().Bytes(), nil
}

// DeriveSharedSecret, yerel X25519 gizli anahtarı ile karşı tarafın (peer) açık anahtarını
// birleştirerek 32-baytlık ortak gizli bilgiyi (Shared Secret) hesaplar.
//
// Güvenlik Garantisi:
// Karşı tarafın açık anahtarı zayıf veya düşük dereceli (low-order) bir nokta ise
// standart kütüphane seviyesinde fail-closed prensibiyle hata döner.
func DeriveSharedSecret(priv *ecdh.PrivateKey, peerPubBytes []byte) ([]byte, error) {
	if priv == nil {
		return nil, ErrNilPrivateKey
	}
	if len(peerPubBytes) != X25519KeySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPublicKey, X25519KeySize, len(peerPubBytes))
	}

	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}

	sharedSecret, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLowOrderPointRejected, err)
	}

	return sharedSecret, nil
}

/* ============================================================================
 * HKDF-SHA256 OTURUM ANAHTARI TÜRETİMİ (RFC 5869)
 * ============================================================================ */

// DeriveSessionKey, ECDH ortak sırrından (shared secret) HKDF-SHA256 algoritmasını kullanarak
// 32-baytlık (256-bit) simetrik ChaCha20-Poly1305 oturum anahtarı türetir.
//
// salt parametresi nil ise boş tuz kullanılır. info parametresi boş bırakılırsa varsayılan
// WireProtocolHKDFInfo ("rico-v3-wire-key") kullanılır.
func DeriveSessionKey(sharedSecret, salt []byte, info string) ([]byte, error) {
	if len(sharedSecret) == 0 {
		return nil, ErrInvalidKeyLength
	}
	if info == "" {
		info = WireProtocolHKDFInfo
	}

	kReader := hkdf.New(sha256.New, sharedSecret, salt, []byte(info))
	key := make([]byte, SessionKeySize)
	if _, err := io.ReadFull(kReader, key); err != nil {
		return nil, fmt.Errorf("failed to derive session key via HKDF: %w", err)
	}

	return key, nil
}

// DeriveDirectionalSessionKeys, ortak sır ve tuzdan bağımsız C2S (Client-to-Server) ve
// S2C (Server-to-Client) simetrik şifreleme anahtarlarını HKDF-SHA256 ile türetir.
func DeriveDirectionalSessionKeys(sharedSecret, salt []byte) (c2s, s2c []byte, err error) {
	c2s, err = DeriveSessionKey(sharedSecret, salt, HKDFInfoClientToServer)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to derive C2S session key: %w", err)
	}
	s2c, err = DeriveSessionKey(sharedSecret, salt, HKDFInfoServerToClient)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to derive S2C session key: %w", err)
	}
	return c2s, s2c, nil
}

/* ============================================================================
 * Ed25519 MASTER KİMLİK DOĞRULAMA VE İMZA (RFC 8032)
 * ============================================================================ */

// GenerateEd25519KeyPair, Control Plane master kimliği için 32-baytlık açık anahtar
// ve 64-baytlık gizli anahtar çifti üretir.
func GenerateEd25519KeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate Ed25519 keypair: %w", err)
	}
	return pub, priv, nil
}

// SignPayload, verilen veriyi Control Plane Ed25519 gizli anahtarı ile imzalar
// ve 64-baytlık imza çıktısı üretir.
func SignPayload(priv ed25519.PrivateKey, message []byte) ([]byte, error) {
	if len(priv) != Ed25519PrivKeySize {
		return nil, fmt.Errorf("%w: private key length must be %d bytes", ErrInvalidKeyLength, Ed25519PrivKeySize)
	}
	return ed25519.Sign(priv, message), nil
}

// VerifySignature, verilen mesajın Ed25519 açık anahtarı ve 64-baytlık imza ile
// uyuşup uyuşmadığını sabit zamanlı (constant-time) doğrular.
func VerifySignature(pub ed25519.PublicKey, message, signature []byte) bool {
	if len(pub) != Ed25519PubKeySize || len(signature) != Ed25519SignatureSize {
		return false
	}
	return ed25519.Verify(pub, message, signature)
}

// ComputeHandshakeHash, el sıkışma aşamasında Control Plane tarafından imzalanacak
// ve Runner tarafından doğrulanacak 32-baytlık deterministik SHA-256 özetini hesaplar:
//
// Hash = SHA256(client_pub [32B] || server_pub [32B] || client_nonce [12B])
func ComputeHandshakeHash(clientPub, serverPub, clientNonce []byte) ([32]byte, error) {
	var out [32]byte
	if len(clientPub) != X25519KeySize || len(serverPub) != X25519KeySize {
		return out, fmt.Errorf("%w: public keys must be 32 bytes each", ErrInvalidPublicKey)
	}
	if len(clientNonce) != AEADNonceSize {
		return out, fmt.Errorf("%w: client nonce must be 12 bytes", ErrInvalidNonceLength)
	}

	h := sha256.New()
	h.Write(clientPub)
	h.Write(serverPub)
	h.Write(clientNonce)
	copy(out[:], h.Sum(nil))
	return out, nil
}

/* ============================================================================
 * RFC 8439 ChaCha20-Poly1305 AEAD ŞİFRELEME VE DOĞRULAMA
 * ============================================================================ */

// EncryptPayload, verilen düz metni (plaintext) 32-baytlık oturum anahtarı, 12-baytlık deterministik
// nonce ve isteğe bağlı ek kimlik doğrulama verisi (additionalData - AD) ile şifreler.
//
// Çıktı:
// - ciphertext: Şifrelenmiş veri (uzunluğu tam olarak plaintext ile eşittir).
// - tag: 16-baytlık Poly1305 MAC kimlik doğrulama etiketi.
func EncryptPayload(sessionKey, nonce, plaintext, additionalData []byte) ([]byte, []byte, error) {
	if len(sessionKey) != SessionKeySize {
		return nil, nil, fmt.Errorf("%w: session key must be %d bytes", ErrInvalidKeyLength, SessionKeySize)
	}
	if len(nonce) != AEADNonceSize {
		return nil, nil, fmt.Errorf("%w: nonce must be %d bytes", ErrInvalidNonceLength, AEADNonceSize)
	}

	aead, err := chacha20poly1305.New(sessionKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize ChaCha20-Poly1305: %w", err)
	}

	// Seal çıktısı: dst + ciphertext + 16-bayt tag
	sealed := aead.Seal(nil, nonce, plaintext, additionalData)
	plainLen := len(plaintext)

	ciphertext := make([]byte, plainLen)
	copy(ciphertext, sealed[:plainLen])

	tag := make([]byte, AEADTagSize)
	copy(tag, sealed[plainLen:plainLen+AEADTagSize])

	return ciphertext, tag, nil
}

// DecryptPayload, şifreli veriyi (ciphertext) ve 16-baytlık Poly1305 etiketini (tag) doğrular ve çözer.
//
// Güvenlik Garantisi:
// Şifreli metin, etiket veya ek doğrulama verisindeki (AD) tek bir bitlik tahrifat dahi
// ErrAuthenticationFailed hatası üreterek süreci fail-closed durdurur.
func DecryptPayload(sessionKey, nonce, ciphertext, tag, additionalData []byte) ([]byte, error) {
	if len(sessionKey) != SessionKeySize {
		return nil, fmt.Errorf("%w: session key must be %d bytes", ErrInvalidKeyLength, SessionKeySize)
	}
	if len(nonce) != AEADNonceSize {
		return nil, fmt.Errorf("%w: nonce must be %d bytes", ErrInvalidNonceLength, AEADNonceSize)
	}
	if len(tag) != AEADTagSize {
		return nil, fmt.Errorf("%w: tag must be %d bytes", ErrInvalidTagLength, AEADTagSize)
	}

	aead, err := chacha20poly1305.New(sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize ChaCha20-Poly1305: %w", err)
	}

	// aead.Open fonksiyonu şifreli metin ile 16-baytlık etiketin birleşik olmasını bekler
	combined := make([]byte, len(ciphertext)+len(tag))
	copy(combined, ciphertext)
	copy(combined[len(ciphertext):], tag)

	plaintext, err := aead.Open(nil, nonce, combined, additionalData)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}

	return plaintext, nil
}

// GenerateRandomBytes, kriptografik olarak güvenli rastgele bayt dizisi üretir.
func GenerateRandomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("failed to read secure random bytes: %w", err)
	}
	return buf, nil
}
