package protocol_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/rric00/control-plane/pkg/protocol"
)

// TestX25519_RoundTrip, iki bağımsız tarafın (Control Plane ve Runner) ürettiği geçici anahtarlarla
// aynı 32-baytlık simetrik ortak sırrı (Shared Secret) ürettiğini doğrular (Perfect Forward Secrecy).
func TestX25519_RoundTrip(t *testing.T) {
	// 1. Control Plane (Sunucu) anahtar çifti
	serverPriv, serverPub, err := protocol.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate server X25519 pair: %v", err)
	}
	if len(serverPub) != protocol.X25519KeySize {
		t.Fatalf("Server pub size mismatch: got %d, want %d", len(serverPub), protocol.X25519KeySize)
	}

	// 2. Runner (İstemci) anahtar çifti
	clientPriv, clientPub, err := protocol.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate client X25519 pair: %v", err)
	}
	if len(clientPub) != protocol.X25519KeySize {
		t.Fatalf("Client pub size mismatch: got %d, want %d", len(clientPub), protocol.X25519KeySize)
	}

	// 3. Ortak sır türetimi
	serverSecret, err := protocol.DeriveSharedSecret(serverPriv, clientPub)
	if err != nil {
		t.Fatalf("Server failed to derive shared secret: %v", err)
	}

	clientSecret, err := protocol.DeriveSharedSecret(clientPriv, serverPub)
	if err != nil {
		t.Fatalf("Client failed to derive shared secret: %v", err)
	}

	// 4. Eşleşme denetimi
	if len(serverSecret) != protocol.SessionKeySize {
		t.Fatalf("Secret size mismatch: got %d, want %d", len(serverSecret), protocol.SessionKeySize)
	}
	if !bytes.Equal(serverSecret, clientSecret) {
		t.Fatalf("ECDH Shared Secrets do not match!\nServer: %x\nClient: %x", serverSecret, clientSecret)
	}
}

// TestX25519_ValidationErrors, geçersiz açık anahtar uzunluğu veya nil private key
// durumlarında fail-closed hata döndüğünü doğrular.
func TestX25519_ValidationErrors(t *testing.T) {
	priv, _, err := protocol.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate X25519 pair: %v", err)
	}

	// 1. Nil Private Key
	if _, err := protocol.DeriveSharedSecret(nil, make([]byte, 32)); !errors.Is(err, protocol.ErrNilPrivateKey) {
		t.Errorf("Expected ErrNilPrivateKey, got %v", err)
	}

	// 2. Yanlış açık anahtar uzunluğu (31 bayt)
	shortPub := make([]byte, 31)
	if _, err := protocol.DeriveSharedSecret(priv, shortPub); !errors.Is(err, protocol.ErrInvalidPublicKey) {
		t.Errorf("Expected ErrInvalidPublicKey for short key, got %v", err)
	}

	// 3. Yanlış açık anahtar uzunluğu (33 bayt)
	longPub := make([]byte, 33)
	if _, err := protocol.DeriveSharedSecret(priv, longPub); !errors.Is(err, protocol.ErrInvalidPublicKey) {
		t.Errorf("Expected ErrInvalidPublicKey for long key, got %v", err)
	}
}

// TestHKDF_DeriveSessionKey, HKDF-SHA256 anahtar türetiminin deterministik çalıştığını
// ve farklı parametrelerde farklı oturum anahtarları ürettiğini doğrular.
func TestHKDF_DeriveSessionKey(t *testing.T) {
	sharedSecret := []byte("01234567890123456789012345678901") // 32 bayt
	salt := []byte("rric00-fixed-salt-for-testing-12")

	// 1. Deterministik çıktı denetimi
	k1, err := protocol.DeriveSessionKey(sharedSecret, salt, protocol.WireProtocolHKDFInfo)
	if err != nil {
		t.Fatalf("Failed to derive session key: %v", err)
	}
	if len(k1) != protocol.SessionKeySize {
		t.Fatalf("Key size mismatch: got %d, want %d", len(k1), protocol.SessionKeySize)
	}

	k2, err := protocol.DeriveSessionKey(sharedSecret, salt, protocol.WireProtocolHKDFInfo)
	if err != nil {
		t.Fatalf("Failed to derive session key (2): %v", err)
	}
	if !bytes.Equal(k1, k2) {
		t.Errorf("HKDF output must be strictly deterministic")
	}

	// 2. Farklı info değeri ile farklı anahtar üretilmeli
	kOtherInfo, err := protocol.DeriveSessionKey(sharedSecret, salt, "other-info-context")
	if err != nil {
		t.Fatalf("Failed to derive session key with other info: %v", err)
	}
	if bytes.Equal(k1, kOtherInfo) {
		t.Errorf("Different info should produce different keys")
	}

	// 3. Boş sır ile hata dönmeli
	if _, err := protocol.DeriveSessionKey(nil, salt, ""); !errors.Is(err, protocol.ErrInvalidKeyLength) {
		t.Errorf("Expected ErrInvalidKeyLength for nil secret, got %v", err)
	}
}

// TestEd25519_SignAndVerify, Control Plane master anahtarı ile imzalama ve doğrulama
// süreçlerini, bozuk mesaj veya imzada doğrulamanın başarısız olduğunu test eder.
func TestEd25519_SignAndVerify(t *testing.T) {
	pub, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 pair: %v", err)
	}

	msg := []byte("Rric00-Security-Attestation-Handshake-Payload")

	sig, err := protocol.SignPayload(priv, msg)
	if err != nil {
		t.Fatalf("Failed to sign payload: %v", err)
	}
	if len(sig) != protocol.Ed25519SignatureSize {
		t.Fatalf("Signature size mismatch: got %d, want %d", len(sig), protocol.Ed25519SignatureSize)
	}

	// 1. Meşru imza doğrulaması
	if !protocol.VerifySignature(pub, msg, sig) {
		t.Fatalf("Valid signature verification failed")
	}

	// 2. Mesaj tahrif edildiğinde doğrulama başarısız olmalı
	corruptMsg := append([]byte(nil), msg...)
	corruptMsg[0] ^= 0xFF
	if protocol.VerifySignature(pub, corruptMsg, sig) {
		t.Errorf("Verification succeeded on corrupted message")
	}

	// 3. İmza tahrif edildiğinde doğrulama başarısız olmalı
	corruptSig := append([]byte(nil), sig...)
	corruptSig[0] ^= 0xFF
	if protocol.VerifySignature(pub, msg, corruptSig) {
		t.Errorf("Verification succeeded on corrupted signature")
	}

	// 4. Yanlış boyutta anahtar veya imza reddedilmeli
	if protocol.VerifySignature(pub[:31], msg, sig) {
		t.Errorf("Verification succeeded on short public key")
	}
	if protocol.VerifySignature(pub, msg, sig[:63]) {
		t.Errorf("Verification succeeded on short signature")
	}
}

// TestComputeHandshakeHash, el sıkışma özetinin deterministik üretildiğini doğrular.
func TestComputeHandshakeHash(t *testing.T) {
	cPub := make([]byte, 32)
	sPub := make([]byte, 32)
	nonce := make([]byte, 12)
	cPub[0] = 0xAA
	sPub[0] = 0xBB
	nonce[0] = 0xCC

	h1, err := protocol.ComputeHandshakeHash(cPub, sPub, nonce)
	if err != nil {
		t.Fatalf("Failed to compute handshake hash: %v", err)
	}
	h2, err := protocol.ComputeHandshakeHash(cPub, sPub, nonce)
	if err != nil {
		t.Fatalf("Failed to compute handshake hash (2): %v", err)
	}

	if !bytes.Equal(h1[:], h2[:]) {
		t.Errorf("Handshake hash must be deterministic")
	}

	// Geçersiz boyutlarda hata üretmeli
	if _, err := protocol.ComputeHandshakeHash(cPub[:31], sPub, nonce); !errors.Is(err, protocol.ErrInvalidPublicKey) {
		t.Errorf("Expected ErrInvalidPublicKey for bad cPub, got %v", err)
	}
	if _, err := protocol.ComputeHandshakeHash(cPub, sPub, nonce[:11]); !errors.Is(err, protocol.ErrInvalidNonceLength) {
		t.Errorf("Expected ErrInvalidNonceLength for bad nonce, got %v", err)
	}
}

// TestChaCha20Poly1305_EncryptDecryptRoundTrip, şifreleme ve çözme döngüsünün tam veri bütünlüğüyle
// çalıştığını ve tahrifat durumlarında fail-closed reddedildiğini ampirik olarak doğrular.
func TestChaCha20Poly1305_EncryptDecryptRoundTrip(t *testing.T) {
	key := make([]byte, protocol.SessionKeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}

	nonce := protocol.ConstructRFC8439Nonce(100, false, 1)
	plaintext := []byte("TASK: execute atomic validation probe on target CIDR 10.200.1.0/24")
	additionalData := []byte("FRAME_HEADER_METADATA_STREAM_100_SEQ_1")

	// 1. Şifreleme
	ciphertext, tag, err := protocol.EncryptPayload(key, nonce[:], plaintext, additionalData)
	if err != nil {
		t.Fatalf("Failed to encrypt payload: %v", err)
	}

	if len(ciphertext) != len(plaintext) {
		t.Errorf("Ciphertext length mismatch: got %d, want %d", len(ciphertext), len(plaintext))
	}
	if len(tag) != protocol.AEADTagSize {
		t.Errorf("Tag length mismatch: got %d, want %d", len(tag), protocol.AEADTagSize)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Errorf("Ciphertext must not be identical to plaintext")
	}

	// 2. Doğrulama ve Çözme
	decrypted, err := protocol.DecryptPayload(key, nonce[:], ciphertext, tag, additionalData)
	if err != nil {
		t.Fatalf("Failed to decrypt payload: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("Decrypted plaintext mismatch: got %q, want %q", decrypted, plaintext)
	}

	// 3. Tahrifat Denetimi: Şifreli metin 1-bit değiştirildiğinde
	corruptCipher := append([]byte(nil), ciphertext...)
	corruptCipher[0] ^= 0x01
	if _, err := protocol.DecryptPayload(key, nonce[:], corruptCipher, tag, additionalData); !errors.Is(err, protocol.ErrAuthenticationFailed) {
		t.Errorf("Expected ErrAuthenticationFailed on corrupt ciphertext, got %v", err)
	}

	// 4. Tahrifat Denetimi: Poly1305 etiket 1-bit değiştirildiğinde
	corruptTag := append([]byte(nil), tag...)
	corruptTag[0] ^= 0x01
	if _, err := protocol.DecryptPayload(key, nonce[:], ciphertext, corruptTag, additionalData); !errors.Is(err, protocol.ErrAuthenticationFailed) {
		t.Errorf("Expected ErrAuthenticationFailed on corrupt tag, got %v", err)
	}

	// 5. Tahrifat Denetimi: Ek veri (AD) değiştirildiğinde
	corruptAD := append([]byte(nil), additionalData...)
	corruptAD[0] ^= 0x01
	if _, err := protocol.DecryptPayload(key, nonce[:], ciphertext, tag, corruptAD); !errors.Is(err, protocol.ErrAuthenticationFailed) {
		t.Errorf("Expected ErrAuthenticationFailed on corrupt AD, got %v", err)
	}

	// 6. Tahrifat Denetimi: Yanlış Nonce kullanıldığında
	wrongNonce := append([]byte(nil), nonce[:]...)
	wrongNonce[0] ^= 0x01
	if _, err := protocol.DecryptPayload(key, wrongNonce, ciphertext, tag, additionalData); !errors.Is(err, protocol.ErrAuthenticationFailed) {
		t.Errorf("Expected ErrAuthenticationFailed on wrong nonce, got %v", err)
	}
}

// TestChaCha20Poly1305_RFC8439OfficialTestVector, RFC 8439 Bölüm 2.8.2'de yer alan
// resmi AEAD test vektörünü bayt-bayt doğrular.
func TestChaCha20Poly1305_RFC8439OfficialTestVector(t *testing.T) {
	// RFC 8439 Section 2.8.2 Key (32 bytes)
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")

	// RFC 8439 Section 2.8.2 Nonce (12 bytes)
	nonce, _ := hex.DecodeString("070000004041424344454647")

	// RFC 8439 Section 2.8.2 Plaintext
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")

	// RFC 8439 Section 2.8.2 AAD (12 bytes)
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")

	// Beklenen resmi Poly1305 Tag (16 bytes)
	expectedTagHex := "1ae10b594f09e26a7e902ecbd0600691"

	ciphertext, tag, err := protocol.EncryptPayload(key, nonce, plaintext, aad)
	if err != nil {
		t.Fatalf("RFC 8439 encryption failed: %v", err)
	}

	tagHex := hex.EncodeToString(tag)
	if tagHex != expectedTagHex {
		t.Fatalf("RFC 8439 Tag mismatch!\nGot:  %s\nWant: %s", tagHex, expectedTagHex)
	}

	// Decrypt doğrulaması
	decrypted, err := protocol.DecryptPayload(key, nonce, ciphertext, tag, aad)
	if err != nil {
		t.Fatalf("RFC 8439 decryption failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("RFC 8439 Decrypted plaintext mismatch!\nGot:  %s\nWant: %s", decrypted, plaintext)
	}
}

// TestGenerateRandomBytes, rastgele bayt üretiminin doğru boyutta olduğunu doğrular.
func TestGenerateRandomBytes(t *testing.T) {
	b1, err := protocol.GenerateRandomBytes(32)
	if err != nil {
		t.Fatalf("GenerateRandomBytes failed: %v", err)
	}
	if len(b1) != 32 {
		t.Errorf("Expected 32 bytes, got %d", len(b1))
	}

	b2, err := protocol.GenerateRandomBytes(32)
	if err != nil {
		t.Fatalf("GenerateRandomBytes (2) failed: %v", err)
	}
	if bytes.Equal(b1, b2) {
		t.Errorf("Consecutive random byte generations should not collide")
	}
}
