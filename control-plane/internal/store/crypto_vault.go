package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// CryptoVault provides AEAD ChaCha20-Poly1305 encryption-at-rest for sensitive
// MCP governance artifacts (auth profiles, webhook HMAC secrets).
type CryptoVault struct {
	keyID string
	key   [chacha20poly1305.KeySize]byte
}

// SealedSecret holds base64-encoded ciphertext, nonce, key ID, and a
// non-reversible SHA-256 fingerprint for masked display.
type SealedSecret struct {
	CiphertextB64     string `json:"ciphertext_b64"`
	NonceB64          string `json:"nonce_b64"`
	KeyID             string `json:"key_id"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
}

// NewCryptoVault creates a ChaCha20-Poly1305 vault from a 32-byte key (or derives
// a 32-byte key via SHA-256 from a passphrase if len != 32).
func NewCryptoVault(keyID string, rawKey []byte) (*CryptoVault, error) {
	if len(rawKey) == 0 {
		return nil, errors.New("crypto vault key cannot be empty")
	}
	if strings.TrimSpace(keyID) == "" {
		keyID = "v1"
	}
	v := &CryptoVault{keyID: strings.TrimSpace(keyID)}
	if len(rawKey) == chacha20poly1305.KeySize {
		copy(v.key[:], rawKey)
	} else {
		sum := sha256.Sum256(rawKey)
		copy(v.key[:], sum[:])
	}
	return v, nil
}

// ResolveCryptoVault loads the vault key from RICO_VAULT_KEY (hex, base64, or passphrase).
// If unset, generates an ephemeral process-scoped random 32-byte key (fail-safe for local/test runs).
func ResolveCryptoVault() (*CryptoVault, bool, error) {
	rawEnv := strings.TrimSpace(os.Getenv("RICO_VAULT_KEY"))
	keyID := strings.TrimSpace(os.Getenv("RICO_VAULT_KEY_ID"))
	if keyID == "" {
		keyID = "v1"
	}
	if rawEnv != "" {
		if decoded, err := hex.DecodeString(rawEnv); err == nil && len(decoded) == chacha20poly1305.KeySize {
			v, err := NewCryptoVault(keyID, decoded)
			return v, false, err
		}
		if decoded, err := base64.StdEncoding.DecodeString(rawEnv); err == nil && len(decoded) == chacha20poly1305.KeySize {
			v, err := NewCryptoVault(keyID, decoded)
			return v, false, err
		}
		v, err := NewCryptoVault(keyID, []byte(rawEnv))
		return v, false, err
	}

	var ephemeral [chacha20poly1305.KeySize]byte
	if _, err := rand.Read(ephemeral[:]); err != nil {
		return nil, true, fmt.Errorf("failed to generate ephemeral vault key: %w", err)
	}
	v, err := NewCryptoVault("ephemeral", ephemeral[:])
	clear(ephemeral[:])
	return v, true, err
}

// KeyID returns the active vault key identifier.
func (v *CryptoVault) KeyID() string {
	if v == nil {
		return ""
	}
	return v.keyID
}

// Seal encrypts plaintext with optional associated data (AAD) using ChaCha20-Poly1305.
func (v *CryptoVault) Seal(plaintext []byte, aad string) (*SealedSecret, error) {
	if v == nil {
		return nil, errors.New("crypto vault is nil")
	}
	if len(plaintext) == 0 {
		return nil, errors.New("plaintext cannot be empty")
	}
	aead, err := chacha20poly1305.New(v.key[:])
	if err != nil {
		return nil, fmt.Errorf("init chacha20poly1305: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	ct := aead.Seal(nil, nonce, plaintext, []byte(aad))
	fp := sha256.Sum256(plaintext)
	return &SealedSecret{
		CiphertextB64:     base64.StdEncoding.EncodeToString(ct),
		NonceB64:          base64.StdEncoding.EncodeToString(nonce),
		KeyID:             v.keyID,
		FingerprintSHA256: hex.EncodeToString(fp[:8]), // 16-hex-char non-reversible fingerprint
	}, nil
}

// Open decrypts a SealedSecret using the matching AAD.
func (v *CryptoVault) Open(ciphertextB64, nonceB64, aad string) ([]byte, error) {
	if v == nil {
		return nil, errors.New("crypto vault is nil")
	}
	ct, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSize {
		return nil, fmt.Errorf("invalid nonce length %d", len(nonce))
	}
	aead, err := chacha20poly1305.New(v.key[:])
	if err != nil {
		return nil, fmt.Errorf("init chacha20poly1305: %w", err)
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("decrypt secret failed: %w", err)
	}
	return plain, nil
}

// Wipe zeros the in-memory vault key material.
func (v *CryptoVault) Wipe() {
	if v == nil {
		return
	}
	clear(v.key[:])
}
