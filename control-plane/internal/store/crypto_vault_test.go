package store

import (
	"bytes"
	"testing"
)

func TestCryptoVault_SealOpenAndAAD(t *testing.T) {
	vault, err := NewCryptoVault("test-k1", []byte("super-secret-master-key-for-test-only"))
	if err != nil {
		t.Fatalf("NewCryptoVault failed: %v", err)
	}
	defer vault.Wipe()

	secret := []byte("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
	sealed, err := vault.Seal(secret, "auth_profile:tenant_a:admin")
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	if sealed.KeyID != "test-k1" {
		t.Fatalf("expected key_id=test-k1, got %q", sealed.KeyID)
	}
	if sealed.CiphertextB64 == "" || sealed.NonceB64 == "" || len(sealed.FingerprintSHA256) != 16 {
		t.Fatalf("invalid sealed metadata: %+v", sealed)
	}
	if bytes.Contains([]byte(sealed.CiphertextB64), []byte("Bearer")) {
		t.Fatalf("ciphertext must not contain plaintext")
	}

	plain, err := vault.Open(sealed.CiphertextB64, sealed.NonceB64, "auth_profile:tenant_a:admin")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(plain, secret) {
		t.Fatalf("roundtrip mismatch")
	}

	// Wrong AAD must fail closed
	if _, err := vault.Open(sealed.CiphertextB64, sealed.NonceB64, "auth_profile:tenant_b:admin"); err == nil {
		t.Fatalf("expected error on AAD mismatch")
	}

	// Wrong key must fail closed
	other, _ := NewCryptoVault("test-k2", []byte("different-key"))
	defer other.Wipe()
	if _, err := other.Open(sealed.CiphertextB64, sealed.NonceB64, "auth_profile:tenant_a:admin"); err == nil {
		t.Fatalf("expected error with wrong vault key")
	}
}
