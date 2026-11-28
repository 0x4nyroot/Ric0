package scope

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTokenSigner_IssueAndVerifySuccess(t *testing.T) {
	signer, err := GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed to generate token signer: %v", err)
	}

	taskID := "task-100"
	scopeID := "scope-corp-vlan"
	targetIP := "192.168.1.50"
	pluginID := "plugin-port-audit"
	validity := 5 * time.Minute

	token, rawJSON, err := signer.IssueToken(taskID, scopeID, targetIP, pluginID, validity)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}

	if token == nil || len(rawJSON) == 0 {
		t.Fatal("expected non-nil token and rawJSON")
	}

	if len(token.Signature) != ed25519.SignatureSize {
		t.Fatalf("expected 64-byte signature, got %d", len(token.Signature))
	}

	payload, err := signer.VerifyToken(rawJSON, token.Signature)
	if err != nil {
		t.Fatalf("VerifyToken failed on valid token: %v", err)
	}

	if payload.TaskID != taskID || payload.ScopeID != scopeID || payload.TargetIP != targetIP || payload.PluginID != pluginID {
		t.Fatalf("payload fields do not match expected values: %+v", payload)
	}
}

func TestTokenSigner_TamperRejection(t *testing.T) {
	signer, _ := GenerateTokenSigner()

	token, rawJSON, err := signer.IssueToken("task-1", "scope-1", "10.0.0.1", "plugin-1", 10*time.Minute)
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	// 1. Tamper rawJSON
	tamperedJSON := make([]byte, len(rawJSON))
	copy(tamperedJSON, rawJSON)
	tamperedJSON[len(tamperedJSON)-2] ^= 0xFF

	_, err = signer.VerifyToken(tamperedJSON, token.Signature)
	if !errors.Is(err, ErrSignatureVerificationFailed) {
		t.Fatalf("expected ErrSignatureVerificationFailed on tampered JSON, got: %v", err)
	}

	// 2. Tamper signature
	tamperedSig := make([]byte, len(token.Signature))
	copy(tamperedSig, token.Signature)
	tamperedSig[0] ^= 0xFF

	_, err = signer.VerifyToken(rawJSON, tamperedSig)
	if !errors.Is(err, ErrSignatureVerificationFailed) {
		t.Fatalf("expected ErrSignatureVerificationFailed on tampered signature, got: %v", err)
	}
}

func TestTokenSigner_WrongKeyRejection(t *testing.T) {
	signerA, _ := GenerateTokenSigner()
	signerB, _ := GenerateTokenSigner()

	token, rawJSON, _ := signerA.IssueToken("task-1", "scope-1", "10.0.0.1", "plugin-1", 10*time.Minute)

	_, err := signerB.VerifyToken(rawJSON, token.Signature)
	if !errors.Is(err, ErrSignatureVerificationFailed) {
		t.Fatalf("expected ErrSignatureVerificationFailed for different key, got: %v", err)
	}
}

func TestTokenSigner_ExpiryRejection(t *testing.T) {
	signer, _ := GenerateTokenSigner()

	token, rawJSON, err := signer.IssueToken("task-1", "scope-1", "10.0.0.1", "plugin-1", 1*time.Minute)
	if err != nil {
		t.Fatalf("issue error: %v", err)
	}

	// Verify with a simulated future time beyond validity window
	futureTime := time.Now().Add(2 * time.Minute)
	_, err = signer.VerifyTokenWithTime(rawJSON, token.Signature, futureTime)
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got: %v", err)
	}
}

func TestTokenSigner_InvalidInputs(t *testing.T) {
	signer, _ := GenerateTokenSigner()

	// Empty TaskID
	_, _, err := signer.IssueToken("", "scope-1", "10.0.0.1", "plugin-1", time.Minute)
	if !errors.Is(err, ErrEmptyField) {
		t.Fatalf("expected ErrEmptyField for empty TaskID, got: %v", err)
	}

	// Empty TargetIP
	_, _, err = signer.IssueToken("task-1", "scope-1", "", "plugin-1", time.Minute)
	if !errors.Is(err, ErrEmptyField) {
		t.Fatalf("expected ErrEmptyField for empty TargetIP, got: %v", err)
	}

	// Invalid IP format
	_, _, err = signer.IssueToken("task-1", "scope-1", "not-an-ip", "plugin-1", time.Minute)
	if !errors.Is(err, ErrInvalidTargetIP) {
		t.Fatalf("expected ErrInvalidTargetIP for malformed IP, got: %v", err)
	}

	// Non-positive validity
	_, _, err = signer.IssueToken("task-1", "scope-1", "10.0.0.1", "plugin-1", 0)
	if err == nil {
		t.Fatal("expected error for non-positive validity")
	}
}

func TestTokenVerifierOnly(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	signer, err := NewTokenSigner(priv)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	verifier, err := NewTokenVerifier(pub)
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}

	// Verifier cannot issue
	_, _, err = verifier.IssueToken("t1", "s1", "192.168.1.1", "p1", time.Minute)
	if err == nil {
		t.Fatal("expected error when issuing from verifier without private key")
	}

	// But can verify tokens issued by signer
	token, rawJSON, err := signer.IssueToken("t1", "s1", "192.168.1.1", "p1", time.Minute)
	if err != nil {
		t.Fatalf("issue error: %v", err)
	}

	payload, err := verifier.VerifyToken(rawJSON, token.Signature)
	if err != nil {
		t.Fatalf("verifier failed to verify valid token: %v", err)
	}
	if payload.TaskID != "t1" {
		t.Fatalf("expected task t1, got %s", payload.TaskID)
	}
}

func TestTokenSigner_AttestDigest(t *testing.T) {
	signer, err := GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed generating signer: %v", err)
	}

	digest := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	pubHex, sigHex, err := signer.AttestDigest(digest)
	if err != nil {
		t.Fatalf("AttestDigest failed: %v", err)
	}
	if len(pubHex) != 64 || len(sigHex) != 128 {
		t.Fatalf("unexpected hex lengths: pub=%d sig=%d", len(pubHex), len(sigHex))
	}
	if !VerifyDigestAttestation(digest, pubHex, sigHex) {
		t.Fatal("VerifyDigestAttestation rejected valid Ed25519 attestation")
	}

	// Tampered digest must fail
	tamperedDigest := "f3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if VerifyDigestAttestation(tamperedDigest, pubHex, sigHex) {
		t.Fatal("VerifyDigestAttestation accepted tampered digest")
	}

	// Wrong public key must fail
	other, _ := GenerateTokenSigner()
	otherPub, _, _ := other.AttestDigest(digest)
	if VerifyDigestAttestation(digest, otherPub, sigHex) {
		t.Fatal("VerifyDigestAttestation accepted signature from wrong key")
	}

	// Verifier-only instance cannot sign
	verifier, _ := NewTokenVerifier(signer.PublicKey())
	if _, _, err := verifier.AttestDigest(digest); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for verifier, got: %v", err)
	}
}

func TestTokenSigner_PersistentKeyAndEnv(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "master_scope.key")

	// First boot creates persistent key + .pub sibling
	s1, created, err := LoadOrCreateTokenSigner(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateTokenSigner create failed: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on initial LoadOrCreateTokenSigner")
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatalf("expected sibling .pub file: %v", err)
	}
	if strings.TrimSpace(string(pubRaw)) != s1.PublicKeyHex() {
		t.Fatalf(".pub mismatch: got %q want %q", strings.TrimSpace(string(pubRaw)), s1.PublicKeyHex())
	}

	// Second boot reloads exact same keypair across restarts
	s2, created, err := LoadOrCreateTokenSigner(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateTokenSigner reload failed: %v", err)
	}
	if created {
		t.Fatal("expected created=false on reload")
	}
	if s2.PublicKeyHex() != s1.PublicKeyHex() {
		t.Fatalf("pubkey changed across reload: got %s want %s", s2.PublicKeyHex(), s1.PublicKeyHex())
	}

	// Token signed by s2 verifies cleanly against s1 (previously started runner holding --scope-key)
	tok, rawJSON, err := s2.IssueToken("task-restart", "scope-1", "127.0.0.1", "http_header_audit", 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueToken s2 failed: %v", err)
	}
	verifier, err := NewTokenVerifier(s1.PublicKey())
	if err != nil {
		t.Fatalf("NewTokenVerifier failed: %v", err)
	}
	if _, err := verifier.VerifyToken(rawJSON, tok.Signature); err != nil {
		t.Fatalf("token signed after restart failed verification against pre-restart pubkey: %v", err)
	}

	// 32-byte seed hex loading + env override via ResolveTokenSigner
	seedHex := s1.PrivateKeyHex()[:64]
	t.Setenv("RICO_MASTER_SCOPE_KEY", seedHex)
	sEnv, src, err := ResolveTokenSigner("", true)
	if err != nil {
		t.Fatalf("ResolveTokenSigner env failed: %v", err)
	}
	if !strings.HasPrefix(src, "env:") || sEnv.PublicKeyHex() != s1.PublicKeyHex() {
		t.Fatalf("expected env signer matching pubkey, src=%s got=%s want=%s", src, sEnv.PublicKeyHex(), s1.PublicKeyHex())
	}

	// Malformed hex must fail closed
	if _, err := LoadTokenSignerFromHex("deadbeef"); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for malformed key length, got: %v", err)
	}
}

func TestTokenSigner_ControlledMutationOptions(t *testing.T) {
	signer, err := GenerateTokenSigner()
	if err != nil {
		t.Fatalf("GenerateTokenSigner failed: %v", err)
	}

	// Fail closed: canary prefix without allow_controlled_mutation=true
	if _, _, err := signer.IssueTokenWithOptions("task-m-0", "scope-1", "127.0.0.1", "weblogic_001", time.Minute, ScopeTokenOptions{
		AllowedCanaryPrefix: "rico-canary-",
	}); err == nil {
		t.Fatal("expected failure when allowed_canary_prefix is set without allow_controlled_mutation")
	}

	// Valid controlled mutation token defaults canary prefix to rico-canary-
	tok, rawJSON, err := signer.IssueTokenWithOptions("task-m-1", "scope-1", "127.0.0.1", "weblogic_001", 2*time.Minute, ScopeTokenOptions{
		AllowControlledMutation: true,
	})
	if err != nil {
		t.Fatalf("IssueTokenWithOptions failed: %v", err)
	}
	parsed, err := signer.VerifyToken(rawJSON, tok.Signature)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if !parsed.AllowControlledMutation || parsed.AllowedCanaryPrefix != "rico-canary-" {
		t.Fatalf("expected allow_controlled_mutation=true and default prefix rico-canary-, got: %+v", parsed)
	}
}
