package scope

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

var (
	ErrInvalidPrivateKey          = errors.New("invalid Ed25519 private key")
	ErrInvalidPublicKey           = errors.New("invalid Ed25519 public key")
	ErrInvalidSignature           = errors.New("invalid Ed25519 signature length")
	ErrSignatureVerificationFailed = errors.New("SCOPE_VIOLATION: Ed25519 signature verification failed")
	ErrTokenExpired               = errors.New("SCOPE_VIOLATION: scope token has expired")
	ErrEmptyField                 = errors.New("SCOPE_VIOLATION: required token field is empty")
	ErrInvalidTargetIP            = errors.New("SCOPE_VIOLATION: invalid target IP address")
	ErrMalformedToken             = errors.New("SCOPE_VIOLATION: malformed scope token JSON")
	ErrTimeDrift                  = errors.New("SCOPE_VIOLATION: token issued_at deviates from current time beyond clock drift tolerance (±60s)")
	ErrHostMismatch               = errors.New("SCOPE_VIOLATION: target IP does not match local host network interfaces")
	ErrScopeRevoked               = errors.New("SCOPE_VIOLATION: scope token has been revoked")
	ErrPortForbidden              = errors.New("SCOPE_VIOLATION: target port is forbidden by scope policy")
)

// ScopeTokenPayload represents the canonical authorization claim verified by both Control Plane and C Runner.
type ScopeTokenPayload struct {
	TaskID       string `json:"task_id"`
	ScopeID      string `json:"scope_id"`
	TargetIP     string `json:"target_ip"`
	PluginID     string `json:"plugin_id"`
	IssuedAt     int64  `json:"issued_at"`   // Unix timestamp in seconds
	ValidUntil   int64  `json:"valid_until"` // Unix timestamp in seconds
	Nonce        string `json:"nonce"`
	BundleSHA256 string `json:"bundle_sha256,omitempty"`
}

// SignedScopeToken wraps the verified payload, the canonical signed JSON bytes, and the Ed25519 signature.
type SignedScopeToken struct {
	Payload   ScopeTokenPayload `json:"payload"`
	RawJSON   []byte            `json:"raw_json"`
	Signature []byte            `json:"signature"`
}

// TokenSigner manages Ed25519 cryptographic token issuance and fail-closed verification.
type TokenSigner struct {
	masterPrivKey ed25519.PrivateKey
	masterPubKey  ed25519.PublicKey
}

// NewTokenSigner creates a TokenSigner with the specified master private key.
func NewTokenSigner(privKey ed25519.PrivateKey) (*TokenSigner, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	pubKey := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubKey, privKey[32:])

	return &TokenSigner{
		masterPrivKey: privKey,
		masterPubKey:  pubKey,
	}, nil
}

// NewTokenVerifier creates a verifier-only TokenSigner with the specified master public key.
func NewTokenVerifier(pubKey ed25519.PublicKey) (*TokenSigner, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return &TokenSigner{
		masterPubKey: pubKey,
	}, nil
}

// GenerateTokenSigner generates a new ephemeral Ed25519 keypair for testing or development.
func GenerateTokenSigner() (*TokenSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ed25519 keypair: %w", err)
	}
	return &TokenSigner{
		masterPrivKey: priv,
		masterPubKey:  pub,
	}, nil
}

// PublicKey returns the master public key.
func (s *TokenSigner) PublicKey() ed25519.PublicKey {
	return s.masterPubKey
}

// PrivateKey returns a copy of the master private signing key, or nil for verifier-only instances.
func (s *TokenSigner) PrivateKey() ed25519.PrivateKey {
	if len(s.masterPrivKey) != ed25519.PrivateKeySize {
		return nil
	}
	cp := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(cp, s.masterPrivKey)
	return cp
}

// IssueToken creates a cryptographically signed scope token with fail-closed parameter validation.
// It returns the SignedScopeToken struct and the canonical raw JSON bytes.
func (s *TokenSigner) IssueToken(taskID, scopeID, targetIP, pluginID string, validity time.Duration) (*SignedScopeToken, []byte, error) {
	if s.masterPrivKey == nil {
		return nil, nil, errors.New("token signer does not have private key configured for issuing tokens")
	}

	if taskID == "" || scopeID == "" || pluginID == "" {
		return nil, nil, fmt.Errorf("%w: task_id, scope_id, and plugin_id cannot be empty", ErrEmptyField)
	}

	if targetIP == "" {
		return nil, nil, fmt.Errorf("%w: target_ip cannot be empty", ErrEmptyField)
	}

	if ip := net.ParseIP(targetIP); ip == nil {
		return nil, nil, fmt.Errorf("%w: '%s'", ErrInvalidTargetIP, targetIP)
	}

	if validity <= 0 {
		return nil, nil, errors.New("validity duration must be positive")
	}

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, nil, fmt.Errorf("failed to generate cryptographic nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	now := time.Now().Unix()
	issuedAt := now
	validUntil := now + int64(validity.Seconds())

	payload := ScopeTokenPayload{
		TaskID:     taskID,
		ScopeID:    scopeID,
		TargetIP:   targetIP,
		PluginID:   pluginID,
		IssuedAt:   issuedAt,
		ValidUntil: validUntil,
		Nonce:      nonce,
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal token payload: %w", err)
	}

	signature := ed25519.Sign(s.masterPrivKey, rawJSON)

	signedToken := &SignedScopeToken{
		Payload:   payload,
		RawJSON:   rawJSON,
		Signature: signature,
	}

	return signedToken, rawJSON, nil
}

// IssueTokenWithBundle creates a cryptographically signed scope token bound to a specific plugin bundle SHA-256 digest.
func (s *TokenSigner) IssueTokenWithBundle(taskID, scopeID, targetIP, pluginID, bundleSHA256 string, validity time.Duration) (*SignedScopeToken, []byte, error) {
	if s.masterPrivKey == nil {
		return nil, nil, errors.New("token signer does not have private key configured for issuing tokens")
	}

	if taskID == "" || scopeID == "" || pluginID == "" {
		return nil, nil, fmt.Errorf("%w: task_id, scope_id, and plugin_id cannot be empty", ErrEmptyField)
	}

	if targetIP == "" {
		return nil, nil, fmt.Errorf("%w: target_ip cannot be empty", ErrEmptyField)
	}

	if ip := net.ParseIP(targetIP); ip == nil {
		return nil, nil, fmt.Errorf("%w: '%s'", ErrInvalidTargetIP, targetIP)
	}

	if len(bundleSHA256) != 64 {
		return nil, nil, errors.New("bundle_sha256 must be strictly 64 hexadecimal characters")
	}

	if validity <= 0 {
		return nil, nil, errors.New("validity duration must be positive")
	}

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, nil, fmt.Errorf("failed to generate cryptographic nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	now := time.Now().Unix()
	issuedAt := now
	validUntil := now + int64(validity.Seconds())

	payload := ScopeTokenPayload{
		TaskID:       taskID,
		ScopeID:      scopeID,
		TargetIP:     targetIP,
		PluginID:     pluginID,
		IssuedAt:     issuedAt,
		ValidUntil:   validUntil,
		Nonce:        nonce,
		BundleSHA256: bundleSHA256,
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal token payload: %w", err)
	}

	signature := ed25519.Sign(s.masterPrivKey, rawJSON)

	signedToken := &SignedScopeToken{
		Payload:   payload,
		RawJSON:   rawJSON,
		Signature: signature,
	}

	return signedToken, rawJSON, nil
}


// VerifyToken verifies the Ed25519 signature over rawJSON and checks expiry against system time.
func (s *TokenSigner) VerifyToken(rawJSON []byte, signature []byte) (*ScopeTokenPayload, error) {
	return s.VerifyTokenWithTime(rawJSON, signature, time.Now())
}

// VerifyTokenWithTime performs verification using an explicit reference time (useful for deterministic tests).
func (s *TokenSigner) VerifyTokenWithTime(rawJSON []byte, signature []byte, now time.Time) (*ScopeTokenPayload, error) {
	if len(s.masterPubKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}

	if len(signature) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}

	// 1. Verify Ed25519 signature (fail-closed)
	if !ed25519.Verify(s.masterPubKey, rawJSON, signature) {
		return nil, ErrSignatureVerificationFailed
	}

	// 2. Parse canonical JSON payload
	var payload ScopeTokenPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedToken, err)
	}

	// 3. Invariant checks
	if payload.TaskID == "" || payload.ScopeID == "" || payload.TargetIP == "" || payload.PluginID == "" {
		return nil, fmt.Errorf("%w: token payload missing mandatory fields", ErrEmptyField)
	}

	if ip := net.ParseIP(payload.TargetIP); ip == nil {
		return nil, fmt.Errorf("%w: invalid target IP in verified payload", ErrInvalidTargetIP)
	}

	// 4. Clock drift check (±60 seconds window, fail-closed)
	if payload.IssuedAt > 0 && now.Unix() < payload.IssuedAt-60 {
		return nil, fmt.Errorf("%w: token issued_at (%d) is in the future beyond tolerance (now %d)", ErrTimeDrift, payload.IssuedAt, now.Unix())
	}

	// 5. Expiration check (fail-closed)
	if payload.ValidUntil < now.Unix() {
		return nil, fmt.Errorf("%w: token expired at %d, current time %d", ErrTokenExpired, payload.ValidUntil, now.Unix())
	}

	return &payload, nil
}

// SignBytes signs arbitrary payload bytes with the control plane's master Ed25519 private key.
func (s *TokenSigner) SignBytes(data []byte) ([]byte, error) {
	if len(s.masterPrivKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	return ed25519.Sign(s.masterPrivKey, data), nil
}

// VerifyBytes verifies an Ed25519 signature over data using the master public key.
func (s *TokenSigner) VerifyBytes(data []byte, signature []byte) bool {
	if len(s.masterPubKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(s.masterPubKey, data, signature)
}

// AttestDigest cryptographically signs a lowercase 64-char SHA-256 hex digest with Ed25519,
// returning the 64-char hex public key and 128-char hex signature for WORM audit_ledger rows.
func (s *TokenSigner) AttestDigest(sha256Hex string) (string, string, error) {
	normDigest, err := normalizeHex64(sha256Hex)
	if err != nil {
		return "", "", err
	}
	sig, err := s.SignBytes([]byte(normDigest))
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(s.masterPubKey), hex.EncodeToString(sig), nil
}

// VerifyDigestAttestation verifies a hex-encoded Ed25519 attestation over a SHA-256 digest.
func VerifyDigestAttestation(sha256Hex string, pubKeyHex string, sigHex string) bool {
	normDigest, err := normalizeHex64(sha256Hex)
	if err != nil {
		return false
	}
	pubKey, err := hex.DecodeString(pubKeyHex)
	if err != nil || len(pubKey) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubKey), []byte(normDigest), sig)
}

func normalizeHex64(s string) (string, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("%w: expected 64-char hex SHA-256 digest", ErrEmptyField)
	}
	return hex.EncodeToString(b), nil
}
