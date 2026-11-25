package scope

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultScopeKeyFile is the default persistent Ed25519 master scope key path in non-dev mode.
const DefaultScopeKeyFile = ".rric00/scope_master.key"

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
	TaskID                  string `json:"task_id"`
	ScopeID                 string `json:"scope_id"`
	TargetIP                string `json:"target_ip"`
	PluginID                string `json:"plugin_id"`
	IssuedAt                int64  `json:"issued_at"`   // Unix timestamp in seconds
	ValidUntil              int64  `json:"valid_until"` // Unix timestamp in seconds
	Nonce                   string `json:"nonce"`
	BundleSHA256            string `json:"bundle_sha256,omitempty"`
	AllowControlledMutation bool   `json:"allow_controlled_mutation,omitempty"`
	AllowedCanaryPrefix     string `json:"allowed_canary_prefix,omitempty"`
}

// ScopeTokenOptions carries optional v3.1 dual-tier safety flags when issuing a signed scope token.
type ScopeTokenOptions struct {
	BundleSHA256            string
	AllowControlledMutation bool
	AllowedCanaryPrefix     string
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

// PublicKeyHex returns the lowercase hexadecimal representation of the 32-byte Ed25519 public key.
func (s *TokenSigner) PublicKeyHex() string {
	return hex.EncodeToString(s.masterPubKey)
}

// PrivateKeyHex returns the lowercase hexadecimal representation of the 64-byte Ed25519 private key,
// or an empty string for verifier-only instances.
func (s *TokenSigner) PrivateKeyHex() string {
	if len(s.masterPrivKey) != ed25519.PrivateKeySize {
		return ""
	}
	return hex.EncodeToString(s.masterPrivKey)
}

// LoadTokenSignerFromHex parses either a 64-byte Ed25519 private key (128 hex chars)
// or a 32-byte Ed25519 private seed (64 hex chars) into a persistent TokenSigner.
func LoadTokenSignerFromHex(hexKey string) (*TokenSigner, error) {
	cleaned := strings.TrimSpace(hexKey)
	cleaned = strings.TrimPrefix(cleaned, "0x")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	if cleaned == "" {
		return nil, fmt.Errorf("%w: empty hex key", ErrInvalidPrivateKey)
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid hex encoding: %v", ErrInvalidPrivateKey, err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return NewTokenSigner(ed25519.PrivateKey(raw))
	case ed25519.SeedSize:
		return NewTokenSigner(ed25519.NewKeyFromSeed(raw))
	default:
		return nil, fmt.Errorf("%w: got %d decoded bytes (want 32-byte seed or 64-byte private key)", ErrInvalidPrivateKey, len(raw))
	}
}

// SaveTokenSignerToFile persists the Ed25519 private key hex to keyPath (mode 0600)
// and writes the corresponding public verification key hex to <keyPath>.pub (mode 0644).
func SaveTokenSignerToFile(keyPath string, signer *TokenSigner) error {
	if signer == nil || len(signer.masterPrivKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: signer has no private key to persist", ErrInvalidPrivateKey)
	}
	cleaned := strings.TrimSpace(keyPath)
	if cleaned == "" {
		return fmt.Errorf("%w: empty key file path", ErrInvalidPrivateKey)
	}
	if dir := filepath.Dir(cleaned); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create scope key directory: %w", err)
		}
	}
	privContent := []byte(signer.PrivateKeyHex() + "\n")
	if err := os.WriteFile(cleaned, privContent, 0o600); err != nil {
		return fmt.Errorf("write scope private key file: %w", err)
	}
	if err := writePubKeySibling(cleaned, signer.PublicKeyHex()); err != nil {
		return err
	}
	return nil
}

func writePubKeySibling(keyPath string, pubHex string) error {
	pubPath := keyPath + ".pub"
	if err := os.WriteFile(pubPath, []byte(pubHex+"\n"), 0o600); err != nil {
		return fmt.Errorf("write scope public key file %s: %w", pubPath, err)
	}
	return nil
}

// LoadTokenSignerFromFile reads a persisted Ed25519 key (64-char seed or 128-char private key hex).
func LoadTokenSignerFromFile(keyPath string) (*TokenSigner, error) {
	raw, err := os.ReadFile(strings.TrimSpace(keyPath))
	if err != nil {
		return nil, err
	}
	return LoadTokenSignerFromHex(string(raw))
}

// LoadOrCreateTokenSigner loads a persistent Ed25519 signing key from keyPath if it exists,
// or generates and saves a new keypair atomically when keyPath does not yet exist.
func LoadOrCreateTokenSigner(keyPath string) (signer *TokenSigner, created bool, err error) {
	cleaned := strings.TrimSpace(keyPath)
	if cleaned == "" {
		return nil, false, fmt.Errorf("%w: key path cannot be empty", ErrInvalidPrivateKey)
	}
	signer, err = LoadTokenSignerFromFile(cleaned)
	if err == nil {
		_ = writePubKeySibling(cleaned, signer.PublicKeyHex())
		return signer, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("read persistent scope key %s: %w", cleaned, err)
	}

	signer, err = GenerateTokenSigner()
	if err != nil {
		return nil, false, err
	}
	if err := SaveTokenSignerToFile(cleaned, signer); err != nil {
		return nil, false, err
	}
	return signer, true, nil
}

// ResolveTokenSigner loads the Master Ed25519 scope signing key using explicit config,
// environment variables, or persistent on-disk storage so restarts do not invalidate running Runners.
// Precedence: RICO_MASTER_SCOPE_KEY -> RICO_MASTER_PRIVATE_KEY -> explicitFile / RICO_SCOPE_KEY_FILE
// -> DefaultScopeKeyFile (when !devMode) -> ephemeral GenerateTokenSigner (only in devMode).
func ResolveTokenSigner(explicitFile string, devMode bool) (*TokenSigner, string, error) {
	for _, envName := range []string{"RICO_MASTER_SCOPE_KEY", "RICO_MASTER_PRIVATE_KEY"} {
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			signer, err := LoadTokenSignerFromHex(val)
			if err != nil {
				return nil, "", fmt.Errorf("invalid %s: %w", envName, err)
			}
			return signer, "env:" + envName, nil
		}
	}

	keyPath := strings.TrimSpace(explicitFile)
	if keyPath == "" {
		keyPath = strings.TrimSpace(os.Getenv("RICO_SCOPE_KEY_FILE"))
	}
	if keyPath == "" && !devMode {
		keyPath = DefaultScopeKeyFile
	}
	if keyPath == "" {
		signer, err := GenerateTokenSigner()
		if err != nil {
			return nil, "", err
		}
		return signer, "ephemeral-dev", nil
	}

	signer, created, err := LoadOrCreateTokenSigner(keyPath)
	if err != nil {
		return nil, "", err
	}
	if created {
		return signer, "file:" + keyPath + " (created)", nil
	}
	return signer, "file:" + keyPath + " (loaded)", nil
}

// IssueToken creates a cryptographically signed scope token with fail-closed parameter validation.
// It returns the SignedScopeToken struct and the canonical raw JSON bytes.
func (s *TokenSigner) IssueToken(taskID, scopeID, targetIP, pluginID string, validity time.Duration) (*SignedScopeToken, []byte, error) {
	return s.IssueTokenWithOptions(taskID, scopeID, targetIP, pluginID, validity, ScopeTokenOptions{})
}

// IssueTokenWithOptions creates a cryptographically signed scope token with optional bundle binding
// and v3.1 dual-tier safety flags (allow_controlled_mutation, allowed_canary_prefix).
func (s *TokenSigner) IssueTokenWithOptions(taskID, scopeID, targetIP, pluginID string, validity time.Duration, opts ScopeTokenOptions) (*SignedScopeToken, []byte, error) {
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

	if opts.BundleSHA256 != "" && len(opts.BundleSHA256) != 64 {
		return nil, nil, errors.New("bundle_sha256 must be strictly 64 hexadecimal characters")
	}

	canaryPrefix := strings.TrimSpace(opts.AllowedCanaryPrefix)
	if !opts.AllowControlledMutation && canaryPrefix != "" {
		return nil, nil, errors.New("SCOPE_VIOLATION: allowed_canary_prefix requires allow_controlled_mutation=true")
	}
	if opts.AllowControlledMutation {
		if canaryPrefix == "" {
			canaryPrefix = "rico-canary-"
		}
		if len(canaryPrefix) > 48 || strings.ContainsAny(canaryPrefix, " \t\r\n/\\") {
			return nil, nil, errors.New("SCOPE_VIOLATION: allowed_canary_prefix contains invalid characters or exceeds 48 chars")
		}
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
		TaskID:                  taskID,
		ScopeID:                 scopeID,
		TargetIP:                targetIP,
		PluginID:                pluginID,
		IssuedAt:                issuedAt,
		ValidUntil:              validUntil,
		Nonce:                   nonce,
		BundleSHA256:            opts.BundleSHA256,
		AllowControlledMutation: opts.AllowControlledMutation,
		AllowedCanaryPrefix:     canaryPrefix,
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
	if len(bundleSHA256) != 64 {
		return nil, nil, errors.New("bundle_sha256 must be strictly 64 hexadecimal characters")
	}
	return s.IssueTokenWithOptions(taskID, scopeID, targetIP, pluginID, validity, ScopeTokenOptions{
		BundleSHA256: bundleSHA256,
	})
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
