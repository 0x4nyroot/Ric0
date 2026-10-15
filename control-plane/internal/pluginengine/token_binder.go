package pluginengine

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/rric00/control-plane/internal/scope"
)

var (
	ErrNilTokenSigner     = errors.New("pluginengine: token signer cannot be nil")
	ErrNilBundle          = errors.New("pluginengine: plugin bundle cannot be nil")
	ErrBundleHashMismatch = errors.New("SCOPE_VIOLATION: bundle SHA-256 does not match signed authorization claim")
)

// PluginTokenBinder seals the plugin bundle SHA-256 hash inside an Ed25519 scope authorization token.
type PluginTokenBinder struct {
	signer *scope.TokenSigner
}

// NewPluginTokenBinder creates a new PluginTokenBinder instance.
func NewPluginTokenBinder(signer *scope.TokenSigner) (*PluginTokenBinder, error) {
	if signer == nil {
		return nil, ErrNilTokenSigner
	}
	return &PluginTokenBinder{signer: signer}, nil
}

// BindTokenToBundle creates a signed scope token binding taskID, scopeID, targetIP,
// pluginID, and the plugin bundle SHA-256 digest into a single cryptographic claim.
func (b *PluginTokenBinder) BindTokenToBundle(
	taskID, scopeID, targetIP, pluginID string,
	bundle *PluginBundle,
	validity time.Duration,
) (*scope.SignedScopeToken, []byte, error) {
	if bundle == nil {
		return nil, nil, ErrNilBundle
	}
	if bundle.BundleSHA256 == "" || len(bundle.BundleSHA256) != 64 {
		return nil, nil, fmt.Errorf("invalid bundle SHA-256 in bundle: '%s'", bundle.BundleSHA256)
	}

	return b.signer.IssueTokenWithBundle(
		taskID,
		scopeID,
		targetIP,
		pluginID,
		bundle.BundleSHA256,
		validity,
	)
}

// VerifyTokenAndBundle verifies the Ed25519 signature over rawJSON, ensures validity window has not
// expired, and performs constant-time comparison between the signed BundleSHA256 claim and bundle.BundleSHA256.
func (b *PluginTokenBinder) VerifyTokenAndBundle(
	rawJSON []byte,
	signature []byte,
	bundle *PluginBundle,
) (*scope.ScopeTokenPayload, error) {
	if bundle == nil {
		return nil, ErrNilBundle
	}

	// 1. Verify Ed25519 cryptographic signature and expiry
	payload, err := b.signer.VerifyToken(rawJSON, signature)
	if err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	// 2. Fail-closed verification: token must contain bundle_sha256 matching the bundle
	if payload.BundleSHA256 == "" {
		return nil, fmt.Errorf("%w: token claim does not specify bundle_sha256", ErrBundleHashMismatch)
	}

	if subtle.ConstantTimeCompare([]byte(payload.BundleSHA256), []byte(bundle.BundleSHA256)) != 1 {
		return nil, fmt.Errorf(
			"%w: signed %s != bundle %s",
			ErrBundleHashMismatch,
			payload.BundleSHA256,
			bundle.BundleSHA256,
		)
	}

	return payload, nil
}
