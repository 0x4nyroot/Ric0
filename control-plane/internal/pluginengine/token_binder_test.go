package pluginengine

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/scope"
)

func TestPluginTokenBinder_Success(t *testing.T) {
	signer, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed generating token signer: %v", err)
	}

	binder, err := NewPluginTokenBinder(signer)
	if err != nil {
		t.Fatalf("failed initializing binder: %v", err)
	}

	bundle := &PluginBundle{
		PluginID:     "plugin-t1082",
		BundleSHA256: strings.Repeat("e", 64),
	}

	signedToken, rawJSON, err := binder.BindTokenToBundle(
		"task-bind-01",
		"scope-vlan-10",
		"192.168.10.50",
		"plugin-t1082",
		bundle,
		15*time.Minute,
	)
	if err != nil {
		t.Fatalf("BindTokenToBundle failed: %v", err)
	}

	if signedToken.Payload.BundleSHA256 != bundle.BundleSHA256 {
		t.Fatalf("expected payload bundle SHA to match")
	}

	// Verify token bound to bundle
	payload, err := binder.VerifyTokenAndBundle(rawJSON, signedToken.Signature, bundle)
	if err != nil {
		t.Fatalf("VerifyTokenAndBundle failed: %v", err)
	}

	if payload.TaskID != "task-bind-01" || payload.BundleSHA256 != bundle.BundleSHA256 {
		t.Fatalf("verified payload claims mismatch")
	}
}

func TestPluginTokenBinder_TamperedBundleHash_Rejected(t *testing.T) {
	signer, _ := scope.GenerateTokenSigner()
	binder, _ := NewPluginTokenBinder(signer)

	bundleOriginal := &PluginBundle{
		PluginID:     "plugin-t1082",
		BundleSHA256: strings.Repeat("a", 64),
	}

	signedToken, rawJSON, err := binder.BindTokenToBundle(
		"task-tamper-01",
		"scope-vlan-10",
		"192.168.10.50",
		"plugin-t1082",
		bundleOriginal,
		15*time.Minute,
	)
	if err != nil {
		t.Fatalf("BindTokenToBundle failed: %v", err)
	}

	// Tampered bundle with a different hash
	bundleTampered := &PluginBundle{
		PluginID:     "plugin-t1082",
		BundleSHA256: strings.Repeat("b", 64),
	}

	_, err = binder.VerifyTokenAndBundle(rawJSON, signedToken.Signature, bundleTampered)
	if err == nil {
		t.Fatal("expected ErrBundleHashMismatch on tampered bundle, got nil")
	}

	if !errors.Is(err, ErrBundleHashMismatch) {
		t.Fatalf("expected ErrBundleHashMismatch, got: %v", err)
	}
}

func TestPluginTokenBinder_TamperedSignature_Rejected(t *testing.T) {
	signer, _ := scope.GenerateTokenSigner()
	binder, _ := NewPluginTokenBinder(signer)

	bundle := &PluginBundle{
		PluginID:     "plugin-t1082",
		BundleSHA256: strings.Repeat("c", 64),
	}

	signedToken, rawJSON, _ := binder.BindTokenToBundle(
		"task-sig-01",
		"scope-vlan-10",
		"192.168.10.50",
		"plugin-t1082",
		bundle,
		15*time.Minute,
	)

	// Corrupt signature
	tamperedSig := make([]byte, len(signedToken.Signature))
	copy(tamperedSig, signedToken.Signature)
	tamperedSig[0] ^= 0xFF

	_, err := binder.VerifyTokenAndBundle(rawJSON, tamperedSig, bundle)
	if err == nil {
		t.Fatal("expected signature verification failure, got nil")
	}
}
