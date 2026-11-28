package main

import (
	"strings"
	"testing"
)

func TestSlaveCommand_Flags(t *testing.T) {
	if slaveCmd == nil || slaveStartCmd == nil {
		t.Fatal("slave commands cannot be nil")
	}

	expectedFlags := []string{
		"slave-id", "zone", "region", "master-addr", "wire-addr",
		"ws-reverse", "ws-addr", "ws-path", "heartbeat",
		"mtls-ca", "mtls-cert", "mtls-key", "mtls-server-name", "mtls-auto-gen-dir",
	}

	for _, flagName := range expectedFlags {
		if f := slaveStartCmd.Flags().Lookup(flagName); f == nil {
			t.Errorf("expected flag '--%s' to be registered on slave start", flagName)
		}
	}
}

func TestSlaveStart_FailClosedWithoutMTLS(t *testing.T) {
	origCA, origCert, origKey, origAuto := slaveMTLSCA, slaveMTLSCert, slaveMTLSKey, slaveAutoPKIDir
	defer func() {
		slaveMTLSCA, slaveMTLSCert, slaveMTLSKey, slaveAutoPKIDir = origCA, origCert, origKey, origAuto
	}()

	t.Setenv("RICO_MTLS_CA", "")
	t.Setenv("RICO_MTLS_CERT", "")
	t.Setenv("RICO_MTLS_KEY", "")

	slaveMTLSCA = ""
	slaveMTLSCert = ""
	slaveMTLSKey = ""
	slaveAutoPKIDir = ""

	err := runSlaveStart()
	if err == nil {
		t.Fatal("expected fail-closed mTLS error when starting slave without certificates, got nil")
	}
	if !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("expected fail-closed error message, got: %v", err)
	}
}
