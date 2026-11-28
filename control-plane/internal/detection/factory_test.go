package detection

import (
	"slices"
	"testing"
)

func TestNewEngineFromEnv_DefaultsFailClosed(t *testing.T) {
	for _, key := range []string{
		"RICO_DETECTION_PROVIDER",
		"RICO_WAZUH_URL", "RICO_WAZUH_USER", "RICO_WAZUH_PASSWORD",
		"RICO_CROWDSTRIKE_URL", "RICO_CROWDSTRIKE_CLIENT_ID", "RICO_CROWDSTRIKE_CLIENT_SECRET",
		"RICO_DEFENDER_URL", "RICO_DEFENDER_TENANT_ID", "RICO_DEFENDER_CLIENT_ID", "RICO_DEFENDER_CLIENT_SECRET",
		"RICO_DEFENDER_IDENTITY_URL", "RICO_DEFENDER_IDENTITY_TENANT_ID", "RICO_DEFENDER_IDENTITY_CLIENT_ID", "RICO_DEFENDER_IDENTITY_CLIENT_SECRET", "RICO_DEFENDER_IDENTITY_FOREST",
		"RICO_SPLUNK_URL", "RICO_SPLUNK_TOKEN", "RICO_SPLUNK_USER",
	} {
		t.Setenv(key, "")
	}

	eng, errs := NewEngineFromEnv()
	if len(errs) != 0 {
		t.Fatalf("unexpected errors when no providers configured: %v", errs)
	}
	if len(eng.Providers()) != 0 {
		t.Fatalf("expected 0 auto-registered providers (must never fake simulated), got %v", eng.Providers())
	}
}

func TestNewEngineFromEnv_ExplicitAndAutoProviders(t *testing.T) {
	t.Setenv("RICO_DETECTION_PROVIDER", "simulated,wazuh")
	t.Setenv("RICO_WAZUH_URL", "https://127.0.0.1:15500")
	t.Setenv("RICO_WAZUH_USER", "wazuh-wui")
	t.Setenv("RICO_WAZUH_PASSWORD", "Secret123")
	t.Setenv("RICO_WAZUH_INSECURE_TLS", "true")

	eng, errs := NewEngineFromEnv()
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	provs := eng.Providers()
	if !slices.Contains(provs, SourceSimulated) || !slices.Contains(provs, SourceWazuh) {
		t.Fatalf("expected simulated and wazuh providers, got %v", provs)
	}

	// Explicit override takes precedence over RICO_DETECTION_PROVIDER
	t.Setenv("RICO_SPLUNK_URL", "http://127.0.0.1:18088")
	t.Setenv("RICO_SPLUNK_TOKEN", "tok-test")
	eng2, errs2 := NewEngineFromEnv("splunk")
	if len(errs2) != 0 {
		t.Fatalf("unexpected errors on explicit splunk: %v", errs2)
	}
	provs2 := eng2.Providers()
	if len(provs2) != 1 || provs2[0] != SourceSplunk {
		t.Fatalf("expected only splunk provider, got %v", provs2)
	}

	// Missing required URL for explicit provider fails honestly via error list
	t.Setenv("RICO_WAZUH_URL", "")
	eng3, errs3 := NewEngineFromEnv("wazuh")
	if len(errs3) == 0 || len(eng3.Providers()) != 0 {
		t.Fatalf("expected error when wazuh URL is missing, got provs=%v errs=%v", eng3.Providers(), errs3)
	}
}
