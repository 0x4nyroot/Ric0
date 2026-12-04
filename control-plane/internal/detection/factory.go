package detection

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// NewEngineFromEnv builds a detection Engine from environment variables and optional
// explicit provider names (e.g. "wazuh", "crowdstrike", "defender", "splunk", "simulated").
//
// Provider selection precedence:
//  1. explicitSources arguments (comma-separated allowed)
//  2. RICO_DETECTION_PROVIDER environment variable (comma-separated allowed)
//  3. Auto-registration of live providers whose required credentials/endpoints exist in env.
//
// Fail-Closed Honesty: SimulatedProvider is NEVER registered automatically unless
// explicitly named via explicitSources or RICO_DETECTION_PROVIDER.
func NewEngineFromEnv(explicitSources ...string) (*Engine, []error) {
	engine := NewEngine()
	var errs []error

	requested := parseRequestedProviders(explicitSources)
	if len(requested) == 0 {
		requested = parseRequestedProviders([]string{os.Getenv("RICO_DETECTION_PROVIDER")})
	}

	if len(requested) > 0 {
		seen := make(map[string]struct{}, len(requested))
		for _, name := range requested {
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			if err := registerNamedProviderFromEnv(engine, name); err != nil {
				errs = append(errs, err)
			}
		}
		return engine, errs
	}

	// Auto-detect genuinely configured live SIEM/EDR providers (never fake simulated alerts)
	if envTrim("RICO_WAZUH_URL") != "" {
		if err := registerWazuhFromEnv(engine); err != nil {
			errs = append(errs, err)
		}
	}
	if envTrim("RICO_CROWDSTRIKE_URL") != "" ||
		(envTrim("RICO_CROWDSTRIKE_CLIENT_ID") != "" && envTrim("RICO_CROWDSTRIKE_CLIENT_SECRET") != "") {
		if err := registerCrowdStrikeFromEnv(engine); err != nil {
			errs = append(errs, err)
		}
	}
	if envTrim("RICO_DEFENDER_URL") != "" ||
		(envTrim("RICO_DEFENDER_TENANT_ID") != "" && envTrim("RICO_DEFENDER_CLIENT_ID") != "" && envTrim("RICO_DEFENDER_CLIENT_SECRET") != "") {
		if err := registerDefenderFromEnv(engine); err != nil {
			errs = append(errs, err)
		}
	}
	if envTrim("RICO_DEFENDER_IDENTITY_URL") != "" ||
		(envTrim("RICO_DEFENDER_IDENTITY_TENANT_ID") != "" && envTrim("RICO_DEFENDER_IDENTITY_CLIENT_ID") != "" && envTrim("RICO_DEFENDER_IDENTITY_CLIENT_SECRET") != "") {
		if err := registerDefenderIdentityFromEnv(engine); err != nil {
			errs = append(errs, err)
		}
	}
	if envTrim("RICO_SPLUNK_URL") != "" &&
		(envTrim("RICO_SPLUNK_TOKEN") != "" || envTrim("RICO_SPLUNK_USER") != "") {
		if err := registerSplunkFromEnv(engine); err != nil {
			errs = append(errs, err)
		}
	}

	return engine, errs
}

func parseRequestedProviders(rawList []string) []string {
	var out []string
	for _, raw := range rawList {
		for _, part := range strings.Split(raw, ",") {
			norm := strings.ToLower(strings.TrimSpace(part))
			if norm != "" && norm != "auto" {
				out = append(out, norm)
			}
		}
	}
	return out
}

func registerNamedProviderFromEnv(engine *Engine, name string) error {
	switch name {
	case string(SourceWazuh):
		return registerWazuhFromEnv(engine)
	case string(SourceCrowdStrike):
		return registerCrowdStrikeFromEnv(engine)
	case string(SourceDefender):
		return registerDefenderFromEnv(engine)
	case string(SourceDefenderIdentity), "mdi":
		return registerDefenderIdentityFromEnv(engine)
	case string(SourceSplunk):
		return registerSplunkFromEnv(engine)
	case string(SourceSimulated):
		engine.RegisterProvider(NewSimulatedProvider())
		return nil
	default:
		return fmt.Errorf("unknown detection provider %q", name)
	}
}

func registerWazuhFromEnv(engine *Engine) error {
	baseURL := envTrim("RICO_WAZUH_URL")
	alertsURL := envTrim("RICO_WAZUH_ALERTS_URL")
	indexerURL := envTrim("RICO_WAZUH_INDEXER_URL")
	indexerUser := envTrim("RICO_WAZUH_INDEXER_USER")
	indexerPass := envTrim("RICO_WAZUH_INDEXER_PASSWORD")
	user := envTrim("RICO_WAZUH_USER")
	pass := envTrim("RICO_WAZUH_PASSWORD")
	if baseURL == "" {
		return fmt.Errorf("wazuh provider requested but RICO_WAZUH_URL is unset")
	}
	prov, err := NewWazuhProvider(WazuhConfig{
		BaseURL:            baseURL,
		AlertsURL:          alertsURL,
		IndexerURL:         indexerURL,
		IndexerUser:        indexerUser,
		IndexerPassword:    indexerPass,
		Username:           user,
		Password:           pass,
		InsecureSkipVerify: envBool("RICO_WAZUH_INSECURE_TLS", false),
	})
	if err != nil {
		return fmt.Errorf("wazuh provider init failed: %w", err)
	}
	engine.RegisterProvider(prov)
	return nil
}

func registerCrowdStrikeFromEnv(engine *Engine) error {
	baseURL := envTrim("RICO_CROWDSTRIKE_URL")
	clientID := envTrim("RICO_CROWDSTRIKE_CLIENT_ID")
	secret := envTrim("RICO_CROWDSTRIKE_CLIENT_SECRET")
	if baseURL == "" && (clientID == "" || secret == "") {
		return fmt.Errorf("crowdstrike provider requested but RICO_CROWDSTRIKE_URL / client credentials are unset")
	}
	prov, err := NewCrowdStrikeProvider(CrowdStrikeConfig{
		BaseURL:      baseURL,
		ClientID:     clientID,
		ClientSecret: secret,
	})
	if err != nil {
		return fmt.Errorf("crowdstrike provider init failed: %w", err)
	}
	engine.RegisterProvider(prov)
	return nil
}

func registerDefenderFromEnv(engine *Engine) error {
	baseURL := envTrim("RICO_DEFENDER_URL")
	tenantID := envTrim("RICO_DEFENDER_TENANT_ID")
	clientID := envTrim("RICO_DEFENDER_CLIENT_ID")
	secret := envTrim("RICO_DEFENDER_CLIENT_SECRET")
	if baseURL == "" && (tenantID == "" || clientID == "" || secret == "") {
		return fmt.Errorf("defender provider requested but RICO_DEFENDER_URL / tenant credentials are unset")
	}
	prov, err := NewDefenderProvider(DefenderConfig{
		BaseURL:      baseURL,
		TenantID:     tenantID,
		ClientID:     clientID,
		ClientSecret: secret,
	})
	if err != nil {
		return fmt.Errorf("defender provider init failed: %w", err)
	}
	engine.RegisterProvider(prov)
	return nil
}

func registerDefenderIdentityFromEnv(engine *Engine) error {
	baseURL := envTrim("RICO_DEFENDER_IDENTITY_URL")
	tenantID := envTrim("RICO_DEFENDER_IDENTITY_TENANT_ID")
	clientID := envTrim("RICO_DEFENDER_IDENTITY_CLIENT_ID")
	secret := envTrim("RICO_DEFENDER_IDENTITY_CLIENT_SECRET")
	forest := envTrim("RICO_DEFENDER_IDENTITY_FOREST")
	if baseURL == "" && (tenantID == "" || clientID == "" || secret == "") {
		return fmt.Errorf("defender_identity provider requested but RICO_DEFENDER_IDENTITY_URL / tenant credentials are unset")
	}
	prov, err := NewDefenderForIdentityProvider(DefenderIdentityConfig{
		BaseURL:      baseURL,
		TenantID:     tenantID,
		ClientID:     clientID,
		ClientSecret: secret,
		ForestName:   forest,
	})
	if err != nil {
		return fmt.Errorf("defender_identity provider init failed: %w", err)
	}
	engine.RegisterProvider(prov)
	return nil
}

func registerSplunkFromEnv(engine *Engine) error {
	baseURL := envTrim("RICO_SPLUNK_URL")
	token := envTrim("RICO_SPLUNK_TOKEN")
	user := envTrim("RICO_SPLUNK_USER")
	pass := envTrim("RICO_SPLUNK_PASSWORD")
	index := envTrim("RICO_SPLUNK_INDEX")
	if baseURL == "" {
		return fmt.Errorf("splunk provider requested but RICO_SPLUNK_URL is unset")
	}
	prov, err := NewSplunkProvider(SplunkConfig{
		BaseURL:            baseURL,
		Token:              token,
		Username:           user,
		Password:           pass,
		Index:              index,
		InsecureSkipVerify: envBool("RICO_SPLUNK_INSECURE_TLS", false),
	})
	if err != nil {
		return fmt.Errorf("splunk provider init failed: %w", err)
	}
	engine.RegisterProvider(prov)
	return nil
}

func envTrim(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

func envBool(key string, fallback bool) bool {
	val := envTrim(key)
	if val == "" {
		return fallback
	}
	b, err := strconv.ParseBool(val)
	if err != nil {
		return fallback
	}
	return b
}
