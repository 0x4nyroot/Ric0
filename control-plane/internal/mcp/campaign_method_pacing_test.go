package mcp

import (
	"testing"
)

func TestCampaignMethodCompatibilityAndForwarding(t *testing.T) {
	postOnly := discoveredEndpoint{
		Path:            "/api/adoptions",
		Methods:         []string{"POST"},
		PreferredMethod: "POST",
	}
	getEndpoint := discoveredEndpoint{
		Path:            "/api/adoptions/cleanings",
		Methods:         []string{"GET"},
		PreferredMethod: "GET",
	}
	unknownMethod := discoveredEndpoint{
		Path: "/legacy",
	}

	if endpointSupportsReadMethod(postOnly) {
		t.Fatalf("expected POST-only endpoint to not support read methods")
	}
	if !endpointSupportsReadMethod(getEndpoint) {
		t.Fatalf("expected GET endpoint to support read methods")
	}
	if !endpointSupportsReadMethod(unknownMethod) {
		t.Fatalf("expected endpoint without explicit methods to default to read-compatible")
	}

	if !isGetOnlyCampaignProbe("plugin-appsec-336-sec_header_coop_coep_corp_audit") {
		t.Fatalf("expected sec_header probe to be classified as GET-only")
	}
	if !isGetOnlyCampaignProbe("plugin-appsec-368-diff_cache_poison_unkeyed_header_verify") {
		t.Fatalf("expected cache_poison probe to be classified as GET-only")
	}
	if isGetOnlyCampaignProbe("plugin-appsec-367-http_keepalive_cl0_connection_desync") {
		t.Fatalf("expected keepalive CL.0 probe not to be classified as GET-only")
	}

	// Non-injection probes must still receive PreferredMethod from OpenAPI discovery.
	discoveredByPath := map[string]discoveredEndpoint{
		"/api/adoptions": postOnly,
	}
	overrides := buildCampaignProbeOverrides(
		map[string]any{},
		"plugin-appsec-395-oauth2_par_dpop_replay_binding_audit",
		"/api/adoptions",
		discoveredByPath,
	)
	if overrides["http_method"] != "POST" {
		t.Fatalf("expected http_method=POST forwarded for non-injection probe, got %q", overrides["http_method"])
	}
	if overrides["target_path"] != "/api/adoptions" {
		t.Fatalf("expected target_path=/api/adoptions, got %q", overrides["target_path"])
	}
}

func TestCampaignRateLimitPacingHelpers(t *testing.T) {
	if got := parseClampedMillisArg(float64(250), 10000); got != 250 {
		t.Fatalf("expected 250ms, got %d", got)
	}
	if got := parseClampedMillisArg(float64(-50), 10000); got != 0 {
		t.Fatalf("expected negative delay clamped to 0, got %d", got)
	}
	if got := parseClampedMillisArg(float64(99999), 10000); got != 10000 {
		t.Fatalf("expected excessive delay clamped to 10000, got %d", got)
	}

	if !isProbeResultRateLimited(map[string]any{
		"telemetry": map[string]any{"verdict": "RATE_LIMITED_429", "http_status": 429},
	}) {
		t.Fatalf("expected RATE_LIMITED_429 telemetry to be detected")
	}
	if !isProbeResultRateLimited(map[string]any{
		"telemetry": map[string]any{"verdict": "OTHER", "http_status": float64(429)},
	}) {
		t.Fatalf("expected HTTP 429 telemetry to be detected")
	}
	if isProbeResultRateLimited(map[string]any{
		"telemetry": map[string]any{"verdict": "CONTROL_ENFORCED", "http_status": 200},
	}) {
		t.Fatalf("did not expect HTTP 200 to be flagged as rate-limited")
	}
}
