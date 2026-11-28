package detection_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/detection"
)

func TestDefenderForIdentityProvider_AlertsV2_KQL_And_FailClosed(t *testing.T) {
	var capturedKQL string
	var returnHTTP500 bool
	var emptyAlertsV2 bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ad-tenant/oauth2/v2.0/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mdi-test-jwt",
				"expires_in":   3600,
			})
		case "/v1.0/security/alerts_v2":
			if returnHTTP500 {
				http.Error(w, "graph unavailable", http.StatusInternalServerError)
				return
			}
			if emptyAlertsV2 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{
						"id":               "non-mdi-alert",
						"title":            "MDE endpoint alert (must be filtered out by MDI)",
						"severity":         "high",
						"serviceSource":    "microsoftDefenderForEndpoint",
						"createdDateTime":  time.Now().UTC().Format(time.RFC3339),
						"mitreTechniques":  []string{"T1558.003"},
						"domainController": "DC01.corp.rric00.internal",
					},
					{
						"id":               "mdi-alert-01",
						"title":            "Suspected Kerberoasting activity (RC4)",
						"severity":         "high",
						"serviceSource":    "microsoftDefenderForIdentity",
						"createdDateTime":  time.Now().UTC().Format(time.RFC3339),
						"mitreTechniques":  []string{"T1558.003"},
						"domainName":       "CORP.RRIC00.INTERNAL",
						"domainController": "DC01.corp.rric00.internal",
						"protocol":         "Kerberos",
						"encryptionType":   "RC4-HMAC",
						"kdcErrorCode":     14,
						"evidence": []map[string]any{
							{
								"deviceDnsName": "DC01.corp.rric00.internal",
								"ipAddress":     "10.50.0.10",
								"action":        "detected",
							},
						},
					},
				},
			})
		case "/v1.0/security/runHuntingQuery":
			b, _ := io.ReadAll(r.Body)
			capturedKQL = string(b)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"ReportId":              "kql-row-01",
						"Timestamp":             time.Now().UTC().Format(time.RFC3339),
						"ActionType":            "KerberosTgsRequest",
						"Protocol":              "Kerberos",
						"FailureReason":         "rejected_rc4",
						"TechniqueId":           "T1558.003",
						"Severity":              "CRITICAL",
						"IPAddress":             "10.50.0.10",
						"DestinationDeviceName": "DC01.corp.rric00.internal",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewDefenderForIdentityProvider(detection.DefenderIdentityConfig{
		TenantID:     "ad-tenant",
		ClientID:     "mdi-client",
		ClientSecret: "mdi-secret",
		BaseURL:      ts.URL,
		ForestName:   "corp.rric00.internal",
	})
	if err != nil {
		t.Fatalf("NewDefenderForIdentityProvider: %v", err)
	}

	ctx := context.Background()
	if err := prov.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// 1. Parent technique query (T1558) matches T1558.003, filters out MDE serviceSource, merges KQL row, fills ForestName from cfg
	now := time.Now()
	recs, err := prov.QueryDetections(ctx, detection.DetectionQuery{
		RunID:       "run-mdi-1",
		TargetIP:    "10.50.0.10",
		TargetHost:  "DC01.corp.rric00.internal",
		TechniqueID: "T1558",
		StartTime:   now.Add(-30 * time.Second),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (1 MDI alert + 1 KQL hunting, excluding MDE), got %d: %+v", len(recs), recs)
	}
	if recs[0].AlertID != "mdi-alert-01" || recs[0].Verdict != detection.VerdictDetected {
		t.Fatalf("expected mdi-alert-01 VerdictDetected, got %+v", recs[0])
	}
	if recs[0].RawTelemetry["forest_name"] != "corp.rric00.internal" {
		t.Fatalf("expected forest_name fallback from config, got %v", recs[0].RawTelemetry["forest_name"])
	}
	if recs[1].AlertID != "kql-row-01" || recs[1].Verdict != detection.VerdictBlocked {
		t.Fatalf("expected kql-row-01 VerdictBlocked (rejected_rc4), got %+v", recs[1])
	}
	if !strings.Contains(capturedKQL, "TechniqueId startswith 'T1558.'") {
		t.Fatalf("expected parent-technique prefix match in KQL, got: %s", capturedKQL)
	}

	// 2. Sub-technique isolation: T1558.001 query must NOT match T1558.003 alert
	recsIsolated, err := prov.QueryDetections(ctx, detection.DetectionQuery{
		RunID:       "run-mdi-iso",
		TargetIP:    "10.50.0.10",
		TargetHost:  "DC01.corp.rric00.internal",
		TechniqueID: "T1558.001",
		StartTime:   now.Add(-30 * time.Second),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections isolation: %v", err)
	}
	for _, r := range recsIsolated {
		if r.AlertID == "mdi-alert-01" {
			t.Fatalf("sub-technique T1558.001 query unexpectedly matched T1558.003 alert %+v", r)
		}
	}

	// 3. KQL Fallback when alerts_v2 returns empty + KQL single-quote sanitization
	emptyAlertsV2 = true
	recs2, err := prov.QueryDetections(ctx, detection.DetectionQuery{
		RunID:       "run-mdi-2",
		TargetIP:    "10.50.0.10' or 1==1",
		TechniqueID: "T1558.003'; drop table",
		StartTime:   now.Add(-30 * time.Second),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections fallback: %v", err)
	}
	if strings.Contains(capturedKQL, "T1558.003'") || strings.Contains(capturedKQL, "10.50.0.10'") {
		t.Fatalf("expected single quotes stripped from KQL query, got: %s", capturedKQL)
	}
	_ = recs2

	// 3. Fail-closed on alerts_v2 HTTP 500
	emptyAlertsV2 = false
	returnHTTP500 = true
	_, err = prov.QueryDetections(ctx, detection.DetectionQuery{
		RunID:       "run-mdi-3",
		TargetIP:    "10.50.0.10",
		TechniqueID: "T1558.003",
		StartTime:   now.Add(-30 * time.Second),
		EndTime:     now,
	})
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("expected HTTP 500 error propagation, got: %v", err)
	}
}

func TestNewEngineFromEnv_DefenderForIdentity(t *testing.T) {
	t.Setenv("RICO_DETECTION_PROVIDER", "")
	t.Setenv("RICO_DEFENDER_IDENTITY_URL", "https://mdi.mock.local")
	t.Setenv("RICO_DEFENDER_IDENTITY_TENANT_ID", "t-1")
	t.Setenv("RICO_DEFENDER_IDENTITY_CLIENT_ID", "c-1")
	t.Setenv("RICO_DEFENDER_IDENTITY_CLIENT_SECRET", "s-1")
	t.Setenv("RICO_DEFENDER_IDENTITY_FOREST", "corp.rric00.internal")

	engAuto, errs := detection.NewEngineFromEnv()
	if len(errs) != 0 {
		t.Fatalf("unexpected auto env errors: %v", errs)
	}
	if !slices.Contains(engAuto.Providers(), detection.SourceDefenderIdentity) {
		t.Fatalf("expected auto-registered SourceDefenderIdentity, got %v", engAuto.Providers())
	}

	engAlias, errsAlias := detection.NewEngineFromEnv("mdi")
	if len(errsAlias) != 0 || !slices.Contains(engAlias.Providers(), detection.SourceDefenderIdentity) {
		t.Fatalf("expected alias 'mdi' to register SourceDefenderIdentity, got provs=%v errs=%v", engAlias.Providers(), errsAlias)
	}

	t.Setenv("RICO_DEFENDER_IDENTITY_URL", "")
	t.Setenv("RICO_DEFENDER_IDENTITY_TENANT_ID", "")
	engFail, errsFail := detection.NewEngineFromEnv("defender_identity")
	if len(errsFail) == 0 || len(engFail.Providers()) != 0 {
		t.Fatalf("expected error when defender_identity env config missing, got provs=%v errs=%v", engFail.Providers(), errsFail)
	}
	_ = errors.New("")
}

func TestDefenderForIdentityProvider_KQLTargetHostFilterWithoutIP(t *testing.T) {
	var capturedKQL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ad-tenant/oauth2/v2.0/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case "/v1.0/security/alerts_v2":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		case "/v1.0/security/runHuntingQuery":
			b, _ := io.ReadAll(r.Body)
			capturedKQL = string(b)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"ReportId":              "row-dc01",
						"Timestamp":             time.Now().UTC().Format(time.RFC3339),
						"ActionType":            "KerberosTgsRequest",
						"Protocol":              "Kerberos",
						"FailureReason":         "rejected",
						"TechniqueId":           "T1558.003",
						"Severity":              "HIGH",
						"IPAddress":             "",
						"DestinationDeviceName": "DC01.corp.rric00.internal",
					},
					{
						"ReportId":              "row-dc02",
						"Timestamp":             time.Now().UTC().Format(time.RFC3339),
						"ActionType":            "KerberosTgsRequest",
						"Protocol":              "Kerberos",
						"FailureReason":         "rejected",
						"TechniqueId":           "T1558.003",
						"Severity":              "HIGH",
						"IPAddress":             "",
						"DestinationDeviceName": "DC02.other.rric00.internal",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewDefenderForIdentityProvider(detection.DefenderIdentityConfig{
		TenantID:     "ad-tenant",
		ClientID:     "c",
		ClientSecret: "s",
		BaseURL:      ts.URL,
	})
	if err != nil {
		t.Fatalf("NewDefenderForIdentityProvider: %v", err)
	}

	now := time.Now()
	recs, err := prov.QueryDetections(context.Background(), detection.DetectionQuery{
		RunID:       "run-mdi-host",
		TargetHost:  "dc01.corp.rric00.internal",
		TechniqueID: "T1558.003",
		StartTime:   now.Add(-time.Minute),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections: %v", err)
	}
	if !strings.Contains(capturedKQL, "DestinationDeviceName =~ 'dc01.corp.rric00.internal'") {
		t.Fatalf("expected KQL query to filter by DestinationDeviceName, got: %s", capturedKQL)
	}
	if len(recs) != 1 || recs[0].AlertID != "row-dc01" {
		t.Fatalf("expected only row-dc01 matching TargetHost, got: %+v", recs)
	}
}
