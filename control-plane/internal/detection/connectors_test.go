package detection_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/detection"
)

func TestCrowdStrikeProvider_MockFlow(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/token":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-cs-jwt-token",
				"expires_in":   3600,
			})
		case "/detects/queries/detects/v1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []string{"det-id-999"},
			})
		case "/detects/entities/summaries/GET/v1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []map[string]any{
					{
						"detection_id":               "det-id-999",
						"created_timestamp":          time.Now().Format(time.RFC3339),
						"max_severity_displayname":   "Critical",
						"status":                     "new",
						"behaviors": []map[string]any{
							{
								"rule_name":           "Falcon_IOA_CredentialDumping",
								"pattern_disposition": 3, // Block & Kill
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewCrowdStrikeProvider(detection.CrowdStrikeConfig{
		BaseURL:      ts.URL,
		ClientID:     "mock-client-id",
		ClientSecret: "mock-client-secret",
	})
	if err != nil {
		t.Fatalf("failed to create provider: %v", err)
	}

	ctx := context.Background()
	if err := prov.Ping(ctx); err != nil {
		t.Fatalf("ping failed: %v", err)
	}

	now := time.Now()
	query := detection.DetectionQuery{
		RunID:       "run-cs-1",
		TargetIP:    "192.168.1.100",
		TechniqueID: "T1003.001",
		StartTime:   now.Add(-1 * time.Minute),
		EndTime:     now,
	}

	records, err := prov.QueryDetections(ctx, query)
	if err != nil {
		t.Fatalf("query detections failed: %v", err)
	}

	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].Verdict != detection.VerdictBlocked {
		t.Errorf("expected VerdictBlocked, got %s", records[0].Verdict)
	}
	if records[0].Severity != "CRITICAL" {
		t.Errorf("expected CRITICAL severity, got %s", records[0].Severity)
	}
}

func TestDefenderProvider_MockFlow(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mock-tenant/oauth2/v2.0/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-mde-jwt-token",
				"expires_in":   3600,
			})
			return
		}

		if r.URL.Path == "/v1.0/security/alerts_v2" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{
						"id":              "alert-mde-123",
						"title":           "Suspicious Process Execution",
						"severity":        "High",
						"status":          "New",
						"createdDateTime": time.Now().Format(time.RFC3339),
						"mitreTechniques": []string{"T1059.001"},
						"evidence": []map[string]any{
							{
								"deviceDnsName": "test-host.corp",
								"ipAddress":     "10.0.0.50",
								"action":        "remediated",
							},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	prov, err := detection.NewDefenderProvider(detection.DefenderConfig{
		BaseURL:      ts.URL,
		TenantID:     "mock-tenant",
		ClientID:     "mock-client-id",
		ClientSecret: "mock-client-secret",
	})
	if err != nil {
		t.Fatalf("failed to create provider: %v", err)
	}

	ctx := context.Background()
	now := time.Now()
	query := detection.DetectionQuery{
		RunID:       "run-mde-1",
		TargetIP:    "10.0.0.50",
		TechniqueID: "T1059.001",
		StartTime:   now.Add(-1 * time.Minute),
		EndTime:     now,
	}

	records, err := prov.QueryDetections(ctx, query)
	if err != nil {
		t.Fatalf("query detections failed: %v", err)
	}

	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].Verdict != detection.VerdictBlocked {
		t.Errorf("expected VerdictBlocked (remediated), got %s", records[0].Verdict)
	}
}

func TestSplunkProvider_MockFlow(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/services/server/info":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case "/services/search/v2/jobs":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{
						"_time":      time.Now().Format(time.RFC3339),
						"alert_name": "Suspicious Recon Activity",
						"severity":   "Medium",
						"action":     "allowed",
						"dest_ip":    "172.16.0.22",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewSplunkProvider(detection.SplunkConfig{
		BaseURL: ts.URL,
		Token:   "mock-splunk-token",
		Index:   "main",
	})
	if err != nil {
		t.Fatalf("failed to create provider: %v", err)
	}

	ctx := context.Background()
	if err := prov.Ping(ctx); err != nil {
		t.Fatalf("ping failed: %v", err)
	}

	now := time.Now()
	query := detection.DetectionQuery{
		RunID:       "run-spl-1",
		TargetIP:    "172.16.0.22",
		TechniqueID: "T1082",
		StartTime:   now.Add(-1 * time.Minute),
		EndTime:     now,
	}

	records, err := prov.QueryDetections(ctx, query)
	if err != nil {
		t.Fatalf("query detections failed: %v", err)
	}

	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].Verdict != detection.VerdictDetected {
		t.Errorf("expected VerdictDetected (allowed), got %s", records[0].Verdict)
	}
	if records[0].Severity != "MEDIUM" {
		t.Errorf("expected MEDIUM severity, got %s", records[0].Severity)
	}
}

func TestCrowdStrikeProvider_TechniqueNameAndIDFiltering(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth2/token":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case "/detects/queries/detects/v1":
			_ = json.NewEncoder(w).Encode(map[string]any{"resources": []string{"det-kerb", "det-unrelated"}})
		case "/detects/entities/summaries/GET/v1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []map[string]any{
					{
						"detection_id":             "det-kerb",
						"created_timestamp":        time.Now().UTC().Format(time.RFC3339),
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{
								"technique":           "Kerberoasting",
								"rule_name":           "Falcon_IOA_SPN_Request",
								"pattern_disposition": 0,
							},
						},
					},
					{
						"detection_id":             "det-unrelated",
						"created_timestamp":        time.Now().UTC().Format(time.RFC3339),
						"max_severity_displayname": "Medium",
						"status":                   "new",
						"behaviors": []map[string]any{
							{
								"technique":           "Signed Binary Proxy Execution",
								"rule_name":           "Falcon_IOA_Rundll32",
								"pattern_disposition": 0,
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewCrowdStrikeProvider(detection.CrowdStrikeConfig{
		BaseURL:      ts.URL,
		ClientID:     "id",
		ClientSecret: "sec",
	})
	if err != nil {
		t.Fatalf("NewCrowdStrikeProvider: %v", err)
	}

	now := time.Now()
	recs, err := prov.QueryDetections(context.Background(), detection.DetectionQuery{
		RunID:       "run-cs-name",
		TechniqueID: "T1558.003",
		StartTime:   now.Add(-time.Minute),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections: %v", err)
	}
	if len(recs) != 1 || recs[0].AlertID != "det-kerb" {
		t.Fatalf("expected only det-kerb for T1558.003, got %+v", recs)
	}
}

func TestCrowdStrikeProvider_EmbeddedTechniqueIDsAndConflictingIDs(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/token":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case "/detects/queries/detects/v1":
			_ = json.NewEncoder(w).Encode(map[string]any{"resources": []string{"det-embedded-paren", "det-embedded-dash", "det-multi-id", "det-conflict-golden"}})
		case "/detects/entities/summaries/GET/v1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []map[string]any{
					{
						"detection_id":             "det-embedded-paren",
						"created_timestamp":        time.Now().UTC().Format(time.RFC3339),
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "Kerberoasting (T1558.003)", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-embedded-dash",
						"created_timestamp":        time.Now().UTC().Format(time.RFC3339),
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "T1558.003 - Kerberoasting", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-multi-id",
						"created_timestamp":        time.Now().UTC().Format(time.RFC3339),
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique_id": "T1558.001, T1558.003", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-conflict-golden",
						"created_timestamp":        time.Now().UTC().Format(time.RFC3339),
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "Golden Ticket (T1558.001)", "pattern_disposition": 0},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewCrowdStrikeProvider(detection.CrowdStrikeConfig{
		BaseURL:      ts.URL,
		ClientID:     "id",
		ClientSecret: "sec",
	})
	if err != nil {
		t.Fatalf("NewCrowdStrikeProvider: %v", err)
	}

	now := time.Now()
	recs, err := prov.QueryDetections(context.Background(), detection.DetectionQuery{
		RunID:       "run-cs-embedded",
		TechniqueID: "T1558.003",
		StartTime:   now.Add(-time.Minute),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 matching detections for T1558.003 (excluding det-conflict-golden), got %d: %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.AlertID == "det-conflict-golden" {
			t.Fatalf("unexpected false positive match for det-conflict-golden: %+v", r)
		}
	}
}

func TestCrowdStrikeProvider_UnderscoreTokensAndSiblingSubtechniqueIsolation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/token":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case "/detects/queries/detects/v1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []string{
					"det-underscore-tech",
					"det-underscore-multi",
					"det-legacy-underscore-conflict",
					"det-sibling-name-golden",
					"det-parent-name-kerb",
					"det-bad-boundary-prefix",
					"det-bad-boundary-suffix",
				},
			})
		case "/detects/entities/summaries/GET/v1":
			nowStr := time.Now().UTC().Format(time.RFC3339)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []map[string]any{
					{
						"detection_id":             "det-underscore-tech",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "Falcon_IOA_T1558.003", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-underscore-multi",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique_id": "T1558.001_T1558.003", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-legacy-underscore-conflict",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"rule_name": "Falcon_IOA_T1558.001", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-sibling-name-golden",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "Golden Ticket", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-parent-name-kerb",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "High",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "Steal or Forge Kerberos Tickets", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-bad-boundary-prefix",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "Low",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "AT1558.003", "pattern_disposition": 0},
						},
					},
					{
						"detection_id":             "det-bad-boundary-suffix",
						"created_timestamp":        nowStr,
						"max_severity_displayname": "Low",
						"status":                   "new",
						"behaviors": []map[string]any{
							{"technique": "T1558.0031", "pattern_disposition": 0},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prov, err := detection.NewCrowdStrikeProvider(detection.CrowdStrikeConfig{
		BaseURL:      ts.URL,
		ClientID:     "id",
		ClientSecret: "sec",
	})
	if err != nil {
		t.Fatalf("NewCrowdStrikeProvider: %v", err)
	}

	now := time.Now()
	recs, err := prov.QueryDetections(context.Background(), detection.DetectionQuery{
		RunID:       "run-cs-underscore",
		TechniqueID: "T1558.003",
		StartTime:   now.Add(-time.Minute),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections(T1558.003): %v", err)
	}

	gotIDs := make(map[string]bool, len(recs))
	for _, r := range recs {
		gotIDs[r.AlertID] = true
	}
	wantIDs := map[string]bool{
		"det-underscore-tech":  true,
		"det-underscore-multi": true,
		"det-parent-name-kerb": true,
	}
	if len(gotIDs) != len(wantIDs) {
		t.Fatalf("expected %v for T1558.003, got %v", wantIDs, gotIDs)
	}
	for id := range wantIDs {
		if !gotIDs[id] {
			t.Fatalf("missing expected match %s in %v", id, gotIDs)
		}
	}

	// Base technique query "T1558" must still match Golden Ticket + underscore T1558.001/T1558.003
	baseRecs, err := prov.QueryDetections(context.Background(), detection.DetectionQuery{
		RunID:       "run-cs-base",
		TechniqueID: "T1558",
		StartTime:   now.Add(-time.Minute),
		EndTime:     now,
	})
	if err != nil {
		t.Fatalf("QueryDetections(T1558): %v", err)
	}
	baseGot := make(map[string]bool, len(baseRecs))
	for _, r := range baseRecs {
		baseGot[r.AlertID] = true
	}
	if !baseGot["det-sibling-name-golden"] || !baseGot["det-underscore-tech"] || !baseGot["det-legacy-underscore-conflict"] {
		t.Fatalf("expected base T1558 query to match Golden Ticket and underscore T1558.* alerts, got %v", baseGot)
	}
	if baseGot["det-bad-boundary-prefix"] || baseGot["det-bad-boundary-suffix"] {
		t.Fatalf("base T1558 query must reject invalid alphanumeric-bounded IDs, got %v", baseGot)
	}
}
