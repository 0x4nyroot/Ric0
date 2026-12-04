package detection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// TestWazuhProvider_AuthAndPing exercises JWT auth & ping parsing against an in-process HTTP mock (not a live Wazuh manager).
func TestWazuhProvider_AuthAndPing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "wazuh-wui" || pass != "Secret123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]string{
					"token": "wazuh_jwt_sample_token_12345",
				},
				"error": 0,
			})
		case "/manager/status":
			auth := r.Header.Get("Authorization")
			if auth != "Bearer wazuh_jwt_sample_token_12345" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"status":"running"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	provider, err := NewWazuhProvider(WazuhConfig{
		BaseURL:  server.URL,
		Username: "wazuh-wui",
		Password: "Secret123",
	})
	if err != nil {
		t.Fatalf("unexpected NewWazuhProvider error: %v", err)
	}

	if provider.Name() != SourceWazuh {
		t.Errorf("expected SourceWazuh, got %s", provider.Name())
	}

	ctx := context.Background()
	if err := provider.Ping(ctx); err != nil {
		t.Errorf("expected successful ping, got %v", err)
	}
}

func TestWazuhProvider_QueryDetections(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]string{
					"token": "valid_token",
				},
				"error": 0,
			})
		case "/alerts":
			if r.Header.Get("Authorization") != "Bearer valid_token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"affected_items": []map[string]interface{}{
						{
							"id":        "wazuh-alert-99182",
							"timestamp": time.Now().Format(time.RFC3339),
							"rule": map[string]interface{}{
								"id":          5501,
								"level":       7,
								"description": "PAM authentication failure detected on target",
								"mitre": map[string]interface{}{
									"id": []string{"T1110.001"},
								},
							},
							"agent": map[string]interface{}{
								"id":   "001",
								"name": "rico-target-linux-standard",
								"ip":   "172.38.0.20",
							},
							"full_log": "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0",
						},
					},
					"total_affected_items": 1,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	provider, err := NewWazuhProvider(WazuhConfig{
		BaseURL:  server.URL,
		Username: "admin",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("unexpected NewWazuhProvider error: %v", err)
	}

	query := DetectionQuery{
		RunID:       "run-test-123",
		TargetIP:    "172.38.0.20",
		TechniqueID: "T1110.001",
		StartTime:   time.Now().Add(-5 * time.Second),
		EndTime:     time.Now(),
	}

	records, err := provider.QueryDetections(context.Background(), query)
	if err != nil {
		t.Fatalf("QueryDetections failed: %v", err)
	}

	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}

	rec := records[0]
	if rec.AlertID != "wazuh-alert-99182" {
		t.Errorf("expected wazuh-alert-99182, got %s", rec.AlertID)
	}
	if rec.Source != SourceWazuh {
		t.Errorf("expected SourceWazuh, got %s", rec.Source)
	}
	if rec.Verdict != VerdictDetected {
		t.Errorf("expected VerdictDetected, got %s", rec.Verdict)
	}
}

func TestWazuhProvider_Batch4NetworkAndADProbesCorrelation(t *testing.T) {
	batch4Techniques := []struct {
		techID string
		ruleID int
		desc   string
	}{
		{"T1558.001", 94101, "Kerberos Golden Ticket TGT lifetime policy audit triggered"},
		{"T1557.001", 94102, "LLMNR/NBT-NS multicast poisoning canary telemetry observed"},
		{"T1001.002", 94103, "C2 steganography PNG LSB carrier telemetry detected"},
		{"T1573.001", 94104, "Symmetric ChaCha20 C2 frame canary telemetry detected"},
		{"T1041", 94105, "Exfiltration over C2 channel chunked DLP canary detected"},
		{"T1486", 94106, "Ransomware file encryption canary staged and wiped"},
		{"T1498.001", 94107, "Direct network flood backlog and ICMP rate limit audit"},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data":  map[string]string{"token": "batch4_wazuh_token"},
				"error": 0,
			})
		case "/alerts":
			if r.Header.Get("Authorization") != "Bearer batch4_wazuh_token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			items := make([]map[string]interface{}, 0, len(batch4Techniques))
			for idx, b := range batch4Techniques {
				items = append(items, map[string]interface{}{
					"id":        "wazuh-b4-" + b.techID,
					"timestamp": time.Now().Format(time.RFC3339),
					"rule": map[string]interface{}{
						"id":          b.ruleID + idx,
						"level":       10,
						"description": b.desc,
						"mitre": map[string]interface{}{
							"id": []string{b.techID},
						},
					},
					"agent": map[string]interface{}{
						"id":   "004",
						"name": "rico-target-batch4-node",
						"ip":   "172.38.0.40",
					},
					"full_log": b.desc,
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"affected_items":       items,
					"total_affected_items": len(items),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	provider, err := NewWazuhProvider(WazuhConfig{
		BaseURL:  server.URL,
		Username: "admin",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("unexpected NewWazuhProvider error: %v", err)
	}

	for _, b := range batch4Techniques {
		q := DetectionQuery{
			RunID:       "run-b4-" + b.techID,
			TargetIP:    "172.38.0.40",
			TechniqueID: b.techID,
			StartTime:   time.Now().Add(-10 * time.Second),
			EndTime:     time.Now().Add(2 * time.Second),
		}
		records, err := provider.QueryDetections(context.Background(), q)
		if err != nil {
			t.Fatalf("QueryDetections(%s) failed: %v", b.techID, err)
		}
		if len(records) == 0 {
			t.Fatalf("expected correlated Wazuh alert for Batch 4 technique %s", b.techID)
		}
		if records[0].Verdict != VerdictDetected {
			t.Errorf("expected VerdictDetected for %s, got %s", b.techID, records[0].Verdict)
		}
	}
}

// TestWazuhProvider_Batch5ProbesCorrelation validates alert JSON decoding & verdict correlation using synthetic HTTP mock fixtures (not live SIEM telemetry).
func TestWazuhProvider_Batch5ProbesCorrelation(t *testing.T) {
	batch5Techniques := []struct {
		techID string
		ruleID int
		desc   string
	}{
		{"T1578.004", 95101, "Cloud instance revert state guardrail audit triggered"},
		{"T1560.001", 95102, "Archive collected data tar canary header staged and wiped"},
		{"T1546.001", 95103, "Event triggered execution default file association DAC audit"},
		{"T1574.008", 95104, "Execution flow hijack writable PATH search order audit"},
		{"T1027.003", 95105, "Steganography PNG ancillary chunk canary staged and wiped"},
		{"T1003.006", 95106, "OS credential dumping DCSync DSGetNCChanges ACL audit"},
		{"T1552.005", 95107, "Cloud instance metadata API IMDSv2 session token audit"},
		{"T1556.001", 95108, "Domain Controller authentication PAM stack DAC audit"},
		{"T1074.001", 95109, "Local data staging temporary canary staged and wiped"},
		{"T1037.005", 95110, "Startup items systemd generator directory DAC audit"},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data":  map[string]string{"token": "batch5_wazuh_token"},
				"error": 0,
			})
		case "/alerts":
			if r.Header.Get("Authorization") != "Bearer batch5_wazuh_token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			items := make([]map[string]interface{}, 0, len(batch5Techniques))
			for idx, b := range batch5Techniques {
				items = append(items, map[string]interface{}{
					"id":        "wazuh-b5-" + b.techID,
					"timestamp": time.Now().Format(time.RFC3339),
					"rule": map[string]interface{}{
						"id":          b.ruleID + idx,
						"level":       10,
						"description": b.desc,
						"mitre": map[string]interface{}{
							"id": []string{b.techID},
						},
					},
					"agent": map[string]interface{}{
						"id":   "005",
						"name": "rico-target-batch5-node",
						"ip":   "172.38.0.50",
					},
					"full_log": b.desc,
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"affected_items":       items,
					"total_affected_items": len(items),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	provider, err := NewWazuhProvider(WazuhConfig{
		BaseURL:  server.URL,
		Username: "admin",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("unexpected NewWazuhProvider error: %v", err)
	}

	for _, b := range batch5Techniques {
		q := DetectionQuery{
			RunID:       "run-b5-" + b.techID,
			TargetIP:    "172.38.0.50",
			TechniqueID: b.techID,
			StartTime:   time.Now().Add(-10 * time.Second),
			EndTime:     time.Now().Add(2 * time.Second),
		}
		records, err := provider.QueryDetections(context.Background(), q)
		if err != nil {
			t.Fatalf("QueryDetections(%s) failed: %v", b.techID, err)
		}
		if len(records) == 0 {
			t.Fatalf("expected correlated Wazuh alert for Batch 5 technique %s", b.techID)
		}
		if records[0].Verdict != VerdictDetected {
			t.Errorf("expected VerdictDetected for %s, got %s", b.techID, records[0].Verdict)
		}
	}
}

func TestWazuhProvider_LiveIntegration(t *testing.T) {
	baseURL := os.Getenv("RICO_LIVE_WAZUH_URL")
	if baseURL == "" {
		t.Skip("RICO_LIVE_WAZUH_URL not set; skipping live Wazuh API integration test")
	}
	provider, err := NewWazuhProvider(WazuhConfig{
		BaseURL:            baseURL,
		AlertsURL:          os.Getenv("RICO_LIVE_WAZUH_ALERTS_URL"),
		IndexerURL:         os.Getenv("RICO_LIVE_WAZUH_INDEXER_URL"),
		Username:           os.Getenv("RICO_LIVE_WAZUH_USER"),
		Password:           os.Getenv("RICO_LIVE_WAZUH_PASSWORD"),
		InsecureSkipVerify: envBool("RICO_WAZUH_INSECURE_TLS", true),
	})
	if err != nil {
		t.Fatalf("NewWazuhProvider failed: %v", err)
	}
	if err := provider.Ping(context.Background()); err != nil {
		t.Fatalf("live Wazuh Ping failed: %v", err)
	}
}

func TestWazuhProvider_AlertsURLAndIndexerURL_Wazuh4x(t *testing.T) {
	mgrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"token":"mgr_jwt"},"error":0}`))
		case "/alerts":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"Not Found"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mgrSrv.Close()

	// 1. Direct manager /alerts 404 fails closed with actionable error
	prov404, err := NewWazuhProvider(WazuhConfig{BaseURL: mgrSrv.URL, Username: "u", Password: "p"})
	if err != nil {
		t.Fatalf("NewWazuhProvider: %v", err)
	}
	if _, err := prov404.QueryDetections(context.Background(), DetectionQuery{RunID: "r1", TechniqueID: "T1082", StartTime: time.Now().Add(-time.Minute)}); err == nil {
		t.Fatal("expected 404 on Wazuh 4.x /alerts without AlertsURL/IndexerURL to fail closed")
	}

	// 2. AlertsURL path with Wazuh 4.x +0000 timestamp
	alertsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/alerts" {
			http.NotFound(w, r)
			return
		}
		ts := time.Now().UTC().Format("2006-01-02T15:04:05.000-0700")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"affected_items": []map[string]any{{
					"id":        "1733179000.1234",
					"timestamp": ts,
					"rule": map[string]any{
						"id":          554,
						"level":       7,
						"description": "File added to the system.",
						"mitre":       map[string]any{"id": []string{"T1505"}},
					},
					"agent": map[string]any{"id": "001", "name": "rico-target-linux-standard", "ip": "172.38.0.9"},
				}},
			},
		})
	}))
	defer alertsSrv.Close()

	provAlerts, err := NewWazuhProvider(WazuhConfig{BaseURL: mgrSrv.URL, AlertsURL: alertsSrv.URL, Username: "u", Password: "p"})
	if err != nil {
		t.Fatalf("NewWazuhProvider alerts: %v", err)
	}
	recs, err := provAlerts.QueryDetections(context.Background(), DetectionQuery{RunID: "r2", TechniqueID: "T1505", StartTime: time.Now().Add(-time.Minute)})
	if err != nil || len(recs) != 1 || recs[0].AlertID != "1733179000.1234" {
		t.Fatalf("expected 1 alert via AlertsURL, got recs=%+v err=%v", recs, err)
	}

	// 3. IndexerURL OpenSearch _search path
	idxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wazuh-alerts-*/_search" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"hits": map[string]any{
				"hits": []map[string]any{{
					"_id": "idx-1",
					"_source": map[string]any{
						"id":        "idx-alert-1",
						"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05.000-0700"),
						"rule": map[string]any{
							"id":          550,
							"level":       10,
							"description": "Integrity checksum changed.",
							"mitre":       map[string]any{"id": []string{"T1565"}},
						},
						"agent": map[string]any{"id": "001", "name": "linux-std", "ip": "172.38.0.9"},
					},
				}},
			},
		})
	}))
	defer idxSrv.Close()

	provIdx, err := NewWazuhProvider(WazuhConfig{BaseURL: mgrSrv.URL, IndexerURL: idxSrv.URL, Username: "u", Password: "p"})
	if err != nil {
		t.Fatalf("NewWazuhProvider indexer: %v", err)
	}
	idxRecs, err := provIdx.QueryDetections(context.Background(), DetectionQuery{RunID: "r3", TechniqueID: "T1565", StartTime: time.Now().Add(-time.Minute)})
	if err != nil || len(idxRecs) != 1 || idxRecs[0].AlertID != "idx-alert-1" {
		t.Fatalf("expected 1 alert via IndexerURL, got recs=%+v err=%v", idxRecs, err)
	}
}
