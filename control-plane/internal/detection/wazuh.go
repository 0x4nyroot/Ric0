package detection

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// WazuhConfig holds API parameters and credentials for Wazuh Manager REST API (Port 55000)
// and optional Wazuh 4.x Indexer / Alerts bridge endpoints.
type WazuhConfig struct {
	BaseURL            string
	AlertsURL          string
	IndexerURL         string
	IndexerUser        string
	IndexerPassword    string
	Username           string
	Password           string
	InsecureSkipVerify bool
	HTTPClient         *http.Client
}

// WazuhProvider implements the Provider interface for self-hosted Wazuh Open Source EDR/SIEM.
type WazuhProvider struct {
	cfg         WazuhConfig
	client      *http.Client
	mu          sync.Mutex
	token       string
	tokenExpiry time.Time
}

// NewWazuhProvider initializes a new Wazuh EDR provider instance.
func NewWazuhProvider(cfg WazuhConfig) (*WazuhProvider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://127.0.0.1:55000"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	cfg.AlertsURL = strings.TrimRight(cfg.AlertsURL, "/")
	cfg.IndexerURL = strings.TrimRight(cfg.IndexerURL, "/")

	client := cfg.HTTPClient
	if client == nil {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: cfg.InsecureSkipVerify,
			},
		}
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		}
	}

	return &WazuhProvider{
		cfg:    cfg,
		client: client,
	}, nil
}

// Name returns SourceWazuh.
func (p *WazuhProvider) Name() SourceType {
	return SourceWazuh
}

// getToken retrieves or refreshes the JWT token from Wazuh REST API /security/user/authenticate.
func (p *WazuhProvider) getToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.token != "" && time.Now().Before(p.tokenExpiry.Add(-1*time.Minute)) {
		return p.token, nil
	}

	authURL := fmt.Sprintf("%s/security/user/authenticate", p.cfg.BaseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(p.cfg.Username, p.cfg.Password)

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("%w: wazuh auth status %d: %s", ErrProviderUnreachable, resp.StatusCode, string(body))
	}

	var authResp struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
		Error int `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&authResp); err != nil {
		return "", fmt.Errorf("decoding wazuh auth response: %w", err)
	}

	if authResp.Data.Token == "" {
		return "", fmt.Errorf("wazuh auth returned empty token (code %d)", authResp.Error)
	}

	p.token = authResp.Data.Token
	p.tokenExpiry = time.Now().Add(15 * time.Minute) // Wazuh tokens typically valid for 15-60m
	return p.token, nil
}

// Ping checks connectivity and credential validity against /manager/status.
func (p *WazuhProvider) Ping(ctx context.Context) error {
	token, err := p.getToken(ctx)
	if err != nil {
		return err
	}

	reqURL := fmt.Sprintf("%s/manager/status", p.cfg.BaseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: ping status %d", ErrProviderUnreachable, resp.StatusCode)
	}
	return nil
}

type flexString string

func (f *flexString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	*f = flexString(trimmed)
	return nil
}

type wazuhAlertItem struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Rule      struct {
		ID              flexString `json:"id"`
		Level           int        `json:"level"`
		Description     string     `json:"description"`
		MitreTechniques []string   `json:"mitre_techniques"`
		Mitre           struct {
			ID []string `json:"id"`
		} `json:"mitre"`
	} `json:"rule"`
	Agent struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		IP   string `json:"ip"`
	} `json:"agent"`
	FullLog string `json:"full_log"`
}

func parseWazuhTimestamp(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05.000000-0700",
		"2006-01-02T15:04:05-0700",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func (p *WazuhProvider) queryIndexerAlerts(ctx context.Context, searchQuery string) ([]wazuhAlertItem, error) {
	reqURL := fmt.Sprintf("%s/wazuh-alerts-*/_search", p.cfg.IndexerURL)
	payload := map[string]any{
		"size": 25,
		"sort": []map[string]any{
			{"timestamp": map[string]string{"order": "desc"}},
		},
		"query": map[string]any{
			"query_string": map[string]any{
				"query": searchQuery,
			},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.cfg.IndexerUser != "" {
		req.SetBasicAuth(p.cfg.IndexerUser, p.cfg.IndexerPassword)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("wazuh indexer query failed with status %d: %s", resp.StatusCode, string(body))
	}

	var idxResp struct {
		Hits struct {
			Hits []struct {
				ID     string         `json:"_id"`
				Source wazuhAlertItem `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&idxResp); err != nil {
		return nil, fmt.Errorf("decoding wazuh indexer response: %w", err)
	}

	items := make([]wazuhAlertItem, 0, len(idxResp.Hits.Hits))
	for _, hit := range idxResp.Hits.Hits {
		item := hit.Source
		if item.ID == "" {
			item.ID = hit.ID
		}
		items = append(items, item)
	}
	return items, nil
}

func (p *WazuhProvider) fetchAlertItems(ctx context.Context, token string, searchQuery string) ([]wazuhAlertItem, error) {
	if p.cfg.IndexerURL != "" {
		return p.queryIndexerAlerts(ctx, searchQuery)
	}

	alertsBase := p.cfg.AlertsURL
	useManagerToken := false
	if alertsBase == "" {
		alertsBase = p.cfg.BaseURL
		useManagerToken = true
	}

	reqURL := fmt.Sprintf("%s/alerts?search=%s&limit=25", alertsBase, url.QueryEscape(searchQuery))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if useManagerToken {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound && useManagerToken {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("wazuh manager API returned 404 for /alerts (Wazuh 4.x exposes alerts via Indexer/alerts.json; configure RICO_WAZUH_INDEXER_URL or RICO_WAZUH_ALERTS_URL): %s", string(body))
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("wazuh query failed with status %d: %s", resp.StatusCode, string(body))
	}

	var wazuhResp struct {
		Data struct {
			AffectedItems      []wazuhAlertItem `json:"affected_items"`
			TotalAffectedItems int              `json:"total_affected_items"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&wazuhResp); err != nil {
		return nil, fmt.Errorf("decoding wazuh alerts: %w", err)
	}
	return wazuhResp.Data.AffectedItems, nil
}

func (p *WazuhProvider) itemsToRecords(items []wazuhAlertItem, query DetectionQuery) []DetectionRecord {
	var records []DetectionRecord
	for _, item := range items {
		ts, ok := parseWazuhTimestamp(item.Timestamp)
		if ok && !query.StartTime.IsZero() && ts.Before(query.WindowStart()) {
			continue
		}
		if ok && !query.EndTime.IsZero() && ts.After(query.WindowEnd()) {
			continue
		}
		if !ok {
			ts = time.Now()
		}

		// Calculate empirical Telemetry Lag (LatencyMs)
		latency := ts.Sub(query.StartTime).Milliseconds()
		if latency < 0 {
			latency = 0
		}

		severity := "MEDIUM"
		if item.Rule.Level >= 12 {
			severity = "CRITICAL"
		} else if item.Rule.Level >= 8 {
			severity = "HIGH"
		} else if item.Rule.Level <= 4 {
			severity = "LOW"
		}

		mitreIDs := item.Rule.Mitre.ID
		if len(mitreIDs) == 0 && len(item.Rule.MitreTechniques) > 0 {
			mitreIDs = item.Rule.MitreTechniques
		}

		rawMap := map[string]any{
			"wazuh_rule_id":    string(item.Rule.ID),
			"wazuh_rule_level": item.Rule.Level,
			"wazuh_mitre_ids":  mitreIDs,
			"wazuh_agent_id":   item.Agent.ID,
			"wazuh_agent_name": item.Agent.Name,
			"wazuh_agent_ip":   item.Agent.IP,
			"description":      item.Rule.Description,
			"full_log":         item.FullLog,
		}

		rec := DetectionRecord{
			ID:           fmt.Sprintf("wazuh-%s", item.ID),
			RunID:        query.RunID,
			Source:       SourceWazuh,
			AlertID:      item.ID,
			AlertTitle:   item.Rule.Description,
			Severity:     severity,
			Verdict:      VerdictDetected,
			DetectedAt:   ts,
			LatencyMs:    latency,
			MatchedRule:  fmt.Sprintf("Wazuh-Rule-%s", string(item.Rule.ID)),
			RawTelemetry: rawMap,
			CreatedAt:    time.Now(),
		}
		records = append(records, rec)
	}
	return records
}

// QueryDetections queries Wazuh alerts matching the requested technique ID and target within the correlation window.
func (p *WazuhProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	token, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}

	searchQuery := strings.TrimSpace(query.TechniqueID)
	if searchQuery == "" {
		searchQuery = strings.TrimSpace(query.TargetIP)
	}
	if searchQuery == "" {
		searchQuery = strings.TrimSpace(query.TargetHost)
	}

	items, err := p.fetchAlertItems(ctx, token, searchQuery)
	if err != nil {
		return nil, err
	}
	records := p.itemsToRecords(items, query)

	// If technique-specific search found no alerts in-window, also correlate real-time agent alerts by TargetIP.
	if len(records) == 0 && strings.TrimSpace(query.TargetIP) != "" && searchQuery != strings.TrimSpace(query.TargetIP) {
		ipItems, ipErr := p.fetchAlertItems(ctx, token, strings.TrimSpace(query.TargetIP))
		if ipErr == nil {
			records = p.itemsToRecords(ipItems, query)
		}
	}

	return records, nil
}
