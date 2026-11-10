package detection

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// WazuhConfig holds API parameters and credentials for Wazuh Manager REST API (Port 55000).
type WazuhConfig struct {
	BaseURL            string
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

// QueryDetections queries Wazuh alerts matching the requested technique ID and target.
func (p *WazuhProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	token, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}

	searchQuery := query.TechniqueID
	if searchQuery == "" {
		searchQuery = query.TargetIP
	}

	reqURL := fmt.Sprintf("%s/alerts?search=%s&limit=25", p.cfg.BaseURL, searchQuery)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("wazuh query failed with status %d: %s", resp.StatusCode, string(body))
	}

	var wazuhResp struct {
		Data struct {
			AffectedItems []struct {
				ID        string `json:"id"`
				Timestamp string `json:"timestamp"`
				Rule      struct {
					ID          int      `json:"id"`
					Level       int      `json:"level"`
					Description string   `json:"description"`
					Mitre       struct {
						ID []string `json:"id"`
					} `json:"mitre"`
				} `json:"rule"`
				Agent struct {
					ID   string `json:"id"`
					Name string `json:"name"`
					IP   string `json:"ip"`
				} `json:"agent"`
				FullLog string `json:"full_log"`
			} `json:"affected_items"`
			TotalAffectedItems int `json:"total_affected_items"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&wazuhResp); err != nil {
		return nil, fmt.Errorf("decoding wazuh alerts: %w", err)
	}

	var records []DetectionRecord
	for _, item := range wazuhResp.Data.AffectedItems {
		ts, err := time.Parse(time.RFC3339, item.Timestamp)
		if err != nil {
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

		rawMap := map[string]any{
			"wazuh_rule_id":    item.Rule.ID,
			"wazuh_rule_level": item.Rule.Level,
			"wazuh_agent_id":   item.Agent.ID,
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
			MatchedRule:  fmt.Sprintf("Wazuh-Rule-%d", item.Rule.ID),
			RawTelemetry: rawMap,
			CreatedAt:    time.Now(),
		}
		records = append(records, rec)
	}

	return records, nil
}
