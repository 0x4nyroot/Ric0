package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefenderConfig holds configuration parameters for Microsoft Defender for Endpoint.
type DefenderConfig struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	BaseURL      string
	HTTPClient   *http.Client
}

// DefenderProvider implements the Provider interface for Microsoft Defender for Endpoint (MDE).
type DefenderProvider struct {
	cfg         DefenderConfig
	client      *http.Client
	mu          sync.Mutex
	token       string
	tokenExpiry time.Time
}

// NewDefenderProvider creates a new Defender provider instance.
func NewDefenderProvider(cfg DefenderConfig) (*DefenderProvider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://graph.microsoft.com"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	return &DefenderProvider{
		cfg:    cfg,
		client: client,
	}, nil
}

func (p *DefenderProvider) Name() SourceType {
	return SourceDefender
}

func (p *DefenderProvider) getToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.token != "" && time.Now().Before(p.tokenExpiry.Add(-1*time.Minute)) {
		return p.token, nil
	}

	tokenEndpoint := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", p.cfg.TenantID)
	if !strings.Contains(p.cfg.BaseURL, "graph.microsoft.com") {
		tokenEndpoint = fmt.Sprintf("%s/%s/oauth2/v2.0/token", p.cfg.BaseURL, p.cfg.TenantID)
	}
	form := url.Values{}
	form.Set("client_id", p.cfg.ClientID)
	form.Set("client_secret", p.cfg.ClientSecret)
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "https://graph.microsoft.com/.default")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("%w: status %d: %s", ErrProviderUnreachable, resp.StatusCode, string(body))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", err
	}

	p.token = tokenResp.AccessToken
	p.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	return p.token, nil
}

func (p *DefenderProvider) Ping(ctx context.Context) error {
	_, err := p.getToken(ctx)
	return err
}

func (p *DefenderProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	token, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}

	// Build OData $filter string for Graph Security API alerts_v2
	filterStr := fmt.Sprintf("createdDateTime ge %s and createdDateTime le %s",
		query.WindowStart().UTC().Format(time.RFC3339),
		query.WindowEnd().UTC().Format(time.RFC3339))

	queryURL := fmt.Sprintf("%s/v1.0/security/alerts_v2?$filter=%s", p.cfg.BaseURL, url.QueryEscape(filterStr))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, queryURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("defender query error (status %d): %s", resp.StatusCode, string(body))
	}

	var graphResp struct {
		Value []struct {
			ID              string    `json:"id"`
			Title           string    `json:"title"`
			Severity        string    `json:"severity"`
			Status          string    `json:"status"`
			CreatedDateTime time.Time `json:"createdDateTime"`
			Determination   string    `json:"determination"`
			MitreTechniques []string  `json:"mitreTechniques"`
			Evidence        []struct {
				DeviceDNSName string `json:"deviceDnsName"`
				IPAddress     string `json:"ipAddress"`
				Action        string `json:"action"` // e.g. "blocked", "remediated", "quarantined"
			} `json:"evidence"`
		} `json:"value"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&graphResp); err != nil {
		return nil, err
	}

	var records []DetectionRecord
	for _, alert := range graphResp.Value {
		// Filter by IP or Host if available
		matchedHost := true
		if query.TargetIP != "" || query.TargetHost != "" {
			matchedHost = false
			for _, ev := range alert.Evidence {
				if query.TargetIP != "" && ev.IPAddress == query.TargetIP {
					matchedHost = true
					break
				}
				if query.TargetHost != "" && strings.EqualFold(ev.DeviceDNSName, query.TargetHost) {
					matchedHost = true
					break
				}
			}
		}

		if !matchedHost {
			continue
		}

		if query.TechniqueID != "" && len(alert.MitreTechniques) > 0 && !techniqueMatchesList(query.TechniqueID, alert.MitreTechniques) {
			continue
		}

		verdict := VerdictDetected
		for _, ev := range alert.Evidence {
			act := strings.ToLower(ev.Action)
			if act == "blocked" || act == "remediated" || act == "quarantined" || act == "prevented" {
				verdict = VerdictBlocked
				break
			}
		}

		detectedAt := alert.CreatedDateTime
		latency := detectedAt.Sub(query.StartTime).Milliseconds()
		if latency < 0 {
			latency = 0
		}

		rec := DetectionRecord{
			ID:          fmt.Sprintf("mde-%s", alert.ID),
			RunID:       query.RunID,
			Source:      SourceDefender,
			AlertID:     alert.ID,
			AlertTitle:  alert.Title,
			Severity:    NormalizeSeverity(alert.Severity),
			Verdict:     verdict,
			DetectedAt:  detectedAt,
			LatencyMs:   latency,
			MatchedRule: strings.Join(alert.MitreTechniques, ","),
			RawTelemetry: map[string]any{
				"alert_id":      alert.ID,
				"status":        alert.Status,
				"determination": alert.Determination,
			},
			CreatedAt: time.Now(),
		}
		records = append(records, rec)
	}

	return records, nil
}
