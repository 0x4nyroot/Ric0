package detection

import (
	"bytes"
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

// CrowdStrikeConfig holds client credentials and API parameters for CrowdStrike Falcon.
type CrowdStrikeConfig struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	HTTPClient   *http.Client
}

// CrowdStrikeProvider implements the Provider interface for CrowdStrike Falcon EDR.
type CrowdStrikeProvider struct {
	cfg        CrowdStrikeConfig
	client     *http.Client
	mu         sync.Mutex
	token      string
	tokenExpiry time.Time
}

// NewCrowdStrikeProvider initializes a CrowdStrike provider instance.
func NewCrowdStrikeProvider(cfg CrowdStrikeConfig) (*CrowdStrikeProvider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.crowdstrike.com"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	return &CrowdStrikeProvider{
		cfg:    cfg,
		client: client,
	}, nil
}

func (p *CrowdStrikeProvider) Name() SourceType {
	return SourceCrowdStrike
}

func (p *CrowdStrikeProvider) getToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.token != "" && time.Now().Before(p.tokenExpiry.Add(-1*time.Minute)) {
		return p.token, nil
	}

	form := url.Values{}
	form.Set("client_id", p.cfg.ClientID)
	form.Set("client_secret", p.cfg.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.BaseURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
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

func (p *CrowdStrikeProvider) Ping(ctx context.Context) error {
	_, err := p.getToken(ctx)
	return err
}

func (p *CrowdStrikeProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	token, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}

	// 1. Build FQL (Falcon Query Language) query for detections
	filterParts := []string{
		fmt.Sprintf("created_timestamp:>='%s'", query.WindowStart().UTC().Format(time.RFC3339)),
		fmt.Sprintf("created_timestamp:<='%s'", query.WindowEnd().UTC().Format(time.RFC3339)),
	}

	if query.TargetIP != "" {
		filterParts = append(filterParts, fmt.Sprintf("(device.local_ip:'%s',device.external_ip:'%s')", query.TargetIP, query.TargetIP))
	}

	filterURL := p.cfg.BaseURL + "/detects/queries/detects/v1?filter=" + url.QueryEscape(strings.Join(filterParts, "+"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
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
		return nil, fmt.Errorf("crowdstrike query error (status %d): %s", resp.StatusCode, string(body))
	}

	var queryResp struct {
		Resources []string `json:"resources"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&queryResp); err != nil {
		return nil, err
	}

	if len(queryResp.Resources) == 0 {
		return nil, nil // Missed
	}

	// 2. Fetch Detection Summaries
	summaryReqBody, err := json.Marshal(map[string][]string{"ids": queryResp.Resources})
	if err != nil {
		return nil, err
	}

	detailURL := p.cfg.BaseURL + "/detects/entities/summaries/GET/v1"
	reqDetails, err := http.NewRequestWithContext(ctx, http.MethodPost, detailURL, bytes.NewReader(summaryReqBody))
	if err != nil {
		return nil, err
	}
	reqDetails.Header.Set("Authorization", "Bearer "+token)
	reqDetails.Header.Set("Content-Type", "application/json")

	detailResp, err := p.client.Do(reqDetails)
	if err != nil {
		return nil, err
	}
	defer detailResp.Body.Close()

	if detailResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(detailResp.Body)
		return nil, fmt.Errorf("crowdstrike details error (status %d): %s", detailResp.StatusCode, string(body))
	}

	var detailResult struct {
		Resources []struct {
			DetectionID      string    `json:"detection_id"`
			CreatedTimestamp time.Time `json:"created_timestamp"`
			SeverityName     string    `json:"max_severity_displayname"`
			Status           string    `json:"status"`
			Behaviors        []struct {
				Tactic             string `json:"tactic"`
				Technique          string `json:"technique"`
				PatternDisposition int    `json:"pattern_disposition"`
				Description        string `json:"description"`
				RuleName           string `json:"rule_name"`
			} `json:"behaviors"`
		} `json:"resources"`
	}

	if err := json.NewDecoder(detailResp.Body).Decode(&detailResult); err != nil {
		return nil, err
	}

	var records []DetectionRecord
	for _, res := range detailResult.Resources {
		verdict := VerdictDetected
		ruleName := ""
		title := "CrowdStrike Falcon Detection"
		var techList []string

		for _, b := range res.Behaviors {
			if b.Technique != "" {
				techList = append(techList, b.Technique)
			}
			if b.RuleName != "" {
				ruleName = b.RuleName
				title = b.RuleName
			}
			// PatternDisposition: bits 1 (block), 2 (kill_process), 4 (quarantine_file)
			if (b.PatternDisposition & 0x07) != 0 {
				verdict = VerdictBlocked
			}
		}
		if query.TechniqueID != "" && len(techList) > 0 && !techniqueMatchesList(query.TechniqueID, techList) {
			continue
		}

		detectedAt := res.CreatedTimestamp
		latency := detectedAt.Sub(query.StartTime).Milliseconds()
		if latency < 0 {
			latency = 0
		}

		rec := DetectionRecord{
			ID:          fmt.Sprintf("cs-%s", res.DetectionID),
			RunID:       query.RunID,
			Source:      SourceCrowdStrike,
			AlertID:     res.DetectionID,
			AlertTitle:  title,
			Severity:    NormalizeSeverity(res.SeverityName),
			Verdict:     verdict,
			DetectedAt:  detectedAt,
			LatencyMs:   latency,
			MatchedRule: ruleName,
			RawTelemetry: map[string]any{
				"detection_id": res.DetectionID,
				"status":       res.Status,
			},
			CreatedAt: time.Now(),
		}
		records = append(records, rec)
	}

	return records, nil
}
