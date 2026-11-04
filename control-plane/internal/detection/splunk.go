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
	"time"
)

// SplunkConfig holds configuration parameters for Splunk Enterprise / Splunk Cloud.
type SplunkConfig struct {
	BaseURL            string
	Token              string
	Username           string
	Password           string
	Index              string
	InsecureSkipVerify bool
	HTTPClient         *http.Client
}

// SplunkProvider implements the Provider interface for Splunk SIEM.
type SplunkProvider struct {
	cfg    SplunkConfig
	client *http.Client
}

// NewSplunkProvider creates a new Splunk provider instance.
func NewSplunkProvider(cfg SplunkConfig) (*SplunkProvider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://127.0.0.1:8089"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	client := cfg.HTTPClient
	if client == nil {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify},
		}
		client = &http.Client{Transport: transport, Timeout: 15 * time.Second}
	}

	return &SplunkProvider{
		cfg:    cfg,
		client: client,
	}, nil
}

func (p *SplunkProvider) Name() SourceType {
	return SourceSplunk
}

func (p *SplunkProvider) setAuth(req *http.Request) {
	if p.cfg.Token != "" {
		req.Header.Set("Authorization", "Splunk "+p.cfg.Token)
	} else if p.cfg.Username != "" {
		req.SetBasicAuth(p.cfg.Username, p.cfg.Password)
	}
}

func (p *SplunkProvider) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.BaseURL+"/services/server/info?output_mode=json", nil)
	if err != nil {
		return err
	}
	p.setAuth(req)

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrProviderUnreachable, resp.StatusCode)
	}
	return nil
}

func (p *SplunkProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	// Construct SPL search query
	indexFilter := "*"
	if p.cfg.Index != "" {
		indexFilter = p.cfg.Index
	}

	splParts := []string{fmt.Sprintf("search index=%s", indexFilter)}
	if query.TargetIP != "" {
		splParts = append(splParts, fmt.Sprintf("(dest_ip=\"%s\" OR src_ip=\"%s\" OR ip=\"%s\")", query.TargetIP, query.TargetIP, query.TargetIP))
	}
	if query.TechniqueID != "" {
		splParts = append(splParts, fmt.Sprintf("(mitre_technique_id=\"%s\" OR tag=\"%s\" OR \"%s\")", query.TechniqueID, query.TechniqueID, query.TechniqueID))
	}

	fullSPL := strings.Join(splParts, " ") + " | head 50"

	form := url.Values{}
	form.Set("search", fullSPL)
	form.Set("earliest_time", query.WindowStart().UTC().Format(time.RFC3339))
	form.Set("latest_time", query.WindowEnd().UTC().Format(time.RFC3339))
	form.Set("exec_mode", "oneshot")
	form.Set("output_mode", "json")

	endpoint := p.cfg.BaseURL + "/services/search/v2/jobs"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	p.setAuth(req)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("splunk search error (status %d): %s", resp.StatusCode, string(body))
	}

	var splunkResp struct {
		Results []map[string]any `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&splunkResp); err != nil {
		return nil, err
	}

	var records []DetectionRecord
	for i, res := range splunkResp.Results {
		alertTitle := "Splunk Security Event"
		if t, ok := res["alert_name"].(string); ok && t != "" {
			alertTitle = t
		} else if s, ok := res["signature"].(string); ok && s != "" {
			alertTitle = s
		}

		severity := "MEDIUM"
		if s, ok := res["urgency"].(string); ok && s != "" {
			severity = NormalizeSeverity(s)
		} else if s, ok := res["severity"].(string); ok && s != "" {
			severity = NormalizeSeverity(s)
		}

		verdict := VerdictDetected
		if action, ok := res["action"].(string); ok {
			act := strings.ToLower(action)
			if act == "blocked" || act == "dropped" || act == "denied" {
				verdict = VerdictBlocked
			}
		}

		detectedAt := time.Now()
		if tStr, ok := res["_time"].(string); ok {
			if parsed, err := time.Parse(time.RFC3339, tStr); err == nil {
				detectedAt = parsed
			}
		}

		latency := detectedAt.Sub(query.StartTime).Milliseconds()
		if latency < 0 {
			latency = 0
		}

		rec := DetectionRecord{
			ID:           fmt.Sprintf("spl-%s-%d", query.RunID, i+1),
			RunID:        query.RunID,
			Source:       SourceSplunk,
			AlertID:      fmt.Sprintf("SPL-%d", i+1),
			AlertTitle:   alertTitle,
			Severity:     severity,
			Verdict:      verdict,
			DetectedAt:   detectedAt,
			LatencyMs:    latency,
			RawTelemetry: res,
			CreatedAt:    time.Now(),
		}
		records = append(records, rec)
	}

	return records, nil
}
