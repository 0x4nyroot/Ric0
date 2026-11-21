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

// techniqueMatchesList checks whether queriedTech matches any technique in list
// (supporting exact match or parent technique match when list contains base Txxxx).
func techniqueMatchesList(queriedTech string, list []string) bool {
	q := strings.ToUpper(strings.TrimSpace(queriedTech))
	if q == "" {
		return true
	}
	qBase := q
	qHasSub := false
	if dot := strings.IndexByte(q, '.'); dot > 0 {
		qBase = q[:dot]
		qHasSub = true
	}
	for _, raw := range list {
		item := strings.ToUpper(strings.TrimSpace(raw))
		if item == "" {
			continue
		}
		if item == q || item == qBase {
			return true
		}
		if !qHasSub && strings.HasPrefix(item, q+".") {
			return true
		}
	}
	return false
}

// DefenderIdentityConfig holds configuration parameters for Microsoft Defender for Identity (MDI)
// and Microsoft Defender XDR Advanced Hunting across Active Directory Forests.
type DefenderIdentityConfig struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	BaseURL      string
	ForestName   string
	HTTPClient   *http.Client
}

// DefenderForIdentityProvider implements the Provider interface for Microsoft Defender for Identity (MDI),
// correlating Domain Controller sensor alerts (alerts_v2) and KQL Advanced Hunting telemetry
// (IdentityLogonEvents, IdentityQueryEvents, IdentityDirectoryEvents) for Kerberos and Active Directory techniques.
type DefenderForIdentityProvider struct {
	cfg         DefenderIdentityConfig
	client      *http.Client
	mu          sync.Mutex
	token       string
	tokenExpiry time.Time
}

// NewDefenderForIdentityProvider creates a new Microsoft Defender for Identity provider instance.
func NewDefenderForIdentityProvider(cfg DefenderIdentityConfig) (*DefenderForIdentityProvider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://graph.microsoft.com"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	return &DefenderForIdentityProvider{
		cfg:    cfg,
		client: client,
	}, nil
}

func (p *DefenderForIdentityProvider) Name() SourceType {
	return SourceDefenderIdentity
}

func (p *DefenderForIdentityProvider) getToken(ctx context.Context) (string, error) {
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
	if tokenResp.ExpiresIn <= 0 {
		tokenResp.ExpiresIn = 3600
	}
	p.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	return p.token, nil
}

func (p *DefenderForIdentityProvider) Ping(ctx context.Context) error {
	_, err := p.getToken(ctx)
	return err
}

func isMDIBlockingAction(action string) bool {
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "blocked", "prevented", "remediated", "quarantined",
		"rejected_rc4", "preauth_enforced", "pac_signature_enforced",
		"dcsync_acl_denied", "trust_enumeration_blocked", "account_disabled":
		return true
	default:
		return false
	}
}

func (p *DefenderForIdentityProvider) QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error) {
	token, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}

	var records []DetectionRecord
	seenAlerts := make(map[string]struct{})

	// 1. Query Microsoft Graph Security alerts_v2 for Defender for Identity sensor detections
	filterStr := fmt.Sprintf("serviceSource eq 'microsoftDefenderForIdentity' and createdDateTime ge %s and createdDateTime le %s",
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
		return nil, fmt.Errorf("defender for identity alerts_v2 error (status %d): %s", resp.StatusCode, string(body))
	}

	var alertsResp struct {
		Value []struct {
			ID               string    `json:"id"`
			Title            string    `json:"title"`
			Severity         string    `json:"severity"`
			Status           string    `json:"status"`
			Category         string    `json:"category"`
			ServiceSource    string    `json:"serviceSource"`
			CreatedDateTime  time.Time `json:"createdDateTime"`
			MitreTechniques  []string  `json:"mitreTechniques"`
			ForestName       string    `json:"forestName"`
			DomainName       string    `json:"domainName"`
			TrustedForest    string    `json:"trustedForest"`
			DomainController string    `json:"domainController"`
			Protocol         string    `json:"protocol"`
			EncryptionType   string    `json:"encryptionType"`
			KDCErrorCode     int       `json:"kdcErrorCode"`
			SPN              string    `json:"spn"`
			Evidence         []struct {
				DeviceDNSName  string `json:"deviceDnsName"`
				IPAddress      string `json:"ipAddress"`
				Action         string `json:"action"`
				AccountName    string `json:"accountName"`
				AccountDomain  string `json:"accountDomain"`
				DomainRole     string `json:"domainRole"`
				EncryptionType string `json:"encryptionType"`
			} `json:"evidence"`
		} `json:"value"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&alertsResp); err != nil {
		return nil, err
	}

	for _, alert := range alertsResp.Value {
		if alert.ServiceSource != "" && !strings.EqualFold(alert.ServiceSource, "microsoftDefenderForIdentity") {
			continue
		}
		if query.TechniqueID != "" && len(alert.MitreTechniques) > 0 && !techniqueMatchesList(query.TechniqueID, alert.MitreTechniques) {
			continue
		}

		matchedHost := true
		if query.TargetIP != "" || query.TargetHost != "" {
			matchedHost = false
			if query.TargetHost != "" && strings.EqualFold(alert.DomainController, query.TargetHost) {
				matchedHost = true
			}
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

		verdict := VerdictDetected
		encType := alert.EncryptionType
		for _, ev := range alert.Evidence {
			if isMDIBlockingAction(ev.Action) {
				verdict = VerdictBlocked
			}
			if encType == "" && ev.EncryptionType != "" {
				encType = ev.EncryptionType
			}
		}

		detectedAt := alert.CreatedDateTime
		if detectedAt.IsZero() {
			detectedAt = time.Now()
		}
		latency := detectedAt.Sub(query.StartTime).Milliseconds()
		if latency < 0 {
			latency = 0
		}

		forest := alert.ForestName
		if forest == "" {
			forest = p.cfg.ForestName
		}

		rec := DetectionRecord{
			ID:          fmt.Sprintf("mdi-%s", alert.ID),
			RunID:       query.RunID,
			Source:      SourceDefenderIdentity,
			AlertID:     alert.ID,
			AlertTitle:  alert.Title,
			Severity:    NormalizeSeverity(alert.Severity),
			Verdict:     verdict,
			DetectedAt:  detectedAt,
			LatencyMs:   latency,
			MatchedRule: strings.Join(alert.MitreTechniques, ","),
			RawTelemetry: map[string]any{
				"alert_id":          alert.ID,
				"service_source":    "microsoftDefenderForIdentity",
				"category":          alert.Category,
				"forest_name":       forest,
				"domain_name":       alert.DomainName,
				"trusted_forest":    alert.TrustedForest,
				"domain_controller": alert.DomainController,
				"protocol":          alert.Protocol,
				"encryption_type":   encType,
				"kdc_error_code":    alert.KDCErrorCode,
				"spn":               alert.SPN,
			},
			CreatedAt: time.Now(),
		}
		records = append(records, rec)
		seenAlerts[alert.ID] = struct{}{}
	}

	// 2. Query Microsoft Defender XDR Advanced Hunting (/v1.0/security/runHuntingQuery)
	// for IdentityLogonEvents / IdentityQueryEvents / IdentityDirectoryEvents
	huntRecs := p.queryIdentityAdvancedHunting(ctx, token, query, seenAlerts)
	records = append(records, huntRecs...)

	return records, nil
}

func sanitizeKQLLiteral(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range strings.TrimSpace(raw) {
		switch r {
		case '\'', '"', '\\', ';', '|', '\r', '\n', '\x00':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (p *DefenderForIdentityProvider) queryIdentityAdvancedHunting(
	ctx context.Context,
	token string,
	query DetectionQuery,
	seenAlerts map[string]struct{},
) []DetectionRecord {
	kql := fmt.Sprintf(
		"union IdentityLogonEvents, IdentityQueryEvents, IdentityDirectoryEvents | where Timestamp between (datetime(%s) .. datetime(%s))",
		query.WindowStart().UTC().Format(time.RFC3339),
		query.WindowEnd().UTC().Format(time.RFC3339),
	)
	if tech := sanitizeKQLLiteral(query.TechniqueID); tech != "" {
		if strings.Contains(tech, ".") {
			kql += fmt.Sprintf(" | where TechniqueId == '%s'", tech)
		} else {
			kql += fmt.Sprintf(" | where (TechniqueId == '%s' or TechniqueId startswith '%s.')", tech, tech)
		}
	}
	ip := sanitizeKQLLiteral(query.TargetIP)
	host := sanitizeKQLLiteral(query.TargetHost)
	switch {
	case ip != "" && host != "":
		kql += fmt.Sprintf(" | where (IPAddress == '%s' or DestinationDeviceName =~ '%s')", ip, host)
	case ip != "":
		kql += fmt.Sprintf(" | where IPAddress == '%s'", ip)
	case host != "":
		kql += fmt.Sprintf(" | where DestinationDeviceName =~ '%s'", host)
	}

	bodyBytes, err := json.Marshal(map[string]string{"Query": kql})
	if err != nil {
		return nil
	}
	huntURL := fmt.Sprintf("%s/v1.0/security/runHuntingQuery", p.cfg.BaseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, huntURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var huntResp struct {
		Results []struct {
			ReportID         string    `json:"ReportId"`
			Timestamp        time.Time `json:"Timestamp"`
			ActionType       string    `json:"ActionType"`
			Application      string    `json:"Application"`
			Protocol         string    `json:"Protocol"`
			FailureReason    string    `json:"FailureReason"`
			TechniqueID      string    `json:"TechniqueId"`
			Severity         string    `json:"Severity"`
			IPAddress        string    `json:"IPAddress"`
			DestinationName  string    `json:"DestinationDeviceName"`
			ForestName       string    `json:"ForestName"`
			DomainName       string    `json:"DomainName"`
			TrustedForest    string    `json:"TrustedForest"`
			EncryptionType   string    `json:"EncryptionType"`
			KDCErrorCode     int       `json:"KdcErrorCode"`
			QueryTarget      string    `json:"QueryTarget"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&huntResp); err != nil {
		return nil
	}

	var out []DetectionRecord
	for _, row := range huntResp.Results {
		if row.ReportID == "" {
			continue
		}
		if _, exists := seenAlerts[row.ReportID]; exists {
			continue
		}
		if query.TechniqueID != "" && row.TechniqueID != "" && !techniqueMatchesList(query.TechniqueID, []string{row.TechniqueID}) {
			continue
		}
		if query.TargetIP != "" || query.TargetHost != "" {
			if row.IPAddress != "" || row.DestinationName != "" {
				matchedTarget := false
				if query.TargetIP != "" && row.IPAddress == query.TargetIP {
					matchedTarget = true
				}
				if query.TargetHost != "" && strings.EqualFold(row.DestinationName, query.TargetHost) {
					matchedTarget = true
				}
				if !matchedTarget {
					continue
				}
			}
		}

		verdict := VerdictDetected
		if isMDIBlockingAction(row.FailureReason) || isMDIBlockingAction(row.ActionType) {
			verdict = VerdictBlocked
		}
		ts := row.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		lat := ts.Sub(query.StartTime).Milliseconds()
		if lat < 0 {
			lat = 0
		}
		sev := row.Severity
		if sev == "" {
			sev = "HIGH"
		}

		out = append(out, DetectionRecord{
			ID:          fmt.Sprintf("mdi-hunt-%s", row.ReportID),
			RunID:       query.RunID,
			Source:      SourceDefenderIdentity,
			AlertID:     row.ReportID,
			AlertTitle:  fmt.Sprintf("MDI Advanced Hunting: %s (%s)", row.ActionType, row.Protocol),
			Severity:    NormalizeSeverity(sev),
			Verdict:     verdict,
			DetectedAt:  ts,
			LatencyMs:   lat,
			MatchedRule: row.TechniqueID,
			RawTelemetry: map[string]any{
				"report_id":         row.ReportID,
				"hunting_table":     "IdentityEvents",
				"action_type":       row.ActionType,
				"protocol":          row.Protocol,
				"failure_reason":    row.FailureReason,
				"forest_name":       row.ForestName,
				"domain_name":       row.DomainName,
				"trusted_forest":    row.TrustedForest,
				"domain_controller": row.DestinationName,
				"encryption_type":   row.EncryptionType,
				"kdc_error_code":    row.KDCErrorCode,
				"query_target":      row.QueryTarget,
			},
			CreatedAt: time.Now(),
		})
	}
	return out
}
