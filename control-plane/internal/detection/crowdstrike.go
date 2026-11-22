package detection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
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
		Resources []crowdStrikeDetectionResource `json:"resources"`
	}

	if err := json.NewDecoder(detailResp.Body).Decode(&detailResult); err != nil {
		return nil, err
	}

	var records []DetectionRecord
	for _, res := range detailResult.Resources {
		verdict := VerdictDetected
		ruleName := ""
		title := "CrowdStrike Falcon Detection"

		for _, b := range res.Behaviors {
			if b.RuleName != "" {
				ruleName = b.RuleName
				title = b.RuleName
			}
			// PatternDisposition: bits 1 (block), 2 (kill_process), 4 (quarantine_file)
			if (b.PatternDisposition & 0x07) != 0 {
				verdict = VerdictBlocked
			}
		}
		if query.TechniqueID != "" && !crowdstrikeBehaviorsMatchTechnique(query.TechniqueID, res.Behaviors) {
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

type crowdStrikeBehavior struct {
	Tactic             string `json:"tactic"`
	Technique          string `json:"technique"`
	TechniqueID        string `json:"technique_id"`
	PatternDisposition int    `json:"pattern_disposition"`
	Description        string `json:"description"`
	RuleName           string `json:"rule_name"`
}

type crowdStrikeDetectionResource struct {
	DetectionID      string                `json:"detection_id"`
	CreatedTimestamp time.Time             `json:"created_timestamp"`
	SeverityName     string                `json:"max_severity_displayname"`
	Status           string                `json:"status"`
	Behaviors        []crowdStrikeBehavior `json:"behaviors"`
}

var mitreIDTokenRe = regexp.MustCompile(`(?i)T\d{4}(?:\.\d{3})?`)

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// extractMITREIDTokens extracts MITRE ATT&CK technique/sub-technique IDs bounded by
// non-alphanumeric characters (handling underscores like "Falcon_IOA_T1558.003" as well
// as parentheses, dashes, and comma-separated lists without matching substrings like "AT1558").
func extractMITREIDTokens(text string) []string {
	matches := mitreIDTokenRe.FindAllStringIndex(text, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []string
	for _, m := range matches {
		start, end := m[0], m[1]
		if start > 0 && isASCIIAlnum(text[start-1]) {
			continue
		}
		if end < len(text) && isASCIIAlnum(text[end]) {
			continue
		}
		if end+1 < len(text) && text[end] == '.' && text[end+1] >= '0' && text[end+1] <= '9' {
			continue
		}
		out = append(out, strings.ToUpper(text[start:end]))
	}
	return out
}

var mitreTechniqueKeywords = map[string][]string{
	"T1003":     {"os credential dumping", "credential dumping", "credentialdumping"},
	"T1003.001": {"lsass memory", "lsass"},
	"T1003.003": {"ntds", "ntds.dit"},
	"T1003.006": {"dcsync", "drsuapi", "dsgetncchanges", "replication"},
	"T1059":     {"command and scripting interpreter"},
	"T1059.001": {"powershell"},
	"T1069":     {"permission groups discovery"},
	"T1069.002": {"domain groups", "permission groups"},
	"T1082":     {"system information discovery"},
	"T1087":     {"account discovery"},
	"T1087.002": {"domain account", "domain accounts"},
	"T1105":     {"ingress tool transfer"},
	"T1218":     {"signed binary proxy execution"},
	"T1482":     {"domain trust discovery", "domain trust"},
	"T1550":     {"use alternate authentication material"},
	"T1550.002": {"pass the hash", "passthehash", "overpass the hash"},
	"T1550.003": {"pass the ticket", "passtheticket"},
	"T1558":     {"steal or forge kerberos tickets", "kerberos ticket"},
	"T1558.001": {"golden ticket", "krbtgt"},
	"T1558.002": {"silver ticket"},
	"T1558.003": {"kerberoasting", "spn"},
	"T1558.004": {"as-rep roasting", "asrep", "as-rep"},
}

func crowdstrikeNameMatchesTechnique(queryTech, text string) bool {
	q := strings.ToUpper(strings.TrimSpace(queryTech))
	if q == "" || strings.TrimSpace(text) == "" {
		return false
	}
	low := strings.ToLower(text)
	// Extract any explicit MITRE IDs embedded inside text (e.g. "Falcon_IOA_T1558.003")
	if ids := extractMITREIDTokens(text); len(ids) > 0 {
		if techniqueMatchesList(q, ids) {
			return true
		}
	}

	candidates := []string{q}
	if dot := strings.IndexByte(q, '.'); dot > 0 {
		candidates = append(candidates, q[:dot])
	}
	for _, key := range candidates {
		for _, kw := range mitreTechniqueKeywords[key] {
			if strings.Contains(low, kw) {
				return true
			}
		}
	}

	// Base technique query (e.g. "T1558") matches any sub-technique keyword (e.g. "T1558.003" -> "kerberoasting")
	if !strings.Contains(q, ".") {
		prefix := q + "."
		for subID, kws := range mitreTechniqueKeywords {
			if strings.HasPrefix(subID, prefix) {
				for _, kw := range kws {
					if strings.Contains(low, kw) {
						return true
					}
				}
			}
		}
	}
	return false
}

func crowdstrikeBehaviorsMatchTechnique(queryTech string, behaviors []crowdStrikeBehavior) bool {
	q := strings.ToUpper(strings.TrimSpace(queryTech))
	if q == "" || len(behaviors) == 0 {
		return true
	}

	hasExplicitTechniqueField := false
	for _, b := range behaviors {
		if techID := strings.TrimSpace(b.TechniqueID); techID != "" {
			hasExplicitTechniqueField = true
			if ids := extractMITREIDTokens(techID); len(ids) > 0 {
				if techniqueMatchesList(q, ids) {
					return true
				}
			} else if techniqueMatchesList(q, []string{techID}) {
				return true
			}
		}
		if tech := strings.TrimSpace(b.Technique); tech != "" {
			hasExplicitTechniqueField = true
			if ids := extractMITREIDTokens(tech); len(ids) > 0 {
				if techniqueMatchesList(q, ids) {
					return true
				}
			} else if crowdstrikeNameMatchesTechnique(q, tech) {
				return true
			}
		}
	}
	if hasExplicitTechniqueField {
		return false
	}

	// Legacy Falcon mocks without technique/technique_id fields (only rule_name / description):
	// Match if embedded MITRE ID or keyword matches, or if rule/description carries no conflicting MITRE ID or known conflicting technique.
	var embeddedIDs []string
	var combinedText strings.Builder
	for _, b := range behaviors {
		txt := b.RuleName + " " + b.Description
		combinedText.WriteString(txt)
		combinedText.WriteByte(' ')
		embeddedIDs = append(embeddedIDs, extractMITREIDTokens(txt)...)
	}
	if len(embeddedIDs) > 0 {
		return techniqueMatchesList(q, embeddedIDs)
	}
	allTxt := combinedText.String()
	if crowdstrikeNameMatchesTechnique(q, allTxt) {
		return true
	}
	// Check if rule_name/description matches any OTHER known MITRE technique
	lowAll := strings.ToLower(allTxt)
	qBase := q
	if dot := strings.IndexByte(q, '.'); dot > 0 {
		qBase = q[:dot]
	}
	for techID, kws := range mitreTechniqueKeywords {
		if techID == q || techID == qBase || strings.HasPrefix(techID, q+".") {
			continue
		}
		for _, kw := range kws {
			if strings.Contains(lowAll, kw) {
				return false
			}
		}
	}
	return true
}
