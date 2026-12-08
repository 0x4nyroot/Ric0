package webprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// SDLCProvider identifies a downstream issue-tracking integration target.
type SDLCProvider string

const (
	SDLCJira   SDLCProvider = "jira"
	SDLCGitHub SDLCProvider = "github"
	SDLCLinear SDLCProvider = "linear"
)

// SDLCExportOptions configures ticket creation in Jira, GitHub Issues, or Linear.
type SDLCExportOptions struct {
	Provider    SDLCProvider `json:"provider"`
	EndpointURL string       `json:"endpoint_url,omitempty"`
	Token       string       `json:"token,omitempty"`
	ProjectKey  string       `json:"project_key,omitempty"` // Jira project key
	RepoOwner   string       `json:"repo_owner,omitempty"`  // GitHub owner
	RepoName    string       `json:"repo_name,omitempty"`   // GitHub repository
	TeamID      string       `json:"team_id,omitempty"`     // Linear team UUID/key
	MinSeverity string       `json:"min_severity,omitempty"`
	DryRun      bool         `json:"dry_run,omitempty"`
	HTTPClient  *http.Client `json:"-"`
}

// SDLCTicketRecord represents one exported (or dry-run prepared) issue ticket.
type SDLCTicketRecord struct {
	Provider  SDLCProvider   `json:"provider"`
	FindingID string         `json:"finding_id"`
	Title     string         `json:"title"`
	Severity  string         `json:"severity"`
	Status    string         `json:"status"` // dry_run, created, failed
	RemoteID  string         `json:"remote_id,omitempty"`
	RemoteURL string         `json:"remote_url,omitempty"`
	Payload   map[string]any `json:"payload"`
	Error     string         `json:"error,omitempty"`
}

// SDLCExportReport summarizes SDLC export results for an AutonomousScanReport.
type SDLCExportReport struct {
	Provider      SDLCProvider       `json:"provider"`
	ExportedCount int                `json:"exported_count"`
	FailedCount   int                `json:"failed_count"`
	Tickets       []SDLCTicketRecord `json:"tickets"`
}

// ExportFindingsToSDLC exports qualifying findings from rep to Jira, GitHub Issues, or Linear.
func ExportFindingsToSDLC(ctx context.Context, rep *AutonomousScanReport, opts SDLCExportOptions) (*SDLCExportReport, error) {
	if rep == nil {
		return nil, fmt.Errorf("nil scan report")
	}
	prov := SDLCProvider(strings.ToLower(strings.TrimSpace(string(opts.Provider))))
	if prov != SDLCJira && prov != SDLCGitHub && prov != SDLCLinear {
		return nil, fmt.Errorf("unsupported SDLC provider %q (supported: jira, github, linear)", opts.Provider)
	}
	minRank := severityRank(opts.MinSeverity)
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	out := &SDLCExportReport{
		Provider: prov,
		Tickets:  make([]SDLCTicketRecord, 0),
	}

	for _, f := range rep.Findings {
		if minRank > 0 && severityRank(f.Severity) < minRank {
			continue
		}
		summary := fmt.Sprintf("[Ric0][%s] %s (%s %s)", strings.ToUpper(f.Severity), f.Title, f.Method, f.URL)
		desc := formatFindingMarkdown(rep, f)
		payload, endpoint, authHeader := buildSDLCPayload(prov, opts, summary, desc, f)

		rec := SDLCTicketRecord{
			Provider:  prov,
			FindingID: f.ID,
			Title:     summary,
			Severity:  f.Severity,
			Payload:   payload,
		}
		if opts.DryRun || strings.TrimSpace(endpoint) == "" {
			rec.Status = "dry_run"
			out.ExportedCount++
			out.Tickets = append(out.Tickets, rec)
			continue
		}

		rawBody, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
		if err != nil {
			rec.Status = "failed"
			rec.Error = err.Error()
			out.FailedCount++
			out.Tickets = append(out.Tickets, rec)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			rec.Status = "failed"
			rec.Error = dErr.Error()
			out.FailedCount++
			out.Tickets = append(out.Tickets, rec)
			continue
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			rec.Status = "failed"
			rec.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
			out.FailedCount++
			out.Tickets = append(out.Tickets, rec)
			continue
		}
		rec.Status = "created"
		var parsed map[string]any
		if json.Unmarshal(respBytes, &parsed) == nil {
			if idv, ok := parsed["key"].(string); ok {
				rec.RemoteID = idv
			} else if idv, ok := parsed["id"].(string); ok {
				rec.RemoteID = idv
			} else if num, ok := parsed["number"].(float64); ok {
				rec.RemoteID = fmt.Sprintf("#%.0f", num)
			}
			if htmlURL, ok := parsed["html_url"].(string); ok {
				rec.RemoteURL = htmlURL
			} else if selfURL, ok := parsed["self"].(string); ok {
				rec.RemoteURL = selfURL
			}
		}
		out.ExportedCount++
		out.Tickets = append(out.Tickets, rec)
	}
	return out, nil
}

func buildSDLCPayload(prov SDLCProvider, opts SDLCExportOptions, title, desc string, f UnifiedFinding) (map[string]any, string, string) {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.EndpointURL), "/")
	tok := strings.TrimSpace(opts.Token)
	switch prov {
	case SDLCJira:
		proj := strings.TrimSpace(opts.ProjectKey)
		if proj == "" {
			proj = "SEC"
		}
		endpoint := ""
		if baseURL != "" {
			endpoint = baseURL + "/rest/api/3/issue"
		}
		auth := ""
		if tok != "" {
			auth = "Bearer " + tok
		}
		return map[string]any{
			"fields": map[string]any{
				"project":     map[string]string{"key": proj},
				"summary":     title,
				"issuetype":   map[string]string{"name": "Bug"},
				"description": desc,
				"labels":      []string{"ric0", "security", strings.ToLower(f.Severity)},
			},
		}, endpoint, auth

	case SDLCGitHub:
		if baseURL == "" && opts.RepoOwner != "" && opts.RepoName != "" {
			baseURL = "https://api.github.com"
		}
		endpoint := ""
		if baseURL != "" {
			endpoint = fmt.Sprintf("%s/repos/%s/%s/issues", baseURL, opts.RepoOwner, opts.RepoName)
		}
		auth := ""
		if tok != "" {
			auth = "Bearer " + tok
		}
		return map[string]any{
			"title":  title,
			"body":   desc,
			"labels": []string{"security", "ric0", strings.ToLower(f.Severity)},
		}, endpoint, auth

	default: // SDLCLinear
		endpoint := baseURL
		if endpoint != "" && !strings.HasSuffix(endpoint, "/graphql") {
			endpoint += "/graphql"
		}
		prio := 2
		if strings.EqualFold(f.Severity, "critical") {
			prio = 1
		}
		return map[string]any{
			"query": `mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url } } }`,
			"variables": map[string]any{
				"input": map[string]any{
					"teamId":      opts.TeamID,
					"title":       title,
					"description": desc,
					"priority":    prio,
				},
			},
		}, endpoint, tok
	}
}

func formatFindingMarkdown(rep *AutonomousScanReport, f UnifiedFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Ric0 Security Validation Finding\n")
	fmt.Fprintf(&b, "- **Target:** `%s:%d`\n", rep.TargetHost, rep.TargetPort)
	fmt.Fprintf(&b, "- **Endpoint:** `%s %s`", f.Method, f.URL)
	if f.Param != "" {
		fmt.Fprintf(&b, " (param=`%s`)", f.Param)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "- **Severity / CWE / CVSS v4:** `%s` / `%s` / `%.1f`\n", f.Severity, f.CWE, f.CVSSv4Score)
	if f.Evidence != "" {
		fmt.Fprintf(&b, "- **Evidence:** %s\n", f.Evidence)
	}
	if f.Remediation != "" {
		fmt.Fprintf(&b, "- **Remediation:** %s\n", f.Remediation)
	}
	if f.CurlPoC != "" {
		fmt.Fprintf(&b, "\n```bash\n%s\n```\n", f.CurlPoC)
	}
	return b.String()
}
