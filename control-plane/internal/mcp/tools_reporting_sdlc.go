package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/rric00/control-plane/internal/webprobe"
)

func reportingSDLCTools() []RegisteredTool {
	return []RegisteredTool{
		{
			Tool: Tool{
				Name:        "rico_report_export",
				Description: "Render an AutonomousScanReport into a self-contained Executive HTML report (CVSS v4.0 chart, escaped cURL PoCs, Merkle/SHA-256 badge), SARIF 2.1.0, or canonical JSON, optionally writing it to output_path.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"autonomous_report": {Type: "object", Description: "AutonomousScanReport JSON object returned by rico_autonomous_pentest"},
						"report_file":       {Type: "string", Description: "Optional filesystem path to a saved AutonomousScanReport JSON file"},
						"format":            {Type: "string", Description: "Output format: html (default), sarif, or json", Enum: []string{"html", "sarif", "json"}},
						"merkle_digest":     {Type: "string", Description: "Optional WORM ledger or Merkle root digest to embed in HTML attestation badge"},
						"output_path":       {Type: "string", Description: "Optional local file path to save the rendered report"},
					},
				},
			},
			Handler: handleReportExport,
		},
		{
			Tool: Tool{
				Name:        "rico_sdlc_export",
				Description: "Export confirmed findings from an AutonomousScanReport to Jira REST API v3, GitHub Issues, or Linear GraphQL (supports dry_run payload generation and severity filtering).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"autonomous_report": {Type: "object", Description: "AutonomousScanReport JSON object returned by rico_autonomous_pentest"},
						"report_file":       {Type: "string", Description: "Optional filesystem path to a saved AutonomousScanReport JSON file"},
						"provider":          {Type: "string", Description: "Issue tracker provider: jira, github, or linear", Enum: []string{"jira", "github", "linear"}},
						"endpoint_url":      {Type: "string", Description: "Provider API base URL (Jira base URL, GitHub API URL, or Linear GraphQL URL)"},
						"token":             {Type: "string", Description: "Bearer/PAT API credential for creating issues"},
						"project_key":       {Type: "string", Description: "Jira project key (e.g. SEC)"},
						"repo_owner":        {Type: "string", Description: "GitHub repository owner/org"},
						"repo_name":         {Type: "string", Description: "GitHub repository name"},
						"team_id":           {Type: "string", Description: "Linear team ID/key"},
						"min_severity":      {Type: "string", Description: "Minimum finding severity to export (critical, high, medium, low, info)", Enum: []string{"critical", "high", "medium", "low", "info"}},
						"dry_run":           {Type: "boolean", Description: "Generate ticket payloads without sending HTTP requests (default false)"},
					},
					Required: []string{"provider"},
				},
			},
			Handler: handleSDLCExport,
		},
	}
}

func decodeAutonomousReportInput(args map[string]any) (*webprobe.AutonomousScanReport, error) {
	if rawObj := args["autonomous_report"]; rawObj != nil {
		var rep webprobe.AutonomousScanReport
		if err := decodeJSONField(rawObj, &rep); err != nil {
			return nil, fmt.Errorf("invalid autonomous_report: %w", err)
		}
		if rep.TargetHost == "" && len(rep.Findings) == 0 {
			return nil, fmt.Errorf("autonomous_report must contain target_host or findings")
		}
		return &rep, nil
	}
	if rf := strings.TrimSpace(strArg(args, "report_file")); rf != "" {
		b, err := os.ReadFile(rf)
		if err != nil {
			return nil, fmt.Errorf("read report_file %q: %w", rf, err)
		}
		var rep webprobe.AutonomousScanReport
		if err := json.Unmarshal(b, &rep); err != nil {
			return nil, fmt.Errorf("parse report_file %q: %w", rf, err)
		}
		return &rep, nil
	}
	return nil, fmt.Errorf("either autonomous_report or report_file is required")
}

func handleReportExport(_ context.Context, _ *Server, args map[string]any) (*CallToolResult, error) {
	rep, err := decodeAutonomousReportInput(args)
	if err != nil {
		return errorResult(fmt.Sprintf("report_export: %v", err)), nil
	}
	format := strings.ToLower(strings.TrimSpace(strArg(args, "format")))
	if format == "" {
		format = "html"
	}
	merkle := strArg(args, "merkle_digest")

	var outBytes []byte
	switch format {
	case "html":
		outBytes, err = webprobe.RenderAutonomousScanHTML(rep, merkle)
	case "sarif":
		outBytes, err = webprobe.RenderAutonomousScanSARIF(rep)
	case "json":
		outBytes, err = json.MarshalIndent(rep, "", "  ")
	default:
		return errorResult(fmt.Sprintf("report_export: unsupported format %q (expected html, sarif, json)", format)), nil
	}
	if err != nil {
		return errorResult(fmt.Sprintf("report_export: %v", err)), nil
	}

	outPath := strings.TrimSpace(strArg(args, "output_path"))
	if outPath != "" {
		if wErr := os.WriteFile(outPath, outBytes, 0o600); wErr != nil {
			return errorResult(fmt.Sprintf("report_export: write %q failed: %v", outPath, wErr)), nil
		}
	}

	sum := sha256.Sum256(outBytes)
	return jsonResult(map[string]any{
		"format":         format,
		"target_host":    rep.TargetHost,
		"target_port":    rep.TargetPort,
		"findings_count": rep.FindingsCount,
		"bytes":          len(outBytes),
		"sha256":         hex.EncodeToString(sum[:]),
		"merkle_digest":  merkle,
		"output_path":    outPath,
		"content":        string(outBytes),
	}), nil
}

func handleSDLCExport(ctx context.Context, _ *Server, args map[string]any) (*CallToolResult, error) {
	rep, err := decodeAutonomousReportInput(args)
	if err != nil {
		return errorResult(fmt.Sprintf("sdlc_export: %v", err)), nil
	}
	dryRun, _ := args["dry_run"].(bool)
	res, err := webprobe.ExportFindingsToSDLC(ctx, rep, webprobe.SDLCExportOptions{
		Provider:    webprobe.SDLCProvider(strArg(args, "provider")),
		EndpointURL: strArg(args, "endpoint_url"),
		Token:       strArg(args, "token"),
		ProjectKey:  strArg(args, "project_key"),
		RepoOwner:   strArg(args, "repo_owner"),
		RepoName:    strArg(args, "repo_name"),
		TeamID:      strArg(args, "team_id"),
		MinSeverity: strArg(args, "min_severity"),
		DryRun:      dryRun,
	})
	if err != nil {
		return errorResult(fmt.Sprintf("sdlc_export: %v", err)), nil
	}
	return jsonResult(res), nil
}
