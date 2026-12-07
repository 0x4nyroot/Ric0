package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	scanHost        string
	scanPort        int
	scanUseTLS      bool
	scanStrictTLS   bool
	scanCACertFile  string
	scanProfile     string
	scanOpenAPI     string
	scanHARFile     string
	scanSidecarURL  string
	scanDOMEntry    string
	scanSeeds       []string
	scanTags        []string
	scanWAFTamper   bool
	scanDOMExploit  bool
	scanFormat      string
	scanOutPath     string
	scanTimeoutSec  int
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run unified autonomous pentest & exploitation pipeline against an authorized web target",
	Long: `Orchestrate end-to-end web/API pentesting in a single command:
  1. Surface inventory (HAR import + OpenAPI + rate-limited Active Discovery)
  2. Active WAF fingerprinting & adaptive payload tamper selection
  3. YAML template scanning (exposures, CVEs, misconfigs, panels)
  4. Multi-position fuzzing + SQLi/LFI/SSRF/SSTI/XXE data-read proof verification
  5. Active Headless Chrome CDP DOM XSS / Prototype Pollution / postMessage checks
  6. Consolidated findings with redacted cURL PoCs, CVSS v4.0, and SARIF 2.1.0 output`,
	Example: `  rico scan --host 127.0.0.1 --port 3000 --seed /rest/user/login --seed /search?q=test
  rico scan --host staging.internal --port 443 --tls --strict-tls --ca-cert ca.pem --openapi /openapi.json --format sarif --out scan.sarif`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScanCommand(cmd.Context())
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanHost, "host", "", "Target host or IP (required)")
	scanCmd.Flags().IntVar(&scanPort, "port", 0, "Target HTTP/HTTPS port (5432 prohibited)")
	scanCmd.Flags().BoolVar(&scanUseTLS, "tls", false, "Use HTTPS/TLS")
	scanCmd.Flags().BoolVar(&scanStrictTLS, "strict-tls", false, "Enforce strict X.509 certificate verification")
	scanCmd.Flags().StringVar(&scanCACertFile, "ca-cert", "", "Path to custom PEM CA certificate")
	scanCmd.Flags().StringVar(&scanProfile, "profile", "full_exploit", "Scan profile: quick, standard, or full_exploit")
	scanCmd.Flags().StringVar(&scanOpenAPI, "openapi", "", "Optional OpenAPI/Swagger path (e.g. /openapi.json)")
	scanCmd.Flags().StringVar(&scanHARFile, "har", "", "Optional HAR 1.2 file for route/parameter seeding")
	scanCmd.Flags().StringVar(&scanSidecarURL, "sidecar-url", "", "Optional DOM Sidecar URL (e.g. http://127.0.0.1:8099)")
	scanCmd.Flags().StringVar(&scanDOMEntry, "dom-entry", "/", "DOM exploit entry path")
	scanCmd.Flags().StringSliceVar(&scanSeeds, "seed", nil, "Seed paths or parameterized endpoints (repeatable)")
	scanCmd.Flags().StringSliceVar(&scanTags, "tag", nil, "Filter YAML templates by tag (repeatable)")
	scanCmd.Flags().BoolVar(&scanWAFTamper, "waf-tamper", true, "Enable active WAF fingerprinting and adaptive tamper retries")
	scanCmd.Flags().BoolVar(&scanDOMExploit, "dom-exploit", false, "Run active DOM Sidecar CDP exploitation when --sidecar-url is provided")
	scanCmd.Flags().StringVar(&scanFormat, "format", "json", "Output format: json or sarif")
	scanCmd.Flags().StringVar(&scanOutPath, "out", "", "Optional output file path")
	scanCmd.Flags().IntVar(&scanTimeoutSec, "timeout", 10, "Per-request timeout in seconds")

	rootCmd.AddCommand(scanCmd)
}

func handleScanCommand(ctx context.Context) error {
	host := strings.TrimSpace(scanHost)
	if host == "" {
		return fmt.Errorf("--host is required")
	}
	var caPEM string
	if strings.TrimSpace(scanCACertFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(scanCACertFile))
		if err != nil {
			return fmt.Errorf("failed reading --ca-cert %q: %w", scanCACertFile, err)
		}
		caPEM = string(b)
	}
	var harRaw string
	if strings.TrimSpace(scanHARFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(scanHARFile))
		if err != nil {
			return fmt.Errorf("failed reading --har %q: %w", scanHARFile, err)
		}
		harRaw = string(b)
	}

	enableWAF := scanWAFTamper
	enableDOM := scanDOMExploit
	rep, err := webprobe.ExecuteAutonomousScan(ctx, webprobe.AutonomousScanOptions{
		TargetHost:       host,
		TargetPort:       scanPort,
		UseTLS:           scanUseTLS,
		StrictTLS:        scanStrictTLS || caPEM != "",
		CACertPEM:        caPEM,
		Profile:          scanProfile,
		OpenAPIPath:      scanOpenAPI,
		HARContent:       harRaw,
		SeedPaths:        scanSeeds,
		TemplateTags:     scanTags,
		SidecarURL:       scanSidecarURL,
		DOMEntryPath:     scanDOMEntry,
		EnableWAFTamper:  &enableWAF,
		EnableDOMExploit: &enableDOM,
		TimeoutSec:       scanTimeoutSec,
	})
	if err != nil {
		return err
	}

	var outBytes []byte
	if strings.EqualFold(strings.TrimSpace(scanFormat), "sarif") {
		outBytes, err = webprobe.RenderAutonomousScanSARIF(rep)
	} else {
		outBytes, err = json.MarshalIndent(rep, "", "  ")
	}
	if err != nil {
		return err
	}

	if strings.TrimSpace(scanOutPath) != "" {
		if err := os.WriteFile(strings.TrimSpace(scanOutPath), outBytes, 0600); err != nil {
			return fmt.Errorf("failed writing %q: %w", scanOutPath, err)
		}
	}

	if jsonOut || strings.EqualFold(strings.TrimSpace(scanFormat), "sarif") {
		fmt.Println(string(outBytes))
		return nil
	}

	fmt.Printf("Autonomous Scan Complete: %s (Findings: %d, Endpoints: %d, Duration: %dms)\n",
		rep.OverallVerdict, rep.FindingsCount, rep.DiscoveredEndpoints, rep.DurationMs)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "SEVERITY\tSOURCE\tCWE\tMETHOD\tURL\tTITLE")
	for _, f := range rep.Findings {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Source, f.CWE, f.Method, f.URL, f.Title)
	}
	_ = w.Flush()
	return nil
}
