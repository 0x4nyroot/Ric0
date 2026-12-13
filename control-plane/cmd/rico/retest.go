package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rric00/control-plane/internal/cli"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	retestRunID      string
	retestReportPath string
	retestTargetHost string
	retestTargetPort int
	retestUseTLS     bool
	retestStrictTLS  bool
	retestCACertFile string
	retestTimeoutSec int
	retestPluginsDir string
	retestSDKDir     string
)

var retestCmd = &cobra.Command{
	Use:   "retest",
	Short: "Re-test previously confirmed findings or a validation run to verify remediation",
	Long: `Re-verify fixes against an authorized target by either:
  1. Re-running confirmed HTTP/SaaS findings from a saved compliance report or retest spec (--report)
  2. Re-executing a recorded PostgreSQL (Port 5099) ValidationRun by UUID (--run-id)

Strictly enforces GEMINI.md fail-closed 404/429 classification and operational degradation kill-switch
so missing endpoints or rate limits are never miscounted as FIXED.`,
	Example: `  rico retest --report saas_report.json --target 127.0.0.1 --port 8443 --tls
  rico retest --run-id 550e8400-e29b-41d4-a716-446655440000
  rico retest --report findings.json --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleRetestCommand(cmd.Context(), args)
	},
}

func init() {
	retestCmd.Flags().StringVar(&retestRunID, "run-id", "", "Baseline ValidationRun UUID stored in PostgreSQL (Port 5099)")
	retestCmd.Flags().StringVar(&retestReportPath, "report", "", "Path to saved SaaSComplianceReport or RetestOptions JSON file")
	retestCmd.Flags().StringVar(&retestTargetHost, "target", "", "Override target host or IP")
	retestCmd.Flags().IntVar(&retestTargetPort, "port", 0, "Override target TCP port (5432 prohibited)")
	retestCmd.Flags().BoolVar(&retestUseTLS, "tls", false, "Use HTTPS/TLS when re-testing HTTP findings")
	retestCmd.Flags().BoolVar(&retestStrictTLS, "strict-tls", false, "Enforce strict X.509 TLS certificate verification")
	retestCmd.Flags().StringVar(&retestCACertFile, "ca-cert", "", "Path to custom PEM CA certificate file for TLS verification")
	retestCmd.Flags().IntVar(&retestTimeoutSec, "timeout", 15, "Per-request or runner timeout in seconds")
	retestCmd.Flags().StringVar(&retestPluginsDir, "plugins-dir", "plugins", "Path to plugin catalog directory (for --run-id mode)")
	retestCmd.Flags().StringVar(&retestSDKDir, "sdk-dir", "plugins/sdk/python", "Path to python SDK directory (for --run-id mode)")

	rootCmd.AddCommand(retestCmd)
}

func handleRetestCommand(ctx context.Context, args []string) error {
	runID := strings.TrimSpace(retestRunID)
	reportPath := strings.TrimSpace(retestReportPath)
	if runID == "" && reportPath == "" && len(args) > 0 {
		if store.IsValidUUID(strings.TrimSpace(args[0])) {
			runID = strings.TrimSpace(args[0])
		} else {
			reportPath = strings.TrimSpace(args[0])
		}
	}
	if runID == "" && reportPath == "" {
		return fmt.Errorf("either --report <file.json> or --run-id <UUID> is required")
	}
	if reportPath != "" {
		return handleRetestFromReport(ctx, reportPath)
	}
	return handleRetestByRunID(ctx, runID)
}

func handleRetestFromReport(ctx context.Context, reportPath string) error {
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return fmt.Errorf("failed reading retest input %q: %w", reportPath, err)
	}

	opts, err := parseRetestInputJSON(raw)
	if err != nil {
		return err
	}
	if strings.TrimSpace(retestTargetHost) != "" {
		opts.TargetHost = strings.TrimSpace(retestTargetHost)
	}
	if retestTargetPort > 0 {
		opts.TargetPort = retestTargetPort
	}
	if retestUseTLS {
		opts.UseTLS = true
	}
	if retestStrictTLS {
		opts.StrictTLS = true
	}
	if strings.TrimSpace(retestCACertFile) != "" {
		caBytes, caErr := os.ReadFile(strings.TrimSpace(retestCACertFile))
		if caErr != nil {
			return fmt.Errorf("failed reading --ca-cert %q: %w", retestCACertFile, caErr)
		}
		opts.CACertPEM = string(caBytes)
		opts.StrictTLS = true
	}
	if retestTimeoutSec > 0 {
		opts.TimeoutSec = retestTimeoutSec
	}

	rep, err := webprobe.ExecuteRetest(ctx, opts)
	if err != nil {
		return fmt.Errorf("retest execution failed: %w", err)
	}

	if jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Println()
		fmt.Println("──────────────────────────────────────────────────────────────")
		fmt.Printf("  RIC0 FIX VERIFICATION RETEST (%s)\n", rep.OverallVerdict)
		fmt.Println("──────────────────────────────────────────────────────────────")
		fmt.Printf("  • Target:          %s:%d (tls=%v)\n", rep.TargetHost, rep.TargetPort, rep.UseTLS)
		fmt.Printf("  • Summary:         %d fixed | %d still vulnerable | %d inconclusive (Fix Rate: %.1f%%)\n",
			rep.FixedCount, rep.StillVulnerableCount, rep.InconclusiveCount, rep.FixRate*100)
		fmt.Printf("  • Evidence Digest: %s\n", rep.ReportSHA256)
		if rep.DegradationReport != nil && rep.DegradationReport.Triggered {
			fmt.Printf("  • DEGRADATION:     HALTED (%s)\n", rep.DegradationReport.Reason)
		}
		fmt.Println()
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "  FINDING\tMETHOD\tPATH\tHTTP\tSTATUS\tCWE\tCVSS4")
		for _, oc := range rep.Outcomes {
			fmt.Fprintf(w, "  %s\t%s\t%s\t%d\t%s\t%s\t%.1f\n",
				oc.FindingID, oc.Method, oc.Path, oc.RetestHTTPStatus, oc.RetestStatus, oc.CWE, oc.CVSSv4Score)
		}
		_ = w.Flush()
		fmt.Println("──────────────────────────────────────────────────────────────")
	}

	if rep.StillVulnerableCount > 0 || (rep.DegradationReport != nil && rep.DegradationReport.Triggered) {
		return fmt.Errorf("retest failed gate: verdict=%s (still_vulnerable=%d)", rep.OverallVerdict, rep.StillVulnerableCount)
	}
	return nil
}

func parseRetestInputJSON(raw []byte) (webprobe.RetestOptions, error) {
	// Format 1: Direct RetestOptions JSON (contains "cases").
	var direct webprobe.RetestOptions
	if err := json.Unmarshal(raw, &direct); err == nil && len(direct.Cases) > 0 {
		return direct, nil
	}

	// Format 2: AutonomousScanReport JSON (from `rico scan`).
	var autoRep webprobe.AutonomousScanReport
	if err := json.Unmarshal(raw, &autoRep); err == nil && autoRep.ScanProfile != "" && len(autoRep.Findings) > 0 {
		return webprobe.BuildRetestOptionsFromAutonomousReport(&autoRep)
	}

	// Format 3: SaaSComplianceReport JSON (contains "findings").
	var comp webprobe.SaaSComplianceReport
	if err := json.Unmarshal(raw, &comp); err == nil && len(comp.Findings) > 0 {
		cases := make([]webprobe.RetestCase, 0, len(comp.Findings))
		for idx, f := range comp.Findings {
			method := http.MethodGet
			if parts := strings.SplitN(f.CheckID, ":", 2); len(parts) == 2 {
				cand := strings.ToUpper(strings.TrimSpace(parts[0]))
				switch cand {
				case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
					method = cand
				}
			}
			cases = append(cases, webprobe.RetestCase{
				FindingID:        fmt.Sprintf("%s-%03d", f.SourceModule, idx+1),
				SourceModule:     f.SourceModule,
				OriginalVerdict:  f.Verdict,
				OriginalSeverity: f.Severity,
				OWASPRef:         f.OWASPRef,
				Method:           method,
				Path:             f.Path,
			})
		}
		return webprobe.RetestOptions{
			BaselineRunID: comp.ReportSHA256,
			TargetHost:    comp.TargetHost,
			TargetPort:    comp.TargetPort,
			UseTLS:        comp.TargetPort == 443 || comp.TargetPort == 8443,
			Cases:         cases,
		}, nil
	}

	return webprobe.RetestOptions{}, fmt.Errorf("retest input must contain non-empty 'cases' or 'findings' array")
}

func handleRetestByRunID(ctx context.Context, runID string) error {
	if !store.IsValidUUID(runID) {
		return fmt.Errorf("invalid run-id %q (expected UUID)", runID)
	}
	dbCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(dbCtx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	origRun, err := repos.ValidationRuns.GetByID(dbCtx, runID)
	if err != nil {
		return fmt.Errorf("validation run %q not found: %w", runID, err)
	}

	paramsJSON := "{}"
	if origRun.TargetID != "" {
		if target, tErr := repos.Targets.GetByID(dbCtx, origRun.TargetID); tErr == nil && target != nil && len(target.IPAddress) > 0 {
			paramsMap := map[string]any{"target_host": target.IPAddress.String()}
			if retestTargetHost != "" {
				paramsMap["target_host"] = retestTargetHost
			}
			if retestTargetPort > 0 {
				if retestTargetPort == 5432 {
					return fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
				}
				paramsMap["target_port"] = retestTargetPort
			}
			if b, mErr := json.Marshal(paramsMap); mErr == nil {
				paramsJSON = string(b)
			}
		}
	}

	res, err := cli.RunPlugin(cli.PluginRunnerConfig{
		PluginID:       origRun.PluginID,
		PluginsRoot:    retestPluginsDir,
		SDKPath:        retestSDKDir,
		ParamsJSON:     paramsJSON,
		TimeoutSeconds: retestTimeoutSec,
	})
	if err != nil {
		return fmt.Errorf("retest plugin %q failed: %w", origRun.PluginID, err)
	}

	out := map[string]any{
		"baseline_run_id":        origRun.ID,
		"plugin_id":              origRun.PluginID,
		"baseline_state":         string(origRun.CurrentState),
		"retest_status":          res.Status,
		"retest_duration_ms":     res.DurationMS,
		"cleanup_verified":       res.CleanupSuccess && !res.SystemResidueDetected,
		"zero_residue_verified":  res.CleanupSuccess && !res.SystemResidueDetected,
		"evidence_artifact_count": len(res.Evidence),
	}
	if jsonOut {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}

	fmt.Println()
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  RIC0 RUN RETEST: %s\n", origRun.PluginID)
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  • Baseline Run ID: %s (state=%s)\n", origRun.ID, origRun.CurrentState)
	fmt.Printf("  • Retest Status:   %s (%.2f ms)\n", res.Status, res.DurationMS)
	fmt.Printf("  • Zero-Residue:    %v\n", res.CleanupSuccess && !res.SystemResidueDetected)
	fmt.Println("──────────────────────────────────────────────────────────────")
	return nil
}
