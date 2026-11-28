package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/spf13/cobra"
)

var (
	detectionRunID     string
	detectionTargetIP  string
	detectionTechnique string
	detectionTolerance string
	detectionSource    string
)

var detectionCmd = &cobra.Command{
	Use:   "detection",
	Short: "Closed-loop EDR/SIEM telemetry correlation and security control validation",
	Long: `Correlate executed security validation runs against enterprise defense controls
(CrowdStrike Falcon, Microsoft Defender for Endpoint, Splunk SIEM) to determine empirical
protection outcomes: BLOCKED, DETECTED, or MISSED.`,
}

var detectionCorrelateCmd = &cobra.Command{
	Use:   "correlate",
	Short: "Trigger closed-loop EDR/SIEM correlation for a validation run",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleDetectionCorrelate(cmd.Context())
	},
}

var detectionListCmd = &cobra.Command{
	Use:   "list",
	Short: "List recorded EDR/SIEM alerts and detection records for a validation run",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleDetectionList(cmd.Context())
	},
}

var detectionPingCmd = &cobra.Command{
	Use:   "ping",
	Short: "Test API connectivity and credentials for configured EDR/SIEM providers",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleDetectionPing(cmd.Context())
	},
}

func init() {
	detectionCorrelateCmd.Flags().StringVar(&detectionRunID, "run-id", "", "Validation Run UUID (required)")
	_ = detectionCorrelateCmd.MarkFlagRequired("run-id")
	detectionCorrelateCmd.Flags().StringVar(&detectionTargetIP, "target-ip", "127.0.0.1", "Target IP address")
	detectionCorrelateCmd.Flags().StringVar(&detectionTechnique, "technique", "T1082", "MITRE ATT&CK Technique ID")
	detectionCorrelateCmd.Flags().StringVar(&detectionTolerance, "tolerance", "2m", "Correlation latency tolerance window (e.g. 30s, 2m, 5m)")
	detectionCmd.PersistentFlags().StringVar(&detectionSource, "source", "", "Detection provider override (wazuh, crowdstrike, defender, splunk, simulated; defaults to env config)")

	detectionListCmd.Flags().StringVar(&detectionRunID, "run-id", "", "Validation Run UUID (required)")
	_ = detectionListCmd.MarkFlagRequired("run-id")

	detectionCmd.AddCommand(detectionCorrelateCmd)
	detectionCmd.AddCommand(detectionListCmd)
	detectionCmd.AddCommand(detectionPingCmd)

	rootCmd.AddCommand(detectionCmd)
}

func handleDetectionPing(ctx context.Context) error {
	engine, initErrs := detection.NewEngineFromEnv(detectionSource)
	for _, err := range initErrs {
		fmt.Printf("[WARN] Detection provider init: %v\n", err)
	}
	if len(engine.Providers()) == 0 {
		return fmt.Errorf("no EDR/SIEM providers configured (set RICO_DETECTION_PROVIDER / provider env vars, or pass --source simulated)")
	}

	fmt.Println("[INFO] Probing configured EDR/SIEM provider endpoints...")
	results := engine.PingAll(ctx)

	for src, err := range results {
		if err != nil {
			fmt.Printf("  [-] %-15s : FAILED (%v)\n", src, err)
		} else {
			fmt.Printf("  [+] %-15s : CONNECTED (Credentials Valid)\n", src)
		}
	}
	return nil
}

func handleDetectionCorrelate(ctx context.Context) error {
	duration, err := time.ParseDuration(detectionTolerance)
	if err != nil {
		duration = 2 * time.Minute
	}

	engine, initErrs := detection.NewEngineFromEnv(detectionSource)
	for _, initErr := range initErrs {
		fmt.Printf("[WARN] Detection provider init: %v\n", initErr)
	}

	now := time.Now()
	query := detection.DetectionQuery{
		RunID:           detectionRunID,
		TargetIP:        detectionTargetIP,
		TechniqueID:     detectionTechnique,
		StartTime:       now.Add(-10 * time.Second),
		EndTime:         now,
		ToleranceWindow: duration,
	}

	fmt.Printf("[INFO] Correlating Run '%s' across EDR/SIEM providers (Window: %s)...\n", detectionRunID, duration)
	summary, err := engine.Correlate(ctx, query)
	if err != nil {
		return fmt.Errorf("correlation failed: %w", err)
	}

	if jsonOut {
		data, _ := json.MarshalIndent(summary, "", "  ")
		fmt.Println(string(data))
		return nil
	}

	fmt.Printf("\n=== Closed-Loop Security Control Validation Outcome ===\n")
	fmt.Printf("  Run ID          : %s\n", summary.RunID)
	fmt.Printf("  Final Verdict   : %s\n", summary.Verdict)
	fmt.Printf("  Total Alerts    : %d\n", summary.TotalAlerts)
	fmt.Printf("  Highest Severity: %s\n", summary.HighestSeverity)
	fmt.Printf("  Fastest Latency : %d ms\n", summary.FastestDetectionMs)
	fmt.Printf("  Dossier Hash    : %s\n", summary.DossierHash)
	fmt.Printf("  Correlated At   : %s\n\n", summary.CorrelatedAt.Format(time.RFC3339))

	if len(summary.Records) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "SOURCE\tALERT ID\tSEVERITY\tVERDICT\tLATENCY\tRULE / TITLE")
		for _, r := range summary.Records {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d ms\t%s\n",
				r.Source, r.AlertID, r.Severity, r.Verdict, r.LatencyMs, r.AlertTitle)
		}
		_ = w.Flush()
	}

	return nil
}

func handleDetectionList(ctx context.Context) error {
	// Connect strictly to PostgreSQL 5099 per GEMINI.md
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		fmt.Printf("[WARN] Running in offline mode without database: %v\n", err)
		return nil
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	records, err := repos.Detections.GetByRunID(ctx, detectionRunID)
	if err != nil {
		return fmt.Errorf("failed fetching detection records: %w", err)
	}

	if jsonOut {
		data, _ := json.MarshalIndent(records, "", "  ")
		fmt.Println(string(data))
		return nil
	}

	if len(records) == 0 {
		fmt.Printf("[INFO] No detection records found for Run ID '%s'\n", detectionRunID)
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "ID\tSOURCE\tALERT ID\tVERDICT\tSEVERITY\tDETECTED AT")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Source, r.AlertID, r.Verdict, r.Severity, r.DetectedAt.Format(time.RFC3339))
	}
	_ = w.Flush()
	return nil
}
