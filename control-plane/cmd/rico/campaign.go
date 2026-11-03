package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/spf13/cobra"
)

var (
	campaignName        string
	campaignWorkspaceID string
	campaignProfile     string
	campaignID          string
	campaignScopeID     string
	campaignPlugins     string
	campaignTactic      string
	campaignTargets     string
	campaignConcurrency int
	campaignStopOnViol  bool
	campaignTimeoutSec  int
)

var campaignCmd = &cobra.Command{
	Use:   "campaign",
	Short: "Orchestrate, execute, and monitor multi-target security validation campaigns",
	Long:  "Manage batch security validations and multi-phase campaigns mapped across MITRE ATT&CK tactics.",
}

var campaignCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new validation campaign record in PostgreSQL (Port 5099)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleCampaignCreate(cmd.Context())
	},
}

var campaignListCmd = &cobra.Command{
	Use:   "list",
	Short: "List validation campaigns in workspace",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleCampaignList(cmd.Context())
	},
}

var campaignStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Get real-time execution status and progress for a campaign",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleCampaignStatus(cmd.Context())
	},
}

var campaignMatrixCmd = &cobra.Command{
	Use:   "matrix",
	Short: "Generate MITRE ATT&CK technique coverage matrix for a campaign",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleCampaignMatrix(cmd.Context())
	},
}

func init() {
	campaignCreateCmd.Flags().StringVar(&campaignName, "name", "", "Descriptive campaign name (required)")
	_ = campaignCreateCmd.MarkFlagRequired("name")
	campaignCreateCmd.Flags().StringVar(&campaignWorkspaceID, "workspace", "00000000-0000-0000-0000-000000000001", "Workspace UUID")
	campaignCreateCmd.Flags().StringVar(&campaignProfile, "profile", "Enterprise ATT&CK", "Target MITRE profile or assessment objective")

	campaignListCmd.Flags().StringVar(&campaignWorkspaceID, "workspace", "00000000-0000-0000-0000-000000000001", "Workspace UUID to filter campaigns")

	campaignStatusCmd.Flags().StringVar(&campaignID, "id", "", "Campaign UUID (required)")
	_ = campaignStatusCmd.MarkFlagRequired("id")

	campaignMatrixCmd.Flags().StringVar(&campaignID, "id", "", "Campaign UUID (required)")
	_ = campaignMatrixCmd.MarkFlagRequired("id")

	campaignCmd.AddCommand(campaignCreateCmd)
	campaignCmd.AddCommand(campaignListCmd)
	campaignCmd.AddCommand(campaignStatusCmd)
	campaignCmd.AddCommand(campaignMatrixCmd)

	rootCmd.AddCommand(campaignCmd)
}

func handleCampaignCreate(ctx context.Context) error {
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)

	camp := &store.Campaign{
		WorkspaceID:  campaignWorkspaceID,
		Name:         campaignName,
		MitreProfile: campaignProfile,
		Status:       store.CampaignStatusCreated,
	}

	created, err := repos.Campaigns.Create(ctx, camp)
	if err != nil {
		return fmt.Errorf("failed creating campaign: %w", err)
	}

	fmt.Printf("✅ Validation Campaign successfully created:\n")
	fmt.Printf("   • Campaign ID: %s\n", created.ID)
	fmt.Printf("   • Name:        %s\n", created.Name)
	fmt.Printf("   • Profile:     %s\n", created.MitreProfile)
	fmt.Printf("   • Status:      %s\n", created.Status)
	fmt.Printf("   • Created At:  %s\n", created.CreatedAt.Format(time.RFC3339))
	return nil
}

func handleCampaignList(ctx context.Context) error {
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	campaigns, err := repos.Campaigns.GetByWorkspaceID(ctx, campaignWorkspaceID)
	if err != nil {
		return fmt.Errorf("failed listing campaigns: %w", err)
	}

	if len(campaigns) == 0 {
		fmt.Printf("No campaigns found in workspace '%s'.\n", campaignWorkspaceID)
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "CAMPAIGN ID\tNAME\tPROFILE\tSTATUS\tCREATED AT")
	for _, c := range campaigns {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			c.ID, c.Name, c.MitreProfile, c.Status, c.CreatedAt.Format("2006-01-02 15:04:05"))
	}
	_ = w.Flush()
	return nil
}

func handleCampaignStatus(ctx context.Context) error {
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	c, err := repos.Campaigns.GetByID(ctx, campaignID)
	if err != nil {
		return fmt.Errorf("failed fetching campaign '%s': %w", campaignID, err)
	}

	runs, err := repos.ValidationRuns.GetByCampaignID(ctx, campaignID)
	if err != nil {
		return fmt.Errorf("failed fetching runs for campaign: %w", err)
	}

	fmt.Println()
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf(" 🛡️  CAMPAIGN EXECUTION STATUS: %s\n", c.Name)
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf("  • ID:          %s\n", c.ID)
	fmt.Printf("  • Profile:     %s\n", c.MitreProfile)
	fmt.Printf("  • Status:      [%s]\n", c.Status)
	fmt.Printf("  • Total Runs:  %d\n", len(runs))

	if len(runs) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "\nRUN ID\tPLUGIN ID\tSTATE\tDURATION\tCLEANUP")
		for _, r := range runs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d ms\t%t\n",
				r.ID, r.PluginID, r.CurrentState, r.DurationMs, r.CleanupVerified)
		}
		_ = w.Flush()
	}
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Println()
	return nil
}

func handleCampaignMatrix(ctx context.Context) error {
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	runs, err := repos.ValidationRuns.GetByCampaignID(ctx, campaignID)
	if err != nil {
		return fmt.Errorf("failed fetching runs for campaign: %w", err)
	}

	pluginReg := pluginengine.NewPluginRegistry()
	loader := pluginengine.NewFilesystemLoader("plugins")
	_, _ = loader.Load(pluginReg)

	tacticsMap := make(map[string][]string)
	for _, r := range runs {
		p, exists := pluginReg.Get(r.PluginID)
		if exists {
			tacticsMap[p.Manifest.MitreAttack.Tactic] = append(tacticsMap[p.Manifest.MitreAttack.Tactic], p.Manifest.MitreAttack.TechniqueID)
		}
	}

	fmt.Println()
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Printf(" 🎯 MITRE ATT&CK VALIDATION COVERAGE MATRIX (Campaign %s)\n", campaignID)
	fmt.Println("──────────────────────────────────────────────────────────────")
	if len(tacticsMap) == 0 {
		fmt.Println("  (No MITRE ATT&CK executions recorded for this campaign)")
	} else {
		for tactic, techs := range tacticsMap {
			fmt.Printf("  📁 %-25s : %s\n", tactic, strings.Join(techs, ", "))
		}
	}
	fmt.Println("──────────────────────────────────────────────────────────────")
	fmt.Println()
	return nil
}
