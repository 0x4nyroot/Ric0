package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	templatesSourceDirs []string
	templatesCacheDir   string
)

var templatesCmd = &cobra.Command{
	Use:   "templates",
	Short: "Manage and synchronize Nuclei-compatible YAML HTTP vulnerability templates",
}

var templatesSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Validate and synchronize YAML vulnerability templates into the local cache",
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(templatesSourceDirs) == 0 {
			return fmt.Errorf("at least one --source template directory is required")
		}
		manifest, err := webprobe.ValidateAndSyncTemplates(templatesSourceDirs, templatesCacheDir)
		if err != nil {
			return err
		}
		if jsonOut {
			b, _ := json.MarshalIndent(manifest, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(b))
			return nil
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Synced %d validated templates into %s (skipped: %d)\n",
			manifest.SyncedCount, manifest.CacheDir, len(manifest.Skipped))
		return nil
	},
}

var templatesListCmd = &cobra.Command{
	Use:   "list",
	Short: "List templates currently synced in the local template cache",
	RunE: func(cmd *cobra.Command, args []string) error {
		cacheDir := templatesCacheDir
		if cacheDir == "" {
			home, _ := os.UserHomeDir()
			cacheDir = filepath.Join(home, ".rric00", "templates", "cache")
		}
		raw, err := os.ReadFile(filepath.Join(cacheDir, "manifest.json"))
		if err != nil {
			return fmt.Errorf("read template cache manifest (%s): %w", cacheDir, err)
		}
		if jsonOut {
			fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		}
		var manifest webprobe.TemplateSyncManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Template Cache: %s (%d templates, synced %s)\n",
			manifest.CacheDir, manifest.SyncedCount, manifest.SyncedAt)
		for _, e := range manifest.Entries {
			fmt.Fprintf(cmd.OutOrStdout(), "  %-32s %-8s %s\n", e.ID, e.Severity, e.Name)
		}
		return nil
	},
}

func init() {
	templatesSyncCmd.Flags().StringArrayVar(&templatesSourceDirs, "source", nil, "source directory containing YAML templates (repeatable)")
	templatesSyncCmd.Flags().StringVar(&templatesCacheDir, "cache-dir", "", "local cache directory (default ~/.rric00/templates/cache)")
	templatesListCmd.Flags().StringVar(&templatesCacheDir, "cache-dir", "", "local cache directory (default ~/.rric00/templates/cache)")

	templatesCmd.AddCommand(templatesSyncCmd)
	templatesCmd.AddCommand(templatesListCmd)
	rootCmd.AddCommand(templatesCmd)
}
