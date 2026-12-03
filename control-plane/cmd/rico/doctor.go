package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/mcp"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/spf13/cobra"
)

const (
	doctorStatusOK   = "OK"
	doctorStatusInfo = "INFO"
	doctorStatusWarn = "WARN"
	doctorStatusFail = "FAIL"
)

// DoctorCheck represents a single read-only environment readiness check.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

// DoctorReport aggregates all readiness checks for human or JSON output.
type DoctorReport struct {
	Version     string        `json:"version"`
	Platform    string        `json:"platform"`
	ProjectRoot string        `json:"project_root"`
	Checks      []DoctorCheck `json:"checks"`
	Summary     DoctorSummary `json:"summary"`
	ReadyModes  []string      `json:"ready_modes"`
	MCPConfig   string        `json:"mcp_config_snippet,omitempty"`
}

// DoctorSummary counts outcomes across all checks.
type DoctorSummary struct {
	OK       int `json:"ok"`
	Info     int `json:"info"`
	Warnings int `json:"warnings"`
	Failed   int `json:"failed"`
}

var (
	doctorSkipDB    bool
	doctorMCPConfig bool
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Run read-only environment diagnostics and readiness checks",
	Long: `Inspect your local Ric0 installation and report readiness across operating modes
(Direct CLI, AI Agent / MCP, Standalone Control Plane, and Master/Slave Cluster).

This command is strictly read-only and zero-residue: it does not modify files, start
background processes, or mutate database state.`,
	Example: `  # Run full environment diagnostics
  rico doctor

  # Skip live PostgreSQL Port 5099 ping (e.g. offline or --dev mode)
  rico doctor --skip-db

  # Print diagnostics plus a ready-to-copy .mcp.json client snippet
  rico doctor --mcp-config

  # Output machine-readable JSON for CI or automation
  rico doctor --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runDoctor(cmd.Context(), cmd.OutOrStdout(), doctorSkipDB, doctorMCPConfig)
	},
}

func init() {
	doctorCmd.Flags().BoolVar(&doctorSkipDB, "skip-db", false, "Skip live PostgreSQL Port 5099 connectivity ping")
	doctorCmd.Flags().BoolVar(&doctorMCPConfig, "mcp-config", false, "Print a ready-to-copy MCP client JSON snippet")

	rootCmd.AddCommand(doctorCmd)
}

func runDoctor(ctx context.Context, out io.Writer, skipDB, showMCPConfig bool) error {
	root := findProjectRoot()
	report := collectDoctorReport(ctx, root, skipDB, showMCPConfig)

	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		renderDoctorText(out, report)
	}

	if report.Summary.Failed > 0 {
		return fmt.Errorf("doctor found %d policy/configuration failure(s)", report.Summary.Failed)
	}
	return nil
}

func collectDoctorReport(ctx context.Context, root string, skipDB, showMCPConfig bool) DoctorReport {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}

	report := DoctorReport{
		Version:     Version,
		Platform:    fmt.Sprintf("%s/%s (%s)", runtime.GOOS, runtime.GOARCH, runtime.Version()),
		ProjectRoot: absRoot,
	}

	// 1. Runtime & Project Root
	report.Checks = append(report.Checks, DoctorCheck{
		Name:   "runtime_version",
		Status: doctorStatusOK,
		Detail: fmt.Sprintf("Ric0 %s on %s (root: %s)", Version, report.Platform, absRoot),
	})

	// 2. Core Binaries
	binCheck, binPaths := checkDoctorBinaries(absRoot)
	report.Checks = append(report.Checks, binCheck)

	// 3. Plugin Catalog
	pluginCheck := checkDoctorPlugins(absRoot)
	report.Checks = append(report.Checks, pluginCheck)

	// 4. Playbook Library
	playbookCheck := checkDoctorPlaybooks(absRoot)
	report.Checks = append(report.Checks, playbookCheck)

	// 5. Native Go MCP Capabilities
	toolsCount := len(mcp.BuiltinTools())
	resourcesCount := len(mcp.BuiltinResources())
	promptsCount := len(mcp.BuiltinPrompts())
	report.Checks = append(report.Checks, DoctorCheck{
		Name:   "mcp_capabilities",
		Status: doctorStatusOK,
		Detail: fmt.Sprintf("%d tools, %d resources, %d prompts ready (stdio & HTTP/SSE)", toolsCount, resourcesCount, promptsCount),
		Hint:   "Run 'rico mcp info' to inspect tools or 'rico mcp serve' to start",
	})

	// 6. PostgreSQL Port 5099 Policy & Connectivity
	dbCheck := checkDoctorDatabase(ctx, skipDB)
	report.Checks = append(report.Checks, dbCheck)

	// 7. Cluster mTLS PKI
	pkiCheck := checkDoctorClusterPKI(absRoot)
	report.Checks = append(report.Checks, pkiCheck)

	// 8. Persistent Ed25519 Scope Signing Key
	keyCheck := checkDoctorScopeKey(absRoot)
	report.Checks = append(report.Checks, keyCheck)

	// Compute summary counts
	for _, c := range report.Checks {
		switch c.Status {
		case doctorStatusOK:
			report.Summary.OK++
		case doctorStatusInfo:
			report.Summary.Info++
		case doctorStatusWarn:
			report.Summary.Warnings++
		case doctorStatusFail:
			report.Summary.Failed++
		}
	}

	// Compute ready operating modes
	if pluginCheck.Status == doctorStatusOK {
		report.ReadyModes = append(report.ReadyModes, "direct_cli")
	}
	report.ReadyModes = append(report.ReadyModes, "mcp", "standalone_dev")
	if dbCheck.Status == doctorStatusOK {
		report.ReadyModes = append(report.ReadyModes, "standalone_postgres_5099")
	}
	if pkiCheck.Status == doctorStatusOK {
		report.ReadyModes = append(report.ReadyModes, "master_slave_cluster")
	}

	if showMCPConfig {
		mcpBin := binPaths["rico-mcp"]
		if mcpBin == "" {
			mcpBin = filepath.Join(absRoot, "bin", "rico-mcp")
		}
		report.MCPConfig = buildMCPConfigSnippet(mcpBin)
	}

	return report
}

func checkDoctorBinaries(root string) (DoctorCheck, map[string]string) {
	targets := []string{"rico", "rico-server", "rico-runner", "rico-mcp"}
	found := make(map[string]string, len(targets))
	var missing []string

	for _, name := range targets {
		if path := resolveDoctorBinary(root, name); path != "" {
			found[name] = path
		} else {
			missing = append(missing, name)
		}
	}

	if len(missing) == 0 {
		return DoctorCheck{
			Name:   "binaries",
			Status: doctorStatusOK,
			Detail: fmt.Sprintf("All 4 binaries available (%s)", strings.Join(targets, ", ")),
		}, found
	}

	return DoctorCheck{
		Name:   "binaries",
		Status: doctorStatusWarn,
		Detail: fmt.Sprintf("Found %d/%d binaries; missing: %s", len(found), len(targets), strings.Join(missing, ", ")),
		Hint:   "Run 'make all' from the repository root to build all Go and C11 binaries",
	}, found
}

func resolveDoctorBinary(root, name string) string {
	candidates := []string{
		filepath.Join(root, "bin", name),
	}
	if name == "rico-runner" {
		candidates = append(candidates, filepath.Join(root, "runner", "bin", "rico-runner"))
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path
	}
	return ""
}

func checkDoctorPlugins(root string) DoctorCheck {
	pluginsDir := filepath.Join(root, "plugins")
	info, err := os.Stat(pluginsDir)
	if err != nil || !info.IsDir() {
		return DoctorCheck{
			Name:   "plugin_catalog",
			Status: doctorStatusWarn,
			Detail: fmt.Sprintf("Plugin catalog directory not found at %s", pluginsDir),
			Hint:   "Set RICO_ROOT to your Ric0 repository path or run from the repo root",
		}
	}

	count := 0
	_ = filepath.WalkDir(pluginsDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !d.IsDir() && d.Name() == "plugin.yaml" {
			count++
		}
		return nil
	})

	if count == 0 {
		return DoctorCheck{
			Name:   "plugin_catalog",
			Status: doctorStatusWarn,
			Detail: fmt.Sprintf("0 plugin.yaml manifests found under %s", pluginsDir),
			Hint:   "Verify your repository checkout includes the plugins/ directory",
		}
	}

	return DoctorCheck{
		Name:   "plugin_catalog",
		Status: doctorStatusOK,
		Detail: fmt.Sprintf("%d plugin.yaml manifests discovered under plugins/", count),
	}
}

func checkDoctorPlaybooks(root string) DoctorCheck {
	playbooksDir := filepath.Join(root, "playbooks")
	info, err := os.Stat(playbooksDir)
	if err != nil || !info.IsDir() {
		return DoctorCheck{
			Name:   "playbook_library",
			Status: doctorStatusWarn,
			Detail: fmt.Sprintf("Playbooks directory not found at %s", playbooksDir),
			Hint:   "Set RICO_ROOT to your Ric0 repository path or run from the repo root",
		}
	}

	count := 0
	_ = filepath.WalkDir(playbooksDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".yaml") {
			count++
		}
		return nil
	})

	if count == 0 {
		return DoctorCheck{
			Name:   "playbook_library",
			Status: doctorStatusWarn,
			Detail: fmt.Sprintf("0 YAML playbooks found under %s", playbooksDir),
		}
	}

	return DoctorCheck{
		Name:   "playbook_library",
		Status: doctorStatusOK,
		Detail: fmt.Sprintf("%d DAG validation playbooks discovered under playbooks/", count),
	}
}

func checkDoctorDatabase(ctx context.Context, skipDB bool) DoctorCheck {
	// Strictly validate any explicit port env override against GEMINI.md Port 5099 policy.
	for _, envName := range []string{"RICO_DB_PORT", "DB_PORT", "POSTGRES_PORT"} {
		if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
			port, err := strconv.Atoi(raw)
			if err != nil || port != store.DefaultDBPort {
				return DoctorCheck{
					Name:   "postgres_5099",
					Status: doctorStatusFail,
					Detail: fmt.Sprintf("GEMINI.md policy violation: %s=%q (PostgreSQL must strictly use Port %d, never 5432)", envName, raw, store.DefaultDBPort),
					Hint:   fmt.Sprintf("Unset %s or set it to %d", envName, store.DefaultDBPort),
				}
			}
		}
	}

	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "port") || strings.Contains(err.Error(), "5099") || strings.Contains(err.Error(), "5432") {
			return DoctorCheck{
				Name:   "postgres_5099",
				Status: doctorStatusFail,
				Detail: fmt.Sprintf("Database configuration rejected: %v", err),
				Hint:   "PostgreSQL must use mandatory Port 5099 per GEMINI.md",
			}
		}
		cfg = store.DefaultConfig()
		cfg.SSLMode = "disable"
	}

	if cfg.Port != store.DefaultDBPort {
		return DoctorCheck{
			Name:   "postgres_5099",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("GEMINI.md policy violation: configured port is %d, must be %d", cfg.Port, store.DefaultDBPort),
			Hint:   "Change PostgreSQL port configuration to 5099",
		}
	}

	if skipDB {
		return DoctorCheck{
			Name:   "postgres_5099",
			Status: doctorStatusInfo,
			Detail: fmt.Sprintf("Policy verified (Port %d); live connectivity check skipped (--skip-db)", cfg.Port),
		}
	}

	pingCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	pool, err := store.NewPostgresPool(pingCtx, cfg)
	if err != nil {
		return DoctorCheck{
			Name:   "postgres_5099",
			Status: doctorStatusWarn,
			Detail: fmt.Sprintf("PostgreSQL on %s:%d is not reachable (optional for --dev / local CLI / MCP)", cfg.Host, cfg.Port),
			Hint:   "Run 'rico db up && rico db migrate' for persistent storage, or 'rico server start --dev' for zero-DB mode",
		}
	}
	defer pool.Close()

	if err := pool.Ping(pingCtx); err != nil {
		return DoctorCheck{
			Name:   "postgres_5099",
			Status: doctorStatusWarn,
			Detail: fmt.Sprintf("PostgreSQL on %s:%d is not reachable (optional for --dev / local CLI / MCP)", cfg.Host, cfg.Port),
			Hint:   "Run 'rico db up && rico db migrate' to start PostgreSQL 5099, or 'rico server start --dev' for zero-DB mode",
		}
	}

	return DoctorCheck{
		Name:   "postgres_5099",
		Status: doctorStatusOK,
		Detail: fmt.Sprintf("Connected to PostgreSQL on mandatory Port %d (%s)", cfg.Port, cfg.Host),
	}
}

func checkDoctorClusterPKI(root string) DoctorCheck {
	caPath := strings.TrimSpace(os.Getenv("RICO_MTLS_CA"))
	if caPath == "" {
		caPath = filepath.Join(root, ".rric00", "pki", "ca.crt")
	}

	if info, err := os.Stat(caPath); err == nil && !info.IsDir() {
		return DoctorCheck{
			Name:   "cluster_pki",
			Status: doctorStatusOK,
			Detail: fmt.Sprintf("Cluster mTLS CA certificate found (%s)", caPath),
		}
	}

	return DoctorCheck{
		Name:   "cluster_pki",
		Status: doctorStatusInfo,
		Detail: "Cluster mTLS PKI not initialized (only required for Master/Slave clusters)",
		Hint:   "Run 'rico cluster pki init --out .rric00/pki' or 'rico cluster onboard' when setting up Master/Slave",
	}
}

func checkDoctorScopeKey(root string) DoctorCheck {
	keyPath := strings.TrimSpace(os.Getenv("RICO_SCOPE_KEY_FILE"))
	if keyPath == "" {
		keyPath = filepath.Join(root, scope.DefaultScopeKeyFile)
	}

	if info, err := os.Stat(keyPath); err == nil && !info.IsDir() {
		return DoctorCheck{
			Name:   "scope_signing_key",
			Status: doctorStatusOK,
			Detail: fmt.Sprintf("Persistent Ed25519 scope signing key found (%s)", keyPath),
		}
	}

	return DoctorCheck{
		Name:   "scope_signing_key",
		Status: doctorStatusInfo,
		Detail: "Persistent Ed25519 scope signing key not provisioned yet",
		Hint:   "Provisioned automatically on 'rico cluster onboard' or 'rico server start'",
	}
}

func buildMCPConfigSnippet(mcpBinaryPath string) string {
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"rico": map[string]any{
				"command": mcpBinaryPath,
				"args":    []string{},
			},
		},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return string(b)
}

func renderDoctorText(out io.Writer, r DoctorReport) {
	fmt.Fprintln(out)
	fmt.Fprintln(out, "───────────────────────────────────────────────────────────────────")
	fmt.Fprintf(out, " 🩺  RIC0 ENVIRONMENT DOCTOR (v%s)\n", r.Version)
	fmt.Fprintln(out, "───────────────────────────────────────────────────────────────────")
	for _, c := range r.Checks {
		fmt.Fprintf(out, "  [%-4s] %-18s %s\n", c.Status, c.Name, c.Detail)
		if c.Hint != "" && c.Status != doctorStatusOK {
			fmt.Fprintf(out, "         └─ Hint: %s\n", c.Hint)
		}
	}
	fmt.Fprintln(out, "───────────────────────────────────────────────────────────────────")
	fmt.Fprintf(out, "  Summary: %d OK, %d Info, %d Warning(s), %d Failure(s)\n",
		r.Summary.OK, r.Summary.Info, r.Summary.Warnings, r.Summary.Failed)
	fmt.Fprintf(out, "  Ready modes: %s\n", strings.Join(r.ReadyModes, ", "))
	fmt.Fprintln(out, "───────────────────────────────────────────────────────────────────")

	if r.MCPConfig != "" {
		fmt.Fprintln(out)
		fmt.Fprintln(out, "MCP Client Config (.mcp.json / claude_desktop_config.json):")
		fmt.Fprintln(out, r.MCPConfig)
	}
}
