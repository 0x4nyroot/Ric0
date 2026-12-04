package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/scope"
)

func TestDoctorCommand_SkipDBAndMCPConfig(t *testing.T) {
	resetFlags(rootCmd)
	t.Setenv("RICO_DB_PORT", "")
	t.Setenv("DB_PORT", "")
	t.Setenv("POSTGRES_PORT", "")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"doctor", "--skip-db", "--mcp-config"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("unexpected error executing doctor --skip-db --mcp-config: %v", err)
	}

	out := buf.String()
	for _, want := range []string{
		"RIC0 ENVIRONMENT DOCTOR",
		"runtime_version",
		"mcp_capabilities",
		"postgres_5099",
		`"mcpServers"`,
		`"rico"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestDoctorCommand_JSONOutput(t *testing.T) {
	resetFlags(rootCmd)
	t.Setenv("RICO_DB_PORT", "")
	t.Setenv("DB_PORT", "")
	t.Setenv("POSTGRES_PORT", "")

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"doctor", "--skip-db", "--json"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("unexpected error executing doctor --json: %v", err)
	}

	var report DoctorReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("failed to parse doctor JSON output: %v\nraw:\n%s", err, buf.String())
	}

	if report.Version != Version {
		t.Errorf("report version = %q, want %q", report.Version, Version)
	}
	if len(report.Checks) < 8 {
		t.Errorf("expected at least 8 checks, got %d", len(report.Checks))
	}
	if report.Summary.Failed != 0 {
		t.Errorf("expected 0 failures with --skip-db, got %d", report.Summary.Failed)
	}
}

func TestDoctorDatabase_RejectsPort5432PolicyViolation(t *testing.T) {
	t.Setenv("RICO_DB_PORT", "5432")

	check := checkDoctorDatabase(context.Background(), true)
	if check.Status != doctorStatusFail {
		t.Fatalf("expected FAIL for Port 5432 policy violation, got %q (%s)", check.Status, check.Detail)
	}
	if !strings.Contains(check.Detail, "5099") {
		t.Errorf("expected detail to reference mandatory Port 5099, got %q", check.Detail)
	}

	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"doctor", "--skip-db"})

	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected doctor command to return non-nil error when Port 5432 policy violation is present")
	}
}

func TestCollectDoctorReport_FullMockWorkspace(t *testing.T) {
	t.Setenv("RICO_DB_PORT", "")
	t.Setenv("DB_PORT", "")
	t.Setenv("POSTGRES_PORT", "")
	t.Setenv("RICO_MTLS_CA", "")
	t.Setenv("RICO_SCOPE_KEY_FILE", "")

	tmp := t.TempDir()
	mustWrite := func(rel string) {
		t.Helper()
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte("ok\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	mustWrite("bin/rico")
	mustWrite("bin/rico-server")
	mustWrite("bin/rico-runner")
	mustWrite("bin/rico-mcp")
	mustWrite("plugins/discovery/t1082_mock/plugin.yaml")
	mustWrite("playbooks/001_mock.yaml")
	mustWrite(".rric00/pki/ca.crt")
	mustWrite(scope.DefaultScopeKeyFile)

	report := collectDoctorReport(context.Background(), tmp, true, true)
	if report.Summary.Failed != 0 || report.Summary.Warnings != 0 || report.Summary.OK != 7 {
		t.Fatalf("expected 7 OK, 0 failures, 0 warnings on complete mock workspace, got summary=%+v checks=%+v",
			report.Summary, report.Checks)
	}

	modes := strings.Join(report.ReadyModes, ",")
	for _, wantMode := range []string{"direct_cli", "mcp", "standalone_dev", "master_slave_cluster"} {
		if !strings.Contains(modes, wantMode) {
			t.Errorf("expected ReadyModes to include %q, got %v", wantMode, report.ReadyModes)
		}
	}
	if !strings.Contains(report.MCPConfig, filepath.Join(tmp, "bin", "rico-mcp")) {
		t.Errorf("expected MCPConfig snippet to point to temp rico-mcp binary, got:\n%s", report.MCPConfig)
	}
}
