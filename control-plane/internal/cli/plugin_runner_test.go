package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvePluginsAndSDKPaths(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	root := t.TempDir()
	pluginsDir := filepath.Join(root, "plugins")
	sdkDir := filepath.Join(pluginsDir, "sdk", "python")
	nested := filepath.Join(root, "control-plane", "cmd")
	if err := os.MkdirAll(sdkDir, 0755); err != nil {
		t.Fatalf("mkdir sdk failed: %v", err)
	}
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatalf("mkdir nested failed: %v", err)
	}

	// Direct match
	if got := resolvePluginsRoot(pluginsDir); got != pluginsDir {
		t.Errorf("expected direct path %q, got %q", pluginsDir, got)
	}
	if got := resolveSDKPath(sdkDir); got != sdkDir {
		t.Errorf("expected direct SDK path %q, got %q", sdkDir, got)
	}

	// Walk-up match from nested workspace directory
	if err := os.Chdir(nested); err != nil {
		t.Fatalf("os.Chdir failed: %v", err)
	}
	if got := resolvePluginsRoot("plugins"); got != pluginsDir {
		t.Errorf("expected walked-up plugins dir %q, got %q", pluginsDir, got)
	}
	if got := resolveSDKPath(filepath.Join("plugins", "sdk", "python")); got != sdkDir {
		t.Errorf("expected walked-up sdk dir %q, got %q", sdkDir, got)
	}

	// Missing fallback returns original input when no plugins dir exists upward
	isolated := t.TempDir()
	if err := os.Chdir(isolated); err != nil {
		t.Fatalf("os.Chdir isolated failed: %v", err)
	}
	if got := resolvePluginsRoot("nonexistent_dir_xyz"); got != "nonexistent_dir_xyz" {
		t.Errorf("expected fallback 'nonexistent_dir_xyz', got %q", got)
	}
	if got := resolveSDKPath("nonexistent_sdk_xyz"); got != "nonexistent_sdk_xyz" {
		t.Errorf("expected fallback 'nonexistent_sdk_xyz', got %q", got)
	}
}

func TestFindPlugin_ResolutionAndFailClosed(t *testing.T) {
	pluginsRoot := t.TempDir()

	// Create C probe plugin fixture
	cDir := filepath.Join(pluginsRoot, "discovery", "t1082_system_info")
	if err := os.MkdirAll(cDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	cYaml := `metadata:
  id: plugin-mitre-t1082-sysinfo
  name: System Info Canary
  description: Validates OS telemetry
mitre_attack:
  tactic: TA0007
  technique_id: T1082
`
	if err := os.WriteFile(filepath.Join(cDir, "plugin.yaml"), []byte(cYaml), 0644); err != nil {
		t.Fatalf("write plugin.yaml failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cDir, "probe.c"), []byte("int probe_main(void){return 0;}\n"), 0644); err != nil {
		t.Fatalf("write probe.c failed: %v", err)
	}

	// Create Python plugin fixture
	pyDir := filepath.Join(pluginsRoot, "execution", "custom_py_probe")
	if err := os.MkdirAll(pyDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	pyYaml := `metadata:
  id: plugin-custom-py
  name: Custom Python Probe
mitre_attack:
  tactic: TA0002
  technique_id: T1059
`
	if err := os.WriteFile(filepath.Join(pyDir, "plugin.yaml"), []byte(pyYaml), 0644); err != nil {
		t.Fatalf("write py yaml failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pyDir, "plugin.py"), []byte("# test plugin\n"), 0644); err != nil {
		t.Fatalf("write plugin.py failed: %v", err)
	}

	// Empty identifier must fail closed
	if _, _, _, err := FindPlugin(pluginsRoot, "   "); err == nil {
		t.Fatalf("expected error on empty plugin identifier")
	}

	// Unknown identifier must fail closed
	if _, _, _, err := FindPlugin(pluginsRoot, "t9999_does_not_exist"); err == nil {
		t.Fatalf("expected error for unknown plugin identifier")
	}

	// Lookup by technique ID (case-insensitive)
	codePath, yamlPath, manifest, err := FindPlugin(pluginsRoot, "t1082")
	if err != nil {
		t.Fatalf("FindPlugin(t1082) failed: %v", err)
	}
	if filepath.Base(codePath) != "probe.c" || filepath.Base(yamlPath) != "plugin.yaml" {
		t.Errorf("unexpected resolved paths: code=%q yaml=%q", codePath, yamlPath)
	}
	if manifest.Metadata.ID != "plugin-mitre-t1082-sysinfo" || manifest.MitreAttack.TechniqueID != "T1082" {
		t.Errorf("unexpected manifest parsed: %+v", manifest)
	}

	// Lookup Python probe by metadata.id
	pyCode, _, pyManifest, err := FindPlugin(pluginsRoot, "plugin-custom-py")
	if err != nil {
		t.Fatalf("FindPlugin(plugin-custom-py) failed: %v", err)
	}
	if filepath.Base(pyCode) != "plugin.py" || pyManifest.MitreAttack.TechniqueID != "T1059" {
		t.Errorf("unexpected Python plugin lookup result: code=%q manifest=%+v", pyCode, pyManifest)
	}
}

func TestRunPlugin_NativeCExecutionAndErrorHandling(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	workspace := t.TempDir()
	binDir := filepath.Join(workspace, "bin")
	probeDir := filepath.Join(workspace, "plugins", "discovery", "t1082_sysinfo")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatalf("mkdir bin failed: %v", err)
	}
	if err := os.MkdirAll(probeDir, 0755); err != nil {
		t.Fatalf("mkdir probe failed: %v", err)
	}

	manifestYAML := `metadata:
  id: plugin-mitre-t1082-sysinfo
  name: System Info Canary
mitre_attack:
  tactic: TA0007
  technique_id: T1082
`
	if err := os.WriteFile(filepath.Join(probeDir, "plugin.yaml"), []byte(manifestYAML), 0644); err != nil {
		t.Fatalf("write manifest failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(probeDir, "probe.c"), []byte("int probe_main(void){return 0;}\n"), 0644); err != nil {
		t.Fatalf("write probe.c failed: %v", err)
	}

	// Mock bin/rico-runner that echoes received CLI args cleanly in JSON telemetry
	mockRunner := `#!/bin/sh
args_clean=$(printf '%s' "$*" | tr '"' "'")
printf '{"plugin_id":"plugin-mitre-t1082-sysinfo","status":"SUCCESS","duration_ms":1.5,"cleanup_success":true,"system_residue_detected":false,"message":"ok","evidence":[{"artifact_type":"stdout","identifier":"sys","sha256":"abcd","data":{"args":"%s"}}]}\n' "$args_clean"
`
	runnerPath := filepath.Join(binDir, "rico-runner")
	if err := os.WriteFile(runnerPath, []byte(mockRunner), 0755); err != nil {
		t.Fatalf("write mock runner failed: %v", err)
	}

	if err := os.Chdir(workspace); err != nil {
		t.Fatalf("os.Chdir failed: %v", err)
	}

	res, err := RunPlugin(PluginRunnerConfig{
		PluginID:   "plugin-mitre-t1082-sysinfo",
		ParamsJSON: `{"target_host":"127.0.0.1"}`,
	})
	if err != nil {
		t.Fatalf("RunPlugin failed: %v", err)
	}
	if res.Status != "SUCCESS" || !res.CleanupSuccess || res.SystemResidueDetected {
		t.Errorf("unexpected ValidationResult fields: %+v", res)
	}
	if res.TechniqueID != "T1082" || res.PluginName != "System Info Canary" {
		t.Errorf("manifest metadata not propagated: tech=%q name=%q", res.TechniqueID, res.PluginName)
	}
	if len(res.Evidence) != 1 || !strings.Contains(fmt.Sprint(res.Evidence[0].Data["args"]), "--probe plugin-mitre-t1082-sysinfo") {
		t.Errorf("expected --probe arg propagation in evidence, got %+v", res.Evidence)
	}

	// Failing runner returning non-JSON stderr must propagate error cleanly.
	failRunner := "#!/bin/sh\necho 'fatal failure' >&2\nexit 1\n"
	if err := os.WriteFile(runnerPath, []byte(failRunner), 0755); err != nil {
		t.Fatalf("rewrite runner failed: %v", err)
	}
	if _, err := RunPlugin(PluginRunnerConfig{PluginID: "plugin-mitre-t1082-sysinfo"}); err == nil {
		t.Fatalf("expected error when runner exits non-zero without JSON output")
	}
}
