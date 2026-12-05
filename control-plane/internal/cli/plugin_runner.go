package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// PluginManifestStub holds the minimal manifest fields for discovery and identification.
type PluginManifestStub struct {
	Metadata struct {
		ID          string `yaml:"id"`
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	} `yaml:"metadata"`
	MitreAttack struct {
		Tactic      string `yaml:"tactic"`
		TechniqueID string `yaml:"technique_id"`
	} `yaml:"mitre_attack"`
}

// EvidenceArtifact represents an individual captured proof item.
type EvidenceArtifact struct {
	ArtifactType string         `json:"artifact_type"`
	Identifier   string         `json:"identifier"`
	SHA256       string         `json:"sha256"`
	Data         map[string]any `json:"data"`
}

// TelemetryReport captures resource utilization.
type TelemetryReport struct {
	DurationSeconds          float64 `json:"duration_seconds"`
	CPUPercent               float64 `json:"cpu_percent"`
	RSSCurrentBytes          int64   `json:"rss_current_bytes"`
	RSSDeltaBytes            int64   `json:"rss_delta_bytes"`
	TotalContextSwitches     int64   `json:"total_context_switches"`
}

// ValidationResult represents the output from the Python SDK shim.
type ValidationResult struct {
	PluginID               string             `json:"plugin_id"`
	Status                 string             `json:"status"`
	StartTime              float64            `json:"start_time"`
	EndTime                float64            `json:"end_time"`
	DurationMS             float64            `json:"duration_ms"`
	Evidence               []EvidenceArtifact `json:"evidence"`
	CleanupSuccess         bool               `json:"cleanup_success"`
	SystemResidueDetected  bool               `json:"system_residue_detected"`
	Message                string             `json:"message"`
	Telemetry              *TelemetryReport   `json:"telemetry"`
	RawJSON                string             `json:"-"`
	TechniqueID            string             `json:"-"`
	PluginName             string             `json:"-"`
}

// PluginRunnerConfig holds configuration to execute an individual validation plugin.
type PluginRunnerConfig struct {
	PluginID       string
	PluginsRoot    string
	SDKPath        string
	ParamsJSON     string
	TimeoutSeconds int
}

func resolvePluginsRoot(dir string) string {
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir
	}
	current, err := os.Getwd()
	if err != nil {
		return dir
	}
	for i := 0; i < 5; i++ {
		candidate := filepath.Join(current, dir)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		candidateDirect := filepath.Join(current, "plugins")
		if info, err := os.Stat(candidateDirect); err == nil && info.IsDir() {
			return candidateDirect
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return dir
}

func resolveSDKPath(sdkPath string) string {
	if info, err := os.Stat(sdkPath); err == nil && info.IsDir() {
		return sdkPath
	}
	current, err := os.Getwd()
	if err != nil {
		return sdkPath
	}
	for i := 0; i < 5; i++ {
		candidate := filepath.Join(current, sdkPath)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		candidateDirect := filepath.Join(current, "plugins", "sdk", "python")
		if info, err := os.Stat(candidateDirect); err == nil && info.IsDir() {
			return candidateDirect
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return sdkPath
}

// FindPlugin locates the plugin directory and files by matching ID, directory name, or MITRE technique.
func FindPlugin(pluginsRoot string, target string) (codePath string, yamlPath string, manifest *PluginManifestStub, err error) {
	cleanTarget := strings.ToLower(strings.TrimSpace(target))
	if cleanTarget == "" {
		return "", "", nil, fmt.Errorf("target plugin identifier cannot be empty")
	}

	pluginsRoot = resolvePluginsRoot(pluginsRoot)

	var foundCode, foundYaml string
	var foundManifest *PluginManifestStub

	err = filepath.Walk(pluginsRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || !info.IsDir() {
			return nil
		}

		candidateYaml := filepath.Join(path, "plugin.yaml")
		candidateProbeC := filepath.Join(path, "probe.c")
		candidatePluginC := filepath.Join(path, "plugin.c")
		candidatePy := filepath.Join(path, "plugin.py")

		var resolvedCode string
		if _, errP := os.Stat(candidatePy); errP == nil {
			resolvedCode = candidatePy
		} else if _, errC := os.Stat(candidateProbeC); errC == nil {
			resolvedCode = candidateProbeC
		} else if _, errC2 := os.Stat(candidatePluginC); errC2 == nil {
			resolvedCode = candidatePluginC
		}

		if _, errY := os.Stat(candidateYaml); errY == nil && resolvedCode != "" {
			data, errR := os.ReadFile(candidateYaml)
			if errR == nil {
				var m PluginManifestStub
				if errU := yaml.Unmarshal(data, &m); errU == nil {
					id := strings.ToLower(m.Metadata.ID)
					tech := strings.ToLower(m.MitreAttack.TechniqueID)
					dirName := strings.ToLower(filepath.Base(path))

					if id == cleanTarget || tech == cleanTarget || dirName == cleanTarget ||
						strings.Contains(dirName, cleanTarget) || strings.Contains(id, cleanTarget) {
						foundCode = resolvedCode
						foundYaml = candidateYaml
						foundManifest = &m
						return filepath.SkipAll
					}
				}
			}
		}
		return nil
	})

	if err != nil {
		return "", "", nil, err
	}

	if foundCode == "" {
		return "", "", nil, fmt.Errorf("plugin '%s' not found under '%s'", target, pluginsRoot)
	}

	return foundCode, foundYaml, foundManifest, nil
}

// RunPlugin executes the resolved plugin using native C ephemeral runner or Python SDK shim.
func RunPlugin(cfg PluginRunnerConfig) (*ValidationResult, error) {
	if cfg.PluginsRoot == "" {
		cfg.PluginsRoot = "plugins"
	}
	if cfg.SDKPath == "" {
		cfg.SDKPath = "plugins/sdk/python"
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 30
	}
	if cfg.ParamsJSON == "" {
		cfg.ParamsJSON = "{}"
	}

	codePath, _, manifest, err := FindPlugin(cfg.PluginsRoot, cfg.PluginID)
	if err != nil {
		return nil, err
	}

	// 1. If pure C probe, execute directly via bounded in-memory C runner
	if strings.HasSuffix(codePath, ".c") {
		runnerBin := ""
		for _, candidate := range []string{"bin/rico-runner", "../bin/rico-runner", "../../bin/rico-runner"} {
			if _, err := os.Stat(candidate); err == nil {
				runnerBin = candidate
				break
			}
		}
		if runnerBin == "" {
			if lookedUp, err := exec.LookPath("rico-runner"); err == nil {
				runnerBin = lookedUp
			} else {
				runnerBin = "bin/rico-runner"
			}
		}

		args := []string{"--probe", manifest.Metadata.ID}
		if cfg.ParamsJSON != "" && cfg.ParamsJSON != "{}" {
			args = append(args, "--params", cfg.ParamsJSON)
		}

		cmd := exec.Command(runnerBin, args...)
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf

		execErr := cmd.Run()
		output := stdoutBuf.String()

		var result ValidationResult
		if err := json.Unmarshal([]byte(output), &result); err != nil {
			if execErr != nil {
				return nil, fmt.Errorf("C runner probe execution failed (stderr: %s): %w", stderrBuf.String(), execErr)
			}
			return nil, fmt.Errorf("failed to parse validation result JSON: %w (output: %s)", err, output)
		}

		result.RawJSON = output
		result.TechniqueID = manifest.MitreAttack.TechniqueID
		result.PluginName = manifest.Metadata.Name

		return &result, nil
	}

	// 2. Otherwise execute via Python SDK runner shim
	cfg.SDKPath = resolveSDKPath(cfg.SDKPath)

	absSDK, err := filepath.Abs(cfg.SDKPath)
	if err != nil {
		absSDK = cfg.SDKPath
	}

	cmd := exec.Command("python3", "-m", "rico_validation_sdk.cli",
		"--plugin-path", codePath,
		"--plugin-id", manifest.Metadata.ID,
		"--params-json", cfg.ParamsJSON,
		"--timeout", fmt.Sprintf("%d", cfg.TimeoutSeconds),
	)

	// Inject PYTHONPATH
	existingPythonPath := os.Getenv("PYTHONPATH")
	if existingPythonPath != "" {
		cmd.Env = append(os.Environ(), fmt.Sprintf("PYTHONPATH=%s:%s", absSDK, existingPythonPath))
	} else {
		cmd.Env = append(os.Environ(), fmt.Sprintf("PYTHONPATH=%s", absSDK))
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	execErr := cmd.Run()
	output := stdoutBuf.String()

	var result ValidationResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		if execErr != nil {
			return nil, fmt.Errorf("plugin execution failed (stderr: %s): %w", stderrBuf.String(), execErr)
		}
		return nil, fmt.Errorf("failed to parse validation result JSON: %w (output: %s)", err, output)
	}

	result.RawJSON = output
	result.TechniqueID = manifest.MitreAttack.TechniqueID
	result.PluginName = manifest.Metadata.Name

	return &result, nil
}
