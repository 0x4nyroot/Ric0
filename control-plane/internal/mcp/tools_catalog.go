package mcp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/rric00/control-plane/internal/manifest"
)

func catalogCounts(cat map[string]manifest.MitreTechniqueCatalogEntry) (total int, nativeC int) {
	total = len(cat)
	for techID := range cat {
		if manifest.IsNativeCProbe(techID) {
			nativeC++
		}
	}
	return total, nativeC
}

func sortedCatalogKeys(cat map[string]manifest.MitreTechniqueCatalogEntry, nativeFirst bool) []string {
	keys := make([]string, 0, len(cat))
	for k := range cat {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if nativeFirst {
			ni := manifest.IsNativeCProbe(keys[i])
			nj := manifest.IsNativeCProbe(keys[j])
			if ni != nj {
				return ni
			}
		}
		return keys[i] < keys[j]
	})
	return keys
}

func matchesCatalogTactic(entry manifest.MitreTechniqueCatalogEntry, tactic string) bool {
	if tactic == "" {
		return true
	}
	lower := strings.ToLower(tactic)
	norm := strings.ReplaceAll(lower, "_", " ")
	tName := strings.ToLower(entry.TacticName)
	tCode := strings.ToLower(entry.Tactic)
	return strings.Contains(tName, lower) ||
		strings.Contains(tCode, lower) ||
		strings.Contains(tName, norm) ||
		strings.Contains(tCode, norm)
}

func matchesCatalogTechnique(catalogKey string, entry manifest.MitreTechniqueCatalogEntry, techniqueID string) bool {
	if techniqueID == "" {
		return true
	}
	return strings.EqualFold(catalogKey, techniqueID) || strings.EqualFold(entry.TechniqueID, techniqueID)
}

func matchesCatalogFilter(entry manifest.MitreTechniqueCatalogEntry, domainFamily, safetyTier string) bool {
	if domainFamily != "" && !strings.EqualFold(entry.DomainFamily, domainFamily) {
		return false
	}
	if safetyTier != "" {
		st := entry.SafetyTier
		if st == "" {
			st = "safe_readonly"
		}
		if !strings.EqualFold(st, safetyTier) {
			return false
		}
	}
	return true
}

func lookupCatalogEntry(cleanID string) (string, manifest.MitreTechniqueCatalogEntry, bool) {
	cat := manifest.GetUnifiedCatalog()
	if entry, ok := cat[cleanID]; ok {
		return cleanID, entry, true
	}
	orderedKeys := sortedCatalogKeys(cat, true)
	for _, key := range orderedKeys {
		if strings.EqualFold(key, cleanID) {
			return key, cat[key], true
		}
	}
	shortPrefix := "plugin-" + strings.ReplaceAll(strings.ToLower(cleanID), "_", "-") + "-"
	for _, key := range orderedKeys {
		if strings.HasPrefix(strings.ToLower(key), shortPrefix) {
			return key, cat[key], true
		}
	}
	for _, key := range orderedKeys {
		if strings.EqualFold(cat[key].TechniqueID, cleanID) {
			return key, cat[key], true
		}
	}
	for _, key := range orderedKeys {
		if strings.EqualFold(cat[key].Name, cleanID) {
			return key, cat[key], true
		}
	}
	return "", manifest.MitreTechniqueCatalogEntry{}, false
}

func handleRecommendProbes(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetOS, _ := args["target_os"].(string)
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetOS = strings.ToLower(targetOS)

	tactic, _ := args["tactic"].(string)
	techniqueID, _ := args["technique_id"].(string)
	privilege, _ := args["privilege"].(string)
	domainFamily, _ := args["domain_family"].(string)
	safetyTier, _ := args["safety_tier"].(string)

	limit := 10
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
	}

	cat := manifest.GetUnifiedCatalog()
	totalCount, nativeCount := catalogCounts(cat)
	recommendations := make([]map[string]any, 0)

	for _, catalogKey := range sortedCatalogKeys(cat, true) {
		entry := cat[catalogKey]
		if !matchesCatalogTechnique(catalogKey, entry, techniqueID) {
			continue
		}
		if !matchesCatalogTactic(entry, tactic) {
			continue
		}
		if !matchesCatalogFilter(entry, domainFamily, safetyTier) {
			continue
		}
		if privilege != "" && !strings.EqualFold(entry.PrivilegesRequired, privilege) {
			continue
		}

		// Use the unified catalog key so AppSec probes (`plugin-appsec-*`)
		// are checked by plugin ID rather than their shared MITRE TechniqueID.
		isNativeC := manifest.IsNativeCProbe(catalogKey)
		rationale := fmt.Sprintf("Metadata-only catalog entry for %s on %s (native C probe pending compilation)", entry.Name, targetOS)
		if isNativeC {
			rationale = fmt.Sprintf("Compiled native C probe for %s on %s with %s reversibility guarantee", entry.Name, targetOS, entry.DefaultReversibility)
		}

		recommendations = append(recommendations, map[string]any{
			"plugin_id":             catalogKey,
			"technique_id":          entry.TechniqueID,
			"tactic":                entry.Tactic,
			"tactic_name":           entry.TacticName,
			"name":                  entry.Name,
			"category":              entry.Category,
			"default_reversibility": entry.DefaultReversibility,
			"privileges_required":   entry.PrivilegesRequired,
			"target_os":             targetOS,
			"pure_c_probe":          isNativeC,
			"bounded_memory":        isNativeC,
			"rationale":             rationale,
		})

		if len(recommendations) >= limit {
			break
		}
	}

	return jsonResult(map[string]any{
		"target_os":       targetOS,
		"recommendations": recommendations,
		"count":           len(recommendations),
		"native_c_count":  nativeCount,
		"total_catalog":   totalCount,
		"catalog_source":  fmt.Sprintf("Rric00 Unified Catalog (%d native C probes compiled, %d total MITRE catalog entries)", nativeCount, totalCount),
		"principles":      "Zero Residue, Bounded RAM Arena, Fail-Closed Scope (GEMINI.md)",
	}), nil
}

func handlePluginCatalog(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	tactic, _ := args["tactic"].(string)
	techniqueID, _ := args["technique_id"].(string)
	search, _ := args["search"].(string)
	domainFamily, _ := args["domain_family"].(string)
	safetyTier, _ := args["safety_tier"].(string)

	limit := 50
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
	}

	cat := manifest.GetUnifiedCatalog()
	totalCount, nativeCount := catalogCounts(cat)
	entries := make([]map[string]any, 0)

	for _, catalogKey := range sortedCatalogKeys(cat, true) {
		entry := cat[catalogKey]
		if !matchesCatalogTechnique(catalogKey, entry, techniqueID) {
			continue
		}
		if !matchesCatalogTactic(entry, tactic) {
			continue
		}
		if !matchesCatalogFilter(entry, domainFamily, safetyTier) {
			continue
		}
		if search != "" {
			keyword := strings.ToLower(search)
			if !strings.Contains(strings.ToLower(catalogKey), keyword) &&
				!strings.Contains(strings.ToLower(entry.Name), keyword) &&
				!strings.Contains(strings.ToLower(entry.Category), keyword) &&
				!strings.Contains(strings.ToLower(entry.TechniqueID), keyword) {
				continue
			}
		}

		entries = append(entries, map[string]any{
			"plugin_id":             catalogKey,
			"technique_id":          entry.TechniqueID,
			"tactic":                entry.Tactic,
			"tactic_name":           entry.TacticName,
			"name":                  entry.Name,
			"category":              entry.Category,
			"default_reversibility": entry.DefaultReversibility,
			"privileges_required":   entry.PrivilegesRequired,
			"phase":                 entry.Phase,
			"pure_c_probe":          manifest.IsNativeCProbe(catalogKey),
		})

		if len(entries) >= limit {
			break
		}
	}

	return jsonResult(map[string]any{
		"plugins":        entries,
		"count":          len(entries),
		"total_catalog":  totalCount,
		"native_c_count": nativeCount,
		"language":       "Compiled Pure Native C Probes (rico_probe.h) + Unified MITRE Metadata Catalog",
	}), nil
}

func handlePluginInfo(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	pluginID, _ := args["plugin_id"].(string)
	cleanID := strings.TrimSpace(pluginID)
	if cleanID == "" {
		return errorResult("plugin_info: plugin_id is required"), nil
	}

	catalogKey, foundEntry, found := lookupCatalogEntry(cleanID)
	if !found {
		return errorResult(fmt.Sprintf("plugin_info: unknown plugin or technique ID '%s'", cleanID)), nil
	}

	isNativeC := manifest.IsNativeCProbe(catalogKey)
	language := "Catalog Metadata Only (No Compiled Native C Probe in runner/src/probe_catalog_all.c)"
	if isNativeC {
		language = "Pure Native C"
	}

	supportedParams := map[string]any{
		"target_host": map[string]any{"type": "string", "default": "127.0.0.1"},
	}
	if strings.HasPrefix(catalogKey, "plugin-appsec-") || strings.HasPrefix(catalogKey, "plugin-weblogic-") || strings.HasPrefix(catalogKey, "plugin-client-") || strings.HasPrefix(catalogKey, "plugin-ad-") || strings.HasPrefix(catalogKey, "plugin-net-") || strings.HasPrefix(catalogKey, "plugin-cloud-") || strings.HasPrefix(catalogKey, "plugin-k8s-") || strings.HasPrefix(catalogKey, "plugin-cicd-") || strings.HasPrefix(catalogKey, "plugin-proto-") {
		supportedParams["target_port"] = map[string]any{"type": "integer", "default": 80}
		if catalogKey != "plugin-appsec-084-grpc_h2c_cleartext" {
			supportedParams["target_path"] = map[string]any{"type": "string", "description": "Optional HTTP request path override (preserves default query parameters if omitted)"}
			supportedParams["api_prefix"] = map[string]any{"type": "string", "default": "", "description": "Optional API prefix rewrite (e.g. /api, /v2, or / to rewrite /api/v1 or /api routes)"}
		}
	}

	info := map[string]any{
		"plugin_id":             catalogKey,
		"technique_id":          foundEntry.TechniqueID,
		"tactic":                foundEntry.Tactic,
		"tactic_name":           foundEntry.TacticName,
		"name":                  foundEntry.Name,
		"category":              foundEntry.Category,
		"default_reversibility": foundEntry.DefaultReversibility,
		"privileges_required":   foundEntry.PrivilegesRequired,
		"phase":                 foundEntry.Phase,
		"domain_family":         foundEntry.DomainFamily,
		"execution_layer":       foundEntry.ExecutionLayer,
		"safety_tier":           foundEntry.SafetyTier,
		"pure_c_probe":          isNativeC,
		"executable_in_runner":  isNativeC,
		"language":              language,
		"header_spec":           "plugins/sdk/c/include/rico_probe.h",
		"supported_parameters":  supportedParams,
		"contract": map[string]any{
			"phases": []string{
				"1. pre_check (Host & OS verification)",
				"2. execute (In-memory canary validation)",
				"3. gather_evidence (Forensic SHA-256 artifacts)",
				"4. cleanup (LIFO rollback of temp files/handles)",
				"5. verify_zero_residue (Audit host state is pristine)",
			},
			"arena_memory_limit": "2MB",
			"timeout_seconds":    30,
		},
	}

	return jsonResult(info), nil
}

func handlePluginValidate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	manifestYAML, _ := args["manifest_yaml"].(string)
	cSource, _ := args["c_source"].(string)
	filePath, _ := args["file_path"].(string)

	var pluginDir string
	if filePath != "" {
		info, statErr := os.Stat(filePath)
		if statErr == nil && info.IsDir() {
			pluginDir = filePath
			if manifestYAML == "" {
				if b, err := os.ReadFile(filepath.Join(pluginDir, "plugin.yaml")); err == nil {
					manifestYAML = string(b)
				}
			}
		} else {
			pluginDir = filepath.Dir(filePath)
			if manifestYAML == "" {
				if b, err := os.ReadFile(filePath); err == nil {
					manifestYAML = string(b)
				}
			}
		}
	}

	if manifestYAML == "" && cSource == "" {
		return errorResult("plugin_validate: either manifest_yaml or c_source or file_path must be provided"), nil
	}

	checks := []map[string]any{}
	valid := true
	var expectedSymbol string

	if manifestYAML != "" {
		parsedManifest, err := manifest.ValidateYAML([]byte(manifestYAML))
		if err != nil {
			valid = false
			checks = append(checks, map[string]any{
				"check":  "YAML Strict Schema & Safety Validation",
				"passed": false,
				"error":  err.Error(),
			})
		} else {
			checkInfo := map[string]any{
				"check":        "YAML Strict Schema & Safety Validation",
				"passed":       true,
				"plugin_id":    parsedManifest.Metadata.ID,
				"name":         parsedManifest.Metadata.Name,
				"technique_id": parsedManifest.MitreAttack.TechniqueID,
			}
			if parsedManifest.Execution != nil {
				checkInfo["execution_engine"] = parsedManifest.Execution.Engine
				checkInfo["execution_symbol"] = parsedManifest.Execution.Symbol
				checkInfo["execution_source"] = parsedManifest.Execution.Source
				expectedSymbol = parsedManifest.Execution.Symbol
				if cSource == "" && pluginDir != "" && parsedManifest.Execution.Source != "" {
					if b, err := os.ReadFile(filepath.Join(pluginDir, parsedManifest.Execution.Source)); err == nil {
						cSource = string(b)
					}
				}
			}
			checks = append(checks, checkInfo)
		}
	}

	if cSource != "" {
		if expectedSymbol != "" {
			if !strings.Contains(cSource, expectedSymbol) {
				valid = false
				checks = append(checks, map[string]any{
					"check":           "C Probe Symbol Binding",
					"passed":          false,
					"expected_symbol": expectedSymbol,
					"error":           "declared execution.symbol not found in C source",
				})
			} else {
				checks = append(checks, map[string]any{
					"check":  "C Probe Symbol Binding",
					"passed": true,
					"symbol": expectedSymbol,
				})
			}
		}
		// Verify required 5 lifecycle methods exist
		requiredMethods := []string{
			"pre_check",
			"execute",
			"gather_evidence",
			"cleanup",
			"verify_zero_residue",
		}

		cChecksPassed := true
		missingMethods := []string{}
		for _, m := range requiredMethods {
			if !strings.Contains(cSource, m) {
				cChecksPassed = false
				missingMethods = append(missingMethods, m)
			}
		}

		if !cChecksPassed {
			valid = false
			checks = append(checks, map[string]any{
				"check":           "C Probe 5-Phase Lifecycle Contract",
				"passed":          false,
				"missing_methods": missingMethods,
			})
		} else {
			checks = append(checks, map[string]any{
				"check":  "C Probe 5-Phase Lifecycle Contract",
				"passed": true,
			})
		}

		// Check for forbidden anti-patterns (shell/process invocation calls, avoiding false positives on path-audit constants like "/usr/bin/shred" or read-only token tables)
		forbiddenCallPatterns := []string{
			"system(", "popen(", "execvp(", "execl(", "execv(", "execve(", "execlp(", "posix_spawn(",
		}
		foundForbidden := []string{}
		for _, p := range forbiddenCallPatterns {
			if strings.Contains(cSource, p) {
				foundForbidden = append(foundForbidden, p)
			}
		}
		if len(foundForbidden) > 0 {
			valid = false
			checks = append(checks, map[string]any{
				"check":     "Safe Bounded Execution (No Raw Shells)",
				"passed":    false,
				"forbidden": foundForbidden,
			})
		} else {
			checks = append(checks, map[string]any{
				"check":  "Safe Bounded Execution (No Raw Shells)",
				"passed": true,
			})
		}
	}

	return jsonResult(map[string]any{
		"valid":  valid,
		"checks": checks,
		"policy": "Schema 3.0 & Pure C Zero-Residue Lifecycle",
	}), nil
}
