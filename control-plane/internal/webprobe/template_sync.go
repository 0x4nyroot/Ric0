package webprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// TemplateSyncEntry describes one validated YAML template synced into the local cache.
type TemplateSyncEntry struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	Tags     []string `json:"tags,omitempty"`
	FileName string   `json:"file_name"`
	SHA256   string   `json:"sha256"`
}

// TemplateSyncManifest summarizes cached templates and validation outcomes.
type TemplateSyncManifest struct {
	SyncedAt    string              `json:"synced_at"`
	CacheDir    string              `json:"cache_dir"`
	SyncedCount int                 `json:"synced_count"`
	Skipped     []string            `json:"skipped,omitempty"`
	Entries     []TemplateSyncEntry `json:"entries"`
}

// ValidateAndSyncTemplates scans source YAML directories, validates each template via
// ParseHTTPWorkflowTemplates, writes validated YAML files + manifest.json to cacheDir.
func ValidateAndSyncTemplates(sourceDirs []string, cacheDir string) (*TemplateSyncManifest, error) {
	if strings.TrimSpace(cacheDir) == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		cacheDir = filepath.Join(home, ".rric00", "templates", "cache")
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}

	seen := make(map[string]TemplateSyncEntry)
	rawByID := make(map[string][]byte)
	var skipped []string

	for _, dir := range sourceDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext != ".yaml" && ext != ".yml" {
				return nil
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				skipped = append(skipped, fmt.Sprintf("%s: read error: %v", path, rErr))
				return nil
			}
			parsed, pErr := ParseHTTPWorkflowTemplates(raw)
			if pErr != nil || len(parsed) == 0 {
				skipped = append(skipped, fmt.Sprintf("%s: invalid template: %v", path, pErr))
				return nil
			}
			for _, tpl := range parsed {
				id := strings.TrimSpace(tpl.ID)
				if id == "" || len(tpl.effectiveSteps()) == 0 {
					skipped = append(skipped, fmt.Sprintf("%s: missing id or http steps", path))
					continue
				}
				safeID := sanitizeTemplateFilename(id) + ".yaml"
				sum := sha256.Sum256(raw)
				seen[id] = TemplateSyncEntry{
					ID:       id,
					Name:     tpl.Info.Name,
					Severity: tpl.Info.Severity,
					Tags:     tpl.Info.Tags,
					FileName: safeID,
					SHA256:   hex.EncodeToString(sum[:]),
				}
				rawByID[id] = raw
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk template dir %s: %w", dir, err)
		}
	}

	entries := make([]TemplateSyncEntry, 0, len(seen))
	for id, entry := range seen {
		dest := filepath.Join(cacheDir, entry.FileName)
		if err := os.WriteFile(dest, rawByID[id], 0o600); err != nil {
			return nil, fmt.Errorf("write cached template %s: %w", dest, err)
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })

	manifest := &TemplateSyncManifest{
		SyncedAt:    time.Now().UTC().Format(time.RFC3339),
		CacheDir:    cacheDir,
		SyncedCount: len(entries),
		Skipped:     skipped,
		Entries:     entries,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write manifest.json: %w", err)
	}
	return manifest, nil
}

func sanitizeTemplateFilename(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "template"
	}
	return b.String()
}
