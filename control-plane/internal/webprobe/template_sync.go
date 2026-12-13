package webprobe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultNucleiTemplatesGitURL points to ProjectDiscovery's community HTTP CVE & misconfig catalog.
	DefaultNucleiTemplatesGitURL = "https://github.com/projectdiscovery/nuclei-templates.git"
	maxRemoteArchiveBytes        = 128 * 1024 * 1024 // 128 MiB cap
)

// TemplateSyncEntry describes one validated YAML template synced into the local cache.
type TemplateSyncEntry struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	Tags     []string `json:"tags,omitempty"`
	FileName string   `json:"file_name"`
	SHA256   string   `json:"sha256"`
	Source   string   `json:"source,omitempty"`
}

// TemplateSyncManifest summarizes cached templates and validation outcomes.
type TemplateSyncManifest struct {
	SyncedAt    string              `json:"synced_at"`
	CacheDir    string              `json:"cache_dir"`
	SyncedCount int                 `json:"synced_count"`
	AddedCount  int                 `json:"added_count,omitempty"`
	Skipped     []string            `json:"skipped,omitempty"`
	Entries     []TemplateSyncEntry `json:"entries"`
}

// TemplateSyncOptions configures local, remote (Git / HTTP archive / raw YAML), or inline CVE syncing.
type TemplateSyncOptions struct {
	CacheDir        string   `json:"cache_dir,omitempty"`
	SourceDirs      []string `json:"source_dirs,omitempty"`
	GitRepoURL      string   `json:"git_repo_url,omitempty"`
	Subpaths        []string `json:"subpaths,omitempty"` // e.g. ["http/cves", "http/exposures"]
	ArchiveURL      string   `json:"archive_url,omitempty"` // .tar.gz, .tgz, or .yaml/.yml URL
	InlineTemplates []string `json:"inline_templates,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	TemplateIDs     []string `json:"template_ids,omitempty"`
	MaxTemplates    int      `json:"max_templates,omitempty"`
	ReplaceCache    bool     `json:"replace_cache,omitempty"`
	TimeoutSec      int      `json:"timeout_seconds,omitempty"`
}

// TemplateCatalogEntry combines embedded + cached template metadata for MCP discovery & selection.
type TemplateCatalogEntry struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	CWE      string   `json:"cwe,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Source   string   `json:"source"` // embedded, cached
}

// TemplateCatalogSearchResult summarizes matching CVE/exposure templates available for scanning.
type TemplateCatalogSearchResult struct {
	EmbeddedCount int                    `json:"embedded_count"`
	CachedCount   int                    `json:"cached_count"`
	TotalMatched  int                    `json:"total_matched"`
	CacheDir      string                 `json:"cache_dir"`
	LastSyncedAt  string                 `json:"last_synced_at,omitempty"`
	Matches       []TemplateCatalogEntry `json:"matches"`
}

// DefaultTemplateCacheDir resolves the local CVE template cache directory.
// Honors RICO_TEMPLATE_CACHE_DIR when set, defaulting to ~/.rric00/templates/cache.
func DefaultTemplateCacheDir() string {
	if env := strings.TrimSpace(os.Getenv("RICO_TEMPLATE_CACHE_DIR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = "."
	}
	return filepath.Join(home, ".rric00", "templates", "cache")
}

// ValidateAndSyncTemplates scans source YAML directories, validates each template via
// ParseHTTPWorkflowTemplates, writes validated YAML files + manifest.json to cacheDir.
func ValidateAndSyncTemplates(sourceDirs []string, cacheDir string) (*TemplateSyncManifest, error) {
	return SyncTemplatesWithOptions(context.Background(), TemplateSyncOptions{
		CacheDir:     cacheDir,
		SourceDirs:   sourceDirs,
		ReplaceCache: true,
	})
}

// SyncTemplatesWithOptions validates and caches HTTP/CVE YAML templates from local directories,
// remote Git repositories (shallow/sparse clone), HTTP .tar.gz/.yaml URLs, or inline YAML strings.
func SyncTemplatesWithOptions(ctx context.Context, opts TemplateSyncOptions) (*TemplateSyncManifest, error) {
	cacheDir := strings.TrimSpace(opts.CacheDir)
	if cacheDir == "" {
		cacheDir = DefaultTemplateCacheDir()
	}
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 300 {
		timeout = 90
	}
	syncCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	seen := make(map[string]TemplateSyncEntry)
	rawByID := make(map[string][]byte)
	var skipped []string

	if !opts.ReplaceCache {
		if existing, err := LoadTemplateCacheManifest(cacheDir); err == nil && existing != nil {
			for _, e := range existing.Entries {
				seen[e.ID] = e
			}
		}
	}

	tagFilter := toLowerSet(opts.Tags)
	idFilter := toLowerSet(opts.TemplateIDs)
	addedCount := 0
	maxNew := opts.MaxTemplates

	ingestYAML := func(raw []byte, origin string) {
		parsed, pErr := ParseHTTPWorkflowTemplates(raw)
		if pErr != nil || len(parsed) == 0 {
			skipped = append(skipped, fmt.Sprintf("%s: invalid or non-HTTP template: %v", origin, pErr))
			return
		}
		for _, tpl := range parsed {
			if maxNew > 0 && addedCount >= maxNew {
				return
			}
			id := strings.TrimSpace(tpl.ID)
			if id == "" || len(tpl.effectiveSteps()) == 0 {
				skipped = append(skipped, fmt.Sprintf("%s: missing id or http steps", origin))
				continue
			}
			if len(idFilter) > 0 && !idFilter[strings.ToLower(id)] {
				continue
			}
			if len(tagFilter) > 0 && !hasAnyTag(tpl.Info.Tags, tagFilter) {
				continue
			}

			outBytes := raw
			if len(parsed) > 1 {
				if marshaled, mErr := yaml.Marshal(tpl); mErr == nil {
					outBytes = marshaled
				}
			}
			safeFile := sanitizeTemplateFilename(id) + ".yaml"
			sum := sha256.Sum256(outBytes)
			if _, existed := seen[id]; !existed {
				addedCount++
			}
			seen[id] = TemplateSyncEntry{
				ID:       id,
				Name:     tpl.Info.Name,
				Severity: tpl.Info.Severity,
				Tags:     tpl.Info.Tags,
				FileName: safeFile,
				SHA256:   hex.EncodeToString(sum[:]),
				Source:   origin,
			}
			rawByID[id] = outBytes
		}
	}

	ingestDir := func(dir, sourceLabel string) error {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return nil
		}
		return filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if syncCtx.Err() != nil {
				return syncCtx.Err()
			}
			if maxNew > 0 && addedCount >= maxNew {
				return filepath.SkipAll
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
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
			ingestYAML(raw, sourceLabel+":"+d.Name())
			return nil
		})
	}

	// 1. Local source directories
	for _, dir := range opts.SourceDirs {
		if err := ingestDir(dir, "local"); err != nil {
			return nil, fmt.Errorf("walk template dir %s: %w", dir, err)
		}
	}

	// 2. Remote Git shallow/sparse clone (e.g. projectdiscovery/nuclei-templates)
	if repo := strings.TrimSpace(opts.GitRepoURL); repo != "" {
		tmpRepo, err := os.MkdirTemp("", "rico-cve-git-*")
		if err != nil {
			return nil, fmt.Errorf("create temp git clone dir: %w", err)
		}
		defer func() { _ = os.RemoveAll(tmpRepo) }()

		subpaths := opts.Subpaths
		if len(subpaths) == 0 {
			subpaths = []string{"http/cves"}
		}
		if err := cloneTemplateRepo(syncCtx, repo, tmpRepo, subpaths); err != nil {
			return nil, err
		}
		for _, sp := range subpaths {
			cleanSub := filepath.Clean(strings.TrimLeft(strings.TrimSpace(sp), "/"))
			if cleanSub == "." || strings.HasPrefix(cleanSub, "..") {
				continue
			}
			targetDir := filepath.Join(tmpRepo, cleanSub)
			if _, stErr := os.Stat(targetDir); stErr == nil {
				if err := ingestDir(targetDir, "git:"+cleanSub); err != nil {
					return nil, err
				}
			}
		}
	}

	// 3. Remote HTTP/HTTPS Archive (.tar.gz / .tgz) or direct .yaml/.yml file
	if arcURL := strings.TrimSpace(opts.ArchiveURL); arcURL != "" {
		if err := syncFromArchiveURL(syncCtx, arcURL, ingestYAML); err != nil {
			return nil, err
		}
	}

	// 4. Inline custom/AI-synthesized CVE YAML templates
	for idx, rawInline := range opts.InlineTemplates {
		if strings.TrimSpace(rawInline) == "" {
			continue
		}
		ingestYAML([]byte(rawInline), fmt.Sprintf("inline-%d", idx+1))
	}

	for id, raw := range rawByID {
		entry := seen[id]
		dest := filepath.Join(cacheDir, entry.FileName)
		if err := os.WriteFile(dest, raw, 0o600); err != nil {
			return nil, fmt.Errorf("write cached template %s: %w", dest, err)
		}
	}

	entries := make([]TemplateSyncEntry, 0, len(seen))
	for _, entry := range seen {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })

	manifest := &TemplateSyncManifest{
		SyncedAt:    time.Now().UTC().Format(time.RFC3339),
		CacheDir:    cacheDir,
		SyncedCount: len(entries),
		AddedCount:  addedCount,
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

// LoadTemplateCacheManifest reads manifest.json from cacheDir if present.
func LoadTemplateCacheManifest(cacheDir string) (*TemplateSyncManifest, error) {
	if strings.TrimSpace(cacheDir) == "" {
		cacheDir = DefaultTemplateCacheDir()
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m TemplateSyncManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// SearchTemplateCatalog queries both built-in embedded templates and cached remote CVEs.
func SearchTemplateCatalog(cacheDir, query string, tags []string, severity string, includeEmbedded bool) (*TemplateCatalogSearchResult, error) {
	if strings.TrimSpace(cacheDir) == "" {
		cacheDir = DefaultTemplateCacheDir()
	}
	res := &TemplateCatalogSearchResult{
		CacheDir: cacheDir,
		Matches:  make([]TemplateCatalogEntry, 0),
	}

	byID := make(map[string]TemplateCatalogEntry)
	if includeEmbedded {
		if emb, err := LoadEmbeddedHTTPTemplates(); err == nil {
			res.EmbeddedCount = len(emb)
			for _, t := range emb {
				byID[t.ID] = TemplateCatalogEntry{
					ID: t.ID, Name: t.Info.Name, Severity: t.Info.Severity,
					CWE: t.Info.CWE, Tags: t.Info.Tags, Source: "embedded",
				}
			}
		}
	}
	if m, err := LoadTemplateCacheManifest(cacheDir); err == nil && m != nil {
		res.LastSyncedAt = m.SyncedAt
	}
	if cached := loadValidCachedTemplates(cacheDir); len(cached) > 0 {
		res.CachedCount = len(cached)
		for _, t := range cached {
			byID[t.ID] = TemplateCatalogEntry{
				ID: t.ID, Name: t.Info.Name, Severity: t.Info.Severity,
				CWE: t.Info.CWE, Tags: t.Info.Tags, Source: "cached",
			}
		}
	}

	lowQ := strings.ToLower(strings.TrimSpace(query))
	lowSev := strings.ToLower(strings.TrimSpace(severity))
	tagFilter := toLowerSet(tags)

	for _, entry := range byID {
		if lowSev != "" && strings.ToLower(strings.TrimSpace(entry.Severity)) != lowSev {
			continue
		}
		if len(tagFilter) > 0 && !hasAnyTag(entry.Tags, tagFilter) {
			continue
		}
		if lowQ != "" {
			hay := strings.ToLower(entry.ID + " " + entry.Name + " " + entry.CWE + " " + strings.Join(entry.Tags, " "))
			if !strings.Contains(hay, lowQ) {
				continue
			}
		}
		res.Matches = append(res.Matches, entry)
	}
	sort.Slice(res.Matches, func(i, j int) bool { return res.Matches[i].ID < res.Matches[j].ID })
	res.TotalMatched = len(res.Matches)
	if len(res.Matches) > 200 {
		res.Matches = res.Matches[:200]
	}
	return res, nil
}

func loadValidCachedTemplates(cacheDir string) []HTTPWorkflowTemplate {
	if strings.TrimSpace(cacheDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil
	}
	var out []HTTPWorkflowTemplate
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(cacheDir, e.Name()))
		if rErr != nil {
			continue
		}
		if parsed, pErr := ParseHTTPWorkflowTemplates(raw); pErr == nil {
			out = append(out, parsed...)
		}
	}
	return out
}

func cloneTemplateRepo(ctx context.Context, repoURL, destDir string, subpaths []string) error {
	if !strings.HasPrefix(repoURL, "https://") && !strings.HasPrefix(repoURL, "http://") {
		return fmt.Errorf("git_repo_url must use https:// or http://")
	}
	// Try fast sparse checkout first; fall back to shallow clone if git version lacks --sparse.
	args := []string{"clone", "--depth", "1", "--filter=blob:none", "--sparse", repoURL, destDir}
	cmd := exec.CommandContext(ctx, "git", args...)
	if out, err := cmd.CombinedOutput(); err == nil {
		spArgs := append([]string{"-C", destDir, "sparse-checkout", "set", "--no-cone"}, subpaths...)
		if spOut, spErr := exec.CommandContext(ctx, "git", spArgs...).CombinedOutput(); spErr != nil {
			return fmt.Errorf("git sparse-checkout failed: %v (%s)", spErr, strings.TrimSpace(string(spOut)))
		}
		return nil
	} else {
		_ = os.RemoveAll(destDir)
		_ = os.MkdirAll(destDir, 0o750)
		fbCmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", repoURL, destDir)
		if fbOut, fbErr := fbCmd.CombinedOutput(); fbErr != nil {
			return fmt.Errorf("git clone failed (sparse err=%s): %v (%s)", strings.TrimSpace(string(out)), fbErr, strings.TrimSpace(string(fbOut)))
		}
		return nil
	}
}

func syncFromArchiveURL(ctx context.Context, rawURL string, ingest func([]byte, string)) error {
	if !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://") {
		return fmt.Errorf("archive_url must use https:// or http://")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Ric0-TemplateSync/1.0")
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download template bundle: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download template bundle HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteArchiveBytes))
	if err != nil {
		return err
	}

	lowURL := strings.ToLower(rawURL)
	if strings.HasSuffix(lowURL, ".yaml") || strings.HasSuffix(lowURL, ".yml") {
		ingest(body, "url:"+filepath.Base(rawURL))
		return nil
	}

	gzr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		// Fallback: maybe raw YAML served without .yaml suffix.
		ingest(body, "url:inline")
		return nil
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	for {
		hdr, tErr := tr.Next()
		if tErr == io.EOF {
			break
		}
		if tErr != nil {
			return fmt.Errorf("read tar archive: %w", tErr)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := filepath.Clean(hdr.Name)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			return fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		ext := strings.ToLower(filepath.Ext(clean))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		if hdr.Size > 2*1024*1024 {
			continue
		}
		data, rErr := io.ReadAll(io.LimitReader(tr, 2*1024*1024))
		if rErr != nil {
			continue
		}
		ingest(data, "archive:"+filepath.Base(clean))
	}
	return nil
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
