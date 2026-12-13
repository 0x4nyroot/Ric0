package webprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ScanCheckpoint stores resumable state for multi-phase autonomous web/API scans.
type ScanCheckpoint struct {
	ScanID          string                `json:"scan_id"`
	TargetHost      string                `json:"target_host"`
	TargetPort      int                   `json:"target_port"`
	UseTLS          bool                  `json:"use_tls,omitempty"`
	Profile         string                `json:"profile,omitempty"`
	ShardIndex      int                   `json:"shard_index,omitempty"`
	ShardTotal      int                   `json:"shard_total,omitempty"`
	CompletedPhases map[string]bool       `json:"completed_phases"`
	Surface         *TargetSurfaceModel   `json:"surface,omitempty"`
	WAFReport       *WAFFingerprintReport `json:"waf_report,omitempty"`
	Findings        []UnifiedFinding      `json:"findings,omitempty"`
	UpdatedAt       string                `json:"updated_at"`
}

// CheckpointStore persists and restores scan checkpoints across restarts or distributed runs.
type CheckpointStore interface {
	Load(ctx context.Context, scanID string) (*ScanCheckpoint, error)
	Save(ctx context.Context, cp *ScanCheckpoint) error
}

// FileCheckpointStore stores scan checkpoints atomically on local disk as JSON files.
type FileCheckpointStore struct {
	mu       sync.Mutex
	basePath string // directory path OR explicit file path when SingleFile is true
	isFile   bool
}

// NewFileCheckpointStore creates a file-backed CheckpointStore. If path ends with ".json",
// checkpoints are written directly to that file; otherwise path is treated as a directory.
func NewFileCheckpointStore(path string) *FileCheckpointStore {
	clean := strings.TrimSpace(path)
	if clean == "" {
		clean = filepath.Join(os.TempDir(), "rric00-checkpoints")
	}
	isFile := strings.HasSuffix(strings.ToLower(clean), ".json")
	return &FileCheckpointStore{basePath: clean, isFile: isFile}
}

func (s *FileCheckpointStore) pathFor(scanID string) string {
	if s.isFile {
		return s.basePath
	}
	safe := sanitizeTemplateFilename(scanID)
	if safe == "" {
		safe = "default"
	}
	return filepath.Join(s.basePath, safe+".checkpoint.json")
}

// Load reads a checkpoint from disk, returning (nil, nil) if no checkpoint exists yet.
func (s *FileCheckpointStore) Load(_ context.Context, scanID string) (*ScanCheckpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pathFor(scanID)
	raw, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cp ScanCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, fmt.Errorf("parse checkpoint %s: %w", p, err)
	}
	if cp.CompletedPhases == nil {
		cp.CompletedPhases = make(map[string]bool)
	}
	return &cp, nil
}

// Save atomically persists a checkpoint snapshot to disk.
func (s *FileCheckpointStore) Save(_ context.Context, cp *ScanCheckpoint) error {
	if cp == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if cp.CompletedPhases == nil {
		cp.CompletedPhases = make(map[string]bool)
	}
	p := s.pathFor(cp.ScanID)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// MemoryCheckpointStore keeps scan checkpoints in memory for tests and ephemeral workers.
type MemoryCheckpointStore struct {
	mu   sync.RWMutex
	data map[string]*ScanCheckpoint
}

func NewMemoryCheckpointStore() *MemoryCheckpointStore {
	return &MemoryCheckpointStore{data: make(map[string]*ScanCheckpoint)}
}

func (m *MemoryCheckpointStore) Load(_ context.Context, scanID string) (*ScanCheckpoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp, ok := m.data[scanID]
	if !ok {
		return nil, nil
	}
	raw, _ := json.Marshal(cp)
	var out ScanCheckpoint
	_ = json.Unmarshal(raw, &out)
	if out.CompletedPhases == nil {
		out.CompletedPhases = make(map[string]bool)
	}
	return &out, nil
}

func (m *MemoryCheckpointStore) Save(_ context.Context, cp *ScanCheckpoint) error {
	if cp == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, _ := json.Marshal(cp)
	var stored ScanCheckpoint
	_ = json.Unmarshal(raw, &stored)
	m.data[cp.ScanID] = &stored
	return nil
}

// ShardParamTargets deterministically partitions ParamSurfaceTarget items across shardTotal slaves.
func ShardParamTargets(targets []ParamSurfaceTarget, shardIndex, shardTotal int) []ParamSurfaceTarget {
	if shardTotal <= 1 || shardIndex < 0 || shardIndex >= shardTotal {
		return targets
	}
	out := make([]ParamSurfaceTarget, 0, len(targets)/shardTotal+1)
	for _, t := range targets {
		h := fnv.New32a()
		_, _ = h.Write([]byte(strings.ToUpper(t.Method) + "|" + t.Path + "|" + t.ParamLocation + "|" + t.ParamName))
		if shardMatch(h.Sum32(), shardIndex, shardTotal) {
			out = append(out, t)
		}
	}
	return out
}

// ShardStrings deterministically partitions arbitrary path or template ID lists across shardTotal workers.
func ShardStrings(items []string, shardIndex, shardTotal int) []string {
	if shardTotal <= 1 || shardIndex < 0 || shardIndex >= shardTotal {
		return items
	}
	out := make([]string, 0, len(items)/shardTotal+1)
	for _, it := range items {
		h := fnv.New32a()
		_, _ = h.Write([]byte(it))
		if shardMatch(h.Sum32(), shardIndex, shardTotal) {
			out = append(out, it)
		}
	}
	return out
}

func shardMatch(hash uint32, shardIndex, shardTotal int) bool {
	if shardTotal <= 1 || shardTotal > math.MaxUint32 {
		return true
	}
	return int(int64(hash)%int64(shardTotal)) == shardIndex
}
