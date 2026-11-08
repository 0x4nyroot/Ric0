package pluginengine

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rric00/control-plane/internal/manifest"
)

var (
	ErrNilPlugin         = errors.New("pluginengine: registered plugin cannot be nil")
	ErrEmptyPluginID     = errors.New("pluginengine: plugin ID cannot be empty")
	ErrDuplicatePluginID = errors.New("pluginengine: duplicate plugin ID already registered")
	ErrPluginNotFound    = errors.New("pluginengine: plugin not found in registry")
)

// RegisteredPlugin contains loaded manifest metadata and filesystem locations of a plugin.
type RegisteredPlugin struct {
	Manifest     *manifest.Manifest `json:"manifest"`
	Dir          string             `json:"dir"`
	CPath        string             `json:"c_path,omitempty"`
	PyPath       string             `json:"py_path,omitempty"`
	YamlPath     string             `json:"yaml_path"`
	Checksum     string             `json:"checksum"` // SHA-256 of plugin code + manifest
	RegisteredAt time.Time          `json:"registered_at"`
}

// PluginRegistry manages an in-memory thread-safe catalog of security validation plugins,
// maintaining O(1) indexes by plugin ID, MITRE ATT&CK technique, and tactic.
type PluginRegistry struct {
	mu          sync.RWMutex
	plugins     map[string]*RegisteredPlugin
	mitreIndex  map[string][]string // Technique ID -> []Plugin ID
	tacticIndex map[string][]string // Tactic ID -> []Plugin ID
}

// NewPluginRegistry instantiates a new thread-safe PluginRegistry.
func NewPluginRegistry() *PluginRegistry {
	return &PluginRegistry{
		plugins:     make(map[string]*RegisteredPlugin),
		mitreIndex:  make(map[string][]string),
		tacticIndex: make(map[string][]string),
	}
}

// Register adds a verified plugin to the registry and updates fast-lookup indexes.
func (r *PluginRegistry) Register(p *RegisteredPlugin) error {
	if p == nil {
		return ErrNilPlugin
	}
	if p.Manifest == nil || p.Manifest.Metadata.ID == "" {
		return ErrEmptyPluginID
	}

	id := p.Manifest.Metadata.ID
	techID := p.Manifest.MitreAttack.TechniqueID
	tactic := p.Manifest.MitreAttack.Tactic

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.plugins[id]; exists {
		return fmt.Errorf("%w: '%s'", ErrDuplicatePluginID, id)
	}

	if p.RegisteredAt.IsZero() {
		p.RegisteredAt = time.Now()
	}

	r.plugins[id] = p

	if techID != "" {
		r.mitreIndex[techID] = append(r.mitreIndex[techID], id)
	}
	if tactic != "" {
		r.tacticIndex[tactic] = append(r.tacticIndex[tactic], id)
	}

	return nil
}

// Get returns the registered plugin by ID in O(1) time.
func (r *PluginRegistry) Get(id string) (*RegisteredPlugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	p, exists := r.plugins[id]
	return p, exists
}

// GetByTechnique returns all plugins mapped to a specific MITRE ATT&CK technique ID (e.g. "T1082").
func (r *PluginRegistry) GetByTechnique(techID string) []*RegisteredPlugin {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := r.mitreIndex[techID]
	result := make([]*RegisteredPlugin, 0, len(ids))
	for _, id := range ids {
		if p, ok := r.plugins[id]; ok {
			result = append(result, p)
		}
	}
	return result
}

// GetByTactic returns all plugins mapped to a specific MITRE ATT&CK tactic (e.g. "TA0007").
func (r *PluginRegistry) GetByTactic(tactic string) []*RegisteredPlugin {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := r.tacticIndex[tactic]
	result := make([]*RegisteredPlugin, 0, len(ids))
	for _, id := range ids {
		if p, ok := r.plugins[id]; ok {
			result = append(result, p)
		}
	}
	return result
}

// List returns a snapshot of all registered plugins.
func (r *PluginRegistry) List() []*RegisteredPlugin {
	r.mu.RLock()
	defer r.mu.RUnlock()

	list := make([]*RegisteredPlugin, 0, len(r.plugins))
	for _, p := range r.plugins {
		list = append(list, p)
	}
	return list
}

// Count returns the total number of registered plugins.
func (r *PluginRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.plugins)
}
