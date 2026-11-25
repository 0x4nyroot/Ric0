package playbook

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	ErrInvalidPlaybook = errors.New("invalid playbook definition")
	ErrDAGCycle        = errors.New("playbook DAG contains a cycle or unresolved dependency")
)

// ParsePlaybookYAML strictly parses and validates a DAG Playbook YAML document.
func ParsePlaybookYAML(data []byte) (*Playbook, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty YAML", ErrInvalidPlaybook)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var pb Playbook
	if err := dec.Decode(&pb); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPlaybook, err)
	}
	if err := ValidatePlaybook(&pb); err != nil {
		return nil, err
	}
	return &pb, nil
}

// ValidatePlaybook checks structural invariants and DAG acyclicity.
func ValidatePlaybook(pb *Playbook) error {
	if pb == nil {
		return fmt.Errorf("%w: nil playbook", ErrInvalidPlaybook)
	}
	if strings.TrimSpace(pb.PlaybookID) == "" || strings.TrimSpace(pb.Name) == "" {
		return fmt.Errorf("%w: playbook_id and name are required", ErrInvalidPlaybook)
	}
	switch pb.SafetyTier {
	case "", "safe_readonly", "controlled_canary_rollback":
		if pb.SafetyTier == "" {
			pb.SafetyTier = "safe_readonly"
		}
	default:
		return fmt.Errorf("%w: invalid safety_tier %q", ErrInvalidPlaybook, pb.SafetyTier)
	}
	if len(pb.Nodes) == 0 {
		return fmt.Errorf("%w: nodes cannot be empty", ErrInvalidPlaybook)
	}
	if _, err := TopologicalOrder(pb); err != nil {
		return err
	}
	return nil
}

// TopologicalOrder returns nodes in valid DAG execution order or returns ErrDAGCycle.
func TopologicalOrder(pb *Playbook) ([]PlaybookNode, error) {
	nodeMap := make(map[string]PlaybookNode, len(pb.Nodes))
	inDegree := make(map[string]int, len(pb.Nodes))
	dependents := make(map[string][]string, len(pb.Nodes))

	for _, n := range pb.Nodes {
		id := strings.TrimSpace(n.ID)
		if id == "" || strings.TrimSpace(n.ProbeID) == "" {
			return nil, fmt.Errorf("%w: every node requires non-empty id and probe_id", ErrInvalidPlaybook)
		}
		if _, dup := nodeMap[id]; dup {
			return nil, fmt.Errorf("%w: duplicate node id %q", ErrInvalidPlaybook, id)
		}
		nodeMap[id] = n
		inDegree[id] = 0
	}

	for _, n := range pb.Nodes {
		for _, dep := range n.DependsOn {
			if _, ok := nodeMap[dep]; !ok {
				return nil, fmt.Errorf("%w: node %q depends on unknown node %q", ErrDAGCycle, n.ID, dep)
			}
			inDegree[n.ID]++
			dependents[dep] = append(dependents[dep], n.ID)
		}
	}

	queue := make([]string, 0)
	for _, n := range pb.Nodes {
		if inDegree[n.ID] == 0 {
			queue = append(queue, n.ID)
		}
	}

	ordered := make([]PlaybookNode, 0, len(pb.Nodes))
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		ordered = append(ordered, nodeMap[curr])
		for _, nxt := range dependents[curr] {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
	}

	if len(ordered) != len(pb.Nodes) {
		return nil, fmt.Errorf("%w: cycle detected among %d nodes", ErrDAGCycle, len(pb.Nodes)-len(ordered))
	}
	return ordered, nil
}

// LoadPlaybooksFromDir loads all *.yaml/*.yml playbooks from dir, sorted by playbook_id.
func LoadPlaybooksFromDir(dir string) ([]*Playbook, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]*Playbook, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(dir, name))
		if rErr != nil {
			return nil, rErr
		}
		pb, pErr := ParsePlaybookYAML(raw)
		if pErr != nil {
			return nil, fmt.Errorf("%s: %w", name, pErr)
		}
		out = append(out, pb)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PlaybookID < out[j].PlaybookID
	})
	return out, nil
}
