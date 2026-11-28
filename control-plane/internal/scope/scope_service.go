package scope

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

var (
	// ErrNilScopeRepository is returned when ScopeService is initialized with a nil repository.
	ErrNilScopeRepository = errors.New("scope repository cannot be nil")
)

// ScopeService combines ScopeRepository with Gatekeeper to provide DB-driven
// fail-closed scope evaluations. It looks up policies dynamically from PostgreSQL.
type ScopeService struct {
	repo       store.ScopeRepository
	gatekeeper *Gatekeeper
}

// NewScopeService constructs a new ScopeService. If gatekeeper is nil, a default Gatekeeper is used.
func NewScopeService(repo store.ScopeRepository, gatekeeper *Gatekeeper) *ScopeService {
	if gatekeeper == nil {
		gatekeeper = NewGatekeeper()
	}
	return &ScopeService{
		repo:       repo,
		gatekeeper: gatekeeper,
	}
}

// ScopeToPolicy converts a database Scope entity into a Gatekeeper ScopePolicy.
func ScopeToPolicy(s *store.Scope) ScopePolicy {
	if s == nil {
		return ScopePolicy{}
	}
	return ScopePolicy{
		ID:             s.ID,
		AllowedCIDRs:   s.AllowedCIDRs,
		BlacklistedIPs: s.BlacklistedIPs,
		WindowStart:    s.WindowStart,
		WindowEnd:      s.WindowEnd,
	}
}

// EvaluateTarget retrieves the authorized scope policy from the repository by scopeID
// and validates the target IP and execution time against the policy.
// Fail-closed principles strictly enforced:
// - Empty scope ID -> SCOPE_VIOLATION
// - Repo error / not found -> SCOPE_VIOLATION
// - Nil entity -> SCOPE_VIOLATION
// - Out of scope / blacklisted / out of window -> SCOPE_VIOLATION
func (s *ScopeService) EvaluateTarget(ctx context.Context, scopeID string, targetIPStr string, now time.Time) error {
	if scopeID == "" {
		return fmt.Errorf("SCOPE_VIOLATION: scope ID cannot be empty (fail-closed)")
	}
	if s.repo == nil {
		return fmt.Errorf("SCOPE_VIOLATION: %w (fail-closed)", ErrNilScopeRepository)
	}

	scopeModel, err := s.repo.GetByID(ctx, scopeID)
	if err != nil {
		return fmt.Errorf("SCOPE_VIOLATION: failed to lookup scope policy for id %s: %w", scopeID, err)
	}
	if scopeModel == nil {
		return fmt.Errorf("SCOPE_VIOLATION: scope %s not found (fail-closed)", scopeID)
	}

	policy := ScopeToPolicy(scopeModel)

	if targetIPStr == "" {
		return s.gatekeeper.Evaluate(policy, "", now)
	}

	spec, err := ParseTargetSpecification(targetIPStr)
	if err == nil {
		return s.gatekeeper.EvaluateTarget(policy, spec, now)
	}

	return s.gatekeeper.Evaluate(policy, targetIPStr, now)
}

// EvaluateTargetSpec retrieves the authorized scope policy and evaluates the multi-dimensional target specification.
func (s *ScopeService) EvaluateTargetSpec(ctx context.Context, scopeID string, target TargetSpecification, now time.Time) error {
	if scopeID == "" {
		return fmt.Errorf("SCOPE_VIOLATION: scope ID cannot be empty (fail-closed)")
	}
	if s.repo == nil {
		return fmt.Errorf("SCOPE_VIOLATION: %w (fail-closed)", ErrNilScopeRepository)
	}

	scopeModel, err := s.repo.GetByID(ctx, scopeID)
	if err != nil {
		return fmt.Errorf("SCOPE_VIOLATION: failed to lookup scope policy for id %s: %w", scopeID, err)
	}
	if scopeModel == nil {
		return fmt.Errorf("SCOPE_VIOLATION: scope %s not found (fail-closed)", scopeID)
	}

	policy := ScopeToPolicy(scopeModel)
	return s.gatekeeper.EvaluateTarget(policy, target, now)
}

// Gatekeeper returns the underlying Gatekeeper instance.
func (s *ScopeService) Gatekeeper() *Gatekeeper {
	return s.gatekeeper
}

// Repo returns the underlying ScopeRepository instance.
func (s *ScopeService) Repo() store.ScopeRepository {
	return s.repo
}

// CreateScope persists a new scope in the database via the repository.
func (s *ScopeService) CreateScope(ctx context.Context, sc *store.Scope) (*store.Scope, error) {
	if s.repo == nil {
		return nil, ErrNilScopeRepository
	}
	return s.repo.Create(ctx, sc)
}

// GetScope retrieves a scope by ID from the repository.
func (s *ScopeService) GetScope(ctx context.Context, id string) (*store.Scope, error) {
	if s.repo == nil {
		return nil, ErrNilScopeRepository
	}
	return s.repo.GetByID(ctx, id)
}

// GetScopesByWorkspace retrieves all scopes belonging to a workspace.
func (s *ScopeService) GetScopesByWorkspace(ctx context.Context, workspaceID string) ([]store.Scope, error) {
	if s.repo == nil {
		return nil, ErrNilScopeRepository
	}
	return s.repo.GetByWorkspaceID(ctx, workspaceID)
}

// ListScopes retrieves all registered scopes across all workspaces.
func (s *ScopeService) ListScopes(ctx context.Context) ([]store.Scope, error) {
	if s.repo == nil {
		return nil, ErrNilScopeRepository
	}
	return s.repo.List(ctx)
}

// SyncSigningPubkeys aligns scopes.signing_pubkey in PostgreSQL/store with the active Master Ed25519 public key.
func (s *ScopeService) SyncSigningPubkeys(ctx context.Context, pubkeyHex string) (int, error) {
	if s.repo == nil {
		return 0, ErrNilScopeRepository
	}
	normalized := strings.ToLower(strings.TrimSpace(pubkeyHex))
	raw, err := hex.DecodeString(normalized)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return 0, fmt.Errorf("%w: invalid Ed25519 public key hex", ErrInvalidPublicKey)
	}
	scopes, err := s.repo.List(ctx)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, sc := range scopes {
		if strings.ToLower(strings.TrimSpace(sc.SigningPubkey)) != normalized {
			if err := s.repo.UpdateSigningPubkey(ctx, sc.ID, normalized); err != nil {
				return updated, err
			}
			updated++
		}
	}
	return updated, nil
}

// EvaluateRunnerHost validates the executing C Runner host fail-closed while supporting SNAT/NAT/proxy
// topologies where the TCP peer IP seen by Control Plane differs from the Runner's local NIC IP.
// It rejects any scope where the observed peer IP is blacklisted, and selects a Runner local NIC IP
// (or direct peer IP when localIPs is absent) that satisfies the scope's CIDRs, blacklist, and window.
func (s *ScopeService) EvaluateRunnerHost(
	ctx context.Context,
	scopeID string,
	peerIP string,
	localIPs []string,
	preferredIP string,
	now time.Time,
) (bindIP string, natDetected bool, err error) {
	if scopeID == "" {
		return "", false, fmt.Errorf("SCOPE_VIOLATION: scope ID cannot be empty (fail-closed)")
	}
	if s.repo == nil {
		return "", false, fmt.Errorf("SCOPE_VIOLATION: %w (fail-closed)", ErrNilScopeRepository)
	}

	scopeModel, err := s.repo.GetByID(ctx, scopeID)
	if err != nil {
		return "", false, fmt.Errorf("SCOPE_VIOLATION: failed to lookup scope policy for id %s: %w", scopeID, err)
	}
	if scopeModel == nil {
		return "", false, fmt.Errorf("SCOPE_VIOLATION: scope %s not found (fail-closed)", scopeID)
	}

	policy := ScopeToPolicy(scopeModel)
	peer := strings.TrimSpace(peerIP)
	parsedPeer := net.ParseIP(peer)

	if peer != "" && parsedPeer == nil {
		return "", false, fmt.Errorf("SCOPE_VIOLATION: invalid observed runner peer IP %q", peerIP)
	}
	if parsedPeer != nil {
		for _, blk := range policy.BlacklistedIPs {
			if blIP := net.ParseIP(strings.TrimSpace(blk)); blIP != nil && blIP.Equal(parsedPeer) {
				return "", false, fmt.Errorf("SCOPE_VIOLATION: observed runner peer IP '%s' is explicitly blacklisted", peer)
			}
		}
	}

	if len(localIPs) == 0 {
		if err := s.gatekeeper.Evaluate(policy, peer, now); err != nil {
			return "", false, fmt.Errorf("SCOPE_VIOLATION: executing runner IP %s outside scope: %w", peer, err)
		}
		return peer, false, nil
	}

	var normalizedLocals []net.IP
	seen := make(map[string]struct{}, len(localIPs))
	peerInLocal := false
	for _, raw := range localIPs {
		parsed := net.ParseIP(strings.TrimSpace(raw))
		if parsed == nil {
			continue
		}
		canon := parsed.String()
		if _, ok := seen[canon]; ok {
			continue
		}
		seen[canon] = struct{}{}
		normalizedLocals = append(normalizedLocals, parsed)
		if parsedPeer != nil && parsed.Equal(parsedPeer) {
			peerInLocal = true
		}
	}

	if len(normalizedLocals) == 0 {
		return "", false, fmt.Errorf("SCOPE_VIOLATION: runner reported no valid local interface IPs (fail-closed)")
	}

	var ordered []string
	added := make(map[string]struct{}, len(normalizedLocals))
	addCand := func(ip net.IP) {
		if ip == nil {
			return
		}
		c := ip.String()
		if _, ok := added[c]; ok {
			return
		}
		added[c] = struct{}{}
		ordered = append(ordered, c)
	}

	if pref := net.ParseIP(strings.TrimSpace(preferredIP)); pref != nil {
		for _, lip := range normalizedLocals {
			if lip.Equal(pref) {
				addCand(lip)
				break
			}
		}
	}
	if parsedPeer != nil && peerInLocal {
		addCand(parsedPeer)
	}
	for _, lip := range normalizedLocals {
		if !lip.IsLoopback() {
			addCand(lip)
		}
	}
	for _, lip := range normalizedLocals {
		if lip.IsLoopback() {
			addCand(lip)
		}
	}

	var firstErr error
	for _, cand := range ordered {
		evalErr := s.gatekeeper.Evaluate(policy, cand, now)
		if evalErr == nil {
			isNAT := parsedPeer != nil && !net.ParseIP(cand).Equal(parsedPeer)
			return cand, isNAT, nil
		}
		if firstErr == nil {
			firstErr = evalErr
		}
	}

	return "", !peerInLocal, fmt.Errorf("SCOPE_VIOLATION: no runner local interface IP %v authorized by scope (peer IP %s): %w", ordered, peer, firstErr)
}

// DeleteScope deletes a scope by ID from the repository.
func (s *ScopeService) DeleteScope(ctx context.Context, id string) error {
	if s.repo == nil {
		return ErrNilScopeRepository
	}
	return s.repo.Delete(ctx, id)
}
