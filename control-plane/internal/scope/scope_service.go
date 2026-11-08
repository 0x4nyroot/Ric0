package scope

import (
	"context"
	"errors"
	"fmt"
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

// DeleteScope deletes a scope by ID from the repository.
func (s *ScopeService) DeleteScope(ctx context.Context, id string) error {
	if s.repo == nil {
		return ErrNilScopeRepository
	}
	return s.repo.Delete(ctx, id)
}
