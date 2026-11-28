package scope_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
)

type mockScopeRepo struct {
	mu          sync.Mutex
	scopes      map[string]*store.Scope
	getByIDFn   func(ctx context.Context, id string) (*store.Scope, error)
	createFn    func(ctx context.Context, s *store.Scope) (*store.Scope, error)
	getByWSFn   func(ctx context.Context, wsID string) ([]store.Scope, error)
	deleteFn    func(ctx context.Context, id string) error
}

func newMockScopeRepo() *mockScopeRepo {
	return &mockScopeRepo{
		scopes: make(map[string]*store.Scope),
	}
}

func (m *mockScopeRepo) Create(ctx context.Context, s *store.Scope) (*store.Scope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.createFn != nil {
		return m.createFn(ctx, s)
	}
	m.scopes[s.ID] = s
	return s, nil
}

func (m *mockScopeRepo) GetByID(ctx context.Context, id string) (*store.Scope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.getByIDFn != nil {
		return m.getByIDFn(ctx, id)
	}
	s, ok := m.scopes[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return s, nil
}

func (m *mockScopeRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]store.Scope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.getByWSFn != nil {
		return m.getByWSFn(ctx, workspaceID)
	}
	var res []store.Scope
	for _, sc := range m.scopes {
		if sc.WorkspaceID == workspaceID {
			res = append(res, *sc)
		}
	}
	return res, nil
}

func (m *mockScopeRepo) List(ctx context.Context) ([]store.Scope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var res []store.Scope
	for _, sc := range m.scopes {
		res = append(res, *sc)
	}
	return res, nil
}

func (m *mockScopeRepo) UpdateSigningPubkey(ctx context.Context, id string, signingPubkey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sc, ok := m.scopes[id]
	if !ok {
		return store.ErrNotFound
	}
	sc.SigningPubkey = signingPubkey
	return nil
}

func (m *mockScopeRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.deleteFn != nil {
		return m.deleteFn(ctx, id)
	}
	delete(m.scopes, id)
	return nil
}

func TestScopeService_EvaluateTarget_Success(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	scopeID := "aaaaaaaa-1111-2222-3333-444444444444"

	now := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	repo.scopes[scopeID] = &store.Scope{
		ID:             scopeID,
		AllowedCIDRs:   []string{"10.0.0.0/8", "192.168.1.0/24"},
		BlacklistedIPs: []string{"10.0.0.1"},
		WindowStart:    now.Add(-1 * time.Hour),
		WindowEnd:      now.Add(1 * time.Hour),
	}

	svc := scope.NewScopeService(repo, nil)

	err := svc.EvaluateTarget(ctx, scopeID, "10.0.5.23", now)
	if err != nil {
		t.Fatalf("expected target to be authorized, got error: %v", err)
	}

	err = svc.EvaluateTarget(ctx, scopeID, "192.168.1.50", now)
	if err != nil {
		t.Fatalf("expected target in secondary CIDR to be authorized, got error: %v", err)
	}
}

func TestScopeService_EvaluateTarget_BlacklistedIP(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	scopeID := "bbbbbbbb-1111-2222-3333-444444444444"

	now := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	repo.scopes[scopeID] = &store.Scope{
		ID:             scopeID,
		AllowedCIDRs:   []string{"10.0.0.0/8"},
		BlacklistedIPs: []string{"10.0.0.1", "10.0.0.254"},
		WindowStart:    now.Add(-1 * time.Hour),
		WindowEnd:      now.Add(1 * time.Hour),
	}

	svc := scope.NewScopeService(repo, nil)

	err := svc.EvaluateTarget(ctx, scopeID, "10.0.0.1", now)
	if err == nil {
		t.Fatal("expected SCOPE_VIOLATION for blacklisted IP, got nil")
	}
	if !strings.Contains(err.Error(), "SCOPE_VIOLATION") || !strings.Contains(err.Error(), "blacklisted") {
		t.Errorf("expected blacklist violation error message, got: %v", err)
	}
}

func TestScopeService_EvaluateTarget_TimeWindows(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	scopeID := "cccccccc-1111-2222-3333-444444444444"

	start := time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC)
	end := time.Date(2026, 10, 12, 18, 0, 0, 0, time.UTC)
	repo.scopes[scopeID] = &store.Scope{
		ID:           scopeID,
		AllowedCIDRs: []string{"10.0.0.0/8"},
		WindowStart:  start,
		WindowEnd:    end,
	}

	svc := scope.NewScopeService(repo, nil)

	// Before window start
	beforeNow := start.Add(-10 * time.Minute)
	err := svc.EvaluateTarget(ctx, scopeID, "10.0.1.1", beforeNow)
	if err == nil || !strings.Contains(err.Error(), "before authorized window") {
		t.Errorf("expected before window error, got: %v", err)
	}

	// After window end
	afterNow := end.Add(5 * time.Minute)
	err = svc.EvaluateTarget(ctx, scopeID, "10.0.1.1", afterNow)
	if err == nil || !strings.Contains(err.Error(), "after authorized window expired") {
		t.Errorf("expected expired window error, got: %v", err)
	}
}

func TestScopeService_EvaluateTarget_NotWithinCIDR(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	scopeID := "dddddddd-1111-2222-3333-444444444444"

	now := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	repo.scopes[scopeID] = &store.Scope{
		ID:           scopeID,
		AllowedCIDRs: []string{"10.0.0.0/8"},
	}

	svc := scope.NewScopeService(repo, nil)

	err := svc.EvaluateTarget(ctx, scopeID, "172.16.0.1", now)
	if err == nil || !strings.Contains(err.Error(), "not within authorized CIDRs") {
		t.Errorf("expected out-of-cidr rejection, got: %v", err)
	}
}

func TestScopeService_EvaluateTarget_FailClosed_Errors(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	svc := scope.NewScopeService(repo, nil)
	now := time.Now()

	// 1. Empty scope ID
	err := svc.EvaluateTarget(ctx, "", "10.0.0.1", now)
	if err == nil || !strings.Contains(err.Error(), "scope ID cannot be empty") {
		t.Errorf("expected empty scope ID violation, got: %v", err)
	}

	// 2. Scope not found
	err = svc.EvaluateTarget(ctx, "non-existent-scope", "10.0.0.1", now)
	if err == nil || !strings.Contains(err.Error(), "SCOPE_VIOLATION") {
		t.Errorf("expected not found violation, got: %v", err)
	}

	// 3. Database error during lookup
	repo.getByIDFn = func(ctx context.Context, id string) (*store.Scope, error) {
		return nil, errors.New("connection reset by peer")
	}
	err = svc.EvaluateTarget(ctx, "any-scope", "10.0.0.1", now)
	if err == nil || !strings.Contains(err.Error(), "failed to lookup scope policy") {
		t.Errorf("expected db error violation, got: %v", err)
	}

	// 4. Empty target IP
	repo.getByIDFn = nil
	scopeID := "valid-scope-id"
	repo.scopes[scopeID] = &store.Scope{
		ID:           scopeID,
		AllowedCIDRs: []string{"10.0.0.0/8"},
	}
	err = svc.EvaluateTarget(ctx, scopeID, "", now)
	if err == nil || !strings.Contains(err.Error(), "target IP is empty") {
		t.Errorf("expected empty target IP error, got: %v", err)
	}

	// 5. Invalid target IP format
	err = svc.EvaluateTarget(ctx, scopeID, "999.999.999.999", now)
	if err == nil || !strings.Contains(err.Error(), "invalid IP address") {
		t.Errorf("expected invalid IP format error, got: %v", err)
	}

	// 6. Nil repository
	nilRepoSvc := scope.NewScopeService(nil, nil)
	err = nilRepoSvc.EvaluateTarget(ctx, scopeID, "10.0.0.1", now)
	if err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Errorf("expected nil repository fail-closed error, got: %v", err)
	}
}

func TestScopeService_ScopeToPolicy(t *testing.T) {
	start := time.Now()
	end := start.Add(time.Hour)
	sc := &store.Scope{
		ID:             "test-id",
		AllowedCIDRs:   []string{"10.0.0.0/8"},
		BlacklistedIPs: []string{"10.0.0.1"},
		WindowStart:    start,
		WindowEnd:      end,
	}

	policy := scope.ScopeToPolicy(sc)
	if policy.ID != sc.ID {
		t.Errorf("expected policy ID %s, got %s", sc.ID, policy.ID)
	}
	if len(policy.AllowedCIDRs) != 1 || policy.AllowedCIDRs[0] != "10.0.0.0/8" {
		t.Errorf("mismatch in AllowedCIDRs: %v", policy.AllowedCIDRs)
	}
	if len(policy.BlacklistedIPs) != 1 || policy.BlacklistedIPs[0] != "10.0.0.1" {
		t.Errorf("mismatch in BlacklistedIPs: %v", policy.BlacklistedIPs)
	}
	if !policy.WindowStart.Equal(start) || !policy.WindowEnd.Equal(end) {
		t.Errorf("time window mismatch")
	}

	// Test nil conversion
	emptyPolicy := scope.ScopeToPolicy(nil)
	if emptyPolicy.ID != "" || len(emptyPolicy.AllowedCIDRs) != 0 {
		t.Errorf("expected empty policy for nil input, got: %+v", emptyPolicy)
	}
}

func TestScopeService_CRUD_Proxies(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	svc := scope.NewScopeService(repo, nil)

	wsID := "ws-1111"
	scope1 := &store.Scope{
		ID:          "scope-1",
		WorkspaceID: wsID,
		Name:        "Corporate LAN",
	}

	// CreateScope
	created, err := svc.CreateScope(ctx, scope1)
	if err != nil {
		t.Fatalf("failed to create scope: %v", err)
	}
	if created.ID != "scope-1" {
		t.Errorf("expected ID scope-1, got %s", created.ID)
	}

	// GetScope
	fetched, err := svc.GetScope(ctx, "scope-1")
	if err != nil {
		t.Fatalf("failed to get scope: %v", err)
	}
	if fetched.Name != "Corporate LAN" {
		t.Errorf("expected name 'Corporate LAN', got %s", fetched.Name)
	}

	// GetScopesByWorkspace
	list, err := svc.GetScopesByWorkspace(ctx, wsID)
	if err != nil {
		t.Fatalf("failed to list scopes: %v", err)
	}
	if len(list) != 1 {
		t.Errorf("expected 1 scope in workspace, got %d", len(list))
	}

	// DeleteScope
	if err := svc.DeleteScope(ctx, "scope-1"); err != nil {
		t.Fatalf("failed to delete scope: %v", err)
	}
	_, err = svc.GetScope(ctx, "scope-1")
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected ErrNotFound after deletion, got: %v", err)
	}

	// Accessors
	if svc.Gatekeeper() == nil {
		t.Error("expected non-nil Gatekeeper from accessor")
	}
	if svc.Repo() != repo {
		t.Error("expected repository pointer from Repo accessor")
	}
}

func TestScopeService_SyncSigningPubkeys(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	svc := scope.NewScopeService(repo, nil)

	oldSigner, _ := scope.GenerateTokenSigner()
	newSigner, _ := scope.GenerateTokenSigner()
	now := time.Now()

	_, _ = svc.CreateScope(ctx, &store.Scope{
		ID:            "scope-a",
		WorkspaceID:   "ws-1",
		Name:          "Alpha",
		AllowedCIDRs:  []string{"10.0.0.0/24"},
		WindowStart:   now.Add(-time.Hour),
		WindowEnd:     now.Add(time.Hour),
		SigningPubkey: oldSigner.PublicKeyHex(),
	})
	_, _ = svc.CreateScope(ctx, &store.Scope{
		ID:            "scope-b",
		WorkspaceID:   "ws-2",
		Name:          "Beta",
		AllowedCIDRs:  []string{"10.0.1.0/24"},
		WindowStart:   now.Add(-time.Hour),
		WindowEnd:     now.Add(time.Hour),
		SigningPubkey: newSigner.PublicKeyHex(),
	})

	updated, err := svc.SyncSigningPubkeys(ctx, newSigner.PublicKeyHex())
	if err != nil {
		t.Fatalf("SyncSigningPubkeys failed: %v", err)
	}
	if updated != 1 {
		t.Fatalf("expected exactly 1 stale scope updated, got %d", updated)
	}

	scA, _ := svc.GetScope(ctx, "scope-a")
	if scA.SigningPubkey != newSigner.PublicKeyHex() {
		t.Fatalf("scope-a signing_pubkey not updated: got %s want %s", scA.SigningPubkey, newSigner.PublicKeyHex())
	}

	if _, err := svc.SyncSigningPubkeys(ctx, "not-a-hex-key"); !errors.Is(err, scope.ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
	}
}

func TestScopeService_EvaluateRunnerHost_NATScenarios(t *testing.T) {
	ctx := context.Background()
	repo := newMockScopeRepo()
	svc := scope.NewScopeService(repo, nil)
	signer, _ := scope.GenerateTokenSigner()
	now := time.Now()

	_, _ = svc.CreateScope(ctx, &store.Scope{
		ID:             "scope-nat",
		WorkspaceID:    "ws-nat",
		Name:           "NAT DMZ",
		AllowedCIDRs:   []string{"10.42.0.0/24"},
		BlacklistedIPs: []string{"198.51.100.250"},
		WindowStart:    now.Add(-time.Hour),
		WindowEnd:      now.Add(time.Hour),
		SigningPubkey:  signer.PublicKeyHex(),
	})

	// Behind SNAT: peer IP 203.0.113.10 differs from runner NIC 10.42.0.15
	bindIP, natDetected, err := svc.EvaluateRunnerHost(ctx, "scope-nat", "203.0.113.10", []string{"127.0.0.1", "10.42.0.15"}, "", now)
	if err != nil {
		t.Fatalf("expected NAT evaluation to bind authorized NIC IP, got error: %v", err)
	}
	if bindIP != "10.42.0.15" || !natDetected {
		t.Fatalf("expected bindIP=10.42.0.15 natDetected=true, got bindIP=%s natDetected=%v", bindIP, natDetected)
	}

	// Direct connection (non-NAT): peer IP equals local NIC IP
	bindIP, natDetected, err = svc.EvaluateRunnerHost(ctx, "scope-nat", "10.42.0.15", []string{"127.0.0.1", "10.42.0.15"}, "", now)
	if err != nil || bindIP != "10.42.0.15" || natDetected {
		t.Fatalf("expected direct peer bindIP=10.42.0.15 natDetected=false, got (%s, %v, %v)", bindIP, natDetected, err)
	}

	// Blacklisted NAT gateway peer IP must fail closed even if NIC is in AllowedCIDRs
	if _, _, err := svc.EvaluateRunnerHost(ctx, "scope-nat", "198.51.100.250", []string{"10.42.0.15"}, "", now); err == nil {
		t.Fatal("expected SCOPE_VIOLATION when observed NAT peer IP is blacklisted")
	}

	// Out-of-scope NIC behind in-range peer must still fail closed
	if _, _, err := svc.EvaluateRunnerHost(ctx, "scope-nat", "10.42.0.1", []string{"192.168.77.5"}, "", now); err == nil {
		t.Fatal("expected SCOPE_VIOLATION when none of runner local NIC IPs fall inside AllowedCIDRs")
	}
}
