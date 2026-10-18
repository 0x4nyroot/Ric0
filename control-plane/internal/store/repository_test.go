package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

// mockWorkspaceRepo implements store.WorkspaceRepository for contract verification.
type mockWorkspaceRepo struct {
	workspaces map[string]*store.Workspace
}

func newMockWorkspaceRepo() *mockWorkspaceRepo {
	return &mockWorkspaceRepo{workspaces: make(map[string]*store.Workspace)}
}

func (m *mockWorkspaceRepo) Create(ctx context.Context, name, clientOrg string) (*store.Workspace, error) {
	ws := &store.Workspace{
		ID:                 "00000000-0000-0000-0000-000000000001",
		Name:               name,
		ClientOrganization: clientOrg,
		CreatedAt:          time.Now(),
	}
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	m.workspaces[ws.ID] = ws
	return ws, nil
}

func (m *mockWorkspaceRepo) GetByID(ctx context.Context, id string) (*store.Workspace, error) {
	ws, ok := m.workspaces[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return ws, nil
}

func (m *mockWorkspaceRepo) GetByName(ctx context.Context, name string) (*store.Workspace, error) {
	for _, ws := range m.workspaces {
		if ws.Name == name {
			return ws, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *mockWorkspaceRepo) List(ctx context.Context) ([]store.Workspace, error) {
	var list []store.Workspace
	for _, ws := range m.workspaces {
		list = append(list, *ws)
	}
	return list, nil
}

func (m *mockWorkspaceRepo) Delete(ctx context.Context, id string) error {
	if _, ok := m.workspaces[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.workspaces, id)
	return nil
}

func TestRepositoryInterfaces_ContractVerification(t *testing.T) {
	var repo store.WorkspaceRepository = newMockWorkspaceRepo()
	ctx := context.Background()

	// Verify Create
	ws, err := repo.Create(ctx, "SecOps Lab", "Acme Corp")
	if err != nil {
		t.Fatalf("unexpected error creating workspace: %v", err)
	}
	if ws.Name != "SecOps Lab" {
		t.Errorf("expected 'SecOps Lab', got %s", ws.Name)
	}

	// Verify GetByID
	got, err := repo.GetByID(ctx, ws.ID)
	if err != nil {
		t.Fatalf("unexpected error fetching workspace: %v", err)
	}
	if got.ClientOrganization != "Acme Corp" {
		t.Errorf("expected 'Acme Corp', got %s", got.ClientOrganization)
	}

	// Verify GetByName
	byName, err := repo.GetByName(ctx, "SecOps Lab")
	if err != nil {
		t.Fatalf("unexpected error fetching by name: %v", err)
	}
	if byName.ID != ws.ID {
		t.Errorf("expected ID %s, got %s", ws.ID, byName.ID)
	}

	// Verify List
	list, err := repo.List(ctx)
	if err != nil {
		t.Fatalf("unexpected error listing: %v", err)
	}
	if len(list) != 1 {
		t.Errorf("expected 1 workspace in list, got %d", len(list))
	}

	// Verify Delete
	if err := repo.Delete(ctx, ws.ID); err != nil {
		t.Fatalf("unexpected error deleting: %v", err)
	}

	// Verify NotFound after delete
	_, err = repo.GetByID(ctx, ws.ID)
	if err != store.ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestRepositories_StructAggregation(t *testing.T) {
	repos := &store.Repositories{
		Workspaces: newMockWorkspaceRepo(),
	}
	if repos.Workspaces == nil {
		t.Fatal("expected non-nil Workspaces repo in aggregate struct")
	}
}

func TestRepository_ErrorTypes(t *testing.T) {
	errs := []error{
		store.ErrNotFound,
		store.ErrDuplicateKey,
		store.ErrForeignKeyViolation,
		store.ErrInvalidState,
		store.ErrStateConflict,
		store.ErrValidation,
	}
	for _, e := range errs {
		if e == nil || e.Error() == "" {
			t.Errorf("error constant must have a valid non-empty description")
		}
	}
}

func TestValidationFSM_StateConstantsCompatibility(t *testing.T) {
	states := []statemachine.State{
		statemachine.StatePending,
		statemachine.StateScopeValidating,
		statemachine.StateQueued,
		statemachine.StateDispatched,
		statemachine.StateRunning,
		statemachine.StateEvidenceCollected,
		statemachine.StateTimeout,
		statemachine.StateError,
		statemachine.StateCleanupOrdered,
		statemachine.StateCompleted,
		statemachine.StateFailed,
		statemachine.StateAborted,
	}
	for _, st := range states {
		if string(st) == "" {
			t.Errorf("expected non-empty state enum")
		}
	}
}
