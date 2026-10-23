package scope

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type mockDispatcher struct {
	mu         sync.Mutex
	dispatched map[string]*protocol.ScopeRevokePayload
	err        error
}

func newMockDispatcher(err error) *mockDispatcher {
	return &mockDispatcher{
		dispatched: make(map[string]*protocol.ScopeRevokePayload),
		err:        err,
	}
}

func (m *mockDispatcher) DispatchScopeRevoke(_ context.Context, taskID string, payload *protocol.ScopeRevokePayload) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dispatched[taskID] = payload
	return m.err
}

func (m *mockDispatcher) getDispatched(taskID string) *protocol.ScopeRevokePayload {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dispatched[taskID]
}

func TestNewRevocationService(t *testing.T) {
	// 1. Nil repository must return ErrNilRevocationRepo
	svc, err := NewRevocationService(nil, nil, nil)
	if err == nil || !errors.Is(err, ErrNilRevocationRepo) {
		t.Fatalf("expected ErrNilRevocationRepo, got: %v", err)
	}
	if svc != nil {
		t.Fatal("expected nil service on error")
	}

	// 2. Valid repository succeeds
	memStore := store.NewMemoryRepositories()
	svc, err = NewRevocationService(memStore.ScopeRevocations, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error initializing service: %v", err)
	}
	if svc == nil {
		t.Fatal("expected non-nil service")
	}
}

func TestRevocationService_RevokeTask_Success(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}

	memStore := store.NewMemoryRepositories()
	dispatcher := newMockDispatcher(nil)

	svc, err := NewRevocationService(memStore.ScopeRevocations, privKey, dispatcher)
	if err != nil {
		t.Fatalf("failed to create RevocationService: %v", err)
	}

	taskID := "task-sec-val-001"
	scopeID := "scope-prod-dmz"
	reason := "Unauthorized raw socket operation detected"
	revokedBy := "secops-analyst"

	rev, err := svc.RevokeTask(ctx, taskID, scopeID, reason, revokedBy)
	if err != nil {
		t.Fatalf("RevokeTask failed: %v", err)
	}

	if rev == nil {
		t.Fatal("expected non-nil ScopeRevocation")
	}
	if rev.TaskID != taskID {
		t.Errorf("expected TaskID %s, got %s", taskID, rev.TaskID)
	}
	if rev.ScopeID != scopeID {
		t.Errorf("expected ScopeID %s, got %s", scopeID, rev.ScopeID)
	}
	if rev.Reason != reason {
		t.Errorf("expected Reason %s, got %s", reason, rev.Reason)
	}
	if rev.RevokedBy != revokedBy {
		t.Errorf("expected RevokedBy %s, got %s", revokedBy, rev.RevokedBy)
	}
	if len(rev.Signature) != ed25519.SignatureSize {
		t.Errorf("expected 64-byte signature, got %d bytes", len(rev.Signature))
	}

	// Cryptographic Ed25519 Signature Verification
	digest := ComputeRevocationDigest(taskID, scopeID, reason, rev.RevokedAt.UnixMicro())
	if !ed25519.Verify(pubKey, digest[:], rev.Signature) {
		t.Fatal("cryptographic Ed25519 signature verification failed on revocation entity")
	}

	// In-Band Dispatch Verification
	dispatched := dispatcher.getDispatched(taskID)
	if dispatched == nil {
		t.Fatal("expected in-band FRAME_SCOPE_REVOKE frame to be dispatched, got nil")
	}
	if dispatched.TaskID != taskID {
		t.Errorf("expected dispatched task_id %s, got %s", taskID, dispatched.TaskID)
	}
	if dispatched.Reason != reason {
		t.Errorf("expected dispatched reason %s, got %s", reason, dispatched.Reason)
	}
	if len(dispatched.Signature) != ed25519.SignatureSize {
		t.Errorf("expected dispatched 64-byte signature, got %d bytes", len(dispatched.Signature))
	}

	// Verify persistence in repository
	persisted, err := svc.GetRevocation(ctx, taskID)
	if err != nil {
		t.Fatalf("GetRevocation failed: %v", err)
	}
	if persisted.TaskID != taskID {
		t.Errorf("expected persisted task_id %s, got %s", taskID, persisted.TaskID)
	}

	isRevoked, err := svc.IsTaskRevoked(ctx, taskID)
	if err != nil || !isRevoked {
		t.Fatalf("expected IsTaskRevoked true, got %v (err: %v)", isRevoked, err)
	}
}

func TestRevocationService_RevokeTask_Idempotency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	memStore := store.NewMemoryRepositories()
	svc, err := NewRevocationService(memStore.ScopeRevocations, nil, nil)
	if err != nil {
		t.Fatalf("failed to create RevocationService: %v", err)
	}

	taskID := "task-idempotent-002"
	_, err = svc.RevokeTask(ctx, taskID, "scope-001", "Initial revocation", "operator")
	if err != nil {
		t.Fatalf("first RevokeTask failed: %v", err)
	}

	// Second attempt with same taskID must fail with ErrAlreadyRevoked (Idempotency)
	_, err = svc.RevokeTask(ctx, taskID, "scope-001", "Duplicate revocation", "operator")
	if err == nil || !errors.Is(err, ErrAlreadyRevoked) {
		t.Fatalf("expected ErrAlreadyRevoked on duplicate task revocation, got: %v", err)
	}
}

func TestRevocationService_ValidationErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	memStore := store.NewMemoryRepositories()
	svc, _ := NewRevocationService(memStore.ScopeRevocations, nil, nil)

	// 1. Empty Task ID
	_, err := svc.RevokeTask(ctx, "", "scope-1", "reason", "operator")
	if err == nil || !errors.Is(err, ErrEmptyTaskID) {
		t.Fatalf("expected ErrEmptyTaskID, got: %v", err)
	}

	// 2. Empty Scope ID
	_, err = svc.RevokeTask(ctx, "task-1", "", "reason", "operator")
	if err == nil || !errors.Is(err, ErrEmptyScopeID) {
		t.Fatalf("expected ErrEmptyScopeID, got: %v", err)
	}

	// 3. IsTaskRevoked empty taskID
	_, err = svc.IsTaskRevoked(ctx, "")
	if err == nil || !errors.Is(err, ErrEmptyTaskID) {
		t.Fatalf("expected ErrEmptyTaskID, got: %v", err)
	}

	// 4. GetRevocation empty taskID
	_, err = svc.GetRevocation(ctx, "")
	if err == nil || !errors.Is(err, ErrEmptyTaskID) {
		t.Fatalf("expected ErrEmptyTaskID, got: %v", err)
	}
}

func TestRevocationService_GetRevocation_NotFound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	memStore := store.NewMemoryRepositories()
	svc, _ := NewRevocationService(memStore.ScopeRevocations, nil, nil)

	_, err := svc.GetRevocation(ctx, "non-existent-task")
	if err == nil || !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected store.ErrNotFound, got: %v", err)
	}
}

func TestRevocationService_ListRevocations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	memStore := store.NewMemoryRepositories()
	svc, _ := NewRevocationService(memStore.ScopeRevocations, nil, nil)

	for i := 1; i <= 5; i++ {
		taskID := "task-list-" + string(rune('0'+i))
		_, err := svc.RevokeTask(ctx, taskID, "scope-001", "Reason test", "operator")
		if err != nil {
			t.Fatalf("failed to insert revocation %d: %v", i, err)
		}
	}

	list, err := svc.ListRevocations(ctx, 3)
	if err != nil {
		t.Fatalf("ListRevocations failed: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("expected 3 items with limit=3, got %d", len(list))
	}
}

func TestRevocationService_InBandDispatch_BestEffort(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	memStore := store.NewMemoryRepositories()
	// Dispatcher returns a transient error (e.g. runner currently disconnected)
	dispatcher := newMockDispatcher(errors.New("runner offline: connection refused"))

	svc, _ := NewRevocationService(memStore.ScopeRevocations, nil, dispatcher)

	// RevokeTask must still succeed in database even if live runner dispatch fails
	rev, err := svc.RevokeTask(ctx, "task-offline-001", "scope-001", "Offline test", "operator")
	if err != nil {
		t.Fatalf("expected RevokeTask to succeed despite dispatcher error, got: %v", err)
	}
	if rev == nil || rev.TaskID != "task-offline-001" {
		t.Fatal("expected persisted revocation")
	}

	isRevoked, err := svc.IsTaskRevoked(ctx, "task-offline-001")
	if err != nil || !isRevoked {
		t.Fatalf("expected task to be revoked in database, got %v (err: %v)", isRevoked, err)
	}
}
