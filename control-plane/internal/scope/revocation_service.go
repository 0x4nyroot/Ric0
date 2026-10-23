package scope

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

var (
	ErrNilRevocationRepo = errors.New("revocation: repository cannot be nil")
	ErrEmptyTaskID       = errors.New("revocation: task_id cannot be empty")
	ErrEmptyScopeID      = errors.New("revocation: scope_id cannot be empty")
	ErrAlreadyRevoked    = errors.New("revocation: task has already been revoked")
)

// InBandDispatcher defines the contract for dispatching real-time FRAME_SCOPE_REVOKE frames to active runners.
type InBandDispatcher interface {
	DispatchScopeRevoke(ctx context.Context, taskID string, payload *protocol.ScopeRevokePayload) error
}

// InBandDispatcherFunc allows a function to satisfy InBandDispatcher.
type InBandDispatcherFunc func(ctx context.Context, taskID string, payload *protocol.ScopeRevokePayload) error

func (f InBandDispatcherFunc) DispatchScopeRevoke(ctx context.Context, taskID string, payload *protocol.ScopeRevokePayload) error {
	return f(ctx, taskID, payload)
}

// RevocationService coordinates scope revocation persistence, cryptographic signing, and in-band dispatch.
type RevocationService struct {
	repo       store.ScopeRevocationRepository
	privKey    ed25519.PrivateKey
	dispatcher InBandDispatcher
}

// NewRevocationService creates a new RevocationService instance.
func NewRevocationService(repo store.ScopeRevocationRepository, privKey ed25519.PrivateKey, dispatcher InBandDispatcher) (*RevocationService, error) {
	if repo == nil {
		return nil, ErrNilRevocationRepo
	}
	return &RevocationService{
		repo:       repo,
		privKey:    privKey,
		dispatcher: dispatcher,
	}, nil
}

// ComputeRevocationDigest produces a deterministic 32-byte SHA-256 digest over revocation fields.
func ComputeRevocationDigest(taskID, scopeID, reason string, timestampMicro int64) [32]byte {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "RRIC00-REVOKE-v3|%s|%s|%s|%d", taskID, scopeID, reason, timestampMicro)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RevokeTask records a permanent scope revocation in the database, cryptographically signs the revocation,
// and immediately dispatches an in-band FRAME_SCOPE_REVOKE frame if an active runner session exists.
func (s *RevocationService) RevokeTask(ctx context.Context, taskID, scopeID, reason, revokedBy string) (*store.ScopeRevocation, error) {
	if taskID == "" {
		return nil, ErrEmptyTaskID
	}
	if scopeID == "" {
		return nil, ErrEmptyScopeID
	}
	if reason == "" {
		reason = "Operator manual emergency revocation"
	}
	if revokedBy == "" {
		revokedBy = "operator"
	}

	// 1. Idempotency & Conflict Check
	isRevoked, err := s.repo.IsTaskRevoked(ctx, taskID)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing revocation status: %w", err)
	}
	if isRevoked {
		return nil, ErrAlreadyRevoked
	}

	now := time.Now().UTC()
	nowMicro := now.UnixMicro()

	// 2. Cryptographic Ed25519 Revocation Signature
	var sig []byte
	if len(s.privKey) == ed25519.PrivateKeySize {
		digest := ComputeRevocationDigest(taskID, scopeID, reason, nowMicro)
		sig = ed25519.Sign(s.privKey, digest[:])
	}

	rev := &store.ScopeRevocation{
		TaskID:    taskID,
		ScopeID:   scopeID,
		Reason:    reason,
		RevokedBy: revokedBy,
		RevokedAt: now,
		Signature: sig,
		CreatedAt: now,
	}

	// 3. Persist in PostgreSQL 5099 (or In-Memory Dev Store)
	if err := s.repo.CreateRevocation(ctx, rev); err != nil {
		return nil, fmt.Errorf("failed to persist scope revocation: %w", err)
	}

	// 4. In-Band Dispatch to Active Runner
	if s.dispatcher != nil {
		payload := &protocol.ScopeRevokePayload{
			TaskID:    taskID,
			ScopeID:   scopeID,
			Reason:    reason,
			RevokedAt: nowMicro,
			Signature: sig,
		}
		// Dispatch is best-effort in-band notification; repository record is already committed
		_ = s.dispatcher.DispatchScopeRevoke(ctx, taskID, payload)
	}

	return rev, nil
}

// IsTaskRevoked checks whether a task has been marked as revoked.
func (s *RevocationService) IsTaskRevoked(ctx context.Context, taskID string) (bool, error) {
	if taskID == "" {
		return false, ErrEmptyTaskID
	}
	return s.repo.IsTaskRevoked(ctx, taskID)
}

// GetRevocation retrieves the revocation record for a specific task.
func (s *RevocationService) GetRevocation(ctx context.Context, taskID string) (*store.ScopeRevocation, error) {
	if taskID == "" {
		return nil, ErrEmptyTaskID
	}
	return s.repo.GetRevocationByTaskID(ctx, taskID)
}

// ListRevocations returns recent revocation records.
func (s *RevocationService) ListRevocations(ctx context.Context, limit int) ([]store.ScopeRevocation, error) {
	if limit <= 0 {
		limit = 50
	}
	return s.repo.ListRecentRevocations(ctx, limit)
}
