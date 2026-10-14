package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

var (
	ErrCleanupFailed    = errors.New("orchestrator: cleanup failed on runner")
	ErrResidualDetected = errors.New("orchestrator: system residue detected on target machine")
)

// SessionLifecycleManager coordinates the post-dispatch phases of a validation run:
// Evidence streaming -> Evidence ingestion -> Cleanup ordering -> Zero-residue verification -> Graceful termination.
type SessionLifecycleManager struct {
	runRepo  store.ValidationRunRepository
	ingester *evidence.EvidenceIngester
}

// NewSessionLifecycleManager creates a new SessionLifecycleManager instance.
func NewSessionLifecycleManager(runRepo store.ValidationRunRepository, ingester *evidence.EvidenceIngester) *SessionLifecycleManager {
	return &SessionLifecycleManager{
		runRepo:  runRepo,
		ingester: ingester,
	}
}

// CoordinateRunLifecycle coordinates receiving evidence, ingesting it, ordering cleanup,
// verifying zero residual footprint, and completing or failing the validation run in FSM and store.
func (m *SessionLifecycleManager) CoordinateRunLifecycle(
	ctx context.Context,
	runID string,
	pfsm *statemachine.PersistentFSM,
	session *WireSession,
) (*store.EvidenceArtifact, error) {
	if pfsm == nil {
		return nil, errors.New("persistent FSM cannot be nil")
	}
	if session == nil {
		return nil, errors.New("wire session cannot be nil")
	}

	startTime := time.Now()

	// 1. Evidence Reception Loop
	var artifact *store.EvidenceArtifact
	for {
		chunk, err := session.ReceiveEvidenceChunk()
		if err != nil {
			_ = m.handleFailure(ctx, runID, pfsm, session, fmt.Sprintf("failed receiving evidence: %v", err))
			return nil, fmt.Errorf("failed receiving evidence chunk: %w", err)
		}

		if m.ingester != nil {
			result, err := m.ingester.IngestChunk(ctx, runID, chunk)
			if err != nil {
				_ = m.handleFailure(ctx, runID, pfsm, session, fmt.Sprintf("failed ingesting evidence: %v", err))
				return nil, fmt.Errorf("failed ingesting evidence chunk: %w", err)
			}
			if result.IsComplete {
				artifact = result.Artifact
				break
			}
		} else {
			if chunk.IsLastChunk {
				break
			}
		}
	}

	// 2. Transition FSM to STATE_EVIDENCE_COLLECTED
	if err := pfsm.TransitionTo(ctx, statemachine.StateEvidenceCollected); err != nil {
		_ = m.handleFailure(ctx, runID, pfsm, session, fmt.Sprintf("failed transition to evidence collected: %v", err))
		return artifact, fmt.Errorf("failed transition to evidence collected: %w", err)
	}

	// 3. Send FRAME_CLEANUP_ORDER and transition FSM to STATE_CLEANUP_ORDERED
	cleanupOrder := &protocol.CleanupOrderPayload{
		TaskID: runID,
		Force:  false,
	}
	if err := session.SendCleanupOrderPayload(cleanupOrder); err != nil {
		_ = m.handleFailure(ctx, runID, pfsm, session, fmt.Sprintf("failed sending cleanup order: %v", err))
		return artifact, fmt.Errorf("failed sending cleanup order: %w", err)
	}

	if err := pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered); err != nil {
		_ = m.handleFailure(ctx, runID, pfsm, session, fmt.Sprintf("failed transition to cleanup ordered: %v", err))
		return artifact, fmt.Errorf("failed transition to cleanup ordered: %w", err)
	}

	// 4. Await FRAME_CLEANUP_ACK
	cleanupAck, err := session.ReceiveCleanupAck()
	if err != nil {
		_ = m.handleFailure(ctx, runID, pfsm, session, fmt.Sprintf("failed receiving cleanup ack: %v", err))
		return artifact, fmt.Errorf("failed receiving cleanup ack: %w", err)
	}

	if !cleanupAck.Success || !cleanupAck.ResidualZero {
		errMsg := cleanupAck.ErrorMessage
		if errMsg == "" {
			if !cleanupAck.Success {
				errMsg = "runner reported cleanup failure"
			} else if !cleanupAck.ResidualZero {
				errMsg = "runner reported system residue detected"
			}
		}
		_ = m.handleFailure(ctx, runID, pfsm, session, errMsg)
		return artifact, fmt.Errorf("%w: %s", ErrCleanupFailed, errMsg)
	}

	// 5. Cleanup verified -> Transition to STATE_COMPLETED, send FRAME_TERMINATE, set finished
	if err := pfsm.TransitionTo(ctx, statemachine.StateCompleted); err != nil {
		return artifact, fmt.Errorf("failed transition to completed: %w", err)
	}

	_ = session.SendTerminate()

	durationMs := int(time.Since(startTime).Milliseconds())
	if m.runRepo != nil {
		_ = m.runRepo.SetFinished(ctx, runID, time.Now(), durationMs)
	}

	return artifact, nil
}

func (m *SessionLifecycleManager) handleFailure(
	ctx context.Context,
	runID string,
	pfsm *statemachine.PersistentFSM,
	session *WireSession,
	reason string,
) error {
	if m.runRepo != nil {
		_ = m.runRepo.SetError(ctx, runID, reason)
	}
	_ = session.SendAbortEmergencyWithReason(reason)

	curr := pfsm.CurrentState()
	switch curr {
	case statemachine.StateRunning, statemachine.StateDispatched:
		_ = pfsm.TransitionTo(ctx, statemachine.StateError)
		_ = pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered)
		_ = pfsm.TransitionTo(ctx, statemachine.StateFailed)
	case statemachine.StateEvidenceCollected:
		_ = pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered)
		_ = pfsm.TransitionTo(ctx, statemachine.StateFailed)
	case statemachine.StateCleanupOrdered:
		_ = pfsm.TransitionTo(ctx, statemachine.StateFailed)
	}
	return nil
}
