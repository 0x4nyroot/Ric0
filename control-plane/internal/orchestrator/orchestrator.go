package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

var (
	ErrNilScopeService     = errors.New("orchestrator: scope service cannot be nil")
	ErrNilTokenSigner      = errors.New("orchestrator: token signer cannot be nil")
	ErrNilJobQueue         = errors.New("orchestrator: job queue cannot be nil")
	ErrNilRunRepository    = errors.New("orchestrator: validation run repository cannot be nil")
	ErrInvalidRequest      = errors.New("orchestrator: validation request is invalid")
	ErrRunNotFound         = errors.New("orchestrator: validation run not found")
	ErrNoSessionForTarget  = errors.New("orchestrator: no active wire session found for target")
	ErrNilDispatcher       = errors.New("orchestrator: dispatcher cannot be nil")
	ErrTaskRejected        = errors.New("orchestrator: task execution rejected by runner")
)

// StartValidationRequest encapsulates parameters required to schedule a validation run.
type StartValidationRequest struct {
	CampaignID   string
	TargetID     string
	ScopeID      string
	TargetIP     string
	PluginID     string
	Priority     jobqueue.Priority
	Payload      []byte
	Parameters   map[string]string
	BundleSHA256 string
	Timeout      time.Duration
}

// StartValidationResult contains the created run metadata and cryptographic authorization claim.
type StartValidationResult struct {
	RunID            string
	CurrentState     statemachine.State
	SignedScopeToken *scope.SignedScopeToken
	CreatedAt        time.Time
}

// OrchestratorConfig configures the core Validation Orchestrator dependencies.
type OrchestratorConfig struct {
	ScopeService *scope.ScopeService
	TokenSigner  *scope.TokenSigner
	JobQueue     *jobqueue.PriorityJobQueue
	RunRepo      store.ValidationRunRepository
	Dispatcher   *WireDispatcher
	LifecycleMgr *SessionLifecycleManager
}

// Orchestrator coordinates the lifecycle of atomic security validation runs:
// Fail-Closed Scope Evaluation -> Ed25519 Token Signing -> Priority Queueing -> Dispatching -> Ingestion.
type Orchestrator struct {
	scopeSvc     *scope.ScopeService
	tokenSigner  *scope.TokenSigner
	queue        *jobqueue.PriorityJobQueue
	runRepo      store.ValidationRunRepository
	dispatcher   *WireDispatcher
	lifecycleMgr *SessionLifecycleManager

	mu         sync.RWMutex
	activeFSMs map[string]*statemachine.PersistentFSM
}

// NewOrchestrator creates a new Orchestrator instance with validated dependencies.
func NewOrchestrator(cfg OrchestratorConfig) (*Orchestrator, error) {
	if cfg.ScopeService == nil {
		return nil, ErrNilScopeService
	}
	if cfg.TokenSigner == nil {
		return nil, ErrNilTokenSigner
	}
	if cfg.JobQueue == nil {
		return nil, ErrNilJobQueue
	}
	if cfg.RunRepo == nil {
		return nil, ErrNilRunRepository
	}

	return &Orchestrator{
		scopeSvc:     cfg.ScopeService,
		tokenSigner:  cfg.TokenSigner,
		queue:        cfg.JobQueue,
		runRepo:      cfg.RunRepo,
		dispatcher:   cfg.Dispatcher,
		lifecycleMgr: cfg.LifecycleMgr,
		activeFSMs:   make(map[string]*statemachine.PersistentFSM),
	}, nil
}

// SetLifecycleManager configures or updates the session lifecycle coordinator.
func (o *Orchestrator) SetLifecycleManager(mgr *SessionLifecycleManager) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lifecycleMgr = mgr
}

// StartValidation handles the admission and staging of a new validation task:
// 1. Persists the run in PostgreSQL (STATE_PENDING).
// 2. Evaluates fail-closed scope rules (CIDR/Time). On violation, transitions to STATE_ABORTED.
// 3. Issues Ed25519 signed scope token.
// 4. Transitions to STATE_QUEUED and enqueues job into PriorityJobQueue.
func (o *Orchestrator) StartValidation(ctx context.Context, req StartValidationRequest) (*StartValidationResult, error) {
	// Request validation
	if req.CampaignID == "" || req.TargetID == "" || req.ScopeID == "" || req.PluginID == "" {
		return nil, fmt.Errorf("%w: missing mandatory UUIDs or plugin ID", ErrInvalidRequest)
	}
	if req.TargetIP == "" || net.ParseIP(req.TargetIP) == nil {
		return nil, fmt.Errorf("%w: invalid target IP '%s'", ErrInvalidRequest, req.TargetIP)
	}
	if req.Timeout <= 0 {
		req.Timeout = 30 * time.Second
	}

	// 1. Persist validation run in database in initial STATE_PENDING
	runModel := &store.ValidationRun{
		CampaignID:   req.CampaignID,
		TargetID:     req.TargetID,
		PluginID:     req.PluginID,
		CurrentState: statemachine.StatePending,
	}

	created, err := o.runRepo.Create(ctx, runModel)
	if err != nil {
		return nil, fmt.Errorf("failed to create validation run in store: %w", err)
	}

	runID := created.ID

	// Initialize Persistent FSM
	pfsm, err := statemachine.NewPersistentFSMForRun(runID, o.runRepo)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize persistent FSM: %w", err)
	}

	o.mu.Lock()
	o.activeFSMs[runID] = pfsm
	o.mu.Unlock()

	// 2. Scope Evaluation (Fail-Closed)
	if err := pfsm.TransitionTo(ctx, statemachine.StateScopeValidating); err != nil {
		return nil, fmt.Errorf("failed state transition to scope validating: %w", err)
	}

	now := time.Now()
	if err := o.scopeSvc.EvaluateTarget(ctx, req.ScopeID, req.TargetIP, now); err != nil {
		// Kapsam ihlali (Fail-Closed): Mark as aborted and record error
		_ = o.runRepo.SetError(ctx, runID, err.Error())
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return nil, fmt.Errorf("SCOPE_VIOLATION: target %s violates scope policy: %w", req.TargetIP, err)
	}

	// 3. Issue cryptographic Ed25519 scope token
	validityDuration := req.Timeout + 5*time.Minute
	var signedToken *scope.SignedScopeToken
	if req.BundleSHA256 != "" {
		signedToken, _, err = o.tokenSigner.IssueTokenWithBundle(runID, req.ScopeID, req.TargetIP, req.PluginID, req.BundleSHA256, validityDuration)
	} else {
		signedToken, _, err = o.tokenSigner.IssueToken(runID, req.ScopeID, req.TargetIP, req.PluginID, validityDuration)
	}
	if err != nil {
		_ = o.runRepo.SetError(ctx, runID, err.Error())
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return nil, fmt.Errorf("failed to issue cryptographic scope token: %w", err)
	}

	tokenBytes, err := json.Marshal(signedToken)
	if err != nil {
		_ = o.runRepo.SetError(ctx, runID, err.Error())
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return nil, fmt.Errorf("failed to marshal signed scope token: %w", err)
	}

	// 4. Transition to STATE_QUEUED and submit to PriorityJobQueue
	if err := pfsm.TransitionTo(ctx, statemachine.StateQueued); err != nil {
		return nil, fmt.Errorf("failed state transition to queued: %w", err)
	}

	job := &jobqueue.ValidationJob{
		RunID:            runID,
		CampaignID:       req.CampaignID,
		TargetID:         req.TargetID,
		ScopeID:          req.ScopeID,
		TargetIP:         req.TargetIP,
		PluginID:         req.PluginID,
		Priority:         req.Priority,
		SignedScopeToken: tokenBytes,
		Payload:          req.Payload,
		Parameters:       req.Parameters,
		Timeout:          req.Timeout,
		CreatedAt:        created.CreatedAt,
	}

	if err := o.queue.Push(job); err != nil {
		_ = o.runRepo.SetError(ctx, runID, err.Error())
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return nil, fmt.Errorf("failed to enqueue validation job: %w", err)
	}

	return &StartValidationResult{
		RunID:            runID,
		CurrentState:     statemachine.StateQueued,
		SignedScopeToken: signedToken,
		CreatedAt:        created.CreatedAt,
	}, nil
}

// AbortValidation triggers the emergency killswitch for a given validation run.
// It removes the job from the priority queue if queued, instructs the active session
// to terminate if running, and advances the persistent FSM to STATE_ABORTED.
func (o *Orchestrator) AbortValidation(ctx context.Context, runID string, reason string) error {
	if runID == "" {
		return fmt.Errorf("%w: run ID cannot be empty", ErrInvalidRequest)
	}

	// Remove from queue if still pending execution
	_, _ = o.queue.Remove(runID)

	o.mu.RLock()
	pfsm, exists := o.activeFSMs[runID]
	o.mu.RUnlock()

	var err error
	if !exists {
		// Load from repository if not in memory cache
		pfsm, err = statemachine.LoadPersistentFSM(ctx, runID, o.runRepo)
		if err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrRunNotFound, runID, err)
		}
	}

	current := pfsm.CurrentState()
	if current == statemachine.StateCompleted || current == statemachine.StateFailed || current == statemachine.StateAborted {
		// Already in terminal state
		return nil
	}

	// Record abort reason
	abortMsg := "EMERGENCY_ABORT: " + reason
	_ = o.runRepo.SetError(ctx, runID, abortMsg)

	// Transition to aborted based on current state rules
	switch current {
	case statemachine.StatePending, statemachine.StateScopeValidating, statemachine.StateQueued:
		return pfsm.TransitionTo(ctx, statemachine.StateAborted)
	case statemachine.StateDispatched, statemachine.StateRunning:
		// Attempt cleanup before terminal abort
		_ = pfsm.TransitionTo(ctx, statemachine.StateTimeout)
		_ = pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered)
		return pfsm.TransitionTo(ctx, statemachine.StateFailed)
	case statemachine.StateEvidenceCollected, statemachine.StateCleanupOrdered:
		return pfsm.TransitionTo(ctx, statemachine.StateFailed)
	default:
		return nil
	}
}

// GetRunFSM returns the PersistentFSM managing a validation run.
func (o *Orchestrator) GetRunFSM(runID string) (*statemachine.PersistentFSM, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	fsm, exists := o.activeFSMs[runID]
	return fsm, exists
}

// ExecuteJob dispatches a ValidationJob to the connected Runner via active Wire Protocol v3 session:
// 1. Locates active WireSession for job.TargetIP.
// 2. Advances FSM to STATE_DISPATCHED.
// 3. Encrypts and transmits FRAME_TASK_ASSIGN with signed scope token and payload.
// 4. Awaits FRAME_TASK_ACK and advances FSM to STATE_RUNNING (or STATE_ABORTED on rejection).
func (o *Orchestrator) ExecuteJob(ctx context.Context, job *jobqueue.ValidationJob) error {
	if job == nil || job.RunID == "" {
		return fmt.Errorf("%w: job or run ID is empty", ErrInvalidRequest)
	}

	if o.dispatcher == nil {
		return ErrNilDispatcher
	}

	// 1. Locate active idle wire session for target IP (supporting NAT multi-worker isolation)
	session, acquired := o.dispatcher.FindIdleSessionByIP(job.TargetIP)
	if acquired {
		defer session.Release()
	} else {
		var ok bool
		session, ok = o.dispatcher.FindSessionByIP(job.TargetIP)
		if !ok {
			o.mu.RLock()
			pfsm, exists := o.activeFSMs[job.RunID]
			o.mu.RUnlock()
			if exists {
				_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
			} else if loaded, err := statemachine.LoadPersistentFSM(ctx, job.RunID, o.runRepo); err == nil {
				_ = loaded.TransitionTo(ctx, statemachine.StateAborted)
			}
			_ = o.runRepo.SetError(ctx, job.RunID, fmt.Sprintf("target %s has no active runner connection", job.TargetIP))
			return fmt.Errorf("%w: target %s has no active runner connection", ErrNoSessionForTarget, job.TargetIP)
		}
	}

	// Get or load FSM
	o.mu.RLock()
	pfsm, exists := o.activeFSMs[job.RunID]
	o.mu.RUnlock()

	var err error
	if !exists {
		pfsm, err = statemachine.LoadPersistentFSM(ctx, job.RunID, o.runRepo)
		if err != nil {
			return fmt.Errorf("%w: %s (%v)", ErrRunNotFound, job.RunID, err)
		}
		o.mu.Lock()
		o.activeFSMs[job.RunID] = pfsm
		o.mu.Unlock()
	}

	// 2. Advance FSM to STATE_DISPATCHED
	if err := pfsm.TransitionTo(ctx, statemachine.StateDispatched); err != nil {
		return fmt.Errorf("failed transition to dispatched: %w", err)
	}

	// 3. Send TaskAssign
	taskPayload := &protocol.TaskAssignPayload{
		TaskID:           job.RunID,
		ScopeID:          job.ScopeID,
		PluginID:         job.PluginID,
		PayloadType:      "script",
		PayloadData:      job.Payload,
		Parameters:       job.Parameters,
		TimeoutSeconds:   int64(job.Timeout.Seconds()),
		SignedScopeToken: job.SignedScopeToken,
	}

	if err := session.SendTaskAssign(taskPayload); err != nil {
		_ = o.runRepo.SetError(ctx, job.RunID, fmt.Sprintf("failed sending task assign: %v", err))
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return fmt.Errorf("failed to send task assign frame: %w", err)
	}

	// 4. Await FRAME_TASK_ACK
	ack, err := session.ReceiveTaskAck()
	if err != nil {
		_ = o.runRepo.SetError(ctx, job.RunID, fmt.Sprintf("failed receiving task ack: %v", err))
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return fmt.Errorf("failed receiving task ack from runner: %w", err)
	}

	if ack.Status != "ACCEPTED" {
		errMsg := ack.ErrorMessage
		if errMsg == "" {
			errMsg = "task execution rejected by runner without error message"
		}
		_ = o.runRepo.SetError(ctx, job.RunID, errMsg)
		_ = pfsm.TransitionTo(ctx, statemachine.StateAborted)
		return fmt.Errorf("%w: %s", ErrTaskRejected, errMsg)
	}

	// 5. Advance FSM to STATE_RUNNING
	if err := pfsm.TransitionTo(ctx, statemachine.StateRunning); err != nil {
		return fmt.Errorf("failed transition to running: %w", err)
	}

	o.mu.RLock()
	mgr := o.lifecycleMgr
	o.mu.RUnlock()

	if mgr != nil {
		if _, err := mgr.CoordinateRunLifecycle(ctx, job.RunID, pfsm, session); err != nil {
			return fmt.Errorf("session lifecycle coordination failed: %w", err)
		}
	}

	return nil
}

// HandleJob satisfies the jobqueue.JobHandler interface, forwarding jobs to ExecuteJob.
func (o *Orchestrator) HandleJob(ctx context.Context, job *jobqueue.ValidationJob) error {
	return o.ExecuteJob(ctx, job)
}

