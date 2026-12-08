package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/webprobe"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"github.com/rric00/control-plane/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	defaultMasterListenAddr    = "127.0.0.1:9443"
	defaultHeartbeatInterval   = 5 * time.Second
	defaultStaleSlaveTimeout   = 20 * time.Second
	defaultTaskTimeout         = 45 * time.Second
	maxCampaignConcurrency     = 64
	defaultCampaignConcurrency = 8
)

func clampInt32(n int) int32 {
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	if n < math.MinInt32 {
		return math.MinInt32
	}
	return int32(n) // #nosec G115 - clamped to [math.MinInt32, math.MaxInt32]
}

// MasterConfig configures the Master Control Plane gRPC mTLS cluster coordinator.
type MasterConfig struct {
	MasterID          string
	ListenAddr        string
	TLS               ClusterTLSConfig
	Repos             *store.Repositories
	ScopeSvc          *scope.ScopeService
	RevocationSvc     *scope.RevocationService
	LedgerSvc         *evidence.LedgerService
	EvidenceIngester  *evidence.EvidenceIngester
	WormStreamer      *evidence.StreamingIngester
	TokenSigner       *scope.TokenSigner
	ScopeKeyFile      string
	SyncScopeKeys     bool
	DBPort            int
	CheckDB           func(context.Context) bool
	HeartbeatInterval time.Duration
	StaleSlaveTimeout time.Duration
}

type connectedSlave struct {
	mu            sync.RWMutex
	hello         *ricov3.SlaveHello
	stream        ricov3.MasterClusterService_ConnectSlaveServer
	sendMu        sync.Mutex
	connectedAt   time.Time
	lastHeartbeat time.Time
	activeTasks   int32
	runners       []*ricov3.RunnerInfo
	done          chan struct{}
}

func (cs *connectedSlave) send(env *ricov3.MasterEnvelope) error {
	cs.sendMu.Lock()
	defer cs.sendMu.Unlock()
	return cs.stream.Send(env)
}

func (cs *connectedSlave) snapshot(staleWindow time.Duration, now time.Time) *ricov3.SlaveStatus {
	cs.mu.RLock()
	defer cs.mu.RUnlock()

	runnersCopy := make([]*ricov3.RunnerInfo, 0, len(cs.runners))
	for _, r := range cs.runners {
		if r == nil {
			continue
		}
		cp, ok := proto.Clone(r).(*ricov3.RunnerInfo)
		if !ok || cp == nil {
			continue
		}
		runnersCopy = append(runnersCopy, cp)
	}
	caps := append([]string(nil), cs.hello.GetCapabilities()...)
	healthy := now.Sub(cs.lastHeartbeat) <= staleWindow
	return &ricov3.SlaveStatus{
		SlaveId:           cs.hello.GetSlaveId(),
		Zone:              cs.hello.GetZone(),
		Region:            cs.hello.GetRegion(),
		WireListenAddr:    cs.hello.GetWireListenAddr(),
		Healthy:           healthy,
		ConnectedAtUnix:   cs.connectedAt.Unix(),
		LastHeartbeatUnix: cs.lastHeartbeat.Unix(),
		ActiveTasks:       cs.activeTasks,
		Capabilities:      caps,
		Runners:           runnersCopy,
	}
}

type pendingRemoteTask struct {
	slaveID    string
	ch         chan *ricov3.TaskEvidenceResult
	statusFn   func(string)
	resultOnce sync.Once
}

func (p *pendingRemoteTask) deliver(res *ricov3.TaskEvidenceResult) {
	p.resultOnce.Do(func() {
		p.ch <- res
		close(p.ch)
	})
}

type pendingRevokeWaiter struct {
	ch chan *ricov3.ScopeRevokeAckMsg
}

// MasterServer coordinates Global Scope Authority, Ed25519 task authorization,
// Port 5099 / WORM persistence, and gRPC HTTP/2 + mTLS scheduling across Slave Control Planes.
type MasterServer struct {
	ricov3.UnimplementedMasterClusterServiceServer

	cfg              MasterConfig
	repos            *store.Repositories
	scopeSvc         *scope.ScopeService
	revocationSvc    *scope.RevocationService
	ledgerSvc        *evidence.LedgerService
	evidenceIngester *evidence.EvidenceIngester
	tokenSigner      *scope.TokenSigner

	grpcServer *grpc.Server
	listener   net.Listener
	started    atomic.Bool

	mu              sync.RWMutex
	slaves          map[string]*connectedSlave
	pendingTasks    map[string]*pendingRemoteTask
	revokeWaiters   map[string]*pendingRevokeWaiter
	reservedRunners map[string]int // sessionID -> in-flight reservation count
	campaignMu      sync.Mutex
	adhocCampaigns  map[string]string // scopeID -> campaignID
}

// NewMasterServer initializes the Master Control Plane with fail-closed DB port 5099,
// Ed25519 scope signer, and WORM ledger services.
func NewMasterServer(cfg MasterConfig) (*MasterServer, error) {
	if cfg.Repos == nil {
		return nil, errors.New("cluster master: Repos cannot be nil")
	}
	if cfg.DBPort == 0 {
		cfg.DBPort = store.DefaultDBPort
	}
	if cfg.DBPort != store.DefaultDBPort {
		return nil, fmt.Errorf("GEMINI.md policy violation: master DB port must strictly be %d, got %d", store.DefaultDBPort, cfg.DBPort)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultMasterListenAddr
	}
	if cfg.MasterID == "" {
		if host, err := os.Hostname(); err == nil && host != "" {
			cfg.MasterID = "master-" + host
		} else {
			cfg.MasterID = "master-primary"
		}
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultHeartbeatInterval
	}
	if cfg.StaleSlaveTimeout <= 0 {
		cfg.StaleSlaveTimeout = defaultStaleSlaveTimeout
	}

	signer := cfg.TokenSigner
	if signer == nil {
		if strings.TrimSpace(cfg.ScopeKeyFile) != "" ||
			strings.TrimSpace(os.Getenv("RICO_MASTER_SCOPE_KEY")) != "" ||
			strings.TrimSpace(os.Getenv("RICO_MASTER_PRIVATE_KEY")) != "" ||
			strings.TrimSpace(os.Getenv("RICO_SCOPE_KEY_FILE")) != "" {
			var err error
			signer, _, err = scope.ResolveTokenSigner(cfg.ScopeKeyFile, false)
			if err != nil {
				return nil, fmt.Errorf("cluster master: failed loading persistent Ed25519 signer: %w", err)
			}
		} else {
			var err error
			signer, err = scope.GenerateTokenSigner()
			if err != nil {
				return nil, fmt.Errorf("cluster master: failed generating Ed25519 signer: %w", err)
			}
		}
	}

	scopeSvc := cfg.ScopeSvc
	if scopeSvc == nil {
		scopeSvc = scope.NewScopeService(cfg.Repos.Scopes, nil)
	}
	if cfg.SyncScopeKeys && cfg.Repos.Scopes != nil {
		syncCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, syncErr := scopeSvc.SyncSigningPubkeys(syncCtx, signer.PublicKeyHex())
		cancel()
		if syncErr != nil {
			return nil, fmt.Errorf("cluster master: failed syncing scopes.signing_pubkey: %w", syncErr)
		}
	}

	ledgerSvc := cfg.LedgerSvc
	if ledgerSvc == nil {
		ledgerSvc = evidence.NewLedgerService(cfg.Repos.AuditLedger)
	}

	ingester := cfg.EvidenceIngester
	if ingester == nil {
		if cfg.WormStreamer != nil {
			ingester = evidence.NewEvidenceIngesterWithStreamer(cfg.Repos.Evidence, ledgerSvc, cfg.WormStreamer)
		} else {
			ingester = evidence.NewEvidenceIngester(cfg.Repos.Evidence, ledgerSvc)
		}
	}

	revSvc := cfg.RevocationSvc
	if revSvc == nil && cfg.Repos.ScopeRevocations != nil {
		var err error
		revSvc, err = scope.NewRevocationService(cfg.Repos.ScopeRevocations, signer.PrivateKey(), nil)
		if err != nil {
			return nil, fmt.Errorf("cluster master: failed initializing revocation service: %w", err)
		}
	}

	return &MasterServer{
		cfg:              cfg,
		repos:            cfg.Repos,
		scopeSvc:         scopeSvc,
		revocationSvc:    revSvc,
		ledgerSvc:        ledgerSvc,
		evidenceIngester: ingester,
		tokenSigner:      signer,
		slaves:           make(map[string]*connectedSlave),
		pendingTasks:     make(map[string]*pendingRemoteTask),
		revokeWaiters:    make(map[string]*pendingRevokeWaiter),
		reservedRunners:  make(map[string]int),
		adhocCampaigns:   make(map[string]string),
	}, nil
}

// Start binds the TLS 1.3 mTLS gRPC listener and begins accepting Slave and MCP connections.
func (m *MasterServer) Start() error {
	if !m.started.CompareAndSwap(false, true) {
		return errors.New("cluster master already started")
	}

	creds, err := LoadServerTLSCredentials(m.cfg.TLS)
	if err != nil {
		m.started.Store(false)
		return fmt.Errorf("cluster master failed to load mTLS credentials: %w", err)
	}

	lis, err := net.Listen("tcp", m.cfg.ListenAddr)
	if err != nil {
		m.started.Store(false)
		return fmt.Errorf("cluster master failed listening on %s: %w", m.cfg.ListenAddr, err)
	}

	srv := grpc.NewServer(grpc.Creds(creds))
	ricov3.RegisterMasterClusterServiceServer(srv, m)

	m.mu.Lock()
	m.listener = lis
	m.grpcServer = srv
	m.mu.Unlock()

	go func() {
		_ = srv.Serve(lis)
	}()

	return nil
}

// Stop gracefully closes Slave streams (with a bounded drain window) and stops the Master gRPC server.
func (m *MasterServer) Stop() {
	m.mu.Lock()
	srv := m.grpcServer
	lis := m.listener
	m.grpcServer = nil
	m.listener = nil
	m.mu.Unlock()

	if srv != nil {
		stopped := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(200 * time.Millisecond):
			srv.Stop()
			<-stopped
		}
	}
	if lis != nil {
		_ = lis.Close()
	}
	m.started.Store(false)
}

// Addr returns the bound gRPC address.
func (m *MasterServer) Addr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.listener != nil {
		return m.listener.Addr().String()
	}
	return m.cfg.ListenAddr
}

// TokenSigner returns Master's Global Scope Authority Ed25519 signer.
func (m *MasterServer) TokenSigner() *scope.TokenSigner {
	return m.tokenSigner
}

// ScopeSvc returns Master's ScopeService.
func (m *MasterServer) ScopeSvc() *scope.ScopeService {
	return m.scopeSvc
}

// Repos returns Master's store repositories.
func (m *MasterServer) Repos() *store.Repositories {
	return m.repos
}

// ConnectSlave handles the persistent bidirectional gRPC stream initiated outbound by each Slave Control Plane.
func (m *MasterServer) ConnectSlave(stream ricov3.MasterClusterService_ConnectSlaveServer) error {
	firstEnv, err := stream.Recv()
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "failed receiving initial SlaveHello: %v", err)
	}
	hello := firstEnv.GetHello()
	if hello == nil || strings.TrimSpace(hello.GetSlaveId()) == "" || strings.TrimSpace(hello.GetZone()) == "" {
		return status.Error(codes.InvalidArgument, "ConnectSlave requires SlaveHello with non-empty slave_id and zone")
	}

	now := time.Now()
	cs := &connectedSlave{
		hello:         hello,
		stream:        stream,
		connectedAt:   now,
		lastHeartbeat: now,
		runners:       hello.GetConnectedRunners(),
		done:          make(chan struct{}),
	}

	m.mu.Lock()
	prev := m.slaves[hello.GetSlaveId()]
	m.slaves[hello.GetSlaveId()] = cs
	m.mu.Unlock()
	if prev != nil {
		select {
		case <-prev.done:
		default:
			close(prev.done)
		}
	}

	defer func() {
		m.mu.Lock()
		if current := m.slaves[hello.GetSlaveId()]; current == cs {
			delete(m.slaves, hello.GetSlaveId())
		}
		m.mu.Unlock()
		close(cs.done)
		m.failTasksForDisconnectedSlave(hello.GetSlaveId())
	}()

	var revokedIDs []string
	if m.repos.ScopeRevocations != nil {
		if recent, rErr := m.repos.ScopeRevocations.ListRecentRevocations(stream.Context(), 200); rErr == nil {
			for _, rec := range recent {
				revokedIDs = append(revokedIDs, rec.TaskID)
			}
		}
	}

	welcome := &ricov3.MasterEnvelope{
		Body: &ricov3.MasterEnvelope_Welcome{
			Welcome: &ricov3.MasterWelcome{
				MasterId:                 m.cfg.MasterID,
				MasterScopeEd25519Pubkey: append([]byte(nil), m.tokenSigner.PublicKey()...),
				HeartbeatIntervalSeconds: int32(m.cfg.HeartbeatInterval.Seconds()),
				ActiveRevokedTaskIds:     revokedIDs,
				AcceptedAtUnix:           now.Unix(),
			},
		},
	}
	if err := cs.send(welcome); err != nil {
		return status.Errorf(codes.Unavailable, "failed sending MasterWelcome: %v", err)
	}

	for {
		env, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled {
				return nil
			}
			return err
		}

		switch body := env.GetBody().(type) {
		case *ricov3.SlaveEnvelope_Heartbeat:
			hb := body.Heartbeat
			cs.mu.Lock()
			cs.lastHeartbeat = time.Now()
			cs.activeTasks = hb.GetActiveTasks()
			cs.runners = hb.GetConnectedRunners()
			cs.mu.Unlock()

		case *ricov3.SlaveEnvelope_TaskStatus:
			st := body.TaskStatus
			m.mu.RLock()
			pt := m.pendingTasks[st.GetTaskId()]
			m.mu.RUnlock()
			if pt != nil && pt.statusFn != nil {
				pt.statusFn(st.GetState())
			}

		case *ricov3.SlaveEnvelope_TaskResult:
			res := body.TaskResult
			m.mu.RLock()
			pt := m.pendingTasks[res.GetTaskId()]
			m.mu.RUnlock()
			if pt != nil {
				pt.deliver(res)
			}

		case *ricov3.SlaveEnvelope_RevokeAck:
			ack := body.RevokeAck
			waitKey := ack.GetTaskId() + ":" + ack.GetSlaveId()
			m.mu.RLock()
			waiter := m.revokeWaiters[waitKey]
			m.mu.RUnlock()
			if waiter != nil {
				select {
				case waiter.ch <- ack:
				default:
				}
			}
		}
	}
}

func (m *MasterServer) failTasksForDisconnectedSlave(slaveID string) {
	m.mu.RLock()
	var impacted []*pendingRemoteTask
	for _, pt := range m.pendingTasks {
		if pt.slaveID == slaveID {
			impacted = append(impacted, pt)
		}
	}
	m.mu.RUnlock()

	for _, pt := range impacted {
		pt.deliver(&ricov3.TaskEvidenceResult{
			SlaveId:      slaveID,
			Success:      false,
			ErrorMessage: fmt.Sprintf("slave '%s' disconnected while task was in flight", slaveID),
		})
	}
}

// ExecuteRemoteTask validates scope fail-closed, signs an Ed25519 scope token on Master,
// dispatches the task to a matching Slave over mTLS gRPC, verifies C Runner evidence attestation,
// and persists artifacts + WORM ledger blocks on Port 5099.
func (m *MasterServer) ExecuteRemoteTask(ctx context.Context, req *ricov3.RemoteTaskRequest) (*ricov3.RemoteTaskResponse, error) {
	if req == nil || strings.TrimSpace(req.GetScopeId()) == "" || strings.TrimSpace(req.GetPluginId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "ExecuteRemoteTask requires non-empty scope_id and plugin_id")
	}

	targetHost := strings.TrimSpace(req.GetTargetHost())
	runnerTargetIP := strings.TrimSpace(req.GetRunnerTargetIp())
	if targetHost == "" && runnerTargetIP == "" {
		return nil, status.Error(codes.InvalidArgument, "ExecuteRemoteTask requires target_host or runner_target_ip")
	}

	timeout := time.Duration(req.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 {
		timeout = defaultTaskTimeout
	}

	// 0. Fail-closed Multi-Tenant Workspace isolation check (when caller specifies tenant workspace_id)
	if _, err := m.enforceTenantWorkspace(ctx, req.GetScopeId(), req.GetWorkspaceId()); err != nil {
		return nil, err
	}

	// 1. Pre-normalize target and select eligible healthy Slave (and Runner for C probes)
	slaveLocal := IsSlaveLocalTaskPlugin(req.GetPluginId())
	var (
		scopeTargetStr string
		targetIPForDB  string
		slaveWebHost   string
		slaveWebPort   int
		cs             *connectedSlave
		runnerInfo     *ricov3.RunnerInfo
		releaseRunner  func()
		runnerIP       string
	)
	now := time.Now()

	if slaveLocal {
		var valErr error
		slaveWebHost, slaveWebPort, scopeTargetStr, targetIPForDB, valErr = validateSlaveWebTaskTarget(req.GetPluginId(), targetHost, req.GetParameters())
		if valErr != nil {
			return nil, status.Errorf(codes.PermissionDenied, "%v", valErr)
		}
		// 2. Fail-closed Global Scope Evaluation BEFORE selecting or dispatching to Slave
		if err := m.scopeSvc.EvaluateTarget(ctx, req.GetScopeId(), scopeTargetStr, now); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "%v", err)
		}
		var pickErr error
		cs, pickErr = m.pickEligibleSlaveForSlaveTask(req.GetZone(), req.GetSlaveId())
		if pickErr != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "%v", pickErr)
		}
		releaseRunner = func() {}
		runnerIP = firstNonEmpty(targetIPForDB, "0.0.0.0")
		if targetIPForDB == "" {
			targetIPForDB = "127.0.0.1"
		}
		targetHost = slaveWebHost
	} else {
		scopeTargetStr, targetIPForDB = normalizeScopeTarget(targetHost, req.GetParameters())
		var pickErr error
		cs, runnerInfo, releaseRunner, pickErr = m.waitForEligibleSlave(ctx, req.GetZone(), req.GetSlaveId(), runnerTargetIP, targetIPForDB, 2*time.Second)
		if pickErr != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "%v", pickErr)
		}

		runnerPeerIP := ""
		var runnerLocalIPs []string
		if runnerInfo != nil {
			runnerPeerIP = strings.TrimSpace(runnerInfo.GetRunnerIp())
			runnerLocalIPs = runnerInfo.GetLocalIps()
		}
		if runnerPeerIP == "" && len(runnerLocalIPs) == 0 {
			runnerPeerIP = "127.0.0.1"
		}

		// 2. Fail-closed Global Scope Evaluation on both target_host and executing runner (SNAT/NAT-aware local NIC binding)
		if scopeTargetStr != "" {
			if err := m.scopeSvc.EvaluateTarget(ctx, req.GetScopeId(), scopeTargetStr, now); err != nil {
				releaseRunner()
				return nil, status.Errorf(codes.PermissionDenied, "%v", err)
			}
		}
		runnerBindIP, _, evalErr := m.scopeSvc.EvaluateRunnerHost(ctx, req.GetScopeId(), runnerPeerIP, runnerLocalIPs, firstNonEmpty(runnerTargetIP, targetIPForDB), now)
		if evalErr != nil {
			releaseRunner()
			return nil, status.Errorf(codes.PermissionDenied, "%v", evalErr)
		}
		runnerIP = firstNonEmpty(runnerBindIP, runnerPeerIP)

		if targetIPForDB == "" {
			targetIPForDB = runnerIP
		}
	}
	defer releaseRunner()

	// 3. Persist ValidationRun in Store (Port 5099 PostgreSQL or memory store) + initialize PersistentFSM
	targetOS := "linux"
	if req.GetParameters() != nil && strings.EqualFold(strings.TrimSpace(req.GetParameters()["target_os"]), "windows") {
		targetOS = "windows"
	}
	campaignID, targetID, err := m.ensureCampaignAndTarget(ctx, req.GetCampaignId(), req.GetScopeId(), targetIPForDB, targetHost, targetOS)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed preparing campaign/target records: %v", err)
	}

	run, err := m.repos.ValidationRuns.Create(ctx, &store.ValidationRun{
		CampaignID:   campaignID,
		TargetID:     targetID,
		PluginID:     req.GetPluginId(),
		CurrentState: statemachine.StatePending,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed persisting validation run: %v", err)
	}
	runID := run.ID

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, m.repos.ValidationRuns)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed initializing run state machine: %v", err)
	}
	if err := pfsm.TransitionTo(ctx, statemachine.StateScopeValidating); err != nil {
		return nil, status.Errorf(codes.Internal, "fsm scope transition failed: %v", err)
	}
	if err := pfsm.TransitionTo(ctx, statemachine.StateQueued); err != nil {
		return nil, status.Errorf(codes.Internal, "fsm queue transition failed: %v", err)
	}

	abortPreDispatch := func(errMsg string) {
		persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer persistCancel()
		_ = m.repos.ValidationRuns.SetError(persistCtx, runID, errMsg)
		_ = m.repos.ValidationRuns.SetFinished(persistCtx, runID, time.Now(), 0)
		_ = pfsm.TransitionTo(persistCtx, statemachine.StateAborted)
	}

	// 4. Sign Ed25519 Scope Token exclusively on Master (bound to runnerIP, plus exact host:port binding for Slave-local HTTP tasks)
	var signedToken *scope.SignedScopeToken
	if slaveLocal {
		targetBinding := computeSlaveWebTargetBinding(slaveWebHost, slaveWebPort)
		signedToken, _, err = m.tokenSigner.IssueTokenWithBundle(runID, req.GetScopeId(), runnerIP, req.GetPluginId(), targetBinding, timeout+5*time.Minute)
	} else {
		signedToken, _, err = m.tokenSigner.IssueToken(runID, req.GetScopeId(), runnerIP, req.GetPluginId(), timeout+5*time.Minute)
	}
	if err != nil {
		abortPreDispatch(err.Error())
		return nil, status.Errorf(codes.Internal, "failed signing scope token: %v", err)
	}
	tokenBytes, err := json.Marshal(signedToken)
	if err != nil {
		abortPreDispatch(err.Error())
		return nil, status.Errorf(codes.Internal, "failed marshaling scope token: %v", err)
	}

	// 5. Register waiter and dispatch ExecuteTaskOrder to selected Slave over mTLS gRPC
	var statusMu sync.Mutex
	var movedToRunning bool
	pt := &pendingRemoteTask{
		slaveID: cs.hello.GetSlaveId(),
		ch:      make(chan *ricov3.TaskEvidenceResult, 1),
		statusFn: func(st string) {
			if st == "RUNNING" {
				statusMu.Lock()
				if !movedToRunning && pfsm.CurrentState() == statemachine.StateDispatched {
					runCtx, runCancel := context.WithTimeout(context.Background(), 3*time.Second)
					if pfsm.TransitionTo(runCtx, statemachine.StateRunning) == nil {
						movedToRunning = true
					}
					runCancel()
				}
				statusMu.Unlock()
			}
		},
	}

	m.mu.Lock()
	m.pendingTasks[runID] = pt
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.pendingTasks, runID)
		m.mu.Unlock()
	}()

	if err := pfsm.TransitionTo(ctx, statemachine.StateDispatched); err != nil {
		abortPreDispatch(err.Error())
		return nil, status.Errorf(codes.Internal, "fsm dispatch transition failed: %v", err)
	}

	params := copyParamsWithTarget(req.GetParameters(), targetHost)
	if slaveLocal && slaveWebPort > 0 {
		params["target_port"] = strconv.Itoa(slaveWebPort)
	}
	if runnerInfo != nil && runnerInfo.GetSessionId() != "" {
		params["__rico_runner_session_id"] = runnerInfo.GetSessionId()
	}
	order := &ricov3.MasterEnvelope{
		Body: &ricov3.MasterEnvelope_ExecuteTask{
			ExecuteTask: &ricov3.ExecuteTaskOrder{
				TaskId:            runID,
				ScopeId:           req.GetScopeId(),
				PluginId:          req.GetPluginId(),
				TargetHost:        targetHost,
				RunnerTargetIp:    runnerIP,
				Parameters:        params,
				SignedScopeToken:  tokenBytes,
				TimeoutSeconds:    int64(timeout.Seconds()),
				TerminateAfterRun: req.GetTerminateAfterRun(),
			},
		},
	}

	if err := cs.send(order); err != nil {
		persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer persistCancel()
		statusMu.Lock()
		_ = m.repos.ValidationRuns.SetError(persistCtx, runID, err.Error())
		_ = advanceRunToTerminal(persistCtx, pfsm, m.repos.ValidationRuns, false, false, 0, err.Error())
		statusMu.Unlock()
		return nil, status.Errorf(codes.Unavailable, "failed sending ExecuteTaskOrder to slave '%s': %v", cs.hello.GetSlaveId(), err)
	}

	waitTimer := time.NewTimer(timeout + 15*time.Second)
	defer waitTimer.Stop()

	var taskRes *ricov3.TaskEvidenceResult
	select {
	case taskRes = <-pt.ch:
	case <-waitTimer.C:
		_ = cs.send(buildRevokeEnvelope(runID, req.GetScopeId(), "master timeout", m.tokenSigner))
		persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer persistCancel()
		statusMu.Lock()
		_ = m.repos.ValidationRuns.SetError(persistCtx, runID, "timeout awaiting remote runner evidence")
		_ = advanceRunToTerminal(persistCtx, pfsm, m.repos.ValidationRuns, false, false, 0, "timeout awaiting remote runner evidence")
		statusMu.Unlock()
		return nil, status.Errorf(codes.DeadlineExceeded, "task %s timed out waiting for slave '%s'", runID, cs.hello.GetSlaveId())
	case <-ctx.Done():
		_ = cs.send(buildRevokeEnvelope(runID, req.GetScopeId(), "caller context canceled", m.tokenSigner))
		persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer persistCancel()
		statusMu.Lock()
		_ = m.repos.ValidationRuns.SetError(persistCtx, runID, ctx.Err().Error())
		_ = advanceRunToTerminal(persistCtx, pfsm, m.repos.ValidationRuns, false, false, 0, ctx.Err().Error())
		statusMu.Unlock()
		return nil, status.FromContextError(ctx.Err()).Err()
	}

	// 6. Verify SHA-256 + Ed25519 Ephemeral Attestation & ingest to Port 5099 + WORM Ledger
	persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer persistCancel()
	attestOK, shaHex, ledgerHash, dbPersisted, ingestErr := m.verifyAndPersistEvidence(persistCtx, runID, req.GetPluginId(), taskRes)
	finalSuccess := taskRes.GetSuccess() && ingestErr == nil
	finalErr := taskRes.GetErrorMessage()
	if ingestErr != nil {
		if finalErr != "" {
			finalErr += "; "
		}
		finalErr += ingestErr.Error()
	}

	statusMu.Lock()
	_ = advanceRunToTerminal(persistCtx, pfsm, m.repos.ValidationRuns, finalSuccess, taskRes.GetCleanupSuccessful() && taskRes.GetResidualZero(), int(taskRes.GetDurationMs()), finalErr)
	statusMu.Unlock()

	return &ricov3.RemoteTaskResponse{
		RunId:               runID,
		TaskId:              runID,
		SlaveId:             cs.hello.GetSlaveId(),
		Zone:                cs.hello.GetZone(),
		RunnerSessionId:     taskRes.GetRunnerSessionId(),
		RunnerIp:            firstNonEmpty(runnerIP, taskRes.GetRunnerIp()),
		State:               string(pfsm.CurrentState()),
		Success:             finalSuccess,
		CleanupSuccessful:   taskRes.GetCleanupSuccessful(),
		ResidualZero:        taskRes.GetResidualZero(),
		AttestationVerified: attestOK,
		Sha256Checksum:      shaHex,
		EvidenceJson:        taskRes.GetEvidenceJson(),
		LedgerBlockHash:     ledgerHash,
		DbPersisted:         dbPersisted,
		DurationMs:          taskRes.GetDurationMs(),
		ErrorMessage:        finalErr,
	}, nil
}

// RunRemoteCampaign shards a multi-target / multi-plugin campaign concurrently across regional Slaves.
func (m *MasterServer) RunRemoteCampaign(ctx context.Context, req *ricov3.RemoteCampaignRequest) (*ricov3.RemoteCampaignResponse, error) {
	if req == nil || strings.TrimSpace(req.GetScopeId()) == "" || len(req.GetPluginIds()) == 0 || len(req.GetTargets()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "RunRemoteCampaign requires scope_id, plugin_ids, and targets")
	}

	startTime := time.Now()
	conc := int(req.GetMaxConcurrency())
	if conc <= 0 {
		conc = defaultCampaignConcurrency
	}
	if conc > maxCampaignConcurrency {
		conc = maxCampaignConcurrency
	}

	campaignID := strings.TrimSpace(req.GetCampaignId())
	if campaignID == "" {
		sc, err := m.enforceTenantWorkspace(ctx, req.GetScopeId(), req.GetWorkspaceId())
		if err != nil {
			return nil, err
		}
		wsID, err := m.ensureWorkspace(ctx, sc.WorkspaceID)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed resolving workspace: %v", err)
		}
		name := strings.TrimSpace(req.GetName())
		if name == "" {
			name = "cluster-campaign-" + time.Now().UTC().Format("20060102-150405")
		}
		if len(name) > 128 {
			name = name[:128]
		}
		camp, err := m.repos.Campaigns.Create(ctx, &store.Campaign{
			WorkspaceID:  wsID,
			Name:         name,
			MitreProfile: req.GetTactic(),
			Status:       store.CampaignStatusActive,
		})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed creating campaign: %v", err)
		}
		campaignID = camp.ID
	}

	baseParams := make(map[string]string, len(req.GetParameters()))
	var itemParamOverrides []map[string]string
	for k, v := range req.GetParameters() {
		if k == ParamCampaignItemParamsJSON {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				continue
			}
			if len(trimmed) > 512*1024 {
				return nil, status.Errorf(codes.InvalidArgument, "%s exceeds maximum size (512 KiB)", ParamCampaignItemParamsJSON)
			}
			if err := json.Unmarshal([]byte(trimmed), &itemParamOverrides); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "malformed %s JSON: %v", ParamCampaignItemParamsJSON, err)
			}
			continue
		}
		baseParams[k] = v
	}

	type workItem struct {
		target    *ricov3.CampaignTargetSpec
		pluginID  string
		pluginIdx int
	}
	var items []workItem
	for _, tgt := range req.GetTargets() {
		for pIdx, pid := range req.GetPluginIds() {
			items = append(items, workItem{target: tgt, pluginID: pid, pluginIdx: pIdx})
		}
	}

	sem := make(chan struct{}, conc)
	results := make([]*ricov3.RemoteTaskResponse, len(items))
	var wg sync.WaitGroup

	for idx, item := range items {
		wg.Add(1)
		go func(i int, w workItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i] = &ricov3.RemoteTaskResponse{
					State:        string(statemachine.StateAborted),
					ErrorMessage: ctx.Err().Error(),
				}
				return
			}

			taskParams := make(map[string]string, len(baseParams)+6)
			for k, v := range baseParams {
				taskParams[k] = v
			}
			if w.pluginIdx < len(itemParamOverrides) {
				for k, v := range itemParamOverrides[w.pluginIdx] {
					if strings.HasPrefix(k, "__rico_") || k == "target_host" || k == "target" {
						continue
					}
					taskParams[k] = v
				}
			}

			taskReq := &ricov3.RemoteTaskRequest{
				CampaignId:        campaignID,
				ScopeId:           req.GetScopeId(),
				PluginId:          w.pluginID,
				TargetHost:        w.target.GetTargetHost(),
				RunnerTargetIp:    w.target.GetRunnerTargetIp(),
				Zone:              w.target.GetZone(),
				SlaveId:           w.target.GetSlaveId(),
				Parameters:        taskParams,
				TimeoutSeconds:    req.GetTimeoutSeconds(),
				TerminateAfterRun: req.GetTerminateAfterRun(),
				WorkspaceId:       req.GetWorkspaceId(),
			}
			resp, err := m.ExecuteRemoteTask(ctx, taskReq)
			if err != nil {
				st := string(statemachine.StateFailed)
				if strings.Contains(err.Error(), "SCOPE_VIOLATION") {
					st = string(statemachine.StateAborted)
				}
				results[i] = &ricov3.RemoteTaskResponse{
					Zone:         w.target.GetZone(),
					SlaveId:      w.target.GetSlaveId(),
					State:        st,
					Success:      false,
					ErrorMessage: err.Error(),
				}
				return
			}
			results[i] = resp
		}(idx, item)
	}
	wg.Wait()

	var completed, failed, scopeViolations int32
	dist := make(map[string]int32)
	for _, r := range results {
		if r.GetSlaveId() != "" {
			dist[r.GetSlaveId()]++
		}
		if r.GetSuccess() {
			completed++
		} else {
			failed++
			if strings.Contains(r.GetErrorMessage(), "SCOPE_VIOLATION") {
				scopeViolations++
			}
		}
	}

	finalStatus := store.CampaignStatusCompleted
	if ctx.Err() != nil {
		finalStatus = store.CampaignStatusAborted
	}

	persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer persistCancel()
	_ = m.repos.Campaigns.SetFinished(persistCtx, campaignID, time.Now())
	_ = m.repos.Campaigns.UpdateStatus(persistCtx, campaignID, finalStatus)

	return &ricov3.RemoteCampaignResponse{
		CampaignId:        campaignID,
		Status:            string(finalStatus),
		TotalRuns:         clampInt32(len(results)),
		CompletedRuns:     completed,
		FailedRuns:        failed,
		ScopeViolations:   scopeViolations,
		Results:           results,
		SlaveDistribution: dist,
		DurationMs:        time.Since(startTime).Milliseconds(),
	}, nil
}

// RevokeRemoteScope persists a signed revocation in DB (Port 5099) and fans out
// an immediate in-band killswitch order to every connected Slave Control Plane.
func (m *MasterServer) RevokeRemoteScope(ctx context.Context, req *ricov3.RemoteRevokeRequest) (*ricov3.RemoteRevokeResponse, error) {
	if req == nil || strings.TrimSpace(req.GetTaskId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "RevokeRemoteScope requires non-empty task_id")
	}
	scopeID := strings.TrimSpace(req.GetScopeId())
	if scopeID == "" {
		scopeID = "global-scope"
	}
	reason := strings.TrimSpace(req.GetReason())
	if reason == "" {
		reason = "operator emergency revocation"
	}
	revokedBy := strings.TrimSpace(req.GetRevokedBy())
	if revokedBy == "" {
		revokedBy = "cluster-master"
	}

	rev, err := m.revocationSvc.RevokeTask(ctx, req.GetTaskId(), scopeID, reason, revokedBy)
	if err != nil {
		return &ricov3.RemoteRevokeResponse{
			TaskId:       req.GetTaskId(),
			Persisted:    false,
			ErrorMessage: err.Error(),
		}, nil
	}

	env := &ricov3.MasterEnvelope{
		Body: &ricov3.MasterEnvelope_RevokeTask{
			RevokeTask: &ricov3.RevokeTaskOrder{
				TaskId:             rev.TaskID,
				ScopeId:            rev.ScopeID,
				Reason:             rev.Reason,
				RevokedAtUnixMicro: rev.RevokedAt.UnixMicro(),
				Signature:          rev.Signature,
			},
		},
	}

	m.mu.RLock()
	slavesSnapshot := make([]*connectedSlave, 0, len(m.slaves))
	for _, cs := range m.slaves {
		slavesSnapshot = append(slavesSnapshot, cs)
	}
	m.mu.RUnlock()

	var notified, sessionsRevoked int32
	var acksMu sync.Mutex
	var wg sync.WaitGroup

	for _, cs := range slavesSnapshot {
		wg.Add(1)
		go func(slave *connectedSlave) {
			defer wg.Done()
			slaveID := slave.hello.GetSlaveId()
			waitKey := rev.TaskID + ":" + slaveID
			waiter := &pendingRevokeWaiter{ch: make(chan *ricov3.ScopeRevokeAckMsg, 1)}

			m.mu.Lock()
			m.revokeWaiters[waitKey] = waiter
			m.mu.Unlock()
			defer func() {
				m.mu.Lock()
				delete(m.revokeWaiters, waitKey)
				m.mu.Unlock()
			}()

			if err := slave.send(env); err != nil {
				return
			}
			acksMu.Lock()
			notified++
			acksMu.Unlock()

			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			select {
			case ack := <-waiter.ch:
				acksMu.Lock()
				sessionsRevoked += ack.GetRevokedSessions()
				acksMu.Unlock()
			case <-timer.C:
			case <-ctx.Done():
			}
		}(cs)
	}
	wg.Wait()

	return &ricov3.RemoteRevokeResponse{
		TaskId:          rev.TaskID,
		Persisted:       true,
		SlavesNotified:  notified,
		SessionsRevoked: sessionsRevoked,
		SignatureHex:    hex.EncodeToString(rev.Signature),
	}, nil
}

// GetClusterStatus returns real-time cluster topology, slave health, connected C runners, and WORM tip.
func (m *MasterServer) GetClusterStatus(ctx context.Context, req *ricov3.ClusterStatusRequest) (*ricov3.ClusterStatusResponse, error) {
	now := time.Now()
	zoneFilter := strings.TrimSpace(req.GetZone())

	m.mu.RLock()
	slavesSnapshot := make([]*ricov3.SlaveStatus, 0, len(m.slaves))
	for _, cs := range m.slaves {
		st := cs.snapshot(m.cfg.StaleSlaveTimeout, now)
		if zoneFilter != "" && !strings.EqualFold(st.GetZone(), zoneFilter) {
			continue
		}
		slavesSnapshot = append(slavesSnapshot, st)
	}
	m.mu.RUnlock()

	sort.Slice(slavesSnapshot, func(i, j int) bool {
		return slavesSnapshot[i].GetSlaveId() < slavesSnapshot[j].GetSlaveId()
	})

	var healthyCount, runnerCount int32
	for _, st := range slavesSnapshot {
		if st.GetHealthy() {
			healthyCount++
		}
		runnerCount += clampInt32(len(st.GetRunners()))
	}

	dbConnected := true
	if m.cfg.CheckDB != nil {
		dbConnected = m.cfg.CheckDB(ctx)
	}

	wormTip := evidence.GenesisHash
	if m.repos.AuditLedger != nil {
		if latest, err := m.repos.AuditLedger.GetLatestBlock(ctx); err == nil && latest != nil && latest.CurrentBlockHash != "" {
			wormTip = latest.CurrentBlockHash
		}
	}

	return &ricov3.ClusterStatusResponse{
		MasterId:             m.cfg.MasterID,
		MasterScopePubkeyHex: hex.EncodeToString(m.tokenSigner.PublicKey()),
		MandatoryDbPort:      clampInt32(m.cfg.DBPort),
		DbConnected:          dbConnected,
		WormChainTip:         wormTip,
		TotalSlaves:          clampInt32(len(slavesSnapshot)),
		HealthySlaves:        healthyCount,
		TotalRunners:         runnerCount,
		Slaves:               slavesSnapshot,
	}, nil
}

func (m *MasterServer) enforceTenantWorkspace(ctx context.Context, scopeID, requiredWorkspaceID string) (*store.Scope, error) {
	sc, err := m.repos.Scopes.GetByID(ctx, scopeID)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "SCOPE_VIOLATION: cannot resolve scope '%s': %v", scopeID, err)
	}
	reqWS := strings.TrimSpace(requiredWorkspaceID)
	if reqWS != "" && sc.WorkspaceID != reqWS {
		return nil, status.Errorf(codes.PermissionDenied, "TENANT_ISOLATION_VIOLATION: scope '%s' does not belong to tenant workspace '%s'", scopeID, reqWS)
	}
	return sc, nil
}

func (m *MasterServer) waitForEligibleSlave(ctx context.Context, zone, slaveID, runnerTargetIP, preferredTargetIP string, maxWait time.Duration) (*connectedSlave, *ricov3.RunnerInfo, func(), error) {
	deadline := time.Now().Add(maxWait)
	for {
		cs, runnerInfo, releaseFn, allBusy, err := m.pickEligibleSlave(zone, slaveID, runnerTargetIP, preferredTargetIP)
		if err == nil {
			return cs, runnerInfo, releaseFn, nil
		}
		if !allBusy || time.Now().After(deadline) {
			return nil, nil, nil, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func runnerMatchesTargetIP(r *ricov3.RunnerInfo, filterIP string) bool {
	if filterIP == "" {
		return true
	}
	target := net.ParseIP(strings.TrimSpace(filterIP))
	if r.GetRunnerIp() == filterIP {
		return true
	}
	if target != nil {
		if p := net.ParseIP(strings.TrimSpace(r.GetRunnerIp())); p != nil && p.Equal(target) {
			return true
		}
	}
	for _, lip := range r.GetLocalIps() {
		if lip == filterIP {
			return true
		}
		if target != nil {
			if p := net.ParseIP(strings.TrimSpace(lip)); p != nil && p.Equal(target) {
				return true
			}
		}
	}
	return false
}

func (m *MasterServer) pickEligibleSlave(zone, slaveID, runnerTargetIP, preferredTargetIP string) (*connectedSlave, *ricov3.RunnerInfo, func(), bool, error) {
	now := time.Now()
	zone = strings.TrimSpace(zone)
	slaveID = strings.TrimSpace(slaveID)
	runnerTargetIP = strings.TrimSpace(runnerTargetIP)
	preferredTargetIP = strings.TrimSpace(preferredTargetIP)

	m.mu.Lock()
	defer m.mu.Unlock()

	candidates := make([]*connectedSlave, 0, len(m.slaves))
	for _, cs := range m.slaves {
		candidates = append(candidates, cs)
	}

	if len(candidates) == 0 {
		return nil, nil, nil, false, errors.New("no Slave Control Planes connected to Master")
	}

	type scored struct {
		cs          *connectedSlave
		runner      *ricov3.RunnerInfo
		active      int32
		exactTarget bool
	}
	var idleMatches []scored
	var matchedAnySlave bool
	var sawBusyRunner bool

	for _, cs := range candidates {
		cs.mu.RLock()
		healthy := now.Sub(cs.lastHeartbeat) <= m.cfg.StaleSlaveTimeout
		sid := cs.hello.GetSlaveId()
		z := cs.hello.GetZone()
		active := cs.activeTasks
		runners := make([]*ricov3.RunnerInfo, len(cs.runners))
		copy(runners, cs.runners)
		cs.mu.RUnlock()

		if !healthy {
			continue
		}
		if slaveID != "" && sid != slaveID {
			continue
		}
		if zone != "" && !strings.EqualFold(z, zone) {
			continue
		}
		matchedAnySlave = true

		for _, r := range runners {
			if r == nil {
				continue
			}
			if !runnerMatchesTargetIP(r, runnerTargetIP) {
				continue
			}
			sessID := r.GetSessionId()
			if r.GetBusy() || (sessID != "" && m.reservedRunners[sessID] > 0) {
				sawBusyRunner = true
				continue
			}
			cp, ok := proto.Clone(r).(*ricov3.RunnerInfo)
			if !ok || cp == nil {
				continue
			}
			exact := preferredTargetIP != "" && runnerMatchesTargetIP(r, preferredTargetIP)
			idleMatches = append(idleMatches, scored{
				cs:          cs,
				runner:      cp,
				active:      active + clampInt32(m.reservedRunners[sessID]),
				exactTarget: exact,
			})
		}
	}

	if len(idleMatches) == 0 {
		if sawBusyRunner {
			return nil, nil, nil, true, fmt.Errorf("matching C runners busy (zone=%q slave_id=%q runner_ip=%q)", zone, slaveID, runnerTargetIP)
		}
		if !matchedAnySlave {
			return nil, nil, nil, false, fmt.Errorf("no healthy Slave matched filter (zone=%q slave_id=%q)", zone, slaveID)
		}
		return nil, nil, nil, false, fmt.Errorf("healthy Slave matched (zone=%q slave_id=%q) but has no connected idle C runner matching IP %q", zone, slaveID, runnerTargetIP)
	}

	sort.Slice(idleMatches, func(i, j int) bool {
		if idleMatches[i].exactTarget != idleMatches[j].exactTarget {
			return idleMatches[i].exactTarget
		}
		if idleMatches[i].active != idleMatches[j].active {
			return idleMatches[i].active < idleMatches[j].active
		}
		if idleMatches[i].cs.hello.GetSlaveId() != idleMatches[j].cs.hello.GetSlaveId() {
			return idleMatches[i].cs.hello.GetSlaveId() < idleMatches[j].cs.hello.GetSlaveId()
		}
		return idleMatches[i].runner.GetSessionId() < idleMatches[j].runner.GetSessionId()
	})

	chosen := idleMatches[0]
	sessID := chosen.runner.GetSessionId()
	if sessID != "" {
		m.reservedRunners[sessID]++
	}
	var once sync.Once
	releaseFn := func() {
		once.Do(func() {
			if sessID == "" {
				return
			}
			m.mu.Lock()
			if m.reservedRunners[sessID] <= 1 {
				delete(m.reservedRunners, sessID)
			} else {
				m.reservedRunners[sessID]--
			}
			m.mu.Unlock()
		})
	}

	return chosen.cs, chosen.runner, releaseFn, false, nil
}

func hasSlaveCapability(caps []string, want string) bool {
	for _, c := range caps {
		if strings.EqualFold(strings.TrimSpace(c), want) {
			return true
		}
	}
	return false
}

// pickEligibleSlaveForSlaveTask selects the least-loaded healthy Slave Control Plane matching
// zone/slave_id and advertising "slave-http-relay" capability without requiring an idle C Runner.
func (m *MasterServer) pickEligibleSlaveForSlaveTask(zone, slaveID string) (*connectedSlave, error) {
	now := time.Now()
	zone = strings.TrimSpace(zone)
	slaveID = strings.TrimSpace(slaveID)

	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.slaves) == 0 {
		return nil, errors.New("no Slave Control Planes connected to Master")
	}

	type candidate struct {
		cs     *connectedSlave
		sid    string
		active int32
	}
	var eligible []candidate
	var sawLackingCap bool
	for _, cs := range m.slaves {
		cs.mu.RLock()
		healthy := now.Sub(cs.lastHeartbeat) <= m.cfg.StaleSlaveTimeout
		sid := cs.hello.GetSlaveId()
		z := cs.hello.GetZone()
		caps := cs.hello.GetCapabilities()
		active := cs.activeTasks
		cs.mu.RUnlock()

		if !healthy {
			continue
		}
		if slaveID != "" && sid != slaveID {
			continue
		}
		if zone != "" && !strings.EqualFold(z, zone) {
			continue
		}
		if !hasSlaveCapability(caps, CapabilitySlaveHTTPRelay) {
			sawLackingCap = true
			continue
		}
		eligible = append(eligible, candidate{cs: cs, sid: sid, active: active})
	}

	if len(eligible) == 0 {
		if sawLackingCap {
			return nil, fmt.Errorf("healthy Slave matched (zone=%q slave_id=%q) but does not advertise %q capability", zone, slaveID, CapabilitySlaveHTTPRelay)
		}
		return nil, fmt.Errorf("no healthy Slave matched filter (zone=%q slave_id=%q)", zone, slaveID)
	}

	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].active != eligible[j].active {
			return eligible[i].active < eligible[j].active
		}
		return eligible[i].sid < eligible[j].sid
	})
	return eligible[0].cs, nil
}

func (m *MasterServer) verifyAndPersistEvidence(ctx context.Context, runID, pluginID string, res *ricov3.TaskEvidenceResult) (attestOK bool, shaHex string, ledgerHash string, dbPersisted bool, err error) {
	evBytes := res.GetEvidenceJson()
	if len(evBytes) > 0 {
		sum := sha256.Sum256(evBytes)
		shaHex = hex.EncodeToString(sum[:])
		if res.GetSha256Checksum() != "" && !strings.EqualFold(res.GetSha256Checksum(), shaHex) {
			return false, shaHex, "", false, fmt.Errorf("evidence SHA-256 checksum mismatch (got %s, computed %s)", res.GetSha256Checksum(), shaHex)
		}
	} else if res.GetSha256Checksum() != "" {
		shaHex = res.GetSha256Checksum()
	} else {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%v|%s", runID, pluginID, res.GetSuccess(), res.GetErrorMessage())))
		shaHex = hex.EncodeToString(sum[:])
	}

	pubKey := res.GetAttestationPublicKey()
	sig := res.GetAttestationSignature()
	if len(pubKey) > 0 || len(sig) > 0 {
		if !protocol.VerifyEvidenceAttestation(pubKey, sig, runID, 0, shaHex) {
			return false, shaHex, "", false, evidence.ErrAttestationFailed
		}
		attestOK = true
	}

	if m.evidenceIngester != nil && len(evBytes) > 0 {
		chunk := &protocol.EvidenceChunkPayload{
			TaskID:               runID,
			ChunkIndex:           0,
			TotalChunks:          1,
			IsLastChunk:          true,
			Data:                 evBytes,
			SHA256Checksum:       shaHex,
			AttestationPublicKey: pubKey,
			AttestationSignature: sig,
		}
		if _, ingErr := m.evidenceIngester.IngestChunk(ctx, runID, chunk); ingErr != nil {
			return attestOK, shaHex, "", false, fmt.Errorf("evidence ingestion failed: %w", ingErr)
		}
		dbPersisted = true
	} else if m.ledgerSvc != nil {
		var runUUID string
		if store.IsValidUUID(runID) {
			runUUID = runID
		}
		summary := res.GetErrorMessage()
		if summary == "" {
			summary = fmt.Sprintf("plugin=%s success=%v", pluginID, res.GetSuccess())
		}
		pubHex, sigHex, attErr := m.tokenSigner.AttestDigest(shaHex)
		if attErr == nil {
			evType := "EVIDENCE_CAPTURED"
			if !res.GetSuccess() {
				evType = "RUN_FAILED"
			}
			if _, lErr := m.ledgerSvc.RecordAttestedEvent(ctx, runUUID, evType, shaHex, &summary, pubHex, sigHex); lErr == nil {
				dbPersisted = true
			}
		}
	}

	if m.repos.AuditLedger != nil {
		if latest, lErr := m.repos.AuditLedger.GetLatestBlock(ctx); lErr == nil && latest != nil {
			ledgerHash = latest.CurrentBlockHash
		}
	}
	return attestOK, shaHex, ledgerHash, dbPersisted, nil
}

func (m *MasterServer) ensureWorkspace(ctx context.Context, preferredID string) (string, error) {
	if preferredID != "" {
		if _, err := m.repos.Workspaces.GetByID(ctx, preferredID); err == nil {
			return preferredID, nil
		}
	}
	list, err := m.repos.Workspaces.List(ctx)
	if err == nil && len(list) > 0 {
		return list[0].ID, nil
	}
	ws, err := m.repos.Workspaces.Create(ctx, "cluster-default-"+fmt.Sprintf("%d", time.Now().UnixNano()), "Rric00 Cluster")
	if err != nil {
		return "", err
	}
	return ws.ID, nil
}

func (m *MasterServer) ensureCampaignAndTarget(ctx context.Context, requestedCampaignID, scopeID, targetIP, targetHost, targetOS string) (string, string, error) {
	sc, err := m.repos.Scopes.GetByID(ctx, scopeID)
	if err != nil {
		return "", "", fmt.Errorf("scope lookup failed: %w", err)
	}

	campaignID := strings.TrimSpace(requestedCampaignID)
	if campaignID != "" {
		if _, cErr := m.repos.Campaigns.GetByID(ctx, campaignID); cErr != nil {
			campaignID = ""
		}
	}
	if campaignID == "" {
		m.campaignMu.Lock()
		campaignID = m.adhocCampaigns[scopeID]
		if campaignID != "" {
			if _, cErr := m.repos.Campaigns.GetByID(ctx, campaignID); cErr != nil {
				campaignID = ""
			}
		}
		if campaignID == "" {
			wsID, wErr := m.ensureWorkspace(ctx, sc.WorkspaceID)
			if wErr != nil {
				m.campaignMu.Unlock()
				return "", "", wErr
			}
			camp, cErr := m.repos.Campaigns.Create(ctx, &store.Campaign{
				WorkspaceID:  wsID,
				Name:         "cluster-adhoc-" + scopeID,
				MitreProfile: "cluster-remote",
				Status:       store.CampaignStatusActive,
			})
			if cErr != nil {
				m.campaignMu.Unlock()
				return "", "", cErr
			}
			campaignID = camp.ID
			m.adhocCampaigns[scopeID] = campaignID
		}
		m.campaignMu.Unlock()
	}

	parsedIP := net.ParseIP(targetIP)
	if parsedIP == nil {
		parsedIP = net.ParseIP("127.0.0.1")
	}

	m.campaignMu.Lock()
	defer m.campaignMu.Unlock()

	targets, err := m.repos.Targets.GetByScopeID(ctx, scopeID)
	if err == nil {
		for _, t := range targets {
			if t.IPAddress != nil && t.IPAddress.Equal(parsedIP) {
				return campaignID, t.ID, nil
			}
		}
	}

	hostname := targetHost
	if len(hostname) > 255 {
		hostname = hostname[:255]
	}
	if targetOS == "" {
		targetOS = "linux"
	}
	createdTarget, err := m.repos.Targets.Create(ctx, &store.Target{
		ScopeID:   scopeID,
		IPAddress: parsedIP,
		Hostname:  hostname,
		OSType:    targetOS,
		Arch:      "x86_64",
	})
	if err != nil {
		return "", "", err
	}
	return campaignID, createdTarget.ID, nil
}

func normalizeScopeTarget(targetHost string, params map[string]string) (specStr string, ipOnly string) {
	raw := strings.TrimSpace(targetHost)
	if raw == "" {
		return "", ""
	}
	host := raw
	var port string

	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			port = u.Port()
		}
	} else if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		port = p
	}

	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip != nil {
		ipOnly = ip.String()
	}
	if port == "" && params != nil {
		if p := strings.TrimSpace(params["target_port"]); p != "" {
			if _, err := strconv.Atoi(p); err == nil {
				port = p
			}
		}
	}
	if port != "" {
		return net.JoinHostPort(host, port), ipOnly
	}
	return host, ipOnly
}

func copyParamsWithTarget(params map[string]string, targetHost string) map[string]string {
	out := make(map[string]string, len(params)+2)
	for k, v := range params {
		out[k] = v
	}
	if targetHost != "" {
		if _, ok := out["target_host"]; !ok {
			out["target_host"] = targetHost
		}
		if _, ok := out["target"]; !ok {
			out["target"] = targetHost
		}
	}
	return out
}

func buildRevokeEnvelope(taskID, scopeID, reason string, signer *scope.TokenSigner) *ricov3.MasterEnvelope {
	nowMicro := time.Now().UnixMicro()
	var sig []byte
	if signer != nil {
		digest := scope.ComputeRevocationDigest(taskID, scopeID, reason, nowMicro)
		sig, _ = signer.SignBytes(digest[:])
	}
	return &ricov3.MasterEnvelope{
		Body: &ricov3.MasterEnvelope_RevokeTask{
			RevokeTask: &ricov3.RevokeTaskOrder{
				TaskId:             taskID,
				ScopeId:            scopeID,
				Reason:             reason,
				RevokedAtUnixMicro: nowMicro,
				Signature:          sig,
			},
		},
	}
}

func advanceRunToTerminal(ctx context.Context, pfsm *statemachine.PersistentFSM, runRepo store.ValidationRunRepository, success, cleanupOK bool, durationMs int, errMsg string) error {
	if errMsg != "" && !success {
		_ = runRepo.SetError(ctx, pfsm.RunID(), errMsg)
	}
	cur := pfsm.CurrentState()
	if cur == statemachine.StateDispatched {
		if success {
			if err := pfsm.TransitionTo(ctx, statemachine.StateRunning); err != nil {
				return err
			}
		} else {
			if err := pfsm.TransitionTo(ctx, statemachine.StateError); err != nil {
				return err
			}
		}
		cur = pfsm.CurrentState()
	}
	if cur == statemachine.StateRunning {
		if success {
			_ = pfsm.TransitionTo(ctx, statemachine.StateEvidenceCollected)
		} else {
			_ = pfsm.TransitionTo(ctx, statemachine.StateError)
		}
	}
	if err := pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered); err != nil {
		return err
	}
	_ = runRepo.SetCleanupVerified(ctx, pfsm.RunID(), cleanupOK)
	_ = runRepo.SetFinished(ctx, pfsm.RunID(), time.Now(), durationMs)
	if success {
		return pfsm.TransitionTo(ctx, statemachine.StateCompleted)
	}
	return pfsm.TransitionTo(ctx, statemachine.StateFailed)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ShardDispatchSummary records execution telemetry for one Slave shard in a distributed web scan.
type ShardDispatchSummary struct {
	ShardIndex    int    `json:"shard_index"`
	ShardTotal    int    `json:"shard_total"`
	SlaveID       string `json:"slave_id"`
	RunID         string `json:"run_id,omitempty"`
	FindingsCount int    `json:"findings_count"`
	Error         string `json:"error,omitempty"`
}

// DistributedWebScanResult aggregates multi-Slave autonomous web/API scan shards into one report.
type DistributedWebScanResult struct {
	ScanID       string                         `json:"scan_id"`
	Shards       []ShardDispatchSummary         `json:"shards"`
	MergedReport *webprobe.AutonomousScanReport `json:"merged_report"`
}

func (m *MasterServer) listEligibleSlavesForWebRelay(zone string) []string {
	now := time.Now()
	zone = strings.TrimSpace(zone)
	m.mu.RLock()
	defer m.mu.RUnlock()

	var ids []string
	for _, cs := range m.slaves {
		cs.mu.RLock()
		healthy := now.Sub(cs.lastHeartbeat) <= m.cfg.StaleSlaveTimeout
		sid := cs.hello.GetSlaveId()
		z := cs.hello.GetZone()
		caps := cs.hello.GetCapabilities()
		cs.mu.RUnlock()
		if !healthy || !hasSlaveCapability(caps, CapabilitySlaveHTTPRelay) {
			continue
		}
		if zone != "" && !strings.EqualFold(z, zone) {
			continue
		}
		ids = append(ids, sid)
	}
	sort.Strings(ids)
	return ids
}

// RunDistributedAutonomousScan automatically shards an AutonomousScanOptions job across all healthy
// Slave Control Planes advertising "slave-http-relay" (matching zone if set) and merges deduplicated findings.
func (m *MasterServer) RunDistributedAutonomousScan(
	ctx context.Context,
	scopeID, workspaceID, zone string,
	opts webprobe.AutonomousScanOptions,
) (*DistributedWebScanResult, error) {
	if strings.TrimSpace(scopeID) == "" {
		return nil, status.Error(codes.InvalidArgument, "scope_id is required")
	}
	slaveIDs := m.listEligibleSlavesForWebRelay(zone)
	if len(slaveIDs) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "no healthy Slave Control Planes advertising slave-http-relay available")
	}

	normHost, err := webprobe.ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid target_host: %v", err)
	}
	opts.TargetHost = normHost
	if opts.TargetPort <= 0 {
		if opts.UseTLS {
			opts.TargetPort = 443
		} else {
			opts.TargetPort = 80
		}
	}
	shardTotal := len(slaveIDs)
	scanID := strings.TrimSpace(opts.ScanID)
	if scanID == "" {
		scanID = fmt.Sprintf("dist-%s-%d-%d", normHost, opts.TargetPort, time.Now().Unix())
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 30
	}

	shardSummaries := make([]ShardDispatchSummary, shardTotal)
	shardReports := make([]*webprobe.AutonomousScanReport, shardTotal)
	var wg sync.WaitGroup

	for i, sid := range slaveIDs {
		wg.Add(1)
		go func(shardIdx int, slaveID string) {
			defer wg.Done()
			shardOpts := opts
			shardOpts.ScanID = scanID
			shardOpts.ShardIndex = shardIdx
			shardOpts.ShardTotal = shardTotal
			// Run singleton posture/template/CRUD audits once on shard 0 while all shards split param fuzzing/exploitation.
			if shardIdx > 0 {
				f := false
				shardOpts.EnableTemplates = &f
				shardOpts.EnableSaaSPosture = &f
				shardOpts.EnableCRUDIsolation = &f
				shardOpts.EnableDOMExploit = &f
			}

			rawOpts, mErr := json.Marshal(shardOpts)
			if mErr != nil {
				shardSummaries[shardIdx] = ShardDispatchSummary{ShardIndex: shardIdx, ShardTotal: shardTotal, SlaveID: slaveID, Error: mErr.Error()}
				return
			}

			resp, dErr := m.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
				ScopeId:        scopeID,
				WorkspaceId:    workspaceID,
				Zone:           zone,
				SlaveId:        slaveID,
				PluginId:       PluginIDAutonomousScan,
				TargetHost:     normHost,
				TimeoutSeconds: int64(timeoutSec * 4),
				Parameters: map[string]string{
					ParamAutonomousScanOptionsJSON: string(rawOpts),
					"target_port":                  strconv.Itoa(opts.TargetPort),
				},
			})
			if dErr != nil {
				shardSummaries[shardIdx] = ShardDispatchSummary{ShardIndex: shardIdx, ShardTotal: shardTotal, SlaveID: slaveID, Error: dErr.Error()}
				return
			}
			var rep webprobe.AutonomousScanReport
			if uErr := json.Unmarshal(resp.GetEvidenceJson(), &rep); uErr != nil {
				shardSummaries[shardIdx] = ShardDispatchSummary{ShardIndex: shardIdx, ShardTotal: shardTotal, SlaveID: slaveID, RunID: resp.GetRunId(), Error: uErr.Error()}
				return
			}
			shardReports[shardIdx] = &rep
			shardSummaries[shardIdx] = ShardDispatchSummary{
				ShardIndex:    shardIdx,
				ShardTotal:    shardTotal,
				SlaveID:       slaveID,
				RunID:         resp.GetRunId(),
				FindingsCount: rep.FindingsCount,
				Error:         resp.GetErrorMessage(),
			}
		}(i, sid)
	}
	wg.Wait()

	merged := MergeAutonomousScanReports(scanID, opts.TargetHost, opts.TargetPort, opts.UseTLS, opts.Profile, shardReports)
	return &DistributedWebScanResult{
		ScanID:       scanID,
		Shards:       shardSummaries,
		MergedReport: merged,
	}, nil
}

// MergeAutonomousScanReports merges and deduplicates findings from multiple sharded scan reports.
func MergeAutonomousScanReports(scanID, host string, port int, useTLS bool, profile string, reports []*webprobe.AutonomousScanReport) *webprobe.AutonomousScanReport {
	out := &webprobe.AutonomousScanReport{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		TargetHost:     host,
		TargetPort:     port,
		UseTLS:         useTLS,
		ScanProfile:    profile,
		ScanID:         scanID,
		ShardTotal:     len(reports),
		SeverityCounts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		Findings:       make([]webprobe.UnifiedFinding, 0),
	}
	seen := make(map[string]bool)
	for _, r := range reports {
		if r == nil {
			continue
		}
		if r.DiscoveredEndpoints > out.DiscoveredEndpoints {
			out.DiscoveredEndpoints = r.DiscoveredEndpoints
		}
		if r.SurfaceModel != nil && out.SurfaceModel == nil {
			out.SurfaceModel = r.SurfaceModel
		}
		if r.WAFReport != nil && out.WAFReport == nil {
			out.WAFReport = r.WAFReport
		}
		if r.DurationMs > out.DurationMs {
			out.DurationMs = r.DurationMs
		}
		for _, f := range r.Findings {
			k := fmt.Sprintf("%s|%s|%s|%s|%s", f.Method, f.URL, f.Param, f.CWE, f.Title)
			if seen[k] {
				continue
			}
			seen[k] = true
			sev := strings.ToLower(strings.TrimSpace(f.Severity))
			if sev == "" {
				sev = "medium"
			}
			out.SeverityCounts[sev]++
			out.Findings = append(out.Findings, f)
		}
	}
	out.FindingsCount = len(out.Findings)
	if out.FindingsCount > 0 {
		out.OverallVerdict = "VULNERABILITIES_AND_EXPLOITS_CONFIRMED"
	} else {
		out.OverallVerdict = "SCAN_COMPLETE_NO_FINDINGS"
	}
	return out
}
