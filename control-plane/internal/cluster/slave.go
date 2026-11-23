package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/pkg/protocol"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

const (
	defaultSlaveWireAddr       = "127.0.0.1:8443"
	defaultSlaveHeartbeat      = 2 * time.Second
	defaultSlaveReconnectDelay = 400 * time.Millisecond
	maxSlaveReconnectDelay     = 5 * time.Second
)

// SlaveConfig configures a regional/zone Slave Control Plane bridging Master gRPC (mTLS)
// to local Pure C Ephemeral Runners over Wire Protocol v3 / WebSocket reverse tunnel.
type SlaveConfig struct {
	SlaveID                string
	Zone                   string
	Region                 string
	Capabilities           []string
	MasterAddr             string
	MasterAddrs            []string // Optional multi-master failover endpoints (merged with MasterAddr)
	TLS                    ClusterTLSConfig
	WireListenAddr         string
	WireMasterPrivKey      ed25519.PrivateKey
	WireDispatcherConfig   *orchestrator.DispatcherConfig
	EnableWebSocketGateway bool
	WebSocketListenAddr    string
	WebSocketPath          string
	GatewayTLSConfig       *tls.Config                                     // Optional TLS/WSS config for reverse gateway
	ContextDialer          func(context.Context, string) (net.Conn, error) // Optional custom proxy/firewall dialer for Master gRPC
	HTTPDialContext        SlaveHTTPDialer                                 // Optional custom HTTP dialer for Slave-side discovery/workflow egress
	HeartbeatInterval      time.Duration
	ReconnectBackoff       time.Duration
}

// SlaveNode bridges outbound mTLS gRPC streams to Master Control Plane with a local
// Wire Protocol v3 TCP dispatcher and optional WebSocket reverse gateway for Pure C Runners.
type SlaveNode struct {
	cfg         SlaveConfig
	masterAddrs []string
	dispatcher  *orchestrator.WireDispatcher
	gateway     *orchestrator.ReverseConnectionGateway
	wirePriv    ed25519.PrivateKey
	wirePubKey  []byte

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	started         atomic.Bool
	connectedMaster atomic.Bool
	activeTasks     atomic.Int32

	mu               sync.RWMutex
	activeMasterAddr string
	activeMasterID   string
	masterScopePub   []byte
	taskSessions     map[string]string             // taskID -> sessionID
	slaveTaskCancels map[string]context.CancelFunc // taskID -> cancel handle for in-flight Slave-local web tasks
	revokedTasks     map[string]time.Time
	notifyTopologyCh chan struct{}
}

// NewSlaveNode initializes the Slave Control Plane and its isolated Wire v3 dispatcher.
// Note: WireMasterPrivKey signs only the Wire v3 ECDH handshake for local C Runners;
// Master Control Plane holds the separate Ed25519 Global Scope Authority key.
func NewSlaveNode(cfg SlaveConfig) (*SlaveNode, error) {
	var masterAddrs []string
	seenMasters := make(map[string]struct{})
	addMaster := func(addr string) {
		a := strings.TrimSpace(addr)
		if a == "" {
			return
		}
		if _, ok := seenMasters[a]; !ok {
			seenMasters[a] = struct{}{}
			masterAddrs = append(masterAddrs, a)
		}
	}
	addMaster(cfg.MasterAddr)
	for _, a := range cfg.MasterAddrs {
		addMaster(a)
	}
	if len(masterAddrs) == 0 {
		return nil, errors.New("cluster slave: MasterAddr cannot be empty")
	}
	cfg.MasterAddr = masterAddrs[0]

	if strings.TrimSpace(cfg.Zone) == "" {
		return nil, errors.New("cluster slave: Zone cannot be empty")
	}
	if strings.TrimSpace(cfg.SlaveID) == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "node"
		}
		cfg.SlaveID = fmt.Sprintf("slave-%s-%s", cfg.Zone, host)
	}
	if cfg.WireListenAddr == "" {
		cfg.WireListenAddr = defaultSlaveWireAddr
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultSlaveHeartbeat
	}
	if cfg.ReconnectBackoff <= 0 {
		cfg.ReconnectBackoff = defaultSlaveReconnectDelay
	}
	if len(cfg.Capabilities) == 0 {
		cfg.Capabilities = []string{"wire-v3", "native-c-probes", CapabilitySlaveHTTPRelay}
		if cfg.EnableWebSocketGateway {
			cfg.Capabilities = append(cfg.Capabilities, "ws-reverse-tunnel")
		}
	}

	wirePriv := cfg.WireMasterPrivKey
	if len(wirePriv) == 0 {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("cluster slave: failed generating Wire v3 Ed25519 key: %w", err)
		}
		wirePriv = priv
	}

	dCfg := orchestrator.DispatcherConfig{
		ListenAddr:       cfg.WireListenAddr,
		MasterPrivKey:    wirePriv,
		HandshakeTimeout: 5 * time.Second,
		WriteTimeout:     5 * time.Second,
	}
	if cfg.WireDispatcherConfig != nil {
		dCfg = *cfg.WireDispatcherConfig
		if len(dCfg.MasterPrivKey) == 0 {
			dCfg.MasterPrivKey = wirePriv
		} else {
			wirePriv = dCfg.MasterPrivKey
		}
		if dCfg.ListenAddr == "" {
			dCfg.ListenAddr = cfg.WireListenAddr
		}
	}

	dispatcher, err := orchestrator.NewWireDispatcher(dCfg)
	if err != nil {
		return nil, fmt.Errorf("cluster slave: failed creating WireDispatcher: %w", err)
	}

	var gw *orchestrator.ReverseConnectionGateway
	if cfg.EnableWebSocketGateway {
		wsAddr := cfg.WebSocketListenAddr
		if wsAddr == "" {
			wsAddr = "127.0.0.1:0"
		}
		wsPath := cfg.WebSocketPath
		if wsPath == "" {
			wsPath = "/wire/v3"
		}
		gw, err = orchestrator.NewReverseConnectionGateway(orchestrator.ReverseGatewayConfig{
			ListenAddr: wsAddr,
			Mode:       orchestrator.ReverseModeWebSocket,
			WSPath:     wsPath,
			TLSConfig:  cfg.GatewayTLSConfig,
		}, dispatcher)
		if err != nil {
			return nil, fmt.Errorf("cluster slave: failed creating reverse WS gateway: %w", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	node := &SlaveNode{
		cfg:              cfg,
		masterAddrs:      masterAddrs,
		dispatcher:       dispatcher,
		gateway:          gw,
		wirePriv:         append(ed25519.PrivateKey(nil), wirePriv...),
		wirePubKey:       dispatcher.MasterPubKey(),
		ctx:              ctx,
		cancel:           cancel,
		taskSessions:     make(map[string]string),
		slaveTaskCancels: make(map[string]context.CancelFunc),
		revokedTasks:     make(map[string]time.Time),
		notifyTopologyCh: make(chan struct{}, 8),
	}

	dispatcher.SetHooks(
		func(_ *orchestrator.WireSession) { node.triggerTopologyNotify() },
		func(_ *orchestrator.WireSession) { node.triggerTopologyNotify() },
	)
	return node, nil
}

// Start launches the Wire v3 listener (plus optional reverse WS gateway) and begins
// the outbound mTLS gRPC ConnectSlave loop to Master Control Plane.
func (s *SlaveNode) Start() error {
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("cluster slave already started")
	}

	if _, err := LoadClientTLSCredentials(s.cfg.TLS); err != nil {
		s.started.Store(false)
		return fmt.Errorf("cluster slave failed mTLS credential check: %w", err)
	}

	if err := s.dispatcher.Start(); err != nil {
		s.started.Store(false)
		return fmt.Errorf("cluster slave failed starting WireDispatcher: %w", err)
	}
	if s.gateway != nil {
		if err := s.gateway.Start(); err != nil {
			_ = s.dispatcher.Stop()
			s.started.Store(false)
			return fmt.Errorf("cluster slave failed starting reverse gateway: %w", err)
		}
	}

	s.wg.Add(1)
	go s.masterLinkLoop()
	return nil
}

// Stop tears down the outbound Master link, reverse gateway, and active Wire v3 sessions cleanly.
func (s *SlaveNode) Stop() error {
	s.cancel()
	s.wg.Wait()

	var firstErr error
	if s.gateway != nil {
		if err := s.gateway.Close(); err != nil {
			firstErr = err
		}
	}
	if err := s.dispatcher.Stop(); err != nil && firstErr == nil {
		firstErr = err
	}
	s.started.Store(false)
	s.connectedMaster.Store(false)
	return firstErr
}

// Dispatcher exposes the underlying WireDispatcher.
func (s *SlaveNode) Dispatcher() *orchestrator.WireDispatcher {
	return s.dispatcher
}

// GatewayAddr returns the bound ReverseConnectionGateway address (if enabled), or empty string.
func (s *SlaveNode) GatewayAddr() string {
	if s.gateway != nil && s.gateway.Addr() != nil {
		return s.gateway.Addr().String()
	}
	return ""
}

// ActiveMasterAddr returns the address of the Master Control Plane currently connected to this Slave.
func (s *SlaveNode) ActiveMasterAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeMasterAddr
}

// ActiveMasterID returns the MasterId received in the most recent MasterWelcome handshake.
func (s *SlaveNode) ActiveMasterID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeMasterID
}

// WireListenAddr returns the bound Wire v3 TCP address for C Runners (`--server ... --port ...`).
func (s *SlaveNode) WireListenAddr() string {
	return s.dispatcher.ListenAddr()
}

// WirePubKeyHex returns the hex-encoded 32-byte Ed25519 public key for C Runner `--cp-key`.
func (s *SlaveNode) WirePubKeyHex() string {
	return hex.EncodeToString(s.wirePubKey)
}

// MasterScopePubKeyHex returns the hex-encoded Master Scope Authority public key received in MasterWelcome.
func (s *SlaveNode) MasterScopePubKeyHex() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.masterScopePub) == 0 {
		return ""
	}
	return hex.EncodeToString(s.masterScopePub)
}

// IsConnectedToMaster reports whether the mTLS ConnectSlave stream is currently active.
func (s *SlaveNode) IsConnectedToMaster() bool {
	return s.connectedMaster.Load()
}

// WaitConnected waits until MasterWelcome is received or ctx expires.
func (s *SlaveNode) WaitConnected(ctx context.Context) error {
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.connectedMaster.Load() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return errors.New("slave stopped before connecting to master")
		case <-ticker.C:
		}
	}
}

func (s *SlaveNode) triggerTopologyNotify() {
	select {
	case s.notifyTopologyCh <- struct{}{}:
	default:
	}
}

func (s *SlaveNode) masterLinkLoop() {
	defer s.wg.Done()

	backoff := s.cfg.ReconnectBackoff
	masterIdx := 0
	for {
		if s.ctx.Err() != nil {
			return
		}

		targetMaster := s.masterAddrs[masterIdx%len(s.masterAddrs)]
		err := s.runMasterSession(targetMaster)
		s.connectedMaster.Store(false)
		if s.ctx.Err() != nil {
			return
		}
		if err == nil {
			backoff = s.cfg.ReconnectBackoff
		} else {
			masterIdx = (masterIdx + 1) % len(s.masterAddrs)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxSlaveReconnectDelay {
			backoff = maxSlaveReconnectDelay
		}
	}
}

func (s *SlaveNode) runMasterSession(masterAddr string) error {
	creds, err := LoadClientTLSCredentials(s.cfg.TLS)
	if err != nil {
		return err
	}

	dialTarget := masterAddr
	dialOpts := []grpc.DialOption{grpc.WithTransportCredentials(creds)}
	if s.cfg.ContextDialer != nil {
		dialTarget = "passthrough:///" + masterAddr
		dialOpts = append(dialOpts, grpc.WithContextDialer(s.cfg.ContextDialer))
	}

	conn, err := grpc.NewClient(dialTarget, dialOpts...)
	if err != nil {
		return fmt.Errorf("failed creating Master gRPC client: %w", err)
	}
	defer func() { _ = conn.Close() }()

	client := ricov3.NewMasterClusterServiceClient(conn)
	streamCtx, streamCancel := context.WithCancel(s.ctx)
	defer streamCancel()

	stream, err := client.ConnectSlave(streamCtx)
	if err != nil {
		return fmt.Errorf("ConnectSlave failed: %w", err)
	}

	var sendMu sync.Mutex
	sendEnv := func(env *ricov3.SlaveEnvelope) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(env)
	}

	hello := &ricov3.SlaveEnvelope{
		Body: &ricov3.SlaveEnvelope_Hello{
			Hello: &ricov3.SlaveHello{
				SlaveId:           s.cfg.SlaveID,
				Zone:              s.cfg.Zone,
				Region:            s.cfg.Region,
				WireListenAddr:    s.WireListenAddr(),
				WireEd25519Pubkey: append([]byte(nil), s.wirePubKey...),
				Capabilities:      append([]string(nil), s.cfg.Capabilities...),
				ConnectedRunners:  s.snapshotRunners(),
				TimestampUnix:     time.Now().Unix(),
			},
		},
	}
	if err := sendEnv(hello); err != nil {
		return fmt.Errorf("failed sending SlaveHello: %w", err)
	}

	firstMaster, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("failed receiving MasterWelcome: %w", err)
	}
	welcome := firstMaster.GetWelcome()
	if welcome == nil {
		return errors.New("protocol error: expected MasterWelcome as first MasterEnvelope")
	}

	s.mu.Lock()
	s.activeMasterAddr = masterAddr
	s.activeMasterID = welcome.GetMasterId()
	s.masterScopePub = append([]byte(nil), welcome.GetMasterScopeEd25519Pubkey()...)
	for _, revokedID := range welcome.GetActiveRevokedTaskIds() {
		s.revokedTasks[revokedID] = time.Now()
	}
	s.mu.Unlock()
	s.connectedMaster.Store(true)

	sessionDone := make(chan struct{})
	defer close(sessionDone)

	// Heartbeat + immediate topology change push loop
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		interval := s.cfg.HeartbeatInterval
		if welcome.GetHeartbeatIntervalSeconds() > 0 && time.Duration(welcome.GetHeartbeatIntervalSeconds())*time.Second < interval {
			interval = time.Duration(welcome.GetHeartbeatIntervalSeconds()) * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-streamCtx.Done():
				return
			case <-sessionDone:
				return
			case <-ticker.C:
				if sendErr := s.sendHeartbeat(sendEnv); sendErr != nil {
					streamCancel()
					return
				}
			case <-s.notifyTopologyCh:
				if sendErr := s.sendHeartbeat(sendEnv); sendErr != nil {
					streamCancel()
					return
				}
			}
		}
	}()

	for {
		env, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		switch body := env.GetBody().(type) {
		case *ricov3.MasterEnvelope_ExecuteTask:
			order := body.ExecuteTask
			s.wg.Add(1)
			go func(o *ricov3.ExecuteTaskOrder) {
				defer s.wg.Done()
				s.executeTaskOrder(streamCtx, sendEnv, o)
			}(order)

		case *ricov3.MasterEnvelope_RevokeTask:
			rev := body.RevokeTask
			ack := s.handleRevokeOrder(rev)
			_ = sendEnv(&ricov3.SlaveEnvelope{
				Body: &ricov3.SlaveEnvelope_RevokeAck{RevokeAck: ack},
			})

		case *ricov3.MasterEnvelope_Ping:
			_ = s.sendHeartbeat(sendEnv)
		}
	}
}

func (s *SlaveNode) sendHeartbeat(sendEnv func(*ricov3.SlaveEnvelope) error) error {
	return sendEnv(&ricov3.SlaveEnvelope{
		Body: &ricov3.SlaveEnvelope_Heartbeat{
			Heartbeat: &ricov3.SlaveHeartbeat{
				SlaveId:          s.cfg.SlaveID,
				Zone:             s.cfg.Zone,
				ConnectedRunners: s.snapshotRunners(),
				ActiveTasks:      s.activeTasks.Load(),
				TimestampUnix:    time.Now().Unix(),
			},
		},
	})
}

func (s *SlaveNode) snapshotRunners() []*ricov3.RunnerInfo {
	sessions := s.dispatcher.ListSessions()
	out := make([]*ricov3.RunnerInfo, 0, len(sessions))
	for _, sess := range sessions {
		remoteStr := ""
		if sess.RemoteAddr() != nil {
			remoteStr = sess.RemoteAddr().String()
		}
		out = append(out, &ricov3.RunnerInfo{
			SessionId:       sess.ID(),
			RunnerIp:        sess.RemoteIP(),
			RemoteAddr:      remoteStr,
			Busy:            sess.IsBusy(),
			LastRttMicros:   sess.LastRTT().Microseconds(),
			ScopeVerifyMode: "ed25519-master",
			LocalIps:        sess.LocalIPs(),
			NatDetected:     sess.NATDetected(),
		})
	}
	return out
}

func (s *SlaveNode) isTaskRevoked(taskID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.revokedTasks[taskID]
	return ok
}

func (s *SlaveNode) handleRevokeOrder(rev *ricov3.RevokeTaskOrder) *ricov3.ScopeRevokeAckMsg {
	if rev == nil {
		return &ricov3.ScopeRevokeAckMsg{SlaveId: s.cfg.SlaveID, TimestampUnix: time.Now().Unix()}
	}
	now := time.Now()
	taskID := rev.GetTaskId()

	var cancelsToInvoke []context.CancelFunc
	s.mu.Lock()
	s.revokedTasks[taskID] = now
	targetSessionID := s.taskSessions[taskID]
	if taskID == "*" {
		for id, fn := range s.slaveTaskCancels {
			s.revokedTasks[id] = now
			cancelsToInvoke = append(cancelsToInvoke, fn)
		}
	} else if fn, ok := s.slaveTaskCancels[taskID]; ok && fn != nil {
		cancelsToInvoke = append(cancelsToInvoke, fn)
	}
	s.mu.Unlock()

	var revokedCount int32
	for _, fn := range cancelsToInvoke {
		fn()
		revokedCount++
	}

	payload := &protocol.ScopeRevokePayload{
		TaskID:    taskID,
		ScopeID:   rev.GetScopeId(),
		Reason:    rev.GetReason(),
		RevokedAt: rev.GetRevokedAtUnixMicro(),
		Signature: rev.GetSignature(),
	}

	if taskID == "*" || targetSessionID == "" {
		for _, sess := range s.dispatcher.ListSessions() {
			if targetSessionID == "" && !sess.IsBusy() && taskID != "*" {
				continue
			}
			if err := sess.SendScopeRevoke(payload); err == nil {
				revokedCount++
			}
		}
	} else {
		if err := s.dispatcher.DispatchScopeRevoke(s.ctx, targetSessionID, payload); err == nil {
			revokedCount++
		}
	}

	return &ricov3.ScopeRevokeAckMsg{
		TaskId:          taskID,
		SlaveId:         s.cfg.SlaveID,
		RevokedSessions: revokedCount,
		ResidualZero:    true,
		TimestampUnix:   now.Unix(),
	}
}

func (s *SlaveNode) executeTaskOrder(ctx context.Context, sendEnv func(*ricov3.SlaveEnvelope) error, order *ricov3.ExecuteTaskOrder) {
	if IsSlaveLocalTaskPlugin(order.GetPluginId()) {
		s.executeSlaveWebTask(ctx, sendEnv, order)
		return
	}

	start := time.Now()
	taskID := order.GetTaskId()
	result := &ricov3.TaskEvidenceResult{
		TaskId:  taskID,
		SlaveId: s.cfg.SlaveID,
	}
	defer func() {
		result.DurationMs = time.Since(start).Milliseconds()
		_ = sendEnv(&ricov3.SlaveEnvelope{
			Body: &ricov3.SlaveEnvelope_TaskResult{TaskResult: result},
		})
	}()

	if s.isTaskRevoked(taskID) {
		result.ErrorMessage = "SCOPE_VIOLATION: task already revoked prior to dispatch"
		return
	}

	var preferredSessionID string
	cleanParams := make(map[string]string, len(order.GetParameters()))
	for k, v := range order.GetParameters() {
		if k == "__rico_runner_session_id" {
			preferredSessionID = strings.TrimSpace(v)
			continue
		}
		cleanParams[k] = v
	}

	session, ok := s.acquireRunnerSession(ctx, preferredSessionID, order.GetRunnerTargetIp())
	if !ok {
		result.ErrorMessage = fmt.Sprintf("no idle C runner available on slave '%s' matching runner_ip '%s'", s.cfg.SlaveID, order.GetRunnerTargetIp())
		return
	}

	s.activeTasks.Add(1)
	s.mu.Lock()
	s.taskSessions[taskID] = session.ID()
	s.mu.Unlock()
	s.triggerTopologyNotify()

	defer func() {
		s.mu.Lock()
		delete(s.taskSessions, taskID)
		s.mu.Unlock()
		s.activeTasks.Add(-1)
		session.Release()
		s.triggerTopologyNotify()
	}()

	result.RunnerSessionId = session.ID()
	result.RunnerIp = session.RemoteIP()
	if reqIP := strings.TrimSpace(order.GetRunnerTargetIp()); reqIP != "" && session.HasIP(reqIP) {
		result.RunnerIp = reqIP
	} else if locs := session.LocalIPs(); len(locs) > 0 && session.NATDetected() {
		result.RunnerIp = locs[0]
	}

	taskAssign := &protocol.TaskAssignPayload{
		TaskID:           taskID,
		ScopeID:          order.GetScopeId(),
		PluginID:         order.GetPluginId(),
		PayloadType:      "native_c",
		Parameters:       cleanParams,
		TimeoutSeconds:   order.GetTimeoutSeconds(),
		SignedScopeToken: order.GetSignedScopeToken(),
	}

	if err := session.SendTaskAssign(taskAssign); err != nil {
		_ = session.Close()
		result.ErrorMessage = fmt.Sprintf("failed sending FRAME_TASK_ASSIGN: %v", err)
		return
	}

	_ = sendEnv(&ricov3.SlaveEnvelope{
		Body: &ricov3.SlaveEnvelope_TaskStatus{
			TaskStatus: &ricov3.TaskStatusUpdate{
				TaskId:          taskID,
				SlaveId:         s.cfg.SlaveID,
				RunnerSessionId: session.ID(),
				State:           "DISPATCHED",
				TimestampUnix:   time.Now().Unix(),
			},
		},
	})

	evData, evSHA, attPub, attSig, err := s.collectRunnerTaskOutput(ctx, sendEnv, session, order)
	if err != nil {
		result.ErrorMessage = err.Error()
		if order.GetTerminateAfterRun() {
			_ = session.SendTerminate()
			_ = session.Close()
		}
		return
	}

	cleanupOK, residualZero, cleanupErr := s.performCleanupHandshake(session, taskID)
	result.CleanupSuccessful = cleanupOK
	result.ResidualZero = residualZero
	result.EvidenceJson = evData
	result.Sha256Checksum = evSHA
	result.AttestationPublicKey = attPub
	result.AttestationSignature = attSig

	if order.GetTerminateAfterRun() {
		_ = session.SendTerminate()
		_ = session.Close()
	}

	if cleanupErr != nil {
		result.ErrorMessage = cleanupErr.Error()
		result.Success = false
		return
	}
	result.Success = true
}

func (s *SlaveNode) acquireRunnerSession(ctx context.Context, preferredSessionID, runnerIP string) (*orchestrator.WireSession, bool) {
	if preferredSessionID != "" {
		if sess, ok := s.dispatcher.AcquireSessionByID(preferredSessionID); ok {
			return sess, true
		}
		if !s.dispatcher.HasSession(preferredSessionID) {
			if sess, ok := s.dispatcher.FindIdleSessionByIP(runnerIP); ok {
				return sess, true
			}
		}
	} else if sess, ok := s.dispatcher.FindIdleSessionByIP(runnerIP); ok {
		return sess, true
	}

	// If the reserved/matching runner is momentarily finishing cleanup, wait briefly before failing.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(15 * time.Millisecond):
		}
		if preferredSessionID != "" {
			if sess, ok := s.dispatcher.AcquireSessionByID(preferredSessionID); ok {
				return sess, true
			}
			if !s.dispatcher.HasSession(preferredSessionID) {
				if sess, ok := s.dispatcher.FindIdleSessionByIP(runnerIP); ok {
					return sess, true
				}
			}
		} else if sess, ok := s.dispatcher.FindIdleSessionByIP(runnerIP); ok {
			return sess, true
		}
	}
	return nil, false
}

func (s *SlaveNode) collectRunnerTaskOutput(
	ctx context.Context,
	sendEnv func(*ricov3.SlaveEnvelope) error,
	session *orchestrator.WireSession,
	order *ricov3.ExecuteTaskOrder,
) (evBytes []byte, shaHex string, attPub []byte, attSig []byte, err error) {
	var reassembled bytes.Buffer
	expectedChunks := uint32(0)
	receivedChunks := uint32(0)

	for {
		if ctx.Err() != nil {
			return nil, "", nil, nil, ctx.Err()
		}
		frame, plaintext, rErr := readNextNonHeartbeatFrame(session)
		if rErr != nil {
			_ = session.Close()
			return nil, "", nil, nil, fmt.Errorf("wire session read error during task execution: %w", rErr)
		}

		switch frame.Header.FrameType {
		case protocol.FrameTaskAck:
			ack, decErr := protocol.DecodeJSON[protocol.TaskAckPayload](plaintext)
			if decErr != nil {
				return nil, "", nil, nil, fmt.Errorf("malformed FRAME_TASK_ACK: %w", decErr)
			}
			upperStatus := strings.ToUpper(strings.TrimSpace(ack.Status))
			switch upperStatus {
			case "REJECTED", "ERROR", "FAILED":
				msg := ack.ErrorMessage
				if msg == "" {
					msg = fmt.Sprintf("runner rejected task with status %s", ack.Status)
				}
				return nil, "", nil, nil, errors.New(msg)
			default:
				_ = sendEnv(&ricov3.SlaveEnvelope{
					Body: &ricov3.SlaveEnvelope_TaskStatus{
						TaskStatus: &ricov3.TaskStatusUpdate{
							TaskId:          order.GetTaskId(),
							SlaveId:         s.cfg.SlaveID,
							RunnerSessionId: session.ID(),
							State:           "RUNNING",
							TimestampUnix:   time.Now().Unix(),
						},
					},
				})
			}

		case protocol.FrameEvidenceStream:
			chunk, decErr := protocol.DecodeJSON[protocol.EvidenceChunkPayload](plaintext)
			if decErr != nil {
				return nil, "", nil, nil, fmt.Errorf("malformed FRAME_EVIDENCE_STREAM: %w", decErr)
			}
			if chunk.TotalChunks <= 1 {
				return chunk.Data, chunk.SHA256Checksum, chunk.AttestationPublicKey, chunk.AttestationSignature, nil
			}
			if expectedChunks == 0 {
				expectedChunks = chunk.TotalChunks
			}
			reassembled.Write(chunk.Data)
			receivedChunks++
			if len(chunk.AttestationPublicKey) > 0 && len(attPub) == 0 {
				attPub = chunk.AttestationPublicKey
				attSig = chunk.AttestationSignature
			}
			if receivedChunks >= expectedChunks {
				combined := reassembled.Bytes()
				sum := sha256.Sum256(combined)
				return combined, hex.EncodeToString(sum[:]), attPub, attSig, nil
			}

		case protocol.FrameScopeRevokeAck:
			return nil, "", nil, nil, errors.New("SCOPE_REVOKED: task aborted in-band via FRAME_SCOPE_REVOKE")

		case protocol.FrameAbortEmergency:
			return nil, "", nil, nil, errors.New("runner issued FRAME_ABORT_EMERGENCY")
		}
	}
}

func (s *SlaveNode) performCleanupHandshake(session *orchestrator.WireSession, taskID string) (bool, bool, error) {
	order := &protocol.CleanupOrderPayload{
		TaskID: taskID,
		Force:  false,
	}
	if err := session.SendCleanupOrderPayload(order); err != nil {
		return false, false, fmt.Errorf("failed sending FRAME_CLEANUP_ORDER: %w", err)
	}

	for {
		frame, plaintext, err := readNextNonHeartbeatFrame(session)
		if err != nil {
			_ = session.Close()
			return false, false, fmt.Errorf("failed receiving FRAME_CLEANUP_ACK: %w", err)
		}
		switch frame.Header.FrameType {
		case protocol.FrameCleanupAck:
			ack, decErr := protocol.DecodeJSON[protocol.CleanupAckPayload](plaintext)
			if decErr != nil {
				return false, false, fmt.Errorf("malformed FRAME_CLEANUP_ACK: %w", decErr)
			}
			return ack.Success, ack.ResidualZero, nil

		case protocol.FrameScopeRevokeAck:
			ack, decErr := protocol.DecodeJSON[protocol.ScopeRevokeAckPayload](plaintext)
			if decErr == nil {
				return true, ack.ResidualZero, errors.New("SCOPE_REVOKED: task terminated during cleanup")
			}
			return true, true, errors.New("SCOPE_REVOKED: task terminated during cleanup")
		}
	}
}

func readNextNonHeartbeatFrame(session *orchestrator.WireSession) (*protocol.Frame, []byte, error) {
	for {
		frame, plaintext, err := session.ReceiveEncrypted()
		if err != nil {
			return nil, nil, err
		}
		if frame.Header.FrameType == protocol.FrameHeartbeatAck {
			continue
		}
		return frame, plaintext, nil
	}
}
