package orchestrator

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rric00/control-plane/pkg/protocol"
)

/* ============================================================================
 * DİSPATCHER HATA TANIMLARI (ERRORS)
 * ============================================================================ */

var (
	ErrDispatcherClosed     = errors.New("dispatcher: dispatcher is stopped")
	ErrSessionClosed        = errors.New("dispatcher: session is closed")
	ErrReplayAttackDetected = errors.New("dispatcher: packet rejected by anti-replay sliding window")
	ErrNilConnection        = errors.New("dispatcher: connection cannot be nil")
)

/* ============================================================================
 * YAPILANDIRMA (CONFIG)
 * ============================================================================ */

// HeartbeatConfig defines parameters for periodic runner liveness probing and dead-man switch.
type HeartbeatConfig struct {
	Enabled   bool          // Canlılık yoklaması aktif mi?
	Interval  time.Duration // Yoklama periyodu (varsayılan: 10s)
	Timeout   time.Duration // Yanıt zaman aşımı (varsayılan: 3s)
	MaxMissed int           // Azami cevapsız sorgu (varsayılan: 3 -> dead-man's switch)
}

// DispatcherConfig, TCP Wire Protocol v3 sunucusunun çalışma parametrelerini belirler.
type DispatcherConfig struct {
	ListenAddr       string             // Dinleme adresi (örn: "127.0.0.1:8443" veya ":0")
	MasterPrivKey    ed25519.PrivateKey // Control Plane master imza anahtarı
	HandshakeTimeout time.Duration      // El sıkışma için azami süre (varsayılan: 5s)
	ReadTimeout      time.Duration      // Soket okuma zaman aşımı (0 = sınırsız)
	WriteTimeout     time.Duration      // Soket yazma zaman aşımı (varsayılan: 5s)
	Heartbeat        HeartbeatConfig    // Canlılık yoklaması ve dead-man switch ayarları
}

func (c *DispatcherConfig) setDefaults() {
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8443"
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 5 * time.Second
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 5 * time.Second
	}
	if c.Heartbeat.Interval <= 0 {
		c.Heartbeat.Interval = 10 * time.Second
	}
	if c.Heartbeat.Timeout <= 0 {
		c.Heartbeat.Timeout = 3 * time.Second
	}
	if c.Heartbeat.MaxMissed <= 0 {
		c.Heartbeat.MaxMissed = 3
	}
}

/* ============================================================================
 * AKTİF RUNNER OTURUMU (WIRE SESSION)
 * ============================================================================ */

// WireSession, Control Plane ile bağlanan bir Ephemeral Runner arasındaki
// kimliği doğrulanmış ve ChaCha20-Poly1305 ile şifrelenmiş TCP oturumunu modeller.
type WireSession struct {
	id           string
	conn         net.Conn
	codec        *protocol.StreamCodec
	sessionKey   []byte
	streamID     uint16
	sendCounter  uint64
	readTimeout  time.Duration
	writeTimeout time.Duration

	lastHeartbeatAt  atomic.Int64 // Unix microsecond timestamp
	lastRTTMicro     atomic.Int64 // Microsecond round-trip time
	missedHeartbeats atomic.Int32

	replayWindow *protocol.ReplayWindow
	writeMu      sync.Mutex
	readMu       sync.Mutex
	ipMu         sync.RWMutex
	busy         atomic.Bool
	remoteIPStr  string
	parsedRemote net.IP
	localIPs     []string
	parsedLocals []net.IP

	closeOnce sync.Once
	closed    atomic.Bool
	closeChan chan struct{}
}

func extractRemoteIP(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	raw := conn.RemoteAddr().String()
	host, _, err := net.SplitHostPort(raw)
	if err == nil {
		return host
	}
	return raw
}

func newWireSession(id string, conn net.Conn, codec *protocol.StreamCodec, sessionKey []byte, streamID uint16, readTimeout, writeTimeout time.Duration) *WireSession {
	remoteIP := extractRemoteIP(conn)
	s := &WireSession{
		id:           id,
		conn:         conn,
		codec:        codec,
		sessionKey:   sessionKey,
		streamID:     streamID,
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
		replayWindow: protocol.NewReplayWindow(),
		remoteIPStr:  remoteIP,
		parsedRemote: net.ParseIP(strings.TrimSpace(remoteIP)),
		closeChan:    make(chan struct{}),
	}
	s.lastHeartbeatAt.Store(time.Now().UnixMicro())
	return s
}

// NewWireSession creates an active WireSession instance.
func NewWireSession(id string, conn net.Conn, codec *protocol.StreamCodec, sessionKey []byte, streamID uint16, readTimeout, writeTimeout time.Duration) *WireSession {
	return newWireSession(id, conn, codec, sessionKey, streamID, readTimeout, writeTimeout)
}

// ID, oturumun tekil tanımlayıcısını döner.
func (s *WireSession) ID() string {
	return s.id
}

// RemoteAddr, bağlı olan Runner'ın ağ adresini döner.
func (s *WireSession) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// SetLocalIPs records validated local interface IPs reported by the Runner over encrypted session establishment.
func (s *WireSession) SetLocalIPs(ips []string) {
	seen := make(map[string]struct{}, len(ips))
	clean := make([]string, 0, len(ips))
	parsedList := make([]net.IP, 0, len(ips))
	for _, raw := range ips {
		parsed := net.ParseIP(strings.TrimSpace(raw))
		if parsed == nil {
			continue
		}
		c := parsed.String()
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		clean = append(clean, c)
		parsedList = append(parsedList, parsed)
	}
	s.ipMu.Lock()
	s.localIPs = clean
	s.parsedLocals = parsedList
	s.ipMu.Unlock()
}

// LocalIPs returns a copy of the local interface IPs reported by this Runner session.
func (s *WireSession) LocalIPs() []string {
	s.ipMu.RLock()
	defer s.ipMu.RUnlock()
	if len(s.localIPs) == 0 {
		return nil
	}
	out := make([]string, len(s.localIPs))
	copy(out, s.localIPs)
	return out
}

// HasIP reports whether targetIP matches either the observed TCP peer IP or any reported local NIC IP.
func (s *WireSession) HasIP(targetIP string) bool {
	target := strings.TrimSpace(targetIP)
	if target == "" {
		return false
	}
	return s.hasParsedIP(target, net.ParseIP(target))
}

func (s *WireSession) hasExactLocalIP(target string, parsedTarget net.IP) bool {
	s.ipMu.RLock()
	defer s.ipMu.RUnlock()
	for i, lip := range s.localIPs {
		if lip == target {
			return true
		}
		if parsedTarget != nil && i < len(s.parsedLocals) && s.parsedLocals[i] != nil && s.parsedLocals[i].Equal(parsedTarget) {
			return true
		}
	}
	return false
}

func (s *WireSession) hasRemoteIP(target string, parsedTarget net.IP) bool {
	if s.remoteIPStr == target {
		return true
	}
	if parsedTarget != nil && s.parsedRemote != nil && s.parsedRemote.Equal(parsedTarget) {
		return true
	}
	return false
}

func (s *WireSession) hasParsedIP(target string, parsedTarget net.IP) bool {
	return s.hasExactLocalIP(target, parsedTarget) || s.hasRemoteIP(target, parsedTarget)
}

// NATDetected reports true when the Runner reported local NIC IPs that do not include the observed TCP peer IP.
func (s *WireSession) NATDetected() bool {
	s.ipMu.RLock()
	defer s.ipMu.RUnlock()
	if len(s.parsedLocals) == 0 || s.parsedRemote == nil {
		return false
	}
	for _, p := range s.parsedLocals {
		if p != nil && p.Equal(s.parsedRemote) {
			return false
		}
	}
	return true
}

// StreamID, bu oturumun akış kanal numarasını döner.
func (s *WireSession) StreamID() uint16 {
	return s.streamID
}

// IsClosed, oturumun kapanıp kapanmadığını bildirir.
func (s *WireSession) IsClosed() bool {
	return s.closed.Load()
}

// TryAcquire attempts to reserve the session for a single validation task.
// Returns false if the session is closed or already occupied.
func (s *WireSession) TryAcquire() bool {
	if s.IsClosed() {
		return false
	}
	return s.busy.CompareAndSwap(false, true)
}

// Release releases the session reservation after a task completes.
func (s *WireSession) Release() {
	s.busy.Store(false)
}

// IsBusy reports whether the session is currently executing a task.
func (s *WireSession) IsBusy() bool {
	return s.busy.Load()
}

// Close, TCP bağlantısını ve oturumu güvenli biçimde sonlandırır.
func (s *WireSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeChan)
		err = s.conn.Close()
	})
	return err
}

// SendEncrypted, verilen düz metni ChaCha20-Poly1305 ile şifreleyerek ağa basar.
// Deterministik RFC 8439 nonce yapısını ve artan sayaç güvenliğini zorunlu kılar.
func (s *WireSession) SendEncrypted(frameType protocol.FrameType, plaintext []byte, flags uint8) error {
	if s.IsClosed() {
		return ErrSessionClosed
	}

	counter := atomic.AddUint64(&s.sendCounter, 1)
	nonce := protocol.ConstructRFC8439Nonce(uint32(s.streamID), false, counter)

	// #nosec G115 - counter rolls over 32-bit sequence space safely
	seq := uint32(counter)
	frame := protocol.NewEncryptedFrame(frameType, s.streamID, seq, nonce, nil, nil, flags)
	if err := protocol.EncryptFrame(frame, plaintext, s.sessionKey); err != nil {
		return fmt.Errorf("session encryption error: %w", err)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeTimeout > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	}

	return s.codec.WriteFrame(frame)
}

// ReceiveEncrypted, ağdan şifreli bir çerçeve okur, anti-replay kayar penceresinde
// doğrular, Poly1305 etiketi ile şifresini çözer ve ham veriyi döner.
func (s *WireSession) ReceiveEncrypted() (*protocol.Frame, []byte, error) {
	if s.IsClosed() {
		return nil, nil, ErrSessionClosed
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.readTimeout > 0 {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	}

	frame, err := s.codec.ReadFrame()
	if err != nil {
		_ = s.Close()
		return nil, nil, err
	}

	// 1. Replay Koruması Denetimi (RFC 6479)
	if !s.replayWindow.CheckAndUpdate(frame.Header.SequenceNumber) {
		return nil, nil, fmt.Errorf("%w: seq=%d", ErrReplayAttackDetected, frame.Header.SequenceNumber)
	}

	// 2. Şifreli Yükü Çöz ve Doğrula (20-Baytlık AAD Bütünlüğü ile)
	if (frame.Header.Flags & protocol.FlagEncrypted) == 0 {
		return nil, nil, errors.New("dispatcher: unencrypted frame rejected on established session")
	}

	plaintext, err := protocol.DecryptFrame(frame, s.sessionKey)
	if err != nil {
		return nil, nil, fmt.Errorf("session decryption failed: %w", err)
	}

	return frame, plaintext, nil
}

// SendTask, Runner'a şifreli görev atama çerçevesi (`FRAME_TASK_ASSIGN`) gönderir.
func (s *WireSession) SendTask(payload []byte) error {
	return s.SendEncrypted(protocol.FrameTaskAssign, payload, 0)
}

// SendTaskAssign, yapılandırılmış TaskAssignPayload nesnesini şifreleyerek Runner'a iletir.
func (s *WireSession) SendTaskAssign(task *protocol.TaskAssignPayload) error {
	if task == nil || task.TaskID == "" || task.PluginID == "" {
		return protocol.ErrInvalidTaskPayload
	}
	data, err := protocol.EncodeJSON(task)
	if err != nil {
		return err
	}
	return s.SendEncrypted(protocol.FrameTaskAssign, data, 0)
}

// SendEvidenceAck, doğrulanmış kanıt parçasının onayını (`FRAME_EVIDENCE_ACK`) Runner'a iletir.
func (s *WireSession) SendEvidenceAck(ack *protocol.EvidenceAckPayload) error {
	data, err := protocol.EncodeJSON(ack)
	if err != nil {
		return err
	}
	return s.SendEncrypted(protocol.FrameEvidenceAck, data, 0)
}

// ReceiveEvidenceChunk, Runner'dan gelen şifreli kanıt parçasını çözer,
// SHA-256 sağlama özetini sabit zamanlı doğrular ve geçerli yükü döner.
func (s *WireSession) ReceiveEvidenceChunk() (*protocol.EvidenceChunkPayload, error) {
	frame, plaintext, err := s.ReceiveEncrypted()
	if err != nil {
		return nil, err
	}
	if frame.Header.FrameType != protocol.FrameEvidenceStream {
		return nil, fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_EVIDENCE_STREAM)", frame.Header.FrameType)
	}

	chunk, err := protocol.DecodeJSON[protocol.EvidenceChunkPayload](plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to decode evidence chunk JSON: %w", err)
	}

	// Kriptografik kanıt kesinliği denetimi (Evidence Fidelity)
	if !protocol.VerifyEvidenceChecksum(chunk.Data, chunk.SHA256Checksum) {
		return nil, protocol.ErrEvidenceChecksumMismatch
	}

	return chunk, nil
}

// ReceiveTaskAck, Runner'dan gelen şifreli FRAME_TASK_ACK çerçevesini çözer ve doğrular.
func (s *WireSession) ReceiveTaskAck() (*protocol.TaskAckPayload, error) {
	frame, plaintext, err := s.ReceiveEncrypted()
	if err != nil {
		return nil, err
	}
	if frame.Header.FrameType != protocol.FrameTaskAck {
		return nil, fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_TASK_ACK)", frame.Header.FrameType)
	}
	return protocol.DecodeJSON[protocol.TaskAckPayload](plaintext)
}

// ReceiveCleanupAck, Runner'dan gelen şifreli FRAME_CLEANUP_ACK çerçevesini çözer ve doğrular.
func (s *WireSession) ReceiveCleanupAck() (*protocol.CleanupAckPayload, error) {
	frame, plaintext, err := s.ReceiveEncrypted()
	if err != nil {
		return nil, err
	}
	if frame.Header.FrameType != protocol.FrameCleanupAck {
		return nil, fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_CLEANUP_ACK)", frame.Header.FrameType)
	}
	return protocol.DecodeJSON[protocol.CleanupAckPayload](plaintext)
}

// SendAbortEmergency, acil durdurma ve derhal imha emri (`FRAME_ABORT_EMERGENCY`) gönderir.
func (s *WireSession) SendAbortEmergency() error {
	return s.SendEncrypted(protocol.FrameAbortEmergency, nil, protocol.FlagEmergencyAbort)
}

// SendAbortEmergencyWithReason, gerekçe belirterek acil durum imha sinyali (`FRAME_ABORT_EMERGENCY`) iletir.
func (s *WireSession) SendAbortEmergencyWithReason(reason string) error {
	abortPayload := &protocol.EmergencyAbortPayload{
		Reason:    reason,
		Timestamp: time.Now().UnixMicro(),
	}
	data, err := protocol.EncodeJSON(abortPayload)
	if err != nil {
		return err
	}
	return s.SendEncrypted(protocol.FrameAbortEmergency, data, protocol.FlagEmergencyAbort)
}

// SendCleanupOrder, geri alma ve temizlik emri (`FRAME_CLEANUP_ORDER`) gönderir.
func (s *WireSession) SendCleanupOrder() error {
	return s.SendEncrypted(protocol.FrameCleanupOrder, nil, 0)
}

// SendCleanupOrderPayload, yapılandırılmış temizlik emrini Runner'a iletir.
func (s *WireSession) SendCleanupOrderPayload(order *protocol.CleanupOrderPayload) error {
	data, err := protocol.EncodeJSON(order)
	if err != nil {
		return err
	}
	return s.SendEncrypted(protocol.FrameCleanupOrder, data, 0)
}

// SendTerminate, planlı oturum kapatma çerçevesi (`FRAME_TERMINATE`) gönderir.
func (s *WireSession) SendTerminate() error {
	return s.SendEncrypted(protocol.FrameTerminate, nil, 0)
}

// SendScopeRevoke transmits an encrypted in-band FRAME_SCOPE_REVOKE frame (0x1F) to the runner.
func (s *WireSession) SendScopeRevoke(revoke *protocol.ScopeRevokePayload) error {
	data, err := protocol.EncodeJSON(revoke)
	if err != nil {
		return err
	}
	return s.SendEncrypted(protocol.FrameScopeRevoke, data, protocol.FlagEmergencyAbort)
}

// ReceiveScopeRevokeAck receives and decodes the FRAME_SCOPE_REVOKE_ACK from the runner.
func (s *WireSession) ReceiveScopeRevokeAck() (*protocol.ScopeRevokeAckPayload, error) {
	frame, plaintext, err := s.ReceiveEncrypted()
	if err != nil {
		return nil, err
	}
	if frame.Header.FrameType != protocol.FrameScopeRevokeAck {
		return nil, fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_SCOPE_REVOKE_ACK)", frame.Header.FrameType)
	}
	return protocol.DecodeJSON[protocol.ScopeRevokeAckPayload](plaintext)
}

// SendHeartbeat transmits an encrypted FRAME_HEARTBEAT frame (0x40) carrying monotonic timestamp.
func (s *WireSession) SendHeartbeat() error {
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], uint64(time.Now().UnixMicro()))
	return s.SendEncrypted(protocol.FrameHeartbeat, payload[:], 0)
}

// ReceiveHeartbeatAck decodes the runner's FRAME_HEARTBEAT_ACK (0x41), computes the RTT, and updates metrics.
func (s *WireSession) ReceiveHeartbeatAck() (time.Duration, error) {
	frame, plaintext, err := s.ReceiveEncrypted()
	if err != nil {
		return 0, err
	}
	if frame.Header.FrameType != protocol.FrameHeartbeatAck {
		return 0, fmt.Errorf("unexpected frame type 0x%02X (expected FRAME_HEARTBEAT_ACK)", frame.Header.FrameType)
	}

	rtt := time.Duration(0)
	if len(plaintext) >= 8 {
		sentRaw := binary.BigEndian.Uint64(plaintext[:8])
		if sentRaw <= math.MaxInt64 {
			sentMicro := int64(sentRaw) // #nosec G115 - bounded by math.MaxInt64
			nowMicro := time.Now().UnixMicro()
			if nowMicro >= sentMicro {
				rtt = time.Duration(nowMicro-sentMicro) * time.Microsecond
			}
		}
	}

	s.lastRTTMicro.Store(int64(rtt / time.Microsecond))
	s.lastHeartbeatAt.Store(time.Now().UnixMicro())
	s.missedHeartbeats.Store(0)

	return rtt, nil
}

// LastRTT returns the most recently measured round-trip latency with the runner.
func (s *WireSession) LastRTT() time.Duration {
	return time.Duration(s.lastRTTMicro.Load()) * time.Microsecond
}

// LastHeartbeat returns the time of the most recent heartbeat acknowledgment.
func (s *WireSession) LastHeartbeat() time.Time {
	return time.UnixMicro(s.lastHeartbeatAt.Load())
}

// MissedHeartbeats returns the count of consecutive unacknowledged heartbeats.
func (s *WireSession) MissedHeartbeats() int {
	return int(s.missedHeartbeats.Load())
}

// IncrementMissedHeartbeats increments the consecutive missed heartbeat counter.
func (s *WireSession) IncrementMissedHeartbeats() int {
	return int(s.missedHeartbeats.Add(1))
}

/* ============================================================================
 * WIRE PROTOCOL v3 TCP DİSPATCHER (DAĞITICI)
 * ============================================================================ */

// WireDispatcher, gelen Runner TCP bağlantılarını kabul eden, karşılıklı el sıkışmayı
// doğrulayan ve aktif oturumları thread-safe yöneten orkestratör bileşenidir.
type WireDispatcher struct {
	cfg      DispatcherConfig
	listener net.Listener

	sessions map[string]*WireSession
	mu       sync.RWMutex

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	onEstablished func(session *WireSession)
	onClosed      func(session *WireSession)
}

// NewWireDispatcher, verilen yapılandırma ile yeni bir WireDispatcher örneği oluşturur.
func NewWireDispatcher(cfg DispatcherConfig) (*WireDispatcher, error) {
	if len(cfg.MasterPrivKey) != protocol.Ed25519PrivKeySize {
		return nil, fmt.Errorf("%w: master private key must be 64 bytes", protocol.ErrInvalidKeyLength)
	}
	cfg.setDefaults()

	ctx, cancel := context.WithCancel(context.Background())
	return &WireDispatcher{
		cfg:      cfg,
		sessions: make(map[string]*WireSession),
		ctx:      ctx,
		cancel:   cancel,
	}, nil
}

// SetHooks, oturum açılış ve kapanış olay dinleyicilerini kaydeder.
func (d *WireDispatcher) SetHooks(onEstablished func(s *WireSession), onClosed func(s *WireSession)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onEstablished = onEstablished
	d.onClosed = onClosed
}

// Start, TCP dinleyicisini başlatır ve arka planda bağlantı kabul döngüsünü çalıştırır.
func (d *WireDispatcher) Start() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	l, err := net.Listen("tcp", d.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("dispatcher failed to listen on %s: %w", d.cfg.ListenAddr, err)
	}
	d.listener = l

	d.wg.Add(1)
	go d.acceptLoop()

	if d.cfg.Heartbeat.Enabled {
		d.wg.Add(1)
		go d.heartbeatWatchdogLoop()
	}

	return nil
}

func (d *WireDispatcher) heartbeatWatchdogLoop() {
	defer d.wg.Done()

	ticker := time.NewTicker(d.cfg.Heartbeat.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.probeActiveSessions()
		}
	}
}

func (d *WireDispatcher) probeActiveSessions() {
	d.mu.RLock()
	sessions := make([]*WireSession, 0, len(d.sessions))
	for _, s := range d.sessions {
		sessions = append(sessions, s)
	}
	d.mu.RUnlock()

	for _, s := range sessions {
		if s.IsClosed() {
			continue
		}
		if err := s.SendHeartbeat(); err != nil {
			missed := s.IncrementMissedHeartbeats()
			if missed >= d.cfg.Heartbeat.MaxMissed {
				_ = s.SendAbortEmergency()
				_ = s.Close()
			}
		}
	}
}

// Addr, dinleyicinin yerel ağ adresini döner.
func (d *WireDispatcher) Addr() net.Addr {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.listener != nil {
		return d.listener.Addr()
	}
	return nil
}

// ActiveSessionCount, o anda aktif şifreli oturum sayısını döner.
func (d *WireDispatcher) ActiveSessionCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.sessions)
}

// GetSession, ID'ye göre aktif bir oturumu getirir.
func (d *WireDispatcher) GetSession(id string) (*WireSession, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.sessions[id]
	return s, ok
}

// RemoteIP extracts the IP/host component from the runner's remote address.
func (s *WireSession) RemoteIP() string {
	if s.remoteIPStr != "" {
		return s.remoteIPStr
	}
	return extractRemoteIP(s.conn)
}

// ListSessions returns a snapshot of all currently active WireSessions.
func (d *WireDispatcher) ListSessions() []*WireSession {
	d.mu.RLock()
	defer d.mu.RUnlock()

	out := make([]*WireSession, 0, len(d.sessions))
	for _, s := range d.sessions {
		if !s.IsClosed() {
			out = append(out, s)
		}
	}
	return out
}

// ListenAddr returns the bound Wire v3 TCP listener address, or configured address if not started.
func (d *WireDispatcher) ListenAddr() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.listener != nil {
		return d.listener.Addr().String()
	}
	return d.cfg.ListenAddr
}

// MasterPubKey returns a copy of the 32-byte Ed25519 public key used by this dispatcher's Wire v3 handshakes.
func (d *WireDispatcher) MasterPubKey() []byte {
	if len(d.cfg.MasterPrivKey) != protocol.Ed25519PrivKeySize {
		return nil
	}
	pub := make([]byte, 32)
	copy(pub, d.cfg.MasterPrivKey[32:])
	return pub
}

// FindSessionByIP searches for an active WireSession whose reported local NIC or remote address matches targetIP.
// Prefers exact reported local NIC matches first so multi-worker NAT/proxy deployments disambiguate private IPs.
func (d *WireDispatcher) FindSessionByIP(targetIP string) (*WireSession, bool) {
	trimmed := strings.TrimSpace(targetIP)
	if trimmed == "" {
		return nil, false
	}
	parsed := net.ParseIP(trimmed)

	d.mu.RLock()
	defer d.mu.RUnlock()

	for _, s := range d.sessions {
		if !s.IsClosed() && s.hasExactLocalIP(trimmed, parsed) {
			return s, true
		}
	}
	for _, s := range d.sessions {
		if !s.IsClosed() && !s.NATDetected() && s.hasRemoteIP(trimmed, parsed) {
			return s, true
		}
	}
	for _, s := range d.sessions {
		if !s.IsClosed() && s.hasRemoteIP(trimmed, parsed) {
			return s, true
		}
	}
	return nil, false
}

// FindIdleSessionByIP searches for an active, idle WireSession matching targetIP (reported local NIC or remote peer, or any idle session if targetIP is empty)
// and atomically reserves it with TryAcquire(). Caller MUST call Release() when done.
func (d *WireDispatcher) FindIdleSessionByIP(targetIP string) (*WireSession, bool) {
	trimmed := strings.TrimSpace(targetIP)
	var parsed net.IP
	if trimmed != "" {
		parsed = net.ParseIP(trimmed)
	}

	d.mu.RLock()
	if trimmed == "" {
		for _, s := range d.sessions {
			if !s.IsClosed() && s.TryAcquire() {
				d.mu.RUnlock()
				return s, true
			}
		}
		d.mu.RUnlock()
		return nil, false
	}

	// Pass 1: Prefer exact reported local NIC IP match (critical for NAT/Proxy workers sharing peer IP)
	for _, s := range d.sessions {
		if !s.IsClosed() && s.hasExactLocalIP(trimmed, parsed) {
			if s.TryAcquire() {
				d.mu.RUnlock()
				return s, true
			}
		}
	}
	// Pass 2: Prefer non-NAT sessions matching remote peer IP
	for _, s := range d.sessions {
		if !s.IsClosed() && !s.NATDetected() && s.hasRemoteIP(trimmed, parsed) {
			if s.TryAcquire() {
				d.mu.RUnlock()
				return s, true
			}
		}
	}
	// Pass 3: Fallback to any session matching remote peer IP
	for _, s := range d.sessions {
		if !s.IsClosed() && s.hasRemoteIP(trimmed, parsed) {
			if s.TryAcquire() {
				d.mu.RUnlock()
				return s, true
			}
		}
	}
	d.mu.RUnlock()

	return nil, false
}

// HasSession reports whether a non-closed WireSession exists for sessionID.
func (d *WireDispatcher) HasSession(sessionID string) bool {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return false
	}
	d.mu.RLock()
	s, ok := d.sessions[id]
	active := ok && !s.IsClosed()
	d.mu.RUnlock()
	return active
}

// AcquireSessionByID looks up a specific active WireSession by ID and atomically reserves it with TryAcquire().
// Caller MUST call Release() when done.
func (d *WireDispatcher) AcquireSessionByID(sessionID string) (*WireSession, bool) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return nil, false
	}
	d.mu.RLock()
	s, ok := d.sessions[id]
	if ok && !s.IsClosed() && s.TryAcquire() {
		d.mu.RUnlock()
		return s, true
	}
	d.mu.RUnlock()
	return nil, false
}

// WaitForIdleSessionByIP attempts to acquire an idle WireSession matching targetIP, polling up to maxWait
// if matching sessions exist but are momentarily busy executing an in-flight task.
// Caller MUST call Release() on the returned session when done.
func (d *WireDispatcher) WaitForIdleSessionByIP(ctx context.Context, targetIP string, maxWait time.Duration) (*WireSession, bool) {
	if s, ok := d.FindIdleSessionByIP(targetIP); ok {
		return s, true
	}
	if _, exists := d.FindSessionByIP(targetIP); !exists {
		return nil, false
	}
	if maxWait <= 0 {
		maxWait = 2 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(15 * time.Millisecond):
		}
		if s, ok := d.FindIdleSessionByIP(targetIP); ok {
			return s, true
		}
		if _, exists := d.FindSessionByIP(targetIP); !exists {
			return nil, false
		}
	}
	return nil, false
}

// RegisterSession explicitly registers a WireSession with the dispatcher (used in testing and session bridging).
func (d *WireDispatcher) RegisterSession(session *WireSession) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessions[session.ID()] = session
}

// BroadcastAbortEmergency, bağlı olan tüm Runner'lara anında acil durum imha sinyali iletir.
func (d *WireDispatcher) BroadcastAbortEmergency() {
	d.mu.RLock()
	defer d.mu.RUnlock()

	for _, s := range d.sessions {
		_ = s.SendAbortEmergency()
	}
}

// DispatchScopeRevoke locates the active WireSession for sessionID/taskID and transmits FRAME_SCOPE_REVOKE.
func (d *WireDispatcher) DispatchScopeRevoke(ctx context.Context, sessionID string, payload *protocol.ScopeRevokePayload) error {
	d.mu.RLock()
	session, ok := d.sessions[sessionID]
	d.mu.RUnlock()
	if !ok {
		return fmt.Errorf("dispatcher: no active session found for id '%s'", sessionID)
	}
	return session.SendScopeRevoke(payload)
}

// Stop, TCP dinleyicisini durdurur, tüm oturumlara sonlandırma sinyali gönderir ve bekler.
func (d *WireDispatcher) Stop() error {
	d.cancel()

	d.mu.Lock()
	if d.listener != nil {
		_ = d.listener.Close()
	}

	activeSessions := make([]*WireSession, 0, len(d.sessions))
	for _, s := range d.sessions {
		activeSessions = append(activeSessions, s)
	}
	d.mu.Unlock()

	for _, s := range activeSessions {
		_ = s.Close()
	}

	d.wg.Wait()
	return nil
}

func (d *WireDispatcher) acceptLoop() {
	defer d.wg.Done()

	for {
		conn, err := d.listener.Accept()
		if err != nil {
			select {
			case <-d.ctx.Done():
				return // Normal durdurma
			default:
				time.Sleep(10 * time.Millisecond)
				continue
			}
		}

		d.wg.Add(1)
		go func(c net.Conn) {
			defer d.wg.Done()
			d.handleIncomingConn(c)
		}(conn)
	}
}

// HandleConnection enables external connection managers, such as reverse tunneling,
// HTTP CONNECT proxies, or WebSocket upgrade gateways, to hand off established
// connections to the dispatcher.
func (d *WireDispatcher) HandleConnection(conn net.Conn) {
	if conn == nil {
		return
	}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.handleIncomingConn(conn)
	}()
}

func (d *WireDispatcher) handleIncomingConn(conn net.Conn) {
	// 1. El sıkışma için zaman aşımı sınırı
	_ = conn.SetDeadline(time.Now().Add(d.cfg.HandshakeTimeout))

	handshakeSession, err := protocol.NewServerHandshakeSession(d.cfg.MasterPrivKey)
	if err != nil {
		_ = conn.Close()
		return
	}

	codec := protocol.NewStreamCodec(conn)

	// 2. FRAME_HANDSHAKE_INIT Oku
	initFrame, err := codec.ReadFrame()
	if err != nil {
		_ = conn.Close()
		return
	}

	// 3. FRAME_HANDSHAKE_RESP Üret ve Gönder
	respFrame, err := handshakeSession.HandleInit(initFrame)
	if err != nil {
		_ = conn.Close()
		return
	}

	if err := codec.WriteFrame(respFrame); err != nil {
		_ = conn.Close()
		return
	}

	// 4. FRAME_SESSION_ESTABLISHED Oku ve Doğrula
	estabFrame, err := codec.ReadFrame()
	if err != nil {
		_ = conn.Close()
		return
	}

	if err := handshakeSession.HandleEstablished(estabFrame); err != nil {
		_ = conn.Close()
		return
	}

	// 5. El sıkışma başarılı -> Başlangıç el sıkışma zaman aşımı sınırını kaldır
	_ = conn.SetDeadline(time.Time{})

	sessionID := fmt.Sprintf("runner-%s-%d-%d", conn.RemoteAddr().String(), initFrame.Header.StreamID, time.Now().UnixNano())
	session := newWireSession(sessionID, conn, codec, handshakeSession.SessionKey(), initFrame.Header.StreamID, d.cfg.ReadTimeout, d.cfg.WriteTimeout)
	if locs := handshakeSession.ClientLocalIPs(); len(locs) > 0 {
		session.SetLocalIPs(locs)
	}

	// Oturumu kaydet
	d.mu.Lock()
	d.sessions[sessionID] = session
	hookEst := d.onEstablished
	d.mu.Unlock()

	if hookEst != nil {
		hookEst(session)
	}

	// Oturum kapanışını izle
	select {
	case <-session.closeChan:
	case <-d.ctx.Done():
		_ = session.Close()
	}

	d.mu.Lock()
	delete(d.sessions, sessionID)
	hookClose := d.onClosed
	d.mu.Unlock()

	if hookClose != nil {
		hookClose(session)
	}
}
