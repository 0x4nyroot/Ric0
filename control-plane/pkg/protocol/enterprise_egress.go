package protocol

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

/* ============================================================================
 * 1. ENTERPRISE SSL-INSPECTION (TLS-BUMP / MITM) PROXY SIMULATOR
 * ============================================================================ */

// SSLProxyConfig configures an enterprise SSL-inspecting forward proxy simulator.
type SSLProxyConfig struct {
	ListenAddr               string      // e.g. "127.0.0.1:0"
	ExpectedUser             string      // Optional Basic Auth username
	ExpectedPass             string      // Optional Basic Auth password
	EnforceHTTPOrWebSocketL7 bool        // Block raw non-HTTP/non-WS binary inside bumped TLS
	UpstreamTLS              bool        // Dial upstream target over TLS (WSS gateway)
	UpstreamTLSConfig        *tls.Config // Optional upstream TLS config (defaults to InsecureSkipVerify for bumped upstream)
}

// SSLProxyMetrics holds empirical telemetry counters for the SSL-inspecting proxy.
type SSLProxyMetrics struct {
	ConnectRequests            int64
	AuthFailures               int64
	TLSBumpedSessions          int64
	WebSocketUpgradesInspected int64
	BlockedNonHTTPPayloads     int64
	TamperedFramesInjected     int64
	BytesForwardedC2S          int64
	BytesForwardedS2C          int64
}

// SSLInspectingProxySimulator simulates a corporate SSL-inspection proxy (e.g. Zscaler / Squid SSL-Bump)
// that terminates client TLS connections after HTTP CONNECT using a dynamically minted Enterprise
// Inspection CA certificate, inspects layer-7 HTTP/WebSocket traffic, and re-establishes an
// upstream connection to the Control Plane / Reverse Gateway.
type SSLInspectingProxySimulator struct {
	cfg      SSLProxyConfig
	listener net.Listener

	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caCertPEM []byte

	certCacheMu sync.Mutex
	certCache   map[string]tls.Certificate

	tamperInnerFrames atomic.Bool

	connectRequests            atomic.Int64
	authFailures               atomic.Int64
	tlsBumpedSessions          atomic.Int64
	webSocketUpgradesInspected atomic.Int64
	blockedNonHTTPPayloads     atomic.Int64
	tamperedFramesInjected     atomic.Int64
	bytesForwardedC2S          atomic.Int64
	bytesForwardedS2C          atomic.Int64

	closed chan struct{}
	wg     sync.WaitGroup
}

// NewSSLInspectingProxySimulator initializes and starts an enterprise SSL-inspecting proxy simulator.
func NewSSLInspectingProxySimulator(cfg SSLProxyConfig) (*SSLInspectingProxySimulator, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ssl-proxy: generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-10 * time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Enterprise-SSL-Inspection-Proxy-Root-CA",
			Organization: []string{"Corp Security Egress Inspection Proxy"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("ssl-proxy: create CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	var pemBuf bytes.Buffer
	_ = pem.Encode(&pemBuf, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("ssl-proxy: listen on %s: %w", cfg.ListenAddr, err)
	}

	p := &SSLInspectingProxySimulator{
		cfg:       cfg,
		listener:  l,
		caCert:    caCert,
		caKey:     caKey,
		caCertPEM: pemBuf.Bytes(),
		certCache: make(map[string]tls.Certificate),
		closed:    make(chan struct{}),
	}

	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the proxy's listening TCP address.
func (p *SSLInspectingProxySimulator) Addr() net.Addr {
	return p.listener.Addr()
}

// InspectionCAPEM returns the PEM-encoded X.509 certificate of the proxy's SSL-inspection CA.
func (p *SSLInspectingProxySimulator) InspectionCAPEM() []byte {
	out := make([]byte, len(p.caCertPEM))
	copy(out, p.caCertPEM)
	return out
}

// InspectionCertPool returns an x509.CertPool trusting the proxy's SSL-inspection CA.
func (p *SSLInspectingProxySimulator) InspectionCertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	_ = pool.AppendCertsFromPEM(p.caCertPEM)
	return pool
}

// SetTamperInnerFrames enables or disables active MITM byte-tampering on inner frames
// after WebSocket upgrade (used to prove Wire Protocol v3 fail-closed cryptographic immunity).
func (p *SSLInspectingProxySimulator) SetTamperInnerFrames(enable bool) {
	p.tamperInnerFrames.Store(enable)
}

// Metrics returns a snapshot of empirical SSL-inspection proxy telemetry counters.
func (p *SSLInspectingProxySimulator) Metrics() SSLProxyMetrics {
	return SSLProxyMetrics{
		ConnectRequests:            p.connectRequests.Load(),
		AuthFailures:               p.authFailures.Load(),
		TLSBumpedSessions:          p.tlsBumpedSessions.Load(),
		WebSocketUpgradesInspected: p.webSocketUpgradesInspected.Load(),
		BlockedNonHTTPPayloads:     p.blockedNonHTTPPayloads.Load(),
		TamperedFramesInjected:     p.tamperedFramesInjected.Load(),
		BytesForwardedC2S:          p.bytesForwardedC2S.Load(),
		BytesForwardedS2C:          p.bytesForwardedS2C.Load(),
	}
}

// Close stops the SSL-inspecting proxy simulator.
func (p *SSLInspectingProxySimulator) Close() error {
	close(p.closed)
	err := p.listener.Close()
	p.wg.Wait()
	return err
}

func (p *SSLInspectingProxySimulator) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		p.wg.Add(1)
		go func(conn net.Conn) {
			defer p.wg.Done()
			p.handleConn(conn)
		}(c)
	}
}

func (p *SSLInspectingProxySimulator) mintBumpedCertificate(targetHost string) (tls.Certificate, error) {
	hostOnly := targetHost
	if h, _, err := net.SplitHostPort(targetHost); err == nil && h != "" {
		hostOnly = h
	}
	if hostOnly == "" {
		hostOnly = "localhost"
	}

	p.certCacheMu.Lock()
	if cached, ok := p.certCache[hostOnly]; ok {
		p.certCacheMu.Unlock()
		return cached, nil
	}
	p.certCacheMu.Unlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hostOnly,
			Organization: []string{"SSL-Inspected Dynamic Leaf Certificate"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "gateway.rico.internal"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if ip := net.ParseIP(hostOnly); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else {
		tmpl.DNSNames = append(tmpl.DNSNames, hostOnly)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	var certPEM, keyPEM bytes.Buffer
	_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	_ = pem.Encode(&keyPEM, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(certPEM.Bytes(), keyPEM.Bytes())
	if err != nil {
		return tls.Certificate{}, err
	}

	p.certCacheMu.Lock()
	p.certCache[hostOnly] = tlsCert
	p.certCacheMu.Unlock()
	return tlsCert, nil
}

func (p *SSLInspectingProxySimulator) handleConn(clientConn net.Conn) {
	defer func() { _ = clientConn.Close() }()

	reader := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	p.connectRequests.Add(1)

	if req.Method != http.MethodConnect {
		_, _ = clientConn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"))
		return
	}

	// 1. Validate Proxy Basic Authentication if configured
	if p.cfg.ExpectedUser != "" {
		authHdr := req.Header.Get("Proxy-Authorization")
		if !strings.HasPrefix(authHdr, "Basic ") {
			p.authFailures.Add(1)
			_, _ = clientConn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"CorpSSLProxy\"\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		rawCreds, decErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHdr, "Basic "))
		if decErr != nil {
			p.authFailures.Add(1)
			_, _ = clientConn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		parts := strings.SplitN(string(rawCreds), ":", 2)
		if len(parts) != 2 || parts[0] != p.cfg.ExpectedUser || parts[1] != p.cfg.ExpectedPass {
			p.authFailures.Add(1)
			_, _ = clientConn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
			return
		}
	}

	// 2. Dial upstream target
	rawUpstream, err := net.DialTimeout("tcp", req.RequestURI, 5*time.Second)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	defer func() { _ = rawUpstream.Close() }()

	var upstreamConn net.Conn = rawUpstream
	if p.cfg.UpstreamTLS {
		upTLSCfg := p.cfg.UpstreamTLSConfig
		if upTLSCfg == nil {
			// #nosec G402 - Proxy simulator terminating & re-encrypting upstream lab connection
			upTLSCfg = &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
			}
		}
		tlsUp := tls.Client(rawUpstream, upTLSCfg)
		if err := tlsUp.Handshake(); err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		upstreamConn = tlsUp
	}

	// 3. Send HTTP 200 Connection Established to client
	ack := "HTTP/1.1 200 Connection established\r\nProxy-Agent: Rric00-SSLInspection-Proxy/3.0\r\nX-SSL-Bump: active\r\n\r\n"
	if _, err := clientConn.Write([]byte(ack)); err != nil {
		return
	}

	// 4. Perform TLS-Bump (SSL Inspection) on the client stream using dynamically minted CA leaf cert
	bumpedCert, err := p.mintBumpedCertificate(req.RequestURI)
	if err != nil {
		return
	}
	bumpedServerTLS := tls.Server(&bufferedConn{Conn: clientConn, r: reader}, &tls.Config{
		Certificates: []tls.Certificate{bumpedCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := bumpedServerTLS.Handshake(); err != nil {
		return
	}
	defer func() { _ = bumpedServerTLS.Close() }()
	p.tlsBumpedSessions.Add(1)

	bumpedReader := bufio.NewReader(bumpedServerTLS)

	// 5. Layer-7 Deep Packet Inspection (DPI) on decrypted plaintext inside the bumped TLS tunnel
	if p.cfg.EnforceHTTPOrWebSocketL7 {
		peekBytes, peekErr := bumpedReader.Peek(4)
		if peekErr != nil {
			return
		}
		prefix := string(peekBytes)
		if prefix != "GET " && prefix != "POST" && prefix != "HEAD" && prefix != "PUT " {
			p.blockedNonHTTPPayloads.Add(1)
			_, _ = bumpedServerTLS.Write([]byte("HTTP/1.1 403 Forbidden\r\nX-SSL-Inspection-Block: Raw-Binary-Protocol-Rejected\r\nContent-Length: 0\r\n\r\n"))
			return
		}

		innerReq, reqErr := http.ReadRequest(bumpedReader)
		if reqErr != nil {
			p.blockedNonHTTPPayloads.Add(1)
			return
		}
		// Inject corporate proxy inspection headers before forwarding upstream
		innerReq.Header.Set("Via", "1.1 rico-ssl-inspection-proxy")
		innerReq.Header.Set("X-SSL-Inspected", "true")
		if strings.EqualFold(innerReq.Header.Get("Upgrade"), "websocket") {
			p.webSocketUpgradesInspected.Add(1)
		}

		var reqBuf bytes.Buffer
		if err := innerReq.Write(&reqBuf); err != nil {
			return
		}
		if _, err := upstreamConn.Write(reqBuf.Bytes()); err != nil {
			return
		}
		p.bytesForwardedC2S.Add(int64(reqBuf.Len()))
	}

	// 6. Bidirectional inspected stream forwarding (with optional MITM inner frame tamper test)
	var pipeWg sync.WaitGroup
	pipeWg.Add(2)

	// Client -> Server
	go func() {
		defer pipeWg.Done()
		buf := make([]byte, 16384)
		for {
			n, rErr := bumpedReader.Read(buf)
			if n > 0 {
				p.bytesForwardedC2S.Add(int64(n))
				if _, wErr := upstreamConn.Write(buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		_ = upstreamConn.Close()
	}()

	// Server -> Client (optionally tampering inner binary frame after 101 Switching Protocols)
	go func() {
		defer pipeWg.Done()
		buf := make([]byte, 16384)
		sawUpgrade := false
		tamperedOnce := false
		for {
			n, rErr := upstreamConn.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if !sawUpgrade && bytes.Contains(chunk, []byte("101 Switching Protocols")) {
					sawUpgrade = true
					// If additional binary frame bytes arrived in the same read after \r\n\r\n
					if p.tamperInnerFrames.Load() && !tamperedOnce {
						if idx := bytes.Index(chunk, []byte("\r\n\r\n")); idx >= 0 && idx+4 < len(chunk) {
							payIdx := len(chunk) - 1
							chunk[payIdx] ^= 0xFF
							tamperedOnce = true
							p.tamperedFramesInjected.Add(1)
						}
					}
				} else if sawUpgrade && p.tamperInnerFrames.Load() && !tamperedOnce && len(chunk) > 8 {
					chunk[len(chunk)-1] ^= 0xFF
					tamperedOnce = true
					p.tamperedFramesInjected.Add(1)
				}
				p.bytesForwardedS2C.Add(int64(n))
				if _, wErr := bumpedServerTLS.Write(chunk); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		_ = bumpedServerTLS.Close()
	}()

	pipeWg.Wait()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

/* ============================================================================
 * 2. STRICT EGRESS FIREWALL & MANY-TO-ONE SNAT GATEWAY SIMULATOR
 * ============================================================================ */

// StrictEgressFirewallConfig configures an enterprise egress firewall and NAT conntrack appliance.
type StrictEgressFirewallConfig struct {
	ListenAddr             string        // Local ingress address for internal VLAN workers
	ForwardTargetAddr      string        // Default destination (e.g. corporate proxy or gateway)
	AllowedDestPorts       []int         // Whitelisted destination ports (if non-empty, others blocked)
	RequireTLSOrHTTPHeader bool          // DPI check: block raw non-TLS / non-HTTP binary streams
	IdleTimeout            time.Duration // Conntrack idle reaper window (0 = disabled)
}

// EgressFirewallMetrics captures empirical firewall enforcement and NAT conntrack counters.
type EgressFirewallMetrics struct {
	TotalConnections    int64
	AllowedConnections  int64
	BlockedByPortPolicy int64
	BlockedByDPIPolicy  int64
	IdleTimeoutDrops    int64
	ChaosResetDrops     int64
	ActiveConnections   int64
}

// StrictEgressFirewallSimulator enforces corporate outbound port whitelists, protocol DPI,
// many-to-one SNAT translation, and conntrack idle timeout reaping.
type StrictEgressFirewallSimulator struct {
	cfg          StrictEgressFirewallConfig
	listener     net.Listener
	allowedPorts map[int]bool

	totalConns       atomic.Int64
	allowedConns     atomic.Int64
	blockedPortConns atomic.Int64
	blockedDPIConns  atomic.Int64
	idleDrops        atomic.Int64
	chaosDrops       atomic.Int64
	activeConns      atomic.Int64

	connsMu     sync.Mutex
	activeTable map[net.Conn]struct{}

	closed chan struct{}
	wg     sync.WaitGroup
}

// NewStrictEgressFirewallSimulator creates and starts a strict egress firewall simulator.
func NewStrictEgressFirewallSimulator(cfg StrictEgressFirewallConfig) (*StrictEgressFirewallSimulator, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.ForwardTargetAddr == "" {
		return nil, errors.New("egress-firewall: ForwardTargetAddr cannot be empty")
	}
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("egress-firewall: listen on %s: %w", cfg.ListenAddr, err)
	}

	portMap := make(map[int]bool, len(cfg.AllowedDestPorts))
	for _, p := range cfg.AllowedDestPorts {
		portMap[p] = true
	}

	fw := &StrictEgressFirewallSimulator{
		cfg:          cfg,
		listener:     l,
		allowedPorts: portMap,
		activeTable:  make(map[net.Conn]struct{}),
		closed:       make(chan struct{}),
	}

	fw.wg.Add(1)
	go fw.acceptLoop()
	return fw, nil
}

// Addr returns the firewall ingress address.
func (fw *StrictEgressFirewallSimulator) Addr() net.Addr {
	return fw.listener.Addr()
}

// Metrics returns a snapshot of empirical firewall counters.
func (fw *StrictEgressFirewallSimulator) Metrics() EgressFirewallMetrics {
	return EgressFirewallMetrics{
		TotalConnections:    fw.totalConns.Load(),
		AllowedConnections:  fw.allowedConns.Load(),
		BlockedByPortPolicy: fw.blockedPortConns.Load(),
		BlockedByDPIPolicy:  fw.blockedDPIConns.Load(),
		IdleTimeoutDrops:    fw.idleDrops.Load(),
		ChaosResetDrops:     fw.chaosDrops.Load(),
		ActiveConnections:   fw.activeConns.Load(),
	}
}

// DropAllActiveConnections simulates a NAT state-table flush or WAN link reset during soak tests.
func (fw *StrictEgressFirewallSimulator) DropAllActiveConnections() int {
	fw.connsMu.Lock()
	conns := make([]net.Conn, 0, len(fw.activeTable))
	for c := range fw.activeTable {
		conns = append(conns, c)
	}
	fw.connsMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
		fw.chaosDrops.Add(1)
	}
	return len(conns)
}

// Close shuts down the egress firewall simulator.
func (fw *StrictEgressFirewallSimulator) Close() error {
	close(fw.closed)
	err := fw.listener.Close()
	_ = fw.DropAllActiveConnections()
	fw.wg.Wait()
	return err
}

func (fw *StrictEgressFirewallSimulator) acceptLoop() {
	defer fw.wg.Done()
	for {
		c, err := fw.listener.Accept()
		if err != nil {
			select {
			case <-fw.closed:
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		fw.wg.Add(1)
		go func(clientConn net.Conn) {
			defer fw.wg.Done()
			fw.handleConn(clientConn)
		}(c)
	}
}

func (fw *StrictEgressFirewallSimulator) handleConn(clientConn net.Conn) {
	defer func() { _ = clientConn.Close() }()
	fw.totalConns.Add(1)

	// 1. Check destination port policy against ForwardTargetAddr
	if len(fw.allowedPorts) > 0 {
		_, portStr, err := net.SplitHostPort(fw.cfg.ForwardTargetAddr)
		if err != nil {
			fw.blockedPortConns.Add(1)
			return
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || !fw.allowedPorts[portNum] {
			fw.blockedPortConns.Add(1)
			return
		}
	}

	br := bufio.NewReader(clientConn)

	// 2. Deep Packet Inspection (DPI): verify TLS ClientHello (0x16 0x03) or HTTP verb
	if fw.cfg.RequireTLSOrHTTPHeader {
		_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		peek, err := br.Peek(4)
		_ = clientConn.SetReadDeadline(time.Time{})
		if err != nil || len(peek) < 4 {
			fw.blockedDPIConns.Add(1)
			return
		}
		isTLS := peek[0] == 0x16 && peek[1] == 0x03
		s := string(peek)
		isHTTP := s == "CONN" || s == "GET " || s == "POST" || s == "HEAD" || s == "PRI "
		if !isTLS && !isHTTP {
			fw.blockedDPIConns.Add(1)
			return
		}
	}

	targetConn, err := net.DialTimeout("tcp", fw.cfg.ForwardTargetAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = targetConn.Close() }()

	fw.allowedConns.Add(1)
	fw.activeConns.Add(1)
	defer fw.activeConns.Add(-1)

	fw.connsMu.Lock()
	fw.activeTable[clientConn] = struct{}{}
	fw.connsMu.Unlock()
	defer func() {
		fw.connsMu.Lock()
		delete(fw.activeTable, clientConn)
		fw.connsMu.Unlock()
	}()

	var lastActivityUnixNano atomic.Int64
	lastActivityUnixNano.Store(time.Now().UnixNano())

	doneCh := make(chan struct{})
	var closeOnce sync.Once
	markDone := func() {
		closeOnce.Do(func() { close(doneCh) })
	}

	if fw.cfg.IdleTimeout > 0 {
		fw.wg.Add(1)
		go func() {
			defer fw.wg.Done()
			ticker := time.NewTicker(fw.cfg.IdleTimeout / 3)
			if fw.cfg.IdleTimeout/3 < 5*time.Millisecond {
				ticker.Reset(5 * time.Millisecond)
			}
			defer ticker.Stop()
			for {
				select {
				case <-doneCh:
					return
				case <-fw.closed:
					return
				case <-ticker.C:
					last := time.Unix(0, lastActivityUnixNano.Load())
					if time.Since(last) > fw.cfg.IdleTimeout {
						fw.idleDrops.Add(1)
						_ = clientConn.Close()
						_ = targetConn.Close()
						return
					}
				}
			}
		}()
	}

	var pipeWg sync.WaitGroup
	pipeWg.Add(2)

	copyWithActivity := func(dst io.Writer, src io.Reader, closer io.Closer) {
		defer pipeWg.Done()
		buf := make([]byte, 16384)
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				lastActivityUnixNano.Store(time.Now().UnixNano())
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		_ = closer.Close()
	}

	go copyWithActivity(targetConn, br, targetConn)
	go copyWithActivity(clientConn, targetConn, clientConn)

	pipeWg.Wait()
	markDone()
}

/* ============================================================================
 * 3. ENTERPRISE EGRESS TUNNEL DIALER (FIREWALL -> SSL-BUMP PROXY -> WSS)
 * ============================================================================ */

// EnterpriseEgressDialConfig configures an outbound Runner/Slave connection through
// a strict egress firewall, an HTTP CONNECT / SSL-Inspecting proxy, and RFC 6455 WebSocket over TLS.
type EnterpriseEgressDialConfig struct {
	EntryAddr   string      // Ingress address (Firewall Addr or Proxy Addr)
	TargetAddr  string      // Ultimate Reverse Gateway host:port for HTTP CONNECT
	ProxyUser   string      // Optional Proxy Basic Auth username
	ProxyPass   string      // Optional Proxy Basic Auth password
	UseTLS      bool        // Wrap tunnel in outer TLS (WSS / HTTPS)
	TLSConfig   *tls.Config // Outer TLS config (e.g. trusting SSL-Inspection Proxy CA)
	UseWS       bool        // Perform RFC 6455 WebSocket Upgrade (/wire/v3)
	WSPath      string      // WebSocket URI path (default: "/wire/v3")
	DialTimeout time.Duration
}

// DialEnterpriseEgressTunnel dials through an enterprise egress firewall and HTTP CONNECT /
// SSL-inspection proxy, performs the outer TLS handshake + RFC 6455 WebSocket upgrade,
// and returns a net.Conn ready for inner Wire Protocol v3 mutual authentication.
func DialEnterpriseEgressTunnel(cfg EnterpriseEgressDialConfig) (net.Conn, error) {
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	entry := cfg.EntryAddr
	if entry == "" {
		entry = cfg.TargetAddr
	}
	if entry == "" {
		return nil, errors.New("enterprise-dial: EntryAddr or TargetAddr required")
	}
	if strings.ContainsAny(cfg.TargetAddr, "\r\n") ||
		strings.ContainsAny(cfg.WSPath, "\r\n") ||
		strings.ContainsAny(cfg.ProxyUser, "\r\n") ||
		strings.ContainsAny(cfg.ProxyPass, "\r\n") {
		return nil, errors.New("enterprise-dial: control characters (CR/LF) forbidden in HTTP tunnel headers")
	}
	if cfg.ProxyUser == "" && cfg.ProxyPass != "" {
		return nil, errors.New("enterprise-dial: ProxyPass requires non-empty ProxyUser")
	}
	if cfg.UseWS && cfg.WSPath != "" && !strings.HasPrefix(cfg.WSPath, "/") {
		return nil, errors.New("enterprise-dial: WSPath must start with '/'")
	}

	rawConn, err := net.DialTimeout("tcp", entry, timeout)
	if err != nil {
		return nil, fmt.Errorf("enterprise-dial: connect %s failed: %w", entry, err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	// 1. If TargetAddr differs from EntryAddr (or proxy auth is set), perform HTTP CONNECT
	reader := bufio.NewReader(rawConn)
	if cfg.TargetAddr != "" && (cfg.TargetAddr != cfg.EntryAddr || cfg.ProxyUser != "") {
		var connectReq string
		if cfg.ProxyUser != "" {
			creds := base64.StdEncoding.EncodeToString([]byte(cfg.ProxyUser + ":" + cfg.ProxyPass))
			connectReq = fmt.Sprintf(
				"CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Rric00-Runner/3.0\r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: Basic %s\r\n\r\n",
				cfg.TargetAddr, cfg.TargetAddr, creds,
			)
		} else {
			connectReq = fmt.Sprintf(
				"CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Rric00-Runner/3.0\r\nProxy-Connection: Keep-Alive\r\n\r\n",
				cfg.TargetAddr, cfg.TargetAddr,
			)
		}
		if _, err := rawConn.Write([]byte(connectReq)); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("enterprise-dial: write CONNECT failed: %w", err)
		}
		connectHTTPReq := &http.Request{Method: http.MethodConnect}
		resp, err := http.ReadResponse(reader, connectHTTPReq)
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("enterprise-dial: read CONNECT response failed: %w", err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if resp.StatusCode != http.StatusOK {
			_ = rawConn.Close()
			return nil, fmt.Errorf("enterprise-dial: proxy rejected CONNECT with HTTP %d", resp.StatusCode)
		}
	}

	var transportConn net.Conn = &bufferedConn{Conn: rawConn, r: reader}

	// 2. Outer TLS Handshake (terminated either by SSL-Inspection Proxy or by Reverse Gateway)
	if cfg.UseTLS {
		tlsCfg := cfg.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
		}
		if tlsCfg.ServerName == "" {
			host := "localhost"
			if cfg.TargetAddr != "" {
				if h, _, splitErr := net.SplitHostPort(cfg.TargetAddr); splitErr == nil && h != "" {
					host = h
				}
			}
			tlsCfg.ServerName = host
		}
		tlsClient := tls.Client(transportConn, tlsCfg)
		if err := tlsClient.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("enterprise-dial: outer TLS handshake failed: %w", err)
		}
		transportConn = tlsClient
	}

	// 3. RFC 6455 WebSocket Upgrade Handshake
	if cfg.UseWS {
		wsPath := cfg.WSPath
		if wsPath == "" {
			wsPath = "/wire/v3"
		}
		hostHdr := cfg.TargetAddr
		if hostHdr == "" {
			hostHdr = cfg.EntryAddr
		}
		var wsNonce [16]byte
		if _, err := rand.Read(wsNonce[:]); err != nil {
			_ = transportConn.Close()
			return nil, fmt.Errorf("enterprise-dial: generate WebSocket nonce failed: %w", err)
		}
		wsKey := base64.StdEncoding.EncodeToString(wsNonce[:])
		upgradeReq := fmt.Sprintf(
			"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: https://%s\r\n\r\n",
			wsPath, hostHdr, wsKey, hostHdr,
		)
		if _, err := transportConn.Write([]byte(upgradeReq)); err != nil {
			_ = transportConn.Close()
			return nil, fmt.Errorf("enterprise-dial: write WebSocket upgrade failed: %w", err)
		}
		wsReader := bufio.NewReader(transportConn)
		wsHTTPReq := &http.Request{Method: http.MethodGet}
		wsResp, err := http.ReadResponse(wsReader, wsHTTPReq)
		if err != nil {
			_ = transportConn.Close()
			return nil, fmt.Errorf("enterprise-dial: read WebSocket upgrade response failed: %w", err)
		}
		if wsResp.Body != nil {
			_ = wsResp.Body.Close()
		}
		if wsResp.StatusCode != http.StatusSwitchingProtocols {
			_ = transportConn.Close()
			return nil, fmt.Errorf("enterprise-dial: WebSocket upgrade rejected with HTTP %d", wsResp.StatusCode)
		}
		expectedAccept := ComputeWebSocketAccept(wsKey)
		if gotAccept := strings.TrimSpace(wsResp.Header.Get("Sec-WebSocket-Accept")); gotAccept != expectedAccept {
			_ = transportConn.Close()
			return nil, fmt.Errorf("enterprise-dial: invalid Sec-WebSocket-Accept %q (want %q)", gotAccept, expectedAccept)
		}
		_ = transportConn.SetDeadline(time.Time{})
		return NewWebSocketConn(transportConn, wsReader, true), nil
	}

	_ = transportConn.SetDeadline(time.Time{})
	return transportConn, nil
}
