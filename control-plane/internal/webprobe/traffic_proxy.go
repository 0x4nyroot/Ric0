package webprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PassiveProxyOptions configures the local fail-closed HTTP/HTTPS MITM recording proxy.
type PassiveProxyOptions struct {
	ListenAddr     string   `json:"listen_addr,omitempty"` // defaults to 127.0.0.1:0
	AllowedHosts   []string `json:"allowed_hosts"`         // fail-closed scope allowlist (host or host:port)
	MaxEntries     int      `json:"max_entries,omitempty"`
	MaxBodyBytes   int      `json:"max_body_bytes,omitempty"`
	TimeoutSec     int      `json:"timeout_seconds,omitempty"`
	StrictTLS      bool     `json:"strict_tls,omitempty"`
	CACertPEM      string   `json:"ca_cert_pem,omitempty"`
	EnableMITM     bool     `json:"enable_mitm,omitempty"`
	MITMCACertPEM  string   `json:"mitm_ca_cert_pem,omitempty"`
	MITMCAKeyPEM   string   `json:"mitm_ca_key_pem,omitempty"`
	AutoGenerateCA bool     `json:"auto_generate_ca,omitempty"`
}

// MITMCA holds an ECDSA Root CA and dynamically signs per-host TLS certificates for HTTPS MITM inspection.
type MITMCA struct {
	CertPEM string
	KeyPEM  string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// GenerateMITMCA creates a new ECDSA P-256 Root CA certificate and private key in PEM format.
func GenerateMITMCA(commonName string, validDays int) (string, string, error) {
	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = "Ric0 Passive Proxy Root CA"
	}
	if validDays <= 0 {
		validDays = 365
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", fmt.Errorf("generate CA serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Rric00 Security Validation"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", fmt.Errorf("create CA cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal CA key: %w", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, nil
}

// LoadOrGenerateMITMCA loads an existing CA pair from disk or creates a new one atomically.
func LoadOrGenerateMITMCA(certPath, keyPath, commonName string, validDays int) (string, string, bool, error) {
	cp := strings.TrimSpace(certPath)
	kp := strings.TrimSpace(keyPath)
	if cp != "" && kp != "" {
		cRaw, cErr := os.ReadFile(cp)
		kRaw, kErr := os.ReadFile(kp)
		if cErr == nil && kErr == nil {
			if _, err := NewMITMCA(string(cRaw), string(kRaw)); err == nil {
				return string(cRaw), string(kRaw), false, nil
			}
		}
	}
	certPEM, keyPEM, err := GenerateMITMCA(commonName, validDays)
	if err != nil {
		return "", "", false, err
	}
	if cp != "" && kp != "" {
		if err := os.MkdirAll(filepath.Dir(cp), 0700); err != nil {
			return "", "", false, err
		}
		if err := os.MkdirAll(filepath.Dir(kp), 0700); err != nil {
			return "", "", false, err
		}
		if err := os.WriteFile(cp, []byte(certPEM), 0600); err != nil {
			return "", "", false, err
		}
		if err := os.WriteFile(kp, []byte(keyPEM), 0600); err != nil {
			return "", "", false, err
		}
	}
	return certPEM, keyPEM, true, nil
}

// NewMITMCA parses a PEM-encoded CA certificate and ECDSA private key for dynamic leaf minting.
func NewMITMCA(certPEM, keyPEM string) (*MITMCA, error) {
	cBlk, _ := pem.Decode([]byte(certPEM))
	if cBlk == nil {
		return nil, fmt.Errorf("invalid MITM CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(cBlk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse MITM CA cert: %w", err)
	}
	kBlk, _ := pem.Decode([]byte(keyPEM))
	if kBlk == nil {
		return nil, fmt.Errorf("invalid MITM CA key PEM")
	}
	priv, err := x509.ParseECPrivateKey(kBlk.Bytes)
	if err != nil {
		parsedAny, pkErr := x509.ParsePKCS8PrivateKey(kBlk.Bytes)
		if pkErr != nil {
			return nil, fmt.Errorf("parse MITM CA key: %w", err)
		}
		ec, ok := parsedAny.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("MITM CA key must be ECDSA")
		}
		priv = ec
	}
	return &MITMCA{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		cert:    cert,
		key:     priv,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// CertificateForHost returns a cached or freshly minted leaf TLS certificate signed by the MITM CA.
func (ca *MITMCA) CertificateForHost(host string) (*tls.Certificate, error) {
	clean := strings.ToLower(strings.TrimSpace(stripPort(host)))
	if clean == "" {
		clean = "localhost"
	}
	ca.mu.RLock()
	if cached, ok := ca.cache[clean]; ok {
		ca.mu.RUnlock()
		return cached, nil
	}
	ca.mu.RUnlock()

	ca.mu.Lock()
	defer ca.mu.Unlock()
	if cached, ok := ca.cache[clean]; ok {
		return cached, nil
	}

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: clean},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(clean); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{clean}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafPriv.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leafCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  leafPriv,
	}
	ca.cache[clean] = leafCert
	return leafCert, nil
}

// PassiveProxyRecorder is a local, scope-enforcing HTTP/HTTPS MITM recording proxy that captures
// authorized client traffic into the secret-redacted TrafficImportResult pipeline.
type PassiveProxyRecorder struct {
	opts         PassiveProxyOptions
	allowedHosts map[string]struct{}
	client       *http.Client
	mitmCA       *MITMCA

	mu        sync.Mutex
	exchanges []capturedExchange

	srv      *http.Server
	listener net.Listener
}

// NewPassiveProxyRecorder constructs a fail-closed passive HTTP/HTTPS recording proxy.
func NewPassiveProxyRecorder(opts PassiveProxyOptions) (*PassiveProxyRecorder, error) {
	if len(opts.AllowedHosts) == 0 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: allowed_hosts must be non-empty for fail-closed passive proxy")
	}
	allowed := make(map[string]struct{}, len(opts.AllowedHosts))
	for _, h := range opts.AllowedHosts {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm == "" {
			continue
		}
		allowed[norm] = struct{}{}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: allowed_hosts contains no valid hosts")
	}

	if strings.TrimSpace(opts.ListenAddr) == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	if opts.MaxEntries <= 0 || opts.MaxEntries > MaxTrafficEntries {
		opts.MaxEntries = MaxTrafficEntries
	}
	if opts.MaxBodyBytes <= 0 || opts.MaxBodyBytes > MaxImportBodyBytes {
		opts.MaxBodyBytes = MaxImportBodyBytes
	}
	if opts.TimeoutSec <= 0 || opts.TimeoutSec > 60 {
		opts.TimeoutSec = 15
	}

	var mitmCA *MITMCA
	if opts.EnableMITM || opts.AutoGenerateCA || (strings.TrimSpace(opts.MITMCACertPEM) != "" && strings.TrimSpace(opts.MITMCAKeyPEM) != "") {
		certPEM := strings.TrimSpace(opts.MITMCACertPEM)
		keyPEM := strings.TrimSpace(opts.MITMCAKeyPEM)
		if certPEM == "" || keyPEM == "" {
			var gErr error
			certPEM, keyPEM, gErr = GenerateMITMCA("Ric0 Ephemeral MITM Proxy CA", 30)
			if gErr != nil {
				return nil, gErr
			}
		}
		var mErr error
		mitmCA, mErr = NewMITMCA(certPEM, keyPEM)
		if mErr != nil {
			return nil, mErr
		}
	}

	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(opts.TimeoutSec)*time.Second,
		true,
		nil,
		&TLSClientOptions{
			StrictTLS: opts.StrictTLS,
			CACertPEM: opts.CACertPEM,
		},
	)
	if err != nil {
		return nil, err
	}

	return &PassiveProxyRecorder{
		opts:         opts,
		allowedHosts: allowed,
		client:       client,
		mitmCA:       mitmCA,
		exchanges:    make([]capturedExchange, 0, 32),
	}, nil
}

// MITMCACertPEM returns the PEM-encoded Root CA certificate when MITM TLS interception is enabled.
func (p *PassiveProxyRecorder) MITMCACertPEM() string {
	if p.mitmCA == nil {
		return ""
	}
	return p.mitmCA.CertPEM
}

// Start binds the local TCP listener and begins serving proxy requests in the background.
func (p *PassiveProxyRecorder) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", p.opts.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("passive proxy listen %s: %w", p.opts.ListenAddr, err)
	}
	p.mu.Lock()
	p.listener = ln
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.mu.Unlock()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = p.Stop(shutCtx)
	}()

	go func() {
		_ = p.srv.Serve(ln)
	}()

	return ln.Addr().String(), nil
}

// Stop gracefully shuts down the passive proxy listener.
func (p *PassiveProxyRecorder) Stop(ctx context.Context) error {
	p.mu.Lock()
	srv := p.srv
	p.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// Addr returns the bound listener address, or empty string if not started.
func (p *PassiveProxyRecorder) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// ServeHTTP handles HTTP proxy requests, WebSocket upgrades, and CONNECT tunnels with fail-closed scope enforcement.
func (p *PassiveProxyRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}

	targetURL := r.URL.String()
	if !r.URL.IsAbs() {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		targetURL = fmt.Sprintf("%s://%s%s", scheme, r.Host, r.URL.RequestURI())
	}

	host := r.URL.Hostname()
	hostPort := r.URL.Host
	if host == "" {
		host = stripPort(r.Host)
		hostPort = r.Host
	}
	if !p.isHostAllowed(host, hostPort) {
		http.Error(w, "SCOPE_VIOLATION: target host not in passive proxy allowed_hosts", http.StatusForbidden)
		return
	}
	if strings.HasSuffix(hostPort, ":5432") {
		http.Error(w, "SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md", http.StatusForbidden)
		return
	}

	if isWebSocketUpgradeRequest(r) {
		p.handleWebSocketProxy(w, r, targetURL, hostPort)
		return
	}

	reqBodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, int64(p.opts.MaxBodyBytes)))
	_ = r.Body.Close()

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(reqBodyBytes))
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}

	reqHeaders := make(map[string]string, len(r.Header))
	var reqCookies []string
	for k, vals := range r.Header {
		if isHopByHopHeader(k) {
			continue
		}
		joined := strings.Join(vals, "; ")
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
		reqHeaders[k] = joined
		if strings.EqualFold(k, "Cookie") {
			reqCookies = append(reqCookies, extractCookieNamesFromHeader(joined)...)
		}
	}

	resp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respBodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, int64(p.opts.MaxBodyBytes)))

	respHeaders := make(map[string]string, len(resp.Header))
	var respCookies []string
	for k, vals := range resp.Header {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
		respHeaders[k] = strings.Join(vals, ", ")
		if strings.EqualFold(k, "Set-Cookie") {
			for _, sc := range vals {
				if name := extractSetCookieName(sc); name != "" {
					respCookies = append(respCookies, name)
				}
			}
		}
	}

	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBodyBytes)

	p.recordExchange(capturedExchange{
		Name:            r.Method + " " + r.URL.Path,
		Method:          strings.ToUpper(r.Method),
		RawURL:          targetURL,
		ReqHeaders:      reqHeaders,
		RespHeaders:     respHeaders,
		ReqCookieNames:  reqCookies,
		RespCookieNames: respCookies,
		ContentType:     normalizeContentType(r.Header.Get("Content-Type")),
		ReqBody:         string(reqBodyBytes),
		StatusCode:      resp.StatusCode,
	})
}

func (p *PassiveProxyRecorder) handleWebSocketProxy(w http.ResponseWriter, r *http.Request, targetURL, hostPort string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	var upConn net.Conn
	var err error
	timeout := time.Duration(p.opts.TimeoutSec) * time.Second
	if r.TLS != nil || strings.HasPrefix(strings.ToLower(targetURL), "https://") {
		tlsCfg := &tls.Config{InsecureSkipVerify: !p.opts.StrictTLS} //nolint:gosec // controlled by StrictTLS
		if p.opts.CACertPEM != "" {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM([]byte(p.opts.CACertPEM))
			tlsCfg.RootCAs = pool
		}
		upConn, err = tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", hostPort, tlsCfg)
	} else {
		upConn, err = net.DialTimeout("tcp", hostPort, timeout)
	}
	if err != nil {
		http.Error(w, fmt.Sprintf("websocket dial error: %v", err), http.StatusBadGateway)
		return
	}

	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	reqHeaders := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		reqHeaders[k] = strings.Join(vals, ", ")
	}
	if err := r.Write(upConn); err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}

	upReader := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(upReader, r)
	if err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}
	if err := resp.Write(clientConn); err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}

	p.recordExchange(capturedExchange{
		Name:        "WS " + r.URL.Path,
		Method:      http.MethodGet,
		RawURL:      targetURL,
		ReqHeaders:  reqHeaders,
		RespHeaders: map[string]string{"Upgrade": "websocket"},
		StatusCode:  resp.StatusCode,
	})

	go func() {
		defer func() { _ = upConn.Close() }()
		defer func() { _ = clientConn.Close() }()
		if clientRW != nil && clientRW.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upConn, clientRW.Reader, int64(clientRW.Reader.Buffered()))
		}
		_, _ = io.Copy(upConn, clientConn)
	}()
	go func() {
		defer func() { _ = clientConn.Close() }()
		defer func() { _ = upConn.Close() }()
		_, _ = io.Copy(clientConn, upReader)
	}()
}

func (p *PassiveProxyRecorder) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := stripPort(r.Host)
	if !p.isHostAllowed(host, r.Host) || strings.HasSuffix(r.Host, ":5432") {
		http.Error(w, "SCOPE_VIOLATION: CONNECT target not in allowed_hosts", http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	if p.mitmCA != nil {
		clientConn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

		tlsConn := tls.Server(clientConn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				sni := host
				if hello != nil && strings.TrimSpace(hello.ServerName) != "" {
					sni = hello.ServerName
				}
				return p.mitmCA.CertificateForHost(sni)
			},
		})
		if err := tlsConn.Handshake(); err != nil {
			_ = tlsConn.Close()
			return
		}

		// Serve all HTTP/WebSocket requests inside this TLS MITM tunnel through PassiveProxyRecorder.
		go func() {
			ln := newSingleConnListener(tlsConn)
			mitmSrv := &http.Server{
				Handler: http.HandlerFunc(func(mw http.ResponseWriter, mr *http.Request) {
					if mr.Host == "" {
						mr.Host = r.Host
					}
					mr.URL.Scheme = "https"
					mr.URL.Host = mr.Host
					p.ServeHTTP(mw, mr)
				}),
				ReadHeaderTimeout: 10 * time.Second,
			}
			_ = mitmSrv.Serve(ln)
		}()
		return
	}

	upConn, err := net.DialTimeout("tcp", r.Host, time.Duration(p.opts.TimeoutSec)*time.Second)
	if err != nil {
		http.Error(w, fmt.Sprintf("CONNECT dial error: %v", err), http.StatusBadGateway)
		return
	}

	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	go func() {
		defer func() { _ = upConn.Close() }()
		defer func() { _ = clientConn.Close() }()
		_, _ = io.Copy(upConn, clientConn)
	}()
	go func() {
		defer func() { _ = clientConn.Close() }()
		defer func() { _ = upConn.Close() }()
		_, _ = io.Copy(clientConn, upConn)
	}()
}

// singleConnListener adapts a single accepted net.Conn for http.Server.Serve.
type singleConnListener struct {
	conn   net.Conn
	once   sync.Once
	closed chan struct{}
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	return &singleConnListener{conn: c, closed: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var accepted net.Conn
	l.once.Do(func() {
		accepted = l.conn
	})
	if accepted != nil {
		return accepted, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

func (p *PassiveProxyRecorder) recordExchange(ex capturedExchange) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.exchanges) >= p.opts.MaxEntries {
		return
	}
	p.exchanges = append(p.exchanges, ex)
}

// RecordedCount returns the number of captured HTTP exchanges.
func (p *PassiveProxyRecorder) RecordedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.exchanges)
}

// Reset clears all recorded exchanges.
func (p *PassiveProxyRecorder) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.exchanges = p.exchanges[:0]
}

// ExportTrafficResult converts captured passive proxy traffic into a secret-redacted TrafficImportResult.
func (p *PassiveProxyRecorder) ExportTrafficResult(opts TrafficImportOptions) (*TrafficImportResult, error) {
	p.mu.Lock()
	snapshot := append([]capturedExchange(nil), p.exchanges...)
	p.mu.Unlock()

	rawSnap, _ := json.Marshal(snapshot)
	return buildTrafficImportResult("passive_proxy", rawSnap, snapshot, opts)
}

func (p *PassiveProxyRecorder) isHostAllowed(host, hostPort string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	hp := strings.ToLower(strings.TrimSpace(hostPort))
	if _, ok := p.allowedHosts[h]; ok {
		return true
	}
	if _, ok := p.allowedHosts[hp]; ok {
		return true
	}
	return false
}

func stripPort(hostPort string) string {
	h, _, err := net.SplitHostPort(hostPort)
	if err == nil {
		return h
	}
	return hostPort
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func isWebSocketUpgradeRequest(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}
