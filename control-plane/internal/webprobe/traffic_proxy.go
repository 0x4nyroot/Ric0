package webprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// PassiveProxyOptions configures the local fail-closed HTTP traffic recording proxy.
type PassiveProxyOptions struct {
	ListenAddr   string   `json:"listen_addr,omitempty"` // defaults to 127.0.0.1:0
	AllowedHosts []string `json:"allowed_hosts"`         // fail-closed scope allowlist (host or host:port)
	MaxEntries   int      `json:"max_entries,omitempty"`
	MaxBodyBytes int      `json:"max_body_bytes,omitempty"`
	TimeoutSec   int      `json:"timeout_seconds,omitempty"`
	StrictTLS    bool     `json:"strict_tls,omitempty"`
	CACertPEM    string   `json:"ca_cert_pem,omitempty"`
}

// PassiveProxyRecorder is a local, scope-enforcing HTTP recording proxy that captures
// authorized client traffic into the secret-redacted TrafficImportResult pipeline.
type PassiveProxyRecorder struct {
	opts         PassiveProxyOptions
	allowedHosts map[string]struct{}
	client       *http.Client

	mu        sync.Mutex
	exchanges []capturedExchange

	srv      *http.Server
	listener net.Listener
}

// NewPassiveProxyRecorder constructs a fail-closed passive HTTP recording proxy.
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
		exchanges:    make([]capturedExchange, 0, 32),
	}, nil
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

// ServeHTTP handles HTTP proxy requests and CONNECT tunnels with fail-closed scope enforcement.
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

func (p *PassiveProxyRecorder) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := stripPort(r.Host)
	if !p.isHostAllowed(host, r.Host) || strings.HasSuffix(r.Host, ":5432") {
		http.Error(w, "SCOPE_VIOLATION: CONNECT target not in allowed_hosts", http.StatusForbidden)
		return
	}

	upConn, err := net.DialTimeout("tcp", r.Host, time.Duration(p.opts.TimeoutSec)*time.Second)
	if err != nil {
		http.Error(w, fmt.Sprintf("CONNECT dial error: %v", err), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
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
