package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// HeaderMCPSessionID carries the active MCP Streamable HTTP session identifier.
	HeaderMCPSessionID     = "Mcp-Session-Id"
	defaultMaxBodyBytes    = 4 << 20 // 4 MiB
	defaultSessionTimeout  = 30 * time.Minute
	defaultSSEKeepalive    = 15 * time.Second
	defaultSSESendQueueCap = 64
)

// HTTPTransportOptions configures MCP Streamable HTTP and SSE transport.
type HTTPTransportOptions struct {
	BearerToken        string
	AuthFile           string
	Principals         []AuthPrincipal
	AuthPolicy         *AuthPolicy
	AllowedOrigins     []string
	SessionTimeout     time.Duration
	RateLimitPerMin    int
	MaxConcurrentCalls int
	Logger             *log.Logger
}

type httpSession struct {
	id         string
	ownerID    string
	createdAt  time.Time
	lastActive time.Time
	events     chan []byte
	done       chan struct{}
	closeOnce  sync.Once
}

func newHTTPSession(id, ownerID string) *httpSession {
	now := time.Now().UTC()
	return &httpSession{
		id:         id,
		ownerID:    ownerID,
		createdAt:  now,
		lastActive: now,
		events:     make(chan []byte, defaultSSESendQueueCap),
		done:       make(chan struct{}),
	}
}

func (s *httpSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

func (s *httpSession) pushEvent(payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	select {
	case <-s.done:
		return errors.New("mcp http session closed")
	case s.events <- cp:
		return nil
	default:
		return errors.New("mcp sse outbound queue saturated")
	}
}

// HTTPHandler builds an http.Handler supporting both:
//   - MCP Streamable HTTP (POST/GET/DELETE /mcp with Mcp-Session-Id)
//   - Classic MCP HTTP+SSE (GET /mcp/sse + POST /mcp/message?sessionId=...)
//   - Health inspection (GET /healthz)
type HTTPTransport struct {
	server      *Server
	opts        HTTPTransportOptions
	authPolicy  *AuthPolicy
	authErr     error
	logger      *log.Logger
	mu          sync.RWMutex
	sessions    map[string]*httpSession
	rateMu      sync.Mutex
	rateBuckets map[string][]time.Time
	callSem     chan struct{}
	closeCh     chan struct{}
	closeOnce   sync.Once
	mux         *http.ServeMux
}

// NewHTTPTransport creates a concurrent Streamable HTTP + SSE MCP transport wrapping s.
func NewHTTPTransport(s *Server, opts HTTPTransportOptions) *HTTPTransport {
	if opts.SessionTimeout <= 0 {
		opts.SessionTimeout = defaultSessionTimeout
	}
	logger := opts.Logger
	if logger == nil && s != nil {
		logger = s.logger
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	var authPolicy *AuthPolicy
	var authErr error
	if opts.AuthPolicy != nil {
		authPolicy = opts.AuthPolicy
	} else {
		authPolicy, authErr = BuildAuthPolicy(opts.BearerToken, opts.AuthFile, opts.Principals)
		if authErr != nil {
			logger.Printf("[MCP-AUTH] Fail-closed: invalid MCP auth policy: %v", authErr)
		}
	}

	if opts.RateLimitPerMin <= 0 {
		opts.RateLimitPerMin = 300
	}
	if opts.MaxConcurrentCalls <= 0 {
		opts.MaxConcurrentCalls = 32
	}

	ht := &HTTPTransport{
		server:      s,
		opts:        opts,
		authPolicy:  authPolicy,
		authErr:     authErr,
		logger:      logger,
		sessions:    make(map[string]*httpSession),
		rateBuckets: make(map[string][]time.Time),
		callSem:     make(chan struct{}, opts.MaxConcurrentCalls),
		closeCh:     make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", ht.handleHealthz)
	mux.HandleFunc("/mcp", ht.handleStreamableMCP)
	mux.HandleFunc("/mcp/sse", ht.handleLegacySSE)
	mux.HandleFunc("/mcp/message", ht.handleLegacyMessage)
	ht.mux = mux
	return ht
}

// ServeHTTP satisfies http.Handler.
func (ht *HTTPTransport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ht.mux.ServeHTTP(w, r)
}

// Close closes all active SSE/HTTP sessions so open HTTP requests terminate cleanly on shutdown.
func (ht *HTTPTransport) Close() {
	ht.closeOnce.Do(func() {
		close(ht.closeCh)
		ht.mu.Lock()
		for id, sess := range ht.sessions {
			sess.close()
			delete(ht.sessions, id)
		}
		ht.mu.Unlock()
	})
}

// ActiveSessionCount returns the count of tracked HTTP/SSE sessions.
func (ht *HTTPTransport) ActiveSessionCount() int {
	ht.mu.RLock()
	defer ht.mu.RUnlock()
	return len(ht.sessions)
}

// ServeHTTP starts a concurrent MCP Streamable HTTP + SSE server on listenAddr
// and shuts it down cleanly when ctx is canceled.
func (s *Server) ServeHTTP(ctx context.Context, listenAddr string, opts HTTPTransportOptions) error {
	ht := NewHTTPTransport(s, opts)
	defer ht.Close()
	if ht.authErr != nil {
		return ht.authErr
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("mcp http listen failed on %s: %w", listenAddr, err)
	}

	srv := &http.Server{
		Handler:           ht,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		ht.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		<-errCh
		return nil
	case err := <-errCh:
		return err
	}
}

// ServeTransport runs the MCP server in 'stdio', 'http', or 'both' transport mode cleanly.
func (s *Server) ServeTransport(
	ctx context.Context,
	transport string,
	httpAddr string,
	httpOpts HTTPTransportOptions,
	in io.Reader,
	out io.Writer,
) error {
	mode := strings.ToLower(strings.TrimSpace(transport))
	if mode == "" {
		mode = "stdio"
	}
	if httpAddr == "" {
		httpAddr = "127.0.0.1:8090"
	}

	switch mode {
	case "stdio":
		return s.ServeStdio(ctx, in, out)
	case "http", "sse":
		s.logger.Printf("Native Go MCP Server listening in Streamable HTTP/SSE mode on http://%s (/mcp, /mcp/sse, /healthz)\n", httpAddr)
		return s.ServeHTTP(ctx, httpAddr, httpOpts)
	case "both":
		subCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		httpErrCh := make(chan error, 1)
		go func() {
			s.logger.Printf("Native Go MCP Server Streamable HTTP/SSE listener on http://%s\n", httpAddr)
			httpErrCh <- s.ServeHTTP(subCtx, httpAddr, httpOpts)
		}()

		stdioErr := s.ServeStdio(subCtx, in, out)
		cancel()
		httpErr := <-httpErrCh
		if stdioErr != nil {
			return stdioErr
		}
		return httpErr
	default:
		return fmt.Errorf("unsupported MCP transport mode %q (expected stdio, http, or both)", transport)
	}
}

func (ht *HTTPTransport) authorize(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if len(ht.opts.AllowedOrigins) > 0 {
		origin := r.Header.Get("Origin")
		if origin != "" {
			allowed := false
			for _, candidate := range ht.opts.AllowedOrigins {
				if candidate == "*" || strings.EqualFold(candidate, origin) {
					allowed = true
					break
				}
			}
			if !allowed {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return r, false
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		}
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return r, false
	}
	if ht.authErr != nil {
		http.Error(w, "mcp auth configuration error (fail-closed)", http.StatusServiceUnavailable)
		return r, false
	}
	if ht.authPolicy != nil && ht.authPolicy.RequiresAuth() {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="rric00-mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return r, false
		}
		provided := auth[len(prefix):]
		principal, ok := ht.authPolicy.AuthenticateBearer(provided)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="rric00-mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return r, false
		}
		r = r.WithContext(ContextWithPrincipal(r.Context(), principal))
	}
	return r, true
}

func requestPrincipalID(r *http.Request) string {
	if p := PrincipalFromContext(r.Context()); p != nil {
		return p.ID
	}
	return ""
}

func (ht *HTTPTransport) validateSessionOwner(sess *httpSession, r *http.Request, w http.ResponseWriter) bool {
	if sess == nil || sess.ownerID == "" {
		return true
	}
	if ownerID := requestPrincipalID(r); ownerID != "" && sess.ownerID != ownerID {
		http.Error(w, "forbidden: session belongs to another tenant principal", http.StatusForbidden)
		return false
	}
	return true
}

func (ht *HTTPTransport) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "ok",
		"transport":        "mcp-streamable-http",
		"protocol_version": ProtocolVersion,
		"cluster_enabled":  ht.server != nil && ht.server.HasMasterCluster(),
		"active_sessions":  ht.ActiveSessionCount(),
	})
}

func (ht *HTTPTransport) handleStreamableMCP(w http.ResponseWriter, r *http.Request) {
	var ok bool
	if r, ok = ht.authorize(w, r); !ok {
		return
	}

	switch r.Method {
	case http.MethodPost:
		ht.handleStreamablePost(w, r)
	case http.MethodGet:
		ht.handleStreamableGetSSE(w, r)
	case http.MethodDelete:
		sid := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
		if sid == "" {
			http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
			return
		}
		sess := ht.getSession(sid)
		if sess == nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		if !ht.validateSessionOwner(sess, r, w) {
			return
		}
		if !ht.deleteSession(sid) {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (ht *HTTPTransport) allowRateLimit(key string) bool {
	if ht.opts.RateLimitPerMin <= 0 {
		return true
	}
	if key == "" {
		key = "anonymous"
	}
	now := time.Now().UTC()
	cutoff := now.Add(-1 * time.Minute)

	ht.rateMu.Lock()
	defer ht.rateMu.Unlock()
	if ht.rateBuckets == nil {
		ht.rateBuckets = make(map[string][]time.Time)
	}
	ts := ht.rateBuckets[key]
	valid := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	if len(valid) >= ht.opts.RateLimitPerMin {
		ht.rateBuckets[key] = valid
		return false
	}
	valid = append(valid, now)
	ht.rateBuckets[key] = valid
	return true
}

func (ht *HTTPTransport) dispatchAudited(w http.ResponseWriter, r *http.Request, body []byte, reqPeek Request) ([]byte, bool) {
	principalID := requestPrincipalID(r)
	rateKey := principalID
	if rateKey == "" {
		rateKey = r.RemoteAddr
	}
	if !ht.allowRateLimit(rateKey) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return nil, false
	}

	if ht.callSem != nil {
		select {
		case ht.callSem <- struct{}{}:
			defer func() { <-ht.callSem }()
		default:
			http.Error(w, "mcp concurrency limit reached", http.StatusServiceUnavailable)
			return nil, false
		}
	}

	toolName := ""
	if reqPeek.Method == "tools/call" && len(reqPeek.Params) > 0 {
		var tp CallToolParams
		if json.Unmarshal(reqPeek.Params, &tp) == nil {
			toolName = tp.Name
		}
	}

	start := time.Now()
	respBytes, handleErr := ht.server.HandleMessage(r.Context(), body)
	durMs := time.Since(start).Milliseconds()

	status := "ok"
	if handleErr != nil {
		status = "error"
	}
	ht.logger.Printf("[MCP-AUDIT] principal=%q method=%q tool=%q duration_ms=%d status=%s",
		principalID, reqPeek.Method, toolName, durMs, status)

	if handleErr != nil {
		http.Error(w, handleErr.Error(), http.StatusInternalServerError)
		return nil, false
	}
	return respBytes, true
}

func (ht *HTTPTransport) handleStreamablePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed reading request body: %v", err), http.StatusBadRequest)
		return
	}

	var reqPeek Request
	_ = json.Unmarshal(body, &reqPeek)

	ownerID := requestPrincipalID(r)
	sid := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
	if reqPeek.Method == "initialize" {
		if sid == "" {
			sess := ht.createSession(ownerID)
			sid = sess.id
		} else {
			existing := ht.getSession(sid)
			if existing == nil {
				ht.ensureSessionWithID(sid, ownerID)
			} else if !ht.validateSessionOwner(existing, r, w) {
				return
			}
		}
	} else if sid != "" {
		sess := ht.getSession(sid)
		if sess == nil {
			http.Error(w, "invalid or expired Mcp-Session-Id", http.StatusNotFound)
			return
		}
		if !ht.validateSessionOwner(sess, r, w) {
			return
		}
		ht.touchSession(sid)
	}

	respBytes, ok := ht.dispatchAudited(w, r, body, reqPeek)
	if !ok {
		return
	}

	if sid != "" {
		w.Header().Set(HeaderMCPSessionID, sid)
	}

	if len(respBytes) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/event-stream") && !strings.Contains(accept, "application/json") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", string(respBytes))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func (ht *HTTPTransport) handleStreamableGetSSE(w http.ResponseWriter, r *http.Request) {
	sid := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
	var sess *httpSession
	if sid == "" {
		sess = ht.createSession(requestPrincipalID(r))
		sid = sess.id
	} else {
		sess = ht.getSession(sid)
		if sess == nil {
			http.Error(w, "invalid or expired Mcp-Session-Id", http.StatusNotFound)
			return
		}
		if !ht.validateSessionOwner(sess, r, w) {
			return
		}
	}

	w.Header().Set(HeaderMCPSessionID, sid)
	ht.streamSSE(w, r, sess, false)
}

func (ht *HTTPTransport) handleLegacySSE(w http.ResponseWriter, r *http.Request) {
	var ok bool
	if r, ok = ht.authorize(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := ht.createSession(requestPrincipalID(r))
	w.Header().Set(HeaderMCPSessionID, sess.id)
	ht.streamSSE(w, r, sess, true)
}

func (ht *HTTPTransport) handleLegacyMessage(w http.ResponseWriter, r *http.Request) {
	var ok bool
	if r, ok = ht.authorize(w, r); !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sid := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sid == "" {
		sid = strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
	}
	sess := ht.getSession(sid)
	if sess == nil {
		http.Error(w, "unknown or closed SSE sessionId", http.StatusNotFound)
		return
	}
	if !ht.validateSessionOwner(sess, r, w) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed reading body: %v", err), http.StatusBadRequest)
		return
	}

	var reqPeek Request
	_ = json.Unmarshal(body, &reqPeek)

	respBytes, ok := ht.dispatchAudited(w, r, body, reqPeek)
	if !ok {
		return
	}

	if len(respBytes) > 0 {
		if pushErr := sess.pushEvent(respBytes); pushErr != nil {
			http.Error(w, pushErr.Error(), http.StatusGone)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"accepted":true}`))
}

func (ht *HTTPTransport) streamSSE(w http.ResponseWriter, r *http.Request, sess *httpSession, sendEndpointEvent bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported by ResponseWriter", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	if sendEndpointEvent {
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /mcp/message?sessionId=%s\n\n", sess.id)
	} else {
		_, _ = fmt.Fprintf(w, ": connected session=%s\n\n", sess.id)
	}
	flusher.Flush()

	ticker := time.NewTicker(defaultSSEKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ht.closeCh:
			return
		case <-sess.done:
			return
		case msg := <-sess.events:
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", string(msg))
			flusher.Flush()
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func (ht *HTTPTransport) createSession(ownerID string) *httpSession {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	sid := hex.EncodeToString(raw[:])

	sess := newHTTPSession(sid, ownerID)
	ht.mu.Lock()
	ht.pruneExpiredLocked(time.Now().UTC())
	ht.sessions[sid] = sess
	ht.mu.Unlock()
	return sess
}

func (ht *HTTPTransport) ensureSessionWithID(sid, ownerID string) *httpSession {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	if s, ok := ht.sessions[sid]; ok {
		s.lastActive = time.Now().UTC()
		return s
	}
	s := newHTTPSession(sid, ownerID)
	ht.sessions[sid] = s
	return s
}

func (ht *HTTPTransport) getSession(sid string) *httpSession {
	if sid == "" {
		return nil
	}
	ht.mu.RLock()
	sess, ok := ht.sessions[sid]
	ht.mu.RUnlock()
	if !ok {
		return nil
	}
	return sess
}

func (ht *HTTPTransport) touchSession(sid string) bool {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	sess, ok := ht.sessions[sid]
	if !ok {
		return false
	}
	sess.lastActive = time.Now().UTC()
	return true
}

func (ht *HTTPTransport) deleteSession(sid string) bool {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	sess, ok := ht.sessions[sid]
	if !ok {
		return false
	}
	sess.close()
	delete(ht.sessions, sid)
	return true
}

func (ht *HTTPTransport) pruneExpiredLocked(now time.Time) {
	for id, sess := range ht.sessions {
		if now.Sub(sess.lastActive) > ht.opts.SessionTimeout {
			sess.close()
			delete(ht.sessions, id)
		}
	}
}
