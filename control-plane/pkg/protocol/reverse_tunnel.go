package protocol

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 - RFC 6455 explicitly mandates SHA-1 for WebSocket handshake verification
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// RFC 6455 constant UUID for WebSocket handshake key derivation
const wsUUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// ErrInvalidWebSocketFrame is returned when a peer sends a malformed or disallowed RFC 6455 frame.
var ErrInvalidWebSocketFrame = errors.New("protocol: invalid RFC 6455 WebSocket frame")

/* ============================================================================
 * HTTP CONNECT PROXY SIMULATOR (KURUMSAL PROXY SİMÜLATÖRÜ)
 * ============================================================================ */

// HTTPConnectProxySimulator simulates an enterprise forward HTTP CONNECT proxy for testing
// egress tunneling and proxy authentication.
type HTTPConnectProxySimulator struct {
	listener     net.Listener
	expectedUser string
	expectedPass string
	closed       chan struct{}
	wg           sync.WaitGroup
}

// NewHTTPConnectProxySimulator starts a local HTTP CONNECT proxy simulator.
func NewHTTPConnectProxySimulator(listenAddr string, expectedUser, expectedPass string) (*HTTPConnectProxySimulator, error) {
	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy simulator failed to listen on %s: %w", listenAddr, err)
	}

	sim := &HTTPConnectProxySimulator{
		listener:     l,
		expectedUser: expectedUser,
		expectedPass: expectedPass,
		closed:       make(chan struct{}),
	}

	sim.wg.Add(1)
	go sim.acceptLoop()

	return sim, nil
}

// Addr returns the proxy simulator's local listening address.
func (p *HTTPConnectProxySimulator) Addr() net.Addr {
	return p.listener.Addr()
}

// Close stops the proxy simulator.
func (p *HTTPConnectProxySimulator) Close() error {
	close(p.closed)
	err := p.listener.Close()
	p.wg.Wait()
	return err
}

func (p *HTTPConnectProxySimulator) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.listener.Accept()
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
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleProxyConn(c)
		}(clientConn)
	}
}

func (p *HTTPConnectProxySimulator) handleProxyConn(clientConn net.Conn) {
	defer func() { _ = clientConn.Close() }()

	reader := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}

	if req.Method != http.MethodConnect {
		resp := "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"
		_, _ = clientConn.Write([]byte(resp))
		return
	}

	// Verify Basic Authentication if configured
	if p.expectedUser != "" {
		authHeader := req.Header.Get("Proxy-Authorization")
		if !strings.HasPrefix(authHeader, "Basic ") {
			resp := "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Rric00\"\r\nContent-Length: 0\r\n\r\n"
			_, _ = clientConn.Write([]byte(resp))
			return
		}

		payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHeader, "Basic "))
		if err != nil {
			resp := "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
			_, _ = clientConn.Write([]byte(resp))
			return
		}

		parts := strings.SplitN(string(payload), ":", 2)
		if len(parts) != 2 || parts[0] != p.expectedUser || parts[1] != p.expectedPass {
			resp := "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
			_, _ = clientConn.Write([]byte(resp))
			return
		}
	}

	// Dial the requested target host:port
	targetConn, err := net.DialTimeout("tcp", req.RequestURI, 5*time.Second)
	if err != nil {
		resp := fmt.Sprintf("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		_, _ = clientConn.Write([]byte(resp))
		return
	}
	defer func() { _ = targetConn.Close() }()

	// Acknowledge connection established
	ack := "HTTP/1.1 200 Connection established\r\nProxy-Agent: Rric00-ProxySimulator\r\n\r\n"
	if _, err := clientConn.Write([]byte(ack)); err != nil {
		return
	}

	// Bidirectional raw stream copy
	var pipeWg sync.WaitGroup
	pipeWg.Add(2)

	go func() {
		defer pipeWg.Done()
		_, _ = io.Copy(targetConn, reader)
		_ = targetConn.Close()
	}()

	go func() {
		defer pipeWg.Done()
		_, _ = io.Copy(clientConn, targetConn)
		_ = clientConn.Close()
	}()

	pipeWg.Wait()
}

/* ============================================================================
 * RFC 6455 WEBSOCKET GATEWAY & NET.CONN ADAPTER
 * ============================================================================ */

// ComputeWebSocketAccept computes the Sec-WebSocket-Accept response header.
func ComputeWebSocketAccept(key string) string {
	// #nosec G401 - RFC 6455 mandates SHA-1 hash for the Sec-WebSocket-Accept token
	h := sha1.New()
	h.Write([]byte(key + wsUUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// WebSocketConn wraps a hijacked net.Conn and transparently frames/unframes RFC 6455 binary frames.
type WebSocketConn struct {
	net.Conn
	br        *bufio.Reader
	readBuf   []byte
	readMu    sync.Mutex
	writeMu   sync.Mutex
	isClient  bool
}

// NewWebSocketConn wraps an upgraded raw connection.
func NewWebSocketConn(c net.Conn, br *bufio.Reader, isClient bool) *WebSocketConn {
	if br == nil {
		br = bufio.NewReader(c)
	}
	return &WebSocketConn{
		Conn:     c,
		br:       br,
		isClient: isClient,
	}
}

func (ws *WebSocketConn) Read(p []byte) (int, error) {
	ws.readMu.Lock()
	defer ws.readMu.Unlock()

	for len(ws.readBuf) == 0 {
		payload, err := ws.readBinaryFrame()
		if err != nil {
			return 0, err
		}
		ws.readBuf = payload
	}

	n := copy(p, ws.readBuf)
	ws.readBuf = ws.readBuf[n:]
	return n, nil
}

func (ws *WebSocketConn) readBinaryFrame() ([]byte, error) {
	for {
		// 1. Read first 2 bytes
		b1, err := ws.br.ReadByte()
		if err != nil {
			return nil, err
		}
		b2, err := ws.br.ReadByte()
		if err != nil {
			return nil, err
		}

		fin := (b1 & 0x80) != 0
		opcode := b1 & 0x0F
		isMasked := (b2 & 0x80) != 0
		lenCode := int(b2 & 0x7F)

		var payloadLen64 uint64
		if lenCode < 126 {
			payloadLen64 = uint64(lenCode)
		} else if lenCode == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
				return nil, err
			}
			payloadLen64 = uint64(ext[0])<<8 | uint64(ext[1])
		} else {
			var ext [8]byte
			if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
				return nil, err
			}
			for i := 0; i < 8; i++ {
				payloadLen64 = (payloadLen64 << 8) | uint64(ext[i])
			}
		}

		// RFC 6455 §5.2 & §5.5 validation: control frames must be unfragmented, known, and <=125 bytes;
		// data opcodes must be continuation (0x0), text (0x1), or binary (0x2).
		if opcode >= 0x08 {
			if (opcode != 0x08 && opcode != 0x09 && opcode != 0x0A) || !fin || payloadLen64 > 125 {
				return nil, ErrInvalidWebSocketFrame
			}
		} else if opcode != 0x00 && opcode != 0x01 && opcode != 0x02 {
			return nil, ErrInvalidWebSocketFrame
		}

		if payloadLen64 > uint64(MaxPayloadLength)+1024 {
			return nil, ErrPayloadTooLarge
		}
		payloadLen := int(payloadLen64) // #nosec G115 - bounded by MaxPayloadLength+1024

		var maskKey [4]byte
		if isMasked {
			if _, err := io.ReadFull(ws.br, maskKey[:]); err != nil {
				return nil, err
			}
		}

		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(ws.br, payload); err != nil {
			return nil, err
		}

		if isMasked {
			for i := 0; i < payloadLen; i++ {
				payload[i] ^= maskKey[i%4]
			}
		}

		switch opcode {
		case 0x08: // RFC 6455 Close frame
			return nil, io.EOF
		case 0x09: // RFC 6455 Ping -> reply Pong
			_ = ws.writeControlFrame(0x0A, payload)
			continue
		case 0x0A: // RFC 6455 Pong -> ignore and read next frame
			continue
		default:
			return payload, nil
		}
	}
}

func (ws *WebSocketConn) writeControlFrame(opcode byte, payload []byte) error {
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()
	if len(payload) > 125 {
		payload = payload[:125]
	}
	b1 := byte(0x80) | (opcode & 0x0F)
	if ws.isClient {
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		hdr := []byte{b1, byte(0x80 | len(payload)), maskKey[0], maskKey[1], maskKey[2], maskKey[3]}
		if _, err := ws.Conn.Write(hdr); err != nil {
			return err
		}
		if len(payload) > 0 {
			masked := make([]byte, len(payload))
			for i := range payload {
				masked[i] = payload[i] ^ maskKey[i%4]
			}
			_, err := ws.Conn.Write(masked)
			return err
		}
		return nil
	}
	hdr := []byte{b1, byte(len(payload))}
	if _, err := ws.Conn.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := ws.Conn.Write(payload)
		return err
	}
	return nil
}

func (ws *WebSocketConn) Write(p []byte) (int, error) {
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()

	lenBytes := len(p)
	var hdr []byte

	// Fin=1, Opcode=2 (binary frame)
	b1 := byte(0x82)
	maskFlag := byte(0)
	if ws.isClient {
		maskFlag = 0x80
	}

	if lenBytes < 126 {
		hdr = []byte{b1, maskFlag | byte(lenBytes)}
	} else if lenBytes <= 65535 {
		hdr = []byte{b1, maskFlag | 126, byte(lenBytes >> 8), byte(lenBytes & 0xFF)}
	} else {
		hdr = make([]byte, 10)
		hdr[0] = b1
		hdr[1] = maskFlag | 127
		for i := 0; i < 8; i++ {
			hdr[2+i] = byte((lenBytes >> ((7 - i) * 8)) & 0xFF)
		}
	}

	var maskKey [4]byte
	if ws.isClient {
		if _, err := rand.Read(maskKey[:]); err != nil {
			return 0, err
		}
		hdr = append(hdr, maskKey[:]...)
	}

	if _, err := ws.Conn.Write(hdr); err != nil {
		return 0, err
	}

	if lenBytes > 0 {
		out := p
		if ws.isClient {
			masked := make([]byte, lenBytes)
			for i := 0; i < lenBytes; i++ {
				masked[i] = p[i] ^ maskKey[i%4]
			}
			out = masked
		}
		if _, err := ws.Conn.Write(out); err != nil {
			return 0, err
		}
	}

	return lenBytes, nil
}

// WebSocketGatewayListener upgrades incoming HTTP/HTTPS WebSocket requests to net.Conn streams.
type WebSocketGatewayListener struct {
	httpServer *http.Server
	listener   net.Listener
	onConn     func(conn net.Conn)
	path       string
}

// NewWebSocketGatewayListener creates an HTTP listener that accepts WebSocket upgrade requests.
func NewWebSocketGatewayListener(listenAddr, path string, onConn func(conn net.Conn)) (*WebSocketGatewayListener, error) {
	return NewWebSocketGatewayListenerWithTLS(listenAddr, path, nil, onConn)
}

// NewWebSocketGatewayListenerWithTLS creates an HTTP or HTTPS/WSS (when tlsCfg != nil) listener
// that accepts RFC 6455 WebSocket upgrade requests and hands upgraded binary streams to onConn.
func NewWebSocketGatewayListenerWithTLS(listenAddr, path string, tlsCfg *tls.Config, onConn func(conn net.Conn)) (*WebSocketGatewayListener, error) {
	if onConn == nil {
		return nil, errors.New("onConn handler cannot be nil")
	}
	if path == "" {
		path = "/wire/v3"
	}

	rawL, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("websocket gateway failed to listen on %s: %w", listenAddr, err)
	}
	l := rawL
	if tlsCfg != nil {
		l = tls.NewListener(rawL, tlsCfg)
	}

	gw := &WebSocketGatewayListener{
		listener: l,
		onConn:   onConn,
		path:     path,
	}

	mux := http.NewServeMux()
	mux.HandleFunc(path, gw.handleUpgrade)

	gw.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}

	go func() {
		_ = gw.httpServer.Serve(l)
	}()

	return gw, nil
}

// Addr returns the listening network address.
func (gw *WebSocketGatewayListener) Addr() net.Addr {
	return gw.listener.Addr()
}

// Close stops the WebSocket gateway.
func (gw *WebSocketGatewayListener) Close() error {
	return gw.httpServer.Close()
}

func (gw *WebSocketGatewayListener) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		http.Error(w, "Expected WebSocket Upgrade", http.StatusBadRequest)
		return
	}

	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "Missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Server does not support hijacking", http.StatusInternalServerError)
		return
	}

	rawConn, bufrw, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Clear any HTTP server header deadline so long-lived soak WebSocket streams persist
	_ = rawConn.SetDeadline(time.Time{})

	acceptKey := ComputeWebSocketAccept(key)
	response := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", acceptKey)

	if _, err := rawConn.Write([]byte(response)); err != nil {
		_ = rawConn.Close()
		return
	}

	wsConn := NewWebSocketConn(rawConn, bufrw.Reader, false)
	gw.onConn(wsConn)
}
