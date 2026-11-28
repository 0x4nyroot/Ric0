package protocol_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/pkg/protocol"
)

func generateGatewaySelfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "gateway.rico.internal"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "gateway.rico.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	}
}

func TestEnterpriseEgress_SSLInspectionProxy_WSS_And_MITMFailClosed(t *testing.T) {
	masterPub, masterPriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}

	// 1. Start WSS Reverse Gateway with TLS 1.3 and Wire Protocol v3 Server Handshake
	gwTLS := generateGatewaySelfSignedTLS(t)
	serverErrCh := make(chan error, 4)

	wsGateway, err := protocol.NewWebSocketGatewayListenerWithTLS("127.0.0.1:0", "/wire/v3", gwTLS, func(c net.Conn) {
		defer func() { _ = c.Close() }()
		codec := protocol.NewStreamCodec(c)
		srvHS, err := protocol.NewServerHandshakeSession(masterPriv)
		if err != nil {
			serverErrCh <- err
			return
		}
		initFr, err := codec.ReadFrame()
		if err != nil {
			serverErrCh <- err
			return
		}
		respFr, err := srvHS.HandleInit(initFr)
		if err != nil {
			serverErrCh <- err
			return
		}
		if err := codec.WriteFrame(respFr); err != nil {
			serverErrCh <- err
			return
		}
		estFr, err := codec.ReadFrame()
		if err != nil {
			serverErrCh <- err
			return
		}
		if err := srvHS.HandleEstablished(estFr); err != nil {
			serverErrCh <- err
			return
		}
		// Echo one encrypted heartbeat frame to verify full AEAD tunnel integrity
		hbFr, err := codec.ReadFrame()
		if err != nil {
			serverErrCh <- err
			return
		}
		pt, err := protocol.DecryptFrame(hbFr, srvHS.SessionKey())
		if err != nil {
			serverErrCh <- err
			return
		}
		nonce := protocol.ConstructRFC8439Nonce(uint32(initFr.Header.StreamID), false, 1)
		ackFr := protocol.NewEncryptedFrame(protocol.FrameHeartbeatAck, initFr.Header.StreamID, 1, nonce, nil, nil, protocol.FlagEncrypted)
		if err := protocol.EncryptFrame(ackFr, pt, srvHS.SessionKey()); err != nil {
			serverErrCh <- err
			return
		}
		serverErrCh <- codec.WriteFrame(ackFr)
	})
	if err != nil {
		t.Fatalf("NewWebSocketGatewayListenerWithTLS: %v", err)
	}
	defer func() { _ = wsGateway.Close() }()

	// 2. Start Enterprise SSL-Inspecting Proxy (TLS-Bump + Basic Auth + L7 HTTP/WS Enforcement)
	sslProxy, err := protocol.NewSSLInspectingProxySimulator(protocol.SSLProxyConfig{
		ListenAddr:               "127.0.0.1:0",
		ExpectedUser:             "corp_egress_agent",
		ExpectedPass:             "zscaler_token_99",
		EnforceHTTPOrWebSocketL7: true,
		UpstreamTLS:              true,
	})
	if err != nil {
		t.Fatalf("NewSSLInspectingProxySimulator: %v", err)
	}
	defer func() { _ = sslProxy.Close() }()

	_, proxyPortStr, _ := net.SplitHostPort(sslProxy.Addr().String())
	proxyPort, _ := strconv.Atoi(proxyPortStr)

	// 3. Start Strict Egress Firewall in front of the SSL-Inspection Proxy
	firewall, err := protocol.NewStrictEgressFirewallSimulator(protocol.StrictEgressFirewallConfig{
		ListenAddr:             "127.0.0.1:0",
		ForwardTargetAddr:      sslProxy.Addr().String(),
		AllowedDestPorts:       []int{proxyPort},
		RequireTLSOrHTTPHeader: true,
		IdleTimeout:            500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewStrictEgressFirewallSimulator: %v", err)
	}
	defer func() { _ = firewall.Close() }()

	// 4. Negative Test A: Raw binary non-HTTP/non-TLS traffic is dropped by Egress Firewall DPI
	rawConn, err := net.DialTimeout("tcp", firewall.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial firewall: %v", err)
	}
	_, _ = rawConn.Write([]byte{0x52, 0x49, 0x43, 0x4F, 0x03, 0x01}) // Raw RICO binary magic without HTTP/TLS
	_ = rawConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var tmp [16]byte
	if _, rErr := rawConn.Read(tmp[:]); rErr == nil {
		t.Fatal("expected Egress Firewall DPI to drop raw binary non-TLS/non-HTTP connection")
	}
	_ = rawConn.Close()

	// 5. Negative Test B: Unauthenticated proxy CONNECT is rejected with HTTP 407
	_, err = protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:  firewall.Addr().String(),
		TargetAddr: wsGateway.Addr().String(),
		ProxyUser:  "wrong_user",
		ProxyPass:  "wrong_pass",
		UseTLS:     true,
		TLSConfig:  &tls.Config{RootCAs: sslProxy.InspectionCertPool(), MinVersion: tls.VersionTLS13},
		UseWS:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected HTTP 403 proxy auth rejection, got: %v", err)
	}

	// 6. Negative Test C: Raw binary inside TLS-Bumped tunnel (without WebSocket Upgrade) is blocked by L7 SSL-Inspection
	tlsOnlyConn, err := protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:  firewall.Addr().String(),
		TargetAddr: wsGateway.Addr().String(),
		ProxyUser:  "corp_egress_agent",
		ProxyPass:  "zscaler_token_99",
		UseTLS:     true,
		TLSConfig:  &tls.Config{RootCAs: sslProxy.InspectionCertPool(), MinVersion: tls.VersionTLS13},
		UseWS:      false,
	})
	if err != nil {
		t.Fatalf("DialEnterpriseEgressTunnel TLS-only: %v", err)
	}
	_, _ = tlsOnlyConn.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01})
	_ = tlsOnlyConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	l7Buf := make([]byte, 256)
	n, _ := tlsOnlyConn.Read(l7Buf)
	_ = tlsOnlyConn.Close()
	if !strings.Contains(string(l7Buf[:n]), "403 Forbidden") {
		t.Fatalf("expected SSL-Inspection Proxy L7 filter to reject raw binary with 403 Forbidden, got: %q", string(l7Buf[:n]))
	}

	// 7. Positive Test: Full WSS + Inner Wire Protocol v3 through Firewall & SSL-Inspection Proxy
	wsConn, err := protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:  firewall.Addr().String(),
		TargetAddr: wsGateway.Addr().String(),
		ProxyUser:  "corp_egress_agent",
		ProxyPass:  "zscaler_token_99",
		UseTLS:     true,
		TLSConfig:  &tls.Config{RootCAs: sslProxy.InspectionCertPool(), MinVersion: tls.VersionTLS13},
		UseWS:      true,
		WSPath:     "/wire/v3",
	})
	if err != nil {
		t.Fatalf("DialEnterpriseEgressTunnel WSS failed: %v", err)
	}
	defer func() { _ = wsConn.Close() }()

	codec := protocol.NewStreamCodec(wsConn)
	cliHS, err := protocol.NewClientHandshakeSession(masterPub)
	if err != nil {
		t.Fatalf("NewClientHandshakeSession: %v", err)
	}
	initFr, _ := cliHS.BuildInitFrame(77)
	if err := codec.WriteFrame(initFr); err != nil {
		t.Fatalf("WriteFrame INIT: %v", err)
	}
	respFr, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame RESP: %v", err)
	}
	if err := cliHS.HandleResp(respFr); err != nil {
		t.Fatalf("HandleResp failed over SSL-inspected WSS: %v", err)
	}
	estFr, _ := cliHS.BuildEstablishedFrameWithLocalIPs(77, []string{"10.88.1.15"})
	if err := codec.WriteFrame(estFr); err != nil {
		t.Fatalf("WriteFrame ESTABLISHED: %v", err)
	}

	// Exchange encrypted heartbeat frame
	nonce := protocol.ConstructRFC8439Nonce(77, true, 1)
	hbFr := protocol.NewEncryptedFrame(protocol.FrameHeartbeat, 77, 1, nonce, nil, nil, protocol.FlagEncrypted)
	_ = protocol.EncryptFrame(hbFr, []byte("ping-through-zscaler"), cliHS.SessionKey())
	if err := codec.WriteFrame(hbFr); err != nil {
		t.Fatalf("WriteFrame HEARTBEAT: %v", err)
	}
	ackFr, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame HEARTBEAT_ACK: %v", err)
	}
	pt, err := protocol.DecryptFrame(ackFr, cliHS.SessionKey())
	if err != nil || string(pt) != "ping-through-zscaler" {
		t.Fatalf("unexpected decrypted heartbeat ack: err=%v pt=%q", err, string(pt))
	}

	if srvErr := <-serverErrCh; srvErr != nil {
		t.Fatalf("server handler returned error: %v", srvErr)
	}

	// 8. Negative Test D: Active MITM byte tampering by SSL-Inspection Proxy on inner Wire v3 handshake is rejected fail-closed
	sslProxy.SetTamperInnerFrames(true)
	defer sslProxy.SetTamperInnerFrames(false)

	tamperedConn, err := protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:  firewall.Addr().String(),
		TargetAddr: wsGateway.Addr().String(),
		ProxyUser:  "corp_egress_agent",
		ProxyPass:  "zscaler_token_99",
		UseTLS:     true,
		TLSConfig:  &tls.Config{RootCAs: sslProxy.InspectionCertPool(), MinVersion: tls.VersionTLS13},
		UseWS:      true,
		WSPath:     "/wire/v3",
	})
	if err != nil {
		t.Fatalf("DialEnterpriseEgressTunnel tampered session: %v", err)
	}
	defer func() { _ = tamperedConn.Close() }()

	tCodec := protocol.NewStreamCodec(tamperedConn)
	tHS, _ := protocol.NewClientHandshakeSession(masterPub)
	tInit, _ := tHS.BuildInitFrame(88)
	_ = tCodec.WriteFrame(tInit)
	tResp, rErr := tCodec.ReadFrame()
	if rErr == nil {
		if hsErr := tHS.HandleResp(tResp); hsErr == nil {
			t.Fatal("expected inner Wire Protocol v3 Ed25519 signature check to fail-closed when SSL proxy tampers with inner frame")
		}
	}

	pm := sslProxy.Metrics()
	fm := firewall.Metrics()
	if pm.TLSBumpedSessions < 3 || pm.WebSocketUpgradesInspected < 2 || pm.BlockedNonHTTPPayloads < 1 || pm.AuthFailures < 1 || pm.TamperedFramesInjected < 1 {
		t.Fatalf("unexpected SSL proxy metrics: %+v", pm)
	}
	if fm.BlockedByDPIPolicy < 1 || fm.AllowedConnections < 3 {
		t.Fatalf("unexpected Egress Firewall metrics: %+v", fm)
	}
}

func tcpSocketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			srvCh <- c
		}
	}()
	cli, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout: %v", err)
	}
	srv := <-srvCh
	return srv, cli
}

func TestWebSocketConn_PingPongCloseAndOversizedFrameGuard(t *testing.T) {
	// 1. Ping -> auto masked Pong, unsolicited Pong ignored, Binary frame delivered, Close -> io.EOF
	srvRaw, cliRaw := tcpSocketPair(t)
	defer func() { _ = srvRaw.Close() }()
	defer func() { _ = cliRaw.Close() }()

	wsCli := protocol.NewWebSocketConn(cliRaw, nil, true)

	pongAckCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		// Send Ping("PING") + Pong("") + Binary("HELLO")
		stream := []byte{
			0x89, 0x04, 'P', 'I', 'N', 'G',
			0x8A, 0x00,
			0x82, 0x05, 'H', 'E', 'L', 'L', 'O',
		}
		if _, err := srvRaw.Write(stream); err != nil {
			errCh <- err
			return
		}
		// Read masked Pong echoed back by wsCli
		pong := make([]byte, 10)
		if _, err := io.ReadFull(srvRaw, pong); err != nil {
			errCh <- err
			return
		}
		pongAckCh <- pong
		// Send Close frame (1000)
		_, err := srvRaw.Write([]byte{0x88, 0x02, 0x03, 0xE8})
		errCh <- err
	}()

	buf := make([]byte, 32)
	n, err := wsCli.Read(buf)
	if err != nil {
		t.Fatalf("wsCli.Read binary failed: %v", err)
	}
	if string(buf[:n]) != "HELLO" {
		t.Fatalf("expected HELLO, got %q", string(buf[:n]))
	}

	pong := <-pongAckCh
	if pong[0] != 0x8A || pong[1] != (0x80|4) {
		t.Fatalf("expected masked Pong header 0x8A 0x84, got %x %x", pong[0], pong[1])
	}
	unmasked := make([]byte, 4)
	for i := 0; i < 4; i++ {
		unmasked[i] = pong[6+i] ^ pong[2+i]
	}
	if !bytes.Equal(unmasked, []byte("PING")) {
		t.Fatalf("expected echoed Pong payload PING, got %q", string(unmasked))
	}
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("server write failed: %v", sErr)
	}

	_, err = wsCli.Read(buf)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF on WebSocket Close frame, got %v", err)
	}

	// 2. Oversized 64-bit WebSocket length (including high-bit sign edge case and 32 MiB > MaxPayloadLength) must fail closed
	for _, hdr := range [][]byte{
		{0x82, 0x7F, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}, // high-bit set -> negative if signed int
		{0x82, 0x7F, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}, // 32 MiB > MaxPayloadLength+1024
	} {
		s2, c2 := tcpSocketPair(t)
		ws2 := protocol.NewWebSocketConn(c2, nil, false)
		go func(payload []byte) {
			_, _ = s2.Write(payload)
			_ = s2.Close()
		}(hdr)
		_, rErr := ws2.Read(buf)
		_ = ws2.Close()
		if !errors.Is(rErr, protocol.ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge for oversized header %x, got %v", hdr, rErr)
		}
	}
}

func TestEnterpriseEgress_HandshakeDeadlineAndH2ALPN_WSS(t *testing.T) {
	// 1. Silent blackhole proxy must abort CONNECT within DialTimeout
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	defer blackhole.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := blackhole.Accept(); err == nil {
			accepted <- c
		}
	}()

	start := time.Now()
	_, dialErr := protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:   blackhole.Addr().String(),
		TargetAddr:  "c2.internal:443",
		DialTimeout: 120 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if dialErr == nil {
		t.Fatalf("expected timeout error against blackhole proxy, got nil")
	}
	if elapsed > 1*time.Second {
		t.Fatalf("CONNECT deadline not enforced promptly: took %v", elapsed)
	}
	select {
	case c := <-accepted:
		_ = c.Close()
	default:
	}

	// 2. HTTPS/WSS gateway with TLSNextProto disabled allows hijacking even if client advertises h2
	gwTLS := generateGatewaySelfSignedTLS(t)
	connCh := make(chan net.Conn, 1)
	wsGw, err := protocol.NewWebSocketGatewayListenerWithTLS("127.0.0.1:0", "/wire/v3", gwTLS, func(c net.Conn) {
		connCh <- c
	})
	if err != nil {
		t.Fatalf("NewWebSocketGatewayListenerWithTLS: %v", err)
	}
	defer wsGw.Close()

	clientConn, err := protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:  wsGw.Addr().String(),
		TargetAddr: wsGw.Addr().String(),
		UseTLS:     true,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 - test self-signed cert
			NextProtos:         []string{"h2", "http/1.1"},
		},
		UseWS:       true,
		WSPath:      "/wire/v3",
		DialTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("WSS dial with h2+http/1.1 ALPN failed: %v", err)
	}
	defer clientConn.Close()

	srvConn := <-connCh
	defer srvConn.Close()
	if _, err := clientConn.Write([]byte("ping-h2-disabled")); err != nil {
		t.Fatalf("clientConn.Write: %v", err)
	}
	buf := make([]byte, 32)
	n, err := srvConn.Read(buf)
	if err != nil || string(buf[:n]) != "ping-h2-disabled" {
		t.Fatalf("srvConn.Read: n=%d err=%v data=%q", n, err, string(buf[:n]))
	}
}
