package orchestrator_test

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/pkg/protocol"
)

func generateTestKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	return pub, priv
}

func TestReverseGateway_DirectTCP_WireHandshake(t *testing.T) {
	pub, priv := generateTestKeyPair(t)

	dispatcher, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}
	if err := dispatcher.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer dispatcher.Stop()

	sessionEstablished := make(chan *orchestrator.WireSession, 1)
	dispatcher.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstablished <- s
	}, nil)

	gateway, err := orchestrator.NewReverseConnectionGateway(orchestrator.ReverseGatewayConfig{
		ListenAddr: "127.0.0.1:0",
		Mode:       orchestrator.ReverseModeDirectTCP,
	}, dispatcher)
	if err != nil {
		t.Fatalf("failed to create reverse gateway: %v", err)
	}
	if err := gateway.Start(); err != nil {
		t.Fatalf("failed to start reverse gateway: %v", err)
	}
	defer gateway.Close()

	clientConn, err := net.Dial("tcp", gateway.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial reverse gateway: %v", err)
	}
	defer clientConn.Close()

	clientSession, err := protocol.NewClientHandshakeSession(pub)
	if err != nil {
		t.Fatalf("failed to create client handshake: %v", err)
	}

	initFrame, err := clientSession.BuildInitFrame(42)
	if err != nil {
		t.Fatalf("failed to create init frame: %v", err)
	}

	codec := protocol.NewStreamCodec(clientConn)
	if err := codec.WriteFrame(initFrame); err != nil {
		t.Fatalf("failed to write init frame: %v", err)
	}

	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("failed to read resp frame: %v", err)
	}

	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("failed to process resp frame: %v", err)
	}

	estabFrame, err := clientSession.BuildEstablishedFrame(42)
	if err != nil {
		t.Fatalf("failed to build estab frame: %v", err)
	}

	if err := codec.WriteFrame(estabFrame); err != nil {
		t.Fatalf("failed to write estab frame: %v", err)
	}

	select {
	case session := <-sessionEstablished:
		if session.StreamID() != 42 {
			t.Fatalf("expected stream ID 42, got %d", session.StreamID())
		}
		if gateway.ActiveConnections() < 1 {
			t.Fatalf("expected active connection count >= 1, got %d", gateway.ActiveConnections())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reverse session establishment")
	}
}

func TestReverseGateway_WebSocket_WireHandshake(t *testing.T) {
	pub, priv := generateTestKeyPair(t)

	dispatcher, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}
	if err := dispatcher.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer dispatcher.Stop()

	sessionEstablished := make(chan *orchestrator.WireSession, 1)
	dispatcher.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstablished <- s
	}, nil)

	gateway, err := orchestrator.NewReverseConnectionGateway(orchestrator.ReverseGatewayConfig{
		ListenAddr: "127.0.0.1:0",
		Mode:       orchestrator.ReverseModeWebSocket,
		WSPath:     "/wire/v3",
	}, dispatcher)
	if err != nil {
		t.Fatalf("failed to create reverse websocket gateway: %v", err)
	}
	if err := gateway.Start(); err != nil {
		t.Fatalf("failed to start reverse websocket gateway: %v", err)
	}
	defer gateway.Close()

	rawClientConn, err := net.Dial("tcp", gateway.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial websocket gateway: %v", err)
	}
	defer rawClientConn.Close()

	req := "GET /wire/v3 HTTP/1.1\r\n" +
		"Host: 127.0.0.1\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := rawClientConn.Write([]byte(req)); err != nil {
		t.Fatalf("failed to send ws upgrade: %v", err)
	}

	reader := bufio.NewReader(rawClientConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read ws upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 switching protocols, got %d", resp.StatusCode)
	}

	wsConn := protocol.NewWebSocketConn(rawClientConn, reader, true)

	clientSession, err := protocol.NewClientHandshakeSession(pub)
	if err != nil {
		t.Fatalf("failed to create client handshake: %v", err)
	}

	initFrame, err := clientSession.BuildInitFrame(99)
	if err != nil {
		t.Fatalf("failed to create init frame: %v", err)
	}

	codec := protocol.NewStreamCodec(wsConn)
	if err := codec.WriteFrame(initFrame); err != nil {
		t.Fatalf("failed to write init frame over ws: %v", err)
	}

	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("failed to read resp frame over ws: %v", err)
	}

	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("failed to process resp frame: %v", err)
	}

	estabFrame, err := clientSession.BuildEstablishedFrame(99)
	if err != nil {
		t.Fatalf("failed to build estab frame: %v", err)
	}

	if err := codec.WriteFrame(estabFrame); err != nil {
		t.Fatalf("failed to write estab frame over ws: %v", err)
	}

	select {
	case session := <-sessionEstablished:
		if session.StreamID() != 99 {
			t.Fatalf("expected stream ID 99, got %d", session.StreamID())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reverse websocket session establishment")
	}
}

func TestReverseGateway_HTTPProxy_WireHandshake(t *testing.T) {
	pub, priv := generateTestKeyPair(t)

	dispatcher, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    priv,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("failed to create dispatcher: %v", err)
	}
	if err := dispatcher.Start(); err != nil {
		t.Fatalf("failed to start dispatcher: %v", err)
	}
	defer dispatcher.Stop()

	sessionEstablished := make(chan *orchestrator.WireSession, 1)
	dispatcher.SetHooks(func(s *orchestrator.WireSession) {
		sessionEstablished <- s
	}, nil)

	// Reverse Gateway başlat
	gateway, err := orchestrator.NewReverseConnectionGateway(orchestrator.ReverseGatewayConfig{
		ListenAddr: "127.0.0.1:0",
		Mode:       orchestrator.ReverseModeDirectTCP,
	}, dispatcher)
	if err != nil {
		t.Fatalf("failed to create reverse gateway: %v", err)
	}
	if err := gateway.Start(); err != nil {
		t.Fatalf("failed to start reverse gateway: %v", err)
	}
	defer gateway.Close()

	// Kurumsal HTTP CONNECT proxy simülatörünü başlat
	proxy, err := protocol.NewHTTPConnectProxySimulator("127.0.0.1:0", "dmz_runner", "corp_token")
	if err != nil {
		t.Fatalf("failed to start proxy simulator: %v", err)
	}
	defer proxy.Close()

	// Runner proxy üzerinden Reverse Gateway'e bağlanır
	proxyConn, err := net.Dial("tcp", proxy.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer proxyConn.Close()

	auth := base64.StdEncoding.EncodeToString([]byte("dmz_runner:corp_token"))
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		gateway.Addr().String(), gateway.Addr().String(), auth)
	if _, err := proxyConn.Write([]byte(connectReq)); err != nil {
		t.Fatalf("failed to write CONNECT request: %v", err)
	}

	reader := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read proxy response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from proxy, got %d", resp.StatusCode)
	}

	// Tünel üzerinden Wire Protocol v3 el sıkışması
	clientSession, err := protocol.NewClientHandshakeSession(pub)
	if err != nil {
		t.Fatalf("failed to create client handshake: %v", err)
	}

	initFrame, err := clientSession.BuildInitFrame(777)
	if err != nil {
		t.Fatalf("failed to create init frame: %v", err)
	}

	codec := protocol.NewStreamCodec(proxyConn)
	if err := codec.WriteFrame(initFrame); err != nil {
		t.Fatalf("failed to write init frame through proxy: %v", err)
	}

	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("failed to read resp frame through proxy: %v", err)
	}

	if err := clientSession.HandleResp(respFrame); err != nil {
		t.Fatalf("failed to process resp frame: %v", err)
	}

	estabFrame, err := clientSession.BuildEstablishedFrame(777)
	if err != nil {
		t.Fatalf("failed to build estab frame: %v", err)
	}

	if err := codec.WriteFrame(estabFrame); err != nil {
		t.Fatalf("failed to write estab frame through proxy: %v", err)
	}

	select {
	case session := <-sessionEstablished:
		if session.StreamID() != 777 {
			t.Fatalf("expected stream ID 777, got %d", session.StreamID())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tunneled reverse session establishment")
	}
}
