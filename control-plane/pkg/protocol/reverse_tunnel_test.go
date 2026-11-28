package protocol_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/rric00/control-plane/pkg/protocol"
)

func TestWebSocketAcceptCalculation(t *testing.T) {
	// RFC 6455 Section 1.3 example
	clientKey := "dGhlIHNhbXBsZSBub25jZQ=="
	expectedAccept := "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

	computed := protocol.ComputeWebSocketAccept(clientKey)
	if computed != expectedAccept {
		t.Fatalf("expected accept key %s, got %s", expectedAccept, computed)
	}
}

func TestHTTPConnectProxySimulator_Unauthenticated(t *testing.T) {
	// 1. Start target TCP echo server
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn) // echo
	}()

	// 2. Start proxy simulator
	proxy, err := protocol.NewHTTPConnectProxySimulator("127.0.0.1:0", "", "")
	if err != nil {
		t.Fatalf("failed to start proxy: %v", err)
	}
	defer proxy.Close()

	// 3. Connect to proxy and issue CONNECT
	clientConn, err := net.Dial("tcp", proxy.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer clientConn.Close()

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetListener.Addr().String(), targetListener.Addr().String())
	if _, err := clientConn.Write([]byte(connectReq)); err != nil {
		t.Fatalf("failed to write CONNECT: %v", err)
	}

	reader := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read proxy response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	// 4. Test tunneled stream echo
	testData := []byte("Rric00-WireProtocol-Through-Proxy")
	if _, err := clientConn.Write(testData); err != nil {
		t.Fatalf("failed to write test data: %v", err)
	}

	buf := make([]byte, len(testData))
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("failed to read echoed data: %v", err)
	}

	if !bytes.Equal(buf, testData) {
		t.Fatalf("expected echoed %q, got %q", testData, buf)
	}
}

func TestHTTPConnectProxySimulator_Authenticated(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	proxy, err := protocol.NewHTTPConnectProxySimulator("127.0.0.1:0", "rico", "c2secret")
	if err != nil {
		t.Fatalf("failed to start proxy: %v", err)
	}
	defer proxy.Close()

	// 1. Test unauthenticated request is rejected with 407
	conn1, err := net.Dial("tcp", proxy.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer conn1.Close()

	_, _ = conn1.Write([]byte(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetListener.Addr().String(), targetListener.Addr().String())))
	resp1, err := http.ReadResponse(bufio.NewReader(conn1), nil)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}
	if resp1.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 Proxy Authentication Required, got %d", resp1.StatusCode)
	}

	// 2. Test valid credentials succeed with 200
	conn2, err := net.Dial("tcp", proxy.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer conn2.Close()

	auth := base64.StdEncoding.EncodeToString([]byte("rico:c2secret"))
	connectWithAuth := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		targetListener.Addr().String(), targetListener.Addr().String(), auth)
	if _, err := conn2.Write([]byte(connectWithAuth)); err != nil {
		t.Fatalf("failed to write auth CONNECT: %v", err)
	}

	resp2, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp2.StatusCode)
	}
}

func TestWebSocketGatewayListener_UpgradeAndStream(t *testing.T) {
	connChan := make(chan net.Conn, 1)
	gw, err := protocol.NewWebSocketGatewayListener("127.0.0.1:0", "/wire/v3", func(conn net.Conn) {
		connChan <- conn
	})
	if err != nil {
		t.Fatalf("failed to create websocket gateway: %v", err)
	}
	defer gw.Close()

	clientConn, err := net.Dial("tcp", gw.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial gateway: %v", err)
	}
	defer clientConn.Close()

	// Send RFC 6455 Upgrade request
	req := "GET /wire/v3 HTTP/1.1\r\n" +
		"Host: 127.0.0.1\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"

	if _, err := clientConn.Write([]byte(req)); err != nil {
		t.Fatalf("failed to write upgrade request: %v", err)
	}

	reader := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}

	select {
	case serverConn := <-connChan:
		defer serverConn.Close()

		// Write from client using WebSocket framed writer
		clientWS := protocol.NewWebSocketConn(clientConn, reader, true)
		testPayload := []byte("hello-from-client-via-websocket")

		go func() {
			_, _ = clientWS.Write(testPayload)
		}()

		readBuf := make([]byte, len(testPayload))
		if _, err := io.ReadFull(serverConn, readBuf); err != nil {
			t.Fatalf("server failed to read from ws conn: %v", err)
		}

		if !bytes.Equal(readBuf, testPayload) {
			t.Fatalf("expected %q, got %q", testPayload, readBuf)
		}

	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upgraded server connection")
	}
}

func TestWebSocketConn_RejectsInvalidOpcodesAndMalformedControlFrames(t *testing.T) {
	cases := []struct {
		name  string
		frame []byte
	}{
		{"reserved_data_opcode_0x05", []byte{0x85, 0x02, 'h', 'i'}},
		{"reserved_ctrl_opcode_0x0B", []byte{0x8B, 0x00}},
		{"fragmented_ping_fin0", []byte{0x09, 0x02, 'p', 'i'}},
		{"fragmented_close_fin0", []byte{0x08, 0x02, 0x03, 0xE8}},
		{"oversized_ping_126B", append([]byte{0x89, 126, 0x00, 126}, bytes.Repeat([]byte{'P'}, 126)...)},
		{"oversized_close_126B", append([]byte{0x88, 126, 0x00, 126}, bytes.Repeat([]byte{'C'}, 126)...)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			ws := protocol.NewWebSocketConn(cli, nil, true)
			go func() {
				_, _ = srv.Write(tc.frame)
				_ = srv.Close()
			}()

			buf := make([]byte, 32)
			_, err := ws.Read(buf)
			if !errors.Is(err, protocol.ErrInvalidWebSocketFrame) {
				t.Fatalf("case %s: expected ErrInvalidWebSocketFrame, got %v", tc.name, err)
			}
		})
	}
}

func TestWebSocketConn_ClientMaskingUsesDynamicRandomKeys(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	wsCli := protocol.NewWebSocketConn(cli, nil, true)
	go func() {
		for i := 0; i < 4; i++ {
			_, _ = wsCli.Write([]byte("abcd"))
		}
		_ = cli.Close()
	}()

	seenMasks := make(map[[4]byte]bool)
	staticMask := [4]byte{0x1A, 0x2B, 0x3C, 0x4D}
	for i := 0; i < 4; i++ {
		raw := make([]byte, 10)
		if _, err := io.ReadFull(srv, raw); err != nil {
			t.Fatalf("read raw frame %d failed: %v", i, err)
		}
		var mk [4]byte
		copy(mk[:], raw[2:6])
		if mk == staticMask {
			t.Fatalf("frame %d used legacy static masking key %x", i, mk)
		}
		seenMasks[mk] = true
	}
	if len(seenMasks) < 2 {
		t.Fatalf("expected distinct random client masking keys across frames, got %d unique", len(seenMasks))
	}
}

func TestDialEnterpriseEgressTunnel_RejectsCRLFAndMalformedHeaders(t *testing.T) {
	badConfigs := []protocol.EnterpriseEgressDialConfig{
		{EntryAddr: "127.0.0.1:1", TargetAddr: "evil.local\r\nX-Inject: 1"},
		{EntryAddr: "127.0.0.1:1", TargetAddr: "127.0.0.1:1", UseWS: true, WSPath: "/wire/v3\r\nX-Inject: 1"},
		{EntryAddr: "127.0.0.1:1", TargetAddr: "127.0.0.1:1", UseWS: true, WSPath: "wire/v3"},
		{EntryAddr: "127.0.0.1:1", TargetAddr: "127.0.0.1:2", ProxyUser: "u\r\n", ProxyPass: "p"},
		{EntryAddr: "127.0.0.1:1", TargetAddr: "127.0.0.1:2", ProxyUser: "", ProxyPass: "orphan-pass"},
	}
	for idx, cfg := range badConfigs {
		conn, err := protocol.DialEnterpriseEgressTunnel(cfg)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("config #%d unexpectedly succeeded", idx)
		}
	}
}
