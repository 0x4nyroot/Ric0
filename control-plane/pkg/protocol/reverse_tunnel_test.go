package protocol_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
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
