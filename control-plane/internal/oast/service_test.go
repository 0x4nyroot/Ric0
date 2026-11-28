package oast

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestOASTService_NonceAndCallbacks(t *testing.T) {
	svc, err := NewService("oast.rico.local", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = svc.Stop(ctx)
	}()

	nonce, err := svc.GenerateNonce("run-123", "step-ssrf", "pb-run-1")
	if err != nil {
		t.Fatalf("GenerateNonce failed: %v", err)
	}
	if len(nonce) != 24 {
		t.Fatalf("expected 24-char nonce, got %d (%s)", len(nonce), nonce)
	}
	if !svc.VerifyNonce(nonce, "run-123", "step-ssrf") {
		t.Fatal("VerifyNonce failed on valid nonce")
	}
	if svc.VerifyNonce(nonce, "run-999", "step-ssrf") {
		t.Fatal("VerifyNonce must fail on mismatched run_id")
	}

	httpAddr, err := svc.StartHTTPListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartHTTPListener failed: %v", err)
	}
	resp, err := http.Get(fmt.Sprintf("http://%s/oast/%s", httpAddr, nonce))
	if err != nil {
		t.Fatalf("HTTP callback request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for valid OAST HTTP callback, got %d", resp.StatusCode)
	}

	dnsAddr, err := svc.StartDNSListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartDNSListener failed: %v", err)
	}
	conn, err := net.Dial("udp", dnsAddr)
	if err != nil {
		t.Fatalf("DNS dial failed: %v", err)
	}
	// Query for <nonce>.oast.rico.local
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	q = append(q, byte(len(nonce)))
	q = append(q, []byte(nonce)...)
	q = append(q, 4, 'o', 'a', 's', 't', 4, 'r', 'i', 'c', 'o', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 1, 0, 1)
	_, _ = conn.Write(q)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	_, _ = conn.Read(buf)
	_ = conn.Close()

	smtpAddr, err := svc.StartSMTPListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartSMTPListener failed: %v", err)
	}
	sConn, err := net.Dial("tcp", smtpAddr)
	if err != nil {
		t.Fatalf("SMTP dial failed: %v", err)
	}
	_, _ = fmt.Fprintf(sConn, "EHLO probe.local\r\nRCPT TO:<%s@oast.rico.local>\r\nQUIT\r\n", nonce)
	_ = sConn.Close()

	time.Sleep(50 * time.Millisecond)
	all := svc.QueryInteractions("run-123", nonce, "")
	if len(all) != 3 {
		t.Fatalf("expected 3 correlated OAST interactions (http+dns+smtp), got %d: %+v", len(all), all)
	}
}
