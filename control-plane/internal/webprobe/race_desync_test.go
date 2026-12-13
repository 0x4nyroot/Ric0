package webprobe

import (
	"bufio"
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExecuteSinglePacketRace_H2SinglePacketAndH1LastByte(t *testing.T) {
	// 1. HTTP/2 Single-Packet Race against a non-atomic check-then-act coupon endpoint.
	var redeemed atomic.Int32
	h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redeem" {
			if redeemed.Load() == 0 {
				time.Sleep(40 * time.Millisecond) // widen TOCTOU window
				redeemed.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"redeemed":true}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h2Srv.Certificate().Raw}))
	u, _ := url.Parse(h2Srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteSinglePacketRace(context.Background(), SinglePacketRaceOptions{
		TargetHost:    u.Hostname(),
		TargetPort:    port,
		UseTLS:        true,
		StrictTLS:     true,
		CACertPEM:     caPEM,
		Method:        http.MethodPost,
		Path:          "/redeem",
		Body:          `{"coupon":"SAVE50"}`,
		Concurrency:   6,
		MaxAllowed2xx: 1,
		TimeoutSec:    5,
	})
	if err != nil {
		t.Fatalf("ExecuteSinglePacketRace H2 failed: %v", err)
	}
	if rep.TransportMode != "h2_single_packet" {
		t.Fatalf("expected h2_single_packet mode, got %s", rep.TransportMode)
	}
	if !rep.RaceConfirmed || rep.Count2xx < 2 {
		t.Fatalf("expected H2 single-packet race to trigger multiple 2xx, got: %+v", rep)
	}

	// 2. HTTP/1.1 Last-Byte Sync against properly locked endpoint (atomic CAS) -> must mitigate race.
	var atomicLock atomic.Bool
	h1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomicLock.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"redeemed":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
	}))
	defer h1Srv.Close()

	u1, _ := url.Parse(h1Srv.URL)
	port1, _ := strconv.Atoi(u1.Port())
	rep1, err := ExecuteSinglePacketRace(context.Background(), SinglePacketRaceOptions{
		TargetHost:    u1.Hostname(),
		TargetPort:    port1,
		Method:        http.MethodPost,
		Path:          "/redeem",
		Body:          `{"coupon":"ONCE"}`,
		Concurrency:   5,
		MaxAllowed2xx: 1,
		TimeoutSec:    5,
	})
	if err != nil {
		t.Fatalf("ExecuteSinglePacketRace H1 failed: %v", err)
	}
	if rep1.TransportMode != "h1_last_byte_sync" || rep1.RaceConfirmed || rep1.Count2xx != 1 {
		t.Fatalf("expected H1 mitigated race (1x2xx), got: %+v", rep1)
	}
}

func TestExecuteDesyncAndCacheAudit_TimingAndCachePoisonDeception(t *testing.T) {
	// 1. Raw TCP server simulating CL.TE stall on dual CL+TE headers
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				var hdrs strings.Builder
				for {
					line, rErr := br.ReadString('\n')
					if rErr != nil {
						return
					}
					hdrs.WriteString(line)
					if line == "\r\n" {
						break
					}
				}
				hLow := strings.ToLower(hdrs.String())
				if strings.Contains(hLow, "content-length: 4") && strings.Contains(hLow, "transfer-encoding: chunked") {
					// Simulate back-end stalling waiting for terminating chunk (CL.TE desync)
					time.Sleep(2500 * time.Millisecond)
					return
				}
				_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(c)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	dRep, err := ExecuteDesyncAndCacheAudit(context.Background(), DesyncCacheAuditOptions{
		TargetHost: "127.0.0.1",
		TargetPort: tcpAddr.Port,
		Path:       "/",
		TimeoutSec: 2,
	})
	if err != nil {
		t.Fatalf("ExecuteDesyncAndCacheAudit raw failed: %v", err)
	}
	var sawCLTE bool
	for _, f := range dRep.Findings {
		if f.CheckID == "http_desync_cl_te" {
			sawCLTE = true
		}
	}
	if !sawCLTE {
		t.Fatalf("expected http_desync_cl_te finding, got: %+v", dRep.Findings)
	}

	// 2. Cache Poisoning + Cache Deception HTTP server
	var mu sync.Mutex
	cache := make(map[string]string)
	cSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/api/account") {
			// Vulnerable Cache Deception: caches authenticated response keyed only by .css path!
			if cached, ok := cache[r.URL.Path]; ok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(cached))
				return
			}
			if r.Header.Get("Authorization") == "Bearer user-jwt" {
				body := `{"email":"alice@acme.local","balance":9000}`
				if strings.HasSuffix(r.URL.Path, ".css") {
					cache[r.URL.Path] = body
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Vulnerable Cache Poisoning: caches unkeyed X-Forwarded-Host in body by URL+query only
		key := r.URL.RequestURI()
		if cached, ok := cache[key]; ok {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(cached))
			return
		}
		xfh := r.Header.Get("X-Forwarded-Host")
		body := "<html>base=" + xfh + "</html>"
		cache[key] = body
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer cSrv.Close()

	cu, _ := url.Parse(cSrv.URL)
	cPort, _ := strconv.Atoi(cu.Port())
	cRep, err := ExecuteDesyncAndCacheAudit(context.Background(), DesyncCacheAuditOptions{
		TargetHost:    cu.Hostname(),
		TargetPort:    cPort,
		Path:          "/home",
		ProtectedPath: "/api/account",
		Profile:       &AuthProfile{Name: "alice", Role: "member", AuthBearer: "user-jwt"},
		TimeoutSec:    2,
	})
	if err != nil {
		t.Fatalf("ExecuteDesyncAndCacheAudit cache failed: %v", err)
	}
	var sawPoison, sawDecep bool
	for _, f := range cRep.Findings {
		if f.CheckID == "web_cache_poisoning" {
			sawPoison = true
		}
		if f.CheckID == "web_cache_deception" {
			sawDecep = true
		}
	}
	if !sawPoison || !sawDecep {
		t.Fatalf("expected web_cache_poisoning and web_cache_deception findings, got: %+v", cRep.Findings)
	}
}
