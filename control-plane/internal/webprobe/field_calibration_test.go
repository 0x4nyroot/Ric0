package webprobe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestFieldCalibration_HardenedReverseProxy_ZeroFalsePositives(t *testing.T) {
	// 1. Hardened HTTP/1.1 + HTTP/2 Reverse Proxy Target:
	//    - Atomic coupon redemption (allows strictly 1 success even under H2 single-packet gate)
	//    - Strict Content-Length / Transfer-Encoding validation (rejects smuggling probes immediately with 400)
	//    - Cache-Control: private, no-store and ignores X-Forwarded-Host / X-Original-URL
	//    - Strict GraphQL: blocks introspection, disables field suggestions, enforces depth/alias cap <= 3, requires auth for resolvers
	var redeemOnce sync.Mutex
	redeemed := false

	mux := http.NewServeMux()
	mux.HandleFunc("/api/redeem", func(w http.ResponseWriter, r *http.Request) {
		redeemOnce.Lock()
		defer redeemOnce.Unlock()
		if !redeemed {
			redeemed = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"redeemed":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"already redeemed"}`))
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Hardened Profile</body></html>"))
	})
	mux.HandleFunc("/profile/nonexistent.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Not Found"))
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"errors":[{"message":"POST required"}]}`))
			return
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 32*1024))
		body := string(bodyBytes)
		if strings.HasPrefix(strings.TrimSpace(body), "[") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"message":"query batching disabled"}]}`))
			return
		}
		if strings.Contains(body, "__schema") || strings.Contains(body, "__type") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"message":"introspection disabled"}]}`))
			return
		}
		if strings.Contains(body, "a0:") || strings.Contains(body, "...A") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"message":"query complexity/depth limit exceeded"}]}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errors":[{"message":"field not found"}]}`))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// A. Hardened H2 Single-Packet Race: should record at most 1 x 200 and RaceConditionConfirmed == false.
	raceRep, err := ExecuteSinglePacketRace(context.Background(), SinglePacketRaceOptions{
		TargetHost:    u.Hostname(),
		TargetPort:    port,
		UseTLS:        true,
		Method:        "POST",
		Path:          "/api/redeem",
		Concurrency:   8,
		MaxAllowed2xx: 1,
		TimeoutSec:    5,
	})
	if err != nil {
		t.Fatalf("ExecuteSinglePacketRace failed: %v", err)
	}
	if raceRep.RaceConfirmed || raceRep.Count2xx > 1 {
		t.Fatalf("expected 0 race FPs on atomic locked endpoint, got %+v", raceRep)
	}

	// B. Hardened Reverse Proxy against Desync / Cache Poison / Cache Deception: 0 findings.
	desyncRep, err := ExecuteDesyncAndCacheAudit(context.Background(), DesyncCacheAuditOptions{
		TargetHost:    u.Hostname(),
		TargetPort:    port,
		UseTLS:        true,
		Path:          "/profile",
		ProtectedPath: "/profile",
		TimeoutSec:    3,
	})
	if err != nil {
		t.Fatalf("ExecuteDesyncAndCacheAudit failed: %v", err)
	}
	if desyncRep.FindingsCount != 0 {
		t.Fatalf("expected 0 findings on hardened cache/proxy, got %+v", desyncRep.Findings)
	}

	// C. Hardened GraphQL Gateway: 0 findings.
	gqlRep, err := ExecuteDeepGraphQLAudit(context.Background(), DeepGraphQLAuditOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		UseTLS:     true,
		Path:       "/graphql",
		TimeoutSec: 5,
	})
	if err != nil {
		t.Fatalf("ExecuteDeepGraphQLAudit failed: %v", err)
	}
	if gqlRep.FindingsCount != 0 {
		t.Fatalf("expected 0 findings on hardened GraphQL server, got %+v", gqlRep.Findings)
	}
}

func TestFieldCalibration_HardenedWebSocketAndGRPC_ZeroFalsePositives(t *testing.T) {
	// 1. Hardened WebSocket listener: strictly validates Origin + Authorization header and rejects untrusted origins with 403.
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wsLn.Close() }()

	go func() {
		for {
			conn, aErr := wsLn.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				req, rErr := http.ReadRequest(bufio.NewReader(c))
				if rErr != nil {
					return
				}
				origin := req.Header.Get("Origin")
				auth := req.Header.Get("Authorization")
				if origin != "https://app.trusted.local" || auth == "" {
					_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
					return
				}
				_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
			}(conn)
		}
	}()

	wsAddr := wsLn.Addr().String()
	host, portStr, _ := net.SplitHostPort(wsAddr)
	wsPort, _ := strconv.Atoi(portStr)

	wsRep, err := ExecuteWebSocketAudit(context.Background(), WSAuditOptions{
		TargetHost:      host,
		TargetPort:      wsPort,
		Path:            "/ws/stream",
		UntrustedOrigin: "https://evil.attacker.invalid",
		Profiles:        []AuthProfile{{Name: "user", Role: "user", AuthBearer: "tok-123"}},
		TimeoutSec:      3,
	})
	if err != nil {
		t.Fatalf("ExecuteWebSocketAudit failed: %v", err)
	}
	if wsRep.CSWSHVulnerable || wsRep.UnauthReplayAllowed || wsRep.FindingsCount != 0 {
		t.Fatalf("expected 0 WebSocket FPs on hardened origin-checked endpoint, got %+v", wsRep)
	}

	// 2. Hardened gRPC Server: NO reflection service registered + fail-closed unary interceptor.
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = grpcLn.Close() }()

	gsrv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		if len(md.Get("authorization")) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing bearer token")
		}
		return handler(ctx, req)
	}))
	go func() { _ = gsrv.Serve(grpcLn) }()
	defer gsrv.Stop()

	_, grpcPortStr, _ := net.SplitHostPort(grpcLn.Addr().String())
	grpcPort, _ := strconv.Atoi(grpcPortStr)

	grpcRep, err := ExecuteGRPCAudit(context.Background(), GRPCAuditOptions{
		TargetHost: "127.0.0.1",
		TargetPort: grpcPort,
		TimeoutSec: 3,
	})
	if err != nil {
		t.Fatalf("ExecuteGRPCAudit failed: %v", err)
	}
	if grpcRep.ReflectionEnabled || grpcRep.FindingsCount != 0 {
		t.Fatalf("expected 0 gRPC findings when reflection is off, got %+v", grpcRep)
	}
}
