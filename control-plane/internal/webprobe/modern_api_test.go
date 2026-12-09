package webprobe

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
)

func TestDeepGraphQLAudit_IntrospectionSuggestionsDoSCRSFAndAuthZ(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/graphql" {
			var bodyStr string
			if r.Method == http.MethodGet {
				bodyStr = r.URL.Query().Get("query")
			} else {
				raw, _ := io.ReadAll(r.Body)
				bodyStr = string(raw)
			}
			if strings.HasPrefix(strings.TrimSpace(bodyStr), "[") {
				_, _ = w.Write([]byte(`[{"data":{"__typename":"Query"}}]`))
				return
			}
			if strings.Contains(bodyStr, "__schema") {
				_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"adminUsers","args":[],"type":{"kind":"OBJECT","name":"User"}}]}]}}}`))
				return
			}
			if strings.Contains(bodyStr, "a19:") {
				_, _ = w.Write([]byte(`{"data":{"a0":"Query","a19":"Query"}}`))
				return
			}
			if strings.Contains(bodyStr, "fragment A") {
				_, _ = w.Write([]byte(`{"data":{"ok":true}}`))
				return
			}
			if strings.Contains(bodyStr, "__typename") {
				_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
				return
			}
			if strings.Contains(bodyStr, "adminUsers") {
				// Vulnerable: returns admin data regardless of role
				_, _ = w.Write([]byte(`{"data":{"adminUsers":[{"id":1,"email":"root@acme.local"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{}}`))
			return
		}
		if r.URL.Path == "/graphql-restricted" {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "__ricoSuggestProbe") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":[{"message":"Cannot query field \"__ricoSuggestProbe\" on type \"Query\". Did you mean \"users\" or \"orders\"?"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"errors":[{"message":"introspection disabled"}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteDeepGraphQLAudit(context.Background(), DeepGraphQLAuditOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		Path:       "/graphql",
		Profiles: []AuthProfile{
			{Name: "admin", Role: "admin", AuthBearer: "adm"},
			{Name: "member", Role: "member", AuthBearer: "mem"},
		},
		ProfileName: "admin",
	})
	if err != nil {
		t.Fatalf("ExecuteDeepGraphQLAudit failed: %v", err)
	}
	if !rep.IntrospectionEnabled || !rep.AliasOverloadAllowed || !rep.BatchingAllowed || !rep.CircularFragUnbounded || !rep.GETCSRFAllowed || !rep.FormCSRFAllowed {
		t.Fatalf("expected all GraphQL checks to trigger on vulnerable server, got: %+v", rep)
	}
	var sawAuthZ bool
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.CheckID, "graphql_resolver_authz:") {
			sawAuthZ = true
		}
	}
	if !sawAuthZ {
		t.Fatalf("expected resolver AuthZ bypass finding, got: %+v", rep.Findings)
	}

	rep2, err := ExecuteDeepGraphQLAudit(context.Background(), DeepGraphQLAuditOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		Path:       "/graphql-restricted",
	})
	if err != nil {
		t.Fatalf("ExecuteDeepGraphQLAudit restricted failed: %v", err)
	}
	if rep2.IntrospectionEnabled || !rep2.FieldSuggestionsLeak || len(rep2.RecoveredFields) < 2 {
		t.Fatalf("expected field suggestion schema recovery, got: %+v", rep2)
	}
}

func TestExecuteWebSocketAudit_CSWSHReplayAndFuzz(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		h := sha1.New()
		h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		// Send greeting frame
		sendServerWSFrame(conn, `{"action":"ping","msg":"welcome"}`)
		br := bufio.NewReader(rw.Reader)
		for {
			msg, rErr := readWSFrameText(br)
			if rErr != nil {
				return
			}
			if strings.Contains(msg, "{{1337*7}}") {
				sendServerWSFrame(conn, `{"result":"9359"}`)
			} else {
				sendServerWSFrame(conn, `{"echo":`+fmt.Sprintf("%q", msg)+`}`)
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	rep, err := ExecuteWebSocketAudit(context.Background(), WSAuditOptions{
		TargetHost: u.Hostname(),
		TargetPort: port,
		Path:       "/ws",
		Profiles:   []AuthProfile{{Name: "user", Role: "member", AuthBearer: "tok"}},
	})
	if err != nil {
		t.Fatalf("ExecuteWebSocketAudit failed: %v", err)
	}
	if !rep.CSWSHVulnerable || !rep.UnauthReplayAllowed || rep.FindingsCount < 3 {
		t.Fatalf("expected CSWSH + unauth replay + SSTI frame findings, got: %+v", rep)
	}
}

func sendServerWSFrame(conn net.Conn, text string) {
	p := []byte(text)
	var hdr []byte
	hdr = append(hdr, 0x81)
	if len(p) < 126 {
		hdr = append(hdr, byte(len(p)))
	} else {
		hdr = append(hdr, 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(p)))
		hdr = append(hdr, ext[:]...)
	}
	_, _ = conn.Write(hdr)
	_, _ = conn.Write(p)
}

func TestExecuteGRPCAudit_ReflectionAndInvocation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	gs := grpc.NewServer()
	hs := health.NewServer()
	healthpb.RegisterHealthServer(gs, hs)
	reflection.Register(gs)
	go func() { _ = gs.Serve(ln) }()
	defer gs.Stop()

	addr := ln.Addr().(*net.TCPAddr)
	rep, err := ExecuteGRPCAudit(context.Background(), GRPCAuditOptions{
		TargetHost: "127.0.0.1",
		TargetPort: addr.Port,
	})
	if err != nil {
		t.Fatalf("ExecuteGRPCAudit failed: %v", err)
	}
	if !rep.ReflectionEnabled || len(rep.Services) == 0 {
		t.Fatalf("expected gRPC reflection services discovered, got: %+v", rep)
	}
	var sawHealth bool
	for _, svc := range rep.Services {
		if strings.Contains(svc.Name, "grpc.health.v1.Health") && len(svc.Methods) > 0 {
			sawHealth = true
		}
	}
	if !sawHealth {
		t.Fatalf("expected grpc.health.v1.Health with methods, got: %+v", rep.Services)
	}
}
