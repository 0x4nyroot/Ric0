package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCP_ToolsListDeterministicAndSchemas(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	reqBytes := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	respBytes, err := srv.HandleMessage(context.Background(), reqBytes)
	if err != nil {
		t.Fatalf("tools/list failed: %v", err)
	}

	var resp struct {
		Result ToolsListResult `json:"result"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}

	if len(resp.Result.Tools) != 101 {
		t.Fatalf("expected 101 tools, got %d", len(resp.Result.Tools))
	}

	for i, tool := range resp.Result.Tools {
		if i > 0 && resp.Result.Tools[i-1].Name >= tool.Name {
			t.Fatalf("tools/list not sorted deterministically: %q >= %q", resp.Result.Tools[i-1].Name, tool.Name)
		}
		if tool.Annotations == nil || tool.Annotations.ReadOnlyHint == nil || tool.Annotations.DestructiveHint == nil {
			t.Fatalf("tool %q missing MCP ToolAnnotations", tool.Name)
		}
		for propName, prop := range tool.InputSchema.Properties {
			if prop.Type == "array" && prop.Items == nil {
				t.Fatalf("tool %q property %q has type=array without items schema", tool.Name, propName)
			}
		}
	}
}

func TestMCP_ScopeValidateCIDRAndGenerateTokenNoSilentFallback(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	// Private CIDR should be PERMITTED
	res, err := handleScopeValidate(context.Background(), srv, map[string]any{"target": "10.0.0.0/24"})
	if err != nil || res.IsError {
		t.Fatalf("expected private CIDR to succeed, got err=%v res=%v", err, res)
	}
	if !strings.Contains(res.Content[0].Text, `"PERMITTED"`) {
		t.Fatalf("expected PERMITTED for 10.0.0.0/24, got %s", res.Content[0].Text)
	}

	// Public CIDR should be RESTRICTED_PUBLIC_IP
	resPub, err := handleScopeValidate(context.Background(), srv, map[string]any{"target": "8.8.8.0/24"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(resPub.Content[0].Text, `"RESTRICTED_PUBLIC_IP"`) {
		t.Fatalf("expected RESTRICTED_PUBLIC_IP for 8.8.8.0/24, got %s", resPub.Content[0].Text)
	}

	// Unresolvable hostname must NOT silently fall back to 127.0.0.1
	resTok, err := handleScopeGenerateToken(context.Background(), srv, map[string]any{
		"target": "nonexistent-host.invalid.example.local",
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !resTok.IsError {
		t.Fatalf("expected error for unresolvable hostname instead of silent 127.0.0.1 fallback, got %s", resTok.Content[0].Text)
	}
}

func TestMCP_TargetDiscoverRejectsRemoteFallback(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	resRemote, err := handleTargetDiscover(context.Background(), srv, map[string]any{"target_host": "203.0.113.10"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !resRemote.IsError {
		t.Fatalf("expected remote target_host without lab/cluster route to fail closed, got %s", resRemote.Content[0].Text)
	}

	resLocal, err := handleTargetDiscover(context.Background(), srv, map[string]any{"target_host": "127.0.0.1"})
	if err != nil || resLocal.IsError {
		t.Fatalf("expected local target_discover to succeed, got err=%v res=%v", err, resLocal)
	}
}

func TestMCP_NotificationsCancelled(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	started := make(chan struct{})
	cancelled := make(chan struct{})
	srv.RegisterTool(RegisteredTool{
		Tool: Tool{
			Name:        "test_blocking_tool",
			Description: "blocks until cancelled",
			InputSchema: ToolInputSchema{Type: "object"},
		},
		Handler: func(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return errorResult("cancelled"), nil
		},
	})

	done := make(chan []byte, 1)
	go func() {
		b, _ := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":"req-cancel-1","method":"tools/call","params":{"name":"test_blocking_tool"}}`))
		done <- b
	}()

	<-started
	_, _ = srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"req-cancel-1","reason":"user_abort"}}`))

	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for notifications/cancelled to cancel in-flight tool")
	}
	<-done
}

func TestMCP_ResourceAndPromptRBAC(t *testing.T) {
	if err := AuthorizeResourceRead(context.Background(), "rico://rules/gemini"); err != nil {
		t.Fatalf("unauthenticated stdio resource read should pass: %v", err)
	}
	badCtx := ContextWithPrincipal(context.Background(), &AuthPrincipal{ID: "bad", Role: "none"})
	if err := AuthorizeResourceRead(badCtx, "rico://scope/active"); err == nil {
		t.Fatal("expected RBAC_DENIED for invalid role on resource read")
	}
	if err := AuthorizePromptGet(badCtx, "security_posture_validation"); err == nil {
		t.Fatal("expected RBAC_DENIED for invalid role on prompt get")
	}
	viewerCtx := ContextWithPrincipal(context.Background(), &AuthPrincipal{ID: "v1", Role: RoleViewer})
	if err := AuthorizeResourceRead(viewerCtx, "rico://scope/active"); err != nil {
		t.Fatalf("viewer should be allowed to read resources: %v", err)
	}
}

func TestMCP_NewLifecycleToolsAndRedaction(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	// rico_campaign_plan
	planRes, err := handleCampaignPlan(context.Background(), srv, map[string]any{
		"target_host": "127.0.0.1",
		"target_port": float64(8080),
		"tactic":      "discovery",
	})
	if err != nil || planRes.IsError {
		t.Fatalf("campaign_plan failed: err=%v res=%v", err, planRes)
	}
	if !strings.Contains(planRes.Content[0].Text, `"DRY_RUN_PLAN"`) {
		t.Fatalf("expected DRY_RUN_PLAN in response: %s", planRes.Content[0].Text)
	}

	// rico_campaign_plan with target_paths endpoint mapping
	planRouteRes, err := handleCampaignPlan(context.Background(), srv, map[string]any{
		"target_host":  "127.0.0.1",
		"target_port":  float64(8080),
		"target_paths": []any{"/api/login", "/api/users/1"},
	})
	if err != nil || planRouteRes.IsError {
		t.Fatalf("campaign_plan with target_paths failed: err=%v res=%v", err, planRouteRes)
	}
	if !strings.Contains(planRouteRes.Content[0].Text, `"endpoint_mappings"`) {
		t.Fatalf("expected endpoint_mappings in response: %s", planRouteRes.Content[0].Text)
	}

	// rico_oast_register
	oastRes, err := handleOASTRegister(context.Background(), srv, map[string]any{
		"run_id":  "run-123",
		"step_id": "step-ssrf",
	})
	if err != nil || oastRes.IsError {
		t.Fatalf("oast_register failed: err=%v res=%v", err, oastRes)
	}
	if !strings.Contains(oastRes.Content[0].Text, `"oast_nonce"`) {
		t.Fatalf("expected oast_nonce in response: %s", oastRes.Content[0].Text)
	}

	// RedactSensitiveMap
	redacted := RedactSensitiveMap(map[string]any{
		"target_host": "127.0.0.1",
		"auth_token":  "secret-jwt",
		"cookie":      "sid=abc",
		"nested": map[string]any{
			"scope_token": "sig123",
			"safe_key":    "ok",
		},
	})
	if redacted["auth_token"] != "[REDACTED]" || redacted["cookie"] != "[REDACTED]" {
		t.Fatalf("expected top-level secrets to be redacted: %+v", redacted)
	}
	nested := redacted["nested"].(map[string]any)
	if nested["scope_token"] != "[REDACTED]" || nested["safe_key"] != "ok" {
		t.Fatalf("expected nested secret to be redacted: %+v", nested)
	}
}

func TestMCP_HTTPTransportRateLimit(t *testing.T) {
	srv := NewServer(ServerOptions{})
	defer srv.Close()

	ht := NewHTTPTransport(srv, HTTPTransportOptions{
		BearerToken:     "test-token",
		RateLimitPerMin: 2,
	})
	defer ht.Close()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ht.ServeHTTP(w, req)
		if i < 2 && w.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, w.Code)
		}
		if i == 2 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("request 3 expected 429 Too Many Requests, got %d", w.Code)
		}
	}
}
