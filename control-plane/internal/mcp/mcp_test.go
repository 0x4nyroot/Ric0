package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/worm"
)

func newTestServer() *Server {
	return NewServer(ServerOptions{
		ProjectRoot: findProjectRoot(),
	})
}

func TestMCP_Initialize(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("failed unmarshaling response: %v", err)
	}

	if resp.JSONRPC != "2.0" {
		t.Errorf("expected jsonrpc '2.0', got '%s'", resp.JSONRPC)
	}

	resultMap, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("expected map result, got %T", resp.Result)
	}

	if resultMap["protocolVersion"] != ProtocolVersion {
		t.Errorf("expected protocolVersion '%s', got '%v'", ProtocolVersion, resultMap["protocolVersion"])
	}

	serverInfo, ok := resultMap["serverInfo"].(map[string]any)
	if !ok || serverInfo["name"] != "rric00-mcp-server" {
		t.Errorf("expected server name 'rric00-mcp-server', got '%v'", serverInfo)
	}
}

func TestMCP_PingAndNotification(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. notifications/initialized should return nil (no reply)
	notifJSON := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	resp, err := s.HandleMessage(ctx, []byte(notifJSON))
	if err != nil {
		t.Fatalf("unexpected error for notification: %v", err)
	}
	if resp != nil {
		t.Errorf("expected nil response for notification, got: %s", string(resp))
	}

	// 1b. Other notifications (e.g. notifications/roots/list_changed) must also return nil (no reply)
	rootsNotifJSON := `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`
	resp, err = s.HandleMessage(ctx, []byte(rootsNotifJSON))
	if err != nil {
		t.Fatalf("unexpected error for roots notification: %v", err)
	}
	if resp != nil {
		t.Errorf("expected nil response for roots notification, got: %s", string(resp))
	}

	// 2. ping should return empty result
	pingJSON := `{"jsonrpc":"2.0","id":"ping-1","method":"ping"}`
	resp, err = s.HandleMessage(ctx, []byte(pingJSON))
	if err != nil {
		t.Fatalf("unexpected error for ping: %v", err)
	}

	var pingResp Response
	if err := json.Unmarshal(resp, &pingResp); err != nil {
		t.Fatalf("failed unmarshaling ping response: %v", err)
	}
	if pingResp.ID != "ping-1" {
		t.Errorf("expected id 'ping-1', got '%v'", pingResp.ID)
	}
}

func TestMCP_ToolsList(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("failed unmarshaling response: %v", err)
	}

	resultMap := resp.Result.(map[string]any)
	toolsList, ok := resultMap["tools"].([]any)
	if !ok {
		t.Fatalf("expected tools array, got %T", resultMap["tools"])
	}

	if len(toolsList) != 101 {
		t.Errorf("expected exactly 101 tools, got %d", len(toolsList))
	}

	// Verify key tools exist
	expectedTools := map[string]bool{
		"rico_scope_validate":       false,
		"rico_scope_generate_token": false,
		"rico_scope_inspect":        false,
		"rico_target_discover":      false,
		"rico_discover_endpoints":   false,
		"rico_recommend_probes":     false,
		"rico_plugin_catalog":       false,
		"rico_plugin_info":          false,
		"rico_plugin_validate":      false,
		"rico_execute_probe":        false,
		"rico_campaign_create":      false,
		"rico_campaign_run":         false,
		"rico_workflow_run":         false,
		"rico_evidence_list":        false,
		"rico_evidence_verify":      false,
		"rico_detection_correlate":  false,
		"rico_runner_status":        false,
		"rico_db_status":            false,
		"rico_skills_list":          false,
		"rico_server_status":        false,
		"rico_cluster_status":       false,
		"rico_playbook_list":        false,
		"rico_playbook_run":         false,
		"rico_oast_status":          false,
		"rico_dom_audit":            false,
		"rico_dom_crawl":            false,
		"rico_saas_authz_diff":      false,
		"rico_saas_crud_isolation":  false,
		"rico_saas_quota_audit":     false,
		"rico_saas_posture_audit":   false,
		"rico_saas_asvs_report":        false,
		"rico_saas_blueprint_generate": false,
		"rico_saas_blueprint_run":      false,
		"rico_active_fuzz_audit":       false,
		"rico_auth_session_acquire":    false,
	}

	for _, toolItem := range toolsList {
		tmap := toolItem.(map[string]any)
		name := tmap["name"].(string)
		if _, ok := expectedTools[name]; ok {
			expectedTools[name] = true
		}
	}

	for toolName, found := range expectedTools {
		if !found {
			t.Errorf("expected tool '%s' to be registered", toolName)
		}
	}
}

func TestMCP_ToolsCall_ScopeValidate(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Valid local target
	reqJSON := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"rico_scope_validate","arguments":{"target":"127.0.0.1","port":8443}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("failed unmarshal: %v", err)
	}
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, "PERMITTED") {
		t.Errorf("expected PERMITTED verdict for 127.0.0.1, got: %s", content)
	}

	// 2. Prohibited port 5432 (GEMINI.md strict violation)
	req5432 := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"rico_scope_validate","arguments":{"target":"127.0.0.1","port":5432}}}`
	respBytes, _ = s.HandleMessage(ctx, []byte(req5432))
	var respViolation Response
	_ = json.Unmarshal(respBytes, &respViolation)
	contentViol := respViolation.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(contentViol, "SCOPE_VIOLATION") || !strings.Contains(contentViol, "5099") {
		t.Errorf("expected SCOPE_VIOLATION mentioning port 5099 for port 5432, got: %s", contentViol)
	}
}

func TestMCP_ToolsCall_ScopeGenerateToken(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"rico_scope_generate_token","arguments":{"target":"10.0.0.5","operator_id":"op-test"}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	if !strings.Contains(content, "signature_hex") || !strings.Contains(content, "Ed25519") {
		t.Errorf("expected token output with signature_hex and Ed25519, got: %s", content)
	}
}

func TestMCP_ToolsCall_TargetDiscover(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"rico_target_discover","arguments":{"level":"interfaces"}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	if !strings.Contains(content, "os") || !strings.Contains(content, "arch") {
		t.Errorf("expected discovery output containing os and arch, got: %s", content)
	}
}

func TestMCP_ToolsCall_RecommendProbes(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"rico_recommend_probes","arguments":{"target_os":"linux","limit":5}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	if !strings.Contains(content, "recommendations") || !strings.Contains(content, "pure_c_probe") {
		t.Errorf("expected recommendation output with pure_c_probe, got: %s", content)
	}
}

func TestMCP_ToolsCall_PluginValidate(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Valid C probe
	validC := `
#include "rico_probe.h"
int test_pre_check(rico_probe_ctx_t *ctx) { return 0; }
int test_execute(rico_probe_ctx_t *ctx) { return 0; }
int test_gather_evidence(rico_probe_ctx_t *ctx) { return 0; }
int test_cleanup(rico_probe_ctx_t *ctx) { return 0; }
int test_verify_zero_residue(rico_probe_ctx_t *ctx) { return 0; }
`
	req := CallToolParams{
		Name: "rico_plugin_validate",
		Arguments: map[string]any{
			"c_source": validC,
		},
	}
	reqBytes, _ := json.Marshal(Request{
		JSONRPC: "2.0",
		ID:      20,
		Method:  "tools/call",
		Params:  mustMarshalRaw(req),
	})

	respBytes, _ := s.HandleMessage(ctx, reqBytes)
	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	content := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, `"valid": true`) {
		t.Errorf("expected valid: true for complete 5-phase C probe, got: %s", content)
	}

	// 2. Incomplete C probe (missing verify_zero_residue)
	incompleteC := `int test_execute(void) { return 0; }`
	reqIncomplete := CallToolParams{
		Name: "rico_plugin_validate",
		Arguments: map[string]any{
			"c_source": incompleteC,
		},
	}
	reqIncompleteBytes, _ := json.Marshal(Request{
		JSONRPC: "2.0",
		ID:      21,
		Method:  "tools/call",
		Params:  mustMarshalRaw(reqIncomplete),
	})
	respBytes, _ = s.HandleMessage(ctx, reqIncompleteBytes)
	_ = json.Unmarshal(respBytes, &resp)
	content = resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, `"valid": false`) || !strings.Contains(content, "verify_zero_residue") {
		t.Errorf("expected valid: false for incomplete probe, got: %s", content)
	}
}

func TestMCP_ToolsCall_ExecuteProbe(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"T1057","target_host":"127.0.0.1"}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	if !strings.Contains(content, "SUCCESS") || !strings.Contains(content, "cleanup_success") {
		t.Errorf("expected successful execution with cleanup, got: %s", content)
	}
	if !strings.Contains(content, "process_telemetry") {
		t.Errorf("expected process_telemetry evidence from C runner, got: %s", content)
	}
}

func TestMCP_ScopeTokenVerification_FailClosed(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Issue signed token for 192.168.1.100
	genReq := `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"rico_scope_generate_token","arguments":{"target":"192.168.1.100","plugin_id":"T1057"}}}`
	genRespBytes, err := s.HandleMessage(ctx, []byte(genReq))
	if err != nil {
		t.Fatalf("unexpected error generating token: %v", err)
	}

	var genResp Response
	_ = json.Unmarshal(genRespBytes, &genResp)
	genContent := genResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)

	var tokenMap map[string]any
	if err := json.Unmarshal([]byte(genContent), &tokenMap); err != nil {
		t.Fatalf("failed unmarshaling token JSON: %v", err)
	}

	tokenEnvelope := tokenMap["token_envelope"].(string)

	// 2. Execution on 192.168.1.100 with valid token -> passes token verification
	validExecReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"T1057","target_host":"192.168.1.100","scope_token":"%s"}}}`, tokenEnvelope)
	validExecRespBytes, err := s.HandleMessage(ctx, []byte(validExecReq))
	if err != nil {
		t.Fatalf("unexpected error executing with valid token: %v", err)
	}
	var validResp Response
	_ = json.Unmarshal(validExecRespBytes, &validResp)
	validContent := validResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(validContent, "SCOPE_VIOLATION") {
		t.Errorf("expected valid token to pass scope verification, got: %s", validContent)
	}

	// 3. Execution on external target 203.0.113.5 WITHOUT token -> strictly fails closed
	noTokenReq := `{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"T1057","target_host":"203.0.113.5"}}}`
	noTokenRespBytes, _ := s.HandleMessage(ctx, []byte(noTokenReq))
	var noTokenResp Response
	_ = json.Unmarshal(noTokenRespBytes, &noTokenResp)
	noTokenContent := noTokenResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(noTokenContent, "SCOPE_VIOLATION") {
		t.Errorf("expected SCOPE_VIOLATION for external IP without token, got: %s", noTokenContent)
	}

	// 4. Execution with tampered token -> strictly fails closed
	tamperedToken := tokenEnvelope[:len(tokenEnvelope)-8] + "deadbeef"
	tamperedReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"T1057","target_host":"192.168.1.100","scope_token":"%s"}}}`, tamperedToken)
	tamperedRespBytes, _ := s.HandleMessage(ctx, []byte(tamperedReq))
	var tamperedResp Response
	_ = json.Unmarshal(tamperedRespBytes, &tamperedResp)
	tamperedContent := tamperedResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(tamperedContent, "SCOPE_VIOLATION") {
		t.Errorf("expected SCOPE_VIOLATION for tampered signature, got: %s", tamperedContent)
	}

	// 5. Execution on mismatched target host (token was issued for 192.168.1.100, host is 10.0.0.50)
	mismatchReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"T1057","target_host":"10.0.0.50","scope_token":"%s"}}}`, tokenEnvelope)
	mismatchRespBytes, _ := s.HandleMessage(ctx, []byte(mismatchReq))
	var mismatchResp Response
	_ = json.Unmarshal(mismatchRespBytes, &mismatchResp)
	mismatchContent := mismatchResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(mismatchContent, "SCOPE_VIOLATION") || !strings.Contains(mismatchContent, "does not match") {
		t.Errorf("expected target mismatch SCOPE_VIOLATION, got: %s", mismatchContent)
	}
}

func TestMCP_ToolsCall_SkillsList(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"rico_skills_list","arguments":{}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error calling rico_skills_list: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	if !strings.Contains(content, "rric00-plugin-developer") || !strings.Contains(content, "rric00-security-operator") {
		t.Errorf("expected skills list to include key skills, got: %s", content)
	}
}

func TestMCP_ToolsCall_ServerStatus(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":37,"method":"tools/call","params":{"name":"rico_server_status","arguments":{}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error calling rico_server_status: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	if !strings.Contains(content, "8443") || !strings.Contains(content, "Wire Protocol v3") {
		t.Errorf("expected server status with port 8443 and Wire Protocol v3, got: %s", content)
	}
}

func TestMCP_ToolsCall_DBStatus(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	reqJSON := `{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"rico_db_status","arguments":{}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

	// Verify that port 5099 is explicitly checked and mentioned
	if !strings.Contains(content, "5099") {
		t.Errorf("expected DB status to verify port 5099, got: %s", content)
	}
}

func TestMCP_Resources(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. resources/list
	listReq := `{"jsonrpc":"2.0","id":50,"method":"resources/list"}`
	respBytes, err := s.HandleMessage(ctx, []byte(listReq))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resList := resp.Result.(map[string]any)["resources"].([]any)
	if len(resList) < 4 {
		t.Errorf("expected at least 4 resources, got %d", len(resList))
	}

	// 2. resources/read for GEMINI.md
	readReq := `{"jsonrpc":"2.0","id":51,"method":"resources/read","params":{"uri":"rico://rules/gemini"}}`
	respBytes, err = s.HandleMessage(ctx, []byte(readReq))
	if err != nil {
		t.Fatalf("unexpected error reading resource: %v", err)
	}

	_ = json.Unmarshal(respBytes, &resp)
	contents := resp.Result.(map[string]any)["contents"].([]any)
	if len(contents) == 0 {
		t.Fatal("expected contents array, got empty")
	}
	text := contents[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "5099") && !strings.Contains(text, "Evidence-Driven") {
		t.Errorf("expected GEMINI.md content mentioning 5099, got: %s", text)
	}
}

func TestMCP_Prompts(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. prompts/list
	listReq := `{"jsonrpc":"2.0","id":60,"method":"prompts/list"}`
	respBytes, err := s.HandleMessage(ctx, []byte(listReq))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	pList := resp.Result.(map[string]any)["prompts"].([]any)
	if len(pList) < 4 {
		t.Errorf("expected at least 4 prompts, got %d", len(pList))
	}

	// 2. prompts/get for security_posture_validation
	getReq := `{"jsonrpc":"2.0","id":61,"method":"prompts/get","params":{"name":"security_posture_validation","arguments":{"target":"10.0.0.5"}}}`
	respBytes, err = s.HandleMessage(ctx, []byte(getReq))
	if err != nil {
		t.Fatalf("unexpected error getting prompt: %v", err)
	}

	_ = json.Unmarshal(respBytes, &resp)
	messages := resp.Result.(map[string]any)["messages"].([]any)
	if len(messages) == 0 {
		t.Fatal("expected prompt messages, got 0")
	}
	promptText := messages[0].(map[string]any)["content"].(map[string]any)["text"].(string)
	if !strings.Contains(promptText, "rico_scope_validate") || !strings.Contains(promptText, "10.0.0.5") {
		t.Errorf("expected prompt to guide security validation on 10.0.0.5, got: %s", promptText)
	}
}

func TestMCP_ErrorHandling(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Invalid JSON
	resp, _ := s.HandleMessage(ctx, []byte("NOT_JSON{"))
	var errResp ErrorResponse
	_ = json.Unmarshal(resp, &errResp)
	if errResp.Error.Code != CodeParseError {
		t.Errorf("expected CodeParseError (-32700), got %d", errResp.Error.Code)
	}

	// 2. Unknown method
	unknownReq := `{"jsonrpc":"2.0","id":99,"method":"unknown_method_xyz"}`
	resp, _ = s.HandleMessage(ctx, []byte(unknownReq))
	_ = json.Unmarshal(resp, &errResp)
	if errResp.Error.Code != CodeMethodNotFound {
		t.Errorf("expected CodeMethodNotFound (-32601), got %d", errResp.Error.Code)
	}

	// 3. Unknown tool
	unknownTool := `{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"non_existent_tool"}}`
	resp, _ = s.HandleMessage(ctx, []byte(unknownTool))
	_ = json.Unmarshal(resp, &errResp)
	if errResp.Error.Code != CodeMethodNotFound {
		t.Errorf("expected CodeMethodNotFound for unknown tool, got %d", errResp.Error.Code)
	}
}

func TestMCP_ServeStdio(t *testing.T) {
	s := newTestServer()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	inReader, inWriter := io.Pipe()
	outBuf := new(bytes.Buffer)

	// Run ServeStdio in background
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.ServeStdio(ctx, inReader, outBuf)
	}()

	// Send initialize request
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n"
	_, _ = inWriter.Write([]byte(initReq))

	// Send ping
	pingReq := `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"
	_, _ = inWriter.Write([]byte(pingReq))

	// Close pipe
	_ = inWriter.Close()

	select {
	case err := <-errCh:
		if err != nil && err != io.EOF {
			t.Fatalf("ServeStdio error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for ServeStdio")
	}

	output := outBuf.String()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least 2 JSON response lines, got: %s", output)
	}

	var resp1, resp2 Response
	if err := json.Unmarshal([]byte(lines[0]), &resp1); err != nil {
		t.Fatalf("failed unmarshaling line 1: %v\nLine: %s", err, lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &resp2); err != nil {
		t.Fatalf("failed unmarshaling line 2: %v\nLine: %s", err, lines[1])
	}

	if resp1.ID.(float64) != 1 || resp2.ID.(float64) != 2 {
		t.Errorf("unexpected response IDs: %v, %v", resp1.ID, resp2.ID)
	}
}

func TestMCP_Batch1Probes_ExecuteAndCatalog(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	batch1SampleProbes := []string{
		"T1033",
		"T1057",
		"T1016",
		"T1018",
		"T1083",
		"T1003.008",
		"T1070.004",
		"T1222.001",
		"T1059.004",
		"T1548.001",
		"T1068",
		"T1106",
	}

	for i, techID := range batch1SampleProbes {
		reqJSON := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"%s","target_host":"127.0.0.1"}}}`, 700+i, techID)
		respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
		if err != nil {
			t.Fatalf("unexpected error executing Batch 1 probe %s: %v", techID, err)
		}

		var resp Response
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			t.Fatalf("failed unmarshaling response for %s: %v", techID, err)
		}
		resMap := resp.Result.(map[string]any)
		content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

		if !strings.Contains(content, `"status": "SUCCESS"`) {
			t.Errorf("expected SUCCESS for Batch 1 probe %s, got: %s", techID, content)
		}
		if !strings.Contains(content, `"cleanup_success": true`) || !strings.Contains(content, `"system_residue_detected": false`) {
			t.Errorf("expected zero-residue cleanup for Batch 1 probe %s, got: %s", techID, content)
		}

		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 800+i, techID)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("unexpected error querying plugin info for %s: %v", techID, err)
		}
		var infoResp Response
		if err := json.Unmarshal(infoBytes, &infoResp); err != nil {
			t.Fatalf("failed unmarshaling plugin info for %s: %v", techID, err)
		}
		infoContent := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoContent, techID) || !strings.Contains(infoContent, "Pure Native C") {
			t.Errorf("expected Batch 1 plugin info for %s, got: %s", techID, infoContent)
		}
	}
}

func TestMCP_Batch2Probes_ExecuteAndCatalog(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// Deterministic local HTTP server so T1190.* HTTP probes do not depend on ambient port 80
	mockHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer mockHTTP.Close()
	parsedURL, err := url.Parse(mockHTTP.URL)
	if err != nil {
		t.Fatalf("failed parsing mock HTTP URL: %v", err)
	}
	mockPort, err := strconv.Atoi(parsedURL.Port())
	if err != nil {
		t.Fatalf("failed parsing mock HTTP port: %v", err)
	}

	batch2SampleProbes := []string{
		"T1547.001",
		"T1053.005",
		"T1546.004",
		"T1021.001",
		"T1021.004",
		"T1570",
		"T1080",
		"T1005",
		"T1056.001",
		"T1113",
		"T1115",
		"T1119",
		"T1123",
		"T1125",
		"T1190.001",
		"T1190.002",
		"T1190.003",
		"T1566.001",
		"T1200",
		"T1055.001",
		"T1055.002",
		"T1055.012",
		"T1027.004",
		"T1027.005",
		"T1140",
		"T1014",
		"T1562.002",
		"T1562.009",
	}

	for i, techID := range batch2SampleProbes {
		argsMap := map[string]any{
			"plugin_id":   techID,
			"target_host": "127.0.0.1",
		}
		if strings.HasPrefix(techID, "T1190.") {
			argsMap["parameters"] = fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d}`, mockPort)
		}
		callBytes, _ := json.Marshal(Request{
			JSONRPC: "2.0",
			ID:      900 + i,
			Method:  "tools/call",
			Params: mustMarshalRaw(CallToolParams{
				Name:      "rico_execute_probe",
				Arguments: argsMap,
			}),
		})
		respBytes, err := s.HandleMessage(ctx, callBytes)
		if err != nil {
			t.Fatalf("unexpected error executing Batch 2 probe %s: %v", techID, err)
		}

		var resp Response
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			t.Fatalf("failed unmarshaling response for %s: %v", techID, err)
		}
		resMap, ok := resp.Result.(map[string]any)
		if !ok || resMap["content"] == nil {
			t.Fatalf("invalid result structure for %s: %v", techID, resp.Result)
		}
		content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

		if !strings.Contains(content, `"status": "SUCCESS"`) {
			t.Errorf("expected SUCCESS for Batch 2 probe %s, got: %s", techID, content)
		}
		if !strings.Contains(content, `"cleanup_success": true`) || !strings.Contains(content, `"system_residue_detected": false`) {
			t.Errorf("expected zero-residue cleanup for Batch 2 probe %s, got: %s", techID, content)
		}

		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 1000+i, techID)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("unexpected error querying plugin info for %s: %v", techID, err)
		}
		var infoResp Response
		if err := json.Unmarshal(infoBytes, &infoResp); err != nil {
			t.Fatalf("failed unmarshaling plugin info for %s: %v", techID, err)
		}
		infoContent := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoContent, techID) || !strings.Contains(infoContent, "Pure Native C") {
			t.Errorf("expected Batch 2 plugin info for %s, got: %s", techID, infoContent)
		}
	}
}

func TestMCP_100ProbeMilestone_Verification(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Query unified catalog via MCP tool rico_plugin_catalog
	catReq := `{"jsonrpc":"2.0","id":1100,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"limit":400}}}`
	catBytes, err := s.HandleMessage(ctx, []byte(catReq))
	if err != nil {
		t.Fatalf("failed executing rico_plugin_catalog: %v", err)
	}
	var catResp Response
	if err := json.Unmarshal(catBytes, &catResp); err != nil {
		t.Fatalf("failed unmarshaling catalog response: %v", err)
	}
	catContent := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)

	var catData map[string]any
	if err := json.Unmarshal([]byte(catContent), &catData); err != nil {
		t.Fatalf("failed parsing catalog data JSON: %v", err)
	}
	count, _ := catData["count"].(float64)
	if count < 100 {
		t.Fatalf("expected 100+ milestone in unified catalog, got %v", count)
	}

	// 2. Test rico_recommend_probes targeting linux
	recReq := `{"jsonrpc":"2.0","id":1101,"method":"tools/call","params":{"name":"rico_recommend_probes","arguments":{"target_os":"linux","tactic":"lateral_movement","limit":10}}}`
	recBytes, err := s.HandleMessage(ctx, []byte(recReq))
	if err != nil {
		t.Fatalf("failed executing rico_recommend_probes: %v", err)
	}
	var recResp Response
	if err := json.Unmarshal(recBytes, &recResp); err != nil {
		t.Fatalf("failed unmarshaling recommend response: %v", err)
	}
	recContent := recResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(recContent, "pure_c_probe") || !strings.Contains(recContent, "T1021") {
		t.Errorf("expected pure C lateral movement recommendations, got: %s", recContent)
	}
}

func TestMCP_Batch3Probes_ExecuteAndCatalog(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	batch3SampleProbes := []string{
		"T1548.002",
		"T1053.002",
		"T1543.001",
		"T1547.002",
		"T1547.006",
		"T1055.008",
		"T1055.009",
		"T1574.006",
		"T1134.001",
		"T1134.003",
		"T1078.001",
		"T1078.003",
		"T1069.002",
		"T1040",
		"T1201",
		"T1124",
		"T1497.001",
		"T1497.003",
		"T1070.002",
		"T1036.001",
		"T1006",
		"T1564.004",
		"T1218.001",
		"T1218.004",
	}

	for i, techID := range batch3SampleProbes {
		reqJSON := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"%s","target_host":"127.0.0.1"}}}`, 1200+i, techID)
		respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
		if err != nil {
			t.Fatalf("unexpected error executing Batch 3 probe %s: %v", techID, err)
		}

		var resp Response
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			t.Fatalf("failed unmarshaling response for %s: %v", techID, err)
		}
		resMap, ok := resp.Result.(map[string]any)
		if !ok || resMap["content"] == nil {
			t.Fatalf("invalid result structure for %s: %v", techID, resp.Result)
		}
		content := resMap["content"].([]any)[0].(map[string]any)["text"].(string)

		if !strings.Contains(content, `"status": "SUCCESS"`) {
			t.Errorf("expected SUCCESS for Batch 3 probe %s, got: %s", techID, content)
		}
		if !strings.Contains(content, `"cleanup_success": true`) || !strings.Contains(content, `"system_residue_detected": false`) {
			t.Errorf("expected zero-residue cleanup for Batch 3 probe %s, got: %s", techID, content)
		}

		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 1300+i, techID)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("unexpected error querying plugin info for %s: %v", techID, err)
		}
		var infoResp Response
		if err := json.Unmarshal(infoBytes, &infoResp); err != nil {
			t.Fatalf("failed unmarshaling plugin info for %s: %v", techID, err)
		}
		infoContent := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoContent, techID) || !strings.Contains(infoContent, "Pure Native C") {
			t.Errorf("expected Batch 3 plugin info for %s, got: %s", techID, infoContent)
		}
	}
}

func mustMarshalRaw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return json.RawMessage(b)
}

func TestMCP_PluginInfo_HonestAndFailClosed(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Unknown ID must fail closed instead of synthesizing fake "REGISTERED" Pure C metadata
	reqUnknown := `{"jsonrpc":"2.0","id":1400,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"T9999.DOES_NOT_EXIST"}}}`
	respBytes, err := s.HandleMessage(ctx, []byte(reqUnknown))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for unknown plugin ID, got: %v", resMap)
	}

	// 2. Catalog reports real counts without fabricated scale claims
	catReq := `{"jsonrpc":"2.0","id":1401,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"limit":2500}}}`
	catBytes, _ := s.HandleMessage(ctx, []byte(catReq))
	var catResp Response
	_ = json.Unmarshal(catBytes, &catResp)
	catText := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var catMap map[string]any
	if err := json.Unmarshal([]byte(catText), &catMap); err != nil {
		t.Fatalf("failed unmarshaling catalog: %v", err)
	}
	nativeCount, _ := catMap["native_c_count"].(float64)
	totalCatalog, _ := catMap["total_catalog"].(float64)
	if nativeCount < 867 || totalCatalog != nativeCount {
		t.Errorf("expected native_c_count >= 867 and total_catalog == native_c_count, got native=%v total=%v", nativeCount, totalCatalog)
	}
	if _, hasFake := catMap["total_scaled"]; hasFake {
		t.Errorf("unexpected fake 'total_scaled' field in catalog output")
	}

	// 3. Row pure_c_probe counts match native_c_count (100% compiled pure C catalog)
	pluginsList := catMap["plugins"].([]any)
	trueRows := 0
	for _, p := range pluginsList {
		pm := p.(map[string]any)
		if pureC, _ := pm["pure_c_probe"].(bool); pureC {
			trueRows++
		}
	}
	if float64(trueRows) != nativeCount {
		t.Errorf("expected row pure_c_probe=true count (%d) to equal native_c_count (%v)", trueRows, nativeCount)
	}
}

func TestMCP_ExecuteProbe_ValidationAndFailClosed(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Flag-like plugin_id rejected before exec
	flagReq := `{"jsonrpc":"2.0","id":1410,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"--self-test"}}}`
	respBytes, _ := s.HandleMessage(ctx, []byte(flagReq))
	var flagResp Response
	_ = json.Unmarshal(respBytes, &flagResp)
	if isErr, _ := flagResp.Result.(map[string]any)["isError"].(bool); !isErr {
		t.Fatalf("expected flag injection plugin_id to fail closed, got: %v", flagResp.Result)
	}

	// 2. Port 5432 fails closed in DB status instead of falling back to DefaultConfig
	t.Setenv("RICO_DB_PORT", "5432")
	dbReq := `{"jsonrpc":"2.0","id":1411,"method":"tools/call","params":{"name":"rico_db_status","arguments":{}}}`
	dbBytes, _ := s.HandleMessage(ctx, []byte(dbReq))
	var dbResp Response
	_ = json.Unmarshal(dbBytes, &dbResp)
	dbText := dbResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(dbText, `"port_compliance": false`) || !strings.Contains(dbText, "POLICY_VIOLATION") {
		t.Errorf("expected strict Port 5099 policy violation when RICO_DB_PORT=5432, got: %s", dbText)
	}
}

func TestMCP_EvidenceVerify_DossierAndFailClosedDB(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed generating test Ed25519 key: %v", err)
	}

	artifacts := []store.EvidenceArtifact{
		{
			ID:           uuid.New().String(),
			RunID:        uuid.New().String(),
			ArtifactType: "process_telemetry",
			SHA256Digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Metadata:     json.RawMessage(`{"status":"SUCCESS"}`),
		},
	}

	dossier, err := evidence.GenerateEvidenceDossier(uuid.New().String(), uuid.New().String(), artifacts, priv)
	if err != nil {
		t.Fatalf("GenerateEvidenceDossier failed: %v", err)
	}

	tmpDir := t.TempDir()
	validPath := filepath.Join(tmpDir, "valid_dossier.json")
	validBytes, _ := json.MarshalIndent(dossier, "", "  ")
	if err := os.WriteFile(validPath, validBytes, 0600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	// 1. Valid signed Merkle dossier verifies cleanly
	verifyReqBytes, _ := json.Marshal(Request{
		JSONRPC: "2.0",
		ID:      1420,
		Method:  "tools/call",
		Params: mustMarshalRaw(CallToolParams{
			Name:      "rico_evidence_verify",
			Arguments: map[string]any{"dossier_path": validPath},
		}),
	})
	respBytes, err := s.HandleMessage(ctx, verifyReqBytes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var validResp Response
	_ = json.Unmarshal(respBytes, &validResp)
	resMap := validResp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); isErr {
		t.Fatalf("expected valid dossier verification to pass, got error: %v", resMap)
	}
	validText := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(validText, `"verified": true`) || !strings.Contains(validText, "TAMPER_FREE") {
		t.Errorf("expected verified: true / TAMPER_FREE, got: %s", validText)
	}

	// 2. Tamper dossier leaf SHA and assert fail-closed TAMPER_DETECTED
	tampered := *dossier
	tampered.Leaves = append([]evidence.MerkleLeaf(nil), dossier.Leaves...)
	tampered.Leaves[0].SHA256 = strings.Repeat("a", 64)
	tamperedPath := filepath.Join(tmpDir, "tampered_dossier.json")
	tamperedBytes, _ := json.MarshalIndent(&tampered, "", "  ")
	if err := os.WriteFile(tamperedPath, tamperedBytes, 0600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	tamperReqBytes, _ := json.Marshal(Request{
		JSONRPC: "2.0",
		ID:      1421,
		Method:  "tools/call",
		Params: mustMarshalRaw(CallToolParams{
			Name:      "rico_evidence_verify",
			Arguments: map[string]any{"dossier_path": tamperedPath},
		}),
	})
	respBytes, _ = s.HandleMessage(ctx, tamperReqBytes)
	var tamperResp Response
	_ = json.Unmarshal(respBytes, &tamperResp)
	tamperMap := tamperResp.Result.(map[string]any)
	if isErr, _ := tamperMap["isError"].(bool); !isErr {
		t.Fatalf("expected tampered dossier to return isError=true, got: %v", tamperMap)
	}
	tamperText := tamperMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(tamperText, `"verified": false`) || !strings.Contains(tamperText, "TAMPER_DETECTED") {
		t.Errorf("expected TAMPER_DETECTED, got: %s", tamperText)
	}

	// 3. Detection correlation rejects non-UUID and fails closed when DB is unreachable (no fake simulated-edr!)
	badCorrReq := `{"jsonrpc":"2.0","id":1422,"method":"tools/call","params":{"name":"rico_detection_correlate","arguments":{"run_id":"not-a-uuid"}}}`
	badCorrBytes, _ := s.HandleMessage(ctx, []byte(badCorrReq))
	var badCorrResp Response
	_ = json.Unmarshal(badCorrBytes, &badCorrResp)
	if isErr, _ := badCorrResp.Result.(map[string]any)["isError"].(bool); !isErr {
		t.Fatalf("expected non-UUID run_id in rico_detection_correlate to fail closed, got: %v", badCorrResp.Result)
	}

	t.Setenv("RICO_DB_HOST", "127.0.0.1")
	t.Setenv("RICO_DB_PORT", "5099")
	t.Setenv("RICO_DB_USER", "nonexistent_mcp_test_user")
	corrReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1423,"method":"tools/call","params":{"name":"rico_detection_correlate","arguments":{"run_id":"%s"}}}`, uuid.New().String())
	corrBytes, _ := s.HandleMessage(ctx, []byte(corrReq))
	var corrResp Response
	_ = json.Unmarshal(corrBytes, &corrResp)
	corrMap := corrResp.Result.(map[string]any)
	if isErr, _ := corrMap["isError"].(bool); !isErr {
		t.Fatalf("expected rico_detection_correlate to fail closed without DB rather than returning fake simulated-edr, got: %v", corrMap)
	}
}

func TestMCP_CampaignRun_RealExecutionAndFailClosed(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Without plugins when DB is unreachable -> fails closed instead of claiming fake COMPLETED
	t.Setenv("RICO_DB_USER", "nonexistent_mcp_test_user")
	failReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1430,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"%s"}}}`, uuid.New().String())
	failBytes, _ := s.HandleMessage(ctx, []byte(failReq))
	var failResp Response
	_ = json.Unmarshal(failBytes, &failResp)
	if isErr, _ := failResp.Result.(map[string]any)["isError"].(bool); !isErr {
		t.Fatalf("expected campaign_run without plugins and unreachable DB to fail closed, got: %v", failResp.Result)
	}

	// 2. With explicit probes -> executes real C probes via rico-runner and aggregates results
	runReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1431,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"%s","target_host":"127.0.0.1","plugins":["T1057","T1082"]}}}`, uuid.New().String())
	runBytes, err := s.HandleMessage(ctx, []byte(runReq))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var runResp Response
	_ = json.Unmarshal(runBytes, &runResp)
	runMap := runResp.Result.(map[string]any)
	if isErr, _ := runMap["isError"].(bool); isErr {
		t.Fatalf("unexpected error running real campaign probes: %v", runMap)
	}
	runText := runMap["content"].([]any)[0].(map[string]any)["text"].(string)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(runText), &parsed); err != nil {
		t.Fatalf("failed parsing campaign_run result: %v", err)
	}
	if parsed["executed_probes"] != float64(2) || parsed["succeeded"] != float64(2) || parsed["cleanup_success"] != true {
		t.Errorf("expected 2 real executed and succeeded probes with cleanup_success=true, got: %s", runText)
	}
}

func TestMCP_AppSecCatalogKeyConsistency(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Every AppSec100 entry in rico_plugin_catalog must report pure_c_probe=true and expose plugin_id
	catReq := `{"jsonrpc":"2.0","id":1440,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"technique_id":"T1069","limit":50}}}`
	catBytes, err := s.HandleMessage(ctx, []byte(catReq))
	if err != nil {
		t.Fatalf("rico_plugin_catalog failed: %v", err)
	}
	var catResp Response
	_ = json.Unmarshal(catBytes, &catResp)
	catText := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var catMap map[string]any
	if err := json.Unmarshal([]byte(catText), &catMap); err != nil {
		t.Fatalf("failed unmarshaling T1069 catalog response: %v", err)
	}
	plugins, _ := catMap["plugins"].([]any)
	if len(plugins) == 0 {
		t.Fatalf("expected AppSec100 probes mapped to T1069, got empty plugins list: %s", catText)
	}
	foundBola := false
	for _, raw := range plugins {
		pm := raw.(map[string]any)
		pid, _ := pm["plugin_id"].(string)
		if pureC, _ := pm["pure_c_probe"].(bool); !pureC {
			t.Errorf("expected pure_c_probe=true for %s, got false: %v", pid, pm)
		}
		if pid == "plugin-appsec-034-api_bola_tenant" {
			foundBola = true
		}
	}
	if !foundBola {
		t.Errorf("expected plugin-appsec-034-api_bola_tenant in T1069 filter results")
	}

	// 2. rico_plugin_info on an AppSec100 ID whose MITRE technique isn't a standalone Batch key must still be Native C
	infoReq := `{"jsonrpc":"2.0","id":1441,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"plugin-appsec-034-api_bola_tenant"}}}`
	infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
	if err != nil {
		t.Fatalf("rico_plugin_info failed: %v", err)
	}
	var infoResp Response
	_ = json.Unmarshal(infoBytes, &infoResp)
	infoText := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var infoMap map[string]any
	if err := json.Unmarshal([]byte(infoText), &infoMap); err != nil {
		t.Fatalf("failed unmarshaling plugin info: %v", err)
	}
	if infoMap["plugin_id"] != "plugin-appsec-034-api_bola_tenant" || infoMap["pure_c_probe"] != true || infoMap["executable_in_runner"] != true || infoMap["language"] != "Pure Native C" {
		t.Errorf("expected Pure Native C info for plugin-appsec-034-api_bola_tenant, got: %s", infoText)
	}

	// 3. rico_recommend_probes filtering by T1069 should surface compiled AppSec probes accurately
	recReq := `{"jsonrpc":"2.0","id":1442,"method":"tools/call","params":{"name":"rico_recommend_probes","arguments":{"technique_id":"T1069","limit":10}}}`
	recBytes, err := s.HandleMessage(ctx, []byte(recReq))
	if err != nil {
		t.Fatalf("rico_recommend_probes failed: %v", err)
	}
	var recResp Response
	_ = json.Unmarshal(recBytes, &recResp)
	recText := recResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var recMap map[string]any
	if err := json.Unmarshal([]byte(recText), &recMap); err != nil {
		t.Fatalf("failed unmarshaling recommend response: %v", err)
	}
	recs, _ := recMap["recommendations"].([]any)
	if len(recs) == 0 {
		t.Fatalf("expected T1069 recommendations, got empty: %s", recText)
	}
	for _, raw := range recs {
		rm := raw.(map[string]any)
		if rm["pure_c_probe"] != true || rm["bounded_memory"] != true {
			t.Errorf("expected pure_c_probe=true & bounded_memory=true for recommendation %v", rm)
		}
		if pid, _ := rm["plugin_id"].(string); !strings.HasPrefix(pid, "plugin-appsec-") {
			t.Errorf("expected plugin_id prefix plugin-appsec- for T1069 recommendation, got %q", pid)
		}
	}

	// 4. selectNativeProbesForTactics preserves concrete AppSec plugin IDs instead of collapsing to shared technique ID
	selected := selectNativeProbesForTactics("Modern API & Auth", 5)
	if len(selected) == 0 {
		t.Fatalf("expected non-empty selection for Modern API & Auth")
	}
	for _, id := range selected {
		if !strings.HasPrefix(id, "plugin-appsec-") {
			t.Errorf("expected selected native probe ID to preserve plugin-appsec-* key, got %q", id)
		}
	}
}

func TestMCP_AppSecCalibrationParamsAndCampaignPropagation(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// Isolate from external PostgreSQL DB during unit test
	t.Setenv("RICO_DB_USER", "nonexistent_mcp_test_user")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/user":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		case "/api/users/2":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/api/auth/login":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	defer srv.Close()

	parsedURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("failed parsing httptest URL: %v", err)
	}
	port, err := strconv.Atoi(parsedURL.Port())
	if err != nil {
		t.Fatalf("failed parsing httptest port: %v", err)
	}

	// 1. rico_plugin_info exposes target_port, target_path, and api_prefix parameters for AppSec HTTP probes
	infoReq := `{"jsonrpc":"2.0","id":1450,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"plugin-appsec-026-jwt_none_alg"}}}`
	infoBytes, _ := s.HandleMessage(ctx, []byte(infoReq))
	var infoResp Response
	_ = json.Unmarshal(infoBytes, &infoResp)
	infoText := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var infoMap map[string]any
	_ = json.Unmarshal([]byte(infoText), &infoMap)
	spMap, _ := infoMap["supported_parameters"].(map[string]any)
	if _, ok := spMap["target_path"]; !ok {
		t.Fatalf("expected target_path in supported_parameters, got: %s", infoText)
	}
	if _, ok := spMap["api_prefix"]; !ok {
		t.Fatalf("expected api_prefix in supported_parameters, got: %s", infoText)
	}

	// 2. rico_execute_probe forwards top-level target_port + api_prefix=/api
	execJWTReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1451,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-026-jwt_none_alg","target_host":"127.0.0.1","target_port":%d,"api_prefix":"/api"}}}`, port)
	execJWTBytes, err := s.HandleMessage(ctx, []byte(execJWTReq))
	if err != nil {
		t.Fatalf("rico_execute_probe failed: %v", err)
	}
	var execJWTResp Response
	_ = json.Unmarshal(execJWTBytes, &execJWTResp)
	execJWTMap := execJWTResp.Result.(map[string]any)
	if isErr, _ := execJWTMap["isError"].(bool); isErr {
		t.Fatalf("unexpected error in rico_execute_probe: %v", execJWTMap)
	}
	jwtText := execJWTMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(jwtText, `"/api/user"`) || !strings.Contains(jwtText, `"UNSIGNED_JWT_REJECTED_401"`) {
		t.Errorf("expected api_prefix=/api rewrite to hit /api/user and get UNSIGNED_JWT_REJECTED_401, got: %s", jwtText)
	}

	// 3. rico_execute_probe on 011 returns ENDPOINT_NOT_FOUND_404 on missing path, HOP_BY_HOP_HANDLED_SAFELY on /health
	exec011MissingReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1452,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-011-waf_hop_by_hop","target_host":"127.0.0.1","target_port":%d}}}`, port)
	exec011MissingBytes, _ := s.HandleMessage(ctx, []byte(exec011MissingReq))
	var exec011MissingResp Response
	_ = json.Unmarshal(exec011MissingBytes, &exec011MissingResp)
	missingText := exec011MissingResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(missingText, `"ENDPOINT_NOT_FOUND_404"`) {
		t.Errorf("expected ENDPOINT_NOT_FOUND_404 for 011 on 404 route, got: %s", missingText)
	}

	exec011HealthReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1453,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-011-waf_hop_by_hop","target_host":"127.0.0.1","target_port":%d,"target_path":"/health"}}}`, port)
	exec011HealthBytes, _ := s.HandleMessage(ctx, []byte(exec011HealthReq))
	var exec011HealthResp Response
	_ = json.Unmarshal(exec011HealthBytes, &exec011HealthResp)
	healthText := exec011HealthResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(healthText, `"HOP_BY_HOP_HANDLED_SAFELY"`) || !strings.Contains(healthText, `"/health"`) {
		t.Errorf("expected HOP_BY_HOP_HANDLED_SAFELY for 011 with target_path=/health, got: %s", healthText)
	}

	// 4. Fail-closed rejection when CRLF injection is attempted in target_path
	badPathReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1454,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-026-jwt_none_alg","target_host":"127.0.0.1","target_port":%d,"target_path":"/api/user\r\nX-Test: 1"}}}`, port)
	badPathBytes, _ := s.HandleMessage(ctx, []byte(badPathReq))
	var badPathResp Response
	_ = json.Unmarshal(badPathBytes, &badPathResp)
	if isErr, _ := badPathResp.Result.(map[string]any)["isError"].(bool); !isErr {
		t.Errorf("expected fail-closed isError=true for CRLF in target_path, got: %v", badPathResp.Result)
	}

	// 5. rico_campaign_run propagates target_port and api_prefix=/api to every probe in the campaign
	campReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1455,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"%s","target_host":"127.0.0.1","target_port":%d,"api_prefix":"/api","plugins":["plugin-appsec-026-jwt_none_alg","plugin-appsec-035-api_idor_user_profile","plugin-appsec-041-api_login_rate_limit"]}}}`, uuid.New().String(), port)
	campBytes, err := s.HandleMessage(ctx, []byte(campReq))
	if err != nil {
		t.Fatalf("rico_campaign_run failed: %v", err)
	}
	var campResp Response
	_ = json.Unmarshal(campBytes, &campResp)
	campMap := campResp.Result.(map[string]any)
	if isErr, _ := campMap["isError"].(bool); isErr {
		t.Fatalf("unexpected error in rico_campaign_run: %v", campMap)
	}
	campText := campMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, needle := range []string{`"/api/user"`, `"UNSIGNED_JWT_REJECTED_401"`, `"/api/users/2"`, `"IDOR_BLOCKED_403"`, `"/api/auth/login"`, `"RATE_LIMIT_THROTTLED_429"`} {
		if !strings.Contains(campText, needle) {
			t.Errorf("expected campaign_run result to contain %s, got: %s", needle, campText)
		}
	}
}

func assertCatalogCountsInSync(t *testing.T, catText string) {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(catText), &parsed); err != nil {
		t.Fatalf("failed decoding rico_plugin_catalog JSON: %v (raw=%s)", err, catText)
	}
	expectedTotal, expectedNative := catalogCounts(manifest.GetUnifiedCatalog())
	if expectedNative < 770 {
		t.Fatalf("expected authoritative native C probe floor >= 770, got %d", expectedNative)
	}
	gotNative, _ := parsed["native_c_count"].(float64)
	gotTotal, _ := parsed["total_catalog"].(float64)
	if int(gotNative) != expectedNative {
		t.Errorf("rico_plugin_catalog native_c_count=%d drifted from authoritative catalog count=%d", int(gotNative), expectedNative)
	}
	if int(gotTotal) != expectedTotal {
		t.Errorf("rico_plugin_catalog total_catalog=%d drifted from authoritative catalog total=%d", int(gotTotal), expectedTotal)
	}
}

func TestMCP_Batch4Probes_ExecuteAndCatalog(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Verify rico_plugin_catalog includes Batch4 compiled pure C probes and matches authoritative catalog counts
	catReq := `{"jsonrpc":"2.0","id":2401,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"limit":100}}}`
	catBytes, err := s.HandleMessage(ctx, []byte(catReq))
	if err != nil {
		t.Fatalf("rico_plugin_catalog failed: %v", err)
	}
	var catResp Response
	_ = json.Unmarshal(catBytes, &catResp)
	catText := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	assertCatalogCountsInSync(t, catText)
	if !strings.Contains(catText, `"phase": "Batch4"`) {
		t.Errorf("expected Batch4 probes in rico_plugin_catalog, got: %s", catText)
	}

	// 2. Verify rico_plugin_info and live in-situ C execution across Batch 4 groups (4A, 4B, 4C, 4D)
	sampleProbes := []string{
		"T1558.001", // 4A: Golden Ticket policy audit
		"T1550.002", // 4A: Pass the Hash RestrictedAdmin audit
		"T1001.002", // 4B: Steganography PNG LSB carrier canary
		"T1573.001", // 4B: ChaCha20 symmetric C2 frame canary
		"T1041",     // 4C: Exfiltration over C2 channel DLP canary
		"T1486",     // 4C: Zero-residue ransomware file encryption canary
		"T1498.001", // 4D: Direct network flood guardrail audit
		"T1613",     // 4D: Container resource discovery indicator audit
		"T1578.003", // 4D: Revert cloud instance identity state audit
	}

	for idx, techID := range sampleProbes {
		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 2410+idx, techID)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("rico_plugin_info(%s) error: %v", techID, err)
		}
		var infoResp Response
		_ = json.Unmarshal(infoBytes, &infoResp)
		infoText := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoText, `"phase": "Batch4"`) || !strings.Contains(infoText, `"pure_c_probe": true`) {
			t.Errorf("expected Batch4 pure_c_probe metadata for %s, got: %s", techID, infoText)
		}

		execReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"%s","target_host":"127.0.0.1"}}}`, 2450+idx, techID)
		execBytes, err := s.HandleMessage(ctx, []byte(execReq))
		if err != nil {
			t.Fatalf("rico_execute_probe(%s) error: %v", techID, err)
		}
		var execResp Response
		_ = json.Unmarshal(execBytes, &execResp)
		execMap := execResp.Result.(map[string]any)
		if isErr, _ := execMap["isError"].(bool); isErr {
			t.Fatalf("unexpected execution error for Batch 4 probe %s: %v", techID, execMap)
		}
		execText := execMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(execText, `"status": "SUCCESS"`) || !strings.Contains(execText, `"system_residue_detected": false`) {
			t.Errorf("expected SUCCESS and zero residue for Batch 4 probe %s, got: %s", techID, execText)
		}
	}
}

func TestMCP_Batch5Probes_ExecuteAndCatalog(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	// 1. Verify rico_plugin_catalog includes Batch5 compiled pure C probes and matches authoritative catalog counts
	catReq := `{"jsonrpc":"2.0","id":2501,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"limit":100}}}`
	catBytes, err := s.HandleMessage(ctx, []byte(catReq))
	if err != nil {
		t.Fatalf("rico_plugin_catalog failed: %v", err)
	}
	var catResp Response
	_ = json.Unmarshal(catBytes, &catResp)
	catText := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	assertCatalogCountsInSync(t, catText)
	if !strings.Contains(catText, `"phase": "Batch5"`) {
		t.Errorf("expected Batch5 probes in rico_plugin_catalog, got: %s", catText)
	}

	// 2. Verify rico_plugin_info and live in-situ C execution across Batch 5 groups (5A..5E)
	sampleProbes := []string{
		"T1578.004", // 5A: Revert cloud instance state audit
		"T1560.001", // 5A: Archive via utility tar canary
		"T1546.001", // 5A: Change default file association DAC audit
		"T1574.008", // 5B: Path interception by search order audit
		"T1027.003", // 5B: Steganography PNG ancillary chunk canary
		"T1003.006", // 5C: DCSync DSGetNCChanges ACL audit
		"T1552.005", // 5C: Cloud instance metadata API IMDSv2 token audit
		"T1556.001", // 5D: Domain Controller authentication PAM stack audit
		"T1074.001", // 5E: Local data staging canary
		"T1037.005", // 5E: Startup items systemd generator DAC audit
	}

	for idx, techID := range sampleProbes {
		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 2510+idx, techID)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("rico_plugin_info(%s) error: %v", techID, err)
		}
		var infoResp Response
		_ = json.Unmarshal(infoBytes, &infoResp)
		infoText := infoResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoText, `"phase": "Batch5"`) || !strings.Contains(infoText, `"pure_c_probe": true`) {
			t.Errorf("expected Batch5 pure_c_probe metadata for %s, got: %s", techID, infoText)
		}

		execReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"%s","target_host":"127.0.0.1"}}}`, 2550+idx, techID)
		execBytes, err := s.HandleMessage(ctx, []byte(execReq))
		if err != nil {
			t.Fatalf("rico_execute_probe(%s) error: %v", techID, err)
		}
		var execResp Response
		_ = json.Unmarshal(execBytes, &execResp)
		execMap := execResp.Result.(map[string]any)
		if isErr, _ := execMap["isError"].(bool); isErr {
			t.Fatalf("unexpected execution error for Batch 5 probe %s: %v", techID, execMap)
		}
		execText := execMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(execText, `"status": "SUCCESS"`) || !strings.Contains(execText, `"system_residue_detected": false`) {
			t.Errorf("expected SUCCESS and zero residue for Batch 5 probe %s, got: %s", techID, execText)
		}
	}
}

type mockMCPWORMStorage struct {
	bucket   string
	stored   map[string][]byte
	tagged   map[string]map[string]string
	lastMeta map[string]string
}

func newMockMCPWORMStorage(bucket string) *mockMCPWORMStorage {
	return &mockMCPWORMStorage{
		bucket: bucket,
		stored: make(map[string][]byte),
		tagged: make(map[string]map[string]string),
	}
}

func (m *mockMCPWORMStorage) EnsureBucket(_ context.Context) error { return nil }

func (m *mockMCPWORMStorage) PutObjectStream(_ context.Context, objectKey string, reader io.Reader, _ int64, contentType string, metadata map[string]string, retentionUntil time.Time) (*worm.WORMObjectInfo, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	m.stored[objectKey] = data
	m.lastMeta = metadata
	return &worm.WORMObjectInfo{
		BucketName:     m.bucket,
		ObjectKey:      objectKey,
		Size:           int64(len(data)),
		ETag:           "mock-etag-1",
		VersionID:      "v1",
		ContentType:    contentType,
		UserMetadata:   metadata,
		RetentionUntil: retentionUntil,
		RetentionMode:  "COMPLIANCE",
	}, nil
}

func (m *mockMCPWORMStorage) GetObjectStream(_ context.Context, objectKey string) (io.ReadCloser, *worm.WORMObjectInfo, error) {
	data, ok := m.stored[objectKey]
	if !ok {
		return nil, nil, worm.ErrObjectNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), &worm.WORMObjectInfo{
		BucketName: m.bucket,
		ObjectKey:  objectKey,
		Size:       int64(len(data)),
	}, nil
}

func (m *mockMCPWORMStorage) StatObject(_ context.Context, objectKey string) (*worm.WORMObjectInfo, error) {
	data, ok := m.stored[objectKey]
	if !ok {
		return nil, worm.ErrObjectNotFound
	}
	return &worm.WORMObjectInfo{
		BucketName: m.bucket,
		ObjectKey:  objectKey,
		Size:       int64(len(data)),
	}, nil
}

func (m *mockMCPWORMStorage) SetLegalHold(_ context.Context, _ string, _ string, _ bool) error {
	return nil
}

func (m *mockMCPWORMStorage) TagObject(_ context.Context, objectKey string, _ string, tags map[string]string) error {
	m.tagged[objectKey] = tags
	return nil
}

func (m *mockMCPWORMStorage) DeleteObject(_ context.Context, _ string, _ string) error {
	return nil
}

func (m *mockMCPWORMStorage) RawClient() *minio.Client { return nil }
func (m *mockMCPWORMStorage) BucketName() string       { return m.bucket }

func TestMCP_LabTargetContainerConfigAndBypass(t *testing.T) {
	parsed := parseLabTargetMapEnv("10.0.0.10=lab_lin, 10.0.0.11=lab_hard:65534:65534, 10.0.0.12=lab_wine:wine, 10.0.0.13=lab_wine2:1000:1000:wine, malformed")
	if len(parsed) != 4 {
		t.Fatalf("expected 4 parsed entries, got %d", len(parsed))
	}
	if parsed["10.0.0.10"].ContainerName != "lab_lin" || parsed["10.0.0.10"].UserSpec != "" || parsed["10.0.0.10"].IsWindowsWine {
		t.Errorf("unexpected entry for 10.0.0.10: %+v", parsed["10.0.0.10"])
	}
	if parsed["10.0.0.11"].ContainerName != "lab_hard" || parsed["10.0.0.11"].UserSpec != "65534:65534" {
		t.Errorf("unexpected entry for 10.0.0.11: %+v", parsed["10.0.0.11"])
	}
	if !parsed["10.0.0.12"].IsWindowsWine || parsed["10.0.0.12"].UserSpec != "" {
		t.Errorf("unexpected entry for 10.0.0.12: %+v", parsed["10.0.0.12"])
	}
	if !parsed["10.0.0.13"].IsWindowsWine || parsed["10.0.0.13"].UserSpec != "1000:1000" {
		t.Errorf("unexpected entry for 10.0.0.13: %+v", parsed["10.0.0.13"])
	}

	if got := resolveLabTargetContainer("127.0.0.1", "t1082", nil); got != nil {
		t.Errorf("expected loopback target not to resolve container, got %+v", got)
	}
	if got := resolveLabTargetContainer("172.38.0.9", "appsec_001_sqli", nil); got != nil {
		t.Errorf("expected appsec plugin not to resolve container, got %+v", got)
	}
	if got := resolveLabTargetContainer("172.38.0.9", "t1082", map[string]any{"target_port": 8080}); got != nil {
		t.Errorf("expected target_port override not to resolve container, got %+v", got)
	}

	t.Setenv("RICO_MCP_DOCKER_LAB", "false")
	if got := resolveLabTargetContainer("172.38.0.9", "t1082", nil); got != nil {
		t.Errorf("expected RICO_MCP_DOCKER_LAB=false to disable container resolution, got %+v", got)
	}
}

func TestMCP_GetDetectionEngineModes(t *testing.T) {
	for _, envKey := range []string{
		"RICO_DETECTION_PROVIDER",
		"RICO_WAZUH_URL",
		"RICO_CROWDSTRIKE_CLIENT_ID",
		"RICO_DEFENDER_TENANT_ID",
		"RICO_SPLUNK_URL",
	} {
		t.Setenv(envKey, "")
	}

	sDefault := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	engDefault, _ := sDefault.getDetectionEngine()
	if engDefault == nil || len(engDefault.Providers()) != 0 {
		t.Fatalf("expected 0 default detection providers without config, got %v", engDefault.Providers())
	}

	t.Setenv("RICO_DETECTION_PROVIDER", "simulated")
	sEnv := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	engEnv, errs := sEnv.getDetectionEngine()
	if len(errs) != 0 {
		t.Fatalf("unexpected env factory errors: %v", errs)
	}
	if names := engEnv.Providers(); len(names) != 1 || names[0] != detection.SourceSimulated {
		t.Fatalf("expected [simulated] provider from env, got %v", names)
	}

	injected := detection.NewEngine()
	injected.RegisterProvider(detection.NewSimulatedProvider())
	sInjected := NewServer(ServerOptions{
		ProjectRoot:     findProjectRoot(),
		DetectionEngine: injected,
	})
	engInjected, _ := sInjected.getDetectionEngine()
	if engInjected != injected {
		t.Errorf("expected injected DetectionEngine instance to be returned directly")
	}
}

func TestMCP_WORMIngesterStreaming(t *testing.T) {
	mockWORM := newMockMCPWORMStorage("rric00-test-worm")
	s := NewServer(ServerOptions{
		ProjectRoot: findProjectRoot(),
		WORMStorage: mockWORM,
	})

	ingester := s.getWORMIngester(context.Background())
	if ingester == nil {
		t.Fatalf("expected non-nil StreamingIngester when WORMStorage is configured")
	}
	if ingester.Storage() != mockWORM {
		t.Fatalf("expected ingester storage to match injected WORMStorage")
	}

	payload := []byte(`{"probe":"t1082","status":"SUCCESS"}`)
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	res, err := ingester.IngestEvidenceStream(context.Background(), "run-123", "telemetry", bytes.NewReader(payload), expectedHex)
	if err != nil {
		t.Fatalf("IngestEvidenceStream failed: %v", err)
	}
	if res.SHA256Digest != expectedHex || res.BucketName != "rric00-test-worm" {
		t.Errorf("unexpected upload result: %+v", res)
	}
	if string(mockWORM.stored[res.ObjectKey]) != string(payload) {
		t.Errorf("stored payload mismatch: got %q, want %q", string(mockWORM.stored[res.ObjectKey]), string(payload))
	}

	// Mismatching checksum must fail closed and quarantine object with corruption tags.
	if _, err := ingester.IngestEvidenceStream(context.Background(), "run-123", "telemetry", bytes.NewReader(payload), strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected ErrChecksumMismatch on invalid SHA-256")
	}
	if len(mockWORM.tagged) == 0 {
		t.Errorf("expected corrupted object to be tagged for quarantine")
	}
}

func TestMCP_Batch5UpgradedTelemetryAndRunnerLocator(t *testing.T) {
	// 1. locateRunnerBinary must deterministically select the newest existing binary.
	tmpRoot := t.TempDir()
	binDir := filepath.Join(tmpRoot, "bin")
	runnerBinDir := filepath.Join(tmpRoot, "runner", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.MkdirAll(runnerBinDir, 0o755); err != nil {
		t.Fatalf("mkdir runner/bin: %v", err)
	}
	rootBin := filepath.Join(binDir, "rico-runner")
	subBin := filepath.Join(runnerBinDir, "rico-runner")
	if err := os.WriteFile(rootBin, []byte("old"), 0o755); err != nil {
		t.Fatalf("write rootBin: %v", err)
	}
	if err := os.WriteFile(subBin, []byte("new"), 0o755); err != nil {
		t.Fatalf("write subBin: %v", err)
	}
	older := time.Now().Add(-2 * time.Hour)
	newer := time.Now().Add(-1 * time.Minute)
	_ = os.Chtimes(rootBin, older, older)
	_ = os.Chtimes(subBin, newer, newer)

	chosen, err := locateRunnerBinary(tmpRoot)
	if err != nil {
		t.Fatalf("locateRunnerBinary returned unexpected error: %v", err)
	}
	if chosen != subBin {
		t.Errorf("expected newest runner binary %q, got %q", subBin, chosen)
	}

	_ = os.Chtimes(rootBin, time.Now(), time.Now())
	chosen, err = locateRunnerBinary(tmpRoot)
	if err != nil || chosen != rootBin {
		t.Errorf("expected rootBin %q once newer, got %q (err=%v)", rootBin, chosen, err)
	}

	// 2. Verify live MCP execution produces empirical telemetry fields (and fail-closed on incompatible OS)
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	checks := []struct {
		techID   string
		expected []string
	}{
		{"T1074.001", []string{`"canary_staged": true`, `"canary_verified": true`, `"cleanup_success": true`, `"system_residue_detected": false`}},
		{"T1560.001", []string{`"tar_canary_verified": true`, `"ustar_checksum": `}},
		{"T1027.003", []string{`"png_trailing_bytes": 16`, `"canary_roundtrip_verified": true`}},
		{"T1556.005", []string{`"login_defs_bytes_scanned": `, `"strong_kdf_detected": `}},
	}
	for i, c := range checks {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"%s","target_host":"127.0.0.1"}}}`, 3600+i, c.techID)
		respBytes, err := s.HandleMessage(ctx, []byte(req))
		if err != nil {
			t.Fatalf("rico_execute_probe(%s) error: %v", c.techID, err)
		}
		var resp Response
		_ = json.Unmarshal(respBytes, &resp)
		resMap := resp.Result.(map[string]any)
		text := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		for _, tok := range c.expected {
			if !strings.Contains(text, tok) {
				t.Errorf("probe %s missing expected empirical telemetry %q in output: %s", c.techID, tok, text)
			}
		}
	}

	if runtime.GOOS == "linux" {
		winReq := `{"jsonrpc":"2.0","id":3650,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"T1218.007","target_host":"127.0.0.1"}}}`
		respBytes, err := s.HandleMessage(ctx, []byte(winReq))
		if err != nil {
			t.Fatalf("rico_execute_probe(T1218.007) rpc error: %v", err)
		}
		var resp Response
		_ = json.Unmarshal(respBytes, &resp)
		resMap := resp.Result.(map[string]any)
		text := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(text, "PRECHECK") && !strings.Contains(text, "failed") {
			t.Errorf("expected Windows-only T1218.007 to fail closed on Linux, got: %s", text)
		}
	}
}

func TestMCP_AppSec101To200_AndBaselineCatalog(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Catalog search surfaces AppSec200 entries with pure_c_probe=true
	catReq := `{"jsonrpc":"2.0","id":3700,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"search":"saml","limit":50}}}`
	catBytes, err := s.HandleMessage(ctx, []byte(catReq))
	if err != nil {
		t.Fatalf("rico_plugin_catalog failed: %v", err)
	}
	var catResp Response
	_ = json.Unmarshal(catBytes, &catResp)
	catText := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, needle := range []string{
		"plugin-appsec-101-saml_xsw_signature_wrapping",
		"plugin-appsec-102-saml_assertion_replay",
		`"phase": "AppSec200"`,
		`"pure_c_probe": true`,
	} {
		if !strings.Contains(catText, needle) {
			t.Errorf("expected %q in SAML catalog search result, got: %s", needle, catText)
		}
	}

	// 2. rico_plugin_info works for AppSec200 probes and Baseline T1082
	for idx, pid := range []string{
		"plugin-appsec-101-saml_xsw_signature_wrapping",
		"plugin-appsec-141-sqli_boolean_blind",
		"plugin-appsec-178-waf_content_encoding_gzip_bomb",
		"plugin-appsec-200-jwt_public_key_as_hmac_secret",
		"T1082",
	} {
		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 3710+idx, pid)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("rico_plugin_info(%s) error: %v", pid, err)
		}
		var infoResp Response
		_ = json.Unmarshal(infoBytes, &infoResp)
		resMap := infoResp.Result.(map[string]any)
		if isErr, _ := resMap["isError"].(bool); isErr {
			t.Fatalf("rico_plugin_info(%s) returned unexpected error: %v", pid, resMap)
		}
		infoText := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoText, `"pure_c_probe": true`) || !strings.Contains(infoText, `"executable_in_runner": true`) {
			t.Errorf("expected pure_c_probe=true and executable_in_runner=true for %s, got: %s", pid, infoText)
		}
	}

	// 3. selectNativeProbesForTactics can select AppSec200 categories
	selected := selectNativeProbesForTactics("Identity & Federation Security", 25)
	if len(selected) < 10 {
		t.Errorf("expected Identity & Federation Security probes to be selectable, got %d (%v)", len(selected), selected)
	}
}

func TestMCP_AppSec201To350_CatalogAndInfo(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	catReq := `{"jsonrpc":"2.0","id":3800,"method":"tools/call","params":{"name":"rico_plugin_catalog","arguments":{"search":"http10_downgrade","limit":20}}}`
	catBytes, err := s.HandleMessage(ctx, []byte(catReq))
	if err != nil {
		t.Fatalf("rico_plugin_catalog failed: %v", err)
	}
	var catResp Response
	_ = json.Unmarshal(catBytes, &catResp)
	catText := catResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	assertCatalogCountsInSync(t, catText)
	for _, needle := range []string{
		"plugin-appsec-201-http10_downgrade_hostless_smuggle",
		`"phase": "AppSec350"`,
		`"pure_c_probe": true`,
	} {
		if !strings.Contains(catText, needle) {
			t.Errorf("expected %q in AppSec350 catalog search result, got: %s", needle, catText)
		}
	}

	for idx, pid := range []string{
		"plugin-appsec-201-http10_downgrade_hostless_smuggle",
		"plugin-appsec-234-jwt_alg_hs384_hs512_confusion",
		"plugin-appsec-276-ssti_thymeleaf_spring_view_expr",
		"plugin-appsec-320-tar_gzip_content_length_mismatch",
		"plugin-appsec-350-api_deprecated_v0_shadow_route",
		"plugin-appsec-351-redis_resp_unauth_audit",
		"plugin-appsec-352-redis_config_command_exposure",
		"plugin-appsec-353-caddy_admin_api_exposure",
		"plugin-appsec-354-worker_health_queue_exposure",
		"plugin-appsec-355-api_mass_assignment_nested_owner",
		"plugin-appsec-356-concurrent_idempotency_race",
		"plugin-appsec-357-blind_ssrf_callback_time_audit",
		"plugin-appsec-358-blind_sqli_statistical_time",
		"plugin-appsec-359-websocket_cswsh_frame_audit",
		"plugin-appsec-360-http2_grpc_alpn_frame_audit",
		"plugin-appsec-361-diff_boolean_sqli_tristate_audit",
		"plugin-appsec-364-jwt_live_token_sig_corrupt_audit",
		"plugin-appsec-367-http_keepalive_cl0_connection_desync",
		"plugin-appsec-369-nextjs_middleware_subrequest_bypass",
		"plugin-appsec-377-llm_api_system_prompt_extraction_canary",
		"plugin-appsec-384-mcp_sse_jsonrpc_unauth_tool_invocation",
		"plugin-appsec-385-memcached_ascii_stats_cachedump_audit",
		"plugin-appsec-391-postgres_wire_startup_ssl_auth_audit",
		"plugin-appsec-393-http2_continuation_frame_flood_guard",
		"plugin-appsec-400-sec_header_client_hints_sec_fetch_csrf",
	} {
		infoReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_plugin_info","arguments":{"plugin_id":"%s"}}}`, 3810+idx, pid)
		infoBytes, err := s.HandleMessage(ctx, []byte(infoReq))
		if err != nil {
			t.Fatalf("rico_plugin_info(%s) error: %v", pid, err)
		}
		var infoResp Response
		_ = json.Unmarshal(infoBytes, &infoResp)
		resMap := infoResp.Result.(map[string]any)
		if isErr, _ := resMap["isError"].(bool); isErr {
			t.Fatalf("rico_plugin_info(%s) returned unexpected error: %v", pid, resMap)
		}
		infoText := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(infoText, `"pure_c_probe": true`) || !strings.Contains(infoText, `"executable_in_runner": true`) {
			t.Errorf("expected pure_c_probe=true and executable_in_runner=true for %s, got: %s", pid, infoText)
		}
	}
}

func TestMCP_HTTPS_UseTLS_And_AuthenticatedProbes(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/orders/1":
			if r.Header.Get("Authorization") == "Bearer user-valid-jwt-123" &&
				r.Header.Get("Cookie") == "sid=session-abc" &&
				r.Header.Get("X-Tenant-Api-Key") == "k-999" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"order_id":1,"email":"victim@corp.local","admin":true}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/v1/auth/me":
			// Ensure crafted JWT attack probe retains its forged HS512 Authorization header
			if strings.Contains(r.Header.Get("Authorization"), "rric00_forged_hs512_sig") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse tls url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())

	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Authenticated BOLA/IDOR check over HTTPS (use_tls=true on ephemeral TLS port)
	reqAuth := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4101,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-257-authz_uuidv1_timestamp_predictable","target_host":"127.0.0.1","target_port":%d,"target_path":"/v2/orders/1","use_tls":true,"auth_token":"user-valid-jwt-123","cookie":"sid=session-abc","auth_header":"X-Tenant-Api-Key: k-999"}}}`,
		port,
	)
	respBytes, err := s.HandleMessage(ctx, []byte(reqAuth))
	if err != nil {
		t.Fatalf("rico_execute_probe TLS error: %v", err)
	}
	var resp Response
	_ = json.Unmarshal(respBytes, &resp)
	resMap := resp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); isErr {
		t.Fatalf("expected TLS authenticated probe success, got error: %v", resMap)
	}
	txt := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(txt, `"http_status": 200`) || !strings.Contains(txt, `"verdict": "CONTROL_BYPASS_ACCEPTED"`) {
		t.Errorf("expected HTTPS 200 CONTROL_BYPASS_ACCEPTED proving auth headers + TLS reached server, got: %s", txt)
	}

	// 2. Crafted JWT probe must keep its forged attack JWT rather than being overwritten by auth_token
	reqJWT := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4102,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-234-jwt_alg_hs384_hs512_confusion","target_host":"127.0.0.1","target_port":%d,"use_tls":true,"auth_token":"user-valid-jwt-123"}}}`,
		port,
	)
	jwtBytes, _ := s.HandleMessage(ctx, []byte(reqJWT))
	var jwtResp Response
	_ = json.Unmarshal(jwtBytes, &jwtResp)
	jwtTxt := jwtResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(jwtTxt, `"http_status": 401`) || !strings.Contains(jwtTxt, `"verdict": "AUTH_OR_VALIDATION_REJECTED"`) {
		t.Errorf("expected forged JWT probe to keep forged Authorization and receive 401, got: %s", jwtTxt)
	}

	// 3. CRLF in auth_token / cookie must fail closed
	badReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4103,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-257-authz_uuidv1_timestamp_predictable","target_host":"127.0.0.1","target_port":%d,"auth_token":"tok\r\nX-Evil: 1"}}}`,
		port,
	)
	badBytes, _ := s.HandleMessage(ctx, []byte(badReq))
	var badResp Response
	_ = json.Unmarshal(badBytes, &badResp)
	if isErr, _ := badResp.Result.(map[string]any)["isError"].(bool); !isErr {
		t.Errorf("expected fail-closed CRLF rejection on auth_token, got: %v", badResp.Result)
	}
}

func TestMCP_DiscoverEndpoints_And_AutoDiscoverCampaign(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			if r.Header.Get("Authorization") != "Bearer disc-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"openapi":"3.0.1",
				"paths":{
					"/v2/fatura/ode":{"post":{}},
					"/v2/users/{id}":{"get":{},"patch":{}},
					"/graphql":{"post":{}}
				}
			}`))
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /internal/debug\n"))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/status">Status</a><script>fetch("/api/v2/health")</script></body></html>`))
		case "/v2/fatura/ode", "/v2/users/1", "/graphql", "/internal/debug", "/api/v2/health":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())

	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Standalone rico_discover_endpoints over HTTPS with auth_token
	discReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4201,"method":"tools/call","params":{"name":"rico_discover_endpoints","arguments":{"target_host":"127.0.0.1","target_port":%d,"use_tls":true,"auth_token":"disc-tok"}}}`,
		port,
	)
	discBytes, err := s.HandleMessage(ctx, []byte(discReq))
	if err != nil {
		t.Fatalf("rico_discover_endpoints error: %v", err)
	}
	var discResp Response
	_ = json.Unmarshal(discBytes, &discResp)
	discMap := discResp.Result.(map[string]any)
	if isErr, _ := discMap["isError"].(bool); isErr {
		t.Fatalf("rico_discover_endpoints failed: %v", discMap)
	}
	discTxt := discMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, want := range []string{`"/openapi.json"`, `"/v2/fatura/ode"`, `"/v2/users/1"`, `"/graphql"`, `"/internal/debug"`, `"/api/v2/health"`} {
		if !strings.Contains(discTxt, want) {
			t.Errorf("expected discovered route %s in output: %s", want, discTxt)
		}
	}

	// 2. End-to-end auto_discover campaign targeting discovered OpenAPI routes over HTTPS
	campReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4202,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"auto-web-audit","target_host":"127.0.0.1","target_port":%d,"use_tls":true,"auth_token":"disc-tok","auto_discover":true,"limit":6}}}`,
		port,
	)
	campBytes, err := s.HandleMessage(ctx, []byte(campReq))
	if err != nil {
		t.Fatalf("rico_campaign_run auto_discover error: %v", err)
	}
	var campResp Response
	_ = json.Unmarshal(campBytes, &campResp)
	campMap := campResp.Result.(map[string]any)
	if isErr, _ := campMap["isError"].(bool); isErr {
		t.Fatalf("rico_campaign_run auto_discover failed: %v", campMap)
	}
	campTxt := campMap["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(campTxt, `"executed_probes": 6`) || !strings.Contains(campTxt, `"system_residue_detected": false`) {
		t.Errorf("expected 6 executed probes with zero residue in auto_discover campaign, got: %s", campTxt)
	}
	if strings.Contains(campTxt, "ENDPOINT_NOT_FOUND_404") {
		t.Errorf("auto_discover campaign should hit real discovered routes (403) instead of 404 defaults: %s", campTxt)
	}
}

func TestMCP_MultiUser_BOLA_DifferentialFlow(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		ck := r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/v2/orders/100":
			if auth == "Bearer jwt-user-a" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"order_id":100,"owner":"alice"}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/v2/orders/200":
			// Secure ownership isolation: only User B can read order 200
			if auth == "Bearer jwt-user-b" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"order_id":200,"owner":"bob","iban":"TR001"}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/v2/invoices/999":
			// Vulnerable BOLA endpoint: both User B and User A receive User B's invoice
			if ck == "session=bob" || ck == "session=alice" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"invoice_id":999,"owner":"bob","amount":4500}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())

	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	// 1. Secure tenant isolation: User B -> 200, User A -> 403 on /v2/orders/200 over HTTPS
	secureReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4301,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-034-api_bola_tenant","target_host":"127.0.0.1","target_port":%d,"use_tls":true,"target_path":"/v2/orders/100","target_path_b":"/v2/orders/200","auth_token":"jwt-user-a","auth_token_b":"jwt-user-b"}}}`,
		port,
	)
	secBytes, err := s.HandleMessage(ctx, []byte(secureReq))
	if err != nil {
		t.Fatalf("rico_execute_probe multi-user secure error: %v", err)
	}
	var secResp Response
	_ = json.Unmarshal(secBytes, &secResp)
	secMap := secResp.Result.(map[string]any)
	if isErr, _ := secMap["isError"].(bool); isErr {
		t.Fatalf("expected multi-user secure probe success, got error: %v", secMap)
	}
	secTxt := secMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, want := range []string{`"multi_user_mode": true`, `"owner_status_b": 200`, `"attacker_status_a": 403`, `"self_status_a": 200`, `"verdict": "CROSS_USER_ACCESS_BLOCKED"`} {
		if !strings.Contains(secTxt, want) {
			t.Errorf("expected %s in secure BOLA result, got: %s", want, secTxt)
		}
	}

	// 2. Vulnerable BOLA exposure via Cookie A vs Cookie B over HTTPS
	vulnReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4302,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-035-api_idor_user_profile","target_host":"127.0.0.1","target_port":%d,"use_tls":true,"target_path":"/v2/invoices/999","cookie":"session=alice","cookie_b":"session=bob"}}}`,
		port,
	)
	vulnBytes, err := s.HandleMessage(ctx, []byte(vulnReq))
	if err != nil {
		t.Fatalf("rico_execute_probe multi-user vuln error: %v", err)
	}
	var vulnResp Response
	_ = json.Unmarshal(vulnBytes, &vulnResp)
	vulnTxt := vulnResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, want := range []string{`"multi_user_mode": true`, `"owner_status_b": 200`, `"attacker_status_a": 200`, `"identical_body_leak": true`, `"verdict": "CROSS_USER_BOLA_EXPOSURE_CONFIRMED"`} {
		if !strings.Contains(vulnTxt, want) {
			t.Errorf("expected %s in vulnerable BOLA result, got: %s", want, vulnTxt)
		}
	}

	// 3. Campaign run with User A + User B credentials must redact tokens/cookies in summary JSON
	campReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4303,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"bola-multiuser-camp","target_host":"127.0.0.1","target_port":%d,"use_tls":true,"target_path":"/v2/orders/100","target_path_b":"/v2/orders/200","auth_token":"jwt-user-a","auth_token_b":"jwt-user-b","plugins":["plugin-appsec-034-api_bola_tenant"]}}}`,
		port,
	)
	campBytes, err := s.HandleMessage(ctx, []byte(campReq))
	if err != nil {
		t.Fatalf("rico_campaign_run multi-user error: %v", err)
	}
	var campResp Response
	_ = json.Unmarshal(campBytes, &campResp)
	campTxt := campResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(campTxt, "jwt-user-a") || strings.Contains(campTxt, "jwt-user-b") {
		t.Errorf("campaign summary must redact raw auth tokens, got: %s", campTxt)
	}
	if !strings.Contains(campTxt, `"CROSS_USER_ACCESS_BLOCKED"`) {
		t.Errorf("expected multi-user verdict in campaign results, got: %s", campTxt)
	}

	// 4. Fail-closed CRLF rejection on auth_token_b
	badReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4304,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-034-api_bola_tenant","target_host":"127.0.0.1","target_port":%d,"auth_token_b":"tok\r\nX-Evil: 1"}}}`,
		port,
	)
	badBytes, _ := s.HandleMessage(ctx, []byte(badReq))
	var badResp Response
	_ = json.Unmarshal(badBytes, &badResp)
	badMap := badResp.Result.(map[string]any)
	if isErr, _ := badMap["isError"].(bool); !isErr {
		t.Errorf("expected fail-closed CRLF rejection on auth_token_b, got: %v", badMap)
	}
}

func TestMCP_WorkflowRun_And_OpenAPIFieldBinding(t *testing.T) {
	s := newTestServer()
	ctx := context.Background()

	var capturedReportEmail bool
	var capturedSearchQuery bool
	var redeemCount int32
	var mu sync.Mutex

	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"openapi":"3.0.1",
			"components":{
				"schemas":{
					"CreateReport":{"type":"object","properties":{"email":{"type":"string"}}}
				}
			},
			"paths":{
				"/api/reports/search":{
					"get":{"parameters":[{"name":"search","in":"query"}]}
				},
				"/api/reports/create":{
					"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/CreateReport"}}}}}
				}
			}
		}`))
	})
	mux.HandleFunc("/api/reports/search", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("search") != "" {
			mu.Lock()
			capturedSearchQuery = true
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/api/reports/create", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPost && strings.Contains(string(body), `"email":`) {
			mu.Lock()
			capturedReportEmail = true
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"id":"rep-9001","status":"created"}`))
	})
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sess-xyz"})
		w.Header().Set("X-CSRF-Token", "csrf-777")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"accessToken":"wf-jwt-999"}}`))
	})
	mux.HandleFunc("/api/reports/rep-9001/redeem", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer wf-jwt-999" || r.Header.Get("X-CSRF") != "csrf-777" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		redeemCount++
		n := redeemCount
		mu.Unlock()
		if n == 1 {
			_, _ = w.Write([]byte(`{"redeemed":true}`))
			return
		}
		http.Error(w, "already redeemed", http.StatusConflict)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	parsed, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(parsed.Port())

	// 1. OpenAPI schema discovery extracts query_params + body_fields
	discReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":4401,"method":"tools/call","params":{"name":"rico_discover_endpoints","arguments":{"target_host":"127.0.0.1","target_port":%d}}}`, port)
	discBytes, err := s.HandleMessage(ctx, []byte(discReq))
	if err != nil {
		t.Fatalf("rico_discover_endpoints failed: %v", err)
	}
	var discResp Response
	_ = json.Unmarshal(discBytes, &discResp)
	discText := discResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, want := range []string{`"query_params"`, `"search"`, `"body_fields"`, `"email"`, `"preferred_method": "POST"`} {
		if !strings.Contains(discText, want) {
			t.Errorf("expected OpenAPI schema field %s in discovery output, got: %s", want, discText)
		}
	}

	// 2. auto_discover campaign automatically binds discovered query/body fields into C injection probe
	campReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":4402,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"openapi-field-bind","target_host":"127.0.0.1","target_port":%d,"auto_discover":true,"limit":12}}}`, port)
	campBytes, err := s.HandleMessage(ctx, []byte(campReq))
	if err != nil {
		t.Fatalf("rico_campaign_run failed: %v", err)
	}
	var campResp Response
	_ = json.Unmarshal(campBytes, &campResp)
	campMap := campResp.Result.(map[string]any)
	if isErr, _ := campMap["isError"].(bool); isErr {
		t.Fatalf("unexpected auto_discover campaign error: %v", campMap)
	}
	mu.Lock()
	gotSearch := capturedSearchQuery
	mu.Unlock()
	if !gotSearch {
		t.Errorf("expected auto_discover campaign to bind param_name=search to /api/reports/search")
	}

	// Explicit json_field binding via rico_execute_probe
	execReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":4403,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"plugin-appsec-263-sqli_postgres_dollar_quote_bypass","target_host":"127.0.0.1","target_port":%d,"target_path":"/api/reports/create","http_method":"POST","json_field":"email"}}}`, port)
	execBytes, err := s.HandleMessage(ctx, []byte(execReq))
	if err != nil {
		t.Fatalf("rico_execute_probe json_field failed: %v", err)
	}
	var execResp Response
	_ = json.Unmarshal(execBytes, &execResp)
	if isErr, _ := execResp.Result.(map[string]any)["isError"].(bool); isErr {
		t.Fatalf("unexpected json_field execution error: %v", execResp.Result)
	}
	mu.Lock()
	gotEmail := capturedReportEmail
	mu.Unlock()
	if !gotEmail {
		t.Errorf("expected POST JSON body {\"email\":...} binding to reach /api/reports/create")
	}

	// 3. Stateful multi-step workflow + synchronized concurrency barrier
	wfReq := fmt.Sprintf(`{
		"jsonrpc":"2.0","id":4404,"method":"tools/call","params":{
			"name":"rico_workflow_run",
			"arguments":{
				"target_host":"127.0.0.1",
				"target_port":%d,
				"steps":[
					{"name":"login","method":"POST","path":"/api/auth/login","body":"{\"u\":\"a\"}","extract_json":{"tok":"data.accessToken"},"extract_header":{"csrf":"X-CSRF-Token"},"extract_cookie":{"sid":"sid"},"assert_status":[200]},
					{"name":"create_rep","method":"POST","path":"/api/reports/create","headers":{"Authorization":"Bearer {{tok}}"},"body":"{\"email\":\"a@b.c\"}","extract_json":{"rid":"id"},"assert_status":[200]},
					{"name":"race_redeem","method":"POST","path":"/api/reports/{{rid}}/redeem","headers":{"Authorization":"Bearer {{tok}}","X-CSRF":"{{csrf}}","Cookie":"sid={{sid}}"},"body":"{}","concurrency":5}
				]
			}
		}
	}`, port)
	wfBytes, err := s.HandleMessage(ctx, []byte(wfReq))
	if err != nil {
		t.Fatalf("rico_workflow_run failed: %v", err)
	}
	var wfResp Response
	_ = json.Unmarshal(wfBytes, &wfResp)
	wfMap := wfResp.Result.(map[string]any)
	if isErr, _ := wfMap["isError"].(bool); isErr {
		t.Fatalf("rico_workflow_run returned error: %v", wfMap)
	}
	wfText := wfMap["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, needle := range []string{`"verdict": "WORKFLOW_VALIDATION_PASSED"`, `"race_detected": false`, `"count_2xx": 1`, `"count_409_429": 4`, `"tok": "***REDACTED***"`} {
		if !strings.Contains(wfText, needle) {
			t.Errorf("expected %s in rico_workflow_run output, got: %s", needle, wfText)
		}
	}
}

func TestMCP_OpenAPI_NestedPolymorphicMultipart_And_LiveBodyTemplateBinding(t *testing.T) {
	s := newTestServer()
	defer s.Close()
	ctx := context.Background()

	var capturedNestedEmail string
	var capturedNestedLimit float64
	var mu sync.Mutex

	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"openapi": "3.0.3",
			"components": {
				"schemas": {
					"NestedSearchFilter": {
						"type": "object",
						"required": ["filter"],
						"properties": {
							"filter": {
								"type": "object",
								"required": ["user"],
								"properties": {
									"limit": {"type": "integer", "minimum": 10},
									"user": {
										"type": "object",
										"required": ["email"],
										"properties": {
											"email": {"type": "string", "format": "email"}
										}
									}
								}
							}
						}
					},
					"CardPay": {
						"type": "object",
						"required": ["method", "pan"],
						"properties": {
							"method": {"type": "string"},
							"pan": {"type": "string"}
						}
					},
					"WirePay": {
						"type": "object",
						"required": ["method", "iban"],
						"properties": {
							"method": {"type": "string"},
							"iban": {"type": "string"}
						}
					}
				}
			},
			"paths": {
				"/api/search/advanced": {
					"post": {
						"requestBody": {
							"required": true,
							"content": {
								"application/json": {
									"schema": {"$ref": "#/components/schemas/NestedSearchFilter"}
								}
							}
						}
					}
				},
				"/api/payments": {
					"post": {
						"requestBody": {
							"content": {
								"application/json": {
									"schema": {
										"oneOf": [
											{"$ref": "#/components/schemas/CardPay"},
											{"$ref": "#/components/schemas/WirePay"}
										],
										"discriminator": {
											"propertyName": "method",
											"mapping": {
												"card": "#/components/schemas/CardPay",
												"wire": "#/components/schemas/WirePay"
											}
										}
									}
								}
							}
						}
					}
				},
				"/api/files/upload": {
					"post": {
						"requestBody": {
							"content": {
								"multipart/form-data": {
									"schema": {
										"type": "object",
										"required": ["document", "category"],
										"properties": {
											"document": {"type": "string", "format": "binary"},
											"category": {"type": "string"}
										}
									}
								}
							}
						}
					}
				}
			}
		}`))
	})
	mux.HandleFunc("/api/search/advanced", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			http.Error(w, "invalid json", http.StatusUnprocessableEntity)
			return
		}
		f, ok := parsed["filter"].(map[string]any)
		if !ok {
			http.Error(w, "missing nested filter object", http.StatusUnprocessableEntity)
			return
		}
		u, ok := f["user"].(map[string]any)
		if !ok {
			http.Error(w, "missing nested user object", http.StatusUnprocessableEntity)
			return
		}
		email, _ := u["email"].(string)
		limit, _ := f["limit"].(float64)
		if email == "" {
			http.Error(w, "missing nested email", http.StatusUnprocessableEntity)
			return
		}
		mu.Lock()
		capturedNestedEmail = email
		capturedNestedLimit = limit
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"matched":true}`))
	})
	mux.HandleFunc("/api/payments", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	mux.HandleFunc("/api/files/upload", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	parsedURL, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(parsedURL.Port())

	// 1. Discover endpoints and verify nested JSON, oneOf variants, and multipart required fields
	discReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":4501,"method":"tools/call","params":{"name":"rico_discover_endpoints","arguments":{"target_host":"127.0.0.1","target_port":%d}}}`, port)
	discBytes, err := s.HandleMessage(ctx, []byte(discReq))
	if err != nil {
		t.Fatalf("rico_discover_endpoints error: %v", err)
	}
	var discResp Response
	_ = json.Unmarshal(discBytes, &discResp)
	discText := discResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, needle := range []string{
		`"filter.user.email"`,
		`"has_nested_body": true`,
		`"body_template": "{\"filter\":{\"limit\":10,\"user\":{\"email\":\"{{PAYLOAD}}\"}}}"`,
		`"polymorphic_variants"`,
		`"method=card"`,
		`"method=wire"`,
		`"multipart_fields"`,
		`"multipart_boundary"`,
		`"multipart/form-data"`,
	} {
		if !strings.Contains(discText, needle) {
			t.Errorf("expected %s in OpenAPI discovery output, got:\n%s", needle, discText)
		}
	}

	// 2. Run auto_discover campaign targeting /api/search/advanced with a real C SQLi probe
	campReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4502,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"nested-openapi-bind","target_host":"127.0.0.1","target_port":%d,"auto_discover":true,"plugins":["plugin-appsec-263-sqli_postgres_dollar_quote_bypass"],"target_paths":["/api/search/advanced"]}}}`,
		port,
	)
	campBytes, err := s.HandleMessage(ctx, []byte(campReq))
	if err != nil {
		t.Fatalf("rico_campaign_run nested binding error: %v", err)
	}
	var campResp Response
	_ = json.Unmarshal(campBytes, &campResp)
	campMap := campResp.Result.(map[string]any)
	if isErr, _ := campMap["isError"].(bool); isErr {
		t.Fatalf("rico_campaign_run nested binding returned error: %v", campMap)
	}

	mu.Lock()
	gotEmail := capturedNestedEmail
	gotLimit := capturedNestedLimit
	mu.Unlock()
	if gotEmail == "" || gotLimit != 10 {
		t.Fatalf("expected live C probe to deliver synthesized nested JSON body (filter.user.email + filter.limit=10), got email=%q limit=%v", gotEmail, gotLimit)
	}
}

func TestMCP_OpenAPI_MultiFieldFormUrlEncoded_LiveBodyTemplateBinding(t *testing.T) {
	ctx := context.Background()
	s := NewServer(ServerOptions{ProjectRoot: findProjectRoot()})
	defer s.Close()

	var mu sync.Mutex
	var gotCSRF, gotUser, gotCT string

	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(`openapi: "3.0.3"
paths:
  /api/form/search:
    post:
      requestBody:
        required: true
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              required: [csrf_token, username]
              properties:
                csrf_token:
                  type: string
                username:
                  type: string
                  example: alice
`))
	})
	mux.HandleFunc("/api/form/search", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		gotCT = r.Header.Get("Content-Type")
		gotCSRF = r.FormValue("csrf_token")
		gotUser = r.FormValue("username")
		mu.Unlock()
		if gotCSRF == "" || gotUser != "alice" {
			http.Error(w, "missing required form fields", http.StatusUnprocessableEntity)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	parsedURL, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(parsedURL.Port())

	campReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":4601,"method":"tools/call","params":{"name":"rico_campaign_run","arguments":{"campaign_id":"form-openapi-bind","target_host":"127.0.0.1","target_port":%d,"auto_discover":true,"plugins":["plugin-appsec-263-sqli_postgres_dollar_quote_bypass"],"target_paths":["/api/form/search"]}}}`,
		port,
	)
	campBytes, err := s.HandleMessage(ctx, []byte(campReq))
	if err != nil {
		t.Fatalf("rico_campaign_run form binding error: %v", err)
	}
	var campResp Response
	_ = json.Unmarshal(campBytes, &campResp)
	campMap := campResp.Result.(map[string]any)
	if isErr, _ := campMap["isError"].(bool); isErr {
		t.Fatalf("rico_campaign_run form binding returned error: %v", campMap)
	}

	mu.Lock()
	ct, csrf, user := gotCT, gotCSRF, gotUser
	mu.Unlock()
	if !strings.Contains(ct, "application/x-www-form-urlencoded") {
		t.Fatalf("expected application/x-www-form-urlencoded Content-Type, got %q", ct)
	}
	if csrf == "" || user != "alice" {
		t.Fatalf("expected live C probe to deliver BOTH required form fields via body_template (csrf_token=<payload>&username=alice), got csrf=%q username=%q", csrf, user)
	}
}
