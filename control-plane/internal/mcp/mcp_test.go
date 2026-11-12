package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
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

	if len(toolsList) != 18 {
		t.Errorf("expected exactly 18 tools, got %d", len(toolsList))
	}

	// Verify key tools exist
	expectedTools := map[string]bool{
		"rico_scope_validate":       false,
		"rico_scope_generate_token": false,
		"rico_scope_inspect":        false,
		"rico_target_discover":      false,
		"rico_recommend_probes":     false,
		"rico_plugin_catalog":       false,
		"rico_plugin_info":          false,
		"rico_plugin_validate":      false,
		"rico_execute_probe":        false,
		"rico_campaign_create":      false,
		"rico_campaign_run":         false,
		"rico_evidence_list":        false,
		"rico_evidence_verify":      false,
		"rico_detection_correlate":  false,
		"rico_runner_status":        false,
		"rico_db_status":            false,
		"rico_skills_list":          false,
		"rico_server_status":        false,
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
	ctx := context.Background()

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
		reqJSON := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"rico_execute_probe","arguments":{"plugin_id":"%s","target_host":"127.0.0.1"}}}`, 900+i, techID)
		respBytes, err := s.HandleMessage(ctx, []byte(reqJSON))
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
