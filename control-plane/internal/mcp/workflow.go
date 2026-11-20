package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type workflowStepSpec struct {
	Name          string            `json:"name"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          string            `json:"body,omitempty"`
	ExtractJSON   map[string]string `json:"extract_json,omitempty"`
	ExtractHeader map[string]string `json:"extract_header,omitempty"`
	ExtractCookie map[string]string `json:"extract_cookie,omitempty"`
	Concurrency   int               `json:"concurrency,omitempty"`
	AssertStatus  []int             `json:"assert_status,omitempty"`
}

func resolveWorkflowVars(tmpl string, vars map[string]string) string {
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

func extractJSONDotPath(body []byte, dotPath string) (string, bool) {
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return "", false
	}
	cur := root
	for _, seg := range strings.Split(strings.TrimSpace(dotPath), ".") {
		if seg == "" {
			continue
		}
		switch node := cur.(type) {
		case map[string]any:
			val, ok := node[seg]
			if !ok {
				return "", false
			}
			cur = val
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return "", false
			}
			cur = node[idx]
		default:
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		if v == nil {
			return "", false
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}

func isSensitiveWorkflowVar(name string) bool {
	low := strings.ToLower(name)
	if low == "tok" || low == "sid" {
		return true
	}
	for _, kw := range []string{"token", "jwt", "secret", "password", "pass", "cookie", "auth", "key", "csrf", "session"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func executeSingleWorkflowHTTP(
	ctx context.Context,
	client *http.Client,
	scheme string,
	targetHost string,
	targetPort int,
	method string,
	reqPath string,
	headers map[string]string,
	body string,
	defaultAuthToken string,
	defaultCookie string,
) (int, http.Header, []byte, int64, error) {
	hostPort := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	fullURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, reqPath)

	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, nil, 0, err
	}
	req.Header.Set("User-Agent", "Rric00-Stateful-Workflow/1.0")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if defaultAuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+defaultAuthToken)
	}
	if defaultCookie != "" {
		req.Header.Set("Cookie", defaultCookie)
	}
	for hk, hv := range headers {
		req.Header.Set(hk, hv)
	}

	t0 := time.Now()
	resp, err := client.Do(req)
	elapsedMs := time.Since(t0).Milliseconds()
	if err != nil {
		return 0, nil, nil, elapsedMs, err
	}
	defer resp.Body.Close()

	respBytes, rErr := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBodyBytes))
	if rErr != nil {
		return resp.StatusCode, resp.Header, nil, elapsedMs, rErr
	}
	return resp.StatusCode, resp.Header, respBytes, elapsedMs, nil
}

func handleWorkflowRun(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strings.TrimSpace(strArg(args, "target_host"))
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	tokenStr := strArg(args, "scope_token")
	if err := verifyScopeAuthorization(s, targetHost, tokenStr); err != nil {
		return errorResult(err.Error()), nil
	}

	targetPort := 80
	if p, ok, err := parsePortArg(args["target_port"]); err != nil {
		return errorResult(fmt.Sprintf("workflow_run: %v", err)), nil
	} else if ok {
		targetPort = p
	}

	useTLS := targetPort == 443 || targetPort == 8443
	if rawTLS, ok := args["use_tls"]; ok && rawTLS != nil {
		b, isBool := rawTLS.(bool)
		if !isBool {
			return errorResult("workflow_run: use_tls must be a boolean"), nil
		}
		useTLS = b
	}
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 15)
	if timeoutSec > 60 {
		timeoutSec = 60
	}

	defaultAuthToken := strings.TrimSpace(strArg(args, "auth_token"))
	if defaultAuthToken != "" && hasHTTPControlOrSpace(defaultAuthToken) {
		return errorResult("workflow_run: auth_token contains invalid whitespace or control characters"), nil
	}
	defaultCookie := strings.TrimSpace(strArg(args, "cookie"))
	if defaultCookie != "" && hasCRLFOrCtrl(defaultCookie) {
		return errorResult("workflow_run: cookie contains invalid CR/LF characters"), nil
	}

	rawSteps, ok := args["steps"].([]any)
	if !ok || len(rawSteps) == 0 {
		return errorResult("workflow_run: non-empty steps array is required"), nil
	}
	if len(rawSteps) > 25 {
		return errorResult("workflow_run: maximum 25 workflow steps allowed"), nil
	}

	stepsBytes, mErr := json.Marshal(rawSteps)
	if mErr != nil {
		return errorResult(fmt.Sprintf("workflow_run: invalid steps schema: %v", mErr)), nil
	}
	var steps []workflowStepSpec
	if err := json.Unmarshal(stepsBytes, &steps); err != nil {
		return errorResult(fmt.Sprintf("workflow_run: failed parsing steps: %v", err)), nil
	}

	vars := make(map[string]string)
	if rawVars, ok := args["vars"].(map[string]any); ok {
		for k, v := range rawVars {
			vars[k] = fmt.Sprintf("%v", v)
		}
	}

	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}).DialContext,
			TLSClientConfig: &tls.Config{
				ServerName:         targetHost,
				InsecureSkipVerify: true,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	startedAt := time.Now()
	stepResults := make([]map[string]any, 0, len(steps))
	workflowPassed := true
	raceDetected := false

	for idx, step := range steps {
		stepName := strings.TrimSpace(step.Name)
		if stepName == "" {
			stepName = fmt.Sprintf("step_%d", idx+1)
		}
		method := strings.ToUpper(strings.TrimSpace(step.Method))
		if method == "" {
			method = http.MethodGet
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		default:
			return errorResult(fmt.Sprintf("workflow_run: step %q invalid method %q", stepName, method)), nil
		}

		reqPath := resolveWorkflowVars(strings.TrimSpace(step.Path), vars)
		if reqPath == "" {
			reqPath = "/"
		}
		if !strings.HasPrefix(reqPath, "/") {
			reqPath = "/" + reqPath
		}
		if hasHTTPControlOrSpace(reqPath) {
			return errorResult(fmt.Sprintf("workflow_run: step %q resolved path contains unsafe whitespace/CR/LF", stepName)), nil
		}
		if _, pErr := url.ParseRequestURI("http://localhost" + reqPath); pErr != nil {
			return errorResult(fmt.Sprintf("workflow_run: step %q invalid path %q: %v", stepName, reqPath, pErr)), nil
		}

		resolvedHeaders := make(map[string]string, len(step.Headers))
		for hk, hv := range step.Headers {
			rhk := strings.TrimSpace(hk)
			rhv := resolveWorkflowVars(hv, vars)
			if hasHTTPControlOrSpace(rhk) || hasCRLFOrCtrl(rhv) {
				return errorResult(fmt.Sprintf("workflow_run: step %q header %q contains CR/LF or control chars", stepName, rhk)), nil
			}
			resolvedHeaders[rhk] = rhv
		}
		resolvedBody := resolveWorkflowVars(step.Body, vars)

		conc := step.Concurrency
		if conc < 1 {
			conc = 1
		}
		if conc > 20 {
			conc = 20
		}

		type callOutcome struct {
			status    int
			hdrs      http.Header
			body      []byte
			elapsedMs int64
			err       error
		}

		outcomes := make([]callOutcome, conc)
		if conc == 1 {
			st, hdrs, body, ems, err := executeSingleWorkflowHTTP(
				ctx, client, scheme, targetHost, targetPort,
				method, reqPath, resolvedHeaders, resolvedBody,
				defaultAuthToken, defaultCookie,
			)
			outcomes[0] = callOutcome{status: st, hdrs: hdrs, body: body, elapsedMs: ems, err: err}
		} else {
			startGate := make(chan struct{})
			var readyWG sync.WaitGroup
			var doneWG sync.WaitGroup
			readyWG.Add(conc)
			doneWG.Add(conc)
			for i := 0; i < conc; i++ {
				slot := i
				go func() {
					defer doneWG.Done()
					readyWG.Done()
					<-startGate
					st, hdrs, body, ems, err := executeSingleWorkflowHTTP(
						ctx, client, scheme, targetHost, targetPort,
						method, reqPath, resolvedHeaders, resolvedBody,
						defaultAuthToken, defaultCookie,
					)
					outcomes[slot] = callOutcome{status: st, hdrs: hdrs, body: body, elapsedMs: ems, err: err}
				}()
			}
			readyWG.Wait()
			close(startGate)
			doneWG.Wait()
		}

		statusCounts := make(map[string]int)
		count2xx := 0
		count409429 := 0
		countErr := 0
		var primary callOutcome
		var maxElapsed int64
		for i, oc := range outcomes {
			if oc.elapsedMs > maxElapsed {
				maxElapsed = oc.elapsedMs
			}
			if oc.err != nil {
				countErr++
				if i == 0 {
					primary = oc
				}
				continue
			}
			key := strconv.Itoa(oc.status)
			statusCounts[key]++
			if oc.status >= 200 && oc.status < 300 {
				count2xx++
				if primary.status == 0 || primary.err != nil {
					primary = oc
				}
			} else if oc.status == 409 || oc.status == 429 {
				count409429++
			}
			if i == 0 && primary.status == 0 {
				primary = oc
			}
		}

		if conc > 1 && count2xx > 1 {
			raceDetected = true
		}

		extractedNames := make([]string, 0)
		if primary.err == nil && len(primary.body) > 0 {
			for varName, dotPath := range step.ExtractJSON {
				if val, ok := extractJSONDotPath(primary.body, dotPath); ok {
					vars[varName] = val
					extractedNames = append(extractedNames, varName)
				}
			}
		}
		if primary.err == nil && primary.hdrs != nil {
			for varName, hdrName := range step.ExtractHeader {
				if val := primary.hdrs.Get(hdrName); val != "" {
					vars[varName] = val
					extractedNames = append(extractedNames, varName)
				}
			}
			if len(step.ExtractCookie) > 0 {
				for _, sc := range primary.hdrs.Values("Set-Cookie") {
					kv := strings.SplitN(sc, ";", 2)[0]
					parts := strings.SplitN(kv, "=", 2)
					if len(parts) == 2 {
						ckName := strings.TrimSpace(parts[0])
						ckVal := strings.TrimSpace(parts[1])
						for varName, wantCookie := range step.ExtractCookie {
							if ckName == wantCookie {
								vars[varName] = ckVal
								extractedNames = append(extractedNames, varName)
							}
						}
					}
				}
			}
		}

		assertOK := true
		if len(step.AssertStatus) > 0 {
			assertOK = false
			for _, want := range step.AssertStatus {
				if primary.status == want {
					assertOK = true
					break
				}
			}
			if !assertOK {
				workflowPassed = false
			}
		}
		if primary.err != nil {
			workflowPassed = false
		}

		entry := map[string]any{
			"step":            stepName,
			"method":          method,
			"path":            reqPath,
			"concurrency":     conc,
			"http_status":     primary.status,
			"elapsed_ms":      maxElapsed,
			"status_counts":   statusCounts,
			"count_2xx":       count2xx,
			"count_409_429":   count409429,
			"count_errors":    countErr,
			"extracted_vars":  extractedNames,
			"assertion_passed": assertOK,
		}
		if conc > 1 {
			entry["race_multiple_2xx"] = count2xx > 1
		}
		if primary.err != nil {
			entry["error"] = primary.err.Error()
		}
		stepResults = append(stepResults, entry)
	}

	verdict := "WORKFLOW_VALIDATION_PASSED"
	status := "SUCCESS"
	if raceDetected {
		verdict = "RACE_CONDITION_MULTIPLE_SUCCESS"
	} else if !workflowPassed {
		verdict = "WORKFLOW_ASSERTION_OR_TRANSPORT_FAILED"
		status = "FAILED"
	}

	redactedVars := make(map[string]any, len(vars))
	for k, v := range vars {
		if isSensitiveWorkflowVar(k) {
			redactedVars[k] = "***REDACTED***"
		} else {
			redactedVars[k] = v
		}
	}

	durMs := float64(time.Since(startedAt).Milliseconds())
	workflowResult := map[string]any{
		"plugin_id":               "mcp-workflow-run",
		"target_host":             targetHost,
		"target_port":             targetPort,
		"use_tls":                 useTLS,
		"status":                  status,
		"verdict":                 verdict,
		"steps_executed":          len(stepResults),
		"race_detected":           raceDetected,
		"duration_ms":             durMs,
		"cleanup_success":         true,
		"system_residue_detected": false,
		"steps":                   stepResults,
		"vars":                    redactedVars,
		"telemetry": map[string]any{
			"verdict":        verdict,
			"steps_executed": len(stepResults),
			"race_detected":  raceDetected,
			"target_host":    targetHost,
			"target_port":    targetPort,
		},
		"evidence": []any{
			map[string]any{
				"artifact_type": "stateful_workflow_validation",
				"data": map[string]any{
					"verdict":       verdict,
					"race_detected": raceDetected,
					"target_host":   targetHost,
					"target_port":   targetPort,
					"steps":         stepResults,
				},
			},
		},
	}

	persistRunToDB(ctx, s, workflowResult, targetHost, "mcp-workflow-run", args)
	return jsonResult(workflowResult), nil
}
