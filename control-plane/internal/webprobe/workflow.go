package webprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WorkflowStepSpec defines a single step in a stateful multi-step HTTP/TLS validation workflow.
type WorkflowStepSpec struct {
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
	ProfileName   string            `json:"profile_name,omitempty"`
	UseETag       bool              `json:"use_etag,omitempty"`
}

// WorkflowOptions configures a stateful HTTP/TLS workflow execution.
type WorkflowOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds"`
	DefaultAuthToken  string                                                            `json:"auth_token,omitempty"`
	DefaultCookie     string                                                            `json:"cookie,omitempty"`
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	DefaultProfile    string                                                            `json:"default_profile,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	Vars              map[string]string                                                 `json:"vars,omitempty"`
	Steps             []WorkflowStepSpec                                                `json:"steps"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// ResolveWorkflowVars interpolates {{var}} placeholders using vars.
func ResolveWorkflowVars(tmpl string, vars map[string]string) string {
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

// ExtractJSONDotPath extracts a dotted JSON field path (supporting numeric array indices).
func ExtractJSONDotPath(body []byte, dotPath string) (string, bool) {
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

// IsSensitiveWorkflowVar identifies workflow variable names whose values must be redacted in evidence/results.
func IsSensitiveWorkflowVar(name string) bool {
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

// ValidateWorkflowOptions enforces strict bounds and injection guards before executing any workflow step.
func ValidateWorkflowOptions(opts *WorkflowOptions) error {
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return fmt.Errorf("workflow_run: %w", err)
	}
	opts.TargetHost = normHost
	if opts.TargetPort <= 0 {
		if opts.UseTLS {
			opts.TargetPort = 443
		} else {
			opts.TargetPort = 80
		}
	}
	if opts.TargetPort < 1 || opts.TargetPort > 65535 {
		return fmt.Errorf("workflow_run: target_port must be between 1 and 65535")
	}
	if opts.TargetPort == 5432 {
		return fmt.Errorf("workflow_run: SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	if opts.TimeoutSec <= 0 {
		opts.TimeoutSec = 15
	}
	if opts.TimeoutSec > 60 {
		opts.TimeoutSec = 60
	}
	if opts.DefaultAuthToken != "" && HasHTTPControlOrSpace(opts.DefaultAuthToken) {
		return fmt.Errorf("workflow_run: auth_token contains invalid whitespace or control characters")
	}
	if opts.DefaultCookie != "" && HasCRLFOrCtrl(opts.DefaultCookie) {
		return fmt.Errorf("workflow_run: cookie contains invalid CR/LF characters")
	}
	if len(opts.Steps) == 0 {
		return fmt.Errorf("workflow_run: non-empty steps array is required")
	}
	if len(opts.Steps) > 25 {
		return fmt.Errorf("workflow_run: maximum 25 workflow steps allowed")
	}
	return nil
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
	defer func() { _ = resp.Body.Close() }()

	respBytes, rErr := io.ReadAll(io.LimitReader(resp.Body, MaxDiscoveryBodyBytes))
	if rErr != nil {
		return resp.StatusCode, resp.Header, nil, elapsedMs, rErr
	}
	return resp.StatusCode, resp.Header, respBytes, elapsedMs, nil
}

// ExecuteWorkflow runs all steps of a stateful HTTP/TLS validation workflow, supporting
// variable interpolation, response extraction, synchronized parallel barriers, and secret redaction.
func ExecuteWorkflow(ctx context.Context, opts WorkflowOptions) (map[string]any, error) {
	if err := ValidateWorkflowOptions(&opts); err != nil {
		return nil, err
	}

	vars := make(map[string]string, len(opts.Vars))
	for k, v := range opts.Vars {
		vars[k] = v
	}

	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}

	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(opts.TimeoutSec)*time.Second,
		true,
		opts.DialContext,
		&TLSClientOptions{
			ServerName: opts.TargetHost,
			StrictTLS:  opts.StrictTLS,
			CACertPEM:  opts.CACertPEM,
		},
	)
	if err != nil {
		return nil, err
	}
	if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
		defer tr.CloseIdleConnections()
	}

	startedAt := time.Now()
	stepResults := make([]map[string]any, 0, len(opts.Steps))
	workflowPassed := true
	raceDetected := false

	var profileMgr *AuthProfileManager
	if len(opts.Profiles) > 0 {
		var pmErr error
		profileMgr, pmErr = NewAuthProfileManager(opts.Profiles)
		if pmErr != nil {
			return nil, fmt.Errorf("workflow_run: %w", pmErr)
		}
		defer profileMgr.Zeroize()
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(opts.TargetHost, strconv.Itoa(opts.TargetPort)))

	var degGuard *DegradationGuard
	if opts.DegradationPolicy != nil && opts.DegradationPolicy.Enabled {
		degGuard = NewDegradationGuard(opts.DegradationPolicy)
	}
	degradationTriggered := false

	for idx, step := range opts.Steps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
			return nil, fmt.Errorf("workflow_run: step %q invalid method %q", stepName, method)
		}

		reqPath := ResolveWorkflowVars(strings.TrimSpace(step.Path), vars)
		if reqPath == "" {
			reqPath = "/"
		}
		if !strings.HasPrefix(reqPath, "/") {
			reqPath = "/" + reqPath
		}
		if HasHTTPControlOrSpace(reqPath) {
			return nil, fmt.Errorf("workflow_run: step %q resolved path contains unsafe whitespace/CR/LF", stepName)
		}
		if _, pErr := url.ParseRequestURI("http://localhost" + reqPath); pErr != nil {
			return nil, fmt.Errorf("workflow_run: step %q invalid path %q: %v", stepName, reqPath, pErr)
		}

		resolvedHeaders := make(map[string]string, len(step.Headers))
		for hk, hv := range step.Headers {
			rhk := strings.TrimSpace(hk)
			rhv := ResolveWorkflowVars(hv, vars)
			if HasHTTPControlOrSpace(rhk) || HasCRLFOrCtrl(rhv) {
				return nil, fmt.Errorf("workflow_run: step %q header %q contains CR/LF or control chars", stepName, rhk)
			}
			resolvedHeaders[rhk] = rhv
		}
		resolvedBody := ResolveWorkflowVars(step.Body, vars)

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
			refreshed bool
			err       error
		}

		activeProfile := strings.TrimSpace(step.ProfileName)
		if activeProfile == "" {
			activeProfile = strings.TrimSpace(opts.DefaultProfile)
		}
		runOnce := func() callOutcome {
			if profileMgr != nil && activeProfile != "" {
				t0 := time.Now()
				resp, refreshed, dErr := profileMgr.DoWithProfile(
					ctx, activeProfile, client, baseURL,
					method, reqPath, resolvedHeaders, resolvedBody, step.UseETag,
				)
				ems := time.Since(t0).Milliseconds()
				if dErr != nil {
					return callOutcome{elapsedMs: ems, refreshed: refreshed, err: dErr}
				}
				defer func() { _ = resp.Body.Close() }()
				b, rErr := io.ReadAll(io.LimitReader(resp.Body, MaxDiscoveryBodyBytes))
				return callOutcome{status: resp.StatusCode, hdrs: resp.Header, body: b, elapsedMs: ems, refreshed: refreshed, err: rErr}
			}
			st, hdrs, body, ems, err := executeSingleWorkflowHTTP(
				ctx, client, scheme, opts.TargetHost, opts.TargetPort,
				method, reqPath, resolvedHeaders, resolvedBody,
				opts.DefaultAuthToken, opts.DefaultCookie,
			)
			return callOutcome{status: st, hdrs: hdrs, body: body, elapsedMs: ems, err: err}
		}

		outcomes := make([]callOutcome, conc)
		if conc == 1 {
			outcomes[0] = runOnce()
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
					outcomes[slot] = runOnce()
				}()
			}
			readyWG.Wait()
			close(startGate)
			doneWG.Wait()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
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
				if val, ok := ExtractJSONDotPath(primary.body, dotPath); ok {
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

		sort.Strings(extractedNames)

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
			"step":             stepName,
			"method":           method,
			"path":             reqPath,
			"concurrency":      conc,
			"http_status":      primary.status,
			"elapsed_ms":       maxElapsed,
			"status_counts":    statusCounts,
			"count_2xx":        count2xx,
			"count_409_429":    count409429,
			"count_errors":     countErr,
			"extracted_vars":   extractedNames,
			"assertion_passed": assertOK,
		}
		if conc > 1 {
			entry["race_multiple_2xx"] = count2xx > 1
		}
		if primary.err != nil {
			entry["error"] = primary.err.Error()
		}
		if primary.refreshed {
			entry["session_refreshed"] = true
		}
		stepResults = append(stepResults, entry)

		if degGuard != nil {
			for _, oc := range outcomes {
				if degGuard.Observe(oc.status, oc.elapsedMs, oc.err) {
					degradationTriggered = true
				}
			}
			if degradationTriggered {
				workflowPassed = false
				break
			}
		}
	}

	verdict := "WORKFLOW_VALIDATION_PASSED"
	status := "SUCCESS"
	if degradationTriggered {
		verdict = "OPERATIONAL_DEGRADATION_DETECTED"
		status = "DEGRADED"
	} else if raceDetected {
		verdict = "RACE_CONDITION_MULTIPLE_SUCCESS"
	} else if !workflowPassed {
		verdict = "WORKFLOW_ASSERTION_OR_TRANSPORT_FAILED"
		status = "FAILED"
	}

	redactedVars := make(map[string]any, len(vars))
	for k, v := range vars {
		if IsSensitiveWorkflowVar(k) {
			redactedVars[k] = "***REDACTED***"
		} else {
			redactedVars[k] = v
		}
	}

	durMs := float64(time.Since(startedAt).Milliseconds())
	out := map[string]any{
		"plugin_id":               "mcp-workflow-run",
		"target_host":             opts.TargetHost,
		"target_port":             opts.TargetPort,
		"use_tls":                 opts.UseTLS,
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
			"target_host":    opts.TargetHost,
			"target_port":    opts.TargetPort,
		},
		"evidence": []any{
			map[string]any{
				"artifact_type": "stateful_workflow_validation",
				"data": map[string]any{
					"verdict":       verdict,
					"race_detected": raceDetected,
					"target_host":   opts.TargetHost,
					"target_port":   opts.TargetPort,
					"steps":         stepResults,
				},
			},
		},
	}
	if degGuard != nil {
		out["degradation_report"] = degGuard.Report()
	}
	return out, nil
}
