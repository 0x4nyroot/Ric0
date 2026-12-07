package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/rric00/control-plane/internal/webprobe"
)

type workflowStepSpec = webprobe.WorkflowStepSpec

func parseWorkflowOptions(args map[string]any) (webprobe.WorkflowOptions, error) {
	targetHost := strings.TrimSpace(strArg(args, "target_host"))
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}

	targetPort := 80
	if p, ok, err := parsePortArg(args["target_port"]); err != nil {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: %v", err)
	} else if ok {
		targetPort = p
	}

	useTLS := targetPort == 443 || targetPort == 8443
	if rawTLS, ok := args["use_tls"]; ok && rawTLS != nil {
		b, isBool := rawTLS.(bool)
		if !isBool {
			return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: use_tls must be a boolean")
		}
		useTLS = b
	}
	strictTLS, _ := args["strict_tls"].(bool)
	caCertPEM := strArg(args, "ca_cert_pem")
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 15)
	if timeoutSec > 60 {
		timeoutSec = 60
	}

	defaultAuthToken := strings.TrimSpace(strArg(args, "auth_token"))
	if defaultAuthToken != "" && hasHTTPControlOrSpace(defaultAuthToken) {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: auth_token contains invalid whitespace or control characters")
	}
	defaultCookie := strings.TrimSpace(strArg(args, "cookie"))
	if defaultCookie != "" && hasCRLFOrCtrl(defaultCookie) {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: cookie contains invalid CR/LF characters")
	}

	rawSteps, ok := args["steps"].([]any)
	if !ok || len(rawSteps) == 0 {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: non-empty steps array is required")
	}
	if len(rawSteps) > 25 {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: maximum 25 workflow steps allowed")
	}

	stepsBytes, mErr := json.Marshal(rawSteps)
	if mErr != nil {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: invalid steps schema: %v", mErr)
	}
	var steps []workflowStepSpec
	if err := json.Unmarshal(stepsBytes, &steps); err != nil {
		return webprobe.WorkflowOptions{}, fmt.Errorf("workflow_run: failed parsing steps: %v", err)
	}

	vars := make(map[string]string)
	if rawVars, ok := args["vars"].(map[string]any); ok {
		for k, v := range rawVars {
			vars[k] = fmt.Sprintf("%v", v)
		}
	}

	opts := webprobe.WorkflowOptions{
		TargetHost:       targetHost,
		TargetPort:       targetPort,
		UseTLS:           useTLS,
		StrictTLS:        strictTLS,
		CACertPEM:        caCertPEM,
		TimeoutSec:       timeoutSec,
		DefaultAuthToken: defaultAuthToken,
		DefaultCookie:    defaultCookie,
		Vars:             vars,
		Steps:            steps,
	}
	if err := webprobe.ValidateWorkflowOptions(&opts); err != nil {
		return webprobe.WorkflowOptions{}, err
	}
	return opts, nil
}

func handleWorkflowRun(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("workflow_run: %v", modeErr)), nil
	}
	if p := PrincipalFromContext(ctx); p != nil {
		if _, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id")); wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
		if sid := strArg(args, "scope_id"); sid != "" {
			if _, sErr := p.ValidateScope(sid); sErr != nil {
				return errorResult(sErr.Error()), nil
			}
		}
	}

	opts, err := parseWorkflowOptions(args)
	if err != nil {
		return errorResult(err.Error()), nil
	}

	tokenStr := strArg(args, "scope_token")
	if !useCluster || tokenStr != "" {
		if err := verifyScopeAuthorization(ctx, s, opts.TargetHost, tokenStr); err != nil {
			return errorResult(err.Error()), nil
		}
	}

	if useCluster {
		wfResult, cErr := s.runWorkflowViaCluster(ctx, opts, args)
		if cErr != nil {
			return errorResult(fmt.Sprintf("workflow_run: %v", cErr)), nil
		}
		return jsonResult(wfResult), nil
	}

	workflowResult, runErr := webprobe.ExecuteWorkflow(ctx, opts)
	if runErr != nil {
		return errorResult(runErr.Error()), nil
	}
	workflowResult["execution_mode"] = "local"

	persistRunToDB(ctx, s, workflowResult, opts.TargetHost, "mcp-workflow-run", args)
	return jsonResult(workflowResult), nil
}
