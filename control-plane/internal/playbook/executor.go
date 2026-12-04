package playbook

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/webprobe"
)

var rePlaceholder = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.\[\]-]+)\s*\}\}`)

type rollbackEntry struct {
	nodeID  string
	cleanup func(context.Context) error
}

// Execute runs a DAG Playbook with fail-closed per-node scope checks, evidence binding,
// conditional `when` evaluation, and mandatory LIFO rollback on error or cancellation.
func Execute(ctx context.Context, pb *Playbook, opts RunOptions) (*RunResult, error) {
	if pb == nil {
		return nil, fmt.Errorf("%w: nil playbook", ErrInvalidPlaybook)
	}
	ordered, err := TopologicalOrder(pb)
	if err != nil {
		return nil, err
	}
	if opts.ProbeExecutor == nil {
		return nil, errors.New("playbook: ProbeExecutor is required")
	}

	targetHost := strings.TrimSpace(opts.TargetHost)
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	targetPort := opts.TargetPort
	if targetPort <= 0 {
		targetPort = 80
	}

	tStart := time.Now()
	res := &RunResult{
		PlaybookRunID:       opts.PlaybookRunID,
		PlaybookID:          pb.PlaybookID,
		TargetHost:          targetHost,
		TargetPort:          targetPort,
		SafetyTier:          pb.SafetyTier,
		DryRunOnly:          opts.DryRunOnly,
		Status:              "RUNNING",
		Verdict:             "PENDING",
		Steps:               make([]StepResult, 0, len(ordered)),
		ZeroResidueVerified: true,
	}

	requiresMutation := pb.SafetyTier == "controlled_canary_rollback" && !opts.DryRunOnly
	if opts.ScopeChecker != nil {
		if sErr := opts.ScopeChecker(ctx, targetHost, targetPort, requiresMutation); sErr != nil {
			res.Status = "ABORTED"
			res.Verdict = "SCOPE_VIOLATION"
			res.Error = sErr.Error()
			res.DurationMs = time.Since(tStart).Milliseconds()
			res.CompletedAt = time.Now().UTC()
			return res, sErr
		}
	} else if targetPort == 5432 {
		sErr := errors.New("SCOPE_VIOLATION: port 5432 is prohibited by GEMINI.md")
		res.Status = "ABORTED"
		res.Verdict = "SCOPE_VIOLATION"
		res.Error = sErr.Error()
		res.DurationMs = time.Since(tStart).Milliseconds()
		res.CompletedAt = time.Now().UTC()
		return res, sErr
	}

	nodeResults := make(map[string]map[string]any, len(ordered))
	var rollbackStack []rollbackEntry

	runLIFORollback := func() {
		if len(rollbackStack) == 0 {
			return
		}
		res.RollbackExecuted = true
		rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for i := len(rollbackStack) - 1; i >= 0; i-- {
			entry := rollbackStack[i]
			if entry.cleanup != nil {
				if rbErr := entry.cleanup(rbCtx); rbErr != nil {
					res.ZeroResidueVerified = false
				}
			}
			res.RolledBackNodes = append(res.RolledBackNodes, entry.nodeID)
		}
	}

	gapConfirmed := false
	for _, node := range ordered {
		if err := ctx.Err(); err != nil {
			runLIFORollback()
			res.Status = "CANCELLED"
			res.Verdict = "CANCELLED"
			res.Error = err.Error()
			res.DurationMs = time.Since(tStart).Milliseconds()
			res.CompletedAt = time.Now().UTC()
			return res, err
		}

		// Evaluate `when` condition if present
		if strings.TrimSpace(node.When) != "" && !evaluateWhen(node.When, nodeResults) {
			res.Steps = append(res.Steps, StepResult{
				NodeID:          node.ID,
				ProbeID:         node.ProbeID,
				Status:          "SKIPPED",
				Verdict:         "CONDITION_NOT_MET",
				Skipped:         true,
				CleanupVerified: true,
			})
			continue
		}

		boundParams := bindNodeParams(node.Params, targetHost, targetPort, opts.APIprefix, opts.Vars, nodeResults)
		nodeHost := targetHost
		if h, ok := boundParams["target_host"].(string); ok && strings.TrimSpace(h) != "" {
			nodeHost = strings.TrimSpace(h)
		}
		nodePort := targetPort
		if p, ok := boundParams["target_port"].(int); ok && p > 0 {
			nodePort = p
		}

		// Per-node fail-closed scope check (prevents pivoted/discovered hosts escaping scope)
		if opts.ScopeChecker != nil {
			if sErr := opts.ScopeChecker(ctx, nodeHost, nodePort, requiresMutation); sErr != nil {
				runLIFORollback()
				res.Status = "ABORTED"
				res.Verdict = "SCOPE_VIOLATION"
				res.Error = fmt.Sprintf("node %s: %v", node.ID, sErr)
				res.DurationMs = time.Since(tStart).Milliseconds()
				res.CompletedAt = time.Now().UTC()
				return res, sErr
			}
		} else if nodePort == 5432 {
			runLIFORollback()
			sErr := fmt.Errorf("SCOPE_VIOLATION: node %s targeted forbidden port 5432", node.ID)
			res.Status = "ABORTED"
			res.Verdict = "SCOPE_VIOLATION"
			res.Error = sErr.Error()
			res.DurationMs = time.Since(tStart).Milliseconds()
			res.CompletedAt = time.Now().UTC()
			return res, sErr
		}

		stepStart := time.Now()
		probeRes, cleanupFn, execErr := opts.ProbeExecutor(ctx, node.ProbeID, nodeHost, boundParams)
		if cleanupFn != nil {
			rollbackStack = append(rollbackStack, rollbackEntry{nodeID: node.ID, cleanup: cleanupFn})
		}

		redacted := redactBoundInputs(boundParams)
		if execErr != nil {
			res.Steps = append(res.Steps, StepResult{
				NodeID:          node.ID,
				ProbeID:         node.ProbeID,
				Status:          "FAILED",
				Verdict:         "EXECUTION_ERROR",
				BoundInputs:     redacted,
				CleanupVerified: true,
				DurationMs:      time.Since(stepStart).Milliseconds(),
			})
			runLIFORollback()
			res.Status = "FAILED"
			res.Verdict = "FAILED"
			res.Error = fmt.Sprintf("node %s failed: %v", node.ID, execErr)
			res.DurationMs = time.Since(tStart).Milliseconds()
			res.CompletedAt = time.Now().UTC()
			return res, execErr
		}

		nodeResults[node.ID] = probeRes
		verdict, _ := probeRes["verdict"].(string)
		if verdict == "" {
			verdict, _ = probeRes["status"].(string)
		}
		if verdict == "" {
			verdict = "CONTROL_ENFORCED"
		}
		if verdict == "CONTROL_GAP_CONFIRMED" || verdict == "FAILED" || verdict == "VULNERABLE" {
			gapConfirmed = true
		}

		cleanupOK := true
		if cv, ok := probeRes["cleanup_verified"].(bool); ok {
			cleanupOK = cv
		}
		if !cleanupOK {
			res.ZeroResidueVerified = false
		}

		res.Steps = append(res.Steps, StepResult{
			NodeID:          node.ID,
			ProbeID:         node.ProbeID,
			Status:          "COMPLETED",
			Verdict:         verdict,
			BoundInputs:     redacted,
			Evidence:        probeRes,
			CleanupVerified: cleanupOK,
			DurationMs:      time.Since(stepStart).Milliseconds(),
		})
	}

	if pb.SafetyTier == "controlled_canary_rollback" && len(rollbackStack) > 0 {
		runLIFORollback()
	}

	res.Status = "COMPLETED"
	if gapConfirmed {
		res.Verdict = "CONTROL_GAP_CONFIRMED"
	} else {
		res.Verdict = "CONTROL_ENFORCED"
	}
	res.DurationMs = time.Since(tStart).Milliseconds()
	res.CompletedAt = time.Now().UTC()
	return res, nil
}

func bindNodeParams(
	raw map[string]any,
	targetHost string,
	targetPort int,
	apiPrefix string,
	vars map[string]any,
	nodeResults map[string]map[string]any,
) map[string]any {
	out := make(map[string]any, len(raw)+3)
	for k, v := range raw {
		if strVal, ok := v.(string); ok {
			resolved := resolveTemplate(strVal, targetHost, targetPort, apiPrefix, vars, nodeResults)
			if k == "target_port" {
				if parsedPort, err := strconv.Atoi(strings.TrimSpace(resolved)); err == nil {
					out[k] = parsedPort
					continue
				}
			}
			out[k] = resolved
		} else {
			out[k] = v
		}
	}

	if existingHost, ok := out["target_host"].(string); !ok || strings.TrimSpace(existingHost) == "" {
		if strings.TrimSpace(targetHost) != "" {
			out["target_host"] = strings.TrimSpace(targetHost)
		}
	}

	hasValidPort := false
	if existingPort, exists := out["target_port"]; exists {
		switch p := existingPort.(type) {
		case int:
			if p > 0 {
				hasValidPort = true
			}
		case int64:
			if p > 0 {
				out["target_port"] = int(p)
				hasValidPort = true
			}
		case float64:
			if p > 0 {
				out["target_port"] = int(p)
				hasValidPort = true
			}
		case string:
			if parsedPort, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && parsedPort > 0 {
				out["target_port"] = parsedPort
				hasValidPort = true
			}
		}
	}
	if !hasValidPort && targetPort > 0 {
		out["target_port"] = targetPort
	}

	if existingPrefix, ok := out["api_prefix"].(string); !ok || strings.TrimSpace(existingPrefix) == "" {
		if strings.TrimSpace(apiPrefix) != "" {
			out["api_prefix"] = strings.TrimSpace(apiPrefix)
		}
	}

	return out
}

func resolveTemplate(
	tmpl string,
	targetHost string,
	targetPort int,
	apiPrefix string,
	vars map[string]any,
	nodeResults map[string]map[string]any,
) string {
	return rePlaceholder.ReplaceAllStringFunc(tmpl, func(match string) string {
		sub := rePlaceholder.FindStringSubmatch(match)
		if len(sub) < 2 {
			return ""
		}
		expr := sub[1]
		switch expr {
		case "scope.target_host":
			return targetHost
		case "scope.target_port":
			return fmt.Sprintf("%d", targetPort)
		case "scope.api_prefix":
			return apiPrefix
		}
		if strings.HasPrefix(expr, "vars.") && vars != nil {
			key := strings.TrimPrefix(expr, "vars.")
			if val, ok := vars[key]; ok && val != nil {
				return fmt.Sprintf("%v", val)
			}
			return ""
		}
		if strings.HasPrefix(expr, "nodes.") {
			parts := strings.Split(strings.TrimPrefix(expr, "nodes."), ".")
			if len(parts) >= 2 {
				nRes, ok := nodeResults[parts[0]]
				if !ok {
					return ""
				}
				return lookupPath(nRes, parts[1:])
			}
		}
		return ""
	})
}

func lookupPath(cur any, path []string) string {
	for _, seg := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		val, exists := m[seg]
		if !exists {
			return ""
		}
		cur = val
	}
	if cur == nil {
		return ""
	}
	return fmt.Sprintf("%v", cur)
}

func evaluateWhen(expr string, nodeResults map[string]map[string]any) bool {
	orParts := strings.Split(expr, "||")
	for _, orClause := range orParts {
		andParts := strings.Split(strings.TrimSpace(orClause), "&&")
		allTrue := true
		for _, clause := range andParts {
			if !evalSingleClause(strings.TrimSpace(clause), nodeResults) {
				allTrue = false
				break
			}
		}
		if allTrue {
			return true
		}
	}
	return false
}

func evalSingleClause(clause string, nodeResults map[string]map[string]any) bool {
	op := "=="
	if strings.Contains(clause, "!=") {
		op = "!="
	} else if !strings.Contains(clause, "==") {
		return false
	}
	parts := strings.SplitN(clause, op, 2)
	lhs := strings.TrimSpace(parts[0])
	rhs := strings.Trim(strings.TrimSpace(parts[1]), `"'`)

	var actual string
	if strings.HasPrefix(lhs, "nodes.") {
		segs := strings.Split(strings.TrimPrefix(lhs, "nodes."), ".")
		if len(segs) >= 2 {
			if nr, ok := nodeResults[segs[0]]; ok {
				actual = lookupPath(nr, segs[1:])
			}
		}
	}
	if op == "==" {
		return actual == rhs
	}
	return actual != rhs
}

func redactBoundInputs(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if webprobe.IsSensitiveWorkflowVar(k) {
			out[k] = "[REDACTED]"
		} else {
			out[k] = v
		}
	}
	return out
}
