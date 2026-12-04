package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/rric00/control-plane/internal/playbook"
	"github.com/rric00/control-plane/internal/webprobe"
	"gopkg.in/yaml.v3"
)

func handlePlaybookInfo(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	pbID := strings.TrimSpace(strArg(args, "playbook_id"))
	if pbID == "" {
		return errorResult("playbook_info: playbook_id is required"), nil
	}

	pbs, err := loadPlaybooksCatalog(s.projectRoot)
	if err != nil {
		return errorResult(fmt.Sprintf("playbook_info: %v", err)), nil
	}

	var found *playbook.Playbook
	for _, pb := range pbs {
		if strings.EqualFold(pb.PlaybookID, pbID) {
			found = pb
			break
		}
	}
	if found == nil {
		return errorResult(fmt.Sprintf("playbook_info: playbook_id %q not found", pbID)), nil
	}

	ordered, orderErr := playbook.TopologicalOrder(found)
	topoIDs := make([]string, 0, len(ordered))
	for _, n := range ordered {
		topoIDs = append(topoIDs, n.ID)
	}

	out := map[string]any{
		"playbook":          found,
		"topological_order": topoIDs,
		"dag_valid":         orderErr == nil,
	}
	if orderErr != nil {
		out["dag_error"] = orderErr.Error()
	}

	return jsonResult(out), nil
}

func handlePlaybookValidate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	yamlContent := strArg(args, "yaml_content")
	if strings.TrimSpace(yamlContent) == "" {
		return errorResult("playbook_validate: yaml_content is required"), nil
	}

	pb, err := playbook.ParsePlaybookYAML([]byte(yamlContent))
	if err != nil {
		return jsonResult(map[string]any{
			"valid": false,
			"stage": "parse",
			"error": err.Error(),
		}), nil
	}

	if err := playbook.ValidatePlaybook(pb); err != nil {
		return jsonResult(map[string]any{
			"valid":       false,
			"stage":       "validate",
			"playbook_id": pb.PlaybookID,
			"error":       err.Error(),
		}), nil
	}

	ordered, err := playbook.TopologicalOrder(pb)
	if err != nil {
		return jsonResult(map[string]any{
			"valid":       false,
			"stage":       "topological_sort",
			"playbook_id": pb.PlaybookID,
			"error":       err.Error(),
		}), nil
	}

	orderIDs := make([]string, 0, len(ordered))
	for _, n := range ordered {
		orderIDs = append(orderIDs, n.ID)
	}

	return jsonResult(map[string]any{
		"valid":             true,
		"playbook_id":       pb.PlaybookID,
		"name":              pb.Name,
		"safety_tier":       pb.SafetyTier,
		"rollback_policy":   pb.RollbackPolicy,
		"node_count":        len(pb.Nodes),
		"topological_order": orderIDs,
	}), nil
}

func handleOpenAPIInspect(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	specContent := strings.TrimSpace(strArg(args, "spec_content"))
	methodFilter := strings.ToUpper(strings.TrimSpace(strArg(args, "method")))
	pathFilter := strings.TrimSpace(strArg(args, "path_prefix"))
	if specContent == "" {
		return errorResult("openapi_inspect: spec_content (JSON or YAML OpenAPI/Swagger document) is required"), nil
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(specContent), &doc); err != nil {
		var yamlAny any
		if yErr := yaml.Unmarshal([]byte(specContent), &yamlAny); yErr != nil {
			return errorResult(fmt.Sprintf("openapi_inspect: invalid JSON/YAML OpenAPI document: %v", err)), nil
		}
		norm := normalizeYAMLMapKeys(yamlAny)
		var ok bool
		doc, ok = norm.(map[string]any)
		if !ok {
			return errorResult("openapi_inspect: root of OpenAPI document must be an object"), nil
		}
	}

	pathsObj, _ := doc["paths"].(map[string]any)
	if len(pathsObj) == 0 {
		return errorResult("openapi_inspect: OpenAPI document contains no paths"), nil
	}

	routes := make([]string, 0, len(pathsObj))
	for p := range pathsObj {
		if pathFilter != "" && !strings.HasPrefix(p, pathFilter) {
			continue
		}
		routes = append(routes, p)
	}
	sort.Strings(routes)

	httpMethods := []string{"get", "post", "put", "patch", "delete", "head", "options"}
	operations := make([]map[string]any, 0, len(routes))

	for _, rawRoute := range routes {
		pathItem, ok := pathsObj[rawRoute].(map[string]any)
		if !ok {
			continue
		}
		concretePath := webprobe.ConcreteOpenAPIPath(rawRoute)
		category, recProbes := webprobe.ClassifyAndRecommendProbes(concretePath)

		for _, m := range httpMethods {
			if methodFilter != "" && !strings.EqualFold(m, methodFilter) {
				continue
			}
			opMap, ok := pathItem[m].(map[string]any)
			if !ok {
				continue
			}
			schema := webprobe.ExtractOpenAPIOpSchema(doc, opMap)
			operations = append(operations, map[string]any{
				"raw_path":           rawRoute,
				"concrete_path":      concretePath,
				"method":             strings.ToUpper(m),
				"category":           category,
				"recommended_probes": recProbes,
				"schema":             schema,
			})
		}
	}

	return jsonResult(map[string]any{
		"openapi":         doc["openapi"],
		"swagger":         doc["swagger"],
		"operation_count": len(operations),
		"operations":      operations,
	}), nil
}

func normalizeYAMLMapKeys(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAMLMapKeys(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprintf("%v", k)] = normalizeYAMLMapKeys(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeYAMLMapKeys(val)
		}
		return out
	default:
		return v
	}
}
