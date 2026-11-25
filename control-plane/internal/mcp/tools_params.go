package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rric00/control-plane/internal/webprobe"
)

func marshalJSONNoEscapeHTML(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func validateProbeID(rawID string) (string, error) {
	cleanID := strings.TrimSpace(rawID)
	if cleanID == "" {
		return "", errors.New("plugin_id is required")
	}
	if len(cleanID) > 128 {
		return "", errors.New("plugin_id exceeds 128 characters")
	}
	if strings.HasPrefix(cleanID, "-") {
		return "", errors.New("plugin_id cannot start with '-'")
	}
	for i := 0; i < len(cleanID); i++ {
		c := cleanID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return "", fmt.Errorf("plugin_id contains disallowed character %q", c)
		}
	}
	return cleanID, nil
}

func hasHTTPControlOrSpace(s string) bool {
	return webprobe.HasHTTPControlOrSpace(s)
}

func hasCRLFOrCtrl(s string) bool {
	return webprobe.HasCRLFOrCtrl(s)
}

func parsePortArg(raw any) (int, bool, error) {
	if raw == nil {
		return 0, false, nil
	}
	var port int
	switch v := raw.(type) {
	case float64:
		if float64(int(v)) != v {
			return 0, false, errors.New("target_port must be an integer")
		}
		port = int(v)
	case int:
		port = v
	case int64:
		port = int(v)
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			return 0, false, errors.New("target_port must be an integer")
		}
		port = int(parsed)
	default:
		return 0, false, errors.New("target_port must be an integer")
	}
	if port < 1 || port > 65535 {
		return 0, false, errors.New("target_port must be between 1 and 65535")
	}
	return port, true, nil
}

func parseStringArrayArg(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			trimmed := strings.TrimSpace(item)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("array elements must be strings")
			}
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected array of strings")
	}
}

func parseProbeParamsMap(raw any) (map[string]any, error) {
	merged := make(map[string]any)
	switch v := raw.(type) {
	case nil:
		return merged, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return merged, nil
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			return nil, errors.New("parameters must be a valid JSON object")
		}
		for k, val := range obj {
			merged[k] = val
		}
		return merged, nil
	case map[string]any:
		for k, val := range v {
			merged[k] = val
		}
		return merged, nil
	default:
		return nil, errors.New("parameters must be a JSON string or object")
	}
}

func parseTimeoutArg(raw any, defaultSec int) int {
	if raw == nil {
		return defaultSec
	}
	switch v := raw.(type) {
	case float64:
		if v > 0 {
			return int(v)
		}
	case int:
		if v > 0 {
			return v
		}
	case int64:
		if v > 0 {
			return int(v)
		}
	}
	return defaultSec
}

func mergeProbeRuntimeParams(args map[string]any, targetHost string) (string, map[string]any, error) {
	merged, err := parseProbeParamsMap(args["parameters"])
	if err != nil {
		return "", nil, err
	}

	if existingPort, exists := merged["target_port"]; exists {
		port, ok, err := parsePortArg(existingPort)
		if err != nil {
			return "", nil, err
		}
		if ok {
			merged["target_port"] = port
		}
	} else if port, ok, err := parsePortArg(args["target_port"]); err != nil {
		return "", nil, err
	} else if ok {
		merged["target_port"] = port
	}

	for _, key := range []string{"target_path", "target_path_b", "api_prefix"} {
		if rawVal, exists := merged[key]; exists && rawVal != nil {
			s, ok := rawVal.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if hasHTTPControlOrSpace(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
			}
			if trimmed == "" {
				delete(merged, key)
			} else {
				merged[key] = trimmed
			}
			continue
		}
		if rawTop, ok := args[key]; ok && rawTop != nil {
			s, ok := rawTop.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if hasHTTPControlOrSpace(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
			}
			if trimmed != "" {
				merged[key] = trimmed
			}
		}
	}

	for _, key := range []string{"target_file_1", "target_file_2", "target_reg_subkey"} {
		if rawVal, exists := merged[key]; exists && rawVal != nil {
			s, ok := rawVal.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				delete(merged, key)
			} else {
				merged[key] = trimmed
			}
			continue
		}
		if rawTop, ok := args[key]; ok && rawTop != nil {
			s, ok := rawTop.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				merged[key] = trimmed
			}
		}
	}

	for _, key := range []string{
		"auth_token", "auth_token_a", "auth_token_b",
		"auth_header", "auth_header_a", "auth_header_b",
		"cookie", "cookie_a", "cookie_b",
	} {
		rawVal, exists := merged[key]
		if !exists || rawVal == nil {
			rawVal = args[key]
		}
		if rawVal == nil {
			continue
		}
		s, ok := rawVal.(string)
		if !ok {
			return "", nil, fmt.Errorf("%s must be a string", key)
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			delete(merged, key)
			continue
		}
		if strings.HasPrefix(key, "auth_token") {
			if hasHTTPControlOrSpace(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
			}
		} else {
			if hasCRLFOrCtrl(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid CR/LF or control characters", key)
			}
			if strings.HasPrefix(key, "auth_header") && !strings.Contains(trimmed, ":") {
				return "", nil, fmt.Errorf("%s must be in 'Header-Name: value' format", key)
			}
		}
		merged[key] = trimmed
	}

	rawTLS, hasTLS := merged["use_tls"]
	if !hasTLS || rawTLS == nil {
		rawTLS = args["use_tls"]
	}
	if rawTLS != nil {
		b, ok := rawTLS.(bool)
		if !ok {
			return "", nil, fmt.Errorf("use_tls must be a boolean")
		}
		merged["use_tls"] = b
	}

	rawTS, hasTS := merged["timeout_sec"]
	if !hasTS || rawTS == nil {
		rawTS = args["timeout_sec"]
	}
	if rawTS != nil {
		ts := parseTimeoutArg(rawTS, 0)
		if ts < 1 || ts > 60 {
			return "", nil, fmt.Errorf("timeout_sec must be between 1 and 60")
		}
		merged["timeout_sec"] = ts
	}

	if rawMeth, exists := merged["http_method"]; !exists || rawMeth == nil {
		rawMeth = args["http_method"]
		if rawMeth != nil {
			merged["http_method"] = rawMeth
		}
	}
	if rawMeth, exists := merged["http_method"]; exists && rawMeth != nil {
		ms, ok := rawMeth.(string)
		if !ok {
			return "", nil, fmt.Errorf("http_method must be a string")
		}
		up := strings.ToUpper(strings.TrimSpace(ms))
		if up == "" {
			delete(merged, "http_method")
		} else {
			switch up {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
				merged["http_method"] = up
			default:
				return "", nil, fmt.Errorf("http_method %q must be one of GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS", up)
			}
		}
	}

	for _, key := range []string{"param_name", "json_field", "content_type", "callback_host", "callback_bind_host", "callback_url", "ws_origin"} {
		rawVal, exists := merged[key]
		if !exists || rawVal == nil {
			rawVal = args[key]
		}
		if rawVal == nil {
			continue
		}
		s, ok := rawVal.(string)
		if !ok {
			return "", nil, fmt.Errorf("%s must be a string", key)
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			delete(merged, key)
			continue
		}
		if hasHTTPControlOrSpace(trimmed) {
			return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
		}
		merged[key] = trimmed
	}

	rawBodyTmpl, existsBT := merged["body_template"]
	if !existsBT || rawBodyTmpl == nil {
		rawBodyTmpl = args["body_template"]
	}
	if rawBodyTmpl != nil {
		s, ok := rawBodyTmpl.(string)
		if !ok {
			return "", nil, fmt.Errorf("body_template must be a string")
		}
		trimmed := strings.TrimSpace(s)
		if hasCRLFOrCtrl(trimmed) {
			return "", nil, fmt.Errorf("body_template contains invalid CR/LF or control characters")
		}
		if trimmed != "" {
			merged["body_template"] = trimmed
		}
	}

	for _, ikey := range []struct {
		name string
		min  int
		max  int
	}{
		{"concurrency", 2, 16},
		{"samples", 2, 5},
		{"delay_threshold_ms", 500, 5000},
		{"wait_ms", 200, 5000},
		{"dom_sidecar_depth", 1, 5},
	} {
		rawV, exists := merged[ikey.name]
		if !exists || rawV == nil {
			rawV = args[ikey.name]
		}
		if rawV == nil {
			continue
		}
		iv := parseTimeoutArg(rawV, -1)
		if iv < ikey.min || iv > ikey.max {
			return "", nil, fmt.Errorf("%s must be between %d and %d", ikey.name, ikey.min, ikey.max)
		}
		merged[ikey.name] = iv
	}

	for _, key := range []string{"oast_nonce", "oast_callback_url", "canary_prefix", "ad_domain", "k8s_namespace", "cloud_provider", "cloud_region", "grpc_service"} {
		rawVal, exists := merged[key]
		if !exists || rawVal == nil {
			rawVal = args[key]
		}
		if rawVal == nil {
			continue
		}
		s, ok := rawVal.(string)
		if !ok {
			return "", nil, fmt.Errorf("%s must be a string", key)
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			delete(merged, key)
			continue
		}
		if len(trimmed) > 256 {
			return "", nil, fmt.Errorf("%s exceeds 256 characters", key)
		}
		if hasHTTPControlOrSpace(trimmed) {
			return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
		}
		merged[key] = trimmed
	}

	if rawDN, existsDN := merged["ldap_base_dn"]; !existsDN || rawDN == nil {
		if topDN := args["ldap_base_dn"]; topDN != nil {
			merged["ldap_base_dn"] = topDN
		}
	}
	if rawDN, existsDN := merged["ldap_base_dn"]; existsDN && rawDN != nil {
		s, ok := rawDN.(string)
		if !ok {
			return "", nil, fmt.Errorf("ldap_base_dn must be a string")
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			delete(merged, "ldap_base_dn")
		} else {
			if len(trimmed) > 256 || hasCRLFOrCtrl(trimmed) {
				return "", nil, fmt.Errorf("ldap_base_dn contains invalid characters or exceeds 256 chars")
			}
			merged["ldap_base_dn"] = trimmed
		}
	}

	rawMut, hasMut := merged["allow_controlled_mutation"]
	if !hasMut || rawMut == nil {
		rawMut = args["allow_controlled_mutation"]
	}
	if rawMut != nil {
		b, ok := rawMut.(bool)
		if !ok {
			return "", nil, fmt.Errorf("allow_controlled_mutation must be a boolean")
		}
		merged["allow_controlled_mutation"] = b
	}

	if targetHost != "" {
		if _, hasHost := merged["target_host"]; !hasHost {
			if _, topHostProvided := args["target_host"]; topHostProvided || targetHost != "127.0.0.1" {
				merged["target_host"] = targetHost
			}
		}
	}

	if len(merged) == 0 {
		return "", nil, nil
	}
	encoded, err := marshalJSONNoEscapeHTML(merged)
	if err != nil {
		return "", nil, fmt.Errorf("failed encoding runtime parameters: %w", err)
	}
	return encoded, merged, nil
}
