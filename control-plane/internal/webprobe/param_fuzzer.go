package webprobe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/url"
	"strings"
)

// SupportedParamLocations lists every HTTP surface supported by Multi-Position Fuzzing & Exploitation.
var SupportedParamLocations = []string{
	"query",
	"form",
	"json_body",
	"graphql_vars",
	"header",
	"cookie",
	"multipart",
	"path_segment",
}

// IsValidParamLocation checks whether loc is one of the 8 supported injection surfaces.
func IsValidParamLocation(loc string) bool {
	l := strings.ToLower(strings.TrimSpace(loc))
	for _, s := range SupportedParamLocations {
		if l == s {
			return true
		}
	}
	return false
}

// DiscoverJSONLeafPaths returns sorted dot-delimited leaf field paths inside a JSON object.
func DiscoverJSONLeafPaths(rawJSON string) []string {
	var doc any
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return nil
	}
	var out []string
	var walk func(prefix string, val any)
	walk = func(prefix string, val any) {
		switch typed := val.(type) {
		case map[string]any:
			for k, v := range typed {
				nxt := k
				if prefix != "" {
					nxt = prefix + "." + k
				}
				walk(nxt, v)
			}
		case []any:
			if len(typed) > 0 {
				walk(prefix+".0", typed[0])
			}
		default:
			if prefix != "" {
				out = append(out, prefix)
			}
		}
	}
	walk("", doc)
	return out
}

// InjectParamAtLocation mutates any of the 8 HTTP parameter locations cleanly:
// query, form, json_body (including nested dot-paths), graphql_vars, header, cookie, multipart, path_segment.
func InjectParamAtLocation(
	basePath, loc, paramName, value, baseBody, contentType string,
) (reqPath string, reqHdrs map[string]string, reqBody string, err error) {
	loc = strings.ToLower(strings.TrimSpace(loc))
	if loc == "" {
		loc = "query"
	}
	hdrs := make(map[string]string)
	if contentType != "" {
		hdrs["Content-Type"] = contentType
	}

	switch loc {
	case "query", "header":
		return buildDiffRequest(basePath, loc, paramName, value, baseBody, contentType)

	case "form":
		vals := url.Values{}
		if strings.TrimSpace(baseBody) != "" {
			if parsed, pErr := url.ParseQuery(baseBody); pErr == nil {
				vals = parsed
			}
		}
		vals.Set(paramName, value)
		hdrs["Content-Type"] = "application/x-www-form-urlencoded"
		return basePath, hdrs, vals.Encode(), nil

	case "json_body":
		root := make(map[string]any)
		if strings.TrimSpace(baseBody) != "" {
			if jErr := json.Unmarshal([]byte(baseBody), &root); jErr != nil {
				return "", nil, "", fmt.Errorf("base_body must be valid JSON object: %w", jErr)
			}
		}
		setNestedJSONKey(root, strings.Split(paramName, "."), value)
		b, mErr := json.Marshal(root)
		if mErr != nil {
			return "", nil, "", mErr
		}
		if hdrs["Content-Type"] == "" {
			hdrs["Content-Type"] = "application/json"
		}
		return basePath, hdrs, string(b), nil

	case "graphql_vars":
		payload := map[string]any{
			"query":     `query($v: String) { node(id: $v) { id } }`,
			"variables": map[string]any{paramName: value},
		}
		if strings.TrimSpace(baseBody) != "" {
			var existing map[string]any
			if jErr := json.Unmarshal([]byte(baseBody), &existing); jErr == nil {
				if q, ok := existing["query"]; ok {
					payload["query"] = q
				}
				if op, ok := existing["operationName"]; ok {
					payload["operationName"] = op
				}
				if vars, ok := existing["variables"].(map[string]any); ok {
					cp := make(map[string]any, len(vars)+1)
					for k, v := range vars {
						cp[k] = v
					}
					cp[paramName] = value
					payload["variables"] = cp
				}
			}
		}
		b, mErr := json.Marshal(payload)
		if mErr != nil {
			return "", nil, "", mErr
		}
		hdrs["Content-Type"] = "application/json"
		return basePath, hdrs, string(b), nil

	case "cookie":
		if HasCRLFOrCtrl(value) || HasCRLFOrCtrl(paramName) {
			return "", nil, "", fmt.Errorf("cookie name/value contains unsafe control characters")
		}
		hdrs["Cookie"] = fmt.Sprintf("%s=%s", paramName, value)
		return basePath, hdrs, baseBody, nil

	case "multipart":
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		if strings.TrimSpace(baseBody) != "" {
			var extra map[string]string
			if jErr := json.Unmarshal([]byte(baseBody), &extra); jErr == nil {
				for k, v := range extra {
					if k != paramName {
						_ = mw.WriteField(k, v)
					}
				}
			}
		}
		if wErr := mw.WriteField(paramName, value); wErr != nil {
			return "", nil, "", wErr
		}
		if cErr := mw.Close(); cErr != nil {
			return "", nil, "", cErr
		}
		hdrs["Content-Type"] = mw.FormDataContentType()
		return basePath, hdrs, buf.String(), nil

	case "path_segment":
		escaped := url.PathEscape(value)
		token := "{" + paramName + "}"
		if strings.Contains(basePath, token) {
			return strings.ReplaceAll(basePath, token, escaped), hdrs, baseBody, nil
		}
		trimmed := strings.TrimSuffix(basePath, "/")
		return trimmed + "/" + escaped, hdrs, baseBody, nil

	default:
		return "", nil, "", fmt.Errorf("unsupported param_location %q", loc)
	}
}

func setNestedJSONKey(root map[string]any, path []string, value string) {
	if len(path) == 0 {
		return
	}
	if len(path) == 1 {
		root[path[0]] = value
		return
	}
	head := path[0]
	child, ok := root[head].(map[string]any)
	if !ok {
		child = make(map[string]any)
		root[head] = child
	}
	setNestedJSONKey(child, path[1:], value)
}
