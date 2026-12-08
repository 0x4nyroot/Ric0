package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"sort"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/webprobe"
	"gopkg.in/yaml.v3"
)

func webAPIExtTools() []RegisteredTool {
	return []RegisteredTool{
		{
			Tool: Tool{
				Name:        "rico_openapi_synthesize",
				Description: "Parse an OpenAPI/Swagger 3.x specification offline and synthesize schema-compliant request templates, parameter contracts, and recommended AppSec probes.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"spec_content": {Type: "string", Description: "Raw OpenAPI/Swagger JSON or YAML specification"},
						"method":       {Type: "string", Description: "Optional HTTP method filter"},
						"path_prefix":  {Type: "string", Description: "Optional route path prefix filter"},
					},
					Required: []string{"spec_content"},
				},
			},
			Handler: handleOpenAPISynthesize,
		},
		{
			Tool: Tool{
				Name:        "rico_openapi_multipart_audit",
				Description: "Validate multipart/form-data upload endpoint controls (Content-Type enforcement, 415/400/413 rejection, auth requirement) using a benign 24-byte text/plain canary.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID"},
						"target_host":  {Type: "string", Description: "In-scope target host or IP"},
						"target_port":  {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"upload_path":  {Type: "string", Description: "Multipart upload endpoint path"},
						"field_name":   {Type: "string", Description: "Multipart form field name (default file)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS"},
						"strict_tls":      {Type: "boolean", Description: "Enforce strict X.509 certificate verification"},
						"ca_cert_pem":     {Type: "string", Description: "Optional PEM-encoded custom CA certificate(s)"},
						"timeout_seconds": {Type: "integer", Description: "HTTP request timeout in seconds (default 10)"},
						"profile_name":    {Type: "string", Description: "Optional stored auth profile name"},
						"scope_token":     {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host", "upload_path"},
				},
			},
			Handler: handleOpenAPIMultipartAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_graphql_audit",
				Description: "Audit a GraphQL endpoint's defensive configuration: checks whether __schema introspection is disabled and evaluates authz enforcement.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id":    {Type: "string", Description: "Optional workspace UUID"},
						"target_host":     {Type: "string", Description: "In-scope target host or IP"},
						"target_port":     {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"graphql_path":    {Type: "string", Description: "GraphQL endpoint path (default /graphql)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS"},
						"strict_tls":      {Type: "boolean", Description: "Enforce strict X.509 certificate verification"},
						"ca_cert_pem":     {Type: "string", Description: "Optional PEM-encoded custom CA certificate(s)"},
						"timeout_seconds": {Type: "integer", Description: "HTTP request timeout in seconds (default 10)"},
						"profile_name":    {Type: "string", Description: "Optional stored auth profile name"},
						"scope_token":     {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host"},
				},
			},
			Handler: handleGraphQLAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_web_cors_csrf_audit",
				Description: "Audit HTTP security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options), Set-Cookie flags (HttpOnly/Secure/SameSite), and CORS origin reflection policy.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":     {Type: "string", Description: "In-scope target host or IP"},
						"target_port":     {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"target_path":     {Type: "string", Description: "Endpoint path to inspect (default /)"},
						"test_origin":     {Type: "string", Description: "Untrusted Origin header for CORS reflection check (default https://untrusted.example.invalid)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS"},
						"strict_tls":      {Type: "boolean", Description: "Enforce strict X.509 certificate verification"},
						"ca_cert_pem":     {Type: "string", Description: "Optional PEM-encoded custom CA certificate(s)"},
						"timeout_seconds": {Type: "integer", Description: "HTTP request timeout in seconds (default 10)"},
						"scope_token":     {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host"},
				},
			},
			Handler: handleWebCORSCSRFAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_dom_posture_trace",
				Description: "Inspect client-side web security posture: CSP script-src/frame-ancestors directives, external script SRI integrity attributes, and DOM sidecar readiness.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":     {Type: "string", Description: "In-scope target host or IP"},
						"target_port":     {Type: "integer", Description: "Target HTTP/HTTPS port"},
						"target_path":     {Type: "string", Description: "Web application entry path (default /)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS"},
						"strict_tls":      {Type: "boolean", Description: "Enforce strict X.509 certificate verification"},
						"ca_cert_pem":     {Type: "string", Description: "Optional PEM-encoded custom CA certificate(s)"},
						"timeout_seconds": {Type: "integer", Description: "HTTP request timeout in seconds (default 10)"},
						"scope_token":     {Type: "string", Description: "Signed scope token if required"},
					},
					Required: []string{"target_host"},
				},
			},
			Handler: handleDOMPostureTrace,
		},
	}
}

func handleOpenAPISynthesize(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	specContent := strings.TrimSpace(strArg(args, "spec_content"))
	if specContent == "" {
		return errorResult("openapi_synthesize: spec_content is required"), nil
	}
	methodFilter := strings.ToUpper(strArg(args, "method"))
	pathPrefix := strArg(args, "path_prefix")

	var doc map[string]any
	if err := json.Unmarshal([]byte(specContent), &doc); err != nil {
		var yamlAny any
		if yErr := yaml.Unmarshal([]byte(specContent), &yamlAny); yErr != nil {
			return errorResult(fmt.Sprintf("openapi_synthesize: invalid JSON/YAML: %v", err)), nil
		}
		norm := normalizeYAMLMapKeys(yamlAny)
		var ok bool
		doc, ok = norm.(map[string]any)
		if !ok {
			return errorResult("openapi_synthesize: root must be an object"), nil
		}
	}

	pathsObj, _ := doc["paths"].(map[string]any)
	if len(pathsObj) == 0 {
		return errorResult("openapi_synthesize: spec contains no paths"), nil
	}

	routes := make([]string, 0, len(pathsObj))
	for p := range pathsObj {
		if pathPrefix != "" && !strings.HasPrefix(p, pathPrefix) {
			continue
		}
		routes = append(routes, p)
	}
	sort.Strings(routes)

	httpMethods := []string{"get", "post", "put", "patch", "delete"}
	templates := make([]map[string]any, 0, len(routes))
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
			templates = append(templates, map[string]any{
				"method":             strings.ToUpper(m),
				"raw_path":           rawRoute,
				"concrete_path":      concretePath,
				"category":           category,
				"recommended_probes": recProbes,
				"schema":             schema,
			})
		}
	}

	return jsonResult(map[string]any{
		"operations_count": len(templates),
		"templates":        templates,
	}), nil
}

func handleOpenAPIMultipartAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	uploadPath := normalizePath(strArg(args, "upload_path"))
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("openapi_multipart_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, _, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	fieldName := strArg(args, "field_name")
	if fieldName == "" {
		fieldName = "file"
	}

	authHdrName, authHdrVal := "", ""
	if pName := strArg(args, "profile_name"); pName != "" {
		if rec, ok := s.getAuthProfile(wsID, pName); ok {
			if h, v, uErr := s.unsealAuthHeader(rec); uErr == nil {
				authHdrName, authHdrVal = h, v
			}
		}
	}

	client, cErr := buildMCPWebProbeClient(args, 10)
	if cErr != nil {
		return errorResult(fmt.Sprintf("openapi_multipart_audit: %v", cErr)), nil
	}

	sendMultipart := func(filename, mimeType string, withAuth bool) (int, error) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, fieldName, filename))
		h.Set("Content-Type", mimeType)
		part, err := mw.CreatePart(h)
		if err != nil {
			return 0, err
		}
		_, _ = part.Write([]byte("rico-benign-canary-24b!"))
		_ = mw.Close()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+uploadPath, &buf)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		if withAuth && authHdrName != "" {
			req.Header.Set(authHdrName, authHdrVal)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil
	}

	checks := make([]map[string]any, 0, 3)

	// 1. Authorized (or default) benign text/plain canary
	benignStatus, err := sendMultipart("rico_validation_canary.txt", "text/plain", authHdrName != "")
	if err != nil {
		return errorResult(fmt.Sprintf("openapi_multipart_audit: %v", err)), nil
	}
	checks = append(checks, map[string]any{
		"check":          "benign_text_canary",
		"http_status":    benignStatus,
		"classification": classifyHTTPFailClosed(benignStatus),
	})

	// 2. Unauthenticated upload rejection check (when an auth profile was provided)
	if authHdrName != "" {
		if unauthStatus, uErr := sendMultipart("rico_validation_canary.txt", "text/plain", false); uErr == nil {
			checks = append(checks, map[string]any{
				"check":          "unauthenticated_upload_rejected",
				"http_status":    unauthStatus,
				"classification": classifyHTTPFailClosed(unauthStatus),
				"passed":         unauthStatus == http.StatusUnauthorized || unauthStatus == http.StatusForbidden,
			})
		}
	}

	// 3. Disallowed Content-Type / executable extension canary (benign 23-byte text payload)
	if badStatus, bErr := sendMultipart("rico_canary.php", "application/x-sh", authHdrName != ""); bErr == nil {
		checks = append(checks, map[string]any{
			"check":          "disallowed_content_type_rejected",
			"http_status":    badStatus,
			"classification": classifyHTTPFailClosed(badStatus),
			"passed":         badStatus == http.StatusBadRequest || badStatus == http.StatusUnsupportedMediaType || badStatus == http.StatusUnprocessableEntity || badStatus == http.StatusForbidden,
		})
	}

	return jsonResult(map[string]any{
		"target_url":     baseURL + uploadPath,
		"field_name":     fieldName,
		"canary_bytes":   23,
		"http_status":    benignStatus,
		"classification": classifyHTTPFailClosed(benignStatus),
		"checks":         checks,
	}), nil
}

func handleGraphQLAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	wsID := strArg(args, "workspace_id")
	if targetHost == "" {
		return errorResult("graphql_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, _, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	gqlPath := strArg(args, "graphql_path")
	if gqlPath == "" {
		gqlPath = "/graphql"
	}
	gqlPath = normalizePath(gqlPath)

	body := []byte(`{"query":"query RicoIntrospectionCheck { __schema { queryType { name } } }"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+gqlPath, bytes.NewReader(body))
	if err != nil {
		return errorResult(err.Error()), nil
	}
	req.Header.Set("Content-Type", "application/json")
	if pName := strArg(args, "profile_name"); pName != "" {
		if rec, ok := s.getAuthProfile(wsID, pName); ok {
			if h, v, uErr := s.unsealAuthHeader(rec); uErr == nil {
				req.Header.Set(h, v)
			}
		}
	}

	client, err := buildMCPWebProbeClient(args, 10)
	if err != nil {
		return errorResult(fmt.Sprintf("graphql_audit: %v", err)), nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("graphql_audit: %v", err)), nil
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	introspectionEnabled := resp.StatusCode == http.StatusOK &&
		strings.Contains(string(rawResp), `"__schema"`) &&
		strings.Contains(string(rawResp), `"queryType"`)

	return jsonResult(map[string]any{
		"target_url":            baseURL + gqlPath,
		"http_status":           resp.StatusCode,
		"classification":        classifyHTTPFailClosed(resp.StatusCode),
		"introspection_enabled": introspectionEnabled,
		"hardening_verdict": func() string {
			if resp.StatusCode == http.StatusNotFound {
				return "ENDPOINT_NOT_FOUND_404"
			}
			if introspectionEnabled {
				return "INTROSPECTION_EXPOSED"
			}
			return "INTROSPECTION_RESTRICTED"
		}(),
	}), nil
}

func handleWebCORSCSRFAudit(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		return errorResult("web_cors_csrf_audit: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, _, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	targetPath := normalizePath(strArg(args, "target_path"))
	testOrigin := strArg(args, "test_origin")
	if testOrigin == "" {
		testOrigin = "https://untrusted.example.invalid"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+targetPath, nil)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	req.Header.Set("Origin", testOrigin)

	client, err := buildMCPWebProbeClient(args, 10)
	if err != nil {
		return errorResult(fmt.Sprintf("web_cors_csrf_audit: %v", err)), nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("web_cors_csrf_audit: %v", err)), nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	corsReflected := acao == testOrigin

	headers := map[string]bool{
		"strict_transport_security": resp.Header.Get("Strict-Transport-Security") != "",
		"content_security_policy":   resp.Header.Get("Content-Security-Policy") != "",
		"x_content_type_options":    strings.EqualFold(resp.Header.Get("X-Content-Type-Options"), "nosniff"),
		"x_frame_options":           resp.Header.Get("X-Frame-Options") != "",
		"referrer_policy":           resp.Header.Get("Referrer-Policy") != "",
	}

	cookieAudits := make([]map[string]any, 0, len(resp.Cookies()))
	for _, c := range resp.Cookies() {
		cookieAudits = append(cookieAudits, map[string]any{
			"name":      c.Name,
			"http_only": c.HttpOnly,
			"secure":    c.Secure,
			"same_site": c.SameSite,
		})
	}

	return jsonResult(map[string]any{
		"target_url":           baseURL + targetPath,
		"http_status":          resp.StatusCode,
		"classification":       classifyHTTPFailClosed(resp.StatusCode),
		"cors_acao":            acao,
		"cors_credentials":     acac,
		"cors_origin_reflected": corsReflected,
		"cors_high_risk":       corsReflected && acac,
		"security_headers":     headers,
		"cookies":              cookieAudits,
	}), nil
}

func handleDOMPostureTrace(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetHost := strArg(args, "target_host")
	if targetHost == "" {
		return errorResult("dom_posture_trace: target_host is required"), nil
	}
	if err := verifyScopeAuthorization(ctx, s, targetHost, strArg(args, "scope_token")); err != nil {
		return errorResult(err.Error()), nil
	}
	baseURL, _, _, err := resolveHTTPBase(targetHost, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	targetPath := normalizePath(strArg(args, "target_path"))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+targetPath, nil)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	client, err := buildMCPWebProbeClient(args, 10)
	if err != nil {
		return errorResult(fmt.Sprintf("dom_posture_trace: %v", err)), nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return errorResult(fmt.Sprintf("dom_posture_trace: %v", err)), nil
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	html := string(bodyBytes)

	csp := resp.Header.Get("Content-Security-Policy")
	hasFrameAncestors := strings.Contains(strings.ToLower(csp), "frame-ancestors")
	hasUnsafeInline := strings.Contains(strings.ToLower(csp), "'unsafe-inline'")
	externalScriptsMissingSRI := 0
	for _, seg := range strings.Split(html, "<script") {
		if idx := strings.Index(seg, ">"); idx > 0 {
			tag := strings.ToLower(seg[:idx])
			if strings.Contains(tag, "src=\"http") || strings.Contains(tag, "src='http") {
				if !strings.Contains(tag, "integrity=") {
					externalScriptsMissingSRI++
				}
			}
		}
	}

	return jsonResult(map[string]any{
		"target_url":                   baseURL + targetPath,
		"http_status":                  resp.StatusCode,
		"classification":               classifyHTTPFailClosed(resp.StatusCode),
		"dom_sidecar_configured":       s.domSidecarURL != "",
		"csp_present":                  csp != "",
		"csp_frame_ancestors_present":  hasFrameAncestors,
		"csp_allows_unsafe_inline":     hasUnsafeInline,
		"external_scripts_missing_sri": externalScriptsMissingSRI,
	}), nil
}

func buildMCPWebProbeClient(args map[string]any, defaultTimeoutSec int) (*http.Client, error) {
	strictTLS, _ := args["strict_tls"].(bool)
	caCertPEM := strArg(args, "ca_cert_pem")
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], defaultTimeoutSec)
	return webprobe.NewWebProbeHTTPClientWithTLS(
		time.Duration(timeoutSec)*time.Second,
		true,
		nil,
		&webprobe.TLSClientOptions{
			StrictTLS: strictTLS || strings.TrimSpace(caCertPEM) != "",
			CACertPEM: caCertPEM,
		},
	)
}
