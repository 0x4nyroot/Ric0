package mcp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxDiscoveryBodyBytes = 512 * 1024
	maxDiscoveredRoutes   = 500
)

var (
	reAttrRoute  = regexp.MustCompile(`(?i)(?:href|src|action|data-url)\s*=\s*["']([^"'#?\s>]+(?:\?[^"'\s>]*)?)["']`)
	reJSRoute    = regexp.MustCompile(`["'](/(?:api|v[0-9]+|graphql|auth|oauth|admin|users?|webhook|upload|search|actuator|metrics|ws)[^"'\s\\<>]*)["']`)
	reSitemap    = regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
	reInputField = regexp.MustCompile(`(?i)<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']([a-zA-Z0-9_.-]{1,64})["']`)
)

type discoveredEndpoint struct {
	Path              string   `json:"path"`
	Methods           []string `json:"methods"`
	Sources           []string `json:"sources"`
	Category          string   `json:"category"`
	RecommendedProbes []string `json:"recommended_probes"`
	QueryParams       []string `json:"query_params,omitempty"`
	BodyFields        []string `json:"body_fields,omitempty"`
	ContentType       string   `json:"content_type,omitempty"`
	PreferredMethod   string   `json:"preferred_method,omitempty"`
}

type discoveryOptions struct {
	TargetHost   string
	TargetPort   int
	UseTLS       bool
	OpenAPIPath  string
	AuthToken    string
	AuthHeader   string
	Cookie       string
	MaxEndpoints int
	TimeoutSec   int
}

func parseDiscoveryOptions(args map[string]any) (discoveryOptions, error) {
	opts := discoveryOptions{
		TargetHost:   strings.TrimSpace(strArg(args, "target_host")),
		TargetPort:   80,
		MaxEndpoints: 100,
		TimeoutSec:   10,
	}
	if opts.TargetHost == "" {
		opts.TargetHost = "127.0.0.1"
	}

	if port, ok, err := parsePortArg(args["target_port"]); err != nil {
		return opts, err
	} else if ok {
		opts.TargetPort = port
	}

	if rawTLS, ok := args["use_tls"]; ok && rawTLS != nil {
		b, isBool := rawTLS.(bool)
		if !isBool {
			return opts, fmt.Errorf("use_tls must be a boolean")
		}
		opts.UseTLS = b
	} else if opts.TargetPort == 443 || opts.TargetPort == 8443 {
		opts.UseTLS = true
	}

	if rawOA := strings.TrimSpace(strArg(args, "openapi_path")); rawOA != "" {
		if hasHTTPControlOrSpace(rawOA) {
			return opts, fmt.Errorf("openapi_path contains invalid control or whitespace characters")
		}
		if !strings.HasPrefix(rawOA, "/") {
			rawOA = "/" + rawOA
		}
		opts.OpenAPIPath = rawOA
	}

	if tok := strings.TrimSpace(strArg(args, "auth_token")); tok != "" {
		if hasHTTPControlOrSpace(tok) {
			return opts, fmt.Errorf("auth_token contains invalid control or whitespace characters")
		}
		opts.AuthToken = tok
	}
	if ah := strings.TrimSpace(strArg(args, "auth_header")); ah != "" {
		if hasCRLFOrCtrl(ah) || !strings.Contains(ah, ":") {
			return opts, fmt.Errorf("auth_header must be 'Header-Name: value' without CR/LF characters")
		}
		opts.AuthHeader = ah
	}
	if ck := strings.TrimSpace(strArg(args, "cookie")); ck != "" {
		if hasCRLFOrCtrl(ck) {
			return opts, fmt.Errorf("cookie contains invalid CR/LF or control characters")
		}
		opts.Cookie = ck
	}

	if m, ok := args["max_endpoints"].(float64); ok && m > 0 {
		opts.MaxEndpoints = int(m)
		if opts.MaxEndpoints > maxDiscoveredRoutes {
			opts.MaxEndpoints = maxDiscoveredRoutes
		}
	}
	opts.TimeoutSec = parseTimeoutArg(args["timeout_seconds"], 10)
	return opts, nil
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

func hasCRLFOrCtrl(s string) bool {
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0x7f || (r < 0x20 && r != '\t') {
			return true
		}
	}
	return false
}

func newDiscoveryHTTPClient(opts discoveryOptions) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: time.Duration(opts.TimeoutSec) * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			ServerName:         opts.TargetHost,
			InsecureSkipVerify: true, // Discovery inspects self-signed / staging certs cleanly
		},
	}
	return &http.Client{
		Timeout:   time.Duration(opts.TimeoutSec) * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchDiscoveryPath(ctx context.Context, client *http.Client, opts discoveryOptions, reqPath string) (int, http.Header, []byte, error) {
	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	host := net.JoinHostPort(opts.TargetHost, strconv.Itoa(opts.TargetPort))
	fullURL := fmt.Sprintf("%s://%s%s", scheme, host, reqPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "Rric00-Endpoint-Discovery/1.0")
	req.Header.Set("Accept", "application/json, text/html, application/xml, text/plain, */*")
	if opts.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+opts.AuthToken)
	}
	if opts.AuthHeader != "" {
		parts := strings.SplitN(opts.AuthHeader, ":", 2)
		if len(parts) == 2 {
			req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
		}
	}
	if opts.Cookie != "" {
		req.Header.Set("Cookie", opts.Cookie)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBodyBytes))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, body, nil
}

func isStaticAssetNoise(p string) bool {
	lower := strings.ToLower(strings.SplitN(p, "?", 2)[0])
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".css", ".mp4", ".webp"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func normalizeCandidateRoute(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "javascript:") || strings.HasPrefix(trimmed, "mailto:") || strings.HasPrefix(trimmed, "data:") {
		return ""
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Path == "" {
			return ""
		}
		trimmed = u.RequestURI()
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if len(trimmed) > 384 || hasHTTPControlOrSpace(trimmed) || isStaticAssetNoise(trimmed) {
		return ""
	}
	return trimmed
}

func concreteOpenAPIPath(tpl string) string {
	var b strings.Builder
	inBrace := false
	var param strings.Builder
	for i := 0; i < len(tpl); i++ {
		ch := tpl[i]
		if ch == '{' {
			inBrace = true
			param.Reset()
			continue
		}
		if ch == '}' && inBrace {
			inBrace = false
			pname := strings.ToLower(param.String())
			if strings.Contains(pname, "uuid") {
				b.WriteString("00000000-0000-0000-0000-000000000001")
			} else if strings.Contains(pname, "slug") || strings.Contains(pname, "name") {
				b.WriteString("canary")
			} else {
				b.WriteString("1")
			}
			continue
		}
		if inBrace {
			param.WriteByte(ch)
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func appendUniqueString(slice []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}

func resolveOpenAPISchemaRef(doc map[string]any, node map[string]any, depth int) map[string]any {
	if node == nil || depth > 4 {
		return node
	}
	ref, _ := node["$ref"].(string)
	if ref == "" || !strings.HasPrefix(ref, "#/") {
		return node
	}
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = doc
	for _, seg := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return node
		}
		cur, ok = m[seg]
		if !ok {
			return node
		}
	}
	if resolved, ok := cur.(map[string]any); ok {
		return resolveOpenAPISchemaRef(doc, resolved, depth+1)
	}
	return node
}

func extractSchemaProperties(doc map[string]any, schemaMap map[string]any, depth int) []string {
	if schemaMap == nil || depth > 4 {
		return nil
	}
	resolved := resolveOpenAPISchemaRef(doc, schemaMap, depth)
	var fields []string
	if props, ok := resolved["properties"].(map[string]any); ok {
		for k := range props {
			fields = appendUniqueString(fields, k)
		}
	}
	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			if subMap, ok := sub.(map[string]any); ok {
				for _, f := range extractSchemaProperties(doc, subMap, depth+1) {
					fields = appendUniqueString(fields, f)
				}
			}
		}
	}
	sort.Strings(fields)
	return fields
}

func extractOpenAPIOpParams(doc map[string]any, opMap map[string]any) ([]string, []string, string) {
	var qParams []string
	var bFields []string
	var contentType string

	collectParamList := func(rawParams any) {
		plist, ok := rawParams.([]any)
		if !ok {
			return
		}
		for _, item := range plist {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pm = resolveOpenAPISchemaRef(doc, pm, 0)
			inLoc, _ := pm["in"].(string)
			name, _ := pm["name"].(string)
			switch strings.ToLower(strings.TrimSpace(inLoc)) {
			case "query":
				qParams = appendUniqueString(qParams, name)
			case "formdata":
				if contentType == "" {
					contentType = "application/x-www-form-urlencoded"
				}
				bFields = appendUniqueString(bFields, name)
			case "body":
				if schema, ok := pm["schema"].(map[string]any); ok {
					if contentType == "" {
						contentType = "application/json"
					}
					for _, f := range extractSchemaProperties(doc, schema, 0) {
						bFields = appendUniqueString(bFields, f)
					}
				}
			}
		}
	}

	collectParamList(opMap["parameters"])

	if reqBody, ok := opMap["requestBody"].(map[string]any); ok {
		reqBody = resolveOpenAPISchemaRef(doc, reqBody, 0)
		if contentMap, ok := reqBody["content"].(map[string]any); ok {
			for _, ctCandidate := range []string{"application/json", "application/x-www-form-urlencoded"} {
				mediaObj, ok := contentMap[ctCandidate].(map[string]any)
				if !ok {
					continue
				}
				if contentType == "" {
					contentType = ctCandidate
				}
				if schema, ok := mediaObj["schema"].(map[string]any); ok {
					for _, f := range extractSchemaProperties(doc, schema, 0) {
						bFields = appendUniqueString(bFields, f)
					}
				}
			}
		}
	}

	sort.Strings(qParams)
	sort.Strings(bFields)
	return qParams, bFields, contentType
}

func classifyAndRecommendProbes(route string) (string, []string) {
	lower := strings.ToLower(route)
	switch {
	case strings.Contains(lower, "graphql") || strings.Contains(lower, "graphiql"):
		return "graphql", []string{
			"plugin-appsec-076-graphql_introspection",
			"plugin-appsec-258-authz_graphql_field_duplication_dos",
			"plugin-appsec-291-graphql_fragment_cycle_dos",
			"plugin-appsec-292-graphql_mutation_over_get_csrf",
			"plugin-appsec-295-graphql_field_suggestion_schema_oracle",
		}
	case strings.Contains(lower, "grpc"):
		return "grpc", []string{
			"plugin-appsec-360-http2_grpc_alpn_frame_audit",
			"plugin-appsec-296-grpc_h2c_cleartext_upgrade",
			"plugin-appsec-297-grpc_status_message_trace_leak",
		}
	case strings.Contains(lower, "/ws") || strings.Contains(lower, "websocket") || strings.Contains(lower, "socket"):
		return "websocket", []string{
			"plugin-appsec-359-websocket_cswsh_frame_audit",
			"plugin-appsec-125-websocket_cswsh_origin",
			"plugin-appsec-126-websocket_unauth_handshake",
		}
	case strings.Contains(lower, "login") || strings.Contains(lower, "auth") || strings.Contains(lower, "token") || strings.Contains(lower, "oauth") || strings.Contains(lower, "sso"):
		return "auth", []string{
			"plugin-appsec-026-jwt_none_alg",
			"plugin-appsec-234-jwt_alg_hs384_hs512_confusion",
			"plugin-appsec-244-session_concurrent_token_rotation",
			"plugin-appsec-261-sqli_unicode_escape_json_waf_bypass",
			"plugin-appsec-267-nosql_mongodb_expr_operator",
		}
	case strings.Contains(lower, "redeem") || strings.Contains(lower, "coupon") || strings.Contains(lower, "checkout") || strings.Contains(lower, "transfer") || strings.Contains(lower, "claim"):
		return "transactional_race", []string{
			"plugin-appsec-356-concurrent_idempotency_race",
			"plugin-appsec-253-authz_negative_quantity_price_logic",
			"plugin-appsec-355-api_mass_assignment_nested_owner",
			"plugin-appsec-250-authz_json_patch_rfc6902_privesc",
		}
	case strings.Contains(lower, "admin") || strings.Contains(lower, "user") || strings.Contains(lower, "profile") || strings.Contains(lower, "account") || strings.Contains(lower, "order") || strings.Contains(lower, "payment") || strings.Contains(lower, "fatura"):
		return "authz_resource", []string{
			"plugin-appsec-246-authz_x_impersonate_user_header",
			"plugin-appsec-248-authz_case_trailing_slash_acl_bypass",
			"plugin-appsec-250-authz_json_patch_rfc6902_privesc",
			"plugin-appsec-355-api_mass_assignment_nested_owner",
			"plugin-appsec-257-authz_uuidv1_timestamp_predictable",
		}
	case strings.Contains(lower, "upload") || strings.Contains(lower, "import") || strings.Contains(lower, "file") || strings.Contains(lower, "export") || strings.Contains(lower, "pdf"):
		return "file_upload", []string{
			"plugin-appsec-306-multipart_content_disposition_crlf",
			"plugin-appsec-309-upload_html_polyglot_content_sniff",
			"plugin-appsec-310-upload_htaccess_webconfig_overwrite",
			"plugin-appsec-283-xxe_xinclude_namespace_probe",
			"plugin-appsec-315-ssrf_pdf_html_renderer_iframe",
		}
	case strings.Contains(lower, "search") || strings.Contains(lower, "query") || strings.Contains(lower, "filter") || strings.Contains(lower, "item") || strings.Contains(lower, "preview"):
		return "injection_search", []string{
			"plugin-appsec-262-sqli_mysql_version_comment_bypass",
			"plugin-appsec-263-sqli_postgres_dollar_quote_bypass",
			"plugin-appsec-358-blind_sqli_statistical_time",
			"plugin-appsec-269-nosql_elasticsearch_script_query",
			"plugin-appsec-273-orm_typeorm_find_relations_leak",
			"plugin-appsec-279-ssti_mako_python_block",
		}
	case strings.Contains(lower, "webhook") || strings.Contains(lower, "fetch") || strings.Contains(lower, "proxy") || strings.Contains(lower, "callback"):
		return "ssrf_webhook", []string{
			"plugin-appsec-357-blind_ssrf_callback_time_audit",
			"plugin-appsec-259-authz_webhook_event_type_spoof",
			"plugin-appsec-311-ssrf_ipv6_ula_fc00_bypass",
			"plugin-appsec-312-ssrf_dns_nipio_wildcard_bypass",
			"plugin-appsec-313-ssrf_url_userinfo_at_confusion",
		}
	default:
		return "api_general", []string{
			"plugin-appsec-218-cache_poison_vary_origin_reflection",
			"plugin-appsec-224-cache_x_original_method_override",
			"plugin-appsec-336-sec_header_coop_coep_corp_audit",
			"plugin-appsec-341-ratelimit_x_real_ip_spoof_bypass",
			"plugin-appsec-349-error_500_verbose_sql_db_banner",
		}
	}
}

func discoverTargetEndpoints(ctx context.Context, opts discoveryOptions) (map[string]any, []discoveredEndpoint, error) {
	client := newDiscoveryHTTPClient(opts)

	routeMap := make(map[string]*discoveredEndpoint)
	addRoute := func(rawPath, method, source string) *discoveredEndpoint {
		norm := normalizeCandidateRoute(rawPath)
		if norm == "" {
			return nil
		}
		ep, exists := routeMap[norm]
		if !exists {
			if len(routeMap) >= opts.MaxEndpoints {
				return nil
			}
			cat, recs := classifyAndRecommendProbes(norm)
			ep = &discoveredEndpoint{
				Path:              norm,
				Methods:           []string{},
				Sources:           []string{},
				Category:          cat,
				RecommendedProbes: recs,
			}
			routeMap[norm] = ep
		}
		if method != "" {
			upperM := strings.ToUpper(method)
			ep.Methods = appendUniqueString(ep.Methods, upperM)
			if ep.PreferredMethod == "" {
				ep.PreferredMethod = upperM
			} else if upperM == "POST" || upperM == "PUT" || upperM == "PATCH" {
				ep.PreferredMethod = upperM
			}
		}
		ep.Sources = appendUniqueString(ep.Sources, source)
		return ep
	}

	// 1. OpenAPI v3 / Swagger v2 probing
	openAPICandidates := []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json", "/swagger/v1/swagger.json"}
	if opts.OpenAPIPath != "" {
		openAPICandidates = append([]string{opts.OpenAPIPath}, openAPICandidates...)
	}
	openAPIDetected := ""
	apiPrefixDetected := ""
	for _, specPath := range openAPICandidates {
		status, _, body, err := fetchDiscoveryPath(ctx, client, opts, specPath)
		if err != nil || status != 200 || len(body) == 0 {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			continue
		}
		pathsObj, ok := doc["paths"].(map[string]any)
		if !ok || len(pathsObj) == 0 {
			continue
		}
		openAPIDetected = specPath
		if basePath, ok := doc["basePath"].(string); ok && strings.HasPrefix(basePath, "/") {
			apiPrefixDetected = strings.TrimRight(basePath, "/")
		} else if servers, ok := doc["servers"].([]any); ok && len(servers) > 0 {
			if s0, ok := servers[0].(map[string]any); ok {
				if uStr, _ := s0["url"].(string); uStr != "" {
					if u, uErr := url.Parse(uStr); uErr == nil && u.Path != "" && u.Path != "/" {
						apiPrefixDetected = strings.TrimRight(u.Path, "/")
					}
				}
			}
		}
		for rawTpl, rawItem := range pathsObj {
			fullPath := concreteOpenAPIPath(rawTpl)
			if apiPrefixDetected != "" && !strings.HasPrefix(fullPath, apiPrefixDetected+"/") && fullPath != apiPrefixDetected {
				fullPath = apiPrefixDetected + "/" + strings.TrimPrefix(fullPath, "/")
			}
			itemMap, _ := rawItem.(map[string]any)
			pathLevelQ, pathLevelB, pathLevelCT := extractOpenAPIOpParams(doc, itemMap)
			addedMethod := false
			for mKey, opRaw := range itemMap {
				up := strings.ToUpper(mKey)
				switch up {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD":
					ep := addRoute(fullPath, up, "openapi:"+specPath)
					addedMethod = true
					if ep != nil {
						for _, qp := range pathLevelQ {
							ep.QueryParams = appendUniqueString(ep.QueryParams, qp)
						}
						for _, bf := range pathLevelB {
							ep.BodyFields = appendUniqueString(ep.BodyFields, bf)
						}
						if ep.ContentType == "" && pathLevelCT != "" {
							ep.ContentType = pathLevelCT
						}
						if opMap, ok := opRaw.(map[string]any); ok {
							opQ, opB, opCT := extractOpenAPIOpParams(doc, opMap)
							for _, qp := range opQ {
								ep.QueryParams = appendUniqueString(ep.QueryParams, qp)
							}
							for _, bf := range opB {
								ep.BodyFields = appendUniqueString(ep.BodyFields, bf)
							}
							if ep.ContentType == "" && opCT != "" {
								ep.ContentType = opCT
							}
						}
					}
				}
			}
			if !addedMethod {
				addRoute(fullPath, "GET", "openapi:"+specPath)
			}
		}
		break
	}

	// 2. OIDC well-known discovery
	if st, _, body, err := fetchDiscoveryPath(ctx, client, opts, "/.well-known/openid-configuration"); err == nil && st == 200 {
		var oidc map[string]any
		if json.Unmarshal(body, &oidc) == nil {
			for _, key := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "registration_endpoint"} {
				if v, ok := oidc[key].(string); ok && v != "" {
					addRoute(v, "GET", "oidc_discovery")
				}
			}
		}
	}

	// 3. robots.txt & sitemap.xml
	if st, _, body, err := fetchDiscoveryPath(ctx, client, opts, "/robots.txt"); err == nil && st == 200 {
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "allow:") || strings.HasPrefix(lower, "disallow:") {
				val := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				val = strings.TrimSuffix(val, "*")
				if strings.HasPrefix(val, "/") && len(val) > 1 {
					addRoute(val, "GET", "robots.txt")
				}
			}
		}
	}
	if st, _, body, err := fetchDiscoveryPath(ctx, client, opts, "/sitemap.xml"); err == nil && st == 200 {
		for _, m := range reSitemap.FindAllStringSubmatch(string(body), 100) {
			if len(m) > 1 {
				addRoute(m[1], "GET", "sitemap.xml")
			}
		}
	}

	// 4. Passive landing page HTML & inline script route extraction
	landingStatus, _, landingBody, landingErr := fetchDiscoveryPath(ctx, client, opts, "/")
	if landingErr == nil && landingStatus > 0 && len(landingBody) > 0 {
		bodyStr := string(landingBody)
		var htmlFields []string
		for _, fm := range reInputField.FindAllStringSubmatch(bodyStr, 50) {
			if len(fm) > 1 {
				htmlFields = appendUniqueString(htmlFields, fm[1])
			}
		}
		for _, m := range reAttrRoute.FindAllStringSubmatch(bodyStr, 150) {
			if len(m) > 1 {
				ep := addRoute(m[1], "GET", "html_attr")
				if ep != nil && len(htmlFields) > 0 && strings.Contains(strings.ToLower(m[0]), "action=") {
					for _, hf := range htmlFields {
						ep.BodyFields = appendUniqueString(ep.BodyFields, hf)
					}
					if ep.ContentType == "" {
						ep.ContentType = "application/x-www-form-urlencoded"
					}
					ep.PreferredMethod = "POST"
				}
			}
		}
		for _, m := range reJSRoute.FindAllStringSubmatch(bodyStr, 150) {
			if len(m) > 1 {
				addRoute(m[1], "GET", "js_route")
			}
		}
	}

	keys := make([]string, 0, len(routeMap))
	for k := range routeMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	endpoints := make([]discoveredEndpoint, 0, len(keys))
	pathStrings := make([]string, 0, len(keys))
	for _, k := range keys {
		ep := routeMap[k]
		if len(ep.Methods) == 0 {
			ep.Methods = []string{"GET"}
		}
		sort.Strings(ep.Methods)
		sort.Strings(ep.Sources)
		endpoints = append(endpoints, *ep)
		pathStrings = append(pathStrings, ep.Path)
	}

	summary := map[string]any{
		"target_host":          opts.TargetHost,
		"target_port":          opts.TargetPort,
		"use_tls":              opts.UseTLS,
		"openapi_detected":     openAPIDetected,
		"api_prefix_detected":  apiPrefixDetected,
		"endpoint_count":       len(endpoints),
		"paths":                pathStrings,
		"discovered_endpoints": endpoints,
		"landing_reachable":    landingErr == nil && landingStatus > 0,
	}
	if landingErr != nil && len(endpoints) == 0 {
		return summary, nil, fmt.Errorf("endpoint discovery unreachable (%s:%d): %w", opts.TargetHost, opts.TargetPort, landingErr)
	}
	return summary, endpoints, nil
}

func handleDiscoverEndpoints(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	opts, err := parseDiscoveryOptions(args)
	if err != nil {
		return errorResult(fmt.Sprintf("discover_endpoints: %v", err)), nil
	}

	tokenStr := strArg(args, "scope_token")
	if err := verifyScopeAuthorization(s, opts.TargetHost, tokenStr); err != nil {
		return errorResult(err.Error()), nil
	}

	summary, _, dErr := discoverTargetEndpoints(ctx, opts)
	if dErr != nil {
		return errorResult(fmt.Sprintf("discover_endpoints: %v", dErr)), nil
	}
	return jsonResult(summary), nil
}
