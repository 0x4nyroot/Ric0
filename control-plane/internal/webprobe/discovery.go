package webprobe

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

	"gopkg.in/yaml.v3"
)

const (
	MaxDiscoveryBodyBytes = 512 * 1024
	MaxDiscoveredRoutes   = 500
)

var (
	reAttrRoute  = regexp.MustCompile(`(?i)(?:href|src|action|data-url)\s*=\s*["']([^"'#?\s>]+(?:\?[^"'\s>]*)?)["']`)
	reJSRoute    = regexp.MustCompile(`["'](/(?:api|v[0-9]+|graphql|auth|oauth|admin|users?|webhook|upload|search|actuator|metrics|ws)[^"'\s\\<>]*)["']`)
	reSitemap    = regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
	reInputField = regexp.MustCompile(`(?i)<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']([a-zA-Z0-9_.-]{1,64})["']`)
)

// DiscoveredEndpoint describes an automatically discovered HTTP/API route along with
// recommended AppSec probes and synthesized OpenAPI/HTML parameter and payload metadata.
type DiscoveredEndpoint struct {
	Path                string                   `json:"path"`
	Methods             []string                 `json:"methods"`
	Sources             []string                 `json:"sources"`
	Category            string                   `json:"category"`
	RecommendedProbes   []string                 `json:"recommended_probes"`
	QueryParams         []string                 `json:"query_params,omitempty"`
	BodyFields          []string                 `json:"body_fields,omitempty"`
	RequiredBodyFields  []string                 `json:"required_body_fields,omitempty"`
	ContentType         string                   `json:"content_type,omitempty"`
	PreferredMethod     string                   `json:"preferred_method,omitempty"`
	SamplePayload       any                      `json:"sample_payload,omitempty"`
	BodyTemplate        string                   `json:"body_template,omitempty"`
	PolymorphicVariants []PolymorphicVariantSpec `json:"polymorphic_variants,omitempty"`
	MultipartFields     []MultipartFieldSpec     `json:"multipart_fields,omitempty"`
	MultipartBoundary   string                   `json:"multipart_boundary,omitempty"`
	MultipartSample     string                   `json:"multipart_sample,omitempty"`
	HasNestedBody       bool                     `json:"has_nested_body,omitempty"`
}

// DiscoveryOptions configures passive web/OpenAPI endpoint discovery.
type DiscoveryOptions struct {
	TargetHost   string                                                            `json:"target_host"`
	TargetPort   int                                                               `json:"target_port"`
	UseTLS       bool                                                              `json:"use_tls"`
	OpenAPIPath  string                                                            `json:"openapi_path,omitempty"`
	AuthToken    string                                                            `json:"auth_token,omitempty"`
	AuthHeader   string                                                            `json:"auth_header,omitempty"`
	Cookie       string                                                            `json:"cookie,omitempty"`
	MaxEndpoints int                                                               `json:"max_endpoints,omitempty"`
	TimeoutSec   int                                                               `json:"timeout_seconds,omitempty"`
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// ValidateDiscoveryOptions enforces strict input bounds and header/path injection guards.
func ValidateDiscoveryOptions(opts *DiscoveryOptions) error {
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return err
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
		return fmt.Errorf("target_port must be between 1 and 65535")
	}
	if opts.TargetPort == 5432 {
		return fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	if opts.OpenAPIPath != "" {
		opts.OpenAPIPath = strings.TrimSpace(opts.OpenAPIPath)
		if HasHTTPControlOrSpace(opts.OpenAPIPath) {
			return fmt.Errorf("openapi_path contains invalid control or whitespace characters")
		}
		if !strings.HasPrefix(opts.OpenAPIPath, "/") {
			opts.OpenAPIPath = "/" + opts.OpenAPIPath
		}
	}
	if opts.AuthToken != "" && HasHTTPControlOrSpace(opts.AuthToken) {
		return fmt.Errorf("auth_token contains invalid control or whitespace characters")
	}
	if opts.AuthHeader != "" && (HasCRLFOrCtrl(opts.AuthHeader) || !strings.Contains(opts.AuthHeader, ":")) {
		return fmt.Errorf("auth_header must be 'Header-Name: value' without CR/LF characters")
	}
	if opts.Cookie != "" && HasCRLFOrCtrl(opts.Cookie) {
		return fmt.Errorf("cookie contains invalid CR/LF or control characters")
	}
	if opts.MaxEndpoints <= 0 {
		opts.MaxEndpoints = 100
	}
	if opts.MaxEndpoints > MaxDiscoveredRoutes {
		opts.MaxEndpoints = MaxDiscoveredRoutes
	}
	if opts.TimeoutSec <= 0 {
		opts.TimeoutSec = 10
	}
	if opts.TimeoutSec > 60 {
		opts.TimeoutSec = 60
	}
	return nil
}

func newDiscoveryHTTPClient(opts DiscoveryOptions) *http.Client {
	dialFn := opts.DialContext
	if dialFn == nil {
		dialFn = (&net.Dialer{
			Timeout: time.Duration(opts.TimeoutSec) * time.Second,
		}).DialContext
	}
	// #nosec G402 - discovery intentionally inspects self-signed / staging certs
	tlsCfg := &tls.Config{
		ServerName:         opts.TargetHost,
		InsecureSkipVerify: true,
	}
	tr := &http.Transport{
		DialContext:     dialFn,
		TLSClientConfig: tlsCfg,
	}
	return &http.Client{
		Timeout:   time.Duration(opts.TimeoutSec) * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchDiscoveryPath(ctx context.Context, client *http.Client, opts DiscoveryOptions, reqPath string) (int, http.Header, []byte, error) {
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
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxDiscoveryBodyBytes))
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

// NormalizeCandidateRoute canonicalizes discovered paths and filters static noise or unsafe characters.
func NormalizeCandidateRoute(raw string) string {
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
	if len(trimmed) > 384 || HasHTTPControlOrSpace(trimmed) || isStaticAssetNoise(trimmed) {
		return ""
	}
	return trimmed
}

// ConcreteOpenAPIPath substitutes OpenAPI path template variables (e.g. {id}, {uuid}) with safe canary literals.
func ConcreteOpenAPIPath(tpl string) string {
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

// ClassifyAndRecommendProbes categorizes a discovered route and maps it to optimal AppSec C probes.
func ClassifyAndRecommendProbes(route string) (string, []string) {
	lower := strings.ToLower(route)
	switch {
	case strings.Contains(lower, "graphql") || strings.Contains(lower, "graphiql"):
		return "graphql", []string{
			"plugin-appsec-076-graphql_introspection",
			"plugin-appsec-363-diff_graphql_alias_authz_oracle",
			"plugin-appsec-398-api_graphql_multipart_upload_path_trav",
			"plugin-appsec-258-authz_graphql_field_duplication_dos",
			"plugin-appsec-291-graphql_fragment_cycle_dos",
			"plugin-appsec-292-graphql_mutation_over_get_csrf",
		}
	case strings.Contains(lower, "grpc"):
		return "grpc", []string{
			"plugin-appsec-360-http2_grpc_alpn_frame_audit",
			"plugin-appsec-393-http2_continuation_frame_flood_guard",
			"plugin-appsec-296-grpc_h2c_cleartext_upgrade",
			"plugin-appsec-297-grpc_status_message_trace_leak",
		}
	case strings.Contains(lower, "chat") || strings.Contains(lower, "completion") || strings.Contains(lower, "llm") || strings.Contains(lower, "rag") || strings.Contains(lower, "embedding") || strings.Contains(lower, "collections") || strings.Contains(lower, "mcp"):
		return "ai_llm_rag", []string{
			"plugin-appsec-377-llm_api_system_prompt_extraction_canary",
			"plugin-appsec-378-llm_tool_call_ssrf_function_injection",
			"plugin-appsec-379-llm_openai_proxy_unauth_models_key_leak",
			"plugin-appsec-380-vectordb_qdrant_collections_unauth_audit",
			"plugin-appsec-382-llm_sse_token_stream_max_tokens_dos",
			"plugin-appsec-383-rag_document_metadata_filter_bypass",
			"plugin-appsec-384-mcp_sse_jsonrpc_unauth_tool_invocation",
		}
	case strings.Contains(lower, "/_next") || strings.Contains(lower, "nextjs") || strings.Contains(lower, "actuator/gateway"):
		return "framework_bff_gateway", []string{
			"plugin-appsec-369-nextjs_middleware_subrequest_bypass",
			"plugin-appsec-370-nextjs_server_action_csrf_origin_audit",
			"plugin-appsec-371-nextjs_image_optimizer_ssrf_domains",
			"plugin-appsec-372-spring_cloud_gateway_actuator_routes",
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
			"plugin-appsec-364-jwt_live_token_sig_corrupt_audit",
			"plugin-appsec-365-jwt_live_token_alg_none_downgrade",
			"plugin-appsec-395-oauth2_par_dpop_replay_binding_audit",
			"plugin-appsec-396-oauth2_jwt_client_assertion_aud_spoof",
			"plugin-appsec-234-jwt_alg_hs384_hs512_confusion",
			"plugin-appsec-261-sqli_unicode_escape_json_waf_bypass",
		}
	case strings.Contains(lower, "redeem") || strings.Contains(lower, "coupon") || strings.Contains(lower, "checkout") || strings.Contains(lower, "transfer") || strings.Contains(lower, "claim"):
		return "transactional_race", []string{
			"plugin-appsec-356-concurrent_idempotency_race",
			"plugin-appsec-397-api_batch_race_coupon_double_spend",
			"plugin-appsec-253-authz_negative_quantity_price_logic",
			"plugin-appsec-355-api_mass_assignment_nested_owner",
			"plugin-appsec-250-authz_json_patch_rfc6902_privesc",
		}
	case strings.Contains(lower, "admin") || strings.Contains(lower, "user") || strings.Contains(lower, "profile") || strings.Contains(lower, "account") || strings.Contains(lower, "order") || strings.Contains(lower, "payment") || strings.Contains(lower, "fatura"):
		return "authz_resource", []string{
			"plugin-appsec-366-jwt_live_claim_privilege_escalation",
			"plugin-appsec-369-nextjs_middleware_subrequest_bypass",
			"plugin-appsec-246-authz_x_impersonate_user_header",
			"plugin-appsec-250-authz_json_patch_rfc6902_privesc",
			"plugin-appsec-355-api_mass_assignment_nested_owner",
			"plugin-appsec-400-sec_header_client_hints_sec_fetch_csrf",
		}
	case strings.Contains(lower, "upload") || strings.Contains(lower, "import") || strings.Contains(lower, "file") || strings.Contains(lower, "export") || strings.Contains(lower, "pdf"):
		return "file_upload", []string{
			"plugin-appsec-306-multipart_content_disposition_crlf",
			"plugin-appsec-309-upload_html_polyglot_content_sniff",
			"plugin-appsec-310-upload_htaccess_webconfig_overwrite",
			"plugin-appsec-398-api_graphql_multipart_upload_path_trav",
			"plugin-appsec-315-ssrf_pdf_html_renderer_iframe",
		}
	case strings.Contains(lower, "search") || strings.Contains(lower, "query") || strings.Contains(lower, "filter") || strings.Contains(lower, "item") || strings.Contains(lower, "preview"):
		return "injection_search", []string{
			"plugin-appsec-361-diff_boolean_sqli_tristate_audit",
			"plugin-appsec-362-diff_nosql_json_boolean_oracle",
			"plugin-appsec-358-blind_sqli_statistical_time",
			"plugin-appsec-376-nodejs_prototype_pollution_query_matrix",
			"plugin-appsec-262-sqli_mysql_version_comment_bypass",
			"plugin-appsec-263-sqli_postgres_dollar_quote_bypass",
		}
	case strings.Contains(lower, "webhook") || strings.Contains(lower, "fetch") || strings.Contains(lower, "proxy") || strings.Contains(lower, "callback"):
		return "ssrf_webhook", []string{
			"plugin-appsec-357-blind_ssrf_callback_time_audit",
			"plugin-appsec-399-api_webhook_ssrf_dns_rebind_time_window",
			"plugin-appsec-259-authz_webhook_event_type_spoof",
			"plugin-appsec-311-ssrf_ipv6_ula_fc00_bypass",
			"plugin-appsec-313-ssrf_url_userinfo_at_confusion",
		}
	default:
		return "api_general", []string{
			"plugin-appsec-367-http_keepalive_cl0_connection_desync",
			"plugin-appsec-368-diff_cache_poison_unkeyed_header_verify",
			"plugin-appsec-218-cache_poison_vary_origin_reflection",
			"plugin-appsec-336-sec_header_coop_coep_corp_audit",
			"plugin-appsec-341-ratelimit_x_real_ip_spoof_bypass",
		}
	}
}

func normalizeYAMLValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			out[k] = normalizeYAMLValue(elem)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			out[fmt.Sprintf("%v", k)] = normalizeYAMLValue(elem)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = normalizeYAMLValue(elem)
		}
		return out
	case int:
		return float64(val)
	case int64:
		return float64(val)
	case uint64:
		return float64(val)
	default:
		return val
	}
}

// decodeOpenAPIDocument parses an OpenAPI/Swagger specification encoded as JSON or YAML.
func decodeOpenAPIDocument(body []byte) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err == nil && doc != nil {
		return doc, nil
	}
	var rawYAML any
	if err := yaml.Unmarshal(body, &rawYAML); err != nil {
		return nil, err
	}
	norm, ok := normalizeYAMLValue(rawYAML).(map[string]any)
	if !ok || norm == nil {
		return nil, fmt.Errorf("openapi document root is not an object")
	}
	return norm, nil
}

func mergeSchemaIntoEndpoint(ep *DiscoveredEndpoint, sc OpenAPIOpSchema) {
	if ep == nil {
		return
	}
	for _, qp := range sc.QueryParams {
		ep.QueryParams = appendUniqueString(ep.QueryParams, qp)
	}
	for _, bf := range sc.BodyFields {
		ep.BodyFields = appendUniqueString(ep.BodyFields, bf)
	}
	for _, rf := range sc.RequiredBodyFields {
		ep.RequiredBodyFields = appendUniqueString(ep.RequiredBodyFields, rf)
	}
	if sc.HasNestedBody {
		ep.HasNestedBody = true
	}
	// Keep ContentType, SamplePayload, and BodyTemplate mutually consistent across multi-method routes
	// so e.g. a later multipart POST does not overwrite an existing JSON ContentType while leaving a JSON BodyTemplate.
	if ep.ContentType == "" && sc.ContentType != "" {
		ep.ContentType = sc.ContentType
		if sc.SamplePayload != nil {
			ep.SamplePayload = sc.SamplePayload
		}
		if sc.BodyTemplate != "" {
			ep.BodyTemplate = sc.BodyTemplate
		}
	} else if ep.BodyTemplate == "" && sc.BodyTemplate != "" {
		if sc.ContentType != "" {
			ep.ContentType = sc.ContentType
		}
		if sc.SamplePayload != nil {
			ep.SamplePayload = sc.SamplePayload
		}
		ep.BodyTemplate = sc.BodyTemplate
	} else if ep.SamplePayload == nil && sc.SamplePayload != nil {
		ep.SamplePayload = sc.SamplePayload
	}
	if len(sc.PolymorphicVariants) > 0 {
		seen := make(map[string]bool, len(ep.PolymorphicVariants))
		for _, v := range ep.PolymorphicVariants {
			seen[v.Combinator+"|"+v.Name] = true
		}
		for _, v := range sc.PolymorphicVariants {
			if len(ep.PolymorphicVariants) >= maxPolymorphicVariants {
				break
			}
			key := v.Combinator + "|" + v.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			ep.PolymorphicVariants = append(ep.PolymorphicVariants, v)
		}
	}
	if len(sc.MultipartFields) > 0 && len(ep.MultipartFields) == 0 {
		ep.MultipartFields = sc.MultipartFields
		ep.MultipartBoundary = sc.MultipartBoundary
		ep.MultipartSample = sc.MultipartSample
	}
}

// DiscoverTargetEndpoints performs read-only endpoint discovery against an authorized HTTP/TLS target.
func DiscoverTargetEndpoints(ctx context.Context, opts DiscoveryOptions) (map[string]any, []DiscoveredEndpoint, error) {
	if err := ValidateDiscoveryOptions(&opts); err != nil {
		return nil, nil, err
	}
	client := newDiscoveryHTTPClient(opts)
	defer func() {
		if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
			tr.CloseIdleConnections()
		}
	}()

	routeMap := make(map[string]*DiscoveredEndpoint)
	addRoute := func(rawPath, method, source string) *DiscoveredEndpoint {
		norm := NormalizeCandidateRoute(rawPath)
		if norm == "" {
			return nil
		}
		ep, exists := routeMap[norm]
		if !exists {
			if len(routeMap) >= opts.MaxEndpoints {
				return nil
			}
			cat, recs := ClassifyAndRecommendProbes(norm)
			ep = &DiscoveredEndpoint{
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

	// 1. OpenAPI v3 / Swagger v2 probing (JSON and YAML specs)
	openAPICandidates := []string{
		"/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json", "/swagger/v1/swagger.json",
		"/openapi.yaml", "/swagger.yaml", "/v3/api-docs.yaml",
	}
	if opts.OpenAPIPath != "" {
		openAPICandidates = append([]string{opts.OpenAPIPath}, openAPICandidates...)
	}
	openAPIDetected := ""
	apiPrefixDetected := ""
	for _, specPath := range openAPICandidates {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		status, _, body, err := fetchDiscoveryPath(ctx, client, opts, specPath)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, nil, ctxErr
			}
			continue
		}
		if status != 200 || len(body) == 0 {
			continue
		}
		doc, err := decodeOpenAPIDocument(body)
		if err != nil {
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
		for _, rawTpl := range sortedMapKeys(pathsObj) {
			rawItem := pathsObj[rawTpl]
			fullPath := ConcreteOpenAPIPath(rawTpl)
			if apiPrefixDetected != "" && !strings.HasPrefix(fullPath, apiPrefixDetected+"/") && fullPath != apiPrefixDetected {
				fullPath = apiPrefixDetected + "/" + strings.TrimPrefix(fullPath, "/")
			}
			itemMap, _ := rawItem.(map[string]any)
			pathLevelSchema := ExtractOpenAPIOpSchema(doc, itemMap)
			addedMethod := false
			for _, mKey := range sortedMapKeys(itemMap) {
				opRaw := itemMap[mKey]
				up := strings.ToUpper(mKey)
				switch up {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD":
					ep := addRoute(fullPath, up, "openapi:"+specPath)
					addedMethod = true
					if ep != nil {
						mergeSchemaIntoEndpoint(ep, pathLevelSchema)
						if opMap, ok := opRaw.(map[string]any); ok {
							opSchema := ExtractOpenAPIOpSchema(doc, opMap)
							mergeSchemaIntoEndpoint(ep, opSchema)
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
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if st, _, body, err := fetchDiscoveryPath(ctx, client, opts, "/.well-known/openid-configuration"); err == nil && st == 200 {
		var oidc map[string]any
		if json.Unmarshal(body, &oidc) == nil {
			for _, key := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "registration_endpoint"} {
				if v, ok := oidc[key].(string); ok && v != "" {
					addRoute(v, "GET", "oidc_discovery")
				}
			}
		}
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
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
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
	}
	if st, _, body, err := fetchDiscoveryPath(ctx, client, opts, "/sitemap.xml"); err == nil && st == 200 {
		for _, m := range reSitemap.FindAllStringSubmatch(string(body), 100) {
			if len(m) > 1 {
				addRoute(m[1], "GET", "sitemap.xml")
			}
		}
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
	}

	// 4. Passive landing page HTML & inline script route extraction
	landingStatus, _, landingBody, landingErr := fetchDiscoveryPath(ctx, client, opts, "/")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
	}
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
					if ep.BodyTemplate == "" {
						ep.BodyTemplate = synthesizeFormBodyTemplate(ep.BodyFields, nil, nil)
					}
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

	endpoints := make([]DiscoveredEndpoint, 0, len(keys))
	pathStrings := make([]string, 0, len(keys))
	for _, k := range keys {
		ep := routeMap[k]
		if len(ep.Methods) == 0 {
			ep.Methods = []string{"GET"}
		}
		sort.Strings(ep.Methods)
		sort.Strings(ep.Sources)
		sort.Strings(ep.QueryParams)
		sort.Strings(ep.BodyFields)
		sort.Strings(ep.RequiredBodyFields)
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
