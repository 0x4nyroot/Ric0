package webprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	MaxTrafficImportBytes = 10 * 1024 * 1024 // 10 MiB hard bound
	MaxTrafficEntries     = 500
	MaxImportBodyBytes    = 32 * 1024
)

var (
	reUUIDSegment    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reNumericSegment = regexp.MustCompile(`^[0-9]{1,20}$`)
	reHex24Segment   = regexp.MustCompile(`^[0-9a-fA-F]{24}$`) // MongoDB ObjectID
	rePostmanVar     = regexp.MustCompile(`\{\{[^}]+\}\}`)
	reJWTTokenValue  = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$`)
)

// TrafficImportOptions configures offline HAR 1.2 / Postman v2.1 traffic ingestion.
type TrafficImportOptions struct {
	Format           string `json:"format,omitempty"` // auto, har, postman
	HostFilter       string `json:"host_filter,omitempty"`
	MaxEndpoints     int    `json:"max_endpoints,omitempty"`
	MaxWorkflowSteps int    `json:"max_workflow_steps,omitempty"`
	IncludeCRUDPlans *bool  `json:"include_crud_plans,omitempty"`
}

// TechFingerprint describes a passively detected web framework, server, runtime, CDN, or WAF.
type TechFingerprint struct {
	Name              string   `json:"name"`
	Category          string   `json:"category"`   // waf, cdn, framework, runtime, server, auth
	Confidence        string   `json:"confidence"` // high, medium
	Evidence          string   `json:"evidence"`   // redacted signal name (header/cookie/route)
	RecommendedProbes []string `json:"recommended_probes,omitempty"`
}

// RedactedAuthHint summarizes authentication mechanisms observed in imported traffic without retaining secrets.
type RedactedAuthHint struct {
	HasBearerAuth     bool     `json:"has_bearer_auth"`
	HasBasicAuth      bool     `json:"has_basic_auth"`
	APIKeyHeaders     []string `json:"api_key_headers,omitempty"`
	CookieNames       []string `json:"cookie_names,omitempty"`
	CSRFHeaders       []string `json:"csrf_headers,omitempty"`
	CustomAuthHeaders []string `json:"custom_auth_headers,omitempty"`
}

// TrafficImportResult is the structured, secret-free security validation inventory derived from HAR or Postman data.
type TrafficImportResult struct {
	Format            string               `json:"format"`
	EntriesParsed     int                  `json:"entries_parsed"`
	EntriesFiltered   int                  `json:"entries_filtered"`
	ObservedHosts     []string             `json:"observed_hosts,omitempty"`
	Endpoints         []DiscoveredEndpoint `json:"endpoints"`
	WorkflowSteps     []WorkflowStepSpec   `json:"workflow_steps,omitempty"`
	CRUDPlans         []CRUDResourcePlan   `json:"crud_plans,omitempty"`
	Fingerprints      []TechFingerprint    `json:"fingerprints,omitempty"`
	AuthHints         RedactedAuthHint     `json:"auth_hints"`
	RecommendedProbes []string             `json:"recommended_probes,omitempty"`
	ImportSHA256      string               `json:"import_sha256"`
}

// capturedExchange is the normalized intermediate representation shared by HAR and Postman parsers.
type capturedExchange struct {
	Name            string
	Method          string
	RawURL          string
	ReqHeaders      map[string]string
	RespHeaders     map[string]string
	ReqCookieNames  []string
	RespCookieNames []string
	ContentType     string
	ReqBody         string
	StatusCode      int
}

// ImportTraffic auto-detects or parses HAR 1.2 or Postman Collection v2.1 JSON into a redacted validation inventory.
func ImportTraffic(raw []byte, opts TrafficImportOptions) (*TrafficImportResult, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("traffic import payload is empty")
	}
	if len(raw) > MaxTrafficImportBytes {
		return nil, fmt.Errorf("traffic import payload exceeds maximum size (%d bytes)", MaxTrafficImportBytes)
	}

	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" || format == "auto" {
		detected, err := detectTrafficFormat(raw)
		if err != nil {
			return nil, err
		}
		format = detected
	}

	switch format {
	case "har", "har-1.2":
		return ParseHAR(raw, opts)
	case "postman", "postman-v2.1", "postman-v2":
		return ParsePostmanCollection(raw, opts)
	case "burp", "burp-xml", "xml":
		return ParseBurpXML(raw, opts)
	default:
		return nil, fmt.Errorf("unsupported traffic import format %q (expected auto, har, postman, or burp)", opts.Format)
	}
}

func detectTrafficFormat(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		return "burp", nil
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return "", fmt.Errorf("invalid JSON/XML in traffic import: %w", err)
	}
	if _, hasLog := probe["log"]; hasLog {
		return "har", nil
	}
	if _, hasItem := probe["item"]; hasItem {
		return "postman", nil
	}
	if _, hasInfo := probe["info"]; hasInfo {
		return "postman", nil
	}
	return "", fmt.Errorf("could not detect traffic format (expected HAR 1.2, Postman v2.1, or Burp XML)")
}

// HAR 1.2 schema structs (subset needed for safe traffic ingestion).
type harDocument struct {
	Log struct {
		Version string     `json:"version"`
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harEntry struct {
	Request struct {
		Method   string         `json:"method"`
		URL      string         `json:"url"`
		Headers  []harNameValue `json:"headers"`
		Cookies  []harNameValue `json:"cookies"`
		PostData *struct {
			MimeType string         `json:"mimeType"`
			Text     string         `json:"text"`
			Params   []harNameValue `json:"params"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status  int            `json:"status"`
		Headers []harNameValue `json:"headers"`
		Cookies []harNameValue `json:"cookies"`
	} `json:"response"`
}

// ParseHAR parses a HAR 1.2 archive (from Chrome DevTools, Burp Suite, or mitmproxy) into a Ric0 test inventory.
func ParseHAR(raw []byte, opts TrafficImportOptions) (*TrafficImportResult, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("HAR payload is empty")
	}
	if len(raw) > MaxTrafficImportBytes {
		return nil, fmt.Errorf("HAR payload exceeds maximum size (%d bytes)", MaxTrafficImportBytes)
	}

	var doc harDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid HAR JSON: %w", err)
	}
	if len(doc.Log.Entries) == 0 {
		return nil, fmt.Errorf("HAR archive contains no log.entries")
	}

	limit := len(doc.Log.Entries)
	if limit > MaxTrafficEntries {
		limit = MaxTrafficEntries
	}

	exchanges := make([]capturedExchange, 0, limit)
	for i := 0; i < limit; i++ {
		e := doc.Log.Entries[i]
		reqHdrs := make(map[string]string, len(e.Request.Headers))
		var reqCookies []string
		for _, h := range e.Request.Headers {
			name := strings.TrimSpace(h.Name)
			if name == "" || strings.HasPrefix(name, ":") {
				continue
			}
			reqHdrs[name] = h.Value
			if strings.EqualFold(name, "Cookie") {
				reqCookies = append(reqCookies, extractCookieNamesFromHeader(h.Value)...)
			}
		}
		for _, c := range e.Request.Cookies {
			if cn := strings.TrimSpace(c.Name); cn != "" {
				reqCookies = append(reqCookies, cn)
			}
		}

		respHdrs := make(map[string]string, len(e.Response.Headers))
		var respCookies []string
		for _, h := range e.Response.Headers {
			name := strings.TrimSpace(h.Name)
			if name == "" || strings.HasPrefix(name, ":") {
				continue
			}
			respHdrs[name] = h.Value
			if strings.EqualFold(name, "Set-Cookie") {
				if cn := extractSetCookieName(h.Value); cn != "" {
					respCookies = append(respCookies, cn)
				}
			}
		}
		for _, c := range e.Response.Cookies {
			if cn := strings.TrimSpace(c.Name); cn != "" {
				respCookies = append(respCookies, cn)
			}
		}

		ct := headerLookupCI(reqHdrs, "Content-Type")
		body := ""
		if e.Request.PostData != nil {
			if ct == "" {
				ct = e.Request.PostData.MimeType
			}
			body = e.Request.PostData.Text
			if body == "" && len(e.Request.PostData.Params) > 0 {
				vals := url.Values{}
				for _, p := range e.Request.PostData.Params {
					if p.Name != "" {
						vals.Add(p.Name, p.Value)
					}
				}
				body = vals.Encode()
			}
		}
		if len(body) > MaxImportBodyBytes {
			body = body[:MaxImportBodyBytes]
		}

		exchanges = append(exchanges, capturedExchange{
			Method:          strings.ToUpper(strings.TrimSpace(e.Request.Method)),
			RawURL:          strings.TrimSpace(e.Request.URL),
			ReqHeaders:      reqHdrs,
			RespHeaders:     respHdrs,
			ReqCookieNames:  reqCookies,
			RespCookieNames: respCookies,
			ContentType:     normalizeContentType(ct),
			ReqBody:         body,
			StatusCode:      e.Response.Status,
		})
	}

	return buildTrafficImportResult("har-1.2", raw, exchanges, opts)
}

// Postman Collection v2.1 schema structs.
type postmanCollection struct {
	Info struct {
		Name   string `json:"name"`
		Schema string `json:"schema"`
	} `json:"info"`
	Variable []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"variable"`
	Auth *postmanAuth  `json:"auth,omitempty"`
	Item []postmanItem `json:"item"`
}

type postmanAuth struct {
	Type   string `json:"type"`
	Bearer []struct {
		Key   string `json:"key"`
		Value any    `json:"value"`
	} `json:"bearer,omitempty"`
	APIKey []struct {
		Key   string `json:"key"`
		Value any    `json:"value"`
	} `json:"apikey,omitempty"`
}

type postmanItem struct {
	Name    string          `json:"name"`
	Item    []postmanItem   `json:"item,omitempty"`
	Request *postmanRequest `json:"request,omitempty"`
}

type postmanRequest struct {
	Method string `json:"method"`
	Header []struct {
		Key      string `json:"key"`
		Value    string `json:"value"`
		Disabled bool   `json:"disabled"`
	} `json:"header,omitempty"`
	Auth *postmanAuth    `json:"auth,omitempty"`
	URL  json.RawMessage `json:"url"`
	Body *struct {
		Mode       string `json:"mode"`
		Raw        string `json:"raw"`
		URLEncoded []struct {
			Key      string `json:"key"`
			Value    string `json:"value"`
			Disabled bool   `json:"disabled"`
		} `json:"urlencoded,omitempty"`
		FormData []struct {
			Key      string `json:"key"`
			Value    string `json:"value"`
			Type     string `json:"type"`
			Disabled bool   `json:"disabled"`
		} `json:"formdata,omitempty"`
	} `json:"body,omitempty"`
}

type postmanURLObj struct {
	Raw   string   `json:"raw"`
	Host  []string `json:"host"`
	Path  []string `json:"path"`
	Query []struct {
		Key      string `json:"key"`
		Value    string `json:"value"`
		Disabled bool   `json:"disabled"`
	} `json:"query"`
}

// ParsePostmanCollection parses a Postman Collection v2.1 export into a Ric0 test inventory.
func ParsePostmanCollection(raw []byte, opts TrafficImportOptions) (*TrafficImportResult, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("Postman collection payload is empty")
	}
	if len(raw) > MaxTrafficImportBytes {
		return nil, fmt.Errorf("Postman collection exceeds maximum size (%d bytes)", MaxTrafficImportBytes)
	}

	var col postmanCollection
	if err := json.Unmarshal(raw, &col); err != nil {
		return nil, fmt.Errorf("invalid Postman collection JSON: %w", err)
	}
	if len(col.Item) == 0 {
		return nil, fmt.Errorf("Postman collection contains no items")
	}

	vars := make(map[string]string, len(col.Variable))
	for _, v := range col.Variable {
		k := strings.TrimSpace(v.Key)
		if k != "" && !IsSensitiveWorkflowVar(k) {
			vars[k] = strings.TrimSpace(v.Value)
		}
	}

	var exchanges []capturedExchange
	var walk func(items []postmanItem, prefix string, inheritedAuth *postmanAuth, depth int)
	walk = func(items []postmanItem, prefix string, inheritedAuth *postmanAuth, depth int) {
		if depth > 12 || len(exchanges) >= MaxTrafficEntries {
			return
		}
		for _, it := range items {
			if len(exchanges) >= MaxTrafficEntries {
				return
			}
			fullName := strings.TrimSpace(it.Name)
			if prefix != "" && fullName != "" {
				fullName = prefix + "/" + fullName
			}
			if len(it.Item) > 0 {
				walk(it.Item, fullName, inheritedAuth, depth+1)
			}
			if it.Request == nil {
				continue
			}

			rawURL := extractPostmanURL(it.Request.URL, vars)
			if rawURL == "" {
				continue
			}

			reqHdrs := make(map[string]string, len(it.Request.Header)+2)
			var reqCookies []string
			for _, h := range it.Request.Header {
				if h.Disabled {
					continue
				}
				k := strings.TrimSpace(h.Key)
				if k == "" {
					continue
				}
				reqHdrs[k] = h.Value
				if strings.EqualFold(k, "Cookie") {
					reqCookies = append(reqCookies, extractCookieNamesFromHeader(h.Value)...)
				}
			}

			effAuth := it.Request.Auth
			if effAuth == nil {
				effAuth = inheritedAuth
			}
			applyPostmanAuthHint(effAuth, reqHdrs)

			ct := headerLookupCI(reqHdrs, "Content-Type")
			body := ""
			if it.Request.Body != nil {
				switch strings.ToLower(strings.TrimSpace(it.Request.Body.Mode)) {
				case "raw":
					body = it.Request.Body.Raw
					if ct == "" && strings.HasPrefix(strings.TrimSpace(body), "{") {
						ct = "application/json"
					}
				case "urlencoded":
					vals := url.Values{}
					for _, f := range it.Request.Body.URLEncoded {
						if !f.Disabled && f.Key != "" {
							vals.Add(f.Key, f.Value)
						}
					}
					body = vals.Encode()
					if ct == "" {
						ct = "application/x-www-form-urlencoded"
					}
				case "formdata":
					if ct == "" {
						ct = "multipart/form-data"
					}
					m := make(map[string]any, len(it.Request.Body.FormData))
					for _, f := range it.Request.Body.FormData {
						if !f.Disabled && f.Key != "" {
							if f.Type == "file" {
								m[f.Key] = "<file>"
							} else {
								m[f.Key] = f.Value
							}
						}
					}
					if b, err := json.Marshal(m); err == nil {
						body = string(b)
					}
				}
			}
			if len(body) > MaxImportBodyBytes {
				body = body[:MaxImportBodyBytes]
			}

			method := strings.ToUpper(strings.TrimSpace(it.Request.Method))
			if method == "" {
				method = http.MethodGet
			}

			exchanges = append(exchanges, capturedExchange{
				Name:           fullName,
				Method:         method,
				RawURL:         rawURL,
				ReqHeaders:     reqHdrs,
				ReqCookieNames: reqCookies,
				ContentType:    normalizeContentType(ct),
				ReqBody:        body,
			})
		}
	}

	walk(col.Item, "", col.Auth, 0)
	if len(exchanges) == 0 {
		return nil, fmt.Errorf("Postman collection contained no parseable HTTP requests")
	}

	return buildTrafficImportResult("postman-v2.1", raw, exchanges, opts)
}

// Burp Suite XML export schema structs (<items><item>...</item></items>).
type burpItemsDoc struct {
	Items []burpItem `xml:"item"`
}

type burpBlob struct {
	Base64 bool   `xml:"base64,attr"`
	Data   string `xml:",chardata"`
}

type burpItem struct {
	URL      string   `xml:"url"`
	Method   string   `xml:"method"`
	Status   string   `xml:"status"`
	Request  burpBlob `xml:"request"`
	Response burpBlob `xml:"response"`
}

// ParseBurpXML parses a Burp Suite XML proxy history export (<items><item>...) offline with strict
// XXE protection (no external entities) and full secret redaction.
func ParseBurpXML(raw []byte, opts TrafficImportOptions) (*TrafficImportResult, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("Burp XML payload is empty")
	}
	if len(raw) > MaxTrafficImportBytes {
		return nil, fmt.Errorf("Burp XML payload exceeds maximum size (%d bytes)", MaxTrafficImportBytes)
	}
	if bytes.Contains(bytes.ToUpper(raw[:min(len(raw), 4096)]), []byte("<!ENTITY")) {
		return nil, fmt.Errorf("SECURITY_REJECTED: XML DTD ENTITY declarations are forbidden")
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	dec.Entity = map[string]string{}

	var doc burpItemsDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid Burp XML: %w", err)
	}
	if len(doc.Items) == 0 {
		return nil, fmt.Errorf("Burp XML archive contains no <item> entries")
	}

	limit := len(doc.Items)
	if limit > MaxTrafficEntries {
		limit = MaxTrafficEntries
	}

	exchanges := make([]capturedExchange, 0, limit)
	for i := 0; i < limit; i++ {
		it := doc.Items[i]
		reqWire := decodeBurpBlob(it.Request)
		respWire := decodeBurpBlob(it.Response)

		reqHdrs, reqCookies, reqBody := parseRawHTTPMessage(reqWire, true)
		respHdrs, respCookies, _ := parseRawHTTPMessage(respWire, false)

		if len(reqBody) > MaxImportBodyBytes {
			reqBody = reqBody[:MaxImportBodyBytes]
		}
		statusCode, _ := strconv.Atoi(strings.TrimSpace(it.Status))
		method := strings.ToUpper(strings.TrimSpace(it.Method))
		if method == "" {
			method = http.MethodGet
		}

		exchanges = append(exchanges, capturedExchange{
			Method:          method,
			RawURL:          strings.TrimSpace(it.URL),
			ReqHeaders:      reqHdrs,
			RespHeaders:     respHdrs,
			ReqCookieNames:  reqCookies,
			RespCookieNames: respCookies,
			ContentType:     normalizeContentType(headerLookupCI(reqHdrs, "Content-Type")),
			ReqBody:         reqBody,
			StatusCode:      statusCode,
		})
	}

	return buildTrafficImportResult("burp-xml", raw, exchanges, opts)
}

func decodeBurpBlob(b burpBlob) string {
	data := strings.TrimSpace(b.Data)
	if data == "" {
		return ""
	}
	if b.Base64 {
		decoded, err := base64.StdEncoding.DecodeString(data)
		if err == nil {
			return string(decoded)
		}
	}
	return data
}

func parseRawHTTPMessage(wire string, isRequest bool) (map[string]string, []string, string) {
	hdrs := make(map[string]string)
	var cookies []string
	if strings.TrimSpace(wire) == "" {
		return hdrs, cookies, ""
	}
	norm := strings.ReplaceAll(wire, "\r\n", "\n")
	headPart, bodyPart, _ := strings.Cut(norm, "\n\n")
	lines := strings.Split(headPart, "\n")
	for idx, line := range lines {
		if idx == 0 {
			continue // request/status line
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		hdrs[k] = v
		if isRequest && strings.EqualFold(k, "Cookie") {
			cookies = append(cookies, extractCookieNamesFromHeader(v)...)
		} else if !isRequest && strings.EqualFold(k, "Set-Cookie") {
			if cn := extractSetCookieName(v); cn != "" {
				cookies = append(cookies, cn)
			}
		}
	}
	return hdrs, cookies, bodyPart
}

func extractPostmanURL(raw json.RawMessage, vars map[string]string) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		return resolvePostmanURLString(asStr, vars)
	}
	var obj postmanURLObj
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	if obj.Raw != "" {
		return resolvePostmanURLString(obj.Raw, vars)
	}
	pathStr := "/" + strings.Join(obj.Path, "/")
	q := url.Values{}
	for _, qp := range obj.Query {
		if !qp.Disabled && qp.Key != "" {
			q.Add(qp.Key, qp.Value)
		}
	}
	if encoded := q.Encode(); encoded != "" {
		pathStr += "?" + encoded
	}
	if len(obj.Host) > 0 {
		host := resolvePostmanURLString(strings.Join(obj.Host, "."), vars)
		if !strings.HasPrefix(host, "http://") && !strings.HasPrefix(host, "https://") {
			return "https://" + host + pathStr
		}
		return strings.TrimRight(host, "/") + pathStr
	}
	return pathStr
}

func resolvePostmanURLString(s string, vars map[string]string) string {
	out := strings.TrimSpace(s)
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	// Replace any remaining unresolved leading {{baseUrl}} with a canonical relative path or placeholder host.
	out = rePostmanVar.ReplaceAllStringFunc(out, func(tok string) string {
		inner := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(tok, "{{"), "}}")))
		if strings.Contains(inner, "url") || strings.Contains(inner, "host") || strings.Contains(inner, "base") {
			return "https://postman.target.local"
		}
		if strings.Contains(inner, "uuid") {
			return "00000000-0000-0000-0000-000000000001"
		}
		if strings.Contains(inner, "id") {
			return "1"
		}
		return "canary"
	})
	return out
}

func applyPostmanAuthHint(auth *postmanAuth, headers map[string]string) {
	if auth == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(auth.Type)) {
	case "bearer":
		if headerLookupCI(headers, "Authorization") == "" {
			headers["Authorization"] = "Bearer <postman-bearer>"
		}
	case "basic":
		if headerLookupCI(headers, "Authorization") == "" {
			headers["Authorization"] = "Basic <postman-basic>"
		}
	case "apikey":
		keyName := "X-API-Key"
		for _, kv := range auth.APIKey {
			if strings.EqualFold(kv.Key, "key") {
				if s, ok := kv.Value.(string); ok && strings.TrimSpace(s) != "" {
					keyName = strings.TrimSpace(s)
				}
			}
		}
		if headerLookupCI(headers, keyName) == "" {
			headers[keyName] = "<postman-apikey>"
		}
	}
}

func buildTrafficImportResult(format string, raw []byte, exchanges []capturedExchange, opts TrafficImportOptions) (*TrafficImportResult, error) {
	maxEndpoints := opts.MaxEndpoints
	if maxEndpoints <= 0 {
		maxEndpoints = 200
	}
	if maxEndpoints > MaxDiscoveredRoutes {
		maxEndpoints = MaxDiscoveredRoutes
	}
	maxSteps := opts.MaxWorkflowSteps
	if maxSteps <= 0 {
		maxSteps = 25
	}
	if maxSteps > 25 {
		maxSteps = 25
	}
	includeCRUD := true
	if opts.IncludeCRUDPlans != nil {
		includeCRUD = *opts.IncludeCRUDPlans
	}

	hostFilter := strings.ToLower(strings.TrimSpace(opts.HostFilter))
	observedHostsSet := make(map[string]struct{})
	allRespHeaders := make(map[string]string)
	allCookieNamesSet := make(map[string]struct{})
	authHint := RedactedAuthHint{}
	apiKeyHdrSet := make(map[string]struct{})
	csrfHdrSet := make(map[string]struct{})
	customAuthHdrSet := make(map[string]struct{})

	type epAgg struct {
		path        string
		methods     []string
		queryParams []string
		bodyFields  []string
		contentType string
		bodyTmpl    string
	}
	epMap := make(map[string]*epAgg)
	steps := make([]WorkflowStepSpec, 0, maxSteps)
	filteredCount := 0

	for idx, ex := range exchanges {
		parsedHost, cleanPath, qNames, ok := parseImportURL(ex.RawURL)
		if !ok {
			filteredCount++
			continue
		}
		if parsedHost != "" && parsedHost != "postman.target.local" {
			observedHostsSet[parsedHost] = struct{}{}
		}
		if hostFilter != "" && parsedHost != "" && parsedHost != "postman.target.local" && !strings.EqualFold(parsedHost, hostFilter) {
			filteredCount++
			continue
		}

		// Record redacted auth signals and cookies.
		for k, v := range ex.ReqHeaders {
			lowK := strings.ToLower(strings.TrimSpace(k))
			switch {
			case lowK == "authorization":
				lowV := strings.ToLower(strings.TrimSpace(v))
				if strings.HasPrefix(lowV, "bearer ") {
					authHint.HasBearerAuth = true
				} else if strings.HasPrefix(lowV, "basic ") {
					authHint.HasBasicAuth = true
				} else if v != "" {
					customAuthHdrSet[k] = struct{}{}
				}
			case strings.Contains(lowK, "api-key") || strings.Contains(lowK, "apikey") || lowK == "x-api-token":
				apiKeyHdrSet[k] = struct{}{}
			case strings.Contains(lowK, "csrf") || strings.Contains(lowK, "xsrf"):
				csrfHdrSet[k] = struct{}{}
			case strings.Contains(lowK, "auth") || strings.Contains(lowK, "token") || strings.Contains(lowK, "tenant") || strings.Contains(lowK, "org-id"):
				customAuthHdrSet[k] = struct{}{}
			}
		}
		for _, cn := range ex.ReqCookieNames {
			if cn != "" {
				allCookieNamesSet[cn] = struct{}{}
			}
		}
		for _, cn := range ex.RespCookieNames {
			if cn != "" {
				allCookieNamesSet[cn] = struct{}{}
			}
		}
		for k, v := range ex.RespHeaders {
			// Merge response headers for passive stack/WAF fingerprinting.
			if _, exists := allRespHeaders[strings.ToLower(k)]; !exists {
				allRespHeaders[strings.ToLower(k)] = v
			}
		}

		// Canonicalize dynamic path IDs (UUID, numeric ID, ObjectID) to {id} so endpoints deduplicate and pair for CRUD.
		canonicalPath := parameterizeDynamicPathSegments(cleanPath)
		if canonicalPath == "" {
			filteredCount++
			continue
		}

		redactedBody, bodyFields := sanitizeAndExtractBody(ex.ReqBody, ex.ContentType)

		agg, exists := epMap[canonicalPath]
		if !exists {
			agg = &epAgg{path: canonicalPath}
			epMap[canonicalPath] = agg
		}
		method := ex.Method
		if method == "" {
			method = http.MethodGet
		}
		agg.methods = appendUniqueString(agg.methods, method)
		for _, qp := range qNames {
			agg.queryParams = appendUniqueString(agg.queryParams, qp)
		}
		for _, bf := range bodyFields {
			agg.bodyFields = appendUniqueString(agg.bodyFields, bf)
		}
		if agg.contentType == "" && ex.ContentType != "" {
			agg.contentType = ex.ContentType
		}
		if agg.bodyTmpl == "" && redactedBody != "" {
			agg.bodyTmpl = redactedBody
		}

		// Build redacted, replayable WorkflowStepSpec (up to maxSteps).
		if len(steps) < maxSteps {
			stepName := ex.Name
			if stepName == "" {
				stepName = fmt.Sprintf("step_%02d_%s", idx+1, strings.ToLower(method))
			}
			safeStepHeaders := redactWorkflowStepHeaders(ex.ReqHeaders)
			stepPath := cleanPath
			if len(qNames) > 0 {
				stepPath = sanitizeQueryInPath(ex.RawURL, cleanPath)
			}
			steps = append(steps, WorkflowStepSpec{
				Name:    stepName,
				Method:  method,
				Path:    stepPath,
				Headers: safeStepHeaders,
				Body:    redactedBody,
			})
		}
	}

	// Build sorted DiscoveredEndpoints.
	paths := make([]string, 0, len(epMap))
	for p := range epMap {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	endpoints := make([]DiscoveredEndpoint, 0, len(paths))
	probeUnion := make(map[string]struct{})
	for _, p := range paths {
		if len(endpoints) >= maxEndpoints {
			break
		}
		agg := epMap[p]
		sort.Strings(agg.methods)
		sort.Strings(agg.queryParams)
		sort.Strings(agg.bodyFields)
		cat, recProbes := ClassifyAndRecommendProbes(p)
		for _, rp := range recProbes {
			probeUnion[rp] = struct{}{}
		}
		prefMethod := agg.methods[0]
		for _, preferred := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodGet, http.MethodDelete} {
			if methodInSlice(agg.methods, preferred) {
				prefMethod = preferred
				break
			}
		}
		endpoints = append(endpoints, DiscoveredEndpoint{
			Path:              p,
			Methods:           agg.methods,
			Sources:           []string{format},
			Category:          cat,
			RecommendedProbes: recProbes,
			QueryParams:       agg.queryParams,
			BodyFields:        agg.bodyFields,
			ContentType:       agg.contentType,
			PreferredMethod:   prefMethod,
			BodyTemplate:      agg.bodyTmpl,
		})
	}

	cookieNames := sortedSetKeys(allCookieNamesSet)
	authHint.CookieNames = cookieNames
	authHint.APIKeyHeaders = sortedSetKeys(apiKeyHdrSet)
	authHint.CSRFHeaders = sortedSetKeys(csrfHdrSet)
	authHint.CustomAuthHeaders = sortedSetKeys(customAuthHdrSet)

	fingerprints := DetectFingerprints(allRespHeaders, cookieNames, paths)
	for _, fp := range fingerprints {
		for _, rp := range fp.RecommendedProbes {
			probeUnion[rp] = struct{}{}
		}
	}

	var crudPlans []CRUDResourcePlan
	if includeCRUD && len(endpoints) > 0 {
		crudPlans = PlanCRUDResourcesFromEndpoints(endpoints, CRUDPlanOptions{MaxResources: 25})
	}

	digest := sha256.Sum256(raw)

	return &TrafficImportResult{
		Format:            format,
		EntriesParsed:     len(exchanges),
		EntriesFiltered:   filteredCount,
		ObservedHosts:     sortedSetKeys(observedHostsSet),
		Endpoints:         endpoints,
		WorkflowSteps:     steps,
		CRUDPlans:         crudPlans,
		Fingerprints:      fingerprints,
		AuthHints:         authHint,
		RecommendedProbes: sortedSetKeys(probeUnion),
		ImportSHA256:      hex.EncodeToString(digest[:]),
	}, nil
}

// DetectFingerprints passively identifies WAFs, CDNs, frameworks, and runtimes from response headers, cookie names, and routes.
func DetectFingerprints(lowerRespHeaders map[string]string, cookieNames []string, routes []string) []TechFingerprint {
	seen := make(map[string]bool)
	out := make([]TechFingerprint, 0)
	add := func(fp TechFingerprint) {
		if seen[fp.Name] {
			return
		}
		seen[fp.Name] = true
		out = append(out, fp)
	}

	serverHdr := strings.ToLower(lowerRespHeaders["server"])
	poweredBy := strings.ToLower(lowerRespHeaders["x-powered-by"])

	// WAF / CDN fingerprints
	if lowerRespHeaders["cf-ray"] != "" || strings.Contains(serverHdr, "cloudflare") {
		add(TechFingerprint{
			Name:              "Cloudflare WAF/CDN",
			Category:          "waf",
			Confidence:        "high",
			Evidence:          "header:cf-ray/server",
			RecommendedProbes: []string{"plugin-appsec-001-waf_sqli_unicode_bypass", "plugin-appsec-012-cache_poison_x_forwarded_host"},
		})
	}
	if lowerRespHeaders["x-amz-cf-id"] != "" || lowerRespHeaders["x-amzn-requestid"] != "" || strings.Contains(serverHdr, "cloudfront") {
		add(TechFingerprint{
			Name:              "AWS CloudFront / API Gateway",
			Category:          "cdn",
			Confidence:        "high",
			Evidence:          "header:x-amz-cf-id/x-amzn-requestid",
			RecommendedProbes: []string{"plugin-appsec-012-cache_poison_x_forwarded_host", "plugin-cloud-001-aws_imdsv2_enforcement"},
		})
	}
	if lowerRespHeaders["x-akamai-transformed"] != "" || strings.Contains(serverHdr, "akamai") {
		add(TechFingerprint{
			Name:              "Akamai Edge / WAF",
			Category:          "waf",
			Confidence:        "high",
			Evidence:          "header:x-akamai-transformed",
			RecommendedProbes: []string{"plugin-appsec-012-cache_poison_x_forwarded_host"},
		})
	}

	// Web Server / Proxy fingerprints
	if strings.Contains(serverHdr, "nginx") {
		add(TechFingerprint{
			Name:              "Nginx",
			Category:          "server",
			Confidence:        "high",
			Evidence:          "header:server=nginx",
			RecommendedProbes: []string{"plugin-appsec-009-http_smuggling_cl_te", "plugin-appsec-018-path_normalization_bypass"},
		})
	} else if strings.Contains(serverHdr, "envoy") {
		add(TechFingerprint{
			Name:              "Envoy Proxy",
			Category:          "server",
			Confidence:        "high",
			Evidence:          "header:server=envoy",
			RecommendedProbes: []string{"plugin-appsec-360-http2_grpc_alpn_frame_audit", "plugin-appsec-009-http_smuggling_cl_te"},
		})
	}

	// Framework / Runtime fingerprints from headers
	if strings.Contains(poweredBy, "next.js") || lowerRespHeaders["x-nextjs-cache"] != "" || lowerRespHeaders["x-middleware-rewrite"] != "" {
		add(TechFingerprint{
			Name:              "Next.js",
			Category:          "framework",
			Confidence:        "high",
			Evidence:          "header:x-powered-by/x-nextjs-cache",
			RecommendedProbes: []string{"plugin-appsec-369-nextjs_middleware_subrequest_bypass", "plugin-appsec-370-nextjs_server_action_csrf_origin_audit", "plugin-appsec-371-nextjs_image_optimizer_ssrf_domains"},
		})
	} else if strings.Contains(poweredBy, "express") {
		add(TechFingerprint{
			Name:              "Express.js (Node.js)",
			Category:          "framework",
			Confidence:        "high",
			Evidence:          "header:x-powered-by=express",
			RecommendedProbes: []string{"plugin-appsec-060-prototype_pollution_json", "plugin-appsec-045-nosql_operator_injection"},
		})
	} else if strings.Contains(poweredBy, "asp.net") || lowerRespHeaders["x-aspnet-version"] != "" {
		add(TechFingerprint{
			Name:              "ASP.NET",
			Category:          "framework",
			Confidence:        "high",
			Evidence:          "header:x-powered-by/x-aspnet-version",
			RecommendedProbes: []string{"plugin-appsec-026-jwt_none_alg", "plugin-appsec-018-path_normalization_bypass"},
		})
	} else if strings.Contains(poweredBy, "php") {
		add(TechFingerprint{
			Name:              "PHP",
			Category:          "runtime",
			Confidence:        "high",
			Evidence:          "header:x-powered-by=php",
			RecommendedProbes: []string{"plugin-appsec-055-ssti_template_canary", "plugin-appsec-018-path_normalization_bypass"},
		})
	}

	// Framework hints from cookie names (never inspect cookie values!)
	for _, cn := range cookieNames {
		low := strings.ToLower(cn)
		switch {
		case low == "jsessionid":
			add(TechFingerprint{
				Name:              "Java Servlet / Spring",
				Category:          "framework",
				Confidence:        "medium",
				Evidence:          "cookie:JSESSIONID",
				RecommendedProbes: []string{"plugin-appsec-372-spring_cloud_gateway_actuator_routes", "plugin-appsec-055-ssti_template_canary"},
			})
		case low == "csrftoken" || low == "sessionid":
			add(TechFingerprint{
				Name:              "Django / Python Web",
				Category:          "framework",
				Confidence:        "medium",
				Evidence:          "cookie:" + cn,
				RecommendedProbes: []string{"plugin-appsec-055-ssti_template_canary"},
			})
		case low == "laravel_session" || low == "xsrf-token":
			add(TechFingerprint{
				Name:              "Laravel / Symfony",
				Category:          "framework",
				Confidence:        "medium",
				Evidence:          "cookie:" + cn,
				RecommendedProbes: []string{"plugin-appsec-055-ssti_template_canary"},
			})
		case low == "connect.sid":
			add(TechFingerprint{
				Name:              "Express.js (Node.js)",
				Category:          "framework",
				Confidence:        "medium",
				Evidence:          "cookie:connect.sid",
				RecommendedProbes: []string{"plugin-appsec-060-prototype_pollution_json", "plugin-appsec-045-nosql_operator_injection"},
			})
		case strings.HasPrefix(low, "next-auth") || strings.HasPrefix(low, "__secure-next-auth"):
			add(TechFingerprint{
				Name:              "Next.js",
				Category:          "framework",
				Confidence:        "high",
				Evidence:          "cookie:" + cn,
				RecommendedProbes: []string{"plugin-appsec-369-nextjs_middleware_subrequest_bypass", "plugin-appsec-370-nextjs_server_action_csrf_origin_audit"},
			})
		}
	}

	// Route-based hints
	for _, r := range routes {
		low := strings.ToLower(r)
		if strings.Contains(low, "/_next/") {
			add(TechFingerprint{
				Name:              "Next.js",
				Category:          "framework",
				Confidence:        "high",
				Evidence:          "route:/_next/*",
				RecommendedProbes: []string{"plugin-appsec-369-nextjs_middleware_subrequest_bypass", "plugin-appsec-371-nextjs_image_optimizer_ssrf_domains"},
			})
		}
		if strings.Contains(low, "/actuator") {
			add(TechFingerprint{
				Name:              "Java Servlet / Spring",
				Category:          "framework",
				Confidence:        "high",
				Evidence:          "route:/actuator*",
				RecommendedProbes: []string{"plugin-appsec-372-spring_cloud_gateway_actuator_routes"},
			})
		}
		if strings.Contains(low, "/graphql") {
			add(TechFingerprint{
				Name:              "GraphQL API",
				Category:          "framework",
				Confidence:        "high",
				Evidence:          "route:/graphql",
				RecommendedProbes: []string{"plugin-appsec-076-graphql_introspection", "plugin-appsec-363-diff_graphql_alias_authz_oracle"},
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func parseImportURL(rawURL string) (host string, cleanPath string, queryParamNames []string, ok bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || HasHTTPControlOrSpace(trimmed) {
		return "", "", nil, false
	}
	if strings.HasPrefix(trimmed, "/") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", "", nil, false
		}
		norm := NormalizeCandidateRoute(u.Path)
		if norm == "" {
			return "", "", nil, false
		}
		return "", norm, extractQueryParamNames(u.Query()), true
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", nil, false
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	norm := NormalizeCandidateRoute(p)
	if norm == "" {
		return "", "", nil, false
	}
	return strings.ToLower(u.Hostname()), norm, extractQueryParamNames(u.Query()), true
}

func extractQueryParamNames(vals url.Values) []string {
	out := make([]string, 0, len(vals))
	for k := range vals {
		k = strings.TrimSpace(k)
		if k != "" && !HasHTTPControlOrSpace(k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func sanitizeQueryInPath(rawURL string, cleanPath string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.RawQuery == "" {
		return cleanPath
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if HasHTTPControlOrSpace(k) {
			continue
		}
		v := q.Get(k)
		if IsSensitiveWorkflowVar(k) || reJWTTokenValue.MatchString(v) {
			v = "REDACTED"
		}
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
	}
	if len(parts) == 0 {
		return cleanPath
	}
	candidate := cleanPath + "?" + strings.Join(parts, "&")
	if len(candidate) > 384 {
		return cleanPath
	}
	return candidate
}

func parameterizeDynamicPathSegments(p string) string {
	if p == "" || p == "/" {
		return p
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if reUUIDSegment.MatchString(seg) || reNumericSegment.MatchString(seg) || reHex24Segment.MatchString(seg) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func sanitizeAndExtractBody(body string, contentType string) (string, []string) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(strings.ToLower(contentType), "json") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			fields := make([]string, 0)
			sanitized := sanitizeJSONValue(parsed, "", &fields, 0)
			sort.Strings(fields)
			b, err := json.Marshal(sanitized)
			if err == nil {
				res := string(b)
				if len(res) > MaxSynthesizedTemplateBytes {
					res = res[:MaxSynthesizedTemplateBytes]
				}
				return res, fields
			}
		}
	}
	if strings.Contains(strings.ToLower(contentType), "x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(trimmed); err == nil && len(vals) > 0 {
			fields := make([]string, 0, len(vals))
			cleanVals := url.Values{}
			for k, vs := range vals {
				fields = append(fields, k)
				if IsSensitiveWorkflowVar(k) {
					cleanVals.Set(k, "<REDACTED>")
				} else if len(vs) > 0 {
					cleanVals.Set(k, vs[0])
				}
			}
			sort.Strings(fields)
			return cleanVals.Encode(), fields
		}
	}
	// Unknown / raw text payload: never echo potential secrets back verbatim.
	if len(trimmed) > 512 {
		return "<REDACTED_RAW_BODY>", nil
	}
	return trimmed, nil
}

func sanitizeJSONValue(node any, prefix string, fields *[]string, depth int) any {
	if depth > maxSchemaDepth {
		return "<TRUNCATED>"
	}
	switch v := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		keys := sortedMapKeys(v)
		for _, k := range keys {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			*fields = appendUniqueString(*fields, path)
			if IsSensitiveWorkflowVar(k) || isSensitiveBodyKey(k) {
				out[k] = "<REDACTED_" + strings.ToUpper(sanitizeIdent(k)) + ">"
				continue
			}
			out[k] = sanitizeJSONValue(v[k], path, fields, depth+1)
		}
		return out
	case []any:
		if len(v) == 0 {
			return v
		}
		// Keep first element as representative sample to stay compact.
		return []any{sanitizeJSONValue(v[0], prefix, fields, depth+1)}
	case string:
		if reJWTTokenValue.MatchString(v) {
			return "<REDACTED_JWT>"
		}
		return v
	default:
		return v
	}
}

func isSensitiveBodyKey(k string) bool {
	low := strings.ToLower(strings.TrimSpace(k))
	for _, kw := range []string{"password", "passwd", "secret", "token", "apikey", "api_key", "credit_card", "card_number", "cvv", "ssn", "private_key", "otp", "pin"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func sanitizeIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "SECRET"
	}
	return b.String()
}

func redactWorkflowStepHeaders(raw map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range raw {
		kTrim := strings.TrimSpace(k)
		if kTrim == "" || HasHTTPControlOrSpace(kTrim) || HasCRLFOrCtrl(v) {
			continue
		}
		low := strings.ToLower(kTrim)
		switch {
		// Drop hop-by-hop / auto-computed / raw cookie headers.
		case low == "host" || low == "content-length" || low == "connection" || low == "accept-encoding" || low == "user-agent" || low == "cookie":
			continue
		case low == "authorization" || low == "proxy-authorization":
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "bearer ") {
				out[kTrim] = "Bearer {{auth_token}}"
			} else {
				out[kTrim] = "{{auth_header}}"
			}
		case strings.Contains(low, "csrf") || strings.Contains(low, "xsrf"):
			out[kTrim] = "{{csrf_token}}"
		case strings.Contains(low, "api-key") || strings.Contains(low, "apikey") || strings.Contains(low, "token") || strings.Contains(low, "secret") || strings.Contains(low, "auth"):
			out[kTrim] = "{{redacted_" + strings.ToLower(sanitizeIdent(kTrim)) + "}}"
		case low == "content-type" || low == "accept" || low == "origin" || low == "x-requested-with" || strings.HasPrefix(low, "x-tenant") || strings.HasPrefix(low, "x-org"):
			out[kTrim] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractCookieNamesFromHeader(raw string) []string {
	var names []string
	for _, part := range strings.Split(raw, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) >= 1 {
			n := strings.TrimSpace(kv[0])
			if n != "" && !HasHTTPControlOrSpace(n) {
				names = append(names, n)
			}
		}
	}
	return names
}

func extractSetCookieName(raw string) string {
	first := strings.SplitN(strings.TrimSpace(raw), ";", 2)[0]
	kv := strings.SplitN(first, "=", 2)
	if len(kv) == 0 {
		return ""
	}
	n := strings.TrimSpace(kv[0])
	if HasHTTPControlOrSpace(n) {
		return ""
	}
	return n
}

func headerLookupCI(m map[string]string, key string) string {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func normalizeContentType(ct string) string {
	base := strings.SplitN(strings.TrimSpace(ct), ";", 2)[0]
	return strings.ToLower(strings.TrimSpace(base))
}

func sortedSetKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
