package webprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// EndpointSpec is the unified, schema-aware attack surface node inside TargetSurfaceModel.
type EndpointSpec struct {
	Path               string               `json:"path"`
	Methods            []string             `json:"methods"`
	Sources            []string             `json:"sources"`
	Category           string               `json:"category,omitempty"`
	QueryParams        []string             `json:"query_params,omitempty"`
	BodyFields         []string             `json:"body_fields,omitempty"`
	RequiredBodyFields []string             `json:"required_body_fields,omitempty"`
	HeaderParams       []string             `json:"header_params,omitempty"`
	CookieParams       []string             `json:"cookie_params,omitempty"`
	ContentType        string               `json:"content_type,omitempty"`
	PreferredMethod    string               `json:"preferred_method,omitempty"`
	BodyTemplate       string               `json:"body_template,omitempty"`
	SamplePayload      any                  `json:"sample_payload,omitempty"`
	MultipartFields    []MultipartFieldSpec `json:"multipart_fields,omitempty"`
	RecommendedProbes  []string             `json:"recommended_probes,omitempty"`
	AuthRequired       bool                 `json:"auth_required,omitempty"`
}

// TargetSurfaceSummary provides compact telemetry about the unified attack surface graph.
type TargetSurfaceSummary struct {
	TotalEndpoints      int      `json:"total_endpoints"`
	QueryParamCount     int      `json:"query_param_count"`
	BodyFieldCount      int      `json:"body_field_count"`
	WriteEndpoints      int      `json:"write_endpoints"`
	GraphQLPaths        []string `json:"graphql_paths,omitempty"`
	DetectedTechs       []string `json:"detected_techs,omitempty"`
	RecommendedTags     []string `json:"recommended_tags,omitempty"`
	RecommendedC11Probes []string `json:"recommended_c11_probes,omitempty"`
}

// TargetSurfaceModel unifies OpenAPI, HAR/Postman/Burp traffic, ActiveDiscovery,
// DOM Sidecar SPA crawling, and seed URLs into one deduplicated surface graph.
type TargetSurfaceModel struct {
	byPath       map[string]*EndpointSpec
	order        []string
	Fingerprints []TechFingerprint
	AuthHints    RedactedAuthHint
	GraphQLPaths []string
}

// NewTargetSurfaceModel initializes an empty attack surface graph.
func NewTargetSurfaceModel() *TargetSurfaceModel {
	return &TargetSurfaceModel{
		byPath: make(map[string]*EndpointSpec),
	}
}

func (m *TargetSurfaceModel) upsertPath(rawPath string) *EndpointSpec {
	clean := strings.TrimSpace(rawPath)
	if clean == "" {
		return nil
	}
	var queryKeys []string
	if u, err := url.Parse("http://local" + clean); err == nil {
		if u.Path != "" {
			clean = u.Path
		}
		for k := range u.Query() {
			queryKeys = append(queryKeys, k)
		}
	} else if idx := strings.IndexByte(clean, '?'); idx >= 0 {
		clean = clean[:idx]
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	ep, ok := m.byPath[clean]
	if !ok {
		ep = &EndpointSpec{Path: clean}
		m.byPath[clean] = ep
		m.order = append(m.order, clean)
	}
	if len(queryKeys) > 0 {
		sort.Strings(queryKeys)
		ep.QueryParams = uniqueNonEmptyStrings(append(ep.QueryParams, queryKeys...))
	}
	if strings.Contains(strings.ToLower(clean), "graphql") {
		m.GraphQLPaths = uniqueNonEmptyStrings(append(m.GraphQLPaths, clean))
	}
	return ep
}

// AddDiscoveredEndpoints merges OpenAPI / HTML / TrafficImport endpoints preserving full body/param schemas.
func (m *TargetSurfaceModel) AddDiscoveredEndpoints(eps []DiscoveredEndpoint) {
	for _, dep := range eps {
		ep := m.upsertPath(dep.Path)
		if ep == nil {
			continue
		}
		ep.Methods = mergeUpperMethods(ep.Methods, dep.Methods)
		ep.Sources = uniqueNonEmptyStrings(append(ep.Sources, dep.Sources...))
		if ep.Category == "" && dep.Category != "" {
			ep.Category = dep.Category
		}
		ep.QueryParams = uniqueNonEmptyStrings(append(ep.QueryParams, dep.QueryParams...))
		ep.BodyFields = uniqueNonEmptyStrings(append(ep.BodyFields, dep.BodyFields...))
		ep.RequiredBodyFields = uniqueNonEmptyStrings(append(ep.RequiredBodyFields, dep.RequiredBodyFields...))
		ep.RecommendedProbes = uniqueNonEmptyStrings(append(ep.RecommendedProbes, dep.RecommendedProbes...))
		if ep.ContentType == "" && dep.ContentType != "" {
			ep.ContentType = dep.ContentType
		}
		if ep.PreferredMethod == "" && dep.PreferredMethod != "" {
			ep.PreferredMethod = strings.ToUpper(strings.TrimSpace(dep.PreferredMethod))
		}
		if ep.BodyTemplate == "" && dep.BodyTemplate != "" {
			ep.BodyTemplate = dep.BodyTemplate
		}
		if ep.SamplePayload == nil && dep.SamplePayload != nil {
			ep.SamplePayload = dep.SamplePayload
		}
		if len(ep.MultipartFields) == 0 && len(dep.MultipartFields) > 0 {
			ep.MultipartFields = append([]MultipartFieldSpec(nil), dep.MultipartFields...)
		}
		// Extract keys from SamplePayload / BodyTemplate if BodyFields was empty.
		if len(ep.BodyFields) == 0 && ep.BodyTemplate != "" {
			ep.BodyFields = extractJSONObjectKeys(ep.BodyTemplate)
		}
	}
}

// AddTrafficImport ingests a HAR/Postman/Burp TrafficImportResult into the unified surface graph.
func (m *TargetSurfaceModel) AddTrafficImport(ti *TrafficImportResult) {
	if ti == nil {
		return
	}
	m.AddDiscoveredEndpoints(ti.Endpoints)
	m.Fingerprints = append(m.Fingerprints, ti.Fingerprints...)
	if ti.AuthHints.HasBearerAuth {
		m.AuthHints.HasBearerAuth = true
	}
	if ti.AuthHints.HasBasicAuth {
		m.AuthHints.HasBasicAuth = true
	}
	m.AuthHints.APIKeyHeaders = uniqueNonEmptyStrings(append(m.AuthHints.APIKeyHeaders, ti.AuthHints.APIKeyHeaders...))
	m.AuthHints.CookieNames = uniqueNonEmptyStrings(append(m.AuthHints.CookieNames, ti.AuthHints.CookieNames...))
	m.AuthHints.CSRFHeaders = uniqueNonEmptyStrings(append(m.AuthHints.CSRFHeaders, ti.AuthHints.CSRFHeaders...))
}

// AddActiveDiscovery merges discovered paths and query parameters from ActiveDiscovery.
func (m *TargetSurfaceModel) AddActiveDiscovery(ad *ActiveDiscoveryReport) {
	if ad == nil {
		return
	}
	m.AddDiscoveredEndpoints(ad.Endpoints)
	for _, dp := range ad.DiscoveredParams {
		ep := m.upsertPath(dp.Path)
		if ep != nil {
			ep.Methods = mergeUpperMethods(ep.Methods, []string{http.MethodGet})
			ep.Sources = uniqueNonEmptyStrings(append(ep.Sources, "active_discovery"))
			ep.QueryParams = uniqueNonEmptyStrings(append(ep.QueryParams, dp.ParamName))
		}
	}
}

// AddSPACrawl merges routes and XHR/Fetch/Form endpoints from DOM Sidecar crawl.
func (m *TargetSurfaceModel) AddSPACrawl(crawl *SPACrawlResult) {
	if crawl == nil {
		return
	}
	for _, vp := range crawl.VisitedPages {
		if p, ok := vp["path"].(string); ok && p != "" {
			ep := m.upsertPath(p)
			if ep != nil {
				ep.Methods = mergeUpperMethods(ep.Methods, []string{http.MethodGet})
				ep.Sources = uniqueNonEmptyStrings(append(ep.Sources, "spa_crawl_page"))
			}
		}
	}
	for _, ce := range crawl.DiscoveredEndpoints {
		ep := m.upsertPath(ce.Path)
		if ep == nil {
			continue
		}
		methods := ce.Methods
		if len(methods) == 0 {
			methods = []string{http.MethodGet}
		}
		ep.Methods = mergeUpperMethods(ep.Methods, methods)
		src := ce.Source
		if src == "" {
			src = "spa_crawl"
		}
		ep.Sources = uniqueNonEmptyStrings(append(ep.Sources, src))
		if ep.ContentType == "" && ce.ContentType != "" {
			ep.ContentType = ce.ContentType
		}
		if ep.BodyTemplate == "" && ce.BodySample != "" {
			ep.BodyTemplate = ce.BodySample
			ep.BodyFields = uniqueNonEmptyStrings(append(ep.BodyFields, extractJSONObjectKeys(ce.BodySample)...))
		}
	}
}

// AddSeedPaths merges operator seed URLs (including embedded query params).
func (m *TargetSurfaceModel) AddSeedPaths(seeds []string) {
	for _, s := range seeds {
		ep := m.upsertPath(s)
		if ep != nil {
			ep.Methods = mergeUpperMethods(ep.Methods, []string{http.MethodGet})
			ep.Sources = uniqueNonEmptyStrings(append(ep.Sources, "seed"))
		}
	}
}

// EndpointsList returns all unified EndpointSpec records in deterministic discovery order.
func (m *TargetSurfaceModel) EndpointsList() []*EndpointSpec {
	out := make([]*EndpointSpec, 0, len(m.order))
	for _, p := range m.order {
		if ep := m.byPath[p]; ep != nil {
			out = append(out, ep)
		}
	}
	return out
}

// Paths returns deduplicated normalized endpoint paths.
func (m *TargetSurfaceModel) Paths() []string {
	out := make([]string, len(m.order))
	copy(out, m.order)
	return out
}

// ToDiscoveredEndpoints converts the unified surface back into []DiscoveredEndpoint for CRUD/planner engines.
func (m *TargetSurfaceModel) ToDiscoveredEndpoints() []DiscoveredEndpoint {
	out := make([]DiscoveredEndpoint, 0, len(m.order))
	for _, p := range m.order {
		ep := m.byPath[p]
		if ep == nil {
			continue
		}
		out = append(out, DiscoveredEndpoint{
			Path:               ep.Path,
			Methods:            ep.Methods,
			Sources:            ep.Sources,
			Category:           ep.Category,
			RecommendedProbes:  ep.RecommendedProbes,
			QueryParams:        ep.QueryParams,
			BodyFields:         ep.BodyFields,
			RequiredBodyFields: ep.RequiredBodyFields,
			ContentType:        ep.ContentType,
			PreferredMethod:    ep.PreferredMethod,
			SamplePayload:      ep.SamplePayload,
			BodyTemplate:       ep.BodyTemplate,
			MultipartFields:    ep.MultipartFields,
		})
	}
	return out
}

// SynthesizeParamTargets generates fuzz/exploit targets across query, json_body, form, and multipart surfaces.
func (m *TargetSurfaceModel) SynthesizeParamTargets(explicit []ParamSurfaceTarget, seedPaths []string, maxTargets int) []ParamSurfaceTarget {
	targets := append([]ParamSurfaceTarget(nil), explicit...)

	// Preserve concrete baseline values from seed URLs (?q=test).
	seedBaselines := make(map[string]string)
	for _, sp := range seedPaths {
		if u, err := url.Parse("http://local" + sp); err == nil {
			for k, vals := range u.Query() {
				if len(vals) > 0 && vals[0] != "" {
					seedBaselines[u.Path+"|"+k] = vals[0]
				}
			}
		}
	}

	for _, p := range m.order {
		ep := m.byPath[p]
		if ep == nil {
			continue
		}
		for _, qp := range ep.QueryParams {
			bVal := seedBaselines[ep.Path+"|"+qp]
			if bVal == "" {
				bVal = "1"
			}
			targets = append(targets, ParamSurfaceTarget{
				Method:        http.MethodGet,
				Path:          ep.Path,
				ParamLocation: "query",
				ParamName:     qp,
				BaselineValue: bVal,
			})
		}

		// Synthesize POST/PUT/PATCH body parameter targets from OpenAPI/HAR/SPA schemas.
		bodyMethod := ep.PreferredMethod
		if bodyMethod == "" || bodyMethod == http.MethodGet || bodyMethod == http.MethodHead || bodyMethod == http.MethodDelete {
			bodyMethod = firstWriteMethod(ep.Methods)
		}
		if bodyMethod != "" && (len(ep.BodyFields) > 0 || ep.BodyTemplate != "" || len(ep.MultipartFields) > 0) {
			ct := strings.ToLower(ep.ContentType)
			if len(ep.MultipartFields) > 0 || strings.Contains(ct, "multipart/form-data") {
				for _, mf := range ep.MultipartFields {
					targets = append(targets, ParamSurfaceTarget{
						Method:        bodyMethod,
						Path:          ep.Path,
						ParamLocation: "multipart",
						ParamName:     mf.Name,
						BaselineValue: "canary",
						BaseBody:      ep.BodyTemplate,
					})
				}
			} else if strings.Contains(ct, "application/x-www-form-urlencoded") {
				baseBody := ep.BodyTemplate
				if baseBody == "" {
					baseBody = buildFormTemplate(ep.BodyFields)
				}
				for _, bf := range ep.BodyFields {
					targets = append(targets, ParamSurfaceTarget{
						Method:        bodyMethod,
						Path:          ep.Path,
						ParamLocation: "form",
						ParamName:     bf,
						BaselineValue: "test",
						BaseBody:      baseBody,
					})
				}
			} else {
				baseBody := ep.BodyTemplate
				if baseBody == "" {
					baseBody = buildJSONTemplate(ep.BodyFields, ep.SamplePayload)
				}
				fields := ep.BodyFields
				if len(fields) == 0 && baseBody != "" {
					fields = extractJSONObjectKeys(baseBody)
				}
				for _, bf := range fields {
					targets = append(targets, ParamSurfaceTarget{
						Method:        bodyMethod,
						Path:          ep.Path,
						ParamLocation: "json_body",
						ParamName:     bf,
						BaselineValue: "test",
						BaseBody:      baseBody,
					})
				}
			}
		}
	}

	targets = dedupeParamTargets(targets)
	if maxTargets > 0 && len(targets) > maxTargets {
		targets = targets[:maxTargets]
	}
	return targets
}

// SynthesizeAuthzTargets creates multi-method (GET + POST/PUT/PATCH/DELETE) AuthzDiff targets.
func (m *TargetSurfaceModel) SynthesizeAuthzTargets(owner AuthProfile, maxTargets int) []AuthzDiffTarget {
	if maxTargets <= 0 {
		maxTargets = 30
	}
	var out []AuthzDiffTarget
	seen := make(map[string]bool)
	for _, p := range m.order {
		ep := m.byPath[p]
		if ep == nil || !strings.HasPrefix(ep.Path, "/") {
			continue
		}
		methods := ep.Methods
		if len(methods) == 0 {
			methods = []string{http.MethodGet}
		}
		lowPath := strings.ToLower(ep.Path)
		isAdminRoute := strings.Contains(lowPath, "/admin") || strings.Contains(lowPath, "/internal") || strings.Contains(lowPath, "/billing")
		for _, meth := range methods {
			mUp := strings.ToUpper(strings.TrimSpace(meth))
			if mUp == "" || mUp == http.MethodOptions || mUp == http.MethodHead {
				continue
			}
			key := mUp + "|" + ep.Path
			if seen[key] {
				continue
			}
			seen[key] = true
			tgt := AuthzDiffTarget{
				Method:        mUp,
				Path:          ep.Path,
				OwnerProfile:  owner.Name,
				OwnerTenantID: owner.TenantID,
			}
			if isAdminRoute {
				tgt.AllowedRoles = []string{"admin", "owner"}
			}
			if mUp == http.MethodPost || mUp == http.MethodPut || mUp == http.MethodPatch {
				if ep.BodyTemplate != "" {
					tgt.Body = ep.BodyTemplate
				} else if len(ep.BodyFields) > 0 {
					tgt.Body = buildJSONTemplate(ep.BodyFields, ep.SamplePayload)
				}
				if ep.ContentType != "" {
					tgt.ContentType = ep.ContentType
				} else if tgt.Body != "" {
					tgt.ContentType = "application/json"
				}
			}
			out = append(out, tgt)
			if len(out) >= maxTargets {
				return out
			}
		}
	}
	return out
}

// RecommendTemplatesAndC11Probes maps detected tech fingerprints & endpoint categories to template tags and C11 probes.
func (m *TargetSurfaceModel) RecommendTemplatesAndC11Probes() ([]string, []string) {
	var tags []string
	var c11 []string

	for _, fp := range m.Fingerprints {
		name := strings.ToLower(fp.Name)
		switch {
		case strings.Contains(name, "graphql"):
			tags = append(tags, "graphql")
			c11 = append(c11, "weblogic_047_graphql_persisted_query_enforce")
		case strings.Contains(name, "jwt") || strings.Contains(name, "bearer"):
			tags = append(tags, "jwt", "auth")
			c11 = append(c11, "appsec_094_jwt_alg_none_bypass", "appsec_095_jwt_weak_hmac_secret")
		case strings.Contains(name, "oauth") || strings.Contains(name, "oidc"):
			tags = append(tags, "oauth", "oidc")
			c11 = append(c11, "appsec_102_oauth_redirect_uri_bypass")
		case strings.Contains(name, "spring") || strings.Contains(name, "actuator"):
			tags = append(tags, "spring", "actuator")
			c11 = append(c11, "appsec_155_spel_expression_injection")
		case strings.Contains(name, "nginx"):
			tags = append(tags, "nginx")
			c11 = append(c11, "appsec_174_nginx_alias_traversal")
		case strings.Contains(name, "wordpress"):
			tags = append(tags, "wordpress")
		case strings.Contains(name, "next") || strings.Contains(name, "react") || strings.Contains(name, "vue"):
			tags = append(tags, "spa", "xss")
			c11 = append(c11, "client_001_dom_sink_innerhtml_dataflow", "client_003_dom_sink_react_dangerous_html")
		}
		c11 = append(c11, fp.RecommendedProbes...)
	}
	for _, p := range m.order {
		ep := m.byPath[p]
		if ep == nil {
			continue
		}
		c11 = append(c11, ep.RecommendedProbes...)
		if strings.Contains(strings.ToLower(ep.Path), "upload") || len(ep.MultipartFields) > 0 {
			tags = append(tags, "upload")
			c11 = append(c11, "weblogic_037_file_upload_magic_vs_mime_check")
		}
		if strings.Contains(strings.ToLower(ep.Path), "checkout") || strings.Contains(strings.ToLower(ep.Path), "order") {
			c11 = append(c11, "weblogic_001_checkout_price_integrity")
		}
	}
	if len(m.GraphQLPaths) > 0 {
		tags = append(tags, "graphql")
		c11 = append(c11, "weblogic_047_graphql_persisted_query_enforce")
	}
	return uniqueNonEmptyStrings(tags), uniqueNonEmptyStrings(c11)
}

// Summary produces a compact TargetSurfaceSummary for reporting.
func (m *TargetSurfaceModel) Summary() TargetSurfaceSummary {
	qCount, bCount, wCount := 0, 0, 0
	for _, p := range m.order {
		ep := m.byPath[p]
		if ep == nil {
			continue
		}
		qCount += len(ep.QueryParams)
		bCount += len(ep.BodyFields)
		if firstWriteMethod(ep.Methods) != "" {
			wCount++
		}
	}
	techs := make([]string, 0, len(m.Fingerprints))
	for _, fp := range m.Fingerprints {
		techs = append(techs, fp.Name)
	}
	tags, c11 := m.RecommendTemplatesAndC11Probes()
	return TargetSurfaceSummary{
		TotalEndpoints:       len(m.order),
		QueryParamCount:      qCount,
		BodyFieldCount:       bCount,
		WriteEndpoints:       wCount,
		GraphQLPaths:         append([]string(nil), m.GraphQLPaths...),
		DetectedTechs:        uniqueNonEmptyStrings(techs),
		RecommendedTags:      tags,
		RecommendedC11Probes: c11,
	}
}

// TokenBucketLimiter implements a thread-safe global RPS rate limiter for webprobe workers.
type TokenBucketLimiter struct {
	mu         sync.Mutex
	rps        float64
	tokens     float64
	maxTokens  float64
	lastRefill time.Time
}

// NewTokenBucketLimiter creates a limiter capped at rps requests/sec (rps <= 0 disables rate limiting).
func NewTokenBucketLimiter(rps float64) *TokenBucketLimiter {
	if rps <= 0 {
		return nil
	}
	burst := rps
	if burst < 1.0 {
		burst = 1.0
	}
	return &TokenBucketLimiter{
		rps:        rps,
		tokens:     burst,
		maxTokens:  burst,
		lastRefill: time.Now(),
	}
}

// Wait blocks until one request token is available or ctx is cancelled.
func (l *TokenBucketLimiter) Wait(ctx context.Context) error {
	if l == nil || l.rps <= 0 {
		return nil
	}
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.lastRefill).Seconds()
		if elapsed > 0 {
			l.tokens += elapsed * l.rps
			if l.tokens > l.maxTokens {
				l.tokens = l.maxTokens
			}
			l.lastRefill = now
		}
		if l.tokens >= 1.0 {
			l.tokens -= 1.0
			l.mu.Unlock()
			return nil
		}
		waitDur := time.Duration(((1.0 - l.tokens) / l.rps) * float64(time.Second))
		if waitDur < 5*time.Millisecond {
			waitDur = 5 * time.Millisecond
		}
		l.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// RunBoundedWorkers processes items concurrently across at most concurrency goroutines while honoring limiter and ctx.
func RunBoundedWorkers[T any](ctx context.Context, items []T, concurrency int, limiter *TokenBucketLimiter, fn func(context.Context, T)) {
	if len(items) == 0 {
		return
	}
	workers := concurrency
	if workers <= 0 {
		workers = 4
	}
	if workers > 32 {
		workers = 32
	}
	if workers > len(items) {
		workers = len(items)
	}
	ch := make(chan T, len(items))
	for _, it := range items {
		ch <- it
	}
	close(ch)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				if ctx.Err() != nil {
					return
				}
				if err := limiter.Wait(ctx); err != nil {
					return
				}
				fn(ctx, it)
			}
		}()
	}
	wg.Wait()
}

func mergeUpperMethods(existing, incoming []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range append(append([]string(nil), existing...), incoming...) {
		up := strings.ToUpper(strings.TrimSpace(m))
		if up != "" && !seen[up] {
			seen[up] = true
			out = append(out, up)
		}
	}
	return out
}

func firstWriteMethod(methods []string) string {
	for _, pref := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		for _, m := range methods {
			if strings.EqualFold(m, pref) {
				return pref
			}
		}
	}
	return ""
}

func extractJSONObjectKeys(raw string) []string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &obj); err != nil || len(obj) == 0 {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func buildJSONTemplate(fields []string, sample any) string {
	if m, ok := sample.(map[string]any); ok && len(m) > 0 {
		if b, err := json.Marshal(m); err == nil {
			return string(b)
		}
	}
	if len(fields) == 0 {
		return "{}"
	}
	obj := make(map[string]any, len(fields))
	for _, f := range fields {
		obj[f] = "test"
	}
	b, _ := json.Marshal(obj)
	return string(b)
}

func buildFormTemplate(fields []string) string {
	if len(fields) == 0 {
		return ""
	}
	vals := url.Values{}
	for _, f := range fields {
		vals.Set(f, "test")
	}
	return vals.Encode()
}

func fmtReportURL(scheme, host string, port int, path string) string {
	return fmt.Sprintf("%s://%s:%d%s", scheme, host, port, path)
}
