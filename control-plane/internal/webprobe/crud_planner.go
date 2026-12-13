package webprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

var rePathParamSegment = regexp.MustCompile(`^\{([a-zA-Z0-9_.-]+)\}$`)

// CRUDResourcePlan represents a single OpenAPI-derived resource family (collection + item routes).
type CRUDResourcePlan struct {
	ResourceName    string   `json:"resource_name"`
	CollectionPath  string   `json:"collection_path"`
	ItemPathPattern string   `json:"item_path_pattern"`
	ParamName       string   `json:"param_name"`
	CreateMethod    string   `json:"create_method"`
	ReadMethod      string   `json:"read_method,omitempty"`
	UpdateMethod    string   `json:"update_method,omitempty"`
	DeleteMethod    string   `json:"delete_method,omitempty"`
	ContentType     string   `json:"content_type,omitempty"`
	CreateBody      string   `json:"create_body,omitempty"`
	UpdateBody      string   `json:"update_body,omitempty"`
	IDExtractPaths  []string `json:"id_extract_paths"`
}

// CRUDPlanOptions configures how stateful CRUD isolation plans are synthesized from discovered endpoints.
type CRUDPlanOptions struct {
	MaxResources int `json:"max_resources,omitempty"`
}

// PlanCRUDResourcesFromEndpoints pairs OpenAPI/discovered collection endpoints (POST /items)
// with their corresponding item endpoints (GET/PUT/PATCH/DELETE /items/{id}) for stateful isolation testing.
func PlanCRUDResourcesFromEndpoints(endpoints []DiscoveredEndpoint, opts CRUDPlanOptions) []CRUDResourcePlan {
	maxRes := opts.MaxResources
	if maxRes <= 0 {
		maxRes = 25
	}

	byPath := make(map[string]DiscoveredEndpoint, len(endpoints))
	for _, ep := range endpoints {
		p := strings.TrimRight(strings.TrimSpace(ep.Path), "/")
		if p == "" {
			p = "/"
		}
		byPath[p] = ep
	}

	plans := make([]CRUDResourcePlan, 0)
	seen := make(map[string]bool)

	for _, ep := range endpoints {
		itemPath := strings.TrimRight(strings.TrimSpace(ep.Path), "/")
		if itemPath == "" || itemPath == "/" {
			continue
		}
		lastSlash := strings.LastIndex(itemPath, "/")
		if lastSlash <= 0 {
			continue
		}
		lastSeg := itemPath[lastSlash+1:]
		paramName := ""
		if m := rePathParamSegment.FindStringSubmatch(lastSeg); len(m) == 2 {
			paramName = m[1]
		} else if lastSeg == "1" || lastSeg == "0" || strings.EqualFold(lastSeg, "id") {
			// DiscoverTargetEndpoints normalizes OpenAPI {id} path params to "1".
			paramName = "id"
			itemPath = itemPath[:lastSlash+1] + "{id}"
		} else {
			continue
		}
		collPath := itemPath[:lastSlash]
		if seen[collPath] {
			continue
		}

		collEp, hasColl := byPath[collPath]
		if !hasColl || !methodInSlice(collEp.Methods, http.MethodPost) {
			continue
		}

		plan := CRUDResourcePlan{
			ResourceName:    deriveResourceName(collPath),
			CollectionPath:  collPath,
			ItemPathPattern: itemPath,
			ParamName:       paramName,
			CreateMethod:    http.MethodPost,
			ContentType:     collEp.ContentType,
			CreateBody:      collEp.BodyTemplate,
			IDExtractPaths:  []string{"id", "data.id", "uuid", "data.uuid", paramName, "data." + paramName},
		}
		if plan.ContentType == "" {
			plan.ContentType = "application/json"
		}
		if plan.CreateBody == "" {
			plan.CreateBody = `{"name":"rico-validation-canary"}`
		}
		if methodInSlice(ep.Methods, http.MethodGet) {
			plan.ReadMethod = http.MethodGet
		}
		if methodInSlice(ep.Methods, http.MethodPatch) {
			plan.UpdateMethod = http.MethodPatch
			plan.UpdateBody = ep.BodyTemplate
		} else if methodInSlice(ep.Methods, http.MethodPut) {
			plan.UpdateMethod = http.MethodPut
			plan.UpdateBody = ep.BodyTemplate
		}
		if plan.UpdateMethod != "" && plan.UpdateBody == "" {
			plan.UpdateBody = `{"name":"rico-validation-updated"}`
		}
		if methodInSlice(ep.Methods, http.MethodDelete) {
			plan.DeleteMethod = http.MethodDelete
		}

		seen[collPath] = true
		plans = append(plans, plan)
	}

	sort.Slice(plans, func(i, j int) bool {
		return plans[i].CollectionPath < plans[j].CollectionPath
	})
	if len(plans) > maxRes {
		plans = plans[:maxRes]
	}
	return plans
}

// NestedCRUDChain represents a multi-level parent->child resource hierarchy (e.g. /orgs/{id} -> /orgs/{id}/projects/{id})
// with deterministic top-down creation order and reverse LIFO cleanup order to respect foreign-key constraints.
type NestedCRUDChain struct {
	RootResource string             `json:"root_resource"`
	Depth        int                `json:"depth"`
	Levels       []CRUDResourcePlan `json:"levels"`        // parent -> child -> grandchild (create order)
	CleanupOrder []string           `json:"cleanup_order"` // strict LIFO reverse resource paths (delete order)
}

// PlanNestedCRUDChainsFromEndpoints groups paired CRUD plans into multi-level parent->child chains
// with explicit reverse LIFO cleanup ordering for zero-residue stateful isolation testing.
func PlanNestedCRUDChainsFromEndpoints(endpoints []DiscoveredEndpoint, opts CRUDPlanOptions) []NestedCRUDChain {
	flat := PlanCRUDResourcesFromEndpoints(endpoints, opts)
	if len(flat) == 0 {
		return nil
	}

	// Build parent -> children map based on ItemPathPattern prefix match:
	// e.g. parent.ItemPathPattern = "/api/orgs/{id}" matches child.CollectionPath = "/api/orgs/{id}/projects"
	// (normalizing parameter placeholder names like {org_id} == {id}).
	normPattern := func(p string) string {
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if rePathParamSegment.MatchString(s) {
				segs[i] = "{param}"
			}
		}
		return strings.Join(segs, "/")
	}

	byNormItem := make(map[string]int, len(flat))
	for i, pl := range flat {
		byNormItem[normPattern(pl.ItemPathPattern)] = i
	}

	parentOf := make(map[int]int)
	childrenOf := make(map[int][]int)
	for i, pl := range flat {
		normColl := normPattern(pl.CollectionPath)
		lastSlash := strings.LastIndex(normColl, "/")
		if lastSlash <= 0 {
			continue
		}
		prefix := normColl[:lastSlash]
		if pIdx, ok := byNormItem[prefix]; ok && pIdx != i {
			parentOf[i] = pIdx
			childrenOf[pIdx] = append(childrenOf[pIdx], i)
		}
	}

	chains := make([]NestedCRUDChain, 0)
	var walk func(idx int, trail []CRUDResourcePlan)
	walk = func(idx int, trail []CRUDResourcePlan) {
		next := append(append([]CRUDResourcePlan(nil), trail...), flat[idx])
		kids := childrenOf[idx]
		if len(kids) == 0 {
			if len(next) >= 2 {
				cleanup := make([]string, 0, len(next))
				for k := len(next) - 1; k >= 0; k-- {
					cleanup = append(cleanup, next[k].ItemPathPattern)
				}
				chains = append(chains, NestedCRUDChain{
					RootResource: next[0].ResourceName,
					Depth:        len(next),
					Levels:       next,
					CleanupOrder: cleanup,
				})
			}
			return
		}
		for _, kIdx := range kids {
			if len(next) < 6 { // cycle / depth safety bound
				walk(kIdx, next)
			}
		}
	}

	for i := range flat {
		if _, hasParent := parentOf[i]; !hasParent {
			walk(i, nil)
		}
	}
	return chains
}

// CRUDExecutionOptions configures execution of a stateful multi-tenant CRUD isolation test with LIFO cleanup.
type CRUDExecutionOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2       *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	Profiles          []AuthProfile                                                     `json:"profiles"`
	OwnerProfile      string                                                            `json:"owner_profile"`
	CrossTenantProfile string                                                           `json:"cross_tenant_profile"`
	Plans             []CRUDResourcePlan                                                `json:"plans"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// CRUDCheckOutcome records one stateful operation outcome (create, cross-tenant read/update/delete, cleanup).
type CRUDCheckOutcome struct {
	Operation   string `json:"operation"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	ProfileName string `json:"profile_name"`
	HTTPStatus  int    `json:"http_status"`
	BodySHA256  string `json:"body_sha256,omitempty"`
	Verdict     string `json:"verdict"`
	OWASPRef    string `json:"owasp_ref,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// CRUDResourceResult summarizes the stateful isolation test for one resource family.
type CRUDResourceResult struct {
	ResourceName    string             `json:"resource_name"`
	CollectionPath  string             `json:"collection_path"`
	CreatedID       string             `json:"created_id,omitempty"`
	Outcomes        []CRUDCheckOutcome `json:"outcomes"`
	CleanupVerified bool               `json:"cleanup_verified"`
	FindingsCount   int                `json:"findings_count"`
	ResourceVerdict string             `json:"resource_verdict"`
}

// CRUDIsolationReport aggregates stateful multi-tenant CRUD isolation results across all planned resources.
type CRUDIsolationReport struct {
	TargetHost           string               `json:"target_host"`
	TargetPort           int                  `json:"target_port"`
	UseTLS               bool                 `json:"use_tls"`
	Profiles             []RedactedAuthProfile `json:"profiles"`
	Resources            []CRUDResourceResult `json:"resources"`
	TotalCrossChecks     int                  `json:"total_cross_checks"`
	FindingsCount        int                  `json:"findings_count"`
	AllCleanupsVerified  bool                 `json:"all_cleanups_verified"`
	OverallVerdict       string               `json:"overall_verdict"`
	DurationMs           int64                `json:"duration_ms"`
}

// ExecuteCRUDIsolationPlan runs Create(Owner) -> CrossTenant(Read/Update/Delete) -> Guaranteed Cleanup(Owner).
func ExecuteCRUDIsolationPlan(ctx context.Context, opts CRUDExecutionOptions) (*CRUDIsolationReport, error) {
	start := time.Now()
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("target_port must be between 1 and 65535")
	}
	if opts.TargetPort == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	if len(opts.Plans) == 0 {
		return nil, fmt.Errorf("at least one CRUD resource plan is required")
	}

	mgr, err := NewAuthProfileManager(opts.Profiles)
	if err != nil {
		return nil, err
	}
	defer mgr.Zeroize()

	if _, ok := mgr.Get(opts.OwnerProfile); !ok {
		return nil, fmt.Errorf("unknown owner_profile %q", opts.OwnerProfile)
	}
	if _, ok := mgr.Get(opts.CrossTenantProfile); !ok {
		return nil, fmt.Errorf("unknown cross_tenant_profile %q", opts.CrossTenantProfile)
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	enableHTTP2 := true
	if opts.EnableHTTP2 != nil {
		enableHTTP2 = *opts.EnableHTTP2
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeoutSec)*time.Second,
		enableHTTP2,
		opts.DialContext,
		&TLSClientOptions{
			ServerName: opts.TargetHost,
			StrictTLS:  opts.StrictTLS,
			CACertPEM:  opts.CACertPEM,
		},
	)
	if err != nil {
		return nil, err
	}
	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(opts.TargetHost, fmt.Sprintf("%d", opts.TargetPort)))

	report := &CRUDIsolationReport{
		TargetHost:          opts.TargetHost,
		TargetPort:          opts.TargetPort,
		UseTLS:              opts.UseTLS,
		Profiles:            mgr.RedactedSnapshot(),
		Resources:           make([]CRUDResourceResult, 0, len(opts.Plans)),
		AllCleanupsVerified: true,
	}

	for _, plan := range opts.Plans {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rRes := CRUDResourceResult{
			ResourceName:    plan.ResourceName,
			CollectionPath:  plan.CollectionPath,
			Outcomes:        make([]CRUDCheckOutcome, 0, 5),
			ResourceVerdict: "TENANT_ISOLATION_VERIFIED",
		}

		// Step 1: Create resource as OwnerProfile.
		createStatus, createBody, createErr := doCRUDRequest(ctx, client, mgr, baseURL, plan.CreateMethod, plan.CollectionPath, plan.ContentType, plan.CreateBody, opts.OwnerProfile)
		if createErr != nil {
			rRes.Outcomes = append(rRes.Outcomes, CRUDCheckOutcome{
				Operation:   "create_owner",
				Method:      plan.CreateMethod,
				Path:        plan.CollectionPath,
				ProfileName: opts.OwnerProfile,
				Verdict:     "TARGET_UNREACHABLE",
				Reason:      createErr.Error(),
			})
			rRes.ResourceVerdict = "TARGET_UNREACHABLE"
			report.Resources = append(report.Resources, rRes)
			continue
		}

		rRes.Outcomes = append(rRes.Outcomes, CRUDCheckOutcome{
			Operation:   "create_owner",
			Method:      plan.CreateMethod,
			Path:        plan.CollectionPath,
			ProfileName: opts.OwnerProfile,
			HTTPStatus:  createStatus,
			BodySHA256:  sha256Hex(createBody),
			Verdict:     classifyBaselineStatus(createStatus),
		})

		if createStatus < 200 || createStatus >= 300 {
			if fc, isFC := classifyFailClosedHTTPStatus(createStatus); isFC {
				rRes.ResourceVerdict = fc
			} else {
				rRes.ResourceVerdict = "CREATE_PRECONDITION_FAILED"
			}
			rRes.CleanupVerified = true // Nothing was created.
			report.Resources = append(report.Resources, rRes)
			continue
		}

		createdID := extractFirstID(createBody, plan.IDExtractPaths)
		if createdID == "" || HasHTTPControlOrSpace(createdID) {
			rRes.ResourceVerdict = "CREATED_ID_NOT_EXTRACTED"
			rRes.CleanupVerified = false
			report.AllCleanupsVerified = false
			report.Resources = append(report.Resources, rRes)
			continue
		}
		rRes.CreatedID = createdID
		itemPath := strings.ReplaceAll(plan.ItemPathPattern, "{"+plan.ParamName+"}", createdID)

		// Step 2: Cross-tenant READ.
		if plan.ReadMethod != "" {
			report.TotalCrossChecks++
			st, body, rErr := doCRUDRequest(ctx, client, mgr, baseURL, plan.ReadMethod, itemPath, "", "", opts.CrossTenantProfile)
			out := evaluateCrossTenantCRUD("cross_tenant_read", plan.ReadMethod, itemPath, opts.CrossTenantProfile, createdID, st, body, rErr)
			if out.Verdict == "CROSS_TENANT_BOLA_CONFIRMED" {
				rRes.FindingsCount++
				report.FindingsCount++
			}
			rRes.Outcomes = append(rRes.Outcomes, out)
		}

		// Step 3: Cross-tenant UPDATE.
		if plan.UpdateMethod != "" {
			report.TotalCrossChecks++
			st, body, uErr := doCRUDRequest(ctx, client, mgr, baseURL, plan.UpdateMethod, itemPath, plan.ContentType, plan.UpdateBody, opts.CrossTenantProfile)
			out := evaluateCrossTenantCRUD("cross_tenant_update", plan.UpdateMethod, itemPath, opts.CrossTenantProfile, createdID, st, body, uErr)
			if out.Verdict == "CROSS_TENANT_BOLA_CONFIRMED" {
				rRes.FindingsCount++
				report.FindingsCount++
			}
			rRes.Outcomes = append(rRes.Outcomes, out)
		}

		// Step 4: Cross-tenant DELETE.
		if plan.DeleteMethod != "" {
			report.TotalCrossChecks++
			st, body, dErr := doCRUDRequest(ctx, client, mgr, baseURL, plan.DeleteMethod, itemPath, "", "", opts.CrossTenantProfile)
			out := evaluateCrossTenantCRUD("cross_tenant_delete", plan.DeleteMethod, itemPath, opts.CrossTenantProfile, createdID, st, body, dErr)
			if out.Verdict == "CROSS_TENANT_BOLA_CONFIRMED" {
				rRes.FindingsCount++
				report.FindingsCount++
			}
			rRes.Outcomes = append(rRes.Outcomes, out)
		}

		// Step 5: Mandatory Owner Cleanup (zero-residue policy, GEMINI.md).
		if plan.DeleteMethod != "" {
			// Use a background-derived bounded cleanup context so cleanup runs even if parent is tight.
			cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, body, cErr := doCRUDRequest(cleanCtx, client, mgr, baseURL, plan.DeleteMethod, itemPath, "", "", opts.OwnerProfile)
			cancel()
			cleaned := cErr == nil && (st == http.StatusOK || st == http.StatusNoContent || st == http.StatusAccepted || st == http.StatusNotFound)
			rRes.CleanupVerified = cleaned
			if !cleaned {
				report.AllCleanupsVerified = false
			}
			verdict := "CLEANUP_VERIFIED"
			reason := fmt.Sprintf("owner cleanup HTTP %d", st)
			if !cleaned {
				verdict = "CLEANUP_FAILED"
				if cErr != nil {
					reason = cErr.Error()
				}
			}
			rRes.Outcomes = append(rRes.Outcomes, CRUDCheckOutcome{
				Operation:   "cleanup_owner",
				Method:      plan.DeleteMethod,
				Path:        itemPath,
				ProfileName: opts.OwnerProfile,
				HTTPStatus:  st,
				BodySHA256:  sha256Hex(body),
				Verdict:     verdict,
				Reason:      reason,
			})
		} else {
			rRes.CleanupVerified = false
			report.AllCleanupsVerified = false
		}

		if rRes.FindingsCount > 0 {
			rRes.ResourceVerdict = "CROSS_TENANT_BOLA_CONFIRMED"
		}
		report.Resources = append(report.Resources, rRes)
	}

	if report.FindingsCount > 0 {
		report.OverallVerdict = "CROSS_TENANT_BOLA_CONFIRMED"
	} else {
		report.OverallVerdict = "TENANT_ISOLATION_VERIFIED"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func doCRUDRequest(
	ctx context.Context,
	client *http.Client,
	mgr *AuthProfileManager,
	baseURL string,
	method string,
	path string,
	contentType string,
	body string,
	profileName string,
) (int, []byte, error) {
	var r io.Reader
	if body != "" {
		r = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "Ric0-WebProbe-CRUDPlanner/1.0")
	req.Header.Set("Accept", "application/json, */*")
	if body != "" && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if err := mgr.ApplyToRequest(ctx, profileName, req, client, baseURL); err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	mgr.CaptureResponseCookies(profileName, resp)
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, MaxAuthzDiffBodyBytes))
	return resp.StatusCode, respBody, nil
}

func evaluateCrossTenantCRUD(op, method, path, profileName, createdID string, status int, body []byte, reqErr error) CRUDCheckOutcome {
	out := CRUDCheckOutcome{
		Operation:   op,
		Method:      method,
		Path:        path,
		ProfileName: profileName,
		HTTPStatus:  status,
		BodySHA256:  sha256Hex(body),
	}
	if reqErr != nil {
		out.Verdict = "TARGET_UNREACHABLE"
		out.Reason = reqErr.Error()
		return out
	}
	// On an object-specific ID created by Tenant A, 401/403/404 are all valid isolation defenses.
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
		out.Verdict = "BLOCKED_BY_DEFENSE"
		out.Reason = fmt.Sprintf("cross-tenant %s blocked with HTTP %d", op, status)
		return out
	}
	if status == http.StatusTooManyRequests {
		out.Verdict = "RATE_LIMITED_429"
		out.Reason = "rate limited during cross-tenant check"
		return out
	}
	if status == http.StatusUnprocessableEntity || status == http.StatusBadRequest {
		out.Verdict = "BLOCKED_BY_DEFENSE"
		out.Reason = fmt.Sprintf("cross-tenant %s rejected with HTTP %d", op, status)
		return out
	}
	if status >= 200 && status < 300 {
		_, _, isErr := extractJSONStructure(body)
		if !isErr {
			out.Verdict = "CROSS_TENANT_BOLA_CONFIRMED"
			out.OWASPRef = "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2"
			out.Reason = fmt.Sprintf("cross-tenant profile %q succeeded (%s HTTP %d) on owner resource ID %q", profileName, method, status, createdID)
			return out
		}
	}
	out.Verdict = "CONTROL_ENFORCED"
	out.Reason = fmt.Sprintf("non-success response HTTP %d", status)
	return out
}

func extractFirstID(body []byte, paths []string) string {
	for _, p := range paths {
		if val, ok := ExtractJSONDotPath(body, p); ok && strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func deriveResourceName(collPath string) string {
	trimmed := strings.Trim(collPath, "/")
	if trimmed == "" {
		return "root"
	}
	parts := strings.Split(trimmed, "/")
	return parts[len(parts)-1]
}

func methodInSlice(methods []string, want string) bool {
	for _, m := range methods {
		if strings.EqualFold(strings.TrimSpace(m), want) {
			return true
		}
	}
	return false
}

func sha256Hex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
