package webprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// QuotaTargetSpec describes a discovered billing/quota/concurrency endpoint synthesized into a SaaSBlueprint.
type QuotaTargetSpec struct {
	Name              string `json:"name"`
	Method            string `json:"method"`
	Path              string `json:"path"`
	ContentType       string `json:"content_type,omitempty"`
	Body              string `json:"body,omitempty"`
	IdempotencyHeader string `json:"idempotency_header,omitempty"`
	Concurrency       int    `json:"concurrency,omitempty"`
	MaxAllowed2xx     int    `json:"max_allowed_2xx,omitempty"`
}

// SaaSBlueprint is a target-specific, schema-validated declarative B2B SaaS validation plan
// synthesized from OpenAPI discovery and/or authenticated SPA crawling.
type SaaSBlueprint struct {
	GeneratedAt              string              `json:"generated_at"`
	TargetHost               string              `json:"target_host"`
	TargetPort               int                 `json:"target_port"`
	UseTLS                   bool                `json:"use_tls"`
	Environment              string              `json:"environment"`
	DiscoveredEndpointsCount int                 `json:"discovered_endpoints_count"`
	DiscoverySources         []string            `json:"discovery_sources"`
	AuthzDiffTargets         []AuthzDiffTarget   `json:"authz_diff_targets,omitempty"`
	CRUDPlans                []CRUDResourcePlan  `json:"crud_plans,omitempty"`
	QuotaTargets             []QuotaTargetSpec   `json:"quota_targets,omitempty"`
	PostureOptions           *SaaSPostureOptions `json:"posture_options,omitempty"`
	BlueprintSHA256          string              `json:"blueprint_sha256"`
}

// SaaSBlueprintGenOptions configures discovery and synthesis of a target-specific B2B SaaS blueprint.
type SaaSBlueprintGenOptions struct {
	TargetHost          string               `json:"target_host"`
	TargetPort          int                  `json:"target_port"`
	UseTLS              bool                 `json:"use_tls"`
	Environment         string               `json:"environment,omitempty"`
	OpenAPIPath         string               `json:"openapi_path,omitempty"`
	AuthToken           string               `json:"auth_token,omitempty"`
	Cookie              string               `json:"cookie,omitempty"`
	OwnerProfileName    string               `json:"owner_profile_name,omitempty"`
	AdminProfileName    string               `json:"admin_profile_name,omitempty"`
	OwnerTenantID       string               `json:"owner_tenant_id,omitempty"`
	ForeignTenantID     string               `json:"foreign_tenant_id,omitempty"`
	CanaryTokens        []string             `json:"canary_tokens,omitempty"`
	ForeignCanaryTokens []string             `json:"foreign_canary_tokens,omitempty"`
	ExtraEndpoints      []DiscoveredEndpoint `json:"extra_endpoints,omitempty"` // e.g., merged from DOM SPA crawler
	TimeoutSec          int                  `json:"timeout_seconds,omitempty"`
}

// SaaSBlueprintRunOptions configures live execution of a target-specific B2B SaaS blueprint.
type SaaSBlueprintRunOptions struct {
	TargetHost         string         `json:"target_host"`
	TargetPort         int            `json:"target_port"`
	UseTLS             bool           `json:"use_tls"`
	Environment        string         `json:"environment,omitempty"`
	OpenAPIPath        string         `json:"openapi_path,omitempty"`
	Profiles           []AuthProfile  `json:"profiles"`
	OwnerProfile       string         `json:"owner_profile"`
	AdminProfile       string         `json:"admin_profile,omitempty"`
	CrossTenantProfile string         `json:"cross_tenant_profile,omitempty"`
	Blueprint          *SaaSBlueprint `json:"blueprint,omitempty"`
	ExtraEndpoints     []DiscoveredEndpoint `json:"extra_endpoints,omitempty"`
	CanaryTokens       []string       `json:"canary_tokens,omitempty"`
	ForeignCanaryTokens []string      `json:"foreign_canary_tokens,omitempty"`
	GatePolicy         *CIGatePolicy  `json:"gate_policy,omitempty"`
	TimeoutSec         int            `json:"timeout_seconds,omitempty"`
}

// SaaSBlueprintRunResult holds full execution evidence and the unified OWASP ASVS v4.0 compliance dossier.
type SaaSBlueprintRunResult struct {
	Blueprint        *SaaSBlueprint           `json:"blueprint"`
	AuthzDiff        *AuthzDiffReport         `json:"authz_diff,omitempty"`
	CRUD             *CRUDIsolationReport     `json:"crud_isolation,omitempty"`
	QuotaReports     []*QuotaIdempotencyReport `json:"quota_reports,omitempty"`
	Posture          *SaaSPostureReport       `json:"posture,omitempty"`
	ComplianceReport *SaaSComplianceReport    `json:"compliance_report"`
	MarkdownReport   string                   `json:"markdown_report"`
	DurationMs       int64                    `json:"duration_ms"`
}

// GenerateSaaSBlueprint discovers endpoints via OpenAPI/passive discovery + optional SPA crawler endpoints
// and synthesizes a deterministic B2B SaaS validation blueprint.
func GenerateSaaSBlueprint(ctx context.Context, opts SaaSBlueprintGenOptions) (*SaaSBlueprint, error) {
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

	sources := make([]string, 0, 2)
	mergedMap := make(map[string]DiscoveredEndpoint)

	// 1. Run OpenAPI / passive endpoint discovery unless caller supplied pre-discovered endpoints only on unreachable host.
	_, discovered, dErr := DiscoverTargetEndpoints(ctx, DiscoveryOptions{
		TargetHost:  opts.TargetHost,
		TargetPort:  opts.TargetPort,
		UseTLS:      opts.UseTLS,
		OpenAPIPath: opts.OpenAPIPath,
		AuthToken:   opts.AuthToken,
		Cookie:      opts.Cookie,
		TimeoutSec:  opts.TimeoutSec,
	})
	if dErr == nil && len(discovered) > 0 {
		sources = append(sources, "openapi_and_web_discovery")
		for _, ep := range discovered {
			mergedMap[ep.Path] = ep
		}
	}

	// 2. Merge optional SPA crawler endpoints.
	if len(opts.ExtraEndpoints) > 0 {
		sources = append(sources, "authenticated_spa_crawler")
		for _, ep := range opts.ExtraEndpoints {
			p := strings.TrimSpace(ep.Path)
			if p == "" || !strings.HasPrefix(p, "/") || HasHTTPControlOrSpace(p) {
				continue
			}
			if existing, ok := mergedMap[p]; ok {
				for _, m := range ep.Methods {
					existing.Methods = appendUniqueString(existing.Methods, strings.ToUpper(m))
				}
				mergedMap[p] = existing
			} else {
				mergedMap[p] = ep
			}
		}
	}

	if dErr != nil && len(mergedMap) == 0 {
		return nil, fmt.Errorf("blueprint discovery failed: %w", dErr)
	}

	allEndpoints := make([]DiscoveredEndpoint, 0, len(mergedMap))
	for _, ep := range mergedMap {
		allEndpoints = append(allEndpoints, ep)
	}
	sort.Slice(allEndpoints, func(i, j int) bool {
		return allEndpoints[i].Path < allEndpoints[j].Path
	})

	ownerProf := opts.OwnerProfileName
	if ownerProf == "" {
		ownerProf = "tenant_a_member"
	}
	adminProf := opts.AdminProfileName
	if adminProf == "" {
		adminProf = ownerProf
	}
	foreignTenant := opts.ForeignTenantID
	if foreignTenant == "" {
		foreignTenant = "tenant-b"
	}
	env := strings.TrimSpace(opts.Environment)
	if env == "" {
		env = "staging"
	}

	// Synthesize CRUD plans from collection+item pairs.
	crudPlans := PlanCRUDResourcesFromEndpoints(allEndpoints, CRUDPlanOptions{MaxResources: 20})
	crudItemPrefix := make(map[string]bool, len(crudPlans))
	for _, cp := range crudPlans {
		crudItemPrefix[cp.CollectionPath+"/"] = true
	}

	// Synthesize AuthzDiff targets, Quota targets, and Posture paths from discovered routes.
	authzTargets := make([]AuthzDiffTarget, 0)
	quotaTargets := make([]QuotaTargetSpec, 0)
	posture := &SaaSPostureOptions{
		TargetHost:      opts.TargetHost,
		TargetPort:      opts.TargetPort,
		UseTLS:          opts.UseTLS,
		HealthOrAppPath: "/",
	}

	for _, ep := range allEndpoints {
		lp := strings.ToLower(ep.Path)

		// Detect GraphQL & Webhook routes for posture audit.
		if posture.GraphQLPath == "" && (strings.HasSuffix(lp, "/graphql") || strings.Contains(lp, "/graphql/")) {
			posture.GraphQLPath = ep.Path
		}
		if posture.WebhookReceivePath == "" && (strings.Contains(lp, "/webhook") || strings.Contains(lp, "/hooks/")) && methodInSlice(ep.Methods, http.MethodPost) {
			posture.WebhookReceivePath = ep.Path
		}

		// Skip path-templated or normalized item endpoints already covered statefully by CRUDPlanner.
		if strings.Contains(ep.Path, "{") {
			continue
		}
		if lastSlash := strings.LastIndex(ep.Path, "/"); lastSlash > 0 {
			prefix := ep.Path[:lastSlash+1]
			seg := ep.Path[lastSlash+1:]
			if crudItemPrefix[prefix] && (seg == "1" || seg == "0" || strings.EqualFold(seg, "id")) {
				continue
			}
		}

		// Classify RBAC/BFLA admin/billing/settings routes.
		if isAdminOrBillingPath(lp) && methodInSlice(ep.Methods, http.MethodGet) {
			authzTargets = append(authzTargets, AuthzDiffTarget{
				Name:                "RBAC/BFLA: " + ep.Path,
				Method:              http.MethodGet,
				Path:                ep.Path,
				OwnerProfile:        adminProf,
				OwnerTenantID:       opts.OwnerTenantID,
				CanaryTokens:        opts.CanaryTokens,
				ForeignCanaryTokens: opts.ForeignCanaryTokens,
				AllowedRoles:        []string{"admin", "owner", "billing"},
			})
		} else if isTenantScopedPath(lp) && methodInSlice(ep.Methods, http.MethodGet) {
			authzTargets = append(authzTargets, AuthzDiffTarget{
				Name:                "Tenant Isolation: " + ep.Path,
				Method:              http.MethodGet,
				Path:                ep.Path,
				OwnerProfile:        ownerProf,
				OwnerTenantID:       opts.OwnerTenantID,
				CanaryTokens:        opts.CanaryTokens,
				ForeignCanaryTokens: opts.ForeignCanaryTokens,
				MutatingHeaderOverrides: map[string]string{
					"X-Tenant-Id": foreignTenant,
					"X-Org-Id":    foreignTenant,
				},
			})
		}

		// Classify Quota / Seat / Billing concurrency routes.
		if isQuotaOrBillingMutationPath(lp) && methodInSlice(ep.Methods, http.MethodPost) {
			body := ep.BodyTemplate
			if body == "" {
				body = `{"quantity":1}`
			}
			ct := ep.ContentType
			if ct == "" {
				ct = "application/json"
			}
			quotaTargets = append(quotaTargets, QuotaTargetSpec{
				Name:              "Quota/Idempotency: " + ep.Path,
				Method:            http.MethodPost,
				Path:              ep.Path,
				ContentType:       ct,
				Body:              body,
				IdempotencyHeader: "Idempotency-Key",
				Concurrency:       6,
				MaxAllowed2xx:     1,
			})
		}
	}

	bp := &SaaSBlueprint{
		GeneratedAt:              time.Now().UTC().Format(time.RFC3339),
		TargetHost:               opts.TargetHost,
		TargetPort:               opts.TargetPort,
		UseTLS:                   opts.UseTLS,
		Environment:              env,
		DiscoveredEndpointsCount: len(allEndpoints),
		DiscoverySources:         sources,
		AuthzDiffTargets:         authzTargets,
		CRUDPlans:                crudPlans,
		QuotaTargets:             quotaTargets,
		PostureOptions:           posture,
	}
	raw, _ := json.Marshal(bp)
	sum := sha256.Sum256(raw)
	bp.BlueprintSHA256 = hex.EncodeToString(sum[:])
	return bp, nil
}

// ExecuteSaaSBlueprint synthesizes (if not already provided) and executes a full live B2B SaaS
// validation suite (AuthzDiff + Stateful CRUD + Quota/Idempotency + Posture) and produces an OWASP ASVS report.
func ExecuteSaaSBlueprint(ctx context.Context, opts SaaSBlueprintRunOptions) (*SaaSBlueprintRunResult, error) {
	start := time.Now()
	if len(opts.Profiles) == 0 {
		return nil, fmt.Errorf("at least one auth profile is required to execute a SaaS blueprint")
	}
	if opts.OwnerProfile == "" {
		opts.OwnerProfile = opts.Profiles[0].Name
	}

	var ownerProf, crossProf, adminProf AuthProfile
	for _, p := range opts.Profiles {
		if p.Name == opts.OwnerProfile {
			ownerProf = p
		}
		if opts.CrossTenantProfile != "" && p.Name == opts.CrossTenantProfile {
			crossProf = p
		}
		if opts.AdminProfile != "" && p.Name == opts.AdminProfile {
			adminProf = p
		}
	}
	if adminProf.Name == "" {
		adminProf = ownerProf
	}

	bp := opts.Blueprint
	if bp == nil {
		var err error
		bp, err = GenerateSaaSBlueprint(ctx, SaaSBlueprintGenOptions{
			TargetHost:          opts.TargetHost,
			TargetPort:          opts.TargetPort,
			UseTLS:              opts.UseTLS,
			Environment:         opts.Environment,
			OpenAPIPath:         opts.OpenAPIPath,
			AuthToken:           ownerProf.AuthBearer,
			OwnerProfileName:    ownerProf.Name,
			AdminProfileName:    adminProf.Name,
			OwnerTenantID:       ownerProf.TenantID,
			ForeignTenantID:     crossProf.TenantID,
			CanaryTokens:        opts.CanaryTokens,
			ForeignCanaryTokens: opts.ForeignCanaryTokens,
			ExtraEndpoints:      opts.ExtraEndpoints,
			TimeoutSec:          opts.TimeoutSec,
		})
		if err != nil {
			return nil, err
		}
	}

	res := &SaaSBlueprintRunResult{
		Blueprint: bp,
	}

	// 1. Multi-Tenant & RBAC Response-Diff.
	if len(bp.AuthzDiffTargets) > 0 {
		authzRep, err := ExecuteAuthzDiff(ctx, AuthzDiffOptions{
			TargetHost: bp.TargetHost,
			TargetPort: bp.TargetPort,
			UseTLS:     bp.UseTLS,
			TimeoutSec: opts.TimeoutSec,
			Profiles:   opts.Profiles,
			Targets:    bp.AuthzDiffTargets,
		})
		if err != nil {
			return nil, fmt.Errorf("blueprint authz_diff failed: %w", err)
		}
		res.AuthzDiff = authzRep
	}

	// 2. Stateful Multi-Tenant CRUD Isolation with mandatory zero-residue cleanup.
	if len(bp.CRUDPlans) > 0 && opts.CrossTenantProfile != "" {
		crudRep, err := ExecuteCRUDIsolationPlan(ctx, CRUDExecutionOptions{
			TargetHost:         bp.TargetHost,
			TargetPort:         bp.TargetPort,
			UseTLS:             bp.UseTLS,
			TimeoutSec:         opts.TimeoutSec,
			Profiles:           opts.Profiles,
			OwnerProfile:       opts.OwnerProfile,
			CrossTenantProfile: opts.CrossTenantProfile,
			Plans:              bp.CRUDPlans,
		})
		if err != nil {
			return nil, fmt.Errorf("blueprint crud_isolation failed: %w", err)
		}
		res.CRUD = crudRep
	}

	// 3. Quota / Idempotency Concurrency checks.
	var firstQuota *QuotaIdempotencyReport
	for i, qt := range bp.QuotaTargets {
		qRep, err := ExecuteQuotaIdempotencyAudit(ctx, QuotaIdempotencyOptions{
			TargetHost:        bp.TargetHost,
			TargetPort:        bp.TargetPort,
			UseTLS:            bp.UseTLS,
			TimeoutSec:        opts.TimeoutSec,
			Profile:           ownerProf,
			Method:            qt.Method,
			Path:              qt.Path,
			ContentType:       qt.ContentType,
			Body:              qt.Body,
			IdempotencyHeader: qt.IdempotencyHeader,
			IdempotencyKey:    fmt.Sprintf("rico-bp-idem-%d-%d", time.Now().Unix(), i),
			Concurrency:       qt.Concurrency,
			MaxAllowed2xx:     qt.MaxAllowed2xx,
		})
		if err != nil {
			return nil, fmt.Errorf("blueprint quota_audit on %s failed: %w", qt.Path, err)
		}
		res.QuotaReports = append(res.QuotaReports, qRep)
		if firstQuota == nil {
			firstQuota = qRep
		}
	}

	// 4. SaaS Posture (Headers, Cookies, CORS, GraphQL, Webhook HMAC).
	if bp.PostureOptions != nil {
		pOpts := *bp.PostureOptions
		pOpts.TargetHost = bp.TargetHost
		pOpts.TargetPort = bp.TargetPort
		pOpts.UseTLS = bp.UseTLS
		pOpts.TimeoutSec = opts.TimeoutSec
		pOpts.Profile = &ownerProf
		postureRep, err := ExecuteSaaSPostureAudit(ctx, pOpts)
		if err != nil {
			return nil, fmt.Errorf("blueprint posture_audit failed: %w", err)
		}
		res.Posture = postureRep
	}

	// 5. Build unified OWASP ASVS v4.0 + CI/CD Gate report.
	comp := BuildSaaSComplianceReport(SaaSComplianceInput{
		TargetHost:  bp.TargetHost,
		TargetPort:  bp.TargetPort,
		Environment: bp.Environment,
		AuthzDiff:   res.AuthzDiff,
		CRUD:        res.CRUD,
		Quota:       firstQuota,
		Posture:     res.Posture,
		GatePolicy:  opts.GatePolicy,
	})
	res.ComplianceReport = comp
	res.MarkdownReport = RenderASVSMarkdown(comp)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func isAdminOrBillingPath(lp string) bool {
	for _, kw := range []string{"/admin", "/billing", "/settings", "/audit", "/roles", "/permissions", "/sso", "/scim"} {
		if strings.Contains(lp, kw) {
			return true
		}
	}
	return false
}

func isTenantScopedPath(lp string) bool {
	for _, kw := range []string{"/tenant", "/org", "/workspace", "/project", "/record", "/user", "/member", "/export", "/report", "/invoice", "/document"} {
		if strings.Contains(lp, kw) {
			return true
		}
	}
	return false
}

func isQuotaOrBillingMutationPath(lp string) bool {
	for _, kw := range []string{"/seat", "/invite", "/credit", "/transfer", "/checkout", "/order", "/coupon", "/wallet", "/subscription"} {
		if strings.Contains(lp, kw) {
			return true
		}
	}
	return false
}
