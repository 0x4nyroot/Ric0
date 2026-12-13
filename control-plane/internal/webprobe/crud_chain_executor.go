package webprobe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NestedCRUDExecutionOptions configures live HTTP execution of 2+ layer Parent->Child->Grandchild
// CRUD chains with strict LIFO zero-residue cleanup and DegradationGuard protection.
type NestedCRUDExecutionOptions struct {
	TargetHost         string                                                            `json:"target_host"`
	TargetPort         int                                                               `json:"target_port"`
	UseTLS             bool                                                              `json:"use_tls"`
	StrictTLS          bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM          string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2        *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec         int                                                               `json:"timeout_seconds,omitempty"`
	Profiles           []AuthProfile                                                     `json:"profiles"`
	OwnerProfile       string                                                            `json:"owner_profile"`
	CrossTenantProfile string                                                            `json:"cross_tenant_profile,omitempty"`
	Chains             []NestedCRUDChain                                                 `json:"chains"`
	Degradation        *DegradationPolicy                                                `json:"degradation,omitempty"`
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// NestedCRUDLevelResult records the live HTTP execution and LIFO cleanup of one hierarchy level.
type NestedCRUDLevelResult struct {
	LevelIndex          int                `json:"level_index"`
	ResourceName        string             `json:"resource_name"`
	CollectionPath      string             `json:"collection_path"`
	ItemPath            string             `json:"item_path,omitempty"`
	CreatedID           string             `json:"created_id,omitempty"`
	CreateHTTPStatus    int                `json:"create_http_status"`
	CrossTenantOutcomes []CRUDCheckOutcome `json:"cross_tenant_outcomes,omitempty"`
	CleanupHTTPStatus   int                `json:"cleanup_http_status,omitempty"`
	CleanupVerified     bool               `json:"cleanup_verified"`
	CleanupVerdict      string             `json:"cleanup_verdict"`
	CleanupReason       string             `json:"cleanup_reason,omitempty"`
	FindingsCount       int                `json:"findings_count"`
}

// NestedCRUDChainResult summarizes one Parent->Child->Grandchild live execution and its LIFO cleanup.
type NestedCRUDChainResult struct {
	RootResource        string                  `json:"root_resource"`
	Depth               int                     `json:"depth"`
	Levels              []NestedCRUDLevelResult `json:"levels"`
	LIFOCleanupOrder    []string                `json:"lifo_cleanup_order,omitempty"`
	AllCleanupsVerified bool                    `json:"all_cleanups_verified"`
	FindingsCount       int                     `json:"findings_count"`
	ChainVerdict        string                  `json:"chain_verdict"`
	Reason              string                  `json:"reason,omitempty"`
}

// NestedCRUDExecutionReport aggregates live multi-level CRUD chain outcomes and zero-residue verification.
type NestedCRUDExecutionReport struct {
	TargetBaseURL       string                  `json:"target_base_url"`
	ChainsExecuted      int                     `json:"chains_executed"`
	TotalLevelsCreated  int                     `json:"total_levels_created"`
	FindingsCount       int                     `json:"findings_count"`
	AllCleanupsVerified bool                    `json:"all_cleanups_verified"`
	Degradation         *DegradationReport      `json:"degradation,omitempty"`
	OverallVerdict      string                  `json:"overall_verdict"`
	DurationMs          int64                   `json:"duration_ms"`
	Chains              []NestedCRUDChainResult `json:"chains"`
}

type createdChainEntry struct {
	levelResultIdx int
	itemPath       string
	deleteMethod   string
}

// ExecuteNestedCRUDChains executes 2+ layer Parent->Child->Grandchild CRUD chains live over HTTP,
// resolving parent IDs into child paths, running optional cross-tenant checks, and guaranteeing
// strict LIFO reverse-order DELETE cleanup even on partial failure or DegradationGuard trip.
func ExecuteNestedCRUDChains(ctx context.Context, opts NestedCRUDExecutionOptions) (*NestedCRUDExecutionReport, error) {
	start := time.Now()
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, err
	}
	port := opts.TargetPort
	if port <= 0 {
		if opts.UseTLS {
			port = 443
		} else {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("target_port must be between 1 and 65535")
	}
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md (use 5099)")
	}
	if len(opts.Chains) == 0 {
		return nil, fmt.Errorf("at least one NestedCRUDChain is required")
	}

	mgr, err := NewAuthProfileManager(opts.Profiles)
	if err != nil {
		return nil, err
	}
	defer mgr.Zeroize()

	if _, ok := mgr.Get(opts.OwnerProfile); !ok {
		return nil, fmt.Errorf("owner_profile %q not found", opts.OwnerProfile)
	}
	if opts.CrossTenantProfile != "" {
		if _, ok := mgr.Get(opts.CrossTenantProfile); !ok {
			return nil, fmt.Errorf("cross_tenant_profile %q not found", opts.CrossTenantProfile)
		}
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 {
		timeout = 10
	}
	enableHTTP2 := true
	if opts.EnableHTTP2 != nil {
		enableHTTP2 = *opts.EnableHTTP2
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeout)*time.Second,
		enableHTTP2,
		opts.DialContext,
		&TLSClientOptions{
			ServerName: normHost,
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
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(normHost, fmt.Sprintf("%d", port)))
	guard := NewDegradationGuard(opts.Degradation)

	report := &NestedCRUDExecutionReport{
		TargetBaseURL:       baseURL,
		AllCleanupsVerified: true,
		Chains:              make([]NestedCRUDChainResult, 0, len(opts.Chains)),
	}

	for _, chain := range opts.Chains {
		if guard.Tripped() {
			break
		}
		if len(chain.Levels) == 0 {
			continue
		}

		cRes := NestedCRUDChainResult{
			RootResource:        chain.RootResource,
			Depth:               len(chain.Levels),
			Levels:              make([]NestedCRUDLevelResult, 0, len(chain.Levels)),
			AllCleanupsVerified: true,
			ChainVerdict:        "CHAIN_ISOLATION_VERIFIED",
		}

		var parentIDs []string
		var createdStack []createdChainEntry

		for idx, level := range chain.Levels {
			if guard.Tripped() {
				cRes.ChainVerdict = "DEGRADATION_ABORTED"
				cRes.Reason = guard.Report().Reason
				break
			}

			collPath, err := substitutePathParams(level.CollectionPath, parentIDs)
			if err != nil {
				cRes.ChainVerdict = "CHAIN_LEVEL_ERROR"
				cRes.Reason = err.Error()
				break
			}

			lRes := NestedCRUDLevelResult{
				LevelIndex:     idx,
				ResourceName:   level.ResourceName,
				CollectionPath: collPath,
				CleanupVerdict: "CLEANUP_SKIPPED",
			}

			t0 := time.Now()
			st, body, cErr := doCRUDRequest(ctx, client, mgr, baseURL, level.CreateMethod, collPath, level.ContentType, level.CreateBody, opts.OwnerProfile)
			guard.Observe(st, time.Since(t0).Milliseconds(), cErr)
			lRes.CreateHTTPStatus = st

			if cErr != nil || st < 200 || st >= 300 {
				lRes.CleanupVerdict = "NO_RESOURCE_CREATED"
				lRes.CleanupVerified = true
				cRes.Levels = append(cRes.Levels, lRes)
				if cErr != nil {
					cRes.Reason = fmt.Sprintf("level %d (%s) create error: %v", idx, collPath, cErr)
				} else {
					cRes.Reason = fmt.Sprintf("level %d (%s) create returned HTTP %d", idx, collPath, st)
				}
				cRes.ChainVerdict = "CHAIN_CREATE_FAILED"
				break
			}

			createdID := extractFirstID(body, level.IDExtractPaths)
			if createdID == "" {
				lRes.CleanupVerdict = "CREATE_ID_MISSING"
				lRes.CleanupVerified = false
				cRes.AllCleanupsVerified = false
				report.AllCleanupsVerified = false
				cRes.Levels = append(cRes.Levels, lRes)
				cRes.ChainVerdict = "CHAIN_ID_EXTRACTION_FAILED"
				cRes.Reason = fmt.Sprintf("level %d (%s) create succeeded (HTTP %d) but no ID extracted", idx, collPath, st)
				break
			}

			lRes.CreatedID = createdID
			parentIDs = append(parentIDs, createdID)
			report.TotalLevelsCreated++

			itemPath, err := substitutePathParams(level.ItemPathPattern, parentIDs)
			if err != nil {
				itemPath = strings.TrimRight(collPath, "/") + "/" + url.PathEscape(createdID)
			}
			lRes.ItemPath = itemPath

			createdStack = append(createdStack, createdChainEntry{
				levelResultIdx: len(cRes.Levels),
				itemPath:       itemPath,
				deleteMethod:   level.DeleteMethod,
			})

			// Optional cross-tenant BOLA verification at this hierarchy level.
			if opts.CrossTenantProfile != "" && !guard.Tripped() {
				if level.ReadMethod != "" {
					tRead := time.Now()
					rs, rb, rErr := doCRUDRequest(ctx, client, mgr, baseURL, level.ReadMethod, itemPath, "", "", opts.CrossTenantProfile)
					guard.Observe(rs, time.Since(tRead).Milliseconds(), rErr)
					out := evaluateCrossTenantCRUD(fmt.Sprintf("level%d_read", idx), level.ReadMethod, itemPath, opts.CrossTenantProfile, createdID, rs, rb, rErr)
					if out.Verdict == "CROSS_TENANT_BOLA_CONFIRMED" {
						lRes.FindingsCount++
						cRes.FindingsCount++
						report.FindingsCount++
					}
					lRes.CrossTenantOutcomes = append(lRes.CrossTenantOutcomes, out)
				}
				if level.UpdateMethod != "" && !guard.Tripped() {
					tUpd := time.Now()
					us, ub, uErr := doCRUDRequest(ctx, client, mgr, baseURL, level.UpdateMethod, itemPath, level.ContentType, level.UpdateBody, opts.CrossTenantProfile)
					guard.Observe(us, time.Since(tUpd).Milliseconds(), uErr)
					out := evaluateCrossTenantCRUD(fmt.Sprintf("level%d_update", idx), level.UpdateMethod, itemPath, opts.CrossTenantProfile, createdID, us, ub, uErr)
					if out.Verdict == "CROSS_TENANT_BOLA_CONFIRMED" {
						lRes.FindingsCount++
						cRes.FindingsCount++
						report.FindingsCount++
					}
					lRes.CrossTenantOutcomes = append(lRes.CrossTenantOutcomes, out)
				}
			}

			cRes.Levels = append(cRes.Levels, lRes)
		}

		// Mandatory strict LIFO reverse-order cleanup (Grandchild -> Child -> Parent).
		for k := len(createdStack) - 1; k >= 0; k-- {
			entry := createdStack[k]
			cRes.LIFOCleanupOrder = append(cRes.LIFOCleanupOrder, entry.itemPath)
			lvl := &cRes.Levels[entry.levelResultIdx]

			if entry.deleteMethod == "" {
				lvl.CleanupVerified = false
				lvl.CleanupVerdict = "CLEANUP_UNSUPPORTED"
				lvl.CleanupReason = "no DELETE method defined for resource"
				cRes.AllCleanupsVerified = false
				report.AllCleanupsVerified = false
				continue
			}

			cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, _, dErr := doCRUDRequest(cleanCtx, client, mgr, baseURL, entry.deleteMethod, entry.itemPath, "", "", opts.OwnerProfile)
			cancel()

			lvl.CleanupHTTPStatus = st
			cleaned := dErr == nil && (st == http.StatusOK || st == http.StatusNoContent || st == http.StatusAccepted || st == http.StatusNotFound)
			lvl.CleanupVerified = cleaned
			if cleaned {
				lvl.CleanupVerdict = "CLEANUP_VERIFIED"
				lvl.CleanupReason = fmt.Sprintf("LIFO owner cleanup HTTP %d", st)
			} else {
				lvl.CleanupVerdict = "CLEANUP_FAILED"
				if dErr != nil {
					lvl.CleanupReason = dErr.Error()
				} else {
					lvl.CleanupReason = fmt.Sprintf("LIFO owner cleanup returned HTTP %d", st)
				}
				cRes.AllCleanupsVerified = false
				report.AllCleanupsVerified = false
			}
		}

		if cRes.FindingsCount > 0 {
			cRes.ChainVerdict = "CROSS_TENANT_BOLA_CONFIRMED"
		}
		report.Chains = append(report.Chains, cRes)
		report.ChainsExecuted++
	}

	degReport := guard.Report()
	report.Degradation = degReport
	switch {
	case degReport != nil && degReport.Triggered:
		report.OverallVerdict = "OPERATIONAL_DEGRADATION_ABORTED"
	case report.FindingsCount > 0:
		report.OverallVerdict = "CROSS_TENANT_BOLA_CONFIRMED"
	case !report.AllCleanupsVerified:
		report.OverallVerdict = "CLEANUP_INCOMPLETE"
	default:
		report.OverallVerdict = "NESTED_CHAIN_ISOLATION_VERIFIED"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

// substitutePathParams replaces sequential `{param}` segments in a route template with URL-escaped IDs.
func substitutePathParams(pattern string, ids []string) (string, error) {
	segs := strings.Split(pattern, "/")
	idIdx := 0
	for i, s := range segs {
		if rePathParamSegment.MatchString(s) {
			if idIdx >= len(ids) {
				return "", fmt.Errorf("missing parent ID for placeholder %s in %s", s, pattern)
			}
			segs[i] = url.PathEscape(ids[idIdx])
			idIdx++
		}
	}
	return strings.Join(segs, "/"), nil
}
