package webprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DeepGraphQLAuditOptions configures comprehensive GraphQL security testing.
type DeepGraphQLAuditOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls,omitempty"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2       *bool                                                             `json:"enable_http2,omitempty"`
	Path              string                                                            `json:"graphql_path,omitempty"`
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	ProfileName       string                                                            `json:"profile_name,omitempty"`
	MaxResolverTests  int                                                               `json:"max_resolver_tests,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// GraphQLRecoveredField describes a query/mutation field recovered via introspection or field suggestions.
type GraphQLRecoveredField struct {
	ParentType string   `json:"parent_type"`
	Name       string   `json:"name"`
	Args       []string `json:"args,omitempty"`
	ReturnType string   `json:"return_type,omitempty"`
	Source     string   `json:"source"` // introspection, field_suggestion
}

// GraphQLDeepFinding captures one confirmed GraphQL vulnerability or hardening gap.
type GraphQLDeepFinding struct {
	CheckID      string  `json:"check_id"`
	Title        string  `json:"title"`
	Verdict      string  `json:"verdict"`
	Severity     string  `json:"severity"`
	CWE          string  `json:"cwe"`
	CVSSv4Vector string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64 `json:"cvss_v4_score,omitempty"`
	Evidence     string  `json:"evidence"`
	Remediation  string  `json:"remediation"`
}

// DeepGraphQLAuditReport summarizes schema recovery, DoS limits, CSRF, and resolver AuthZ checks.
type DeepGraphQLAuditReport struct {
	TargetURL              string                  `json:"target_url"`
	HTTPStatus             int                     `json:"http_status"`
	Classification         string                  `json:"classification"`
	IntrospectionEnabled   bool                    `json:"introspection_enabled"`
	FieldSuggestionsLeak   bool                    `json:"field_suggestions_leak"`
	BatchingAllowed        bool                    `json:"batching_allowed"`
	AliasOverloadAllowed   bool                    `json:"alias_overload_allowed"`
	CircularFragUnbounded  bool                    `json:"circular_fragment_unbounded"`
	GETCSRFAllowed         bool                    `json:"get_csrf_allowed"`
	FormCSRFAllowed        bool                    `json:"form_csrf_allowed"`
	RecoveredFields        []GraphQLRecoveredField `json:"recovered_fields,omitempty"`
	SynthesizedQueries     []string                `json:"synthesized_queries,omitempty"`
	FindingsCount          int                     `json:"findings_count"`
	Findings               []GraphQLDeepFinding    `json:"findings"`
	HardeningVerdict       string                  `json:"hardening_verdict"`
	DurationMs             int64                   `json:"duration_ms"`
}

var reSuggestionQuoted = regexp.MustCompile(`"([a-zA-Z_][a-zA-Z0-9_]{1,63})"`)

// ExecuteDeepGraphQLAudit executes introspection/suggestion recovery, query synthesis,
// alias/batching/circular-fragment checks, GET/form CSRF validation, and multi-role resolver AuthZ tests.
func ExecuteDeepGraphQLAudit(ctx context.Context, opts DeepGraphQLAuditOptions) (*DeepGraphQLAuditReport, error) {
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
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}
	gqlPath := strings.TrimSpace(opts.Path)
	if gqlPath == "" {
		gqlPath = "/graphql"
	}
	if !strings.HasPrefix(gqlPath, "/") {
		gqlPath = "/" + gqlPath
	}
	if HasHTTPControlOrSpace(gqlPath) {
		return nil, fmt.Errorf("invalid graphql_path %q", opts.Path)
	}
	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 60 {
		timeout = 10
	}
	enableH2 := true
	if opts.EnableHTTP2 != nil {
		enableH2 = *opts.EnableHTTP2
	}
	client, err := NewWebProbeHTTPClientWithTLS(time.Duration(timeout)*time.Second, enableH2, opts.DialContext, &TLSClientOptions{
		StrictTLS: opts.StrictTLS || strings.TrimSpace(opts.CACertPEM) != "",
		CACertPEM: opts.CACertPEM,
	})
	if err != nil {
		return nil, err
	}
	var mgr *AuthProfileManager
	if len(opts.Profiles) > 0 {
		mgr, err = NewAuthProfileManager(opts.Profiles)
		if err != nil {
			return nil, err
		}
		defer mgr.Zeroize()
	}

	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(normHost, fmt.Sprintf("%d", port)))
	targetURL := baseURL + gqlPath

	rep := &DeepGraphQLAuditReport{
		TargetURL: targetURL,
		Findings:  make([]GraphQLDeepFinding, 0),
	}

	addFinding := func(id, title, verdict, sev, cwe, ev, rem string) {
		cls := ClassifyFinding(verdict, "OWASP-API8:2023", cwe, sev)
		rep.Findings = append(rep.Findings, GraphQLDeepFinding{
			CheckID:      id,
			Title:        title,
			Verdict:      verdict,
			Severity:     sev,
			CWE:          cwe,
			CVSSv4Vector: cls.CVSSv4Vector,
			CVSSv4Score:  cls.CVSSv4Score,
			Evidence:     ev,
			Remediation:  rem,
		})
	}

	sendJSON := func(prof string, payload any) (int, string) {
		b, _ := json.Marshal(payload)
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(b))
		if rErr != nil {
			return 0, ""
		}
		req.Header.Set("Content-Type", "application/json")
		if mgr != nil && prof != "" {
			_ = mgr.ApplyToRequest(ctx, prof, req, client, baseURL)
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			return 0, ""
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		return resp.StatusCode, string(raw)
	}

	// 1. Full __schema Introspection
	fullIntrospection := `query RicoFullIntrospection { __schema { queryType { name } mutationType { name } types { kind name fields { name args { name } type { kind name ofType { kind name } } } } } }`
	status, raw := sendJSON(opts.ProfileName, map[string]any{"query": fullIntrospection})
	rep.HTTPStatus = status
	rep.Classification = classifyGQLHTTP(status)
	if status == http.StatusNotFound {
		rep.HardeningVerdict = "ENDPOINT_NOT_FOUND_404"
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	if status == http.StatusOK && strings.Contains(raw, `"__schema"`) && (strings.Contains(raw, `"types"`) || strings.Contains(raw, `"queryType"`)) {
		rep.IntrospectionEnabled = true
		rep.RecoveredFields = parseGraphQLIntrospection(raw)
		addFinding("graphql_introspection_exposed", "GraphQL Full Schema Introspection Enabled",
			"INTROSPECTION_EXPOSED", "medium", "CWE-200",
			fmt.Sprintf("Recovered %d GraphQL query/mutation fields via __schema.", len(rep.RecoveredFields)),
			"Disable GraphQL introspection in production environments.")
	}

	// 2. Field-suggestion recovery when introspection is restricted (or to check suggestion leaks).
	if !rep.IntrospectionEnabled {
		_, sugRaw := sendJSON(opts.ProfileName, map[string]any{"query": "{ __ricoSuggestProbe }"})
		lowSug := strings.ToLower(sugRaw)
		if strings.Contains(lowSug, "did you mean") {
			rep.FieldSuggestionsLeak = true
			matches := reSuggestionQuoted.FindAllStringSubmatch(sugRaw, 16)
			seen := make(map[string]bool)
			for _, m := range matches {
				if len(m) == 2 && m[1] != "__ricoSuggestProbe" && !seen[m[1]] {
					seen[m[1]] = true
					rep.RecoveredFields = append(rep.RecoveredFields, GraphQLRecoveredField{
						ParentType: "Query",
						Name:       m[1],
						Source:     "field_suggestion",
					})
				}
			}
			addFinding("graphql_field_suggestions", "GraphQL Field Suggestion Schema Leakage",
				"FIELD_SUGGESTIONS_EXPOSED", "low", "CWE-200",
				truncateProofSnippet(sugRaw, 220),
				"Disable GraphQL field suggestion hints in production error responses.")
		}
	}

	// Synthesize candidate queries from recovered fields.
	for _, rf := range rep.RecoveredFields {
		if len(rep.SynthesizedQueries) >= 12 {
			break
		}
		if strings.EqualFold(rf.ParentType, "Mutation") {
			rep.SynthesizedQueries = append(rep.SynthesizedQueries, fmt.Sprintf("mutation { %s }", rf.Name))
		} else {
			rep.SynthesizedQueries = append(rep.SynthesizedQueries, fmt.Sprintf("query { %s }", rf.Name))
		}
	}

	// 3. Alias Overloading Check
	var aliasParts []string
	for i := 0; i < 20; i++ {
		aliasParts = append(aliasParts, fmt.Sprintf("a%d: __typename", i))
	}
	aliasQuery := "{ " + strings.Join(aliasParts, " ") + " }"
	aStatus, aRaw := sendJSON(opts.ProfileName, map[string]any{"query": aliasQuery})
	if aStatus == http.StatusOK && strings.Contains(aRaw, `"a19"`) && !strings.Contains(strings.ToLower(aRaw), "alias") {
		rep.AliasOverloadAllowed = true
		addFinding("graphql_alias_overload", "GraphQL Unbounded Alias Overloading Permitted",
			"ALIAS_OVERLOAD_ALLOWED", "medium", "CWE-770",
			"20 aliased __typename selections executed without alias/cost limit rejection.",
			"Enforce query complexity/cost and alias-count limits in GraphQL validation.")
	}

	// 4. Query Batching Check
	batchPayload := make([]map[string]any, 0, 5)
	for i := 0; i < 5; i++ {
		batchPayload = append(batchPayload, map[string]any{"query": "{ __typename }"})
	}
	bStatus, bRaw := sendJSON(opts.ProfileName, batchPayload)
	if bStatus == http.StatusOK && strings.HasPrefix(strings.TrimSpace(bRaw), "[") && strings.Contains(bRaw, "__typename") {
		rep.BatchingAllowed = true
		addFinding("graphql_batching_enabled", "GraphQL Array Query Batching Permitted",
			"BATCHING_ALLOWED", "low", "CWE-770",
			"5-element JSON array query batch executed in a single HTTP request.",
			"Cap or disable GraphQL HTTP query batching to prevent rate-limit bypass and DoS.")
	}

	// 5. Circular Fragment Validation Check
	circQuery := `query Circ { ...A } fragment A on Query { ...B } fragment B on Query { ...A }`
	cStatus, cRaw := sendJSON(opts.ProfileName, map[string]any{"query": circQuery})
	if cStatus == http.StatusOK && !strings.Contains(strings.ToLower(cRaw), "cycle") && !strings.Contains(strings.ToLower(cRaw), "circular") && !strings.Contains(strings.ToLower(cRaw), "error") {
		rep.CircularFragUnbounded = true
		addFinding("graphql_circular_fragment", "GraphQL Circular Fragment Accepted",
			"CIRCULAR_FRAGMENT_ALLOWED", "medium", "CWE-674",
			truncateProofSnippet(cRaw, 200),
			"Ensure GraphQL parser enforces NoFragmentCyclesRule.")
	}

	// 6. GET & Form-Encoded CSRF Checks
	getURL := targetURL + "?query=" + url.QueryEscape("query { __typename }")
	if gReq, gErr := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil); gErr == nil {
		if mgr != nil && opts.ProfileName != "" {
			_ = mgr.ApplyToRequest(ctx, opts.ProfileName, gReq, client, baseURL)
		}
		if gResp, gDoErr := client.Do(gReq); gDoErr == nil {
			gb, _ := io.ReadAll(io.LimitReader(gResp.Body, 32*1024))
			_ = gResp.Body.Close()
			if gResp.StatusCode == http.StatusOK && strings.Contains(string(gb), "__typename") && !strings.Contains(strings.ToLower(string(gb)), "error") {
				rep.GETCSRFAllowed = true
				addFinding("graphql_get_csrf", "GraphQL Accepts Query Execution Over HTTP GET",
					"GRAPHQL_GET_CSRF_EXPOSURE", "medium", "CWE-352",
					"GraphQL endpoint executed query via HTTP GET without CSRF mitigation.",
					"Restrict GraphQL mutations and queries to application/json POST requests.")
			}
		}
	}

	formBody := "query=" + url.QueryEscape("query { __typename }")
	if fReq, fErr := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(formBody)); fErr == nil {
		fReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if mgr != nil && opts.ProfileName != "" {
			_ = mgr.ApplyToRequest(ctx, opts.ProfileName, fReq, client, baseURL)
		}
		if fResp, fDoErr := client.Do(fReq); fDoErr == nil {
			fb, _ := io.ReadAll(io.LimitReader(fResp.Body, 32*1024))
			_ = fResp.Body.Close()
			if fResp.StatusCode == http.StatusOK && strings.Contains(string(fb), "__typename") && !strings.Contains(strings.ToLower(string(fb)), "error") {
				rep.FormCSRFAllowed = true
				addFinding("graphql_form_csrf", "GraphQL Accepts application/x-www-form-urlencoded POST",
					"GRAPHQL_FORM_CSRF_EXPOSURE", "medium", "CWE-352",
					"GraphQL endpoint executed form-encoded POST without Content-Type enforcement.",
					"Enforce strict Content-Type: application/json and CSRF tokens on GraphQL endpoints.")
			}
		}
	}

	// 7. Resolver-level Multi-Role AuthZ Matrix across recovered fields.
	if mgr != nil && len(opts.Profiles) >= 2 && len(rep.RecoveredFields) > 0 {
		maxRes := opts.MaxResolverTests
		if maxRes <= 0 {
			maxRes = 6
		}
		tested := 0
		ownerProf := opts.Profiles[0]
		for _, rf := range rep.RecoveredFields {
			if tested >= maxRes {
				break
			}
			tested++
			op := "query"
			if strings.EqualFold(rf.ParentType, "Mutation") {
				op = "mutation"
			}
			q := fmt.Sprintf("%s { %s }", op, rf.Name)
			oSt, oRaw := sendJSON(ownerProf.Name, map[string]any{"query": q})
			if oSt != http.StatusOK || strings.Contains(strings.ToLower(oRaw), `"errors"`) {
				continue
			}
			for _, other := range opts.Profiles[1:] {
				if !strings.EqualFold(other.Role, "anonymous") && !strings.EqualFold(other.Role, "readonly") && !strings.EqualFold(other.Role, "member") {
					continue
				}
				cSt, cRaw := sendJSON(other.Name, map[string]any{"query": q})
				if cSt == http.StatusOK && !strings.Contains(strings.ToLower(cRaw), `"errors"`) && len(cRaw) > 10 {
					if strings.Contains(strings.ToLower(rf.Name), "admin") || strings.Contains(strings.ToLower(rf.Name), "user") || strings.EqualFold(other.Role, "anonymous") {
						addFinding("graphql_resolver_authz:"+rf.Name,
							fmt.Sprintf("GraphQL Resolver AuthZ Gap (%s via %s)", rf.Name, other.Name),
							"GRAPHQL_RESOLVER_AUTHZ_BYPASS", "high", "CWE-862",
							fmt.Sprintf("Profile %q (role=%s) received HTTP 200 without errors on %s", other.Name, other.Role, q),
							"Enforce object/field-level authorization checks inside every GraphQL resolver.")
						break
					}
				}
			}
		}
	}

	rep.FindingsCount = len(rep.Findings)
	if rep.IntrospectionEnabled {
		rep.HardeningVerdict = "INTROSPECTION_EXPOSED"
	} else if rep.FindingsCount > 0 {
		rep.HardeningVerdict = "GRAPHQL_HARDENING_GAPS"
	} else {
		rep.HardeningVerdict = "INTROSPECTION_RESTRICTED"
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func parseGraphQLIntrospection(raw string) []GraphQLRecoveredField {
	var parsed struct {
		Data struct {
			Schema struct {
				QueryType    *struct{ Name string `json:"name"` } `json:"queryType"`
				MutationType *struct{ Name string `json:"name"` } `json:"mutationType"`
				Types        []struct {
					Kind   string `json:"kind"`
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
						Type struct {
							Kind   string `json:"kind"`
							Name   string `json:"name"`
							OfType *struct {
								Kind string `json:"kind"`
								Name string `json:"name"`
							} `json:"ofType"`
						} `json:"type"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil
	}
	queryName := "Query"
	if parsed.Data.Schema.QueryType != nil && parsed.Data.Schema.QueryType.Name != "" {
		queryName = parsed.Data.Schema.QueryType.Name
	}
	mutName := "Mutation"
	if parsed.Data.Schema.MutationType != nil && parsed.Data.Schema.MutationType.Name != "" {
		mutName = parsed.Data.Schema.MutationType.Name
	}

	var out []GraphQLRecoveredField
	for _, t := range parsed.Data.Schema.Types {
		if t.Name != queryName && t.Name != mutName {
			continue
		}
		for _, f := range t.Fields {
			if strings.HasPrefix(f.Name, "__") {
				continue
			}
			args := make([]string, 0, len(f.Args))
			for _, a := range f.Args {
				args = append(args, a.Name)
			}
			ret := f.Type.Name
			if ret == "" && f.Type.OfType != nil {
				ret = f.Type.OfType.Name
			}
			out = append(out, GraphQLRecoveredField{
				ParentType: t.Name,
				Name:       f.Name,
				Args:       args,
				ReturnType: ret,
				Source:     "introspection",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ParentType != out[j].ParentType {
			return out[i].ParentType < out[j].ParentType
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func classifyGQLHTTP(status int) string {
	switch status {
	case http.StatusNotFound:
		return "ENDPOINT_NOT_FOUND_404"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED_429"
	case http.StatusUnprocessableEntity:
		return "INVALID_ID_FORMAT_REJECTED_422"
	case http.StatusUnauthorized:
		return "AUTH_REJECTED_401"
	case http.StatusForbidden:
		return "ACCESS_DENIED_403"
	default:
		if status >= 200 && status < 300 {
			return "HTTP_2XX_OK"
		}
		return fmt.Sprintf("HTTP_%d", status)
	}
}
