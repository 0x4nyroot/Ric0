package webprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ParamSurfaceTarget explicitly identifies an endpoint and parameter location to fuzz/exploit.
type ParamSurfaceTarget struct {
	Method        string `json:"method,omitempty"`
	Path          string `json:"path"`
	ParamLocation string `json:"param_location,omitempty"`
	ParamName     string `json:"param_name"`
	BaselineValue string `json:"baseline_value,omitempty"`
	BaseBody      string `json:"base_body,omitempty"`
}

// AutonomousScanOptions configures the unified end-to-end pentest & exploitation pipeline.
type AutonomousScanOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls,omitempty"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	Profile           string                                                            `json:"profile,omitempty"` // quick, standard, full_exploit (default)
	OpenAPIPath       string                                                            `json:"openapi_path,omitempty"`
	HARContent        string                                                            `json:"har_content,omitempty"`
	SeedPaths         []string                                                          `json:"seed_paths,omitempty"`
	ParamTargets      []ParamSurfaceTarget                                              `json:"param_targets,omitempty"`
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	ProfileName       string                                                            `json:"profile_name,omitempty"`
	BrowserLogin      *BrowserLoginAuthOptions                                          `json:"browser_login,omitempty"`
	SidecarURL        string                                                            `json:"sidecar_url,omitempty"`
	DOMEntryPath      string                                                            `json:"dom_entry_path,omitempty"`
	DOMStorePath      string                                                            `json:"dom_store_path,omitempty"`
	DOMViewPath       string                                                            `json:"dom_view_path,omitempty"`
	TemplateTags      []string                                                          `json:"template_tags,omitempty"`
	TemplateDirs      []string                                                          `json:"template_dirs,omitempty"`
	EnableDiscovery   *bool                                                             `json:"enable_discovery,omitempty"`
	EnableWAFTamper   *bool                                                             `json:"enable_waf_tamper,omitempty"`
	EnableTemplates   *bool                                                             `json:"enable_templates,omitempty"`
	EnableFuzz        *bool                                                             `json:"enable_fuzz,omitempty"`
	EnableExploit     *bool                                                             `json:"enable_exploit,omitempty"`
	EnableDOMExploit  *bool                                                             `json:"enable_dom_exploit,omitempty"`
	EnableAuthzDiff   *bool                                                             `json:"enable_authz_diff,omitempty"`
	OASTBaseDomain    string                                                            `json:"oast_base_domain,omitempty"`
	OASTChecker       OASTCallbackChecker                                               `json:"-"`
	OASTBroker        OASTBroker                                                        `json:"-"`
	OASTPollWindow    time.Duration                                                     `json:"-"`
	Concurrency       int                                                               `json:"concurrency,omitempty"`
	RPS               float64                                                           `json:"rps,omitempty"`
	MaxParams         int                                                               `json:"max_params,omitempty"`
	MaxAuthzTargets   int                                                               `json:"max_authz_targets,omitempty"`
	ScanBudgetSec     int                                                               `json:"scan_budget_sec,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// UnifiedFinding represents a normalized deduplicated security finding from any Ric0 engine.
type UnifiedFinding struct {
	Source        string  `json:"source"`
	ID            string  `json:"id"`
	Title         string  `json:"title"`
	Verdict       string  `json:"verdict"`
	Severity      string  `json:"severity"`
	CWE           string  `json:"cwe,omitempty"`
	CVSSv4Vector  string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score   float64 `json:"cvss_v4_score,omitempty"`
	Method        string  `json:"method,omitempty"`
	URL           string  `json:"url"`
	Param         string  `json:"param,omitempty"`
	ExtractedData string  `json:"extracted_data,omitempty"`
	Evidence      string  `json:"evidence"`
	Remediation   string  `json:"remediation,omitempty"`
	CurlPoC       string  `json:"curl_poc,omitempty"`
}

// AutonomousScanReport captures the consolidated multi-engine pentest & exploitation result.
type AutonomousScanReport struct {
	GeneratedAt         string                    `json:"generated_at"`
	TargetHost          string                    `json:"target_host"`
	TargetPort          int                       `json:"target_port"`
	UseTLS              bool                      `json:"use_tls"`
	ScanProfile         string                    `json:"scan_profile"`
	DiscoveredEndpoints int                       `json:"discovered_endpoints"`
	WAFReport           *WAFFingerprintReport     `json:"waf_report,omitempty"`
	TemplateReport      *TemplateScanReport       `json:"template_report,omitempty"`
	DOMExploitReport    *DOMExploitReport         `json:"dom_exploit_report,omitempty"`
	AuthzReport         *AuthzDiffReport          `json:"authz_report,omitempty"`
	SeverityCounts      map[string]int            `json:"severity_counts"`
	FindingsCount       int                       `json:"findings_count"`
	Findings            []UnifiedFinding          `json:"findings"`
	Recommendations     *RecommendationChainReport `json:"recommendations,omitempty"`
	OverallVerdict      string                    `json:"overall_verdict"`
	DurationMs          int64                     `json:"duration_ms"`
}

func boolDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// ExecuteAutonomousScan orchestrates discovery, auth/TOTP acquisition, WAF fingerprinting,
// YAML templates, multi-position fuzzing & data-read exploits, CDP DOM exploitation, and Authz diff.
func ExecuteAutonomousScan(ctx context.Context, opts AutonomousScanOptions) (*AutonomousScanReport, error) {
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

	profileMode := strings.ToLower(strings.TrimSpace(opts.Profile))
	if profileMode == "" {
		profileMode = "full_exploit"
	}
	runDisc := boolDefault(opts.EnableDiscovery, true)
	runWAF := boolDefault(opts.EnableWAFTamper, true)
	runTpl := boolDefault(opts.EnableTemplates, true)
	runFuzz := boolDefault(opts.EnableFuzz, profileMode != "quick")
	runExploit := boolDefault(opts.EnableExploit, profileMode == "full_exploit")
	runDOM := boolDefault(opts.EnableDOMExploit, opts.SidecarURL != "")
	runAuthz := boolDefault(opts.EnableAuthzDiff, len(opts.Profiles) >= 2)

	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 60 {
		timeout = 10
	}

	// 1. Acquire interactive/MFA auth session if configured.
	profiles := append([]AuthProfile(nil), opts.Profiles...)
	profName := strings.TrimSpace(opts.ProfileName)
	if opts.BrowserLogin != nil && strings.TrimSpace(opts.SidecarURL) != "" {
		bl := *opts.BrowserLogin
		bl.SidecarURL = opts.SidecarURL
		if bl.TargetHost == "" {
			bl.TargetHost = normHost
		}
		if bl.TargetPort == 0 {
			bl.TargetPort = port
		}
		bl.UseTLS = opts.UseTLS
		bl.StrictTLS = opts.StrictTLS
		bl.CACertPEM = opts.CACertPEM
		acq, aErr := AcquireBrowserAuthProfile(ctx, bl, nil)
		if aErr == nil && acq != nil {
			profiles = append(profiles, acq.Profile)
			if profName == "" {
				profName = acq.Profile.Name
			}
		}
	}

	rep := &AutonomousScanReport{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		TargetHost:     normHost,
		TargetPort:     port,
		UseTLS:         opts.UseTLS,
		ScanProfile:    profileMode,
		SeverityCounts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		Findings:       make([]UnifiedFinding, 0),
	}

	seenFindings := make(map[string]bool)
	addFinding := func(f UnifiedFinding) {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "medium"
		}
		f.Severity = sev
		key := fmt.Sprintf("%s|%s|%s|%s|%s", f.Method, f.URL, f.Param, f.CWE, f.Title)
		if seenFindings[key] {
			return
		}
		seenFindings[key] = true
		rep.SeverityCounts[sev]++
		rep.Findings = append(rep.Findings, f)
	}

	// 2. Build Attack Surface (HAR import + OpenAPI + Active Discovery).
	paramTargets := append([]ParamSurfaceTarget(nil), opts.ParamTargets...)
	discoveredPaths := append([]string(nil), opts.SeedPaths...)
	var passiveFingerprints []TechFingerprint

	if strings.TrimSpace(opts.HARContent) != "" {
		if ti, tErr := ImportTraffic([]byte(opts.HARContent), TrafficImportOptions{HostFilter: normHost}); tErr == nil && ti != nil {
			passiveFingerprints = append(passiveFingerprints, ti.Fingerprints...)
			for _, ep := range ti.Endpoints {
				discoveredPaths = append(discoveredPaths, ep.Path)
			}
		}
	}
	if strings.TrimSpace(opts.OpenAPIPath) != "" {
		_, eps, dErr := DiscoverTargetEndpoints(ctx, DiscoveryOptions{
			TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
			StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
			OpenAPIPath: opts.OpenAPIPath, TimeoutSec: timeout, DialContext: opts.DialContext,
		})
		if dErr == nil {
			for _, ep := range eps {
				discoveredPaths = append(discoveredPaths, ep.Path)
			}
		}
	}
	if runDisc {
		ad, aErr := RunActiveDiscovery(ctx, ActiveDiscoveryOptions{
			DiscoveryOptions: DiscoveryOptions{
				TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
				StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
				TimeoutSec: timeout, DialContext: opts.DialContext,
			},
			PathCandidates:    discoveredPaths,
			ProbeParamsOnPath: discoveredPaths,
			Degradation:       opts.DegradationPolicy,
		})
		if aErr == nil && ad != nil {
			for _, ep := range ad.Endpoints {
				discoveredPaths = append(discoveredPaths, ep.Path)
			}
			for _, dp := range ad.DiscoveredParams {
				paramTargets = append(paramTargets, ParamSurfaceTarget{
					Method: "GET", Path: dp.Path, ParamLocation: "query", ParamName: dp.ParamName, BaselineValue: "1",
				})
			}
		}
	}

	// Parse query params embedded inside seed_paths (e.g. /item?id=1) as fuzz/exploit targets.
	for _, sp := range discoveredPaths {
		if u, uErr := url.Parse("http://local" + sp); uErr == nil {
			for k, vals := range u.Query() {
				bVal := "1"
				if len(vals) > 0 && vals[0] != "" {
					bVal = vals[0]
				}
				paramTargets = append(paramTargets, ParamSurfaceTarget{
					Method: "GET", Path: u.Path, ParamLocation: "query", ParamName: k, BaselineValue: bVal,
				})
			}
		}
	}
	rep.DiscoveredEndpoints = len(uniqueNonEmptyStrings(discoveredPaths))

	// 3. Active WAF Fingerprinting & Adaptive Tamper Decision.
	wafTamper := runWAF
	if runWAF {
		entry := "/"
		if len(discoveredPaths) > 0 && strings.HasPrefix(discoveredPaths[0], "/") {
			entry = strings.SplitN(discoveredPaths[0], "?", 2)[0]
		}
		if wr, wErr := DetectWAFActive(ctx, WAFDetectOptions{
			TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
			StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
			Path: entry, Profiles: profiles, ProfileName: profName,
			TimeoutSec: timeout, DialContext: opts.DialContext,
		}); wErr == nil {
			rep.WAFReport = wr
			if wr.Detected {
				wafTamper = true
			}
		}
	}

	// 4. YAML Template Scan.
	if runTpl && ctx.Err() == nil {
		tr, tErr := ExecuteTemplateScan(ctx, TemplateScanOptions{
			TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
			StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
			Concurrency: opts.Concurrency,
			Tags: opts.TemplateTags, TemplateDirs: opts.TemplateDirs,
			OASTBaseDomain: opts.OASTBaseDomain, OASTChecker: opts.OASTChecker,
			OASTBroker: opts.OASTBroker, OASTPollWindow: opts.OASTPollWindow,
			Profiles: profiles, ProfileName: profName,
			DegradationPolicy: opts.DegradationPolicy, TimeoutSec: timeout, DialContext: opts.DialContext,
		})
		if tErr == nil && tr != nil {
			rep.TemplateReport = tr
			for _, f := range tr.Findings {
				addFinding(UnifiedFinding{
					Source: "template_engine", ID: f.TemplateID, Title: f.Name,
					Verdict: f.TemplateID, Severity: f.Severity, CWE: f.CWE,
					CVSSv4Vector: f.CVSSv4Vector, CVSSv4Score: f.CVSSv4Score,
					Method: f.Method, URL: f.MatchedURL, Evidence: f.Evidence,
					Remediation: f.Remediation, CurlPoC: f.CurlPoC,
				})
			}
		}
	}

	// 5. Multi-Position Fuzzing & Data-Extraction Exploit Verification (cap bounded for predictable runtime).
	paramTargets = dedupeParamTargets(paramTargets)
	maxParams := opts.MaxParams
	if maxParams <= 0 {
		maxParams = 15
	}
	if len(paramTargets) > maxParams {
		paramTargets = paramTargets[:maxParams]
	}
	for _, pt := range paramTargets {
		if ctx.Err() != nil {
			break
		}
		if runFuzz {
			fr, fErr := ExecuteActiveFuzzAudit(ctx, ActiveFuzzOptions{
				TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
				StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
				Method: pt.Method, Path: pt.Path, ParamLocation: pt.ParamLocation,
				ParamName: pt.ParamName, BaselineValue: pt.BaselineValue, BaseBody: pt.BaseBody,
				AdaptiveWAFTamper: wafTamper, Profiles: profiles, ProfileName: profName,
				DegradationPolicy: opts.DegradationPolicy, TimeoutSec: timeout, DialContext: opts.DialContext,
			})
			if fErr == nil && fr != nil {
				for _, f := range fr.Findings {
					addFinding(UnifiedFinding{
						Source: "active_fuzz", ID: f.Vector + ":" + f.Label, Title: f.Verdict,
						Verdict: f.Verdict, Severity: f.Severity, CWE: f.CWE,
						CVSSv4Vector: f.CVSSv4Vector, CVSSv4Score: f.CVSSv4Score,
						Method: fr.Method, URL: pt.Path, Param: pt.ParamName,
						Evidence: f.Evidence, Remediation: f.Remediation, CurlPoC: f.CurlPoC,
					})
				}
			}
		}
		if runExploit && ctx.Err() == nil {
			exploitVecs := []string{"sqli_extract", "lfi_read", "ssrf_fetch", "ssti_rce_proof", "xxe_read"}
			if profileMode == "full_exploit" {
				exploitVecs = append(exploitVecs, "crlf_inject", "host_cache_poison")
			}
			er, eErr := ExecuteExploitVerify(ctx, ExploitVerifyOptions{
				TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
				StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
				Method: pt.Method, Path: pt.Path, ParamLocation: pt.ParamLocation,
				ParamName: pt.ParamName, BaselineValue: pt.BaselineValue, BaseBody: pt.BaseBody,
				Vectors: exploitVecs, OASTBaseDomain: opts.OASTBaseDomain, OASTChecker: opts.OASTChecker,
				OASTBroker: opts.OASTBroker, OASTPollWindow: opts.OASTPollWindow,
				Profiles: profiles, ProfileName: profName,
				DegradationPolicy: opts.DegradationPolicy, TimeoutSec: timeout, DialContext: opts.DialContext,
			})
			if eErr == nil && er != nil {
				for _, p := range er.Proofs {
					addFinding(UnifiedFinding{
						Source: "exploit_verify", ID: p.Vector + ":" + p.Technique, Title: p.Verdict,
						Verdict: p.Verdict, Severity: p.Severity, CWE: p.CWE,
						CVSSv4Vector: p.CVSSv4Vector, CVSSv4Score: p.CVSSv4Score,
						Method: er.Method, URL: pt.Path, Param: pt.ParamName,
						ExtractedData: p.ExtractedData, Evidence: p.Evidence, CurlPoC: p.CurlPoC,
					})
				}
			}
		}
	}

	// 6. Active Browser CDP DOM Exploitation.
	if runDOM && strings.TrimSpace(opts.SidecarURL) != "" && ctx.Err() == nil {
		entry := opts.DOMEntryPath
		if entry == "" {
			entry = "/"
		}
		bearer, cookieHdr := firstProfileAuth(profiles, profName)
		dr, dErr := ExecuteDOMExploit(ctx, DOMExploitOptions{
			SidecarURL: opts.SidecarURL, TargetHost: normHost, TargetPort: port,
			UseTLS: opts.UseTLS, StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
			EntryPath: entry, AuthToken: bearer, Cookie: cookieHdr,
			StorePath: opts.DOMStorePath, ViewPath: opts.DOMViewPath, TimeoutSec: timeout,
		})
		if dErr == nil && dr != nil {
			rep.DOMExploitReport = dr
			for _, df := range dr.Findings {
				cls := ClassifyFinding(df.Verdict, "", df.CWE, df.Severity)
				addFinding(UnifiedFinding{
					Source: "dom_exploit", ID: df.Vector, Title: df.Verdict,
					Verdict: df.Verdict, Severity: df.Severity, CWE: df.CWE,
					CVSSv4Vector: cls.CVSSv4Vector, CVSSv4Score: cls.CVSSv4Score,
					Method: "BROWSER", URL: df.URL, Evidence: df.Evidence,
				})
			}
		}
	}

	// 7. Multi-Role / Multi-Tenant Authz Differential Audit.
	if runAuthz && len(profiles) >= 2 && len(discoveredPaths) > 0 && ctx.Err() == nil {
		var authzTgt []AuthzDiffTarget
		for _, sp := range uniqueNonEmptyStrings(discoveredPaths) {
			clean := strings.SplitN(sp, "?", 2)[0]
			if strings.HasPrefix(clean, "/") {
				authzTgt = append(authzTgt, AuthzDiffTarget{Method: "GET", Path: clean, OwnerProfile: profiles[0].Name})
			}
			if len(authzTgt) >= 10 {
				break
			}
		}
		if len(authzTgt) > 0 {
			ar, aErr := ExecuteAuthzDiff(ctx, AuthzDiffOptions{
				TargetHost: normHost, TargetPort: port, UseTLS: opts.UseTLS,
				StrictTLS: opts.StrictTLS, CACertPEM: opts.CACertPEM,
				Profiles: profiles, Targets: authzTgt, TimeoutSec: timeout, DialContext: opts.DialContext,
			})
			if aErr == nil && ar != nil {
				rep.AuthzReport = ar
				for _, tr := range ar.Results {
					for _, obs := range tr.Observations {
						if strings.Contains(obs.Verdict, "CONFIRMED") || strings.Contains(obs.Verdict, "LEAK") || strings.Contains(obs.Verdict, "BYPASS") {
							cls := ClassifyFinding(obs.Verdict, "", "CWE-639", "high")
							addFinding(UnifiedFinding{
								Source: "authz_diff", ID: "authz:" + obs.ProfileName, Title: obs.Verdict,
								Verdict: obs.Verdict, Severity: "high", CWE: cls.CWE,
								CVSSv4Vector: cls.CVSSv4Vector, CVSSv4Score: cls.CVSSv4Score,
								Method: tr.Method, URL: tr.Path, Evidence: obs.Reason,
							})
						}
					}
				}
			}
		}
	}

	// 8. Finalize Chaining & Summary.
	sort.Slice(rep.Findings, func(i, j int) bool {
		return severityRank(rep.Findings[i].Severity) > severityRank(rep.Findings[j].Severity)
	})
	rep.FindingsCount = len(rep.Findings)
	var verdicts []string
	var checks []string
	for _, f := range rep.Findings {
		verdicts = append(verdicts, f.Verdict)
		if f.CWE != "" {
			checks = append(checks, f.CWE)
		}
	}
	rep.Recommendations = RecommendFollowUpChain(RecommendationChainInput{
		Verdicts:      verdicts,
		FindingChecks: checks,
		Fingerprints:  passiveFingerprints,
	})
	if rep.FindingsCount > 0 {
		rep.OverallVerdict = "VULNERABILITIES_AND_EXPLOITS_CONFIRMED"
	} else {
		rep.OverallVerdict = "SCAN_COMPLETE_NO_FINDINGS"
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

// RenderAutonomousScanSARIF converts an AutonomousScanReport into a SARIF 2.1.0 JSON document.
func RenderAutonomousScanSARIF(rep *AutonomousScanReport) ([]byte, error) {
	if rep == nil {
		return nil, fmt.Errorf("nil scan report")
	}
	results := make([]map[string]any, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		lvl := "warning"
		if f.Severity == "critical" || f.Severity == "high" {
			lvl = "error"
		} else if f.Severity == "info" || f.Severity == "low" {
			lvl = "note"
		}
		results = append(results, map[string]any{
			"ruleId": f.ID,
			"level":  lvl,
			"message": map[string]any{
				"text": fmt.Sprintf("%s (%s) — %s", f.Title, f.CWE, f.Evidence),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.URL},
					},
				},
			},
			"properties": map[string]any{
				"source":        f.Source,
				"severity":      f.Severity,
				"cvss_v4_score": f.CVSSv4Score,
				"curl_poc":      f.CurlPoC,
			},
		})
	}
	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "Rric00-AutonomousScanner",
						"version": "4.0.0",
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

func dedupeParamTargets(in []ParamSurfaceTarget) []ParamSurfaceTarget {
	seen := make(map[string]bool)
	var out []ParamSurfaceTarget
	for _, t := range in {
		if strings.TrimSpace(t.Path) == "" || strings.TrimSpace(t.ParamName) == "" {
			continue
		}
		if t.ParamLocation == "" {
			t.ParamLocation = "query"
		}
		if t.Method == "" {
			t.Method = "GET"
		}
		k := strings.ToUpper(t.Method) + "|" + t.Path + "|" + t.ParamLocation + "|" + t.ParamName
		if !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

func uniqueNonEmptyStrings(in []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func firstProfileAuth(profiles []AuthProfile, preferred string) (string, string) {
	if len(profiles) == 0 {
		return "", ""
	}
	chosen := profiles[0]
	for _, p := range profiles {
		if preferred != "" && p.Name == preferred {
			chosen = p
			break
		}
	}
	var cks []string
	for k, v := range chosen.Cookies {
		cks = append(cks, k+"="+v)
	}
	return chosen.AuthBearer, strings.Join(cks, "; ")
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
