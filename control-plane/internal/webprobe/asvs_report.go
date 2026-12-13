package webprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CIGatePolicy defines release-gating thresholds for B2B SaaS CI/CD security validation.
type CIGatePolicy struct {
	MaxAllowedCritical int  `json:"max_allowed_critical"`
	MaxAllowedHigh     int  `json:"max_allowed_high"`
	MaxAllowedMedium   int  `json:"max_allowed_medium"` // -1 means unlimited
	RequireZeroResidue bool `json:"require_zero_residue"`
}

// DefaultStrictCIGatePolicy blocks release on any critical or high finding or unverified cleanup residue.
func DefaultStrictCIGatePolicy() CIGatePolicy {
	return CIGatePolicy{
		MaxAllowedCritical: 0,
		MaxAllowedHigh:     0,
		MaxAllowedMedium:   -1,
		RequireZeroResidue: true,
	}
}

// ASVSFindingItem is a normalized, evidence-backed finding mapped to OWASP ASVS v4.0, CWE, and CVSS v4.0.
type ASVSFindingItem struct {
	SourceModule string  `json:"source_module"`
	CheckID      string  `json:"check_id"`
	Path         string  `json:"path"`
	Severity     string  `json:"severity"` // critical, high, medium, low
	Verdict      string  `json:"verdict"`
	OWASPRef     string  `json:"owasp_ref"`
	CWE          string  `json:"cwe,omitempty"`
	CVSSv4Vector string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64 `json:"cvss_v4_score,omitempty"`
	Remediation  string  `json:"remediation,omitempty"`
	CurlPoC      string  `json:"curl_poc,omitempty"`
	Reason       string  `json:"reason"`
	EvidenceHash string  `json:"evidence_hash,omitempty"`
}

// SaaSComplianceInput bundles optional sub-reports from Faz 1-3 validators into a unified compliance report.
type SaaSComplianceInput struct {
	TargetHost   string                  `json:"target_host"`
	TargetPort   int                     `json:"target_port"`
	Environment  string                  `json:"environment,omitempty"` // staging, preprod, ci
	AuthzDiff    *AuthzDiffReport        `json:"authz_diff,omitempty"`
	CRUD         *CRUDIsolationReport    `json:"crud_isolation,omitempty"`
	Quota        *QuotaIdempotencyReport `json:"quota_idempotency,omitempty"`
	Posture      *SaaSPostureReport      `json:"posture,omitempty"`
	GatePolicy   *CIGatePolicy           `json:"gate_policy,omitempty"`
}

// SaaSComplianceReport is the unified OWASP ASVS v4.0 / API Top 10 evidence dossier and CI/CD gate verdict.
type SaaSComplianceReport struct {
	GeneratedAt                string            `json:"generated_at"`
	TargetHost                 string            `json:"target_host"`
	TargetPort                 int               `json:"target_port"`
	Environment                string            `json:"environment"`
	TotalChecks                int               `json:"total_checks"`
	PassedChecks               int               `json:"passed_checks"`
	FailedChecks               int               `json:"failed_checks"`
	FailClosedChecks           int               `json:"fail_closed_checks"`
	FalsePositiveGuardsApplied int               `json:"false_positive_guards_applied"`
	PassRate                   float64           `json:"pass_rate"`
	SeverityCounts             map[string]int    `json:"severity_counts"`
	ZeroResidueVerified        bool              `json:"zero_residue_verified"`
	Findings                   []ASVSFindingItem `json:"findings"`
	GatePolicy                 CIGatePolicy      `json:"gate_policy"`
	GateDecision               string            `json:"gate_decision"` // PASS, FAIL_BLOCK_RELEASE, INCONCLUSIVE_MANUAL_REVIEW
	GateReasons                []string          `json:"gate_reasons,omitempty"`
	ReportSHA256               string            `json:"report_sha256"`
}

// BuildSaaSComplianceReport aggregates multi-tenant, CRUD, quota, and posture validation results
// with exact mathematical accounting (GEMINI.md Section 2) and evaluates the CI/CD release gate.
func BuildSaaSComplianceReport(in SaaSComplianceInput) *SaaSComplianceReport {
	policy := DefaultStrictCIGatePolicy()
	if in.GatePolicy != nil {
		policy = *in.GatePolicy
	}
	env := strings.TrimSpace(in.Environment)
	if env == "" {
		env = "staging"
	}

	rep := &SaaSComplianceReport{
		GeneratedAt:         time.Now().UTC().Format(time.RFC3339),
		TargetHost:          in.TargetHost,
		TargetPort:          in.TargetPort,
		Environment:         env,
		SeverityCounts:      map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0},
		ZeroResidueVerified: true,
		Findings:            make([]ASVSFindingItem, 0),
		GatePolicy:          policy,
	}

	addFinding := func(item ASVSFindingItem) {
		sev := strings.ToLower(strings.TrimSpace(item.Severity))
		if _, ok := rep.SeverityCounts[sev]; !ok {
			sev = "medium"
		}
		item.Severity = sev
		cls := ClassifyFinding(item.Verdict, item.OWASPRef, item.CheckID, sev)
		if item.CWE == "" {
			item.CWE = cls.CWE
		}
		if item.CVSSv4Vector == "" {
			item.CVSSv4Vector = cls.CVSSv4Vector
		}
		if item.CVSSv4Score == 0 {
			item.CVSSv4Score = cls.CVSSv4Score
		}
		if item.Remediation == "" {
			item.Remediation = cls.Remediation
		}
		if item.CurlPoC == "" && item.Path != "" {
			method := "GET"
			if parts := strings.SplitN(item.CheckID, ":", 2); len(parts) == 2 {
				cand := strings.ToUpper(strings.TrimSpace(parts[0]))
				if cand == "GET" || cand == "POST" || cand == "PUT" || cand == "PATCH" || cand == "DELETE" {
					method = cand
				}
			}
			item.CurlPoC = BuildRedactedCurlPoC(HTTPPoCSpec{
				Method:     method,
				TargetHost: in.TargetHost,
				TargetPort: in.TargetPort,
				Path:       item.Path,
			})
		}
		rep.SeverityCounts[sev]++
		rep.FailedChecks++
		rep.Findings = append(rep.Findings, item)
	}

	// 1. AuthzDiffReport (Multi-tenant & RBAC)
	if in.AuthzDiff != nil {
		rep.TotalChecks += in.AuthzDiff.TotalChecks
		rep.PassedChecks += in.AuthzDiff.VerifiedIsolatedCount
		rep.FailClosedChecks += in.AuthzDiff.FailClosedCount
		rep.FalsePositiveGuardsApplied += in.AuthzDiff.FalsePositiveGuardsApplied
		for _, tr := range in.AuthzDiff.Results {
			for _, obs := range tr.Observations {
				if isFindingVerdict(obs.Verdict) {
					sev := "high"
					if obs.Verdict == "CROSS_TENANT_DATA_LEAK_CONFIRMED" || obs.Verdict == "TENANT_HEADER_OVERRIDE_CONFIRMED" {
						sev = "critical"
					}
					addFinding(ASVSFindingItem{
						SourceModule: "authz_diff",
						CheckID:      fmt.Sprintf("%s:%s", tr.Method, obs.ProfileName),
						Path:         tr.Path,
						Severity:     sev,
						Verdict:      obs.Verdict,
						OWASPRef:     obs.OWASPRef,
						Reason:       obs.Reason,
						EvidenceHash: obs.BodySHA256,
					})
				}
			}
		}
	}

	// 2. CRUDIsolationReport (Stateful Zero-Residue BOLA)
	if in.CRUD != nil {
		rep.TotalChecks += in.CRUD.TotalCrossChecks
		if !in.CRUD.AllCleanupsVerified {
			rep.ZeroResidueVerified = false
		}
		for _, r := range in.CRUD.Resources {
			for _, out := range r.Outcomes {
				if !strings.HasPrefix(out.Operation, "cross_tenant_") {
					continue
				}
				switch out.Verdict {
				case "CROSS_TENANT_BOLA_CONFIRMED":
					addFinding(ASVSFindingItem{
						SourceModule: "crud_isolation",
						CheckID:      out.Operation,
						Path:         out.Path,
						Severity:     "critical",
						Verdict:      out.Verdict,
						OWASPRef:     out.OWASPRef,
						Reason:       out.Reason,
						EvidenceHash: out.BodySHA256,
					})
				case "RATE_LIMITED_429", "TARGET_UNREACHABLE":
					rep.FailClosedChecks++
				default:
					rep.PassedChecks++
				}
			}
		}
	}

	// 3. QuotaIdempotencyReport (Concurrency / Quota Lock)
	if in.Quota != nil {
		rep.TotalChecks++
		if !in.Quota.CleanupVerified {
			rep.ZeroResidueVerified = false
		}
		switch in.Quota.Verdict {
		case "QUOTA_OR_IDEMPOTENCY_GAP_CONFIRMED":
			addFinding(ASVSFindingItem{
				SourceModule: "quota_idempotency",
				CheckID:      "concurrent_quota_idempotency",
				Path:         in.Quota.Path,
				Severity:     "high",
				Verdict:      in.Quota.Verdict,
				OWASPRef:     in.Quota.OWASPRef,
				Reason:       in.Quota.Reason,
			})
		case "ENDPOINT_NOT_FOUND_404", "INVALID_ID_FORMAT_REJECTED_422", "AUTH_REQUIRED_401", "TARGET_UNREACHABLE":
			rep.FailClosedChecks++
		default:
			rep.PassedChecks++
		}
	}

	// 4. SaaSPostureReport (Headers, Cookies, CORS, GraphQL, Webhook HMAC)
	if in.Posture != nil {
		rep.TotalChecks += in.Posture.TotalChecks
		for _, c := range in.Posture.Checks {
			switch c.Verdict {
			case "CONTROL_GAP_CONFIRMED":
				addFinding(ASVSFindingItem{
					SourceModule: "saas_posture",
					CheckID:      c.CheckID,
					Path:         c.Path,
					Severity:     c.Severity,
					Verdict:      c.Verdict,
					OWASPRef:     c.OWASPRef,
					Reason:       c.Reason,
				})
			case "CONTROL_ENFORCED":
				rep.PassedChecks++
			default:
				rep.FailClosedChecks++
			}
		}
	}

	// Exact mathematical PassRate against evaluated checks (GEMINI.md Section 2).
	if rep.TotalChecks > 0 {
		rep.PassRate = float64(rep.PassedChecks) / float64(rep.TotalChecks)
	}

	// Evaluate deterministic CI/CD release gate.
	gateReasons := make([]string, 0)
	if rep.SeverityCounts["critical"] > policy.MaxAllowedCritical {
		gateReasons = append(gateReasons, fmt.Sprintf("critical findings %d > max_allowed %d", rep.SeverityCounts["critical"], policy.MaxAllowedCritical))
	}
	if rep.SeverityCounts["high"] > policy.MaxAllowedHigh {
		gateReasons = append(gateReasons, fmt.Sprintf("high findings %d > max_allowed %d", rep.SeverityCounts["high"], policy.MaxAllowedHigh))
	}
	if policy.MaxAllowedMedium >= 0 && rep.SeverityCounts["medium"] > policy.MaxAllowedMedium {
		gateReasons = append(gateReasons, fmt.Sprintf("medium findings %d > max_allowed %d", rep.SeverityCounts["medium"], policy.MaxAllowedMedium))
	}
	if policy.RequireZeroResidue && !rep.ZeroResidueVerified {
		gateReasons = append(gateReasons, "zero-residue cleanup verification failed")
	}

	switch {
	case len(gateReasons) > 0:
		rep.GateDecision = "FAIL_BLOCK_RELEASE"
		rep.GateReasons = gateReasons
	case rep.TotalChecks == 0 || (rep.PassedChecks == 0 && rep.FailClosedChecks > 0):
		rep.GateDecision = "INCONCLUSIVE_MANUAL_REVIEW"
		rep.GateReasons = []string{"no checks passed (all fail-closed or zero checks executed)"}
	default:
		rep.GateDecision = "PASS"
	}

	payloadBytes, _ := json.Marshal(rep.Findings)
	sum := sha256.Sum256(append([]byte(fmt.Sprintf("%s:%d:%s:%d:%d:", rep.TargetHost, rep.TargetPort, rep.GateDecision, rep.TotalChecks, rep.FailedChecks)), payloadBytes...))
	rep.ReportSHA256 = hex.EncodeToString(sum[:])
	return rep
}

// RenderASVSMarkdown renders a concise, PR/CI-ready Markdown report from a SaaSComplianceReport.
func RenderASVSMarkdown(rep *SaaSComplianceReport) string {
	if rep == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Ric0 B2B SaaS Security Validation Report (%s)\n\n", rep.GateDecision)
	fmt.Fprintf(&sb, "- **Target:** `%s:%d` (`%s`)\n", rep.TargetHost, rep.TargetPort, rep.Environment)
	fmt.Fprintf(&sb, "- **Checks:** %d total | %d passed | %d failed | %d fail-closed (Pass Rate: `%.1f%%`)\n",
		rep.TotalChecks, rep.PassedChecks, rep.FailedChecks, rep.FailClosedChecks, rep.PassRate*100)
	fmt.Fprintf(&sb, "- **False-Positive Guards Triggered:** %d\n", rep.FalsePositiveGuardsApplied)
	fmt.Fprintf(&sb, "- **Zero-Residue Cleanup Verified:** `%v`\n", rep.ZeroResidueVerified)
	fmt.Fprintf(&sb, "- **Severity Summary:** Critical=%d, High=%d, Medium=%d, Low=%d\n",
		rep.SeverityCounts["critical"], rep.SeverityCounts["high"], rep.SeverityCounts["medium"], rep.SeverityCounts["low"])
	fmt.Fprintf(&sb, "- **Evidence Digest (SHA-256):** `%s`\n", rep.ReportSHA256)

	if len(rep.GateReasons) > 0 {
		sb.WriteString("\n### CI/CD Gate Block Reasons\n")
		for _, r := range rep.GateReasons {
			fmt.Fprintf(&sb, "- %s\n", r)
		}
	}

	if len(rep.Findings) > 0 {
		sb.WriteString("\n### Confirmed Findings (OWASP ASVS v4.0 / CWE / CVSS v4.0)\n\n")
		sb.WriteString("| Severity | CVSS v4 | CWE | Module | Path | Verdict | OWASP Ref | Reason |\n")
		sb.WriteString("|---|---|---|---|---|---|---|---|\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&sb, "| %s | `%.1f` | `%s` | `%s` | `%s` | `%s` | `%s` | %s |\n",
				strings.ToUpper(f.Severity), f.CVSSv4Score, f.CWE, f.SourceModule, f.Path, f.Verdict, f.OWASPRef, strings.ReplaceAll(f.Reason, "|", "/"))
		}
		sb.WriteString("\n### Remediation & Redacted PoCs\n\n")
		for i, f := range rep.Findings {
			fmt.Fprintf(&sb, "#### %d. `%s` (`%s`, %s, CVSS v4.0 `%.1f`)\n", i+1, f.Verdict, f.Path, f.CWE, f.CVSSv4Score)
			if f.CVSSv4Vector != "" {
				fmt.Fprintf(&sb, "- **Vector:** `%s`\n", f.CVSSv4Vector)
			}
			if f.Remediation != "" {
				fmt.Fprintf(&sb, "- **Remediation:** %s\n", f.Remediation)
			}
			if f.CurlPoC != "" {
				fmt.Fprintf(&sb, "- **Redacted PoC:**\n```bash\n%s\n```\n", f.CurlPoC)
			}
		}
	}
	return sb.String()
}
