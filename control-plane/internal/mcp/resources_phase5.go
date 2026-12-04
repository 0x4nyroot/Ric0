package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type skillResourceSpec struct {
	URI         string
	DirName     string
	DisplayName string
	Description string
}

// allPhase5SkillResources covers the remaining 5 v4.0 skills + 16 new Phase 5 skills
// (alongside the 3 already registered in resources.go = all 24 skills exposed as MCP resources).
var extraSkillResources = []skillResourceSpec{
	// Remaining 5 v4.0 skills
	{"rico://skills/playbook-architect", "rric00-playbook-architect", "Ric0 Playbook Architect Skill", "Designs, validates, and orchestrates multi-step Attack-Path DAG playbooks with LIFO rollback."},
	{"rico://skills/appsec-api-validator", "rric00-appsec-api-validator", "Ric0 AppSec & API Validator Skill", "Calibrated AppSec, OpenAPI/Swagger, and DOM/SPA validation per GEMINI.md Section 7.3."},
	{"rico://skills/detection-engineer", "rric00-detection-engineer", "Ric0 Detection Engineer Skill", "Evaluates SIEM/EDR detection coverage and CLDT latency across Splunk, Wazuh, CrowdStrike, Defender, and MDI."},
	{"rico://skills/ad-cloud-k8s-validator", "rric00-ad-cloud-k8s-validator", "Ric0 AD, Cloud & Kubernetes Validator Skill", "Safe canary-driven validation across Active Directory, AWS/GCP/Azure, and Kubernetes."},
	{"rico://skills/forensic-auditor", "rric00-forensic-auditor", "Ric0 Forensic Auditor Skill", "Audits WORM audit ledger chains, Ed25519 Merkle dossiers, and zero-residue guarantees (Port 5099)."},

	// 10 Web / API / SaaS / Scope-RBAC Skills
	{"rico://skills/saas-multitenant-auditor", "rric00-saas-multitenant-auditor", "Ric0 B2B SaaS Multi-Tenant Auditor Skill", "Orchestrates N×N tenant isolation matrices, CRUD isolation, and multi-tenant ASVS verification."},
	{"rico://skills/rbac-scope-governor", "rric00-rbac-scope-governor", "Ric0 RBAC & Scope Governor Skill", "Manages fail-closed scope policies, Ed25519 keys, CRL revocations, and MCP RBAC principal boundaries."},
	{"rico://skills/openapi-api-tester", "rric00-openapi-api-tester", "Ric0 OpenAPI API Tester Skill", "Synthesizes OpenAPI 3.x request contracts and executes fail-closed 404/429/422 calibrated API checks."},
	{"rico://skills/graphql-grpc-validator", "rric00-graphql-grpc-validator", "Ric0 GraphQL & gRPC Validator Skill", "Audits GraphQL introspection restriction, schema hygiene, and gRPC API defensive controls."},
	{"rico://skills/oauth-oidc-sso-auditor", "rric00-oauth-oidc-sso-auditor", "Ric0 OAuth2, OIDC & SSO Auditor Skill", "Validates OIDC discovery metadata, HTTPS issuers/JWKS, PKCE S256, and tenant-bound SSO posture."},
	{"rico://skills/dom-spa-pentester", "rric00-dom-spa-pentester", "Ric0 DOM & SPA Posture Auditor Skill", "Inspects authenticated SPA routes, CSP directives, frame-ancestors, and script SRI via Chrome CDP sidecar."},
	{"rico://skills/oast-ssrf-validator", "rric00-oast-ssrf-validator", "Ric0 OAST & Webhook Egress Validator Skill", "Manages OAST callback nonces and audits SaaS outbound webhook egress and HMAC signature controls."},
	{"rico://skills/business-logic-race-auditor", "rric00-business-logic-race-auditor", "Ric0 Business Logic & Idempotency Auditor Skill", "Verifies quota enforcement, bounded Idempotency-Key handling, and tenant invitation workflow hygiene."},
	{"rico://skills/upload-multipart-auditor", "rric00-upload-multipart-auditor", "Ric0 Multipart Upload Auditor Skill", "Validates multipart/form-data Content-Type enforcement, auth checks, and upload size limits."},
	{"rico://skills/asvs-compliance-auditor", "rric00-asvs-compliance-auditor", "Ric0 OWASP ASVS Compliance Auditor Skill", "Maps B2B SaaS and API validation evidence to OWASP ASVS controls and verifiable audit dossiers."},

	// 6 Platform / Infra / Ops Skills
	{"rico://skills/continuous-drift-operator", "rric00-continuous-drift-operator", "Ric0 Continuous Drift Operator Skill", "Configures recurring validation schedules, drift baselines, and HMAC-signed alert webhooks."},
	{"rico://skills/cicd-pipeline-validator", "rric00-cicd-pipeline-validator", "Ric0 CI/CD Pipeline Validator Skill", "Executes cicd_* probe suites and generates SARIF 2.1.0 security gate artifacts."},
	{"rico://skills/network-protocol-validator", "rric00-network-protocol-validator", "Ric0 Network & Protocol Validator Skill", "Orchestrates net_* and proto_* native C11 probes adhering to RFC1918 fail-closed boundaries."},
	{"rico://skills/weblogic-enterprise-validator", "rric00-weblogic-enterprise-validator", "Ric0 WebLogic Enterprise Validator Skill", "Audits enterprise WebLogic application server posture with safe read-only C11 probes."},
	{"rico://skills/cluster-ops-engineer", "rric00-cluster-ops-engineer", "Ric0 Cluster & Ops Engineer Skill", "Monitors Master/Slave mTLS cluster health, runner status, Port 5099 DB readiness, and workspace summaries."},
	{"rico://skills/executive-sarif-reporter", "rric00-executive-sarif-reporter", "Ric0 Executive & SARIF Reporter Skill", "Produces honest, metric-accurate SARIF 2.1.0 and Merkle-backed executive validation reports."},
}

func phase5Resources() []RegisteredResource {
	res := make([]RegisteredResource, 0, len(extraSkillResources)+6)

	for _, spec := range extraSkillResources {
		dirName := spec.DirName
		res = append(res, RegisteredResource{
			Resource: Resource{
				URI:         spec.URI,
				Name:        spec.DisplayName,
				Description: spec.Description,
				MimeType:    "text/markdown",
			},
			Handler: func(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
				return readSkillMarkdownResource(s, uri, dirName)
			},
		})
	}

	// Dynamic URI template for any skill by directory or short name
	res = append(res,
		RegisteredResource{
			Resource: Resource{
				URI:         "rico://skills/{name}",
				Name:        "Dynamic Ric0 AI Skill Loader",
				Description: "Dynamically loads any Ric0 AI skill SKILL.md by full directory name (rric00-*) or short slug.",
				MimeType:    "text/markdown",
			},
			Handler: handleResourceDynamicSkill,
		},
		RegisteredResource{
			Resource: Resource{
				URI:         "rico://auth-profiles",
				Name:        "Encrypted Auth Profiles Metadata",
				Description: "Masked metadata list of stored multi-role HTTP auth profiles (zero plaintext credentials).",
				MimeType:    "application/json",
			},
			Handler: handleResourceAuthProfiles,
		},
		RegisteredResource{
			Resource: Resource{
				URI:         "rico://schedules",
				Name:        "Continuous Validation Schedules",
				Description: "Configured recurring validation schedules and their enabled status.",
				MimeType:    "application/json",
			},
			Handler: handleResourceSchedules,
		},
		RegisteredResource{
			Resource: Resource{
				URI:         "rico://drift/latest",
				Name:        "Registered Drift Baselines",
				Description: "Saved posture and API route drift baselines.",
				MimeType:    "application/json",
			},
			Handler: handleResourceDriftLatest,
		},
		RegisteredResource{
			Resource: Resource{
				URI:         "rico://workspaces/{id}/summary",
				Name:        "Dynamic Workspace Governance Summary",
				Description: "Governance posture summary for a workspace ID (policies, auth profiles, schedules, webhooks).",
				MimeType:    "application/json",
			},
			Handler: handleResourceWorkspaceSummary,
		},
		RegisteredResource{
			Resource: Resource{
				URI:         "rico://rbac/matrix",
				Name:        "MCP Tool RBAC Role Matrix",
				Description: "Complete deterministic mapping of all registered Ric0 MCP tools to viewer/operator/admin RBAC tiers.",
				MimeType:    "application/json",
			},
			Handler: handleResourceRBACMatrix,
		},
	)

	return res
}

func readSkillMarkdownResource(s *Server, uri, dirName string) (*ResourceContent, error) {
	if strings.Contains(dirName, "..") || strings.ContainsAny(dirName, `/\`) {
		return nil, fmt.Errorf("invalid skill name %q", dirName)
	}
	skillPath := filepath.Join(s.projectRoot, "skills", dirName, "SKILL.md")
	content, err := os.ReadFile(skillPath)
	if err != nil {
		return nil, fmt.Errorf("failed reading skill %q: %w", dirName, err)
	}
	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     string(content),
	}, nil
}

func handleResourceDynamicSkill(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	slug := strings.TrimPrefix(uri, "rico://skills/")
	slug = strings.TrimSpace(slug)
	if slug == "" || slug == "{name}" {
		slug = "rric00-security-operator"
	}
	if !strings.HasPrefix(slug, "rric00-") {
		slug = "rric00-" + slug
	}
	return readSkillMarkdownResource(s, uri, slug)
}

func handleResourceAuthProfiles(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	profiles := s.listAuthProfiles("")
	raw, _ := json.MarshalIndent(map[string]any{"count": len(profiles), "auth_profiles": profiles}, "", "  ")
	return &ResourceContent{URI: uri, MimeType: "application/json", Text: string(raw)}, nil
}

func handleResourceSchedules(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	scheds := s.listSchedules("")
	raw, _ := json.MarshalIndent(map[string]any{"count": len(scheds), "schedules": scheds}, "", "  ")
	return &ResourceContent{URI: uri, MimeType: "application/json", Text: string(raw)}, nil
}

func handleResourceDriftLatest(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	s.govState.mu.RLock()
	list := make([]*DriftBaselineRecord, 0, len(s.govState.driftBaselines))
	for _, b := range s.govState.driftBaselines {
		cp := *b
		list = append(list, &cp)
	}
	s.govState.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	raw, _ := json.MarshalIndent(map[string]any{"count": len(list), "baselines": list}, "", "  ")
	return &ResourceContent{URI: uri, MimeType: "application/json", Text: string(raw)}, nil
}

func handleResourceWorkspaceSummary(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	wsID := strings.TrimPrefix(uri, "rico://workspaces/")
	wsID = strings.TrimSuffix(wsID, "/summary")
	if wsID == "{id}" {
		wsID = ""
	}
	res, err := handleWorkspaceSummary(ctx, s, map[string]any{"workspace_id": wsID})
	if err != nil {
		return nil, err
	}
	return &ResourceContent{URI: uri, MimeType: "application/json", Text: res.Content[0].Text}, nil
}

func handleResourceRBACMatrix(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	raw, _ := json.MarshalIndent(map[string]any{
		"total_tools": len(toolRequiredRole),
		"roles":       toolRequiredRole,
	}, "", "  ")
	return &ResourceContent{URI: uri, MimeType: "application/json", Text: string(raw)}, nil
}
