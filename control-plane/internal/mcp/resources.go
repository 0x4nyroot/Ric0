package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/store/repository"
)

// ResourceHandler loads and returns resource content.
type ResourceHandler func(ctx context.Context, s *Server, uri string) (*ResourceContent, error)

// RegisteredResource wraps Resource metadata with content retriever.
type RegisteredResource struct {
	Resource Resource
	Handler  ResourceHandler
}

// BuiltinResources returns all static and dynamic resources exposed by Rico MCP.
func BuiltinResources() []RegisteredResource {
	base := []RegisteredResource{
		{
			Resource: Resource{
				URI:         "rico://rules/gemini",
				Name:        "Rric00 Architectural Principles & Rules (GEMINI.md)",
				Description: "Mandatory project rules: Port 5099, fail-closed scope, ephemeral C runner, zero residue, and engineering honesty.",
				MimeType:    "text/markdown",
			},
			Handler: handleResourceGeminiRules,
		},
		{
			Resource: Resource{
				URI:         "rico://skills/security-operator",
				Name:        "Rric00 Security Operator Skill (Purple-Team)",
				Description: "Enterprise purple-team operator workflows for orchestrating atomic validation runs, managing fail-closed scope tokens, and inspecting forensic evidence.",
				MimeType:    "text/markdown",
			},
			Handler: handleResourceSecurityOperatorSkill,
		},
		{
			Resource: Resource{
				URI:         "rico://skills/plugin-developer",
				Name:        "Rric00 Pure C Plugin Developer Skill",
				Description: "Guidelines for developing deterministic, zero-residue MITRE ATT&CK native C validation probes adhering to rico_probe.h and the 5-phase lifecycle.",
				MimeType:    "text/markdown",
			},
			Handler: handleResourcePluginDeveloperSkill,
		},
		{
			Resource: Resource{
				URI:         "rico://skills/claude-red-bridge",
				Name:        "Claude Red Offensive Intelligence Bridge & Safety Axioms",
				Description: "Offensive-to-validation transformation rules adhering to the 4 Safety Axioms: Inspection over Exploitation, Canary over Credential Stealing, Ephemeral Rollback, Bounded Probe.",
				MimeType:    "text/markdown",
			},
			Handler: handleResourceClaudeRedBridgeSkill,
		},
		{
			Resource: Resource{
				URI:         "rico://plugins/catalog",
				Name:        "MITRE ATT&CK C Probe Catalog Overview",
				Description: "Summary of native compiled C validation probes and unified MITRE ATT&CK catalog entries across 12 enterprise tactics.",
				MimeType:    "text/markdown",
			},
			Handler: handleResourcePluginCatalog,
		},
		{
			Resource: Resource{
				URI:         "rico://scope/active",
				Name:        "Active Scope Policy & Boundary Constraints",
				Description: "Fail-closed scope boundaries, allowed private CIDRs, prohibited port list (port 5432 strictly banned; 5099 mandatory).",
				MimeType:    "text/markdown",
			},
			Handler: handleResourceActiveScope,
		},
		{
			Resource: Resource{
				URI:         "rico://playbooks",
				Name:        "Attack-Path DAG Playbooks Catalog",
				Description: "Declarative multi-step DAG validation playbooks (playbook_001..050) with evidence binding and mandatory LIFO rollback.",
				MimeType:    "application/json",
			},
			Handler: handleResourcePlaybooks,
		},
		{
			Resource: Resource{
				URI:         "rico://oast/interactions/{run_id}",
				Name:        "Centralized OAST Callback Interactions",
				Description: "Read-only DNS/HTTP/SMTP OAST callback interactions correlated to a run_id.",
				MimeType:    "application/json",
			},
			Handler: handleResourceOASTInteractions,
		},
		{
			Resource: Resource{
				URI:         "rico://ledger/latest",
				Name:        "WORM Audit Ledger Latest Blocks",
				Description: "Latest immutable SHA-256 WORM audit ledger blocks and block count from PostgreSQL (Port 5099).",
				MimeType:    "application/json",
			},
			Handler: handleResourceLedgerLatest,
		},
		{
			Resource: Resource{
				URI:         "rico://detection/providers",
				Name:        "Configured SIEM/EDR Detection Providers",
				Description: "List of registered SIEM/EDR detection providers (Splunk, Wazuh, CrowdStrike, Defender, MDI) and initialization warnings.",
				MimeType:    "application/json",
			},
			Handler: handleResourceDetectionProviders,
		},
	}
	return append(base, phase5Resources()...)
}

func handleResourceGeminiRules(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	geminiPath := filepath.Join(s.projectRoot, "GEMINI.md")
	content, err := os.ReadFile(geminiPath)
	if err != nil {
		if os.IsNotExist(err) {
			fallback := "# Ric0 — Evidence-Driven Security Validation Platform\n\n" +
				"- Mandatory PostgreSQL Port: 5099 (Port 5432 prohibited)\n" +
				"- Fail-Closed Scope Validation & Zero-Residue Cleanup\n"
			return &ResourceContent{
				URI:      uri,
				MimeType: "text/markdown",
				Text:     fallback,
			}, nil
		}
		return nil, fmt.Errorf("failed reading GEMINI.md: %w", err)
	}

	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     string(content),
	}, nil
}

func handleResourceSecurityOperatorSkill(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	skillPath := filepath.Join(s.projectRoot, "skills", "rric00-security-operator", "SKILL.md")
	content, err := os.ReadFile(skillPath)
	if err != nil {
		return nil, fmt.Errorf("failed reading security-operator SKILL.md: %w", err)
	}

	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     string(content),
	}, nil
}

func handleResourcePluginDeveloperSkill(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	skillPath := filepath.Join(s.projectRoot, "skills", "rric00-plugin-developer", "SKILL.md")
	content, err := os.ReadFile(skillPath)
	if err != nil {
		return nil, fmt.Errorf("failed reading plugin-developer SKILL.md: %w", err)
	}

	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     string(content),
	}, nil
}

func handleResourceClaudeRedBridgeSkill(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	skillPath := filepath.Join(s.projectRoot, "skills", "rric00-claude-red-bridge", "SKILL.md")
	content, err := os.ReadFile(skillPath)
	if err != nil {
		return nil, fmt.Errorf("failed reading claude-red-bridge SKILL.md: %w", err)
	}

	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     string(content),
	}, nil
}

func handleResourcePluginCatalog(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	totalCount, nativeCount := catalogCounts(manifest.GetUnifiedCatalog())
	text := fmt.Sprintf(`# 🛡️ Rric00 Native C Validation Probes Catalog

The unified catalog contains **%d** native compiled C validation probes (linked into runner/src/probe_catalog_all.c) alongside **%d** total unified MITRE ATT&CK catalog metadata entries, adhering to the 5-phase lifecycle:
1. pre_check
2. execute
3. gather_evidence
4. cleanup
5. verify_zero_residue

## Tactics Covered (13 Enterprise Tactics):
- TA0043: Reconnaissance
- TA0001: Initial Access
- TA0002: Execution
- TA0003: Persistence
- TA0004: Privilege Escalation
- TA0005: Defense Evasion
- TA0006: Credential Access
- TA0007: Discovery
- TA0008: Lateral Movement
- TA0009: Collection
- TA0010: Exfiltration
- TA0011: Command and Control
- TA0040: Impact

Each compiled C probe links against plugins/sdk/c/include/rico_probe.h and plugins/sdk/c/include/rico_probe_v4.h (Schema v3.1, 8 domain families: weblogic, client, ad, net, cloud, k8s, cicd, proto) and executes in memory within the Ephemeral Runner with bounded arena allocation. Multi-step scenarios are orchestrated via 50 DAG playbooks (rico://playbooks).
`, nativeCount, totalCount)
	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     text,
	}, nil
}

func handleResourceActiveScope(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	text := `# 🛡️ Rric00 Active Execution Scope & Policies

- Policy Mode: FAIL-CLOSED (Unsigned or out-of-scope executions are strictly aborted)
- Allowed Target Ranges: RFC 1918 Private CIDRs (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and Loopback (127.0.0.1)
- Prohibited Ports: Port 5432 (PostgreSQL MUST ALWAYS use port 5099 per GEMINI.md)
- Cryptographic Signature: Ed25519 signed Scope Tokens required for remote targets
- Residue Policy: ZERO-RESIDUE MANDATORY (Every test must verify 0 files, 0 persistent processes, 0 registry keys left behind)
`
	return &ResourceContent{
		URI:      uri,
		MimeType: "text/markdown",
		Text:     text,
	}, nil
}

func handleResourcePlaybooks(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	pbs, err := loadPlaybooksCatalog(s.projectRoot)
	if err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(pbs, "", "  ")
	if err != nil {
		return nil, err
	}
	return &ResourceContent{
		URI:      uri,
		MimeType: "application/json",
		Text:     string(raw),
	}, nil
}

func handleResourceOASTInteractions(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	runID := strings.TrimPrefix(uri, "rico://oast/interactions/")
	if runID == "{run_id}" {
		runID = ""
	}
	var interactions any = []any{}
	if s.oastSvc != nil {
		interactions = s.oastSvc.QueryInteractions(runID, "", "")
	}
	raw, err := json.MarshalIndent(map[string]any{
		"run_id":       runID,
		"interactions": interactions,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return &ResourceContent{
		URI:      uri,
		MimeType: "application/json",
		Text:     string(raw),
	}, nil
}

func handleResourceLedgerLatest(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		raw, _ := json.MarshalIndent(map[string]any{
			"available": false,
			"db_port":   cfg.Port,
			"error":     err.Error(),
		}, "", "  ")
		return &ResourceContent{
			URI:      uri,
			MimeType: "application/json",
			Text:     string(raw),
		}, nil
	}

	ledgerRepo := repository.NewAuditLedgerRepository(pool)
	total, _ := ledgerRepo.CountBlocks(poolCtx)
	latest, _ := ledgerRepo.GetLatestBlock(poolCtx)
	entries, _ := ledgerRepo.ReadChain(poolCtx, 0, 10)
	raw, err := json.MarshalIndent(map[string]any{
		"available":    true,
		"db_port":      cfg.Port,
		"total_blocks": total,
		"latest_block": latest,
		"entries":      entries,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return &ResourceContent{
		URI:      uri,
		MimeType: "application/json",
		Text:     string(raw),
	}, nil
}

func handleResourceDetectionProviders(ctx context.Context, s *Server, uri string) (*ResourceContent, error) {
	eng, initErrs := s.getDetectionEngine()
	providers := eng.Providers()
	names := make([]string, 0, len(providers))
	for _, p := range providers {
		names = append(names, string(p))
	}
	warnings := make([]string, 0, len(initErrs))
	for _, e := range initErrs {
		if e != nil {
			warnings = append(warnings, e.Error())
		}
	}
	raw, err := json.MarshalIndent(map[string]any{
		"providers":     names,
		"count":         len(names),
		"init_warnings": warnings,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return &ResourceContent{
		URI:      uri,
		MimeType: "application/json",
		Text:     string(raw),
	}, nil
}
