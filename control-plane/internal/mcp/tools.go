package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"gopkg.in/yaml.v3"
)

// ToolHandler represents the execution logic for an MCP tool.
type ToolHandler func(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error)

// RegisteredTool wraps Tool metadata with its execution handler.
type RegisteredTool struct {
	Tool    Tool
	Handler ToolHandler
}

// BuiltinTools returns all 21 native Rico MCP tools.
func BuiltinTools() []RegisteredTool {
	return []RegisteredTool{
		{
			Tool: Tool{
				Name:        "rico_scope_validate",
				Description: "Fail-closed execution scope validator. Verifies whether target IP/CIDR, hostname, and port are explicitly permitted within authorized scope window per GEMINI.md.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target": {
							Type:        "string",
							Description: "Target IP address, CIDR range, or hostname (e.g. 10.0.0.5, 192.168.1.0/24, localhost)",
						},
						"port": {
							Type:        "integer",
							Description: "Target destination TCP/UDP port (optional)",
						},
						"action": {
							Type:        "string",
							Description: "Requested action or technique to validate (e.g. T1082, scan, probe)",
						},
					},
					Required: []string{"target"},
				},
			},
			Handler: handleScopeValidate,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_generate_token",
				Description: "Generate cryptographically signed Ed25519 execution authorization token for a validated in-scope target.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target": {
							Type:        "string",
							Description: "Authorized target IP, CIDR, or hostname",
						},
						"scope_id": {
							Type:        "string",
							Description: "Scope identifier (default: scope-default)",
						},
						"operator_id": {
							Type:        "string",
							Description: "Operator identity generating authorization (default: operator-mcp)",
						},
						"duration_seconds": {
							Type:        "integer",
							Description: "Token validity duration in seconds (default: 300, max: 3600)",
						},
					},
					Required: []string{"target"},
				},
			},
			Handler: handleScopeGenerateToken,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_inspect",
				Description: "Inspect currently active scope rules, allowed CIDR ranges, port constraints, and revoked task tokens.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"scope_id": {
							Type:        "string",
							Description: "Specific scope ID to inspect (optional, default: scope-default)",
						},
					},
				},
			},
			Handler: handleScopeInspect,
		},
		{
			Tool: Tool{
				Name:        "rico_target_discover",
				Description: "Safely discover target host environment (OS, kernel, CPU architecture, current user, privileges, network interfaces, open listening ports, security sensor hints).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host": {
							Type:        "string",
							Description: "Target host to inspect (leave empty or 'localhost' for local probe host)",
						},
						"level": {
							Type:        "string",
							Description: "Reconnaissance depth: 'passive' (read-only system metrics) or 'interfaces' (includes network interfaces)",
							Enum:        []string{"passive", "interfaces"},
						},
					},
				},
			},
			Handler: handleTargetDiscover,
		},
		{
			Tool: Tool{
				Name:        "rico_discover_endpoints",
				Description: "Automatically discover web project endpoints via OpenAPI/Swagger, OIDC well-known, robots.txt/sitemap.xml, and HTML/JS route extraction with fail-closed scope verification.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host": {
							Type:        "string",
							Description: "Target web host or IP (default: 127.0.0.1)",
						},
						"target_port": {
							Type:        "integer",
							Description: "Target web TCP port (default: 80 or 443 when use_tls=true)",
						},
						"use_tls": {
							Type:        "boolean",
							Description: "Use HTTPS/TLS for endpoint discovery (auto-enabled on ports 443/8443)",
						},
						"openapi_path": {
							Type:        "string",
							Description: "Optional explicit OpenAPI/Swagger JSON spec path (e.g. /v2/openapi.json)",
						},
						"auth_token": {
							Type:        "string",
							Description: "Optional Bearer token sent during authenticated API schema discovery",
						},
						"auth_header": {
							Type:        "string",
							Description: "Optional custom auth header ('Header-Name: value') for schema discovery",
						},
						"cookie": {
							Type:        "string",
							Description: "Optional session Cookie header for authenticated discovery",
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed Ed25519 scope authorization token (required outside RFC 1918/loopback)",
						},
						"max_endpoints": {
							Type:        "integer",
							Description: "Maximum routes to collect (default: 100, max: 500)",
						},
						"timeout_seconds": {
							Type:        "integer",
							Description: "HTTP discovery timeout in seconds (default: 10)",
						},
					},
				},
			},
			Handler: handleDiscoverEndpoints,
		},
		{
			Tool: Tool{
				Name:        "rico_recommend_probes",
				Description: "Target-aware C validation probe recommender. Evaluates target OS, privileges, and MITRE tactics to recommend optimal atomic C probes with reversibility and safety guarantees.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_os": {
							Type:        "string",
							Description: "Target operating system ('linux', 'windows', 'macos')",
						},
						"tactic": {
							Type:        "string",
							Description: "Filter by MITRE tactic (e.g. discovery, privilege_escalation, credential_access, lateral_movement)",
						},
						"technique_id": {
							Type:        "string",
							Description: "Filter by MITRE technique ID (e.g. T1082, T1057, T1548)",
						},
						"privilege": {
							Type:        "string",
							Description: "Target privilege level ('user', 'root', 'admin')",
						},
						"limit": {
							Type:        "integer",
							Description: "Maximum number of probes to recommend (default: 10)",
						},
					},
				},
			},
			Handler: handleRecommendProbes,
		},
		{
			Tool: Tool{
				Name:        "rico_plugin_catalog",
				Description: "Query the unified MITRE ATT&CK validation probe catalog across all 12 enterprise tactics (720+ atomic C validation probes).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"tactic": {
							Type:        "string",
							Description: "Filter by tactic (e.g. TA0007, discovery, persistence)",
						},
						"technique_id": {
							Type:        "string",
							Description: "Filter by technique ID (e.g. T1082, T1057, T1558)",
						},
						"search": {
							Type:        "string",
							Description: "Free-text search keyword in probe name or category",
						},
						"limit": {
							Type:        "integer",
							Description: "Maximum number of results to return (default: 50)",
						},
					},
				},
			},
			Handler: handlePluginCatalog,
		},
		{
			Tool: Tool{
				Name:        "rico_plugin_info",
				Description: "Retrieve detailed manifest, metadata, safety contracts, parameters, and C probe lifecycle definition for a specific plugin ID or technique ID.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"plugin_id": {
							Type:        "string",
							Description: "Plugin identifier or MITRE technique ID (e.g. T1082, plugin-mitre-t1082)",
						},
					},
					Required: []string{"plugin_id"},
				},
			},
			Handler: handlePluginInfo,
		},
		{
			Tool: Tool{
				Name:        "rico_plugin_validate",
				Description: "Validate a plugin manifest YAML and pure C probe source code against Schema 3.0 and the 5-phase C probe contract (pre_check, execute, gather_evidence, cleanup, verify_zero_residue).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"manifest_yaml": {
							Type:        "string",
							Description: "Raw YAML string of the plugin.yaml manifest",
						},
						"c_source": {
							Type:        "string",
							Description: "Raw C source code of the validation probe (optional)",
						},
						"file_path": {
							Type:        "string",
							Description: "Filesystem path to plugin directory or plugin.yaml file (optional)",
						},
					},
				},
			},
			Handler: handlePluginValidate,
		},
		{
			Tool: Tool{
				Name:        "rico_execute_probe",
				Description: "Execute an atomic C validation probe against a target runner with fail-closed scope checking, in-memory bounded arena, automated cleanup, and zero-residue verification.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"plugin_id": {
							Type:        "string",
							Description: "Plugin ID or MITRE technique ID to execute (e.g. T1082, plugin-appsec-026-jwt_none_alg)",
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed Ed25519 scope authorization token (optional if target is localhost/in-scope)",
						},
						"target_host": {
							Type:        "string",
							Description: "Target IP or hostname (default: 127.0.0.1)",
						},
						"target_port": {
							Type:        "integer",
							Description: "Target service TCP port for network/HTTP probes (1-65535)",
						},
						"target_path": {
							Type:        "string",
							Description: "Optional HTTP request path override for AppSec/HTTP probes (preserves default query parameters if omitted)",
						},
						"target_path_b": {
							Type:        "string",
							Description: "Optional secondary victim/owner HTTP resource path for multi-user BOLA/IDOR differential probes (User A calls target_path_b vs User B baseline)",
						},
						"api_prefix": {
							Type:        "string",
							Description: "Optional API prefix rewrite for AppSec probes (e.g. /api, /v2, or / to rewrite /api/v1 or /api routes)",
						},
						"use_tls": {
							Type:        "boolean",
							Description: "Force HTTPS/TLS transport (auto-enabled on ports 443/8443)",
						},
						"auth_token": {
							Type:        "string",
							Description: "Optional Bearer JWT/API token injected as Authorization: Bearer <token> for User A / primary caller",
						},
						"auth_token_b": {
							Type:        "string",
							Description: "Optional Bearer JWT/API token for User B (victim/owner baseline) in multi-user BOLA/IDOR probes",
						},
						"auth_header": {
							Type:        "string",
							Description: "Optional custom auth header ('Header-Name: value') injected for User A / primary caller",
						},
						"auth_header_b": {
							Type:        "string",
							Description: "Optional custom auth header ('Header-Name: value') for User B (victim/owner baseline) in multi-user BOLA/IDOR probes",
						},
						"cookie": {
							Type:        "string",
							Description: "Optional session Cookie value injected for User A / primary caller",
						},
						"cookie_b": {
							Type:        "string",
							Description: "Optional session Cookie value for User B (victim/owner baseline) in multi-user BOLA/IDOR probes",
						},
						"http_method": {
							Type:        "string",
							Description: "Optional HTTP method override (GET, POST, PUT, PATCH, DELETE) for parameter/JSON body probes",
						},
						"param_name": {
							Type:        "string",
							Description: "Optional query/form parameter name override replacing default query key (e.g. 'search' instead of 'q')",
						},
						"json_field": {
							Type:        "string",
							Description: "Optional JSON body field name to bind probe payload as JSON (e.g. 'email' -> {\"email\":\"<payload>\"})",
						},
						"content_type": {
							Type:        "string",
							Description: "Optional body Content-Type override (application/json or application/x-www-form-urlencoded)",
						},
						"body_template": {
							Type:        "string",
							Description: "Optional JSON/body template containing {{PAYLOAD}} placeholder",
						},
						"callback_host": {
							Type:        "string",
							Description: "Optional callback host/IP reachable from target for blind SSRF local OAST verification",
						},
						"concurrency": {
							Type:        "integer",
							Description: "Concurrent socket burst count for idempotency/race probes (2-16)",
						},
						"samples": {
							Type:        "integer",
							Description: "Sample count per phase for statistical time-based blind probes (2-5)",
						},
						"delay_threshold_ms": {
							Type:        "integer",
							Description: "Latency delta threshold in milliseconds for statistical blind probes (500-5000)",
						},
						"timeout_sec": {
							Type:        "integer",
							Description: "Per-HTTP exchange socket timeout in seconds forwarded to C probe (1-60)",
						},
						"target_file_1": {
							Type:        "string",
							Description: "Optional primary filesystem path override for host boundary audit probes (must be absolute, no '..')",
						},
						"target_file_2": {
							Type:        "string",
							Description: "Optional secondary filesystem path override for host boundary audit probes (must be absolute, no '..')",
						},
						"target_reg_subkey": {
							Type:        "string",
							Description: "Optional Windows registry subkey override for Win32 boundary audit probes",
						},
						"parameters": {
							Type:        "string",
							Description: "JSON formatted string or object of runtime parameters for the probe",
						},
						"timeout_seconds": {
							Type:        "integer",
							Description: "Execution timeout in seconds (default: 30)",
						},
						"zone": {
							Type:        "string",
							Description: "Target regional Slave zone (e.g. dmz-a, cloud-b) when dispatching via Master gRPC cluster",
						},
						"slave_id": {
							Type:        "string",
							Description: "Explicit regional Slave Control Plane ID when dispatching remotely",
						},
						"runner_target_ip": {
							Type:        "string",
							Description: "Optional specific C Runner NIC IP on the target Slave",
						},
						"scope_id": {
							Type:        "string",
							Description: "Global Scope Policy UUID enforced fail-closed by Master Control Plane",
						},
						"execution_mode": {
							Type:        "string",
							Description: "Execution routing: 'auto' (remote if Master configured, else local), 'local', or 'remote' (fail-closed)",
						},
						"terminate_after_run": {
							Type:        "boolean",
							Description: "When true, sends FRAME_TERMINATE to the remote C Runner immediately after cleanup",
						},
					},
					Required: []string{"plugin_id"},
				},
			},
			Handler: handleExecuteProbe,
		},
		{
			Tool: Tool{
				Name:        "rico_campaign_create",
				Description: "Plan and create an atomic purple-team validation campaign across multiple MITRE tactics and techniques.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"name": {
							Type:        "string",
							Description: "Campaign name (e.g. 'Q4 EDR Defense Validation')",
						},
						"tactics": {
							Type:        "string",
							Description: "Comma-separated MITRE tactics (e.g. 'discovery,credential_access,defense_evasion')",
						},
						"target": {
							Type:        "string",
							Description: "Target IP or host",
						},
						"operator_id": {
							Type:        "string",
							Description: "Operator identifier creating the campaign",
						},
					},
					Required: []string{"name", "target"},
				},
			},
			Handler: handleCampaignCreate,
		},
		{
			Tool: Tool{
				Name:        "rico_campaign_run",
				Description: "Execute an authorized sequential validation campaign with atomic state transitions and live audit ledger recording.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"campaign_id": {
							Type:        "string",
							Description: "Campaign identifier to execute",
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed scope authorization token",
						},
						"target_host": {
							Type:        "string",
							Description: "Optional target IP or hostname override (default: campaign target or 127.0.0.1)",
						},
						"target_port": {
							Type:        "integer",
							Description: "Target service TCP port propagated to all executed network/HTTP probes (1-65535)",
						},
						"target_path": {
							Type:        "string",
							Description: "Optional HTTP request path override propagated to executed AppSec/HTTP probes",
						},
						"target_path_b": {
							Type:        "string",
							Description: "Optional secondary victim/owner HTTP resource path propagated to multi-user BOLA/IDOR probes",
						},
						"api_prefix": {
							Type:        "string",
							Description: "Optional API prefix rewrite propagated to executed AppSec probes (e.g. /api, /v2, or /)",
						},
						"use_tls": {
							Type:        "boolean",
							Description: "Force HTTPS/TLS transport across all executed probes (auto-enabled on 443/8443)",
						},
						"auth_token": {
							Type:        "string",
							Description: "Optional Bearer JWT/API token injected for User A / primary caller into campaign HTTP probes",
						},
						"auth_token_b": {
							Type:        "string",
							Description: "Optional Bearer JWT/API token for User B (victim/owner baseline) propagated to multi-user BOLA/IDOR probes",
						},
						"auth_header": {
							Type:        "string",
							Description: "Optional custom auth header ('Header-Name: value') for User A / primary caller",
						},
						"auth_header_b": {
							Type:        "string",
							Description: "Optional custom auth header ('Header-Name: value') for User B (victim/owner baseline)",
						},
						"cookie": {
							Type:        "string",
							Description: "Optional session Cookie for User A / primary caller",
						},
						"cookie_b": {
							Type:        "string",
							Description: "Optional session Cookie for User B (victim/owner baseline)",
						},
						"http_method": {
							Type:        "string",
							Description: "Optional HTTP method override (GET, POST, PUT, PATCH, DELETE) propagated to compatible probes",
						},
						"param_name": {
							Type:        "string",
							Description: "Optional query/form parameter name override propagated to compatible probes",
						},
						"json_field": {
							Type:        "string",
							Description: "Optional JSON body field name propagated to compatible probes",
						},
						"content_type": {
							Type:        "string",
							Description: "Optional body Content-Type override (application/json or application/x-www-form-urlencoded)",
						},
						"body_template": {
							Type:        "string",
							Description: "Optional JSON/body template containing {{PAYLOAD}} placeholder",
						},
						"callback_host": {
							Type:        "string",
							Description: "Optional callback host/IP reachable from target for blind SSRF verification",
						},
						"concurrency": {
							Type:        "integer",
							Description: "Concurrent socket burst count for idempotency/race probes (2-16)",
						},
						"auto_discover": {
							Type:        "boolean",
							Description: "When true, automatically discovers OpenAPI/Swagger/HTML routes on target and runs matching AppSec probes against each route",
						},
						"openapi_path": {
							Type:        "string",
							Description: "Optional OpenAPI/Swagger spec path when auto_discover=true",
						},
						"target_paths": {
							Type:        "array",
							Description: "Optional list of concrete HTTP routes to test across campaign probes (overrides default paths)",
						},
						"parameters": {
							Type:        "string",
							Description: "JSON formatted string or object of runtime parameters forwarded to each executed probe",
						},
						"timeout_seconds": {
							Type:        "integer",
							Description: "Per-probe execution timeout in seconds (default: 30)",
						},
						"limit": {
							Type:        "integer",
							Description: "Maximum number of probes to auto-select from campaign mitre_profile when plugins is omitted (default: 10, max: 300)",
						},
						"plugins": {
							Type:        "array",
							Description: "Optional list of plugin IDs or MITRE technique IDs to execute sequentially",
						},
						"targets": {
							Type:        "array",
							Description: "Optional array of targets (strings or objects with target_host/zone/slave_id/runner_target_ip) for sharded cluster campaigns",
						},
						"zone": {
							Type:        "string",
							Description: "Default regional Slave zone for cluster campaign sharding",
						},
						"slave_id": {
							Type:        "string",
							Description: "Default Slave Control Plane ID for cluster campaign execution",
						},
						"runner_target_ip": {
							Type:        "string",
							Description: "Default C Runner NIC IP filter for cluster execution",
						},
						"scope_id": {
							Type:        "string",
							Description: "Global Scope Policy UUID enforced fail-closed by Master Control Plane",
						},
						"execution_mode": {
							Type:        "string",
							Description: "Execution routing: 'auto', 'local', or 'remote' (fail-closed)",
						},
						"max_concurrency": {
							Type:        "integer",
							Description: "Maximum concurrent sharded tasks across Slaves in cluster mode (default: 8)",
						},
						"terminate_after_run": {
							Type:        "boolean",
							Description: "Terminate remote C Runners immediately after each probe completes",
						},
					},
					Required: []string{"campaign_id"},
				},
			},
			Handler: handleCampaignRun,
		},
		{
			Tool: Tool{
				Name:        "rico_workflow_run",
				Description: "Execute a stateful multi-step HTTP/TLS validation workflow with JSON/header/cookie variable extraction ({{var}}) and synchronized parallel barrier steps for idempotency/race testing, persisted to the WORM audit ledger.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"campaign_id": {
							Type:        "string",
							Description: "Optional campaign UUID under which workflow validation is recorded",
						},
						"target_host": {
							Type:        "string",
							Description: "Target web backend host or IP (default: 127.0.0.1)",
						},
						"target_port": {
							Type:        "integer",
							Description: "Target web HTTP/TLS TCP port (default: 80, or 443 when use_tls=true)",
						},
						"use_tls": {
							Type:        "boolean",
							Description: "Use HTTPS/TLS transport (auto-enabled on port 443/8443)",
						},
						"auth_token": {
							Type:        "string",
							Description: "Optional default Bearer JWT/API token for workflow requests",
						},
						"cookie": {
							Type:        "string",
							Description: "Optional default Cookie header for workflow requests",
						},
						"vars": {
							Type:        "object",
							Description: "Optional initial workflow variable bindings referenced via {{var}}",
						},
						"steps": {
							Type:        "array",
							Description: "Ordered workflow steps ({name, method, path, headers, body, extract_json, extract_header, extract_cookie, concurrency, assert_status})",
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed Ed25519 scope authorization token",
						},
						"timeout_seconds": {
							Type:        "integer",
							Description: "HTTP request timeout in seconds (1-60, default: 15)",
						},
					},
					Required: []string{"steps"},
				},
			},
			Handler: handleWorkflowRun,
		},
		{
			Tool: Tool{
				Name:        "rico_evidence_list",
				Description: "Query the append-only WORM audit ledger for recorded security validation events and forensic artifacts.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id": {
							Type:        "string",
							Description: "Filter by specific validation run UUID (optional)",
						},
						"plugin_id": {
							Type:        "string",
							Description: "Filter by plugin ID (optional)",
						},
						"limit": {
							Type:        "integer",
							Description: "Maximum number of evidence entries to return (default: 20)",
						},
					},
				},
			},
			Handler: handleEvidenceList,
		},
		{
			Tool: Tool{
				Name:        "rico_evidence_verify",
				Description: "Cryptographically verify the Merkle tree proof dossier and SHA-256 hash chaining of the WORM audit ledger.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"dossier_path": {
							Type:        "string",
							Description: "Path to exported Merkle audit dossier JSON file",
						},
						"run_id": {
							Type:        "string",
							Description: "Validation run ID to verify against the ledger (optional)",
						},
					},
				},
			},
			Handler: handleEvidenceVerify,
		},
		{
			Tool: Tool{
				Name:        "rico_detection_correlate",
				Description: "Closed-loop detection correlation. Compares executed validation probe canary against connected SIEM/EDR alerts to measure detection latency (CLDT) and fidelity.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id": {
							Type:        "string",
							Description: "Validation run UUID to correlate",
						},
						"window_seconds": {
							Type:        "integer",
							Description: "Time window in seconds to search for SIEM alerts (default: 120)",
						},
					},
					Required: []string{"run_id"},
				},
			},
			Handler: handleDetectionCorrelate,
		},
		{
			Tool: Tool{
				Name:        "rico_runner_status",
				Description: "Check ephemeral native C runner status, daemon PID, memory arena health, and execute an in-situ self-test.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_self_test": {
							Type:        "boolean",
							Description: "Execute the C runner bounded arena self-test and zero-residue check (default: false)",
						},
					},
				},
			},
			Handler: handleRunnerStatus,
		},
		{
			Tool: Tool{
				Name:        "rico_db_status",
				Description: "Verify PostgreSQL database connectivity, ensuring strict GEMINI.md compliance on port 5099 (never 5432), and inspect WORM storage status.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"timeout_seconds": {
							Type:        "integer",
							Description: "Connection timeout in seconds (default: 3)",
						},
					},
				},
			},
			Handler: handleDBStatus,
		},
		{
			Tool: Tool{
				Name:        "rico_skills_list",
				Description: "List all registered AI model skills (Purple-Team Operator, Pure C Plugin Developer, Claude Red Offensive Bridge), entrypoints, runtimes, and enforced policies from skills/skills.yaml.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"skill_name": {
							Type:        "string",
							Description: "Optional filter for a specific skill (e.g. 'rric00-security-operator', 'rric00-plugin-developer', 'rric00-claude-red-bridge')",
						},
					},
				},
			},
			Handler: handleSkillsList,
		},
		{
			Tool: Tool{
				Name:        "rico_server_status",
				Description: "Inspect Control Plane gRPC server listener, TCP wire protocol v3 state, port configuration, and cryptographic server health.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"check_listener": {
							Type:        "boolean",
							Description: "Attempt non-blocking connectivity check to TCP port 8443 (default: true)",
						},
					},
				},
			},
			Handler: handleServerStatus,
		},
		{
			Tool: Tool{
				Name:        "rico_cluster_status",
				Description: "Inspect Master/Slave Control Plane gRPC mTLS topology, regional Slave zones, Wire v3 C Runner fleet, Port 5099 DB status, and WORM audit chain tip.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"zone": {
							Type:        "string",
							Description: "Optional regional zone filter (e.g. dmz-a, cloud-b)",
						},
					},
				},
			},
			Handler: handleClusterStatus,
		},
	}
}

// ============================================================================
// Tool Implementation Handlers
// ============================================================================

func handleRunnerStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runSelfTest, _ := args["run_self_test"].(bool)

	runnerBin := filepath.Join(s.projectRoot, "bin", "rico-runner")
	if _, err := os.Stat(runnerBin); err != nil {
		runnerBin = filepath.Join(s.projectRoot, "runner", "bin", "rico-runner")
	}

	binFound := false
	if _, err := os.Stat(runnerBin); err == nil {
		binFound = true
	}

	// Check PID file
	pidFile := filepath.Join(s.projectRoot, ".rico-runner.pid")
	daemonRunning := false
	pid := 0
	if data, err := os.ReadFile(pidFile); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && p > 0 {
			pid = p
			daemonRunning = true
		}
	}

	selfTestResult := "NOT_RUN"
	if runSelfTest && binFound {
		cmd := exec.CommandContext(ctx, runnerBin, "--self-test")
		if err := cmd.Run(); err == nil {
			selfTestResult = "PASSED_ZERO_RESIDUE"
		} else {
			selfTestResult = fmt.Sprintf("FAILED: %v", err)
		}
	}

	return jsonResult(map[string]any{
		"runner_binary_found": binFound,
		"runner_binary_path":  runnerBin,
		"daemon_active":       daemonRunning,
		"daemon_pid":          pid,
		"self_test_status":    selfTestResult,
		"architecture":        "Ephemeral C Runner (Bounded Arena, Zero External Runtime)",
	}), nil
}

func handleDBStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	timeoutSec := 3
	if t, ok := args["timeout_seconds"].(float64); ok && t > 0 {
		timeoutSec = int(t)
	}

	ctxTimeout, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cfg, cfgErr := store.LoadConfigFromEnv()
	configuredPort := cfg.Port
	if configuredPort == 0 {
		if envPort, convErr := strconv.Atoi(os.Getenv("RICO_DB_PORT")); convErr == nil {
			configuredPort = envPort
		}
	}

	portCompliance := (cfgErr == nil && cfg.Port == store.DefaultDBPort)
	status := "CONNECTED"
	message := "PostgreSQL (Port 5099) connected and ACID storage ready"
	connected := true

	if cfgErr != nil {
		status = "POLICY_VIOLATION"
		connected = false
		message = fmt.Sprintf("Database configuration rejected (fail-closed Port 5099 rule): %v", cfgErr)
	} else {
		pool, _, poolErr := s.getDBPool(ctxTimeout)
		if poolErr != nil {
			status = "DISCONNECTED"
			connected = false
			message = fmt.Sprintf("PostgreSQL (Port %d) connection failed: %v", cfg.Port, poolErr)
		} else if pingErr := pool.Ping(ctxTimeout); pingErr != nil {
			status = "PING_FAILED"
			connected = false
			message = fmt.Sprintf("PostgreSQL (Port %d) ping failed: %v", cfg.Port, pingErr)
		}
	}

	return jsonResult(map[string]any{
		"connected":       connected,
		"status":          status,
		"configured_port": configuredPort,
		"port_compliance": portCompliance,
		"policy_rule":     "GEMINI.md strictly requires port 5099 (never 5432)",
		"database_name":   cfg.Database,
		"message":         message,
	}), nil
}

func handleSkillsList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	skillsYAMLPath := filepath.Join(s.projectRoot, "skills", "skills.yaml")
	data, err := os.ReadFile(skillsYAMLPath)
	if err != nil {
		return errorResult(fmt.Sprintf("failed reading skills.yaml: %v", err)), nil
	}

	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return errorResult(fmt.Sprintf("failed parsing skills.yaml: %v", err)), nil
	}

	filterName, _ := args["skill_name"].(string)
	if filterName != "" {
		if skillsList, ok := parsed["skills"].([]any); ok {
			var filtered []any
			for _, item := range skillsList {
				if m, ok := item.(map[string]any); ok {
					if name, ok := m["name"].(string); ok && strings.EqualFold(name, filterName) {
						filtered = append(filtered, m)
					}
				}
			}
			parsed["skills"] = filtered
		}
	}

	return jsonResult(parsed), nil
}

func handleServerStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	checkListener := true
	if cl, ok := args["check_listener"].(bool); ok {
		checkListener = cl
	}

	serverPort := 8443
	listenerActive := false
	if checkListener {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", serverPort), 500*time.Millisecond)
		if err == nil {
			listenerActive = true
			_ = conn.Close()
		}
	}

	var pubKeyHex string
	if s.tokenSigner != nil {
		pubKeyHex = hex.EncodeToString(s.tokenSigner.PublicKey())
	}

	return jsonResult(map[string]any{
		"server_role":               "Control Plane Wire Protocol v3 Engine",
		"wire_port":                 serverPort,
		"listener_active":           listenerActive,
		"master_cluster_configured": s.HasMasterCluster(),
		"protocol_version":          "v3",
		"encryption":                "X25519 + ChaCha20-Poly1305 (RFC 8439) with Ed25519 Mutually Authenticated Handshake",
		"master_public_key":         pubKeyHex,
		"postgres_port":             5099,
		"postgres_compliance":       "STRICT (Port 5099 mandatory per GEMINI.md)",
		"scope_policy":              "FAIL_CLOSED",
		"zero_residue_enforced":     true,
	}), nil
}

func handleClusterStatus(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	if !s.HasMasterCluster() {
		return errorResult("cluster_status: Master gRPC cluster is not configured (set --master-grpc with mTLS certificates)"), nil
	}
	zone := strArg(args, "zone")
	res, err := s.fetchClusterStatus(ctx, zone)
	if err != nil {
		return errorResult(err.Error()), nil
	}
	return jsonResult(res), nil
}

// Helpers

func jsonResult(data any) *CallToolResult {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return &CallToolResult{
			Content: []ContentBlock{{Type: "text", Text: fmt.Sprintf("%v", data)}},
		}
	}
	return &CallToolResult{
		Content: []ContentBlock{{Type: "text", Text: string(b)}},
	}
}

func errorResult(msg string) *CallToolResult {
	return &CallToolResult{
		Content: []ContentBlock{{Type: "text", Text: msg}},
		IsError: true,
	}
}
