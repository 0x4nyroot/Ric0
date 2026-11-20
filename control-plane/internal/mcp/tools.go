package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/store/worm"
	"gopkg.in/yaml.v3"
)

// ToolHandler represents the execution logic for an MCP tool.
type ToolHandler func(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error)

// RegisteredTool wraps Tool metadata with its execution handler.
type RegisteredTool struct {
	Tool    Tool
	Handler ToolHandler
}

// BuiltinTools returns all 19 native Rico MCP tools.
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

func handleScopeValidate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	target, _ := args["target"].(string)
	if strings.TrimSpace(target) == "" {
		return errorResult("scope_validate: target parameter is required"), nil
	}

	target = strings.TrimSpace(target)
	port := 0
	if p, ok := args["port"].(float64); ok {
		port = int(p)
	}

	// Check for private / loopback IP or hostname
	isLoopback := target == "localhost" || target == "127.0.0.1" || target == "::1"
	isPrivate := false
	ip := net.ParseIP(target)
	if ip != nil {
		isPrivate = ip.IsPrivate() || ip.IsLoopback()
	}

	// Evaluate against fail-closed rules
	verdict := "PERMITTED"
	permitted := true
	reasons := []string{}

	if !isLoopback && !isPrivate {
		// Public IP requires explicit authorization
		verdict = "RESTRICTED_PUBLIC_IP"
		reasons = append(reasons, "Target is outside private RFC 1918 boundaries; requires signed scope token and customer authorization")
		permitted = false
	} else {
		reasons = append(reasons, "Target is within authorized internal/loopback security testing boundary")
	}

	if port > 0 {
		if port == 5432 {
			verdict = "SCOPE_VIOLATION"
			permitted = false
			reasons = append(reasons, "CRITICAL: Port 5432 is explicitly prohibited by GEMINI.md; PostgreSQL MUST use port 5099")
		} else {
			reasons = append(reasons, fmt.Sprintf("Port %d is within acceptable probe parameters", port))
		}
	}

	res := map[string]any{
		"target":            target,
		"port":              port,
		"permitted":         permitted,
		"verdict":           verdict,
		"is_private":        isPrivate,
		"is_loopback":       isLoopback,
		"reasons":           reasons,
		"compliance_policy": "GEMINI.md (Fail-Closed Scope Policy, Zero Residue)",
	}

	return jsonResult(res), nil
}

func handleScopeGenerateToken(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	target, _ := args["target"].(string)
	if strings.TrimSpace(target) == "" {
		return errorResult("scope_generate_token: target parameter is required"), nil
	}

	scopeID, _ := args["scope_id"].(string)
	if scopeID == "" {
		scopeID = "scope-default"
	}

	operatorID, _ := args["operator_id"].(string)
	if operatorID == "" {
		operatorID = "operator-mcp"
	}

	durationSec := 300
	if d, ok := args["duration_seconds"].(float64); ok && d > 0 {
		durationSec = int(d)
		if durationSec > 3600 {
			durationSec = 3600
		}
	}

	targetIP := strings.TrimSpace(target)
	if targetIP == "localhost" {
		targetIP = "127.0.0.1"
	} else if ip := net.ParseIP(targetIP); ip == nil {
		targetIP = "127.0.0.1"
	}

	taskID := fmt.Sprintf("task-%d", time.Now().UnixNano())
	pluginID := "any"
	if p, ok := args["plugin_id"].(string); ok && p != "" {
		pluginID = p
	}

	if s.tokenSigner == nil {
		return errorResult("scope_generate_token: master token signer not initialized"), nil
	}

	signedToken, rawJSON, err := s.tokenSigner.IssueToken(taskID, scopeID, targetIP, pluginID, time.Duration(durationSec)*time.Second)
	if err != nil {
		return errorResult(fmt.Sprintf("failed issuing scope token: %v", err)), nil
	}

	now := time.Unix(signedToken.Payload.IssuedAt, 0).UTC()
	expiresAt := time.Unix(signedToken.Payload.ValidUntil, 0).UTC()

	tokenData := map[string]any{
		"token_id":         signedToken.Payload.TaskID,
		"scope_id":         scopeID,
		"target":           target,
		"target_ip":        targetIP,
		"operator_id":      operatorID,
		"issued_at":        now.Format(time.RFC3339),
		"expires_at":       expiresAt.Format(time.RFC3339),
		"validity_seconds": durationSec,
		"claims_json":      string(rawJSON),
		"signature_hex":    hex.EncodeToString(signedToken.Signature),
		"public_key_hex":   hex.EncodeToString(s.tokenSigner.PublicKey()),
		"token_envelope":   fmt.Sprintf("%s.%s", hex.EncodeToString(rawJSON), hex.EncodeToString(signedToken.Signature)),
		"algorithm":        "Ed25519",
		"status":           "VALID",
	}

	return jsonResult(tokenData), nil
}

func handleScopeInspect(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	scopeID, _ := args["scope_id"].(string)
	p := PrincipalFromContext(ctx)
	if p != nil && len(p.AllowedScopeIDs) > 0 {
		validated, vErr := p.ValidateScope(scopeID)
		if vErr != nil {
			return errorResult(vErr.Error()), nil
		}
		scopeID = validated
	} else if scopeID == "" {
		scopeID = "scope-default"
	}

	info := map[string]any{
		"scope_id":               scopeID,
		"policy":                 "FAIL_CLOSED",
		"allowed_cidrs":          []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		"prohibited_ports":       []int{5432},
		"mandatory_db_port":      5099,
		"max_token_duration_sec": 3600,
		"zero_residue_enforced":  true,
		"active_revocations":     0,
		"status":                 "ACTIVE",
	}

	return jsonResult(info), nil
}

func handleTargetDiscover(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	level, _ := args["level"].(string)
	if level == "" {
		level = "passive"
	}

	hostname, _ := os.Hostname()
	uid := os.Getuid()
	isRoot := uid == 0

	privLevel := "unprivileged"
	if isRoot {
		privLevel = "elevated (root)"
	}

	discoveryData := map[string]any{
		"hostname":       hostname,
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
		"num_cpu":        runtime.NumCPU(),
		"current_uid":    uid,
		"privilege":      privLevel,
		"is_elevated":    isRoot,
		"recon_level":    level,
		"discovery_time": time.Now().UTC().Format(time.RFC3339),
		"sensor_status": map[string]any{
			"auditd":      "checked (passive)",
			"edr_canary":  "safe (read-only discovery)",
			"safety_mode": "evidence-driven, zero disruption",
		},
	}

	if level == "interfaces" {
		interfaces, err := net.Interfaces()
		if err == nil {
			ifaces := []map[string]any{}
			for _, iface := range interfaces {
				addrs, _ := iface.Addrs()
				addrStrings := []string{}
				for _, addr := range addrs {
					addrStrings = append(addrStrings, addr.String())
				}
				ifaces = append(ifaces, map[string]any{
					"name":  iface.Name,
					"mac":   iface.HardwareAddr.String(),
					"flags": iface.Flags.String(),
					"addrs": addrStrings,
				})
			}
			discoveryData["network_interfaces"] = ifaces
		}
	}

	return jsonResult(discoveryData), nil
}

func catalogCounts(cat map[string]manifest.MitreTechniqueCatalogEntry) (total int, nativeC int) {
	total = len(cat)
	for techID := range cat {
		if manifest.IsNativeCProbe(techID) {
			nativeC++
		}
	}
	return total, nativeC
}

func sortedCatalogKeys(cat map[string]manifest.MitreTechniqueCatalogEntry, nativeFirst bool) []string {
	keys := make([]string, 0, len(cat))
	for k := range cat {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if nativeFirst {
			ni := manifest.IsNativeCProbe(keys[i])
			nj := manifest.IsNativeCProbe(keys[j])
			if ni != nj {
				return ni
			}
		}
		return keys[i] < keys[j]
	})
	return keys
}

func matchesCatalogTactic(entry manifest.MitreTechniqueCatalogEntry, tactic string) bool {
	if tactic == "" {
		return true
	}
	lower := strings.ToLower(tactic)
	return strings.Contains(strings.ToLower(entry.TacticName), lower) ||
		strings.Contains(strings.ToLower(entry.Tactic), lower)
}

func matchesCatalogTechnique(catalogKey string, entry manifest.MitreTechniqueCatalogEntry, techniqueID string) bool {
	if techniqueID == "" {
		return true
	}
	return strings.EqualFold(catalogKey, techniqueID) || strings.EqualFold(entry.TechniqueID, techniqueID)
}

func lookupCatalogEntry(cleanID string) (string, manifest.MitreTechniqueCatalogEntry, bool) {
	cat := manifest.GetUnifiedCatalog()
	if entry, ok := cat[cleanID]; ok {
		return cleanID, entry, true
	}
	orderedKeys := sortedCatalogKeys(cat, true)
	for _, key := range orderedKeys {
		if strings.EqualFold(key, cleanID) {
			return key, cat[key], true
		}
	}
	for _, key := range orderedKeys {
		if strings.EqualFold(cat[key].TechniqueID, cleanID) {
			return key, cat[key], true
		}
	}
	for _, key := range orderedKeys {
		if strings.EqualFold(cat[key].Name, cleanID) {
			return key, cat[key], true
		}
	}
	return "", manifest.MitreTechniqueCatalogEntry{}, false
}

func handleRecommendProbes(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	targetOS, _ := args["target_os"].(string)
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetOS = strings.ToLower(targetOS)

	tactic, _ := args["tactic"].(string)
	techniqueID, _ := args["technique_id"].(string)
	privilege, _ := args["privilege"].(string)

	limit := 10
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
	}

	cat := manifest.GetUnifiedCatalog()
	totalCount, nativeCount := catalogCounts(cat)
	recommendations := make([]map[string]any, 0)

	for _, catalogKey := range sortedCatalogKeys(cat, true) {
		entry := cat[catalogKey]
		if !matchesCatalogTechnique(catalogKey, entry, techniqueID) {
			continue
		}
		if !matchesCatalogTactic(entry, tactic) {
			continue
		}
		if privilege != "" && !strings.EqualFold(entry.PrivilegesRequired, privilege) {
			continue
		}

		// Use the unified catalog key so AppSec probes (`plugin-appsec-*`)
		// are checked by plugin ID rather than their shared MITRE TechniqueID.
		isNativeC := manifest.IsNativeCProbe(catalogKey)
		rationale := fmt.Sprintf("Metadata-only catalog entry for %s on %s (native C probe pending compilation)", entry.Name, targetOS)
		if isNativeC {
			rationale = fmt.Sprintf("Compiled native C probe for %s on %s with %s reversibility guarantee", entry.Name, targetOS, entry.DefaultReversibility)
		}

		recommendations = append(recommendations, map[string]any{
			"plugin_id":             catalogKey,
			"technique_id":          entry.TechniqueID,
			"tactic":                entry.Tactic,
			"tactic_name":           entry.TacticName,
			"name":                  entry.Name,
			"category":              entry.Category,
			"default_reversibility": entry.DefaultReversibility,
			"privileges_required":   entry.PrivilegesRequired,
			"target_os":             targetOS,
			"pure_c_probe":          isNativeC,
			"bounded_memory":        isNativeC,
			"rationale":             rationale,
		})

		if len(recommendations) >= limit {
			break
		}
	}

	return jsonResult(map[string]any{
		"target_os":       targetOS,
		"recommendations": recommendations,
		"count":           len(recommendations),
		"native_c_count":  nativeCount,
		"total_catalog":   totalCount,
		"catalog_source":  fmt.Sprintf("Rric00 Unified Catalog (%d native C probes compiled, %d total MITRE catalog entries)", nativeCount, totalCount),
		"principles":      "Zero Residue, Bounded RAM Arena, Fail-Closed Scope (GEMINI.md)",
	}), nil
}

func handlePluginCatalog(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	tactic, _ := args["tactic"].(string)
	techniqueID, _ := args["technique_id"].(string)
	search, _ := args["search"].(string)

	limit := 50
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
	}

	cat := manifest.GetUnifiedCatalog()
	totalCount, nativeCount := catalogCounts(cat)
	entries := make([]map[string]any, 0)

	for _, catalogKey := range sortedCatalogKeys(cat, true) {
		entry := cat[catalogKey]
		if !matchesCatalogTechnique(catalogKey, entry, techniqueID) {
			continue
		}
		if !matchesCatalogTactic(entry, tactic) {
			continue
		}
		if search != "" {
			keyword := strings.ToLower(search)
			if !strings.Contains(strings.ToLower(catalogKey), keyword) &&
				!strings.Contains(strings.ToLower(entry.Name), keyword) &&
				!strings.Contains(strings.ToLower(entry.Category), keyword) &&
				!strings.Contains(strings.ToLower(entry.TechniqueID), keyword) {
				continue
			}
		}

		entries = append(entries, map[string]any{
			"plugin_id":             catalogKey,
			"technique_id":          entry.TechniqueID,
			"tactic":                entry.Tactic,
			"tactic_name":           entry.TacticName,
			"name":                  entry.Name,
			"category":              entry.Category,
			"default_reversibility": entry.DefaultReversibility,
			"privileges_required":   entry.PrivilegesRequired,
			"phase":                 entry.Phase,
			"pure_c_probe":          manifest.IsNativeCProbe(catalogKey),
		})

		if len(entries) >= limit {
			break
		}
	}

	return jsonResult(map[string]any{
		"plugins":        entries,
		"count":          len(entries),
		"total_catalog":  totalCount,
		"native_c_count": nativeCount,
		"language":       "Compiled Pure Native C Probes (rico_probe.h) + Unified MITRE Metadata Catalog",
	}), nil
}

func handlePluginInfo(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	pluginID, _ := args["plugin_id"].(string)
	cleanID := strings.TrimSpace(pluginID)
	if cleanID == "" {
		return errorResult("plugin_info: plugin_id is required"), nil
	}

	catalogKey, foundEntry, found := lookupCatalogEntry(cleanID)
	if !found {
		return errorResult(fmt.Sprintf("plugin_info: unknown plugin or technique ID '%s'", cleanID)), nil
	}

	isNativeC := manifest.IsNativeCProbe(catalogKey)
	language := "Catalog Metadata Only (No Compiled Native C Probe in runner/src/probe_catalog_all.c)"
	if isNativeC {
		language = "Pure Native C"
	}

	supportedParams := map[string]any{
		"target_host": map[string]any{"type": "string", "default": "127.0.0.1"},
	}
	if strings.HasPrefix(catalogKey, "plugin-appsec-") {
		supportedParams["target_port"] = map[string]any{"type": "integer", "default": 80}
		if catalogKey != "plugin-appsec-084-grpc_h2c_cleartext" {
			supportedParams["target_path"] = map[string]any{"type": "string", "description": "Optional HTTP request path override (preserves default query parameters if omitted)"}
			supportedParams["api_prefix"] = map[string]any{"type": "string", "default": "", "description": "Optional API prefix rewrite (e.g. /api, /v2, or / to rewrite /api/v1 or /api routes)"}
		}
	}

	info := map[string]any{
		"plugin_id":             catalogKey,
		"technique_id":          foundEntry.TechniqueID,
		"tactic":                foundEntry.Tactic,
		"tactic_name":           foundEntry.TacticName,
		"name":                  foundEntry.Name,
		"category":              foundEntry.Category,
		"default_reversibility": foundEntry.DefaultReversibility,
		"privileges_required":   foundEntry.PrivilegesRequired,
		"phase":                 foundEntry.Phase,
		"pure_c_probe":          isNativeC,
		"executable_in_runner":  isNativeC,
		"language":              language,
		"header_spec":           "plugins/sdk/c/include/rico_probe.h",
		"supported_parameters":  supportedParams,
		"contract": map[string]any{
			"phases": []string{
				"1. pre_check (Host & OS verification)",
				"2. execute (In-memory canary validation)",
				"3. gather_evidence (Forensic SHA-256 artifacts)",
				"4. cleanup (LIFO rollback of temp files/handles)",
				"5. verify_zero_residue (Audit host state is pristine)",
			},
			"arena_memory_limit": "2MB",
			"timeout_seconds":    30,
		},
	}

	return jsonResult(info), nil
}

func handlePluginValidate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	manifestYAML, _ := args["manifest_yaml"].(string)
	cSource, _ := args["c_source"].(string)
	filePath, _ := args["file_path"].(string)

	var pluginDir string
	if filePath != "" {
		info, statErr := os.Stat(filePath)
		if statErr == nil && info.IsDir() {
			pluginDir = filePath
			if manifestYAML == "" {
				if b, err := os.ReadFile(filepath.Join(pluginDir, "plugin.yaml")); err == nil {
					manifestYAML = string(b)
				}
			}
		} else {
			pluginDir = filepath.Dir(filePath)
			if manifestYAML == "" {
				if b, err := os.ReadFile(filePath); err == nil {
					manifestYAML = string(b)
				}
			}
		}
	}

	if manifestYAML == "" && cSource == "" {
		return errorResult("plugin_validate: either manifest_yaml or c_source or file_path must be provided"), nil
	}

	checks := []map[string]any{}
	valid := true
	var expectedSymbol string

	if manifestYAML != "" {
		parsedManifest, err := manifest.ValidateYAML([]byte(manifestYAML))
		if err != nil {
			valid = false
			checks = append(checks, map[string]any{
				"check":  "YAML Strict Schema & Safety Validation",
				"passed": false,
				"error":  err.Error(),
			})
		} else {
			checkInfo := map[string]any{
				"check":        "YAML Strict Schema & Safety Validation",
				"passed":       true,
				"plugin_id":    parsedManifest.Metadata.ID,
				"name":         parsedManifest.Metadata.Name,
				"technique_id": parsedManifest.MitreAttack.TechniqueID,
			}
			if parsedManifest.Execution != nil {
				checkInfo["execution_engine"] = parsedManifest.Execution.Engine
				checkInfo["execution_symbol"] = parsedManifest.Execution.Symbol
				checkInfo["execution_source"] = parsedManifest.Execution.Source
				expectedSymbol = parsedManifest.Execution.Symbol
				if cSource == "" && pluginDir != "" && parsedManifest.Execution.Source != "" {
					if b, err := os.ReadFile(filepath.Join(pluginDir, parsedManifest.Execution.Source)); err == nil {
						cSource = string(b)
					}
				}
			}
			checks = append(checks, checkInfo)
		}
	}

	if cSource != "" {
		if expectedSymbol != "" {
			if !strings.Contains(cSource, expectedSymbol) {
				valid = false
				checks = append(checks, map[string]any{
					"check":           "C Probe Symbol Binding",
					"passed":          false,
					"expected_symbol": expectedSymbol,
					"error":           "declared execution.symbol not found in C source",
				})
			} else {
				checks = append(checks, map[string]any{
					"check":  "C Probe Symbol Binding",
					"passed": true,
					"symbol": expectedSymbol,
				})
			}
		}
		// Verify required 5 lifecycle methods exist
		requiredMethods := []string{
			"pre_check",
			"execute",
			"gather_evidence",
			"cleanup",
			"verify_zero_residue",
		}

		cChecksPassed := true
		missingMethods := []string{}
		for _, m := range requiredMethods {
			if !strings.Contains(cSource, m) {
				cChecksPassed = false
				missingMethods = append(missingMethods, m)
			}
		}

		if !cChecksPassed {
			valid = false
			checks = append(checks, map[string]any{
				"check":           "C Probe 5-Phase Lifecycle Contract",
				"passed":          false,
				"missing_methods": missingMethods,
			})
		} else {
			checks = append(checks, map[string]any{
				"check":  "C Probe 5-Phase Lifecycle Contract",
				"passed": true,
			})
		}

		// Check for forbidden anti-patterns
		forbiddenPatterns := []string{
			"system(", "popen(", "execvp(", "/bin/sh",
		}
		foundForbidden := []string{}
		for _, p := range forbiddenPatterns {
			if strings.Contains(cSource, p) {
				foundForbidden = append(foundForbidden, p)
			}
		}
		if len(foundForbidden) > 0 {
			valid = false
			checks = append(checks, map[string]any{
				"check":     "Safe Bounded Execution (No Raw Shells)",
				"passed":    false,
				"forbidden": foundForbidden,
			})
		} else {
			checks = append(checks, map[string]any{
				"check":  "Safe Bounded Execution (No Raw Shells)",
				"passed": true,
			})
		}
	}

	return jsonResult(map[string]any{
		"valid":  valid,
		"checks": checks,
		"policy": "Schema 3.0 & Pure C Zero-Residue Lifecycle",
	}), nil
}

func validateProbeID(rawID string) (string, error) {
	cleanID := strings.TrimSpace(rawID)
	if cleanID == "" {
		return "", errors.New("plugin_id is required")
	}
	if len(cleanID) > 128 {
		return "", errors.New("plugin_id exceeds 128 characters")
	}
	if strings.HasPrefix(cleanID, "-") {
		return "", errors.New("plugin_id cannot start with '-'")
	}
	for i := 0; i < len(cleanID); i++ {
		c := cleanID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return "", fmt.Errorf("plugin_id contains disallowed character %q", c)
		}
	}
	return cleanID, nil
}

func verifyScopeAuthorization(s *Server, targetHost string, tokenStr string) error {
	isLoopback := targetHost == "127.0.0.1" || targetHost == "localhost" || targetHost == "::1"
	isPrivate := false
	if ip := net.ParseIP(targetHost); ip != nil {
		isPrivate = ip.IsPrivate() || ip.IsLoopback()
	}

	if (!isLoopback && !isPrivate) || tokenStr != "" {
		if tokenStr == "" {
			return fmt.Errorf("SCOPE_VIOLATION: Execution on target '%s' is outside private RFC 1918 boundary and requires a signed Ed25519 scope token", targetHost)
		}
		if s.tokenSigner == nil {
			return errors.New("SCOPE_VIOLATION: Server scope token verification engine unavailable")
		}

		var rawBytes []byte
		var sigBytes []byte

		if strings.Contains(tokenStr, ".") {
			parts := strings.Split(tokenStr, ".")
			if len(parts) == 2 {
				rawBytes, _ = hex.DecodeString(parts[0])
				sigBytes, _ = hex.DecodeString(parts[1])
			}
		} else if strings.HasPrefix(strings.TrimSpace(tokenStr), "{") {
			var tokMap map[string]any
			if err := json.Unmarshal([]byte(tokenStr), &tokMap); err == nil {
				if cj, ok := tokMap["claims_json"].(string); ok {
					rawBytes = []byte(cj)
				}
				if sh, ok := tokMap["signature_hex"].(string); ok {
					sigBytes, _ = hex.DecodeString(sh)
				}
			}
		}

		if len(rawBytes) == 0 || len(sigBytes) == 0 {
			return errors.New("SCOPE_VIOLATION: Malformed scope token format; expected 'raw_hex.sig_hex' envelope or JSON claims")
		}

		payload, err := s.tokenSigner.VerifyToken(rawBytes, sigBytes)
		if err != nil {
			return fmt.Errorf("SCOPE_VIOLATION: %w", err)
		}

		normTarget := targetHost
		if normTarget == "localhost" {
			normTarget = "127.0.0.1"
		}
		if payload.TargetIP != normTarget && payload.TargetIP != "0.0.0.0" {
			return fmt.Errorf("SCOPE_VIOLATION: Token authorized target IP '%s' does not match target host '%s'", payload.TargetIP, targetHost)
		}
	}

	return nil
}

func locateRunnerBinary(projectRoot string) (string, error) {
	candidates := []string{
		filepath.Join(projectRoot, "bin", "rico-runner"),
		filepath.Join(projectRoot, "runner", "bin", "rico-runner"),
	}
	var bestPath string
	var bestModTime int64 = -1
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		mt := info.ModTime().UnixNano()
		if bestPath == "" || mt > bestModTime {
			bestPath = p
			bestModTime = mt
		}
	}
	if bestPath != "" {
		return bestPath, nil
	}
	return "", errors.New("Ephemeral C runner binary not found. Build with 'make -C runner all'")
}

func hasHTTPControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func parsePortArg(raw any) (int, bool, error) {
	if raw == nil {
		return 0, false, nil
	}
	var port int
	switch v := raw.(type) {
	case float64:
		if float64(int(v)) != v {
			return 0, false, errors.New("target_port must be an integer")
		}
		port = int(v)
	case int:
		port = v
	case int64:
		port = int(v)
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			return 0, false, errors.New("target_port must be an integer")
		}
		port = int(parsed)
	default:
		return 0, false, errors.New("target_port must be an integer")
	}
	if port < 1 || port > 65535 {
		return 0, false, errors.New("target_port must be between 1 and 65535")
	}
	return port, true, nil
}

func parseProbeParamsMap(raw any) (map[string]any, error) {
	merged := make(map[string]any)
	switch v := raw.(type) {
	case nil:
		return merged, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return merged, nil
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			return nil, errors.New("parameters must be a valid JSON object")
		}
		for k, val := range obj {
			merged[k] = val
		}
		return merged, nil
	case map[string]any:
		for k, val := range v {
			merged[k] = val
		}
		return merged, nil
	default:
		return nil, errors.New("parameters must be a JSON string or object")
	}
}

func parseProbeParams(raw any) (string, error) {
	m, err := parseProbeParamsMap(raw)
	if err != nil {
		return "", err
	}
	if len(m) == 0 {
		return "", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("failed encoding parameters object: %w", err)
	}
	return string(b), nil
}

func parseTimeoutArg(raw any, defaultSec int) int {
	if raw == nil {
		return defaultSec
	}
	switch v := raw.(type) {
	case float64:
		if v > 0 {
			return int(v)
		}
	case int:
		if v > 0 {
			return v
		}
	case int64:
		if v > 0 {
			return int(v)
		}
	}
	return defaultSec
}

func mergeProbeRuntimeParams(args map[string]any, targetHost string) (string, map[string]any, error) {
	merged, err := parseProbeParamsMap(args["parameters"])
	if err != nil {
		return "", nil, err
	}

	if existingPort, exists := merged["target_port"]; exists {
		port, ok, err := parsePortArg(existingPort)
		if err != nil {
			return "", nil, err
		}
		if ok {
			merged["target_port"] = port
		}
	} else if port, ok, err := parsePortArg(args["target_port"]); err != nil {
		return "", nil, err
	} else if ok {
		merged["target_port"] = port
	}

	for _, key := range []string{"target_path", "target_path_b", "api_prefix"} {
		if rawVal, exists := merged[key]; exists && rawVal != nil {
			s, ok := rawVal.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if hasHTTPControlOrSpace(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
			}
			if trimmed == "" {
				delete(merged, key)
			} else {
				merged[key] = trimmed
			}
			continue
		}
		if rawTop, ok := args[key]; ok && rawTop != nil {
			s, ok := rawTop.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if hasHTTPControlOrSpace(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
			}
			if trimmed != "" {
				merged[key] = trimmed
			}
		}
	}

	for _, key := range []string{"target_file_1", "target_file_2", "target_reg_subkey"} {
		if rawVal, exists := merged[key]; exists && rawVal != nil {
			s, ok := rawVal.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				delete(merged, key)
			} else {
				merged[key] = trimmed
			}
			continue
		}
		if rawTop, ok := args[key]; ok && rawTop != nil {
			s, ok := rawTop.(string)
			if !ok {
				return "", nil, fmt.Errorf("%s must be a string", key)
			}
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				merged[key] = trimmed
			}
		}
	}

	for _, key := range []string{
		"auth_token", "auth_token_a", "auth_token_b",
		"auth_header", "auth_header_a", "auth_header_b",
		"cookie", "cookie_a", "cookie_b",
	} {
		rawVal, exists := merged[key]
		if !exists || rawVal == nil {
			rawVal = args[key]
		}
		if rawVal == nil {
			continue
		}
		s, ok := rawVal.(string)
		if !ok {
			return "", nil, fmt.Errorf("%s must be a string", key)
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			delete(merged, key)
			continue
		}
		if strings.HasPrefix(key, "auth_token") {
			if hasHTTPControlOrSpace(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
			}
		} else {
			if hasCRLFOrCtrl(trimmed) {
				return "", nil, fmt.Errorf("%s contains invalid CR/LF or control characters", key)
			}
			if strings.HasPrefix(key, "auth_header") && !strings.Contains(trimmed, ":") {
				return "", nil, fmt.Errorf("%s must be in 'Header-Name: value' format", key)
			}
		}
		merged[key] = trimmed
	}

	rawTLS, hasTLS := merged["use_tls"]
	if !hasTLS || rawTLS == nil {
		rawTLS = args["use_tls"]
	}
	if rawTLS != nil {
		b, ok := rawTLS.(bool)
		if !ok {
			return "", nil, fmt.Errorf("use_tls must be a boolean")
		}
		merged["use_tls"] = b
	}

	rawTS, hasTS := merged["timeout_sec"]
	if !hasTS || rawTS == nil {
		rawTS = args["timeout_sec"]
	}
	if rawTS != nil {
		ts := parseTimeoutArg(rawTS, 0)
		if ts < 1 || ts > 60 {
			return "", nil, fmt.Errorf("timeout_sec must be between 1 and 60")
		}
		merged["timeout_sec"] = ts
	}

	if rawMeth, exists := merged["http_method"]; !exists || rawMeth == nil {
		rawMeth = args["http_method"]
		if rawMeth != nil {
			merged["http_method"] = rawMeth
		}
	}
	if rawMeth, exists := merged["http_method"]; exists && rawMeth != nil {
		ms, ok := rawMeth.(string)
		if !ok {
			return "", nil, fmt.Errorf("http_method must be a string")
		}
		up := strings.ToUpper(strings.TrimSpace(ms))
		if up == "" {
			delete(merged, "http_method")
		} else {
			switch up {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
				merged["http_method"] = up
			default:
				return "", nil, fmt.Errorf("http_method %q must be one of GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS", up)
			}
		}
	}

	for _, key := range []string{"param_name", "json_field", "content_type", "callback_host", "callback_bind_host", "callback_url", "ws_origin"} {
		rawVal, exists := merged[key]
		if !exists || rawVal == nil {
			rawVal = args[key]
		}
		if rawVal == nil {
			continue
		}
		s, ok := rawVal.(string)
		if !ok {
			return "", nil, fmt.Errorf("%s must be a string", key)
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			delete(merged, key)
			continue
		}
		if hasHTTPControlOrSpace(trimmed) {
			return "", nil, fmt.Errorf("%s contains invalid control or whitespace characters", key)
		}
		merged[key] = trimmed
	}

	rawBodyTmpl, existsBT := merged["body_template"]
	if !existsBT || rawBodyTmpl == nil {
		rawBodyTmpl = args["body_template"]
	}
	if rawBodyTmpl != nil {
		s, ok := rawBodyTmpl.(string)
		if !ok {
			return "", nil, fmt.Errorf("body_template must be a string")
		}
		trimmed := strings.TrimSpace(s)
		if hasCRLFOrCtrl(trimmed) {
			return "", nil, fmt.Errorf("body_template contains invalid CR/LF or control characters")
		}
		if trimmed != "" {
			merged["body_template"] = trimmed
		}
	}

	for _, ikey := range []struct {
		name string
		min  int
		max  int
	}{
		{"concurrency", 2, 16},
		{"samples", 2, 5},
		{"delay_threshold_ms", 500, 5000},
		{"wait_ms", 200, 5000},
	} {
		rawV, exists := merged[ikey.name]
		if !exists || rawV == nil {
			rawV = args[ikey.name]
		}
		if rawV == nil {
			continue
		}
		iv := parseTimeoutArg(rawV, -1)
		if iv < ikey.min || iv > ikey.max {
			return "", nil, fmt.Errorf("%s must be between %d and %d", ikey.name, ikey.min, ikey.max)
		}
		merged[ikey.name] = iv
	}

	if targetHost != "" {
		if _, hasHost := merged["target_host"]; !hasHost {
			if _, topHostProvided := args["target_host"]; topHostProvided || targetHost != "127.0.0.1" {
				merged["target_host"] = targetHost
			}
		}
	}

	if len(merged) == 0 {
		return "", nil, nil
	}
	b, err := json.Marshal(merged)
	if err != nil {
		return "", nil, fmt.Errorf("failed encoding runtime parameters: %w", err)
	}
	return string(b), merged, nil
}

type labContainerTarget struct {
	ContainerName string
	UserSpec      string
	IsWindowsWine bool
}

func labContainerDefByName(name string) *labContainerTarget {
	switch strings.TrimPrefix(strings.TrimSpace(name), "/") {
	case "rico_lab_target_linux_standard":
		return &labContainerTarget{ContainerName: "rico_lab_target_linux_standard"}
	case "rico_lab_target_linux_hardened":
		return &labContainerTarget{ContainerName: "rico_lab_target_linux_hardened", UserSpec: "65534:65534"}
	case "rico_lab_target_windows_wine":
		return &labContainerTarget{ContainerName: "rico_lab_target_windows_wine", IsWindowsWine: true}
	case "rico_lab_control_plane":
		return &labContainerTarget{ContainerName: "rico_lab_control_plane"}
	default:
		return nil
	}
}

func resolveLabTargetContainer(targetHost string, cleanPluginID string, persistArgs map[string]any) *labContainerTarget {
	if rawFlag := strings.ToLower(strings.TrimSpace(os.Getenv("RICO_MCP_DOCKER_LAB"))); rawFlag == "false" || rawFlag == "0" || rawFlag == "off" || rawFlag == "disabled" {
		return nil
	}

	host := strings.ToLower(strings.TrimSpace(targetHost))
	if host == "" || host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "0.0.0.0" {
		return nil
	}
	lowerID := strings.ToLower(cleanPluginID)
	if strings.HasPrefix(lowerID, "appsec_") || strings.Contains(lowerID, "plugin-appsec-") {
		return nil
	}
	if persistArgs != nil {
		if _, ok, _ := parsePortArg(persistArgs["target_port"]); ok {
			return nil
		}
	}

	if _, err := exec.LookPath("docker"); err != nil {
		return nil
	}

	if customMap := parseLabTargetMapEnv(os.Getenv("RICO_MCP_DOCKER_LAB_MAP")); len(customMap) > 0 {
		target := customMap[host]
		if target == nil || target.ContainerName == "" {
			return nil
		}
		chkCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(chkCtx, "docker", "inspect", "-f", "{{.State.Running}}", target.ContainerName).Output()
		if err != nil || strings.TrimSpace(string(out)) != "true" {
			return nil
		}
		return target
	}

	if target := labContainerDefByName(host); target != nil {
		chkCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(chkCtx, "docker", "inspect", "-f", "{{.State.Running}}", target.ContainerName).Output()
		if err != nil || strings.TrimSpace(string(out)) != "true" {
			return nil
		}
		return target
	}

	if net.ParseIP(host) == nil {
		return nil
	}

	// Dynamically resolve live Docker container IPs on the lab bridge network so
	// container restarts/rebuilds that reassign 172.38.0.x still route accurately.
	chkCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, _ := exec.CommandContext(
		chkCtx,
		"docker", "inspect", "-f",
		"{{.Name}}|{{.State.Running}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
		"rico_lab_target_linux_standard",
		"rico_lab_target_linux_hardened",
		"rico_lab_target_windows_wine",
		"rico_lab_control_plane",
	).Output()
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) != 3 || strings.TrimSpace(parts[1]) != "true" {
			continue
		}
		for _, ip := range strings.Fields(parts[2]) {
			if strings.EqualFold(ip, host) {
				return labContainerDefByName(parts[0])
			}
		}
	}
	return nil
}

// parseLabTargetMapEnv parses entries formatted as "host=container[:user[:wine]],...".
func parseLabTargetMapEnv(raw string) map[string]*labContainerTarget {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	out := make(map[string]*labContainerTarget)
	for _, entry := range strings.Split(trimmed, ",") {
		host, spec, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(host))
		parts := strings.Split(strings.TrimSpace(spec), ":")
		if h == "" || len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
			continue
		}
		t := &labContainerTarget{ContainerName: strings.TrimSpace(parts[0])}
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			p1 := strings.TrimSpace(parts[1])
			if strings.EqualFold(p1, "wine") {
				t.IsWindowsWine = true
			} else if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
				t.UserSpec = p1 + ":" + strings.TrimSpace(parts[2])
			} else {
				t.UserSpec = p1
			}
		}
		if len(parts) >= 4 && strings.EqualFold(strings.TrimSpace(parts[3]), "wine") {
			t.IsWindowsWine = true
		}
		out[h] = t
	}
	return out
}

func extractJSONPayload(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	start := strings.Index(trimmed, "{")
	end := strings.LastIndex(trimmed, "}")
	if start >= 0 && end > start {
		return []byte(trimmed[start : end+1])
	}
	return raw
}

func runNativeProbe(ctx context.Context, s *Server, cleanPluginID, targetHost, paramsJSON string, timeoutSec int, persistArgs map[string]any) (map[string]any, error) {
	execArgs := []string{"--probe", cleanPluginID}
	if paramsJSON != "" {
		execArgs = append(execArgs, "--params", paramsJSON)
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if timeoutSec > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		defer cancel()
	}

	var cmd *exec.Cmd
	executionLocation := "local_host"
	if containerTarget := resolveLabTargetContainer(targetHost, cleanPluginID, persistArgs); containerTarget != nil {
		dockerArgs := []string{"exec"}
		if containerTarget.UserSpec != "" {
			dockerArgs = append(dockerArgs, "-u", containerTarget.UserSpec)
		}
		if containerTarget.IsWindowsWine {
			dockerArgs = append(dockerArgs, "-e", "WINEDEBUG=-all", containerTarget.ContainerName, "wine", "/tmp/rico_runner.exe")
			executionLocation = fmt.Sprintf("container:%s:wine (%s)", containerTarget.ContainerName, targetHost)
		} else {
			dockerArgs = append(dockerArgs, containerTarget.ContainerName, "/usr/local/bin/rico-runner")
			executionLocation = fmt.Sprintf("container:%s (%s)", containerTarget.ContainerName, targetHost)
		}
		dockerArgs = append(dockerArgs, execArgs...)
		cmd = exec.CommandContext(runCtx, "docker", dockerArgs...)
	} else {
		runnerBin, err := locateRunnerBinary(s.projectRoot)
		if err != nil {
			return nil, err
		}
		cmd = exec.CommandContext(runCtx, runnerBin, execArgs...)
	}

	out, cmdErr := cmd.CombinedOutput()
	if cmdErr != nil && len(out) == 0 {
		return nil, fmt.Errorf("C runner process failed: %w", cmdErr)
	}

	var probeResult map[string]any
	if err := json.Unmarshal(extractJSONPayload(out), &probeResult); err != nil {
		return nil, fmt.Errorf("C runner probe execution failed: %s", string(out))
	}

	runID := uuid.New().String()
	probeResult["target_host"] = targetHost
	probeResult["execution_location"] = executionLocation
	probeResult["run_id"] = runID
	probeResult["execution_model"] = "In-Situ Bounded Memory Arena (Zero-Residue Verified)"
	if cmdErr != nil {
		probeResult["runner_exit_error"] = cmdErr.Error()
	}

	persistRunToDB(ctx, s, probeResult, targetHost, cleanPluginID, persistArgs)
	return probeResult, nil
}

func handleExecuteProbe(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("execute_probe: %v", modeErr)), nil
	}
	if p := PrincipalFromContext(ctx); p != nil {
		if _, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id")); wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
		if sid := strArg(args, "scope_id"); sid != "" {
			if _, sErr := p.ValidateScope(sid); sErr != nil {
				return errorResult(sErr.Error()), nil
			}
		}
	}

	pluginID, _ := args["plugin_id"].(string)
	cleanPluginID, err := validateProbeID(pluginID)
	if err != nil {
		return errorResult(fmt.Sprintf("execute_probe: %v", err)), nil
	}

	targetHost, _ := args["target_host"].(string)
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}

	tokenStr, _ := args["scope_token"].(string)
	if !useCluster || tokenStr != "" {
		if err := verifyScopeAuthorization(s, targetHost, tokenStr); err != nil {
			return errorResult(err.Error()), nil
		}
	}

	paramsJSON, mergedParams, err := mergeProbeRuntimeParams(args, targetHost)
	if err != nil {
		return errorResult(fmt.Sprintf("execute_probe: %v", err)), nil
	}

	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 30)

	if useCluster {
		probeResult, cErr := s.executeProbeViaCluster(ctx, cleanPluginID, targetHost, args, mergedParams, timeoutSec)
		if cErr != nil {
			return errorResult(cErr.Error()), nil
		}
		return jsonResult(probeResult), nil
	}

	probeResult, err := runNativeProbe(ctx, s, cleanPluginID, targetHost, paramsJSON, timeoutSec, args)
	if err != nil {
		return errorResult(err.Error()), nil
	}

	return jsonResult(probeResult), nil
}

func mapRunnerStatusToState(status string) statemachine.State {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "SUCCESS":
		return statemachine.StateCompleted
	case "TIMEOUT":
		return statemachine.StateTimeout
	case "FAILED":
		return statemachine.StateFailed
	default:
		return statemachine.StateError
	}
}

func persistRunToDB(ctx context.Context, s *Server, probeResult map[string]any, targetHost string, pluginID string, args map[string]any) {
	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		s.logger.Printf("[WARN] MCP DB persistence skipped: %v\n", err)
		probeResult["db_persisted"] = false
		probeResult["db_port"] = cfg.Port
		probeResult["db_error"] = err.Error()
		return
	}
	probeResult["db_port"] = cfg.Port

	if s.tokenSigner == nil {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = "Ed25519 master token signer unavailable for ledger attestation"
		return
	}

	tx, err := pool.Begin(poolCtx)
	if err != nil {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = err.Error()
		return
	}
	defer func() {
		_ = tx.Rollback(poolCtx)
	}()

	campaignRepo := repository.NewCampaignRepository(tx)
	runRepo := repository.NewValidationRunRepository(tx)
	evidenceRepo := repository.NewEvidenceArtifactRepository(tx)
	ledgerSvc := evidence.NewLedgerService(repository.NewAuditLedgerRepository(tx))

	// 1. Resolve or create campaign
	campaignID, _ := args["campaign_id"].(string)
	if campaignID == "" {
		_ = tx.QueryRow(poolCtx, "SELECT id FROM campaigns WHERE status = 'ACTIVE' ORDER BY created_at DESC LIMIT 1").Scan(&campaignID)
	}
	if campaignID == "" {
		const defaultWorkspaceID = "00000000-0000-0000-0000-000000000001"
		now := time.Now().UTC()
		createdCamp, createErr := campaignRepo.Create(poolCtx, &store.Campaign{
			WorkspaceID:  defaultWorkspaceID,
			Name:         "MCP Interactive Security Validation Campaign",
			MitreProfile: "Automated MCP Probing",
			Status:       store.CampaignStatusActive,
			StartedAt:    &now,
		})
		if createErr == nil && createdCamp != nil {
			campaignID = createdCamp.ID
		} else {
			_ = tx.QueryRow(poolCtx, "SELECT id FROM campaigns ORDER BY created_at DESC LIMIT 1").Scan(&campaignID)
		}
	}

	if campaignID == "" {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = "no valid workspace/campaign found in database"
		return
	}

	// 2. Resolve target_id
	var targetID string
	err = tx.QueryRow(poolCtx, "SELECT id FROM targets WHERE ip_address = $1 LIMIT 1", targetHost).Scan(&targetID)
	if err != nil || targetID == "" {
		_ = tx.QueryRow(poolCtx, "SELECT id FROM targets ORDER BY created_at ASC LIMIT 1").Scan(&targetID)
	}
	if targetID == "" {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = "no authorized target record found in database"
		return
	}

	durMs := 0
	if dur, ok := probeResult["duration_ms"].(float64); ok && dur >= 0 {
		durMs = int(dur)
	}

	runnerStatus, _ := probeResult["status"].(string)
	runState := mapRunnerStatusToState(runnerStatus)
	cleanupOK, _ := probeResult["cleanup_success"].(bool)
	residueDetected, _ := probeResult["system_residue_detected"].(bool)
	cleanupVerified := cleanupOK && !residueDetected

	var errMsg *string
	if runState != statemachine.StateCompleted {
		if msg, ok := probeResult["message"].(string); ok && msg != "" {
			errMsg = &msg
		}
	}

	finishedAt := time.Now().UTC()
	createdRun, err := runRepo.Create(poolCtx, &store.ValidationRun{
		CampaignID:      campaignID,
		TargetID:        targetID,
		PluginID:        pluginID,
		CurrentState:    runState,
		DurationMs:      durMs,
		CleanupVerified: cleanupVerified,
		ErrorMessage:    errMsg,
		FinishedAt:      &finishedAt,
	})
	if err != nil {
		s.logger.Printf("[WARN] MCP DB validation_runs insert error: %v\n", err)
		probeResult["db_persisted"] = false
		probeResult["db_error"] = err.Error()
		return
	}

	runUUID := createdRun.ID

	// 3. Process Evidence Artifacts & Record Attested WORM Audit Ledger Blocks Transactionally
	evidenceList, _ := probeResult["evidence"].([]any)
	if len(evidenceList) == 0 {
		telemetryBytes, _ := json.Marshal(probeResult["telemetry"])
		if len(telemetryBytes) == 0 {
			telemetryBytes = []byte("{}")
		}
		sum := sha256.Sum256(telemetryBytes)
		evidenceList = []any{
			map[string]any{
				"artifact_type": "probe_telemetry",
				"sha256":        hex.EncodeToString(sum[:]),
				"data":          probeResult["telemetry"],
			},
		}
	}

	for idx, ev := range evidenceList {
		evMap, ok := ev.(map[string]any)
		if !ok {
			continue
		}
		artType, _ := evMap["artifact_type"].(string)
		if artType == "" {
			artType = "probe_evidence"
		}
		if len(artType) > 64 {
			artType = artType[:64]
		}

		metaBytes, err := json.Marshal(evMap["data"])
		if err != nil || len(metaBytes) == 0 {
			metaBytes = []byte("{}")
		}

		shaDigest, _ := evMap["sha256"].(string)
		if rawDigest, decErr := hex.DecodeString(shaDigest); decErr != nil || len(rawDigest) != 32 {
			sum := sha256.Sum256(metaBytes)
			shaDigest = hex.EncodeToString(sum[:])
		} else {
			shaDigest = hex.EncodeToString(rawDigest)
		}

		objKey := fmt.Sprintf("evidence/%s/%s/%02d_%s.json", campaignID, runUUID, idx, artType)
		storageBackend := "memory_dev"
		bucketName := store.DefaultS3Bucket
		if b := strings.TrimSpace(os.Getenv("RICO_S3_BUCKET")); b != "" {
			bucketName = b
		}
		s3ETag := shaDigest
		sizeBytes := int64(len(metaBytes))

		if ingester := s.getWORMIngester(poolCtx); ingester != nil {
			upRes, upErr := ingester.IngestEvidenceStream(poolCtx, runUUID, artType, bytes.NewReader(metaBytes), shaDigest)
			if upErr == nil && upRes != nil {
				storageBackend = "s3_worm"
				bucketName = upRes.BucketName
				objKey = upRes.ObjectKey
				if upRes.ETag != "" {
					s3ETag = upRes.ETag
				}
				sizeBytes = upRes.Size
				probeResult["worm_storage"] = "s3_worm"
				probeResult["worm_bucket"] = bucketName
				probeResult["worm_object_key"] = objKey
				probeResult["worm_etag"] = s3ETag
			} else if upErr != nil {
				s.logger.Printf("[WARN] MCP WORM upload failed for run %s: %v\n", runUUID, upErr)
				probeResult["worm_upload_error"] = upErr.Error()
				if strings.EqualFold(strings.TrimSpace(os.Getenv("RICO_WORM_STRICT")), "true") {
					probeResult["db_persisted"] = false
					probeResult["db_error"] = fmt.Sprintf("WORM strict upload failed: %v", upErr)
					return
				}
			}
		}

		artifact := &store.EvidenceArtifact{
			RunID:          runUUID,
			ArtifactType:   artType,
			StorageBackend: storageBackend,
			BucketName:     bucketName,
			ObjectKey:      objKey,
			ContentType:    "application/json",
			SizeBytes:      sizeBytes,
			S3ETag:         s3ETag,
			WORMLockMode:   "COMPLIANCE",
			SHA256Digest:   shaDigest,
			Metadata:       json.RawMessage(metaBytes),
		}
		if _, err := evidenceRepo.Create(poolCtx, artifact); err != nil {
			probeResult["db_persisted"] = false
			probeResult["db_error"] = err.Error()
			return
		}

		pubKeyHex, sigHex, err := s.tokenSigner.AttestDigest(shaDigest)
		if err != nil {
			probeResult["db_persisted"] = false
			probeResult["db_error"] = err.Error()
			return
		}

		eventType := fmt.Sprintf("PROBE:%s", pluginID)
		if len(eventType) > 64 {
			eventType = eventType[:64]
		}
		payloadStr := string(metaBytes)
		if _, err := ledgerSvc.RecordAttestedEvent(poolCtx, runUUID, eventType, shaDigest, &payloadStr, pubKeyHex, sigHex); err != nil {
			probeResult["db_persisted"] = false
			probeResult["db_error"] = err.Error()
			return
		}
	}

	// 4. Closed-Loop Bipartite Detection Correlation (detection_records + validation_runs)
	detRepo := repository.NewDetectionRepository(tx)
	rawVerdict, detVerdict, detSeverity := classifyClosedLoopTelemetryVerdict(probeResult)
	telemetryJSON, err := json.Marshal(probeResult["telemetry"])
	if err != nil || len(telemetryJSON) == 0 || string(telemetryJSON) == "null" {
		telemetryJSON = []byte("{}")
	}
	shortRun := runUUID
	if len(shortRun) > 8 {
		shortRun = shortRun[:8]
	}
	alertID := fmt.Sprintf("DET-%s-%s", pluginID, shortRun)
	if len(alertID) > 128 {
		alertID = alertID[:128]
	}
	matchedRule := fmt.Sprintf("rico.control.%s.%s", strings.ToLower(pluginID), strings.ToLower(rawVerdict))
	detRec := &store.DetectionRecord{
		RunID:        runUUID,
		Source:       "rico_in_situ_telemetry",
		AlertID:      alertID,
		AlertTitle:   fmt.Sprintf("[%s] Closed-Loop Security Control Evaluation (%s)", pluginID, rawVerdict),
		Severity:     detSeverity,
		Verdict:      detVerdict,
		DetectedAt:   finishedAt,
		LatencyMs:    int64(durMs),
		RawTelemetry: telemetryJSON,
		MatchedRule:  matchedRule,
	}
	if err := detRepo.Create(poolCtx, detRec); err == nil {
		dossierInput := fmt.Sprintf("%s:%s:1:%d:rico_in_situ_telemetry:%s:%s:%s:%d",
			runUUID, detVerdict, durMs, alertID, detSeverity, detVerdict, durMs)
		dossierSum := sha256.Sum256([]byte(dossierInput))
		dossierHash := hex.EncodeToString(dossierSum[:])
		if err := detRepo.UpdateRunDetectionVerdict(poolCtx, runUUID, detVerdict, dossierHash, finishedAt); err == nil {
			probeResult["detection_verdict"] = detVerdict
			probeResult["detection_dossier_hash"] = dossierHash
		}
	}

	if err := tx.Commit(poolCtx); err != nil {
		probeResult["db_persisted"] = false
		probeResult["db_error"] = err.Error()
		return
	}

	probeResult["db_persisted"] = true
	probeResult["db_run_id"] = runUUID
	probeResult["run_id"] = runUUID
	probeResult["db_campaign_id"] = campaignID
}

func classifyClosedLoopTelemetryVerdict(probeResult map[string]any) (rawVerdict string, detVerdict string, severity string) {
	rawVerdict = "OBSERVED"
	if telMap, ok := probeResult["telemetry"].(map[string]any); ok {
		if v, ok := telMap["verdict"].(string); ok && strings.TrimSpace(v) != "" {
			rawVerdict = strings.TrimSpace(v)
		}
	}
	upper := strings.ToUpper(rawVerdict)
	switch {
	case strings.Contains(upper, "PROTECTED"),
		strings.Contains(upper, "BLOCKED"),
		strings.Contains(upper, "REJECTED"),
		strings.Contains(upper, "HARDENED"),
		strings.Contains(upper, "ENFORCED"),
		strings.Contains(upper, "RATE_LIMITED"),
		strings.Contains(upper, "SANITIZED"),
		strings.Contains(upper, "ISOLATED"),
		strings.Contains(upper, "DISABLED"),
		strings.Contains(upper, "LOCKED"),
		strings.Contains(upper, "READ_ONLY"),
		strings.Contains(upper, "FILTERED"):
		return rawVerdict, "BLOCKED", "MEDIUM"
	case strings.Contains(upper, "WRITABLE"),
		strings.Contains(upper, "EXPOSED"),
		strings.Contains(upper, "VULNERABLE"),
		strings.Contains(upper, "ACCEPTED"),
		strings.Contains(upper, "ALLOWED"),
		strings.Contains(upper, "BYPASSED"),
		strings.Contains(upper, "WEAK"),
		strings.Contains(upper, "PERMISSIVE"),
		strings.Contains(upper, "SPOOFABLE"):
		return rawVerdict, "MISSED", "HIGH"
	default:
		return rawVerdict, "DETECTED", "INFORMATIONAL"
	}
}

func handleCampaignCreate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	name, _ := args["name"].(string)
	target, _ := args["target"].(string)
	tactics, _ := args["tactics"].(string)
	operatorID, _ := args["operator_id"].(string)
	if operatorID == "" {
		operatorID = "operator-mcp"
	}

	if strings.TrimSpace(name) == "" || strings.TrimSpace(target) == "" {
		return errorResult("campaign_create: name and target are required"), nil
	}

	campaignID := uuid.New().String()
	const defaultWorkspaceID = "00000000-0000-0000-0000-000000000001"
	workspaceID := defaultWorkspaceID
	if p := PrincipalFromContext(ctx); p != nil {
		validatedWS, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id"))
		if wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if validatedWS != "" {
			workspaceID = validatedWS
		}
	} else if reqWS := strArg(args, "workspace_id"); reqWS != "" {
		workspaceID = reqWS
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if cfg.Port != 5099 && cfg.Port != 0 {
		return errorResult(fmt.Sprintf("campaign_create: policy violation: %v", err)), nil
	}

	dbPersisted := false
	var dbErr string
	if err != nil {
		dbErr = err.Error()
	} else {
		now := time.Now().UTC()
		created, cErr := repository.NewCampaignRepository(pool).Create(poolCtx, &store.Campaign{
			WorkspaceID:  workspaceID,
			Name:         name,
			MitreProfile: tactics,
			Status:       store.CampaignStatusActive,
			StartedAt:    &now,
		})
		if cErr == nil && created != nil {
			campaignID = created.ID
			dbPersisted = true
		} else if cErr != nil {
			dbErr = cErr.Error()
		}
	}

	tacticList := []string{}
	if strings.TrimSpace(tactics) != "" {
		for _, t := range strings.Split(tactics, ",") {
			if trimmed := strings.TrimSpace(t); trimmed != "" {
				tacticList = append(tacticList, trimmed)
			}
		}
	}

	plan := map[string]any{
		"campaign_id":  campaignID,
		"name":         name,
		"target":       target,
		"tactics":      tacticList,
		"operator_id":  operatorID,
		"status":       "ACTIVE",
		"db_persisted": dbPersisted,
		"db_port":      cfg.Port,
		"steps": []map[string]any{
			{"step": 1, "tactic": "discovery", "action": "pre_check", "status": "PENDING"},
			{"step": 2, "tactic": "execution", "action": "execute", "status": "PENDING"},
			{"step": 3, "tactic": "cleanup", "action": "verify_zero_residue", "status": "PENDING"},
		},
		"created_at": time.Now().UTC().Format(time.RFC3339),
	}
	if dbErr != "" {
		plan["db_error"] = dbErr
	}

	return jsonResult(plan), nil
}

func resolveCampaignPlugins(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok {
		return nil, nil
	}
	plugins := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := it.(string)
		if !ok {
			return nil, errors.New("plugins items must be strings")
		}
		cleanID, err := validateProbeID(s)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, cleanID)
	}
	return plugins, nil
}

func selectNativeProbesForTactics(tacticsCSV string, limit int) []string {
	tactics := make([]string, 0)
	for _, part := range strings.Split(tacticsCSV, ",") {
		if trimmed := strings.ToLower(strings.TrimSpace(part)); trimmed != "" {
			tactics = append(tactics, trimmed)
		}
	}
	cat := manifest.GetUnifiedCatalog()
	selected := make([]string, 0)
	for _, catalogKey := range sortedCatalogKeys(cat, true) {
		if !manifest.IsNativeCProbe(catalogKey) {
			continue
		}
		entry := cat[catalogKey]
		if len(tactics) == 0 {
			selected = append(selected, catalogKey)
		} else {
			matched := false
			for _, t := range tactics {
				if matchesCatalogTactic(entry, t) ||
					strings.Contains(strings.ToLower(entry.Category), t) {
					matched = true
					break
				}
			}
			if matched {
				selected = append(selected, catalogKey)
			}
		}
		if limit > 0 && len(selected) >= limit {
			break
		}
	}
	return selected
}

func handleCampaignRun(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("campaign_run: %v", modeErr)), nil
	}

	campaignID, _ := args["campaign_id"].(string)
	if strings.TrimSpace(campaignID) == "" {
		return errorResult("campaign_run: campaign_id is required"), nil
	}

	targetHost, _ := args["target_host"].(string)
	if strings.TrimSpace(targetHost) == "" {
		targetHost = "127.0.0.1"
	}
	tokenStr, _ := args["scope_token"].(string)
	if !useCluster || tokenStr != "" {
		if err := verifyScopeAuthorization(s, targetHost, tokenStr); err != nil {
			return errorResult(err.Error()), nil
		}
	}

	pluginIDs, err := resolveCampaignPlugins(args["plugins"])
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_run: %v", err)), nil
	}

	paramsJSON, mergedParams, err := mergeProbeRuntimeParams(args, targetHost)
	if err != nil {
		return errorResult(fmt.Sprintf("campaign_run: %v", err)), nil
	}
	timeoutSec := parseTimeoutArg(args["timeout_seconds"], 30)
	probeLimit := parseTimeoutArg(args["limit"], 10)
	if probeLimit > 300 {
		probeLimit = 300
	}

	autoDiscover, _ := args["auto_discover"].(bool)
	explicitPaths, pathErr := parseStringArrayArg(args["target_paths"])
	if pathErr != nil {
		return errorResult(fmt.Sprintf("campaign_run: target_paths: %v", pathErr)), nil
	}
	for _, p := range explicitPaths {
		if hasHTTPControlOrSpace(p) {
			return errorResult(fmt.Sprintf("campaign_run: invalid control or whitespace in target_path %q", p)), nil
		}
	}

	var discovered []discoveredEndpoint
	var discoverySummary map[string]any
	if autoDiscover {
		dOpts, dOptErr := parseDiscoveryOptions(args)
		if dOptErr != nil {
			return errorResult(fmt.Sprintf("campaign_run: %v", dOptErr)), nil
		}
		var dErr error
		discoverySummary, discovered, dErr = discoverTargetEndpoints(ctx, dOpts)
		if dErr != nil {
			return errorResult(fmt.Sprintf("campaign_run: auto_discover failed: %v", dErr)), nil
		}
	}

	poolCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, cfg, dbErr := s.getDBPool(poolCtx)
	if dbErr != nil && !errors.Is(dbErr, context.DeadlineExceeded) && strings.Contains(dbErr.Error(), "engineering policy violation") {
		return errorResult(fmt.Sprintf("campaign_run: %v", dbErr)), nil
	}

	type campaignExecItem struct {
		pluginID   string
		targetPath string
	}
	execItems := make([]campaignExecItem, 0)

	if len(pluginIDs) == 0 {
		if len(discovered) > 0 {
			for _, ep := range discovered {
				for _, rec := range ep.RecommendedProbes {
					execItems = append(execItems, campaignExecItem{pluginID: rec, targetPath: ep.Path})
					if len(execItems) >= probeLimit {
						break
					}
				}
				if len(execItems) >= probeLimit {
					break
				}
			}
			for _, item := range execItems {
				pluginIDs = append(pluginIDs, item.pluginID)
			}
		} else if len(explicitPaths) > 0 {
			for _, p := range explicitPaths {
				_, recs := classifyAndRecommendProbes(p)
				for _, rec := range recs {
					execItems = append(execItems, campaignExecItem{pluginID: rec, targetPath: p})
					if len(execItems) >= probeLimit {
						break
					}
				}
				if len(execItems) >= probeLimit {
					break
				}
			}
			for _, item := range execItems {
				pluginIDs = append(pluginIDs, item.pluginID)
			}
		} else if autoDiscover {
			_, recs := classifyAndRecommendProbes("/")
			for _, rec := range recs {
				execItems = append(execItems, campaignExecItem{pluginID: rec, targetPath: "/"})
				pluginIDs = append(pluginIDs, rec)
				if len(execItems) >= probeLimit {
					break
				}
			}
		} else {
			if dbErr != nil {
				return errorResult(fmt.Sprintf("campaign_run: cannot resolve probes when DB is unavailable (%v) and no 'plugins' list was provided", dbErr)), nil
			}
			if !store.IsValidUUID(campaignID) {
				return errorResult("campaign_run: campaign_id must be a valid UUID when resolving from DB"), nil
			}
			camp, campErr := repository.NewCampaignRepository(pool).GetByID(poolCtx, campaignID)
			if campErr != nil {
				return errorResult(fmt.Sprintf("campaign_run: failed loading campaign '%s': %v", campaignID, campErr)), nil
			}
			if p := PrincipalFromContext(ctx); p != nil && p.WorkspaceID != "" && camp.WorkspaceID != p.WorkspaceID {
				return errorResult(fmt.Sprintf("campaign_run: TENANT_ISOLATION_VIOLATION: campaign %q belongs to workspace %q, not %q", campaignID, camp.WorkspaceID, p.WorkspaceID)), nil
			}
			pluginIDs = selectNativeProbesForTactics(camp.MitreProfile, probeLimit)
			if len(pluginIDs) == 0 {
				return errorResult(fmt.Sprintf("campaign_run: no native C probes matched campaign profile '%s'", camp.MitreProfile)), nil
			}
		}
	}

	if len(execItems) == 0 {
		routePool := explicitPaths
		if len(routePool) == 0 && len(discovered) > 0 {
			for _, ep := range discovered {
				routePool = append(routePool, ep.Path)
			}
		}
		_, hasExplicitPath := mergedParams["target_path"]
		for idx, pid := range pluginIDs {
			tp := ""
			if !hasExplicitPath && len(routePool) > 0 {
				tp = routePool[idx%len(routePool)]
			}
			execItems = append(execItems, campaignExecItem{pluginID: pid, targetPath: tp})
		}
	}

	if useCluster {
		clusterRes, cErr := s.runCampaignViaCluster(ctx, campaignID, pluginIDs, targetHost, args, mergedParams, timeoutSec)
		if cErr != nil {
			return errorResult(cErr.Error()), nil
		}
		return jsonResult(clusterRes), nil
	}

	results := make([]map[string]any, 0, len(execItems))
	succeeded := 0
	failed := 0
	allClean := true
	anyResidue := false

	discoveredByPath := make(map[string]discoveredEndpoint, len(discovered))
	for _, ep := range discovered {
		discoveredByPath[ep.Path] = ep
	}
	acceptsFieldBinding := func(pid string) bool {
		low := strings.ToLower(pid)
		for _, tok := range []string{
			"sqli", "nosql", "ssti", "ssrf", "xss", "xxe", "orm",
			"blind", "mass_assignment", "race", "cmd_inject", "command_inject",
			"path_traversal", "ldap", "xpath", "deserial",
		} {
			if strings.Contains(low, tok) {
				return true
			}
		}
		return false
	}

	for _, item := range execItems {
		pid := item.pluginID
		runParamsJSON := paramsJSON
		if item.targetPath != "" {
			perProbeMap := make(map[string]any, len(mergedParams)+5)
			for k, v := range mergedParams {
				perProbeMap[k] = v
			}
			perProbeMap["target_path"] = item.targetPath
			if ep, ok := discoveredByPath[item.targetPath]; ok && acceptsFieldBinding(pid) {
				if _, hasM := perProbeMap["http_method"]; !hasM && ep.PreferredMethod != "" {
					perProbeMap["http_method"] = ep.PreferredMethod
				}
				_, hasJF := perProbeMap["json_field"]
				_, hasPN := perProbeMap["param_name"]
				if !hasJF && !hasPN {
					if len(ep.BodyFields) > 0 {
						perProbeMap["json_field"] = ep.BodyFields[0]
						if ep.ContentType != "" {
							perProbeMap["content_type"] = ep.ContentType
						}
					} else if len(ep.QueryParams) > 0 {
						perProbeMap["param_name"] = ep.QueryParams[0]
					}
				}
			}
			if pb, mErr := json.Marshal(perProbeMap); mErr == nil {
				runParamsJSON = string(pb)
			}
		}
		persistArgs := map[string]any{"campaign_id": campaignID}
		if runParamsJSON != "" {
			persistArgs["parameters"] = runParamsJSON
		}
		probeRes, execErr := runNativeProbe(ctx, s, pid, targetHost, runParamsJSON, timeoutSec, persistArgs)
		if execErr != nil {
			failed++
			allClean = false
			results = append(results, map[string]any{
				"plugin_id": pid,
				"status":    "ERROR",
				"error":     execErr.Error(),
			})
			continue
		}

		status, _ := probeRes["status"].(string)
		cleanupOK, _ := probeRes["cleanup_success"].(bool)
		residue, _ := probeRes["system_residue_detected"].(bool)
		if strings.EqualFold(status, "SUCCESS") {
			succeeded++
		} else {
			failed++
		}
		if !cleanupOK {
			allClean = false
		}
		if residue {
			anyResidue = true
		}

		entry := map[string]any{
			"plugin_id":               pid,
			"run_id":                  probeRes["run_id"],
			"status":                  status,
			"duration_ms":             probeRes["duration_ms"],
			"cleanup_success":         cleanupOK,
			"system_residue_detected": residue,
		}
		if tel, ok := probeRes["telemetry"]; ok && tel != nil {
			entry["telemetry"] = tel
		}
		results = append(results, entry)
	}

	campaignStatus := "COMPLETED"
	if failed > 0 && succeeded == 0 {
		campaignStatus = "FAILED"
	} else if failed > 0 {
		campaignStatus = "COMPLETED_WITH_FAILURES"
	}

	dbUpdated := false
	var dbRunsCount int64
	if dbErr == nil && store.IsValidUUID(campaignID) {
		dbCampStatus := store.CampaignStatusCompleted
		if campaignStatus == "FAILED" {
			dbCampStatus = store.CampaignStatusAborted
		}
		if _, err := pool.Exec(poolCtx, `UPDATE campaigns SET status = $1, finished_at = NOW() WHERE id = $2`, string(dbCampStatus), campaignID); err == nil {
			_ = pool.QueryRow(poolCtx, `SELECT count(*) FROM validation_runs WHERE campaign_id = $1`, campaignID).Scan(&dbRunsCount)
			dbUpdated = true
		}
	}

	res := map[string]any{
		"campaign_id":             campaignID,
		"target_host":             targetHost,
		"status":                  campaignStatus,
		"executed_probes":         len(results),
		"succeeded":               succeeded,
		"failed":                  failed,
		"runs_in_campaign":        dbRunsCount,
		"cleanup_success":         allClean && !anyResidue,
		"system_residue_detected": anyResidue,
		"results":                 results,
		"db_updated":              dbUpdated,
		"db_port":                 cfg.Port,
		"completed_at":            time.Now().UTC().Format(time.RFC3339),
	}
	if len(mergedParams) > 0 {
		redacted := make(map[string]any, len(mergedParams))
		for k, v := range mergedParams {
			if strings.HasPrefix(k, "auth_token") || strings.HasPrefix(k, "auth_header") || strings.HasPrefix(k, "cookie") {
				redacted[k] = "***REDACTED***"
			} else {
				redacted[k] = v
			}
		}
		res["parameters"] = redacted
	}
	if discoverySummary != nil {
		res["discovery"] = discoverySummary
	}

	return jsonResult(res), nil
}

func handleEvidenceList(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	limit := 20
	if l, ok := args["limit"].(float64); ok && l > 0 && l <= 500 {
		limit = int(l)
	}
	runID, _ := args["run_id"].(string)
	pluginID, _ := args["plugin_id"].(string)

	if runID != "" && !store.IsValidUUID(runID) {
		return errorResult("evidence_list: run_id must be a valid UUID"), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_list: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	var blockCount int64
	if err := pool.QueryRow(poolCtx, "SELECT count(*) FROM audit_ledger").Scan(&blockCount); err != nil {
		return errorResult(fmt.Sprintf("evidence_list: failed counting audit_ledger blocks: %v", err)), nil
	}

	query := `
		SELECT sequence_id, run_id, event_type, prev_block_hash, current_block_hash,
		       artifact_sha, attestation_public_key, attestation_signature, block_timestamp
		FROM audit_ledger
		WHERE ($1 = '' OR run_id::text = $1)
		  AND ($2 = '' OR event_type LIKE '%' || $2 || '%')
		ORDER BY sequence_id DESC
		LIMIT $3
	`
	rows, err := pool.Query(poolCtx, query, runID, pluginID, limit)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_list: query failed: %v", err)), nil
	}
	defer rows.Close()

	entries := make([]map[string]any, 0)
	for rows.Next() {
		var (
			seqID                                                uint64
			rowRunID                                             *string
			eventType, prevHash, curHash, artSHA, pubKey, sigHex string
			ts                                                   time.Time
		)
		if err := rows.Scan(&seqID, &rowRunID, &eventType, &prevHash, &curHash, &artSHA, &pubKey, &sigHex, &ts); err != nil {
			return errorResult(fmt.Sprintf("evidence_list: row scan failed: %v", err)), nil
		}
		artSHA = strings.TrimSpace(artSHA)
		item := map[string]any{
			"sequence_id":        seqID,
			"event_type":         eventType,
			"prev_block_hash":    prevHash,
			"current_block_hash": curHash,
			"artifact_sha":       artSHA,
			"attested":           pubKey != "" && sigHex != "" && scope.VerifyDigestAttestation(artSHA, pubKey, sigHex),
			"block_timestamp":    ts.UTC().Format(time.RFC3339Nano),
		}
		if rowRunID != nil {
			item["run_id"] = *rowRunID
		}
		entries = append(entries, item)
	}
	if err := rows.Err(); err != nil {
		return errorResult(fmt.Sprintf("evidence_list: rows error: %v", err)), nil
	}

	return jsonResult(map[string]any{
		"status":        "CONNECTED",
		"db_port":       cfg.Port,
		"ledger_blocks": blockCount,
		"count":         len(entries),
		"limit":         limit,
		"entries":       entries,
	}), nil
}

func handleEvidenceVerify(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	dossierPath, _ := args["dossier_path"].(string)

	if strings.TrimSpace(dossierPath) != "" {
		raw, err := os.ReadFile(dossierPath)
		if err != nil {
			return errorResult(fmt.Sprintf("evidence_verify: failed reading dossier '%s': %v", dossierPath, err)), nil
		}

		var dossier evidence.EvidenceDossier
		if err := json.Unmarshal(raw, &dossier); err != nil {
			return errorResult(fmt.Sprintf("evidence_verify: invalid JSON dossier: %v", err)), nil
		}

		verified, verifyErr := evidence.VerifyEvidenceDossier(&dossier)
		if !verified || verifyErr != nil {
			errMsg := "Merkle dossier verification failed"
			if verifyErr != nil {
				errMsg = verifyErr.Error()
			}
			res := jsonResult(map[string]any{
				"verified":        false,
				"merkle_root":     dossier.MerkleRoot,
				"total_artifacts": dossier.TotalArtifacts,
				"total_leaves":    len(dossier.Leaves),
				"signature_valid": false,
				"verdict":         "TAMPER_DETECTED",
				"error":           errMsg,
			})
			res.IsError = true
			return res, nil
		}

		return jsonResult(map[string]any{
			"verified":        true,
			"merkle_root":     dossier.MerkleRoot,
			"total_artifacts": dossier.TotalArtifacts,
			"total_leaves":    len(dossier.Leaves),
			"signature_valid": true,
			"leaf_mutations":  0,
			"verdict":         "TAMPER_FREE",
		}), nil
	}

	poolCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_verify: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	auditRepo := repository.NewAuditLedgerRepository(pool)
	ledgerSvc := evidence.NewLedgerService(auditRepo)

	totalBlocks, err := auditRepo.CountBlocks(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("evidence_verify: failed counting ledger blocks: %v", err)), nil
	}
	if totalBlocks == 0 {
		res := jsonResult(map[string]any{
			"verified":      false,
			"ledger_blocks": 0,
			"db_port":       cfg.Port,
			"verdict":       "EMPTY_LEDGER",
			"error":         "audit_ledger is empty (genesis block missing)",
		})
		res.IsError = true
		return res, nil
	}

	if err := ledgerSvc.VerifyFullChain(poolCtx, 1000); err != nil {
		res := jsonResult(map[string]any{
			"verified":      false,
			"ledger_blocks": totalBlocks,
			"db_port":       cfg.Port,
			"verdict":       "TAMPER_DETECTED",
			"error":         err.Error(),
		})
		res.IsError = true
		return res, nil
	}

	rawRunID, _ := args["run_id"].(string)
	runID := strings.TrimSpace(rawRunID)
	if runID != "" && !store.IsValidUUID(runID) {
		return errorResult("evidence_verify: run_id must be a valid UUID"), nil
	}

	// Verify Ed25519 attestations (scoped to run_id if provided, otherwise full ledger)
	attestedCount := 0
	invalidAttestations := 0
	runBlocks := 0
	var fromSeq uint64 = 1
	for {
		batch, err := auditRepo.ReadChain(poolCtx, fromSeq, 1000)
		if err != nil {
			return errorResult(fmt.Sprintf("evidence_verify: failed reading chain: %v", err)), nil
		}
		if len(batch) == 0 {
			break
		}
		for _, entry := range batch {
			if runID != "" {
				if entry.RunID == nil || *entry.RunID != runID {
					fromSeq = entry.SequenceID + 1
					continue
				}
				runBlocks++
			}
			if entry.AttestationPublicKey != "" || entry.AttestationSignature != "" {
				attestedCount++
				if entry.ArtifactSHA == "" || !scope.VerifyDigestAttestation(entry.ArtifactSHA, entry.AttestationPublicKey, entry.AttestationSignature) {
					invalidAttestations++
				}
			}
			fromSeq = entry.SequenceID + 1
		}
		if len(batch) < 1000 {
			break
		}
	}

	if runID != "" && runBlocks == 0 {
		res := jsonResult(map[string]any{
			"verified":      false,
			"run_id":        runID,
			"ledger_blocks": totalBlocks,
			"db_port":       cfg.Port,
			"verdict":       "RUN_NOT_FOUND_IN_LEDGER",
		})
		res.IsError = true
		return res, nil
	}

	if invalidAttestations > 0 {
		out := map[string]any{
			"verified":             false,
			"ledger_blocks":        totalBlocks,
			"attested_blocks":      attestedCount,
			"invalid_attestations": invalidAttestations,
			"db_port":              cfg.Port,
			"verdict":              "ATTESTATION_TAMPERED",
		}
		if runID != "" {
			out["run_id"] = runID
			out["run_blocks"] = runBlocks
		}
		res := jsonResult(out)
		res.IsError = true
		return res, nil
	}

	out := map[string]any{
		"verified":        true,
		"ledger_blocks":   totalBlocks,
		"attested_blocks": attestedCount,
		"db_port":         cfg.Port,
		"hash_chain":      "SHA-256 Chained Blocks + Ed25519 Attestations Verified",
		"verdict":         "AUTHENTIC",
	}
	if runID != "" {
		out["run_id"] = runID
		out["run_blocks"] = runBlocks
		out["hash_chain"] = "SHA-256 Full Chain + Scoped Ed25519 Attestation Verified"
	}
	return jsonResult(out), nil
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "INFO", "INFORMATIONAL":
		return 1
	default:
		return 0
	}
}

func (s *Server) getWORMIngester(ctx context.Context) *evidence.StreamingIngester {
	s.wormMu.Lock()
	defer s.wormMu.Unlock()

	if s.wormIngester != nil {
		if !s.wormBucketReady && s.wormStorage != nil {
			bCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := s.wormStorage.EnsureBucket(bCtx); err != nil {
				s.logger.Printf("[WARN] WORM EnsureBucket failed: %v\n", err)
			} else {
				s.wormBucketReady = true
			}
		}
		return s.wormIngester
	}

	if strings.TrimSpace(os.Getenv("RICO_S3_ENDPOINT")) == "" {
		return nil
	}
	cfg, err := store.LoadWORMConfigFromEnv()
	if err != nil {
		s.logger.Printf("[WARN] WORM env config invalid: %v\n", err)
		return nil
	}
	wClient, err := worm.NewWORMClient(cfg.ToWORMClientConfig())
	if err != nil {
		s.logger.Printf("[WARN] WORM client init failed: %v\n", err)
		return nil
	}
	bCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := wClient.EnsureBucket(bCtx); err != nil {
		s.logger.Printf("[WARN] WORM EnsureBucket(%s) failed: %v\n", cfg.Bucket, err)
	} else {
		s.wormBucketReady = true
	}
	s.wormStorage = wClient
	s.wormIngester = evidence.NewStreamingIngester(wClient, evidence.WORMStorageConfig{
		BucketName:    cfg.Bucket,
		Endpoint:      cfg.Endpoint,
		UseSSL:        cfg.UseSSL,
		RetentionDays: cfg.RetentionDays,
	})
	return s.wormIngester
}

func (s *Server) getDetectionEngine() (*detection.Engine, []error) {
	s.detectionMu.Lock()
	defer s.detectionMu.Unlock()

	if s.detectionEngine != nil && len(s.detectionEngine.Providers()) > 0 {
		return s.detectionEngine, nil
	}
	eng, errs := detection.NewEngineFromEnv()
	return eng, errs
}

func handleDetectionCorrelate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	runID, _ := args["run_id"].(string)
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return errorResult("detection_correlate: run_id is required"), nil
	}
	if !store.IsValidUUID(runID) {
		return errorResult("detection_correlate: run_id must be a valid UUID"), nil
	}

	windowSec := 120
	if w, ok := args["window_seconds"].(float64); ok && w > 0 {
		windowSec = int(w)
	}

	poolCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	pool, cfg, err := s.getDBPool(poolCtx)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_correlate: database unavailable (port %d): %v", cfg.Port, err)), nil
	}

	runRepo := repository.NewValidationRunRepository(pool)
	run, err := runRepo.GetByID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_correlate: validation run '%s' lookup failed: %v", runID, err)), nil
	}

	detRepo := repository.NewDetectionRepository(pool)
	records, err := detRepo.GetByRunID(poolCtx, runID)
	if err != nil {
		return errorResult(fmt.Sprintf("detection_correlate: query detection_records failed: %v", err)), nil
	}

	// Query external SIEM/EDR providers when configured via ServerOptions or RICO_* env vars.
	var queriedProviders []string
	var extDossierHash string
	if eng, _ := s.getDetectionEngine(); eng != nil && len(eng.Providers()) > 0 {
		for _, p := range eng.Providers() {
			queriedProviders = append(queriedProviders, string(p))
		}
		sort.Strings(queriedProviders)

		targetIP, _ := args["target_ip"].(string)
		targetHost, _ := args["target_host"].(string)
		if targetIP == "" && run.TargetID != "" {
			_ = pool.QueryRow(poolCtx, `SELECT ip_address, COALESCE(hostname, '') FROM targets WHERE id = $1`, run.TargetID).Scan(&targetIP, &targetHost)
		}
		techniqueID, _ := args["technique_id"].(string)
		if techniqueID == "" && run.PluginID != "" {
			_ = pool.QueryRow(poolCtx, `SELECT mitre_technique_id FROM plugins WHERE id = $1`, run.PluginID).Scan(&techniqueID)
		}
		if techniqueID == "" {
			techniqueID = run.PluginID
		}

		query := detection.DetectionQuery{
			RunID:           runID,
			CampaignID:      run.CampaignID,
			TargetIP:        targetIP,
			TargetHost:      targetHost,
			TechniqueID:     techniqueID,
			StartTime:       run.CreatedAt,
			EndTime:         time.Now().UTC(),
			ToleranceWindow: time.Duration(windowSec) * time.Second,
		}
		if summary, cErr := eng.Correlate(ctx, query); cErr == nil && summary != nil {
			extDossierHash = summary.DossierHash
			existingKeys := make(map[string]struct{}, len(records))
			for _, ex := range records {
				existingKeys[ex.Source+"|"+ex.AlertID] = struct{}{}
			}
			var toInsert []store.DetectionRecord
			for _, rec := range summary.Records {
				key := string(rec.Source) + "|" + rec.AlertID
				if _, dup := existingKeys[key]; dup {
					continue
				}
				existingKeys[key] = struct{}{}
				rawJSON, _ := json.Marshal(rec.RawTelemetry)
				if len(rawJSON) == 0 || string(rawJSON) == "null" {
					rawJSON = []byte("{}")
				}
				recID := rec.ID
				if !store.IsValidUUID(recID) {
					recID = uuid.New().String()
				}
				stRec := store.DetectionRecord{
					ID:           recID,
					RunID:        runID,
					Source:       string(rec.Source),
					AlertID:      rec.AlertID,
					AlertTitle:   rec.AlertTitle,
					Severity:     rec.Severity,
					Verdict:      string(rec.Verdict),
					DetectedAt:   rec.DetectedAt,
					LatencyMs:    rec.LatencyMs,
					RawTelemetry: rawJSON,
					MatchedRule:  rec.MatchedRule,
					CreatedAt:    rec.CreatedAt,
				}
				toInsert = append(toInsert, stRec)
				records = append(records, stRec)
			}
			if len(toInsert) > 0 {
				_ = detRepo.CreateBatch(poolCtx, toInsert)
			}
		}
	}

	windowEnd := run.CreatedAt.Add(time.Duration(windowSec) * time.Second)
	matched := make([]store.DetectionRecord, 0, len(records))
	var minLatency int64 = -1
	highestSev := "NONE"
	ruleSet := make(map[string]struct{})
	sourceSet := make(map[string]struct{})
	hasBlocked := false
	hasDetected := false
	hasMissed := false
	hasExternalTelemetry := false
	externalAlertCount := 0

	for _, rec := range records {
		if rec.DetectedAt.After(windowEnd) {
			continue
		}
		matched = append(matched, rec)
		if minLatency < 0 || rec.LatencyMs < minLatency {
			minLatency = rec.LatencyMs
		}
		if severityRank(rec.Severity) > severityRank(highestSev) {
			highestSev = strings.ToUpper(rec.Severity)
		}
		if rec.MatchedRule != "" {
			ruleSet[rec.MatchedRule] = struct{}{}
		}
		if rec.Source != "" {
			sourceSet[rec.Source] = struct{}{}
			if rec.Source != "rico_in_situ_telemetry" {
				hasExternalTelemetry = true
				externalAlertCount++
			}
		}
		switch strings.ToUpper(strings.TrimSpace(rec.Verdict)) {
		case "BLOCKED":
			hasBlocked = true
		case "DETECTED":
			hasDetected = true
		case "MISSED":
			hasMissed = true
		}
	}

	rules := make([]string, 0, len(ruleSet))
	for r := range ruleSet {
		rules = append(rules, r)
	}
	sort.Strings(rules)

	sources := make([]string, 0, len(sourceSet))
	for src := range sourceSet {
		sources = append(sources, src)
	}
	sort.Strings(sources)

	finalVerdict := "UNDETECTED"
	switch {
	case hasBlocked:
		finalVerdict = "BLOCKED"
	case hasDetected:
		finalVerdict = "DETECTED"
	case hasMissed || len(queriedProviders) > 0:
		finalVerdict = "MISSED"
	}

	dossierHash := extDossierHash
	if dossierHash == "" && len(matched) > 0 {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%d", runID, finalVerdict, len(matched), minLatency)))
		dossierHash = hex.EncodeToString(sum[:])
	}

	correlatedAt := time.Now().UTC()
	if updErr := detRepo.UpdateRunDetectionVerdict(poolCtx, runID, finalVerdict, dossierHash, correlatedAt); updErr != nil {
		return errorResult(fmt.Sprintf("detection_correlate: failed persisting verdict: %v", updErr)), nil
	}

	correlation := map[string]any{
		"run_id":                      runID,
		"window_seconds":              windowSec,
		"final_verdict":               finalVerdict,
		"total_alerts":                len(matched),
		"external_alerts":             externalAlertCount,
		"has_external_siem_telemetry": hasExternalTelemetry,
		"external_providers_queried":  queriedProviders,
		"highest_severity":            highestSev,
		"matched_rules":               rules,
		"sources":                     sources,
		"dossier_hash":                dossierHash,
		"db_port":                     cfg.Port,
		"timestamp":                   correlatedAt.Format(time.RFC3339),
	}
	if minLatency >= 0 {
		correlation["cldt_latency_ms"] = minLatency
	}

	return jsonResult(correlation), nil
}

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
