package mcp

import (
	"context"
	"encoding/json"
	"fmt"
)

// ToolHandler represents the execution logic for an MCP tool.
type ToolHandler func(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error)

// RegisteredTool wraps Tool metadata with its execution handler.
type RegisteredTool struct {
	Tool    Tool
	Handler ToolHandler
}

// BuiltinTools returns all native Rico MCP tools.
func BuiltinTools() []RegisteredTool {
	tools := []RegisteredTool{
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
						"allow_controlled_mutation": {
							Type:        "boolean",
							Description: "Authorize controlled_canary_rollback probes/playbooks (v3.1 dual-tier gate)",
						},
						"allowed_canary_prefix": {
							Type:        "string",
							Description: "Allowed canary prefix when allow_controlled_mutation is true (default: rico-canary-)",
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
						"zone": {
							Type:        "string",
							Description: "Target regional Slave zone (e.g. dmz-a, corp-b) to run discovery inside an isolated network via Master/Slave mTLS gRPC",
						},
						"slave_id": {
							Type:        "string",
							Description: "Explicit regional Slave Control Plane ID for remote endpoint discovery",
						},
						"scope_id": {
							Type:        "string",
							Description: "Global Scope Policy UUID enforced fail-closed by Master Control Plane in cluster mode",
						},
						"workspace_id": {
							Type:        "string",
							Description: "Optional tenant workspace UUID for multi-tenant cluster isolation",
						},
						"execution_mode": {
							Type:        "string",
							Description: "Execution routing: 'auto' (remote via Slave if Master configured, else local), 'local', or 'remote' (fail-closed)",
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
						"domain_family": {
							Type:        "string",
							Description: "Filter by domain family (weblogic, ad, net, cloud, k8s, cicd, client, proto)",
						},
						"safety_tier": {
							Type:        "string",
							Description: "Filter by safety tier (safe_readonly, controlled_canary_rollback)",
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
						"domain_family": {
							Type:        "string",
							Description: "Filter by domain family (weblogic, ad, net, cloud, k8s, cicd, client, proto)",
						},
						"safety_tier": {
							Type:        "string",
							Description: "Filter by safety tier (safe_readonly, controlled_canary_rollback)",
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
						"oast_nonce": {
							Type:        "string",
							Description: "Optional HMAC-SHA256 OAST nonce for centralized out-of-band correlation",
						},
						"oast_callback_url": {
							Type:        "string",
							Description: "Optional centralized OAST callback URL/domain",
						},
						"allow_controlled_mutation": {
							Type:        "boolean",
							Description: "Explicit runtime toggle for controlled_canary_rollback probes (must also be signed in scope_token)",
						},
						"canary_prefix": {
							Type:        "string",
							Description: "Canary prefix override (default: rico-canary-)",
						},
						"ad_domain": {
							Type:        "string",
							Description: "Active Directory domain / Kerberos realm",
						},
						"ldap_base_dn": {
							Type:        "string",
							Description: "LDAP Base DN (e.g. DC=corp,DC=local)",
						},
						"k8s_namespace": {
							Type:        "string",
							Description: "Target Kubernetes namespace for SSAR/dry-run validation",
						},
						"cloud_provider": {
							Type:        "string",
							Description: "Cloud provider (aws, gcp, azure)",
						},
						"cloud_region": {
							Type:        "string",
							Description: "Cloud region (e.g. us-east-1)",
						},
						"grpc_service": {
							Type:        "string",
							Description: "Target gRPC service path",
						},
						"dom_sidecar_depth": {
							Type:        "integer",
							Description: "Traversal depth (1-5) for cp_dom_sidecar probes",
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
							Items:       &PropertyDef{Type: "string", Description: "HTTP route path"},
						},
						"parameters": {
							Type:        "string",
							Description: "JSON formatted string or object of runtime parameters forwarded to each executed probe",
						},
						"timeout_seconds": {
							Type:        "integer",
							Description: "Per-probe execution timeout in seconds (default: 30)",
						},
						"probe_delay_ms": {
							Type:        "integer",
							Description: "Optional pacing delay in milliseconds between sequential probes (0-10000, default: 0) to avoid tripping staging rate limiters",
						},
						"backoff_on_429_ms": {
							Type:        "integer",
							Description: "Optional additional backoff delay in milliseconds when a probe receives HTTP 429 / RATE_LIMITED_429 (0-15000, default: 0)",
						},
						"limit": {
							Type:        "integer",
							Description: "Maximum number of probes to auto-select from campaign mitre_profile when plugins is omitted (default: 10, max: 300)",
						},
						"plugins": {
							Type:        "array",
							Description: "Optional list of plugin IDs or MITRE technique IDs to execute sequentially",
							Items:       &PropertyDef{Type: "string", Description: "Plugin ID or MITRE technique ID"},
						},
						"targets": {
							Type:        "array",
							Description: "Optional array of targets (strings or objects with target_host/zone/slave_id/runner_target_ip) for sharded cluster campaigns",
							Items:       &PropertyDef{Type: "object", Description: "Target host string or target routing object", AdditionalProperties: true},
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
							Type:                 "object",
							Description:          "Optional initial workflow variable bindings referenced via {{var}}",
							AdditionalProperties: true,
						},
						"steps": {
							Type:        "array",
							Description: "Ordered workflow steps ({name, method, path, headers, body, extract_json, extract_header, extract_cookie, concurrency, assert_status})",
							Items:       &PropertyDef{Type: "object", Description: "Workflow step definition", AdditionalProperties: true},
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed Ed25519 scope authorization token",
						},
						"timeout_seconds": {
							Type:        "integer",
							Description: "HTTP request timeout in seconds (1-60, default: 15)",
						},
						"zone": {
							Type:        "string",
							Description: "Target regional Slave zone (e.g. dmz-a, corp-b) to run workflow inside an isolated network via Master/Slave mTLS gRPC",
						},
						"slave_id": {
							Type:        "string",
							Description: "Explicit regional Slave Control Plane ID for remote workflow execution",
						},
						"scope_id": {
							Type:        "string",
							Description: "Global Scope Policy UUID enforced fail-closed by Master Control Plane in cluster mode",
						},
						"workspace_id": {
							Type:        "string",
							Description: "Optional tenant workspace UUID for multi-tenant cluster isolation",
						},
						"execution_mode": {
							Type:        "string",
							Description: "Execution routing: 'auto' (remote via Slave if Master configured, else local), 'local', or 'remote' (fail-closed)",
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
		{
			Tool: Tool{
				Name:        "rico_playbook_list",
				Description: "List declarative multi-step Attack-Path DAG Playbooks (playbook_001..050) with node chains and safety tiers.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"wave": {
							Type:        "string",
							Description: "Filter by wave (e.g. Dalga 1A, Faz 21)",
						},
						"domain_family": {
							Type:        "string",
							Description: "Filter by domain family (weblogic, ad, net, cloud, k8s, cicd, client, proto)",
						},
						"safety_tier": {
							Type:        "string",
							Description: "Filter by safety tier (safe_readonly, controlled_canary_rollback)",
						},
						"search": {
							Type:        "string",
							Description: "Free-text search keyword",
						},
					},
				},
			},
			Handler: handlePlaybookList,
		},
		{
			Tool: Tool{
				Name:        "rico_playbook_run",
				Description: "Execute an Attack-Path DAG Playbook with per-node fail-closed scope verification, cross-probe evidence binding, and mandatory LIFO rollback.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"playbook_id": {
							Type:        "string",
							Description: "Playbook ID to execute (e.g. playbook_001)",
						},
						"target_host": {
							Type:        "string",
							Description: "Target host or IP (default: 127.0.0.1)",
						},
						"target_port": {
							Type:        "integer",
							Description: "Target TCP port (1-65535, port 5432 prohibited)",
						},
						"api_prefix": {
							Type:        "string",
							Description: "Optional API route prefix passed to {{scope.api_prefix}}",
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed Ed25519 scope authorization token",
						},
						"vars": {
							Type:        "object",
							Description: "Initial variable bindings for {{vars.*}}",
						},
						"dry_run_only": {
							Type:        "boolean",
							Description: "Simulate DAG execution without running live probes",
						},
						"zone": {
							Type:        "string",
							Description: "Optional regional Slave zone",
						},
						"slave_id": {
							Type:        "string",
							Description: "Optional Slave Control Plane ID",
						},
						"scope_id": {
							Type:        "string",
							Description: "Optional tenant Scope UUID",
						},
						"workspace_id": {
							Type:        "string",
							Description: "Optional tenant Workspace UUID",
						},
						"execution_mode": {
							Type:        "string",
							Description: "Execution routing: auto, local, or remote",
						},
					},
					Required: []string{"playbook_id"},
				},
			},
			Handler: handlePlaybookRun,
		},
		{
			Tool: Tool{
				Name:        "rico_oast_status",
				Description: "Inspect centralized Control-Plane OAST (DNS/HTTP/SMTP) callback service health and correlated nonce interactions.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id": {
							Type:        "string",
							Description: "Filter by run_id or playbook_run_id",
						},
						"oast_nonce": {
							Type:        "string",
							Description: "Filter by HMAC-SHA256 OAST nonce",
						},
						"protocol": {
							Type:        "string",
							Description: "Filter by protocol: dns, http, or smtp",
						},
					},
				},
			},
			Handler: handleOASTStatus,
		},
		{
			Tool: Tool{
				Name:        "rico_dom_audit",
				Description: "Run isolated Control-Plane DOM/JS Sidecar audit (AST sink/source, PostMessage, SourceMap, CSP) against an in-scope SPA target (zero target dependencies).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host": {
							Type:        "string",
							Description: "Target web host or IP (default: 127.0.0.1)",
						},
						"target_port": {
							Type:        "integer",
							Description: "Target TCP port (port 5432 prohibited)",
						},
						"use_tls": {
							Type:        "boolean",
							Description: "Use HTTPS/TLS when fetching target SPA",
						},
						"entry_path": {
							Type:        "string",
							Description: "Entry path to audit (default: /)",
						},
						"allowed_hosts": {
							Type:        "array",
							Description: "Optional additional in-scope hostnames permitted by the CDP Fetch network scope lock",
							Items:       &PropertyDef{Type: "string"},
						},
						"use_headless": {
							Type:        "boolean",
							Description: "Enable Headless Chrome CDP runtime inspection with fail-closed network scope lock (default: true)",
						},
						"auth_token": {
							Type:        "string",
							Description: "Optional Bearer token",
						},
						"cookie": {
							Type:        "string",
							Description: "Optional Cookie header",
						},
						"scope_token": {
							Type:        "string",
							Description: "Signed Ed25519 scope authorization token",
						},
						"zone": {
							Type:        "string",
							Description: "Optional regional zone",
						},
						"execution_mode": {
							Type:        "string",
							Description: "Execution routing mode",
						},
					},
				},
			},
			Handler: handleDOMAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_dom_crawl",
				Description: "Run authenticated SPA BFS crawler via Control-Plane DOM Sidecar to discover same-origin pages, XHR/Fetch/GraphQL endpoints, security header posture, and client-side findings.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":     {Type: "string", Description: "Target web host or IP"},
						"target_port":     {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS/TLS"},
						"entry_path":      {Type: "string", Description: "Initial SPA path (default: /)"},
						"seed_paths":      {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Additional seed paths to crawl"},
						"max_pages":       {Type: "integer", Description: "Max pages to visit (1-25, default 10)"},
						"auth_token":      {Type: "string", Description: "Optional Bearer token"},
						"cookie":          {Type: "string", Description: "Optional Cookie header"},
						"use_headless":    {Type: "boolean", Description: "Run headless Chrome CDP sink pass (default true)"},
						"timeout_seconds": {Type: "integer", Description: "Request timeout in seconds"},
						"scope_token":     {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":            {Type: "string", Description: "Optional regional zone"},
					},
				},
			},
			Handler: handleDOMCrawl,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_authz_diff",
				Description: "Run multi-tenant and multi-role Response-Diff Authorization verification over full TLS/HTTP2 with JSON structural similarity, canary leak detection, header override checks, and false-positive guards.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":     {Type: "string", Description: "Target SaaS host or IP"},
						"target_port":     {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":         {Type: "boolean", Description: "Use HTTPS/TLS (HTTP/2 enabled by default)"},
						"enable_http2":    {Type: "boolean", Description: "Enable HTTP/2 negotiation (default true)"},
						"profiles":        {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "List of AuthProfile objects (auth_token or auth_type+secret_value, role/role_label, tenant_id/tenant_label) or stored profile name references"},
						"profile_names":   {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Optional stored encrypted AuthProfile names (from rico_auth_profile_manage) to hydrate automatically"},
						"workspace_id":    {Type: "string", Description: "Optional workspace UUID for stored AuthProfile lookup"},
						"targets":         {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "List of AuthzDiffTarget endpoints with owner_profile, canary_tokens, allowed_roles, and optional mutating_header_overrides"},
						"timeout_seconds": {Type: "integer", Description: "Per-request timeout in seconds"},
						"scope_token":     {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":            {Type: "string", Description: "Optional regional zone"},
					},
					Required: []string{"target_host", "targets"},
				},
			},
			Handler: handleSaaSAuthzDiff,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_crud_isolation",
				Description: "Run stateful zero-residue multi-tenant CRUD isolation verification (Create as Owner -> Cross-Tenant Read/Update/Delete -> Guaranteed Owner Cleanup) from explicit plans or auto-planned from OpenAPI.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":          {Type: "string", Description: "Target SaaS host or IP"},
						"target_port":          {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":              {Type: "boolean", Description: "Use HTTPS/TLS"},
						"openapi_path":         {Type: "string", Description: "Optional OpenAPI/Swagger path for automatic CRUD planning when plans is omitted"},
						"profiles":             {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "List of AuthProfile objects or stored profile name references"},
						"profile_names":        {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Optional stored encrypted AuthProfile names to hydrate automatically"},
						"workspace_id":         {Type: "string", Description: "Optional workspace UUID for stored AuthProfile lookup"},
						"owner_profile":        {Type: "string", Description: "Profile name that creates and cleans up test resources"},
						"cross_tenant_profile": {Type: "string", Description: "Foreign tenant profile name tested for unauthorized access"},
						"plans":                {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "Optional explicit CRUDResourcePlan list"},
						"timeout_seconds":      {Type: "integer", Description: "Per-request timeout in seconds"},
						"scope_token":          {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":                 {Type: "string", Description: "Optional regional zone"},
					},
					Required: []string{"target_host", "profiles", "owner_profile", "cross_tenant_profile"},
				},
			},
			Handler: handleSaaSCRUDIsolation,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_quota_audit",
				Description: "Validate concurrent idempotency-key serialization and quota/seat lock enforcement on a real authenticated SaaS endpoint over TLS/HTTP2.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":        {Type: "string", Description: "Target SaaS host or IP"},
						"target_port":        {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":            {Type: "boolean", Description: "Use HTTPS/TLS"},
						"profile":            {Type: "object", Description: "Authenticated AuthProfile object"},
						"method":             {Type: "string", Description: "HTTP method (default POST)"},
						"path":               {Type: "string", Description: "Target API path"},
						"content_type":       {Type: "string", Description: "Content-Type header (default application/json)"},
						"body":               {Type: "string", Description: "Request payload body"},
						"idempotency_header": {Type: "string", Description: "Optional idempotency header name (e.g. Idempotency-Key)"},
						"idempotency_key":    {Type: "string", Description: "Optional shared idempotency key value"},
						"concurrency":        {Type: "integer", Description: "Concurrent burst size (2-16, default 6)"},
						"max_allowed_2xx":    {Type: "integer", Description: "Maximum allowed distinct 2xx executions (default 1)"},
						"cleanup_method":     {Type: "string", Description: "Optional cleanup HTTP method (default DELETE)"},
						"cleanup_path":       {Type: "string", Description: "Optional cleanup path for zero-residue teardown"},
						"timeout_seconds":    {Type: "integer", Description: "Request timeout in seconds"},
						"scope_token":        {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":               {Type: "string", Description: "Optional regional zone"},
					},
					Required: []string{"target_host", "path", "profile"},
				},
			},
			Handler: handleSaaSQuotaAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_posture_audit",
				Description: "Validate B2B SaaS security headers, cookie attributes, CORS credential reflection, GraphQL introspection policy, and incoming webhook HMAC signature verification.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":              {Type: "string", Description: "Target SaaS host or IP"},
						"target_port":              {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":                  {Type: "boolean", Description: "Use HTTPS/TLS"},
						"profile":                  {Type: "object", Description: "Optional AuthProfile object"},
						"app_path":                 {Type: "string", Description: "App/API path for header, cookie, and CORS checks (default /)"},
						"graphql_path":             {Type: "string", Description: "Optional GraphQL endpoint path for introspection policy check"},
						"webhook_receive_path":     {Type: "string", Description: "Optional incoming webhook path for HMAC signature check"},
						"webhook_signature_header": {Type: "string", Description: "Webhook signature header name (default X-Webhook-Signature)"},
						"cors_probe_origin":        {Type: "string", Description: "Untrusted Origin header value for CORS reflection check"},
						"timeout_seconds":          {Type: "integer", Description: "Request timeout in seconds"},
						"scope_token":              {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":                     {Type: "string", Description: "Optional regional zone"},
					},
					Required: []string{"target_host"},
				},
			},
			Handler: handleSaaSPostureAudit,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_asvs_report",
				Description: "Aggregate B2B SaaS validation reports into an OWASP ASVS v4.0 / API Security Top 10 evidence dossier with deterministic CI/CD release gate verdict (JSON or Markdown).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":    {Type: "string", Description: "Target host"},
						"target_port":    {Type: "integer", Description: "Target port"},
						"environment":    {Type: "string", Description: "Environment label (staging, preprod, ci)"},
						"authz_diff":     {Type: "object", Description: "Optional AuthzDiffReport output"},
						"crud_isolation": {Type: "object", Description: "Optional CRUDIsolationReport output"},
						"quota_idempotency": {Type: "object", Description: "Optional QuotaIdempotencyReport output"},
						"posture":        {Type: "object", Description: "Optional SaaSPostureReport output"},
						"gate_policy":    {Type: "object", Description: "Optional CIGatePolicy thresholds"},
						"format":         {Type: "string", Description: "Output format: json (default) or markdown"},
					},
				},
			},
			Handler: handleSaaSASVSReport,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_blueprint_generate",
				Description: "Discover target endpoints (OpenAPI/Swagger + optional SPA crawler routes) and synthesize a target-specific, schema-validated B2B SaaS validation blueprint (CRUD, RBAC/BFLA, Quota/Idempotency, Posture).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":           {Type: "string", Description: "Target SaaS host or IP"},
						"target_port":           {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":               {Type: "boolean", Description: "Use HTTPS/TLS"},
						"environment":           {Type: "string", Description: "Environment label (staging, preprod, ci)"},
						"openapi_path":          {Type: "string", Description: "Optional OpenAPI/Swagger path"},
						"auth_token":            {Type: "string", Description: "Optional Bearer token for authenticated discovery"},
						"cookie":                {Type: "string", Description: "Optional Cookie header for authenticated discovery"},
						"owner_profile_name":    {Type: "string", Description: "Owner profile name for synthesized targets"},
						"admin_profile_name":    {Type: "string", Description: "Admin profile name for RBAC/BFLA targets"},
						"owner_tenant_id":       {Type: "string", Description: "Owner tenant identifier"},
						"foreign_tenant_id":     {Type: "string", Description: "Foreign tenant identifier for header override checks"},
						"canary_tokens":         {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Owner canary markers"},
						"foreign_canary_tokens": {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Foreign tenant canary markers"},
						"extra_endpoints":       {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "Optional endpoints merged from rico_dom_crawl"},
						"timeout_seconds":       {Type: "integer", Description: "Request timeout in seconds"},
						"scope_token":           {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":                  {Type: "string", Description: "Optional regional zone"},
					},
					Required: []string{"target_host"},
				},
			},
			Handler: handleSaaSBlueprintGenerate,
		},
		{
			Tool: Tool{
				Name:        "rico_saas_blueprint_run",
				Description: "Discover (if blueprint omitted) and execute a complete live B2B SaaS security validation suite (AuthzDiff + Stateful CRUD + Quota/Idempotency + Posture) returning an OWASP ASVS v4.0 + CI/CD Gate report.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":           {Type: "string", Description: "Target SaaS host or IP"},
						"target_port":           {Type: "integer", Description: "Target TCP port (port 5432 prohibited)"},
						"use_tls":               {Type: "boolean", Description: "Use HTTPS/TLS"},
						"environment":           {Type: "string", Description: "Environment label (staging, preprod, ci)"},
						"openapi_path":          {Type: "string", Description: "Optional OpenAPI/Swagger path"},
						"profiles":              {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "Authenticated AuthProfile list"},
						"owner_profile":         {Type: "string", Description: "Owner profile name"},
						"admin_profile":         {Type: "string", Description: "Optional admin profile name"},
						"cross_tenant_profile":  {Type: "string", Description: "Optional foreign tenant profile name"},
						"blueprint":             {Type: "object", Description: "Optional pre-generated SaaSBlueprint"},
						"extra_endpoints":       {Type: "array", Items: &PropertyDef{Type: "object"}, Description: "Optional endpoints merged from rico_dom_crawl"},
						"canary_tokens":         {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Owner canary markers"},
						"foreign_canary_tokens": {Type: "array", Items: &PropertyDef{Type: "string"}, Description: "Foreign tenant canary markers"},
						"gate_policy":           {Type: "object", Description: "Optional CIGatePolicy thresholds"},
						"timeout_seconds":       {Type: "integer", Description: "Per-request timeout in seconds"},
						"scope_token":           {Type: "string", Description: "Signed Ed25519 scope authorization token"},
						"zone":                  {Type: "string", Description: "Optional regional zone"},
					},
					Required: []string{"target_host", "profiles"},
				},
			},
			Handler: handleSaaSBlueprintRun,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_revoke_token",
				Description: "Permanently revoke an issued scope authorization token by task_id (kill-switch) in the PostgreSQL revocation ledger.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"task_id":    {Type: "string", Description: "Task ID of the scope token to revoke"},
						"scope_id":   {Type: "string", Description: "Scope identifier (default: scope-default)"},
						"reason":     {Type: "string", Description: "Audit reason for revocation"},
						"revoked_by": {Type: "string", Description: "Operator/admin identity performing the revocation"},
					},
					Required: []string{"task_id"},
				},
			},
			Handler: handleScopeRevokeToken,
		},
		{
			Tool: Tool{
				Name:        "rico_run_get",
				Description: "Fetch full details, evidence artifacts, and detection correlation records for a specific validation run UUID or campaign UUID.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id":      {Type: "string", Description: "Validation run UUID"},
						"campaign_id": {Type: "string", Description: "Campaign UUID (lists all runs in the campaign)"},
					},
				},
			},
			Handler: handleRunGet,
		},
		{
			Tool: Tool{
				Name:        "rico_run_cancel",
				Description: "Cancel an active in-flight MCP tool/run request by JSON-RPC request_id or abort a running validation run UUID.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"request_id": {Type: "string", Description: "JSON-RPC request ID of an in-flight call"},
						"run_id":     {Type: "string", Description: "Validation run UUID to mark ABORTED"},
						"reason":     {Type: "string", Description: "Cancellation reason"},
					},
				},
			},
			Handler: handleRunCancel,
		},
		{
			Tool: Tool{
				Name:        "rico_campaign_diff",
				Description: "Compare two validation campaigns (baseline vs current) to surface detection regressions (DETECTED/BLOCKED -> MISSED) and improvements.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"baseline_campaign_id": {Type: "string", Description: "Baseline campaign UUID"},
						"current_campaign_id":  {Type: "string", Description: "Current campaign UUID"},
					},
					Required: []string{"baseline_campaign_id", "current_campaign_id"},
				},
			},
			Handler: handleCampaignDiff,
		},
		{
			Tool: Tool{
				Name:        "rico_campaign_plan",
				Description: "Dry-run campaign planner: resolves matching probes, safety tiers, and controlled-mutation requirements without executing any probes.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"target_host":   {Type: "string", Description: "Target host or IP"},
						"target_port":   {Type: "integer", Description: "Target port"},
						"tactic":        {Type: "string", Description: "MITRE ATT&CK tactic filter"},
						"domain_family": {Type: "string", Description: "Domain family filter (e.g. appsec, host)"},
						"plugin_ids": {
							Type:        "array",
							Description: "Optional list of plugin IDs to plan",
							Items:       &PropertyDef{Type: "string", Description: "Plugin ID"},
						},
						"target_paths": {
							Type:        "array",
							Description: "Optional HTTP routes to classify and map to matching AppSec probes",
							Items:       &PropertyDef{Type: "string", Description: "HTTP route path"},
						},
					},
				},
			},
			Handler: handleCampaignPlan,
		},
		{
			Tool: Tool{
				Name:        "rico_evidence_export",
				Description: "Export a validation run's evidence bundle and detections as JSON, Markdown audit summary, or SARIF v2.1.0 with SHA-256 integrity hash.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id": {Type: "string", Description: "Validation run UUID"},
						"format": {Type: "string", Description: "Export format", Enum: []string{"json", "markdown", "sarif"}},
					},
					Required: []string{"run_id"},
				},
			},
			Handler: handleEvidenceExport,
		},
		{
			Tool: Tool{
				Name:        "rico_oast_register",
				Description: "Generate and register a deterministic single-use OAST callback nonce and DNS/HTTP callback URLs for a validation run.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id":          {Type: "string", Description: "Validation run UUID (auto-generated if omitted)"},
						"step_id":         {Type: "string", Description: "Step identifier (default: step-1)"},
						"playbook_run_id": {Type: "string", Description: "Optional playbook run UUID"},
					},
				},
			},
			Handler: handleOASTRegister,
		},
		{
			Tool: Tool{
				Name:        "rico_target_upsert",
				Description: "Register or update an authorized target host in PostgreSQL (Port 5099) after fail-closed scope verification.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"ip_address":  {Type: "string", Description: "Target IPv4/IPv6 address"},
						"hostname":    {Type: "string", Description: "Target hostname"},
						"scope_id":    {Type: "string", Description: "Scope UUID"},
						"os_type":     {Type: "string", Description: "Target OS (linux, windows, macos)"},
						"arch":        {Type: "string", Description: "Target architecture (amd64, arm64)"},
						"scope_token": {Type: "string", Description: "Signed scope token when outside RFC 1918"},
					},
					Required: []string{"ip_address"},
				},
			},
			Handler: handleTargetUpsert,
		},
		{
			Tool: Tool{
				Name:        "rico_target_list",
				Description: "List registered authorized targets from PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"scope_id": {Type: "string", Description: "Optional scope UUID filter"},
						"limit":    {Type: "integer", Description: "Max records to return (default: 50, max: 500)"},
					},
				},
			},
			Handler: handleTargetList,
		},
		{
			Tool: Tool{
				Name:        "rico_workspace_list",
				Description: "List multi-tenant workspaces from PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type:       "object",
					Properties: map[string]PropertyDef{},
				},
			},
			Handler: handleWorkspaceList,
		},
		{
			Tool: Tool{
				Name:        "rico_workspace_create",
				Description: "Create a new multi-tenant workspace in PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"name":                {Type: "string", Description: "Workspace name (1-128 chars)"},
						"client_organization": {Type: "string", Description: "Client organization name (1-128 chars)"},
					},
					Required: []string{"name", "client_organization"},
				},
			},
			Handler: handleWorkspaceCreate,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_list",
				Description: "List authorized scopes (CIDRs, time windows, signing pubkeys) from PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID filter"},
					},
				},
			},
			Handler: handleScopeList,
		},
		{
			Tool: Tool{
				Name:        "rico_scope_revocations_list",
				Description: "List recently revoked scope task tokens from PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"limit": {Type: "integer", Description: "Max records to return (default: 50, max: 500)"},
					},
				},
			},
			Handler: handleScopeRevocationsList,
		},
		{
			Tool: Tool{
				Name:        "rico_campaign_list",
				Description: "List validation campaigns from PostgreSQL (Port 5099), optionally filtered by workspace or status.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"workspace_id": {Type: "string", Description: "Optional workspace UUID filter"},
						"status":       {Type: "string", Description: "Optional status filter", Enum: []string{"CREATED", "ACTIVE", "PAUSED", "COMPLETED", "ABORTED"}},
					},
				},
			},
			Handler: handleCampaignList,
		},
		{
			Tool: Tool{
				Name:        "rico_campaign_get",
				Description: "Fetch a validation campaign by UUID along with its validation runs and state breakdown.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"campaign_id": {Type: "string", Description: "Campaign UUID"},
					},
					Required: []string{"campaign_id"},
				},
			},
			Handler: handleCampaignGet,
		},
		{
			Tool: Tool{
				Name:        "rico_run_list",
				Description: "List validation runs for a campaign with optional state and plugin_id filters.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"campaign_id": {Type: "string", Description: "Campaign UUID"},
						"state":       {Type: "string", Description: "Optional FSM state filter (e.g. COMPLETED, FAILED, CANCELLED)"},
						"plugin_id":   {Type: "string", Description: "Optional plugin ID filter"},
						"limit":       {Type: "integer", Description: "Max records to return (default: 100, max: 500)"},
					},
					Required: []string{"campaign_id"},
				},
			},
			Handler: handleRunList,
		},
		{
			Tool: Tool{
				Name:        "rico_ledger_verify",
				Description: "Cryptographically verify the immutable SHA-256 WORM audit ledger chain (inline window or full chain).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"mode":        {Type: "string", Description: "Verification mode", Enum: []string{"inline", "full"}},
						"window_size": {Type: "integer", Description: "Window or batch size (default: 100, max: 5000)"},
					},
				},
			},
			Handler: handleLedgerVerify,
		},
		{
			Tool: Tool{
				Name:        "rico_ledger_read",
				Description: "Read blocks from the immutable WORM audit ledger chain in PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"from_seq": {Type: "integer", Description: "Starting sequence ID (default: 0)"},
						"limit":    {Type: "integer", Description: "Max blocks to return (default: 25, max: 500)"},
					},
				},
			},
			Handler: handleLedgerRead,
		},
		{
			Tool: Tool{
				Name:        "rico_evidence_dossier",
				Description: "Build and verify an Ed25519-signed Merkle Tree evidence dossier for a validation run.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id":      {Type: "string", Description: "Validation run UUID"},
						"campaign_id": {Type: "string", Description: "Optional campaign UUID override"},
					},
					Required: []string{"run_id"},
				},
			},
			Handler: handleEvidenceDossier,
		},
		{
			Tool: Tool{
				Name:        "rico_detection_providers",
				Description: "List configured SIEM/EDR detection providers and optionally ping their live health status.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"ping": {Type: "boolean", Description: "When true, run PingAll health check across providers"},
					},
				},
			},
			Handler: handleDetectionProviders,
		},
		{
			Tool: Tool{
				Name:        "rico_detection_history",
				Description: "Query persisted SIEM/EDR detection correlation records for a validation run from PostgreSQL (Port 5099).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id": {Type: "string", Description: "Validation run UUID"},
					},
					Required: []string{"run_id"},
				},
			},
			Handler: handleDetectionHistory,
		},
		{
			Tool: Tool{
				Name:        "rico_oast_interactions",
				Description: "Query centralized OAST callback interactions filtered by run_id, nonce, or protocol (http/dns/smtp).",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"run_id":   {Type: "string", Description: "Optional validation run UUID filter"},
						"nonce":    {Type: "string", Description: "Optional OAST nonce filter"},
						"protocol": {Type: "string", Description: "Optional protocol filter", Enum: []string{"http", "dns", "smtp"}},
					},
				},
			},
			Handler: handleOASTInteractions,
		},
		{
			Tool: Tool{
				Name:        "rico_oast_listener_start",
				Description: "Start an OAST callback listener (HTTP, DNS, or SMTP) on the specified bind address.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"protocol":    {Type: "string", Description: "Listener protocol", Enum: []string{"http", "dns", "smtp"}},
						"listen_addr": {Type: "string", Description: "Bind host:port (default: 127.0.0.1:0)"},
					},
					Required: []string{"protocol"},
				},
			},
			Handler: handleOASTListenerStart,
		},
		{
			Tool: Tool{
				Name:        "rico_oast_listener_stop",
				Description: "Stop all active OAST callback listeners.",
				InputSchema: ToolInputSchema{
					Type:       "object",
					Properties: map[string]PropertyDef{},
				},
			},
			Handler: handleOASTListenerStop,
		},
		{
			Tool: Tool{
				Name:        "rico_playbook_info",
				Description: "Inspect a DAG playbook's nodes, dependencies, when-conditions, parameters, and topological execution order.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"playbook_id": {Type: "string", Description: "Playbook ID (e.g. playbook_001_oidc_to_bola)"},
					},
					Required: []string{"playbook_id"},
				},
			},
			Handler: handlePlaybookInfo,
		},
		{
			Tool: Tool{
				Name:        "rico_playbook_validate",
				Description: "Parse, validate schema/safety rules, and verify acyclic topological DAG order for a playbook YAML definition.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"yaml_content": {Type: "string", Description: "Raw YAML content of the playbook"},
					},
					Required: []string{"yaml_content"},
				},
			},
			Handler: handlePlaybookValidate,
		},
		{
			Tool: Tool{
				Name:        "rico_openapi_inspect",
				Description: "Parse an OpenAPI/Swagger JSON or YAML spec, extract operation parameter/body schemas, and map routes to recommended AppSec probes.",
				InputSchema: ToolInputSchema{
					Type: "object",
					Properties: map[string]PropertyDef{
						"spec_content": {Type: "string", Description: "Raw OpenAPI/Swagger JSON or YAML content"},
						"method":       {Type: "string", Description: "Optional HTTP method filter (GET, POST, etc.)"},
						"path_prefix":  {Type: "string", Description: "Optional route path prefix filter (e.g. /api)"},
					},
					Required: []string{"spec_content"},
				},
			},
			Handler: handleOpenAPIInspect,
		},
	}
	tools = append(tools, governanceTools()...)
	tools = append(tools, saasExtTools()...)
	tools = append(tools, webAPIExtTools()...)
	tools = append(tools, continuousOpsTools()...)
	tools = append(tools, pentestPhase1Tools()...)
	tools = append(tools, pentestPhase2Tools()...)
	tools = append(tools, reportingSDLCTools()...)
	return withDefaultToolAnnotations(tools)
}

func boolPtr(b bool) *bool { return &b }

func withDefaultToolAnnotations(list []RegisteredTool) []RegisteredTool {
	for i := range list {
		if list[i].Tool.Annotations != nil {
			continue
		}
		name := list[i].Tool.Name
		role := toolRequiredRole[name]
		readOnly := role == RoleViewer
		destructive := name == "rico_scope_revoke_token" || name == "rico_run_cancel"
		idempotent := readOnly || name == "rico_target_upsert" || name == "rico_scope_revoke_token"
		list[i].Tool.Annotations = &ToolAnnotations{
			ReadOnlyHint:    boolPtr(readOnly),
			DestructiveHint: boolPtr(destructive),
			IdempotentHint:  boolPtr(idempotent),
		}
	}
	return list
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
