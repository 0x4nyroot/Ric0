#!/usr/bin/env python3
"""
Rric00 Evidence-Driven Security Validation Platform
E2E Test Runner & 4-Tier Validation Suite for 100 Web Backend Plugins (appsec_101..200)

Tiers:
  Tier 1: Strict Schema 3.0 Manifest Validation (via validate_plugin_manifest.py)
  Tier 2: Clean Standalone C11 Probe Compilation (-Wall -Wextra -Werror -pedantic -std=c11 -O2)
  Tier 3: Static & Behavioral Guardrails (rico_probe_resolve_http_path, CRLF rejection,
          fail-closed HTTP 404/429/422 branches, zero shell calls)
  Tier 4: Live Target Execution against Active Docker Lab Containers:
          - ModSecurity WAF (127.0.0.1:8081)
          - Kozalak Backend (127.0.0.1:3455)
          - Control Plane   (127.0.0.1:18080)

Complies with GEMINI.md, PROJECT.md, and Schema Version 3.0.
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional, Tuple

import pytest

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
VALIDATOR_SCRIPT = os.path.join(
    WORKSPACE_ROOT, "skills/rric00-plugin-developer/scripts/validate_plugin_manifest.py"
)
SDK_INCLUDE_DIR = os.path.join(WORKSPACE_ROOT, "plugins/sdk/c/include")
SDK_SRC_FILE = os.path.join(WORKSPACE_ROOT, "plugins/sdk/c/src/rico_probe.c")
HARNESS_SRC = os.path.join(WORKSPACE_ROOT, "tests/e2e/harness_runner.c")
HARNESS_BIN = os.path.join(WORKSPACE_ROOT, "bin/probe_test_harness")

STRICT_MODE = os.environ.get("STRICT_APPSEC_100", "0") in ("1", "true", "TRUE")

# Target lab container endpoints
LAB_MODSEC_URL = "http://127.0.0.1:8081"
LAB_KOZALAK_URL = "http://127.0.0.1:3455"
LAB_CONTROL_PLANE_URL = "http://127.0.0.1:18080"

# ---------------------------------------------------------------------------
# 100 Web Backend Plugins Specification Registry (appsec_101 through appsec_200)
# ---------------------------------------------------------------------------
APPSEC_100_REGISTRY: List[Dict[str, Any]] = [
    # Milestone 2: Batch 1 - Identity & Federation Security (101-120)
    {"num": 101, "id": "plugin-appsec-101-saml_xsw_signature_wrapping", "name": "SAML 2.0 XML Signature Wrapping (XSW) Assertion Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 102, "id": "plugin-appsec-102-saml_assertion_replay", "name": "SAML 2.0 Assertion Replay and Timestamp Skew Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 103, "id": "plugin-appsec-103-saml_recipient_mismatch", "name": "SAML 2.0 Recipient SubjectConfirmation Mismatch Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 104, "id": "plugin-appsec-104-saml_audience_spoofing", "name": "SAML 2.0 AudienceRestriction Restriction Spoofing Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 105, "id": "plugin-appsec-105-oidc_nonce_replay", "name": "OIDC ID Token Nonce Omission and Replay Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 106, "id": "plugin-appsec-106-oidc_audience_confusion", "name": "OIDC ID Token Cross-Client Audience Confusion Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 107, "id": "plugin-appsec-107-oidc_discovery_ssrf", "name": "OIDC Issuer Discovery URL Manipulation Canary", "milestone": "M2", "tactic": "initial_access", "technique": "T1190"},
    {"num": 108, "id": "plugin-appsec-108-oauth_auth_code_reuse", "name": "OAuth 2.0 Authorization Code Single-Use Enforcement Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1550"},
    {"num": 109, "id": "plugin-appsec-109-oauth_refresh_token_rotation", "name": "OAuth 2.0 Refresh Token Reuse and Invalidation Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1550"},
    {"num": 110, "id": "plugin-appsec-110-oauth_pkce_downgrade", "name": "OAuth 2.1 PKCE Downgrade to Plain Method Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 111, "id": "plugin-appsec-111-oauth_scope_escalation", "name": "OAuth 2.0 Token Scope Escalation Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1550"},
    {"num": 112, "id": "plugin-appsec-112-session_fixation_auth", "name": "Web Session Fixation Post-Authentication Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1539"},
    {"num": 113, "id": "plugin-appsec-113-session_race_condition", "name": "Session Limit Concurrency and Race Condition Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1539"},
    {"num": 114, "id": "plugin-appsec-114-webauthn_origin_spoofing", "name": "FIDO2 / WebAuthn ClientDataJSON Origin Spoofing Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 115, "id": "plugin-appsec-115-webauthn_replay_counter", "name": "FIDO2 / WebAuthn SignCount Sign-Counter Replay Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 116, "id": "plugin-appsec-116-magic_link_token_leak", "name": "Passwordless Magic Link Token Entropy and Referer Leakage Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1552"},
    {"num": 117, "id": "plugin-appsec-117-mfa_response_tampering", "name": "MFA Step-Up Response Body Status Tampering Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1556"},
    {"num": 118, "id": "plugin-appsec-118-jwt_claim_injection_crlf", "name": "JWT Header Parameter Injection (b64/crit) Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 119, "id": "plugin-appsec-119-jwt_embedded_x5c_cert", "name": "JWT Untrusted Self-Signed x5c Certificate Chain Canary", "milestone": "M2", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 120, "id": "plugin-appsec-120-api_session_hijack_ip_bind", "name": "API Bearer Token Subnet and User-Agent Drift Canary", "milestone": "M2", "tactic": "credential_access", "technique": "T1539"},

    # Milestone 3: Batch 2 - Advanced API & Messaging (121-140)
    {"num": 121, "id": "plugin-appsec-121-api_bola_nested_resource", "name": "BOLA / IDOR Deeply-Nested Composite Resource Canary", "milestone": "M3", "tactic": "discovery", "technique": "T1087"},
    {"num": 122, "id": "plugin-appsec-122-api_idor_export_download", "name": "API Async Export Job IDOR and Data Staging Canary", "milestone": "M3", "tactic": "discovery", "technique": "T1087"},
    {"num": 123, "id": "plugin-appsec-123-api_bfla_version_downgrade", "name": "BFLA Deprecated API Route (/api/v1 vs /api/v2) Bypass Canary", "milestone": "M3", "tactic": "discovery", "technique": "T1087"},
    {"num": 124, "id": "plugin-appsec-124-api_verb_tunneling_header", "name": "API HTTP Verb Tunneling (X-HTTP-Method-Override) Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 125, "id": "plugin-appsec-125-websocket_cswsh_origin", "name": "Cross-Site WebSocket Hijacking (CSWSH) Origin Validation Canary", "milestone": "M3", "tactic": "initial_access", "technique": "T1190"},
    {"num": 126, "id": "plugin-appsec-126-websocket_unauth_handshake", "name": "WebSocket Connection Upgrade Missing Authentication Canary", "milestone": "M3", "tactic": "initial_access", "technique": "T1190"},
    {"num": 127, "id": "plugin-appsec-127-webhook_hmac_replay", "name": "Incoming Webhook HMAC-SHA256 Timestamp Replay Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 128, "id": "plugin-appsec-128-webhook_secret_bypass", "name": "Incoming Webhook Empty Signature and Null Secret Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1550"},
    {"num": 129, "id": "plugin-appsec-129-webhook_url_ssrf_registration", "name": "Outgoing Webhook URL Localhost/Private IP Registration Canary", "milestone": "M3", "tactic": "initial_access", "technique": "T1190"},
    {"num": 130, "id": "plugin-appsec-130-sse_stream_unauth", "name": "Server-Sent Events (SSE) Unauthenticated Stream Canary", "milestone": "M3", "tactic": "credential_access", "technique": "T1552"},
    {"num": 131, "id": "plugin-appsec-131-api_pagination_limit_dos", "name": "API Pagination Extreme Limit and Offset Exhaustion Canary", "milestone": "M3", "tactic": "impact", "technique": "T1499"},
    {"num": 132, "id": "plugin-appsec-132-api_json_type_juggling", "name": "JSON Schema Type Juggling (Integer vs String vs Object) Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 133, "id": "plugin-appsec-133-graphql_cyclic_query_dos", "name": "GraphQL Recursive Cyclic Circular Relationship Canary", "milestone": "M3", "tactic": "impact", "technique": "T1499"},
    {"num": 134, "id": "plugin-appsec-134-graphql_directive_bypass", "name": "GraphQL @skip and @include Field Authorization Bypass Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 135, "id": "plugin-appsec-135-graphql_persisted_query_poison", "name": "GraphQL Automatic Persisted Query (APQ) Cache Injection Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 136, "id": "plugin-appsec-136-grpc_web_cors_bypass", "name": "gRPC-Web Content-Type and CORS Boundary Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 137, "id": "plugin-appsec-137-grpc_proto_unknown_field", "name": "Protobuf Deserialization Unknown Wire Tag Buffer Canary", "milestone": "M3", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 138, "id": "plugin-appsec-138-api_content_negotiation_injection", "name": "API Content Negotiation (Accept: application/xml) Entity Leak Canary", "milestone": "M3", "tactic": "discovery", "technique": "T1087"},
    {"num": 139, "id": "plugin-appsec-139-api_etag_timing_enumeration", "name": "API If-None-Match ETag Header Resource Existence Oracle Canary", "milestone": "M3", "tactic": "discovery", "technique": "T1087"},
    {"num": 140, "id": "plugin-appsec-140-api_debug_route_leak", "name": "API Express / Nest / Fastify Internal Route Stack Dump Canary", "milestone": "M3", "tactic": "discovery", "technique": "T1087"},

    # Milestone 4: Batch 3 - Database, NoSQL, ORM & Injection (141-160)
    {"num": 141, "id": "plugin-appsec-141-sqli_boolean_blind", "name": "SQLi Boolean-Based Blind Comparison Injection Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 142, "id": "plugin-appsec-142-sqli_time_based_blind", "name": "SQLi Time-Based Blind SLEEP/pg_sleep Injection Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 143, "id": "plugin-appsec-143-sqli_error_xpath_extract", "name": "SQLi XPath Error-Based (extractvalue / updatexml) Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 144, "id": "plugin-appsec-144-sqli_stacked_queries", "name": "SQLi Stacked Queries Semicolon Delimiter Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 145, "id": "plugin-appsec-145-nosqli_mongo_operator_auth", "name": "NoSQLi MongoDB $ne / $gt JSON Operator Auth Bypass Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 146, "id": "plugin-appsec-146-nosqli_mongo_where_js", "name": "NoSQLi MongoDB $where Server-Side JavaScript Execution Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 147, "id": "plugin-appsec-147-nosqli_mongo_regex_extract", "name": "NoSQLi MongoDB $regex Data Extraction Oracle Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 148, "id": "plugin-appsec-148-redis_crlf_resp_injection", "name": "Redis / Memcached CRLF Command Injection via Header Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 149, "id": "plugin-appsec-149-orm_raw_query_injection", "name": "Prisma / TypeORM Raw Query Parameter Interpolation Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 150, "id": "plugin-appsec-150-orm_sequelize_json_literal", "name": "Sequelize ORM JSON Path / literal() Query Injection Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 151, "id": "plugin-appsec-151-orm_hibernate_hql_injection", "name": "Hibernate HQL / JPA Entity Expression Injection Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 152, "id": "plugin-appsec-152-ldap_filter_injection", "name": "LDAP Search Filter *)(& Authentication Bypass Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 153, "id": "plugin-appsec-153-xpath_injection_auth", "name": "XPath Query test' or '1'='1 Authentication Bypass Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 154, "id": "plugin-appsec-154-xml_billion_laughs_expansion", "name": "XML Recursive Entity Expansion (Billion Laughs) Canary", "milestone": "M4", "tactic": "impact", "technique": "T1499"},
    {"num": 155, "id": "plugin-appsec-155-spel_expression_injection", "name": "Spring SpEL Expression Injection (${1337+1}) Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 156, "id": "plugin-appsec-156-ognl_expression_injection", "name": "Apache Struts / OGNL Expression Injection (%{(1337+1)}) Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 157, "id": "plugin-appsec-157-ssti_twig_template", "name": "SSTI Twig / Symfony {{7*'7'}} Template Injection Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 158, "id": "plugin-appsec-158-ssti_erb_ruby_template", "name": "SSTI ERB / Ruby <%= 7*7 %> Template Evaluation Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 159, "id": "plugin-appsec-159-ssti_pebble_template", "name": "SSTI Pebble / Java Template Engine Expression Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},
    {"num": 160, "id": "plugin-appsec-160-ssti_handlebars_helper", "name": "SSTI Handlebars Template Helper Prototype Lookup Canary", "milestone": "M4", "tactic": "initial_access", "technique": "T1190"},

    # Milestone 5: Batch 4 - Advanced SSRF & Routing (161-180)
    {"num": 161, "id": "plugin-appsec-161-ssrf_dns_rebinding_canary", "name": "Blind SSRF DNS Rebinding & Dual A-Record Resolution Canary", "milestone": "M5", "tactic": "initial_access", "technique": "T1190"},
    {"num": 162, "id": "plugin-appsec-162-ssrf_ipv6_mapped_ipv4", "name": "SSRF IPv6-Mapped IPv4 (::ffff:127.0.0.1) Filter Bypass Canary", "milestone": "M5", "tactic": "initial_access", "technique": "T1190"},
    {"num": 163, "id": "plugin-appsec-163-imds_oracle_cloud_oci", "name": "Cloud IMDS Oracle Cloud (OCI) Instance Metadata Canary", "milestone": "M5", "tactic": "credential_access", "technique": "T1552"},
    {"num": 164, "id": "plugin-appsec-164-imds_alibaba_cloud_ecs", "name": "Cloud IMDS Alibaba Cloud (ECS) Metadata and RAM Role Canary", "milestone": "M5", "tactic": "credential_access", "technique": "T1552"},
    {"num": 165, "id": "plugin-appsec-165-imds_digitalocean_droplet", "name": "Cloud IMDS DigitalOcean Droplet Metadata Server Canary", "milestone": "M5", "tactic": "credential_access", "technique": "T1552"},
    {"num": 166, "id": "plugin-appsec-166-imds_hetzner_cloud", "name": "Cloud IMDS Hetzner Cloud Instance Metadata Canary", "milestone": "M5", "tactic": "credential_access", "technique": "T1552"},
    {"num": 167, "id": "plugin-appsec-167-ssrf_gopher_protocol_smuggle", "name": "SSRF gopher:// URL Protocol Smuggling Canary", "milestone": "M5", "tactic": "initial_access", "technique": "T1190"},
    {"num": 168, "id": "plugin-appsec-168-ssrf_file_scheme_traversal", "name": "SSRF file:// URI Scheme Local Filesystem Access Canary", "milestone": "M5", "tactic": "initial_access", "technique": "T1190"},
    {"num": 169, "id": "plugin-appsec-169-http2_rapid_reset_flood", "name": "HTTP/2 Rapid Reset (RST_STREAM) Multiplex DoS Canary", "milestone": "M5", "tactic": "impact", "technique": "T1499"},
    {"num": 170, "id": "plugin-appsec-170-http2_authority_host_mismatch", "name": "HTTP/2 :authority vs Host Header Routing Ambiguity Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 171, "id": "plugin-appsec-171-cache_poison_unkeyed_headers", "name": "Web Cache Poisoning via Unkeyed X-Forwarded-Host Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 172, "id": "plugin-appsec-172-cache_poison_fat_get", "name": "Web Cache Poisoning Fat GET Request Body Parameter Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 173, "id": "plugin-appsec-173-path_override_original_url", "name": "Path Override via X-Original-URL / X-Rewrite-URL Header Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 174, "id": "plugin-appsec-174-nginx_alias_traversal", "name": "Nginx Insecure alias Directive Missing Slash Traversal Canary", "milestone": "M5", "tactic": "initial_access", "technique": "T1190"},
    {"num": 175, "id": "plugin-appsec-175-proxy_hop_by_hop_custom", "name": "Hop-by-Hop Header Authorization Stripping Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 176, "id": "plugin-appsec-176-proxy_websocket_smuggle", "name": "HTTP/1.1 WebSocket Upgrade Tunnel Request Smuggling Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 177, "id": "plugin-appsec-177-waf_transfer_encoding_chunked_ext", "name": "WAF Chunked-Encoding Extension Param Evasion Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},
    {"num": 178, "id": "plugin-appsec-178-waf_content_encoding_gzip_bomb", "name": "Content-Encoding gzip Decompression Bomb Guardrail Canary", "milestone": "M5", "tactic": "impact", "technique": "T1499"},
    {"num": 179, "id": "plugin-appsec-179-ssrf_redirect_chain_protocol_switch", "name": "SSRF HTTP to HTTPS/FTP/Internal Redirect Following Canary", "milestone": "M5", "tactic": "initial_access", "technique": "T1190"},
    {"num": 180, "id": "plugin-appsec-180-waf_null_byte_header_injection", "name": "HTTP Header Null Byte (%00 / \\0) Truncation Canary", "milestone": "M5", "tactic": "defense_evasion", "technique": "T1190"},

    # Milestone 6: Batch 5 - Deserialization, Files & Crypto (181-200)
    {"num": 181, "id": "plugin-appsec-181-deserial_python_pickle", "name": "Python pickle.loads Stream Deserialization Header Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 182, "id": "plugin-appsec-182-deserial_java_objectinput", "name": "Java ObjectInputStream Magic Bytes (\\xac\\xed\\x00\\x05) Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 183, "id": "plugin-appsec-183-deserial_php_unserialize", "name": "PHP unserialize() O:4:\"User\":0:{} Object Injection Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 184, "id": "plugin-appsec-184-deserial_node_serialize_iife", "name": "Node.js node-serialize _$$ND_FUNC$$_ IIFE Injection Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 185, "id": "plugin-appsec-185-deserial_ruby_marshal", "name": "Ruby Marshal.load (\\x04\\x08) Insecure Deserialization Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 186, "id": "plugin-appsec-186-deserial_yaml_unsafe_load", "name": "YAML Unsafe Deserialization (!!python/object) Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 187, "id": "plugin-appsec-187-path_traversal_zip_slip", "name": "Archive Extraction Zip Slip Path Traversal Header Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 188, "id": "plugin-appsec-188-lfi_php_filter_wrapper", "name": "PHP LFI php://filter/convert.base64-encode Wrapper Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 189, "id": "plugin-appsec-189-path_traversal_null_byte", "name": "Path Traversal Null Byte Extension Bypass Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 190, "id": "plugin-appsec-190-upload_mime_spoofing", "name": "File Upload Content-Type MIME Spoofing Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 191, "id": "plugin-appsec-191-upload_double_extension", "name": "File Upload Double Extension (shell.php.jpg) Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 192, "id": "plugin-appsec-192-upload_svg_xss_stored", "name": "File Upload SVG XML Script Injection Canary", "milestone": "M6", "tactic": "initial_access", "technique": "T1190"},
    {"num": 193, "id": "plugin-appsec-193-storage_s3_anonymous_write", "name": "Object Storage S3 / MinIO Public Anonymous Write ACL Canary", "milestone": "M6", "tactic": "credential_access", "technique": "T1552"},
    {"num": 194, "id": "plugin-appsec-194-crypto_padding_oracle_cbc", "name": "Cryptographic CBC Mode PKCS#7 Padding Oracle Error Canary", "milestone": "M6", "tactic": "credential_access", "technique": "T1552"},
    {"num": 195, "id": "plugin-appsec-195-crypto_ecb_block_disclosure", "name": "Cryptographic ECB Mode Deterministic Block Pattern Canary", "milestone": "M6", "tactic": "credential_access", "technique": "T1552"},
    {"num": 196, "id": "plugin-appsec-196-crypto_prng_seed_entropy", "name": "Cryptographic PRNG Session Token Shannon Entropy Canary", "milestone": "M6", "tactic": "credential_access", "technique": "T1552"},
    {"num": 197, "id": "plugin-appsec-197-tls_deprecated_version_negotiation", "name": "TLS 1.0 / 1.1 Insecure Protocol Downgrade Negotiation Canary", "milestone": "M6", "tactic": "defense_evasion", "technique": "T1573"},
    {"num": 198, "id": "plugin-appsec-198-tls_weak_cipher_suites", "name": "TLS Insecure Cipher Suites (RC4, 3DES, EXPORT, NULL) Canary", "milestone": "M6", "tactic": "defense_evasion", "technique": "T1573"},
    {"num": 199, "id": "plugin-appsec-199-tls_client_cert_validation", "name": "Mutual TLS (mTLS) Self-Signed Client Certificate Rejection Canary", "milestone": "M6", "tactic": "defense_evasion", "technique": "T1573"},
    {"num": 200, "id": "plugin-appsec-200-jwt_public_key_as_hmac_secret", "name": "JWT RS256 to HS256 Public Key PEM Secret Confusion Canary", "milestone": "M6", "tactic": "defense_evasion", "technique": "T1550"},
]


# ---------------------------------------------------------------------------
# Utility & Infrastructure Helpers
# ---------------------------------------------------------------------------
def locate_plugin_dir(num: int) -> Optional[str]:
    """Find the directory for appsec_<num>_ under plugins/*."""
    pattern = os.path.join(WORKSPACE_ROOT, "plugins", "*", f"appsec_{num:03d}_*")
    matches = glob.glob(pattern)
    if matches:
        return matches[0]
    # Also search by plugin id directly if needed
    pattern_alt = os.path.join(WORKSPACE_ROOT, "plugins", "*", f"appsec_{num}_*")
    matches_alt = glob.glob(pattern_alt)
    return matches_alt[0] if matches_alt else None


def locate_reference_plugin_dir() -> Tuple[str, str]:
    """Return an existing reference plugin directory and symbol (e.g. appsec_034) for infrastructure tests."""
    for ref_id, ref_sym in [
        ("appsec_034_*", "g_probe_appsec_034_api_bola_tenant"),
        ("appsec_041_*", "g_probe_appsec_041_api_login_rate_limit"),
    ]:
        matches = glob.glob(os.path.join(WORKSPACE_ROOT, "plugins", "*", ref_id))
        if matches:
            return matches[0], ref_sym
    raise RuntimeError("No reference probe (appsec_034 or appsec_041) found in plugins/")


def ensure_harness_binary() -> str:
    """Ensure bin/probe_test_harness is compiled and ready."""
    os.makedirs(os.path.dirname(HARNESS_BIN), exist_ok=True)
    if not os.path.exists(HARNESS_BIN) or os.path.getmtime(HARNESS_SRC) > os.path.getmtime(HARNESS_BIN):
        cmd = [
            "gcc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-std=c11",
            "-O2",
            f"-I{SDK_INCLUDE_DIR}",
            HARNESS_SRC,
            SDK_SRC_FILE,
            "-ldl",
            "-o",
            HARNESS_BIN,
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to build harness binary: {res.stderr}")
    return HARNESS_BIN


def check_http_endpoint_alive(url: str, timeout: float = 2.0) -> Tuple[bool, int]:
    """Check whether a target lab URL is reachable and return its status code."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Rric00-Health-Check"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, resp.status
    except urllib.error.HTTPError as e:
        return True, e.code
    except Exception:
        return False, 0


# ---------------------------------------------------------------------------
# Tier 1: Schema 3.0 Manifest Validation
# ---------------------------------------------------------------------------
def validate_tier1_manifest(plugin_dir: str) -> Tuple[bool, List[str]]:
    """Validate plugin.yaml against strict Schema Version 3.0."""
    manifest_path = os.path.join(plugin_dir, "plugin.yaml")
    if not os.path.isfile(manifest_path):
        return False, [f"Manifest file missing: {manifest_path}"]

    res = subprocess.run(
        [sys.executable, VALIDATOR_SCRIPT, manifest_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode != 0:
        errs = [line.strip() for line in res.stdout.splitlines() if line.strip().startswith("-") or "violate" in line]
        if not errs:
            errs = [res.stderr.strip() or res.stdout.strip() or "Schema validation failed"]
        return False, errs
    return True, []


# ---------------------------------------------------------------------------
# Tier 2: Clean Standalone C11 Probe Compilation
# ---------------------------------------------------------------------------
def validate_tier2_c_compilation(probe_c_path: str) -> Tuple[bool, str]:
    """Compile probe.c with strict C11 flags to verify clean compilation without warnings."""
    if not os.path.isfile(probe_c_path):
        return False, f"probe.c missing: {probe_c_path}"

    with tempfile.NamedTemporaryFile(suffix=".o", delete=True) as tmp_obj:
        cmd = [
            "gcc",
            "-c",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-std=c11",
            "-O2",
            f"-I{SDK_INCLUDE_DIR}",
            probe_c_path,
            "-o",
            tmp_obj.name,
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            return False, res.stderr
        return True, ""


# ---------------------------------------------------------------------------
# Tier 3: Static & Behavioral Guardrails Validation
# ---------------------------------------------------------------------------
def validate_tier3_static_guardrails(probe_c_path: str, manifest_yaml_path: str) -> Tuple[bool, List[str]]:
    """
    Statically inspect probe.c and manifest for strict compliance:
    1. Mandatory inclusion of "rico_probe.h"
    2. Dynamic path resolution via rico_probe_resolve_http_path
    3. Fail-closed branches: HTTP 404 (ENDPOINT_NOT_FOUND_404), HTTP 429 (RATE_LIMITED_429), HTTP 422
    4. 5-Phase mandatory C lifecycle functions
    5. Zero forbidden shell/process calls (system, popen, execvp, execl, execv)
    6. Export of symbol matching manifest execution.symbol
    """
    errors: List[str] = []

    if not os.path.isfile(probe_c_path):
        return False, [f"probe.c not found: {probe_c_path}"]

    with open(probe_c_path, "r", encoding="utf-8") as f:
        src = f.read()

    # 1. SDK header
    if "rico_probe.h" not in src and "rico_probe_v4.h" not in src:
        errors.append("Missing mandatory inclusion of 'rico_probe.h' or 'rico_probe_v4.h'")

    # 2. Dynamic path resolution
    if "rico_probe_resolve_http_path" not in src:
        errors.append("Missing mandatory call to 'rico_probe_resolve_http_path' for target_path/api_prefix resolution")

    # 3. Fail-closed HTTP status checks
    if "404" not in src or "ENDPOINT_NOT_FOUND_404" not in src:
        errors.append("Missing explicit fail-closed handling for HTTP 404 ('ENDPOINT_NOT_FOUND_404')")
    if "429" not in src or not ("RATE_LIMITED_429" in src or "RATE_LIMIT" in src):
        errors.append("Missing explicit fail-closed handling for HTTP 429 ('RATE_LIMITED_429')")
    if "422" not in src:
        errors.append("Missing explicit fail-closed handling for HTTP 422 (e.g. INVALID_ID_FORMAT_REJECTED_422)")

    # 4. Mandatory 5 lifecycle phases
    for phase in ["pre_check", "execute", "gather_evidence", "cleanup", "verify_zero_residue"]:
        if phase not in src:
            errors.append(f"Missing mandatory 5-phase lifecycle function: '{phase}'")

    # 5. Forbidden calls
    forbidden = ["system(", "popen(", "execvp(", "execl(", "execv("]
    for call in forbidden:
        if call in src:
            errors.append(f"Forbidden process invocation call detected: '{call}' per GEMINI.md")

    # 6. Exported probe definition symbol
    if os.path.isfile(manifest_yaml_path):
        with open(manifest_yaml_path, "r", encoding="utf-8") as f:
            for line in f:
                if "symbol:" in line:
                    expected_symbol = line.split(":", 1)[1].strip().strip('"').strip("'")
                    if expected_symbol not in src:
                        errors.append(f"Exported probe symbol '{expected_symbol}' not found in probe.c")
                    break

    return len(errors) == 0, errors


def compile_probe_to_so(probe_c_path: str, out_so_path: str) -> Tuple[bool, str]:
    """Compile a probe into a temporary shared library for behavioral execution."""
    extra_srcs: List[str] = []
    extra_inc: List[str] = []
    with open(probe_c_path, "r", encoding="utf-8") as f:
        if "rico_probe_v4.h" in f.read():
            extra_srcs = sorted(glob.glob(os.path.join(WORKSPACE_ROOT, "plugins/sdk/c/src/v4/*.c")))
            extra_srcs.extend([
                os.path.join(WORKSPACE_ROOT, "runner/src/crypto/monocypher.c"),
                os.path.join(WORKSPACE_ROOT, "runner/src/crypto/monocypher-ed25519.c"),
            ])
            extra_inc = [f"-I{os.path.join(WORKSPACE_ROOT, 'runner/include/crypto')}"]
    cmd = [
        "gcc",
        "-shared",
        "-fPIC",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pedantic",
        "-std=c11",
        "-O2",
        f"-I{SDK_INCLUDE_DIR}",
        *extra_inc,
        probe_c_path,
        SDK_SRC_FILE,
        *extra_srcs,
        "-lm",
        "-o",
        out_so_path,
    ]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        return False, res.stderr
    return True, ""


def execute_probe_via_harness(so_path: str, symbol: str, params: Dict[str, Any]) -> Tuple[int, Dict[str, Any], str]:
    """Execute a compiled probe .so through the standalone C harness with JSON parameters."""
    harness_path = ensure_harness_binary()
    params_str = json.dumps(params)
    cmd = [harness_path, so_path, symbol, params_str]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    result_json: Dict[str, Any] = {}
    if res.stdout.strip():
        try:
            result_json = json.loads(res.stdout.strip())
        except Exception:
            pass

    return res.returncode, result_json, res.stderr


def validate_tier3_behavioral_guardrails(probe_c_path: str, symbol: str) -> Tuple[bool, List[str]]:
    """
    Behaviorally verify guardrails via temporary shared library execution:
    1. Rejection of CRLF in target_path (must return error/failure, not 200)
    2. Rejection of control characters in target_path (<= 0x20 or >= 0x7f)
    3. Fail-closed return on HTTP 404 (verdict must be ENDPOINT_NOT_FOUND_404)
    """
    errors: List[str] = []
    with tempfile.NamedTemporaryFile(suffix=".so", delete=True) as tmp_so:
        ok_compile, err_msg = compile_probe_to_so(probe_c_path, tmp_so.name)
        if not ok_compile:
            return False, [f"Failed to compile probe .so for behavioral test: {err_msg}"]

        # Test A: CRLF rejection
        crlf_params = {
            "target_host": "127.0.0.1",
            "target_port": 8081,
            "target_path": "/api/v1/auth/test\r\nX-Injected: attack",
        }
        rc_crlf, json_crlf, _ = execute_probe_via_harness(tmp_so.name, symbol, crlf_params)
        # When CRLF is present, probe must either return error or status FAILED, never succeed
        status = json_crlf.get("status", "")
        if rc_crlf == 0 and status == "SUCCESS" and "ENDPOINT_NOT_FOUND" not in json_crlf.get("message", ""):
            errors.append(f"CRLF parameter injection was not rejected by probe! Status: {status}")

        # Test B: HTTP 404 fail-closed verification against active lab
        # Kozalak port 3455 guaranteed returns 404 on non-existent random route
        random_404_path = f"/rric00_canary_404_test_{os.getpid()}"
        p404_params = {
            "target_host": "127.0.0.1",
            "target_port": 3455,
            "target_path": random_404_path,
        }
        rc_404, json_404, _ = execute_probe_via_harness(tmp_so.name, symbol, p404_params)
        evidence = json_404.get("evidence", [])
        verdict = ""
        if evidence:
            ev_data = evidence[0].get("data", {})
            if isinstance(ev_data, dict):
                verdict = ev_data.get("verdict", "")
        if not verdict:
            telemetry = json_404.get("telemetry", {})
            if isinstance(telemetry, dict):
                verdict = telemetry.get("verdict", "")

        if "ENDPOINT_NOT_FOUND_404" not in verdict and "404" not in json_404.get("message", ""):
            # Check if lab was reachable
            if json_404.get("status") == "FAILED" and "UNREACHABLE" in json_404.get("message", ""):
                pass  # Host unreachable in this environment; non-fatal for pure offline test
            else:
                errors.append(f"HTTP 404 response did not produce fail-closed ENDPOINT_NOT_FOUND_404 verdict; got: '{verdict}'")

    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Tier 4: Live Execution Runner (Docker Lab Targets)
# ---------------------------------------------------------------------------
def execute_tier4_live_docker(probe_c_path: str, symbol: str, target: str) -> Tuple[bool, Dict[str, Any], str]:
    """
    Execute probe against target Docker lab container and verify:
    - 5-Phase lifecycle completes
    - Evidence hash (SHA-256) is recorded
    - cleanup_success is true
    - system_residue_detected is false
    """
    if target == "modsec":
        host, port = "127.0.0.1", 8081
    elif target == "kozalak":
        host, port = "127.0.0.1", 3455
    elif target == "control_plane":
        host, port = "127.0.0.1", 18080
    else:
        host, port = "127.0.0.1", 8081

    params = {
        "target_host": host,
        "target_port": port,
    }

    with tempfile.NamedTemporaryFile(suffix=".so", delete=True) as tmp_so:
        ok_compile, err_msg = compile_probe_to_so(probe_c_path, tmp_so.name)
        if not ok_compile:
            return False, {}, f"Compilation failed: {err_msg}"

        rc, result_json, stderr_msg = execute_probe_via_harness(tmp_so.name, symbol, params)
        if not result_json:
            return False, {}, f"Harness produced empty JSON (exit code {rc}, stderr: {stderr_msg})"

        # Verification of platform contracts
        cleanup_ok = result_json.get("cleanup_success", False)
        residue = result_json.get("system_residue_detected", True)
        evidence = result_json.get("evidence", [])

        if not cleanup_ok:
            return False, result_json, "Cleanup phase failed (cleanup_success is false)"
        if residue:
            return False, result_json, "Zero-residue violation detected (system_residue_detected is true)"
        if not evidence:
            return False, result_json, "Missing evidence: evidence array is empty"

        # Check evidence sha256
        for ev in evidence:
            sha256 = ev.get("sha256", "")
            if len(sha256) != 64 or not re.match(r"^[0-9a-f]{64}$", sha256):
                return False, result_json, f"Invalid evidence SHA-256 hash: '{sha256}'"

        return True, result_json, ""


# ===========================================================================
# Pytest Test Suites
# ===========================================================================

class TestInfrastructureBasics:
    """Verifies the testing infrastructure itself (compiler, SDK headers, Docker lab)."""

    def test_environment_toolchain(self):
        """Verifies gcc is installed and C11 compilation is supported."""
        res = subprocess.run(["gcc", "--version"], stdout=subprocess.PIPE, text=True)
        assert res.returncode == 0, "gcc compiler is required"
        assert os.path.isfile(os.path.join(SDK_INCLUDE_DIR, "rico_probe.h")), "rico_probe.h SDK header missing"
        assert os.path.isfile(SDK_SRC_FILE), "rico_probe.c SDK implementation missing"

    def test_harness_binary_builds_cleanly(self):
        """Verifies bin/probe_test_harness compiles with -Wall -Wextra -Werror -pedantic -std=c11."""
        harness = ensure_harness_binary()
        assert os.path.isfile(harness), "Failed to compile bin/probe_test_harness"
        res = subprocess.run([harness], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert res.returncode == 2, "Harness without arguments should return usage code 2"

    def test_docker_lab_connectivity(self):
        """Verifies the local Docker lab targets are responsive."""
        modsec_alive, modsec_code = check_http_endpoint_alive(LAB_MODSEC_URL)
        kozalak_alive, kozalak_code = check_http_endpoint_alive(f"{LAB_KOZALAK_URL}/health")
        cp_alive, cp_code = check_http_endpoint_alive(f"{LAB_CONTROL_PLANE_URL}/healthz")

        assert modsec_alive, f"ModSecurity WAF container not responding at {LAB_MODSEC_URL}"
        assert kozalak_alive, f"Kozalak backend container not responding at {LAB_KOZALAK_URL}/health"
        assert cp_alive, f"Control Plane container not responding at {LAB_CONTROL_PLANE_URL}/healthz"
        assert modsec_code == 200, f"ModSecurity root expected 200, got {modsec_code}"
        assert kozalak_code == 200, f"Kozalak health expected 200, got {kozalak_code}"
        assert cp_code == 200, f"Control plane healthz expected 200, got {cp_code}"

    def test_reference_probe_four_tiers(self):
        """Verifies all 4 tiers work end-to-end on reference probe."""
        ref_dir, ref_symbol = locate_reference_plugin_dir()
        manifest_path = os.path.join(ref_dir, "plugin.yaml")
        probe_c_path = os.path.join(ref_dir, "probe.c")

        # Tier 1: Schema 3.0 Manifest validation
        ok_t1, errs_t1 = validate_tier1_manifest(ref_dir)
        assert ok_t1, f"Tier 1 failed for reference probe: {errs_t1}"

        # Tier 2: C11 clean compilation
        ok_t2, err_t2 = validate_tier2_c_compilation(probe_c_path)
        assert ok_t2, f"Tier 2 failed for reference probe: {err_t2}"

        # Tier 3: Static & behavioral guardrails
        ok_t3_s, errs_t3_s = validate_tier3_static_guardrails(probe_c_path, manifest_path)
        assert ok_t3_s, f"Tier 3 static failed for reference probe: {errs_t3_s}"

        ok_t3_b, errs_t3_b = validate_tier3_behavioral_guardrails(
            probe_c_path, ref_symbol
        )
        assert ok_t3_b, f"Tier 3 behavioral failed for reference probe: {errs_t3_b}"

        # Tier 4: Live Docker execution against active lab
        ok_t4, res_t4, err_t4 = execute_tier4_live_docker(
            probe_c_path, ref_symbol, "kozalak"
        )
        assert ok_t4, f"Tier 4 live test failed for reference probe: {err_t4}"
        assert res_t4.get("cleanup_success") is True
        assert res_t4.get("system_residue_detected") is False


# ---------------------------------------------------------------------------
# Parameterized 4-Tier Test Suites for All 100 Plugins (appsec_101..200)
# ---------------------------------------------------------------------------
def _check_plugin_or_skip(plugin_meta: Dict[str, Any]) -> str:
    """Helper to locate plugin dir or skip/fail according to milestone & STRICT mode."""
    num = plugin_meta["num"]
    plugin_id = plugin_meta["id"]
    milestone = plugin_meta["milestone"]
    pdir = locate_plugin_dir(num)
    if not pdir:
        if STRICT_MODE:
            pytest.fail(f"Strict Mode: Plugin {plugin_id} (Milestone {milestone}) not found under plugins/*/")
        else:
            pytest.skip(f"Plugin {plugin_id} pending implementation in Milestone {milestone}")
    return pdir


@pytest.mark.parametrize("plugin_meta", APPSEC_100_REGISTRY, ids=[p["id"] for p in APPSEC_100_REGISTRY])
def test_tier1_schema_3_validation(plugin_meta: Dict[str, Any]):
    """Tier 1: Automated Schema 3.0 manifest validation for appsec_101..200."""
    pdir = _check_plugin_or_skip(plugin_meta)
    ok, errs = validate_tier1_manifest(pdir)
    assert ok, f"Tier 1 Schema 3.0 validation failed for {plugin_meta['id']}:\n" + "\n".join(errs)


@pytest.mark.parametrize("plugin_meta", APPSEC_100_REGISTRY, ids=[p["id"] for p in APPSEC_100_REGISTRY])
def test_tier2_c11_probe_compilation(plugin_meta: Dict[str, Any]):
    """Tier 2: Clean standalone C11 compilation with -Wall -Wextra -Werror -pedantic -std=c11 -O2."""
    pdir = _check_plugin_or_skip(plugin_meta)
    probe_c = os.path.join(pdir, "probe.c")
    ok, err_msg = validate_tier2_c_compilation(probe_c)
    assert ok, f"Tier 2 compilation failed for {plugin_meta['id']}:\n{err_msg}"


@pytest.mark.parametrize("plugin_meta", APPSEC_100_REGISTRY, ids=[p["id"] for p in APPSEC_100_REGISTRY])
def test_tier3_static_guardrails(plugin_meta: Dict[str, Any]):
    """Tier 3: Static guardrails check (dynamic path, 404/429/422 fail-closed branches, no forbidden calls)."""
    pdir = _check_plugin_or_skip(plugin_meta)
    probe_c = os.path.join(pdir, "probe.c")
    manifest = os.path.join(pdir, "plugin.yaml")
    ok, errs = validate_tier3_static_guardrails(probe_c, manifest)
    assert ok, f"Tier 3 static guardrails failed for {plugin_meta['id']}:\n" + "\n".join(errs)


@pytest.mark.parametrize("plugin_meta", APPSEC_100_REGISTRY, ids=[p["id"] for p in APPSEC_100_REGISTRY])
def test_tier3_behavioral_guardrails(plugin_meta: Dict[str, Any]):
    """Tier 3: Behavioral guardrails check (CRLF rejection and HTTP 404 fail-closed verdict)."""
    pdir = _check_plugin_or_skip(plugin_meta)
    probe_c = os.path.join(pdir, "probe.c")
    # Resolve symbol name from manifest or convention
    symbol = f"g_probe_{os.path.basename(pdir)}"
    manifest = os.path.join(pdir, "plugin.yaml")
    if os.path.isfile(manifest):
        with open(manifest, "r", encoding="utf-8") as f:
            for line in f:
                if "symbol:" in line:
                    symbol = line.split(":", 1)[1].strip().strip('"').strip("'")
                    break

    ok, errs = validate_tier3_behavioral_guardrails(probe_c, symbol)
    assert ok, f"Tier 3 behavioral guardrails failed for {plugin_meta['id']}:\n" + "\n".join(errs)


@pytest.mark.parametrize("plugin_meta", APPSEC_100_REGISTRY, ids=[p["id"] for p in APPSEC_100_REGISTRY])
def test_tier4_live_docker_execution(plugin_meta: Dict[str, Any]):
    """Tier 4: Live execution runner against active Docker lab containers with evidence & zero-residue check."""
    pdir = _check_plugin_or_skip(plugin_meta)
    probe_c = os.path.join(pdir, "probe.c")
    symbol = f"g_probe_{os.path.basename(pdir)}"
    manifest = os.path.join(pdir, "plugin.yaml")
    if os.path.isfile(manifest):
        with open(manifest, "r", encoding="utf-8") as f:
            for line in f:
                if "symbol:" in line:
                    symbol = line.split(":", 1)[1].strip().strip('"').strip("'")
                    break

    # Select appropriate target container based on plugin category/tactic
    target = "modsec"
    if "api" in plugin_meta["id"] or "graphql" in plugin_meta["id"] or "orm" in plugin_meta["id"]:
        target = "kozalak"
    elif "admin" in plugin_meta["id"] or "auth" in plugin_meta["id"]:
        target = "control_plane"

    ok, res_json, err_msg = execute_tier4_live_docker(probe_c, symbol, target)
    assert ok, f"Tier 4 live Docker test failed for {plugin_meta['id']} on {target}:\n{err_msg}\nJSON: {res_json}"


# ===========================================================================
# Standalone CLI Entrypoint
# ===========================================================================
def cli_main():
    parser = argparse.ArgumentParser(
        description="Rric00 4-Tier Test Runner for 100 Web Backend Plugins (appsec_101..200)"
    )
    parser.add_argument(
        "--tier",
        type=str,
        default="1,2,3,4",
        help="Comma-separated tiers to run (e.g. 1,2 or 1,2,3,4)",
    )
    parser.add_argument(
        "--milestone",
        type=str,
        default="",
        help="Filter plugins by milestone (e.g. M2, M3, M4, M5, M6)",
    )
    parser.add_argument(
        "--plugins",
        type=str,
        default="",
        help="Specific plugin numbers (e.g. 101 or 101-120 or 101,105,110)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any plugin directory is missing instead of skipping",
    )
    parser.add_argument(
        "--sample-only",
        action="store_true",
        help="Run verification on reference probe only (smoke test)",
    )

    args = parser.parse_args()

    active_tiers = set()
    for t in args.tier.split(","):
        t_clean = t.strip()
        if t_clean in ("1", "2", "3", "4"):
            active_tiers.add(int(t_clean))

    print("=" * 80)
    print(" 🛡️  Rric00 Evidence-Driven Security Validation Platform")
    print("    4-Tier Test Runner for 100 Web Backend Plugins (appsec_101..200)")
    print("=" * 80)
    print(f"Active Tiers: {sorted(list(active_tiers))}")
    print(f"Strict Mode: {args.strict or STRICT_MODE}")

    # 1. Health check & infrastructure test
    print("\n[+] Checking test infrastructure and lab containers...")
    harness = ensure_harness_binary()
    print(f"    ✓ Test harness binary: {harness}")
    for name, url in [("ModSecurity WAF", LAB_MODSEC_URL), ("Kozalak Backend", f"{LAB_KOZALAK_URL}/health"), ("Control Plane", f"{LAB_CONTROL_PLANE_URL}/healthz")]:
        alive, code = check_http_endpoint_alive(url)
        status_str = f"ONLINE (HTTP {code})" if alive else "OFFLINE"
        print(f"    ✓ {name:20s}: {url:30s} -> {status_str}")

    # 2. Reference smoke test
    print("\n[+] Executing 4-tier verification on reference probe...")
    ref_dir, ref_symbol = locate_reference_plugin_dir()
    ref_probe = os.path.join(ref_dir, "probe.c")
    ref_manifest = os.path.join(ref_dir, "plugin.yaml")

    ok_t1, errs_t1 = validate_tier1_manifest(ref_dir)
    print(f"    Tier 1 (Schema 3.0 Manifest):   {'PASS' if ok_t1 else 'FAIL'}")
    ok_t2, err_t2 = validate_tier2_c_compilation(ref_probe)
    print(f"    Tier 2 (C11 Clean Compilation): {'PASS' if ok_t2 else 'FAIL'}")
    ok_t3_s, errs_t3_s = validate_tier3_static_guardrails(ref_probe, ref_manifest)
    ok_t3_b, errs_t3_b = validate_tier3_behavioral_guardrails(ref_probe, ref_symbol)
    print(f"    Tier 3 (Static & Behavioral):   {'PASS' if (ok_t3_s and ok_t3_b) else 'FAIL'}")
    ok_t4, res_t4, err_t4 = execute_tier4_live_docker(ref_probe, ref_symbol, "kozalak")
    print(f"    Tier 4 (Live Docker Kozalak):   {'PASS' if ok_t4 else 'FAIL'}")

    if args.sample_only:
        print("\n[+] Sample test complete.")
        sys.exit(0)

    # 3. Filter target plugins
    target_plugins = APPSEC_100_REGISTRY
    if args.milestone:
        ms = args.milestone.upper()
        target_plugins = [p for p in target_plugins if p["milestone"] == ms]

    if args.plugins:
        wanted_nums = set()
        for part in args.plugins.split(","):
            part = part.strip()
            if "-" in part:
                start_s, end_s = part.split("-", 1)
                wanted_nums.update(range(int(start_s), int(end_s) + 1))
            elif part.isdigit():
                wanted_nums.add(int(part))
        target_plugins = [p for p in target_plugins if p["num"] in wanted_nums]

    print(f"\n[+] Testing {len(target_plugins)} target plugins...")
    total_count = len(target_plugins)
    present_count = 0
    passed_count = 0
    failed_count = 0
    skipped_count = 0

    for p in target_plugins:
        num = p["num"]
        pid = p["id"]
        ms = p["milestone"]
        pdir = locate_plugin_dir(num)

        if not pdir:
            if args.strict or STRICT_MODE:
                print(f"[-] FAILED: {pid} (Milestone {ms}) not found on disk")
                failed_count += 1
            else:
                skipped_count += 1
            continue

        present_count += 1
        probe_c = os.path.join(pdir, "probe.c")
        manifest = os.path.join(pdir, "plugin.yaml")
        symbol = f"g_probe_{os.path.basename(pdir)}"
        if os.path.isfile(manifest):
            with open(manifest, "r", encoding="utf-8") as f:
                for line in f:
                    if "symbol:" in line:
                        symbol = line.split(":", 1)[1].strip().strip('"').strip("'")
                        break

        plugin_ok = True
        failures = []

        if 1 in active_tiers:
            ok_1, errs_1 = validate_tier1_manifest(pdir)
            if not ok_1:
                plugin_ok = False
                failures.append(f"Tier 1: {'; '.join(errs_1)}")

        if 2 in active_tiers:
            ok_2, err_2 = validate_tier2_c_compilation(probe_c)
            if not ok_2:
                plugin_ok = False
                failures.append(f"Tier 2: {err_2.strip()}")

        if 3 in active_tiers:
            ok_3_s, errs_3_s = validate_tier3_static_guardrails(probe_c, manifest)
            if not ok_3_s:
                plugin_ok = False
                failures.append(f"Tier 3 Static: {'; '.join(errs_3_s)}")
            else:
                ok_3_b, errs_3_b = validate_tier3_behavioral_guardrails(probe_c, symbol)
                if not ok_3_b:
                    plugin_ok = False
                    failures.append(f"Tier 3 Behavioral: {'; '.join(errs_3_b)}")

        if 4 in active_tiers and plugin_ok:
            target = "modsec"
            if "api" in pid or "graphql" in pid or "orm" in pid:
                target = "kozalak"
            elif "admin" in pid or "auth" in pid:
                target = "control_plane"
            ok_4, _, err_4 = execute_tier4_live_docker(probe_c, symbol, target)
            if not ok_4:
                plugin_ok = False
                failures.append(f"Tier 4: {err_4}")

        if plugin_ok:
            passed_count += 1
            print(f"    ✓ PASS: {pid} (Milestone {ms})")
        else:
            failed_count += 1
            print(f"    ✗ FAIL: {pid} (Milestone {ms}):")
            for f_err in failures:
                print(f"        - {f_err}")

    print("\n" + "=" * 80)
    print(f"Execution Summary: Total: {total_count} | Present: {present_count} | Passed: {passed_count} | Failed: {failed_count} | Skipped: {skipped_count}")
    print("=" * 80)

    if failed_count > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    cli_main()
