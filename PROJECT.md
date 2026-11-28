# Project: Rric00 100 Web Backend Plugins (appsec_101 through appsec_200)

## Architecture
- **Target Platform**: Rric00 Evidence-Driven Security Validation Platform
- **Component**: Ephemeral Runner Web Backend Probes (`plugins/`)
- **Language**: Pure C (C11 standard, zero external dependencies)
- **Manifest**: Schema Version 3.0 (`plugin.yaml`)
- **Lifecycle Engine**: 5-phase lifecycle (`pre_check`, `execute`, `gather_evidence`, `cleanup`, `verify_zero_residue`)
- **Runtime Resolution**: Dynamic path resolution via `rico_probe_resolve_http_path` supporting `target_path` and `api_prefix`
- **Fail-Closed Guardrails**:
  - `HTTP 404`: Strict `ENDPOINT_NOT_FOUND_404` before evaluating security decisions
  - `HTTP 429`: Strict `RATE_LIMITED_429` before evaluating security decisions
  - `HTTP 422`: Strict `INVALID_ID_FORMAT_REJECTED_422` or `SCHEMA_TYPE_MISMATCH_REJECTED_422`
  - Rejection of control characters and CRLF (`c <= 0x20 || c >= 0x7f`)
- **Catalog Integration**:
  - Registered into native C runner catalog (`runner/src/probe_catalog_appsec.inc` or companion catalog)
  - Registered into Go Control Plane catalog (`control-plane/internal/manifest/appsec_catalog.go`)

## Feature Inventory
| # | Feature / Plugin ID | Description | Milestone | Source |
|---|---|---|---|---|
| 0 | E2E Test & Validation Harness | Automated compilation, manifest validation, and lab execution test suite | M1 | Survey |
| 101 | `plugin-appsec-101-saml_xsw_signature_wrapping` | SAML 2.0 XML Signature Wrapping (XSW) Assertion Canary | M2 | Survey |
| 102 | `plugin-appsec-102-saml_assertion_replay` | SAML 2.0 Assertion Replay and Timestamp Skew Canary | M2 | Survey |
| 103 | `plugin-appsec-103-saml_recipient_mismatch` | SAML 2.0 Recipient SubjectConfirmation Mismatch Canary | M2 | Survey |
| 104 | `plugin-appsec-104-saml_audience_spoofing` | SAML 2.0 AudienceRestriction Restriction Spoofing Canary | M2 | Survey |
| 105 | `plugin-appsec-105-oidc_nonce_replay` | OIDC ID Token Nonce Omission and Replay Canary | M2 | Survey |
| 106 | `plugin-appsec-106-oidc_audience_confusion` | OIDC ID Token Cross-Client Audience Confusion Canary | M2 | Survey |
| 107 | `plugin-appsec-107-oidc_discovery_ssrf` | OIDC Issuer Discovery URL Manipulation Canary | M2 | Survey |
| 108 | `plugin-appsec-108-oauth_auth_code_reuse` | OAuth 2.0 Authorization Code Single-Use Enforcement Canary | M2 | Survey |
| 109 | `plugin-appsec-109-oauth_refresh_token_rotation` | OAuth 2.0 Refresh Token Reuse and Invalidation Canary | M2 | Survey |
| 110 | `plugin-appsec-110-oauth_pkce_downgrade` | OAuth 2.1 PKCE Downgrade to Plain Method Canary | M2 | Survey |
| 111 | `plugin-appsec-111-oauth_scope_escalation` | OAuth 2.0 Token Scope Escalation Canary | M2 | Survey |
| 112 | `plugin-appsec-112-session_fixation_auth` | Web Session Fixation Post-Authentication Canary | M2 | Survey |
| 113 | `plugin-appsec-113-session_race_condition` | Session Limit Concurrency and Race Condition Canary | M2 | Survey |
| 114 | `plugin-appsec-114-webauthn_origin_spoofing` | FIDO2 / WebAuthn ClientDataJSON Origin Spoofing Canary | M2 | Survey |
| 115 | `plugin-appsec-115-webauthn_replay_counter` | FIDO2 / WebAuthn SignCount Sign-Counter Replay Canary | M2 | Survey |
| 116 | `plugin-appsec-116-magic_link_token_leak` | Passwordless Magic Link Token Entropy and Referer Leakage Canary | M2 | Survey |
| 117 | `plugin-appsec-117-mfa_response_tampering` | MFA Step-Up Response Body Status Tampering Canary | M2 | Survey |
| 118 | `plugin-appsec-118-jwt_claim_injection_crlf` | JWT Header Parameter Injection (b64/crit) Canary | M2 | Survey |
| 119 | `plugin-appsec-119-jwt_embedded_x5c_cert` | JWT Untrusted Self-Signed x5c Certificate Chain Canary | M2 | Survey |
| 120 | `plugin-appsec-120-api_session_hijack_ip_bind` | API Bearer Token Subnet and User-Agent Drift Canary | M2 | Survey |
| 121 | `plugin-appsec-121-api_bola_nested_resource` | BOLA / IDOR Deeply-Nested Composite Resource Canary | M3 | Survey |
| 122 | `plugin-appsec-122-api_idor_export_download` | API Async Export Job IDOR and Data Staging Canary | M3 | Survey |
| 123 | `plugin-appsec-123-api_bfla_version_downgrade` | BFLA Deprecated API Route (/api/v1 vs /api/v2) Bypass Canary | M3 | Survey |
| 124 | `plugin-appsec-124-api_verb_tunneling_header` | API HTTP Verb Tunneling (X-HTTP-Method-Override) Canary | M3 | Survey |
| 125 | `plugin-appsec-125-websocket_cswsh_origin` | Cross-Site WebSocket Hijacking (CSWSH) Origin Validation Canary | M3 | Survey |
| 126 | `plugin-appsec-126-websocket_unauth_handshake` | WebSocket Connection Upgrade Missing Authentication Canary | M3 | Survey |
| 127 | `plugin-appsec-127-webhook_hmac_replay` | Incoming Webhook HMAC-SHA256 Timestamp Replay Canary | M3 | Survey |
| 128 | `plugin-appsec-128-webhook_secret_bypass` | Incoming Webhook Empty Signature and Null Secret Canary | M3 | Survey |
| 129 | `plugin-appsec-129-webhook_url_ssrf_registration` | Outgoing Webhook URL Localhost/Private IP Registration Canary | M3 | Survey |
| 130 | `plugin-appsec-130-sse_stream_unauth` | Server-Sent Events (SSE) Unauthenticated Stream Canary | M3 | Survey |
| 131 | `plugin-appsec-131-api_pagination_limit_dos` | API Pagination Extreme Limit and Offset Exhaustion Canary | M3 | Survey |
| 132 | `plugin-appsec-132-api_json_type_juggling` | JSON Schema Type Juggling (Integer vs String vs Object) Canary | M3 | Survey |
| 133 | `plugin-appsec-133-graphql_cyclic_query_dos` | GraphQL Recursive Cyclic Circular Relationship Canary | M3 | Survey |
| 134 | `plugin-appsec-134-graphql_directive_bypass` | GraphQL @skip and @include Field Authorization Bypass Canary | M3 | Survey |
| 135 | `plugin-appsec-135-graphql_persisted_query_poison` | GraphQL Automatic Persisted Query (APQ) Cache Injection Canary | M3 | Survey |
| 136 | `plugin-appsec-136-grpc_web_cors_bypass` | gRPC-Web Content-Type and CORS Boundary Canary | M3 | Survey |
| 137 | `plugin-appsec-137-grpc_proto_unknown_field` | Protobuf Deserialization Unknown Wire Tag Buffer Canary | M3 | Survey |
| 138 | `plugin-appsec-138-api_content_negotiation_injection` | API Content Negotiation (Accept: application/xml) Entity Leak Canary | M3 | Survey |
| 139 | `plugin-appsec-139-api_etag_timing_enumeration` | API If-None-Match ETag Header Resource Existence Oracle Canary | M3 | Survey |
| 140 | `plugin-appsec-140-api_debug_route_leak` | API Express / Nest / Fastify Internal Route Stack Dump Canary | M3 | Survey |
| 141 | `plugin-appsec-141-sqli_boolean_blind` | SQLi Boolean-Based Blind Comparison Injection Canary | M4 | Survey |
| 142 | `plugin-appsec-142-sqli_time_based_blind` | SQLi Time-Based Blind SLEEP/pg_sleep Injection Canary | M4 | Survey |
| 143 | `plugin-appsec-143-sqli_error_xpath_extract` | SQLi XPath Error-Based (extractvalue / updatexml) Canary | M4 | Survey |
| 144 | `plugin-appsec-144-sqli_stacked_queries` | SQLi Stacked Queries Semicolon Delimiter Canary | M4 | Survey |
| 145 | `plugin-appsec-145-nosqli_mongo_operator_auth` | NoSQLi MongoDB $ne / $gt JSON Operator Auth Bypass Canary | M4 | Survey |
| 146 | `plugin-appsec-146-nosqli_mongo_where_js` | NoSQLi MongoDB $where Server-Side JavaScript Execution Canary | M4 | Survey |
| 147 | `plugin-appsec-147-nosqli_mongo_regex_extract` | NoSQLi MongoDB $regex Data Extraction Oracle Canary | M4 | Survey |
| 148 | `plugin-appsec-148-redis_crlf_resp_injection` | Redis / Memcached CRLF Command Injection via Header Canary | M4 | Survey |
| 149 | `plugin-appsec-149-orm_raw_query_injection` | Prisma / TypeORM Raw Query Parameter Interpolation Canary | M4 | Survey |
| 150 | `plugin-appsec-150-orm_sequelize_json_literal` | Sequelize ORM JSON Path / literal() Query Injection Canary | M4 | Survey |
| 151 | `plugin-appsec-151-orm_hibernate_hql_injection` | Hibernate HQL / JPA Entity Expression Injection Canary | M4 | Survey |
| 152 | `plugin-appsec-152-ldap_filter_injection` | LDAP Search Filter *)(& Authentication Bypass Canary | M4 | Survey |
| 153 | `plugin-appsec-153-xpath_injection_auth` | XPath Query test' or '1'='1 Authentication Bypass Canary | M4 | Survey |
| 154 | `plugin-appsec-154-xml_billion_laughs_expansion` | XML Recursive Entity Expansion (Billion Laughs) Canary | M4 | Survey |
| 155 | `plugin-appsec-155-spel_expression_injection` | Spring SpEL Expression Injection (${1337+1}) Canary | M4 | Survey |
| 156 | `plugin-appsec-156-ognl_expression_injection` | Apache Struts / OGNL Expression Injection (%{(1337+1)}) Canary | M4 | Survey |
| 157 | `plugin-appsec-157-ssti_twig_template` | SSTI Twig / Symfony {{7*'7'}} Template Injection Canary | M4 | Survey |
| 158 | `plugin-appsec-158-ssti_erb_ruby_template` | SSTI ERB / Ruby <%= 7*7 %> Template Evaluation Canary | M4 | Survey |
| 159 | `plugin-appsec-159-ssti_pebble_template` | SSTI Pebble / Java Template Engine Expression Canary | M4 | Survey |
| 160 | `plugin-appsec-160-ssti_handlebars_helper` | SSTI Handlebars Template Helper Prototype Lookup Canary | M4 | Survey |
| 161 | `plugin-appsec-161-ssrf_dns_rebinding_canary` | Blind SSRF DNS Rebinding & Dual A-Record Resolution Canary | M5 | Survey |
| 162 | `plugin-appsec-162-ssrf_ipv6_mapped_ipv4` | SSRF IPv6-Mapped IPv4 (::ffff:127.0.0.1) Filter Bypass Canary | M5 | Survey |
| 163 | `plugin-appsec-163-imds_oracle_cloud_oci` | Cloud IMDS Oracle Cloud (OCI) Instance Metadata Canary | M5 | Survey |
| 164 | `plugin-appsec-164-imds_alibaba_cloud_ecs` | Cloud IMDS Alibaba Cloud (ECS) Metadata and RAM Role Canary | M5 | Survey |
| 165 | `plugin-appsec-165-imds_digitalocean_droplet` | Cloud IMDS DigitalOcean Droplet Metadata Server Canary | M5 | Survey |
| 166 | `plugin-appsec-166-imds_hetzner_cloud` | Cloud IMDS Hetzner Cloud Instance Metadata Canary | M5 | Survey |
| 167 | `plugin-appsec-167-ssrf_gopher_protocol_smuggle` | SSRF gopher:// URL Protocol Smuggling Canary | M5 | Survey |
| 168 | `plugin-appsec-168-ssrf_file_scheme_traversal` | SSRF file:// URI Scheme Local Filesystem Access Canary | M5 | Survey |
| 169 | `plugin-appsec-169-http2_rapid_reset_flood` | HTTP/2 Rapid Reset (RST_STREAM) Multiplex DoS Canary | M5 | Survey |
| 170 | `plugin-appsec-170-http2_authority_host_mismatch` | HTTP/2 :authority vs Host Header Routing Ambiguity Canary | M5 | Survey |
| 171 | `plugin-appsec-171-cache_poison_unkeyed_headers` | Web Cache Poisoning via Unkeyed X-Forwarded-Host Canary | M5 | Survey |
| 172 | `plugin-appsec-172-cache_poison_fat_get` | Web Cache Poisoning Fat GET Request Body Parameter Canary | M5 | Survey |
| 173 | `plugin-appsec-173-path_override_original_url` | Path Override via X-Original-URL / X-Rewrite-URL Header Canary | M5 | Survey |
| 174 | `plugin-appsec-174-nginx_alias_traversal` | Nginx Insecure alias Directive Missing Slash Traversal Canary | M5 | Survey |
| 175 | `plugin-appsec-175-proxy_hop_by_hop_custom` | Hop-by-Hop Header Authorization Stripping Canary | M5 | Survey |
| 176 | `plugin-appsec-176-proxy_websocket_smuggle` | HTTP/1.1 WebSocket Upgrade Tunnel Request Smuggling Canary | M5 | Survey |
| 177 | `plugin-appsec-177-waf_transfer_encoding_chunked_ext` | WAF Chunked-Encoding Extension Param Evasion Canary | M5 | Survey |
| 178 | `plugin-appsec-178-waf_content_encoding_gzip_bomb` | Content-Encoding gzip Decompression Bomb Guardrail Canary | M5 | Survey |
| 179 | `plugin-appsec-179-ssrf_redirect_chain_protocol_switch` | SSRF HTTP to HTTPS/FTP/Internal Redirect Following Canary | M5 | Survey |
| 180 | `plugin-appsec-180-waf_null_byte_header_injection` | HTTP Header Null Byte (%00 / \0) Truncation Canary | M5 | Survey |
| 181 | `plugin-appsec-181-deserial_python_pickle` | Python pickle.loads Stream Deserialization Header Canary | M6 | Survey |
| 182 | `plugin-appsec-182-deserial_java_objectinput` | Java ObjectInputStream Magic Bytes (\xac\xed\x00\x05) Canary | M6 | Survey |
| 183 | `plugin-appsec-183-deserial_php_unserialize` | PHP unserialize() O:4:"User":0:{} Object Injection Canary | M6 | Survey |
| 184 | `plugin-appsec-184-deserial_node_serialize_iife` | Node.js node-serialize _$$ND_FUNC$$_ IIFE Injection Canary | M6 | Survey |
| 185 | `plugin-appsec-185-deserial_ruby_marshal` | Ruby Marshal.load (\x04\x08) Insecure Deserialization Canary | M6 | Survey |
| 186 | `plugin-appsec-186-deserial_yaml_unsafe_load` | YAML Unsafe Deserialization (!!python/object) Canary | M6 | Survey |
| 187 | `plugin-appsec-187-path_traversal_zip_slip` | Archive Extraction Zip Slip Path Traversal Header Canary | M6 | Survey |
| 188 | `plugin-appsec-188-lfi_php_filter_wrapper` | PHP LFI php://filter/convert.base64-encode Wrapper Canary | M6 | Survey |
| 189 | `plugin-appsec-189-path_traversal_null_byte` | Path Traversal Null Byte Extension Bypass Canary | M6 | Survey |
| 190 | `plugin-appsec-190-upload_mime_spoofing` | File Upload Content-Type MIME Spoofing Canary | M6 | Survey |
| 191 | `plugin-appsec-191-upload_double_extension` | File Upload Double Extension (shell.php.jpg) Canary | M6 | Survey |
| 192 | `plugin-appsec-192-upload_svg_xss_stored` | File Upload SVG XML Script Injection Canary | M6 | Survey |
| 193 | `plugin-appsec-193-storage_s3_anonymous_write` | Object Storage S3 / MinIO Public Anonymous Write ACL Canary | M6 | Survey |
| 194 | `plugin-appsec-194-crypto_padding_oracle_cbc` | Cryptographic CBC Mode PKCS#7 Padding Oracle Error Canary | M6 | Survey |
| 195 | `plugin-appsec-195-crypto_ecb_block_disclosure` | Cryptographic ECB Mode Deterministic Block Pattern Canary | M6 | Survey |
| 196 | `plugin-appsec-196-crypto_prng_seed_entropy` | Cryptographic PRNG Session Token Shannon Entropy Canary | M6 | Survey |
| 197 | `plugin-appsec-197-tls_deprecated_version_negotiation` | TLS 1.0 / 1.1 Insecure Protocol Downgrade Negotiation Canary | M6 | Survey |
| 198 | `plugin-appsec-198-tls_weak_cipher_suites` | TLS Insecure Cipher Suites (RC4, 3DES, EXPORT, NULL) Canary | M6 | Survey |
| 199 | `plugin-appsec-199-tls_client_cert_validation` | Mutual TLS (mTLS) Self-Signed Client Certificate Rejection Canary | M6 | Survey |
| 200 | `plugin-appsec-200-jwt_public_key_as_hmac_secret` | JWT RS256 to HS256 Public Key PEM Secret Confusion Canary | M6 | Survey |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|---|---|---|---|
| M1 | Test Infrastructure & E2E Track | Opaque-box E2E test infra, manifest validator, compilation harness, TEST_INFRA.md, TEST_READY.md | none | DONE |
| M2 | Batch 1: Identity & Federation Security | `appsec_101` through `appsec_120` (20 plugins) | M1 | DONE |
| M3 | Batch 2: Advanced API & Messaging | `appsec_121` through `appsec_140` (20 plugins) | M1 | DONE |
| M4 | Batch 3: Database, NoSQL, ORM & Injection | `appsec_141` through `appsec_160` (20 plugins) | M1 | IN_PROGRESS |
| M5 | Batch 4: Advanced SSRF & Routing | `appsec_161` through `appsec_180` (20 plugins) | M1 | IN_PROGRESS |
| M6 | Batch 5: Deserialization, Files & Crypto | `appsec_181` through `appsec_200` (20 plugins) | M1 | IN_PROGRESS |
| M7 | Integration, Full-Suite Compilation & Docker Lab Verification | Aggregate compilation, schema validation for all 100 plugins, live lab testing | M2, M3, M4, M5, M6 | PLANNED |

## Interface Contracts
### Plugin Interface Contract
- Every plugin directory: `plugins/<tactic>/appsec_<num>_<snake_case_name>/`
- Manifest: `plugin.yaml` conforming to Schema Version 3.0:
  - `schema_version`: `"3.0"`
  - `metadata`: `id`, `name`, `version`, `author`, `description`, `category`
  - `mitre_attack`: `tactic`, `technique_id`, `matrix: "enterprise"`
  - `requirements`: `target_os: ["linux"]`, `architectures: ["x86_64", "arm64"]`, `privileges_required: "user"`
  - `safety_contract`: `timeout_seconds: 15`, `reversibility: "read_only"`, `impact_level: "low"`, `requires_network: true`
  - `parameters`: `target_host`, `target_port`, `target_path`, `api_prefix`
  - `cleanup`: `mandatory: true`, `action_type: "command"`, `description`
  - `evidence_contract`: `expected_keys: ["target_path", "http_status", "verdict", "probe_id"]`, `sha256_hashing: true`
  - `execution`: `engine: "native_c_probe"`, `symbol: "g_probe_appsec_<num>_<snake_case_name>"`, `source: "probe.c"`
- C Probe: `probe.c`:
  - Includes `"rico_probe.h"`
  - Calls `rico_probe_resolve_http_path(ctx->params_json, "<default_path>", resolved_path, sizeof(resolved_path))`
  - Evaluates fail-closed conditions strictly: HTTP 404 (`ENDPOINT_NOT_FOUND_404`), HTTP 429 (`RATE_LIMITED_429`), HTTP 422 (`INVALID_ID_FORMAT_REJECTED_422` or `SCHEMA_TYPE_MISMATCH_REJECTED_422`) before determining vulnerability
  - Populates evidence via `rico_probe_add_evidence`
  - Clears state and sets zero residue flags in `cleanup` and `verify_zero_residue`
  - Exports symbol: `const rico_probe_def_t g_probe_appsec_<num>_<snake_case_name>`

## Code Layout
- `plugins/credential_access/appsec_*`: Credential Access tactic plugins
- `plugins/defense_evasion/appsec_*`: Defense Evasion tactic plugins
- `plugins/discovery/appsec_*`: Discovery tactic plugins
- `plugins/impact/appsec_*`: Impact tactic plugins
- `plugins/initial_access/appsec_*`: Initial Access tactic plugins
- `runner/src/probe_catalog_appsec.inc`: Catalog registration of appsec probes
- `control-plane/internal/manifest/appsec_catalog.go`: Go catalog registration
- `tests/e2e/`: E2E test scripts and validation test suites
