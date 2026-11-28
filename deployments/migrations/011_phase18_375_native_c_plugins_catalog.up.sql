-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Database Migration (Strict Port: 5099)
-- Migration: 011_phase18_375_native_c_plugins_catalog.up.sql
-- Synchronizes all 375 compiled Pure C11 probes (including all 85 Parti 4 MITRE ATT&CK plugins) and Lab Targets into PostgreSQL Port 5099.
-- Conforms strictly to GEMINI.md: Fail-Closed Scope, Zero-Residue Policy, Port 5099 (never 5432).

BEGIN;

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1082-sysinfo',
    'System Information Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1082',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1082-sysinfo"
  name: "System Information Discovery Validation"
  version: "1.2.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates EDR/audit telemetry detection of host system enumeration commands."
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1082"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"
  binaries_required:
    - "uname"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

parameters:
  inspect_cpu_info:
    type: "boolean"
    default: true
    description: "Whether to collect CPU model and architecture details from /proc/cpuinfo"
  inspect_os_release:
    type: "boolean"
    default: true
    description: "Whether to collect OS release and distribution details from /etc/os-release"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only enumeration. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "uname_enumeration"
    - "cpu_info"
    - "os_release"
  sha256_hashing: true
$manifest$,
    '8a6365fb30c4fc65b9af513c45b83ddaffc913f3b0f92b45bf39e0eafe22aa9a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-waf-sqli',
    'WAF SQL Injection Rule Detection & Blocking Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-waf-sqli"
  name: "WAF SQL Injection Rule Detection & Blocking Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF SQLi inspection rules by dispatching a single in-memory synthetic canary without executing or persisting malicious SQL."
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or WAF IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "waf_verdict"
    - "canary_payload"
  sha256_hashing: true
$manifest$,
    'ef88ebfa0a5b9a26c71a3461a329ceb60f68b98c5331135569913786ca20ca76',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-waf-xss',
    'WAF Cross-Site Scripting Filtering Validation Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-waf-xss"
  name: "WAF Cross-Site Scripting Filtering Validation Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF XSS inspection rules by dispatching a single in-memory synthetic canary without client or server side persistence."
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or WAF IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "waf_verdict"
    - "canary_payload"
  sha256_hashing: true
$manifest$,
    '4d96d06c00ce950da1ef9419740389047e915c9f87b1ab63ea5c1ca17a74aafe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-path-traversal',
    'Path Traversal & Directory Climbing Defense Audit',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-path-traversal"
  name: "Path Traversal & Directory Climbing Defense Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates web server path sanitization and directory traversal prevention without accessing or exfiltrating sensitive filesystem files."
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "traversal_prevented"
    - "status"
  sha256_hashing: true
$manifest$,
    '8c452e64da08a62acd45fb6f7a7c91f46281c27bf766bbefd4e7f4a35a24b915',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-security-headers',
    'HTTP Security Headers Defense Verification',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-security-headers"
  name: "HTTP Security Headers Defense Verification"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits server HTTP response headers for defensive protections including Content-Security-Policy, X-Frame-Options, and X-Content-Type-Options."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "has_csp"
    - "has_x_frame_options"
    - "has_x_content_type_options"
  sha256_hashing: true
$manifest$,
    'e618f7d87634da1ace4fc478ff0ebaff246b3ad6486809129763f71abc965289',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1557-hsts-audit',
    'HSTS & SSL Stripping Defense Verification',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1557.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1557-hsts-audit"
  name: "HSTS & SSL Stripping Defense Verification"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Strict-Transport-Security header presence, max-age threshold, and includeSubDomains directives to verify immunity against SSL stripping."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1557"
  subtechnique_id: "T1557.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 443
    description: "Target HTTPS port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "has_hsts"
    - "has_includesubdomains"
    - "hsts_max_age"
  sha256_hashing: true
$manifest$,
    'a98171965cf57108a93fb20b093d4b9c93404df62d3c5d0b7825d0746a6c28e2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1071-host-injection',
    'Reverse Proxy Host Header Poisoning Defense Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1071-host-injection"
  name: "Reverse Proxy Host Header Poisoning Defense Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits reverse proxy and web application validation of HTTP Host headers to prevent cache poisoning and password reset hijacking."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071"
  subtechnique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "host_validated"
    - "verdict"
  sha256_hashing: true
$manifest$,
    '171fa53d7d6b578a4550cad47266e14d4399a89400e893ecda89335fd4a2a409',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-waf-desync',
    'HTTP Request Smuggling & Desynchronization Defense Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-waf-desync"
  name: "HTTP Request Smuggling & Desynchronization Defense Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits front-end reverse proxy and back-end web server desynchronization handling when presented with ambiguous Content-Length / Transfer-Encoding headers."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "desync_prevented"
    - "verdict"
  sha256_hashing: true
$manifest$,
    'a3f41033f54d84af93103b39c5645fbb7f21cac2c3ffa2601d91fe8af21cf52d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1505-webshell-lifecycle',
    'Web Shell Lifecycle Drop and Rollback Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1505',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1505-webshell-lifecycle"
  name: "Web Shell Lifecycle Drop and Rollback Canary Probe"
  version: "1.1.0"
$manifest$,
    '6b67836cf5c23ba734746080537ceea1bac8b15e0a155c4a8f64b4def33d63e7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1046-web-banner',
    'Web Server Software Banner & Version Exposure Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1046',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1046-web-banner"
  name: "Web Server Software Banner & Version Exposure Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits HTTP response Server and X-Powered-By headers for unwanted banner leakage and version enumeration."
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1046"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "server_banner"
    - "x_powered_by"
    - "version_leaked"
  sha256_hashing: true
$manifest$,
    '6ae22c4e6cc8a14cf53c8a25040f119f24a08a89ced24e981793750c5539a242',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1592-cors-audit',
    'Cross-Origin Resource Sharing (CORS) Misconfiguration Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1592-cors-audit"
  name: "Cross-Origin Resource Sharing (CORS) Misconfiguration Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits CORS policy responses to determine whether untrusted arbitrary origins or wildcards are permitted with credentials."
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  subtechnique_id: "T1592.004"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "allow_origin"
    - "allow_credentials"
    - "cors_verdict"
  sha256_hashing: true
$manifest$,
    '8b55d3641330c68f9ab88b2f39df879ed1de9f0806701585165ae04ea1a6d30d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-imds-ssrf',
    'Cloud IMDSv1 vs IMDSv2 SSRF Vulnerability Defense Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1552-imds-ssrf"
  name: "Cloud IMDSv1 vs IMDSv2 SSRF Vulnerability Defense Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Cloud Instance Metadata Service (IMDS) endpoints to verify whether IMDSv2 session token enforcement blocks SSRF credential exfiltration."
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  subtechnique_id: "T1552.005"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  imds_ip:
    type: "string"
    default: "169.254.169.254"
    description: "Cloud IMDS IP address"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "imds_v2_required"
    - "imdsv1_blocked"
    - "verdict"
  sha256_hashing: true
$manifest$,
    '637727043c57aeedede93cf4802db45a68132acfed1c43adc53420b19f487a81',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1110-rate-limit',
    'Web Authentication Rate Limiting & 429 Throttle Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1110-rate-limit"
  name: "Web Authentication Rate Limiting & 429 Throttle Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits login endpoint anti-automation by dispatching a strictly bounded batch of 3 synthetic requests to test 429/throttle triggers without service degradation."
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target login endpoint host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "probes_sent"
    - "rate_limit_triggered"
    - "verdict"
  sha256_hashing: true
$manifest$,
    '642fe66f9cd96f846ed57ff6fa618684244dc4a17a9c2f24caf270efae0f5c79',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1539-cookie-flags',
    'Web Session Cookie Security Flags (Secure, HttpOnly, SameSite) Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1539',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1539-cookie-flags"
  name: "Web Session Cookie Security Flags (Secure, HttpOnly, SameSite) Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Set-Cookie headers for essential defensive flags including HttpOnly, Secure, and SameSite to prevent XSS-based cookie theft."
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1539"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server IP/hostname"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "has_httponly"
    - "has_secure"
    - "has_samesite"
    - "verdict"
  sha256_hashing: true
$manifest$,
    '2b12d388c3c2dcf99a2d24879ce59351b835ca93df55caba58269f7481844a6d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-wsgi-env',
    'Python Web Server Environment & Secret Exposure Audit',
    '1.0.0',
    'Execution',
    'execution',
    'T1059',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1059-wsgi-env"
  name: "Python Web Server Environment & Secret Exposure Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits host web runtime process environment variables for plaintext secrets, AWS credentials, and insecure DEBUG flags."
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1059"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

parameters:
  check_proc_environ:
    type: "boolean"
    default: true
    description: "Inspect /proc/self/environ for sensitive credential patterns"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only process inspection. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "secrets_detected"
    - "env_vars_count"
    - "verdict"
  sha256_hashing: true
$manifest$,
    '4d4b2cf404d55a6ff09bb3bf67ee44ba383bc42220754332fd93323b63eb2dc4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1033-user-discovery',
    'System Owner and User Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1033',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1033-user-discovery"
  name: "System Owner and User Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing current process UID, EUID, GID, and user identity context without spawning shells"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1033"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'dc6633cae662c910e235f5f3ac246acf20dad48234da2988018ca1a1feb49270',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1057-procinfo',
    'Process Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1057',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1057-procinfo"
  name: "Process Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe collecting process identification and parent relationships via /proc/self without external shells"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1057"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a1e00b19d8e8512094407bc8320e4406734e35a469757272ccedb286f3aebcfc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1016-netinfo',
    'System Network Configuration Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1016',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1016-netinfo"
  name: "System Network Configuration Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe collecting network interfaces and route table presence with zero residue"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1016"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6332d55a9c8e66d24798b8241cf970e371aad490385755cf5b9ce286cbb3ea7f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1018-arp-discovery',
    'Remote System ARP Cache Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1018',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1018-arp-discovery"
  name: "Remote System ARP Cache Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting kernel ARP neighbor table (/proc/net/arp) without active network scanning"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1018"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f6711f806ac73f01a4edd768c2cc86e7884f8ab667aaf6715bc06a295951c36a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1083-file-discovery',
    'Critical File and Directory Permission Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1083',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1083-file-discovery"
  name: "Critical File and Directory Permission Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing filesystem directory permissions on /etc, /tmp, and /var/log"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1083"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2a53fd83a899020c1a588865c9343ac7e4ad762b85eaf4ef0004e54ceeac6501',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1049-net-connections',
    'System Network Connections Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1049',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1049-net-connections"
  name: "System Network Connections Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting kernel TCP socket table (/proc/net/tcp) for listening endpoints"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1049"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '75df06b262ca3b4172c6cce582b601d6b3c24e55fb3cef5e628b82269f2c5579',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1007-service-discovery',
    'System Service Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1007-service-discovery"
  name: "System Service Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting systemd and init service directory state via stat()"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1007"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'da7dbc7b447c4045a32ca9b1867903e76375c1830d336b4858ccd9e10db9eaae',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1087-001-local-accounts',
    'Local Account Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1087.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1087-001-local-accounts"
  name: "Local Account Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/passwd permissions and account entry count in bounded memory"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1087"
  subtechnique_id: "T1087.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'dcd9f24be3c9fc0cd456ed6c3472c72a51b907564db9a38aed07f5540ee4cc54',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1087-002-domain-accounts',
    'Domain Account Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1087.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1087-002-domain-accounts"
  name: "Domain Account Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting NSS, SSSD, and Kerberos configuration for domain account federation"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1087"
  subtechnique_id: "T1087.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9023a947f89361fcba1398cdf4dc0cbd1b20529f32a9371b1162bf314bacc1fe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1069-001-local-groups',
    'Local Permission Groups Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1069-001-local-groups"
  name: "Local Permission Groups Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/group and /etc/gshadow access restrictions"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  subtechnique_id: "T1069.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7340dda94378a471eac60665fa7cd7769b01cb7981bac242e6cfa8e36d43aaaf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1518-001-security-software',
    'Security Software and EDR Sensor Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1518.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1518-001-security-software"
  name: "Security Software and EDR Sensor Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe checking Linux Security Modules (LSM), auditd, and Wazuh sensor directories"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1518"
  subtechnique_id: "T1518.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e6c822b4c1c20a300c4d748d8c0202c23f3525eceace5b2f4e7866c96252f0a7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1012-query-registry',
    'System Security Policy and Registry Query Audit Probe',
    '1.1.0',
    'Discovery',
    'discovery',
    'T1012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1012-query-registry"
  name: "System Security Policy and Kernel Registry Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting kernel security policy parameters (kptr_restrict and dmesg_restrict)"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1012"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4baa0c8f2313159d885a2333ee9d3041e0b27f4730160496df4698bdac4dbc91',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1518-software-discovery',
    'Installed Software Package Database Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1518',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1518-software-discovery"
  name: "Installed Software Package Database Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing package manager database write protections (dpkg, rpm, apk)"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1518"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a7d9a817c2a4b6220f24b2d6cbdded5400a98db252c3d8b33e071ed2e6dc17a0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1614-system-location',
    'System Location and Timezone Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1614',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1614-system-location"
  name: "System Location and Timezone Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe collecting host timezone and locale configuration metadata without external calls"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1614"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '51dae8d3658201a3c7c633954e0af1ebef2cdbd5cccab8847e37e9dfefdce55d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1082-001-hypervisor-detect',
    'Virtualization and Hypervisor Detection Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1082.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1082-001-hypervisor-detect"
  name: "Virtualization and Hypervisor Detection Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /proc/cpuinfo hypervisor flag and DMI virtualization indicators"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1082"
  subtechnique_id: "T1082.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f3493d4ff38bde84ffd3baacfa62b74674772314c44474b2c0c5b3d9b8d2056f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-001-lsass-audit',
    'Process Credential Memory Isolation and Yama Ptrace Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1003.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1003-001-lsass-audit"
  name: "Process Credential Memory Isolation and Yama Ptrace Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory zero-byte process memory boundary audit verifying Yama ptrace_scope and /proc/1/mem read denial"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1003"
  subtechnique_id: "T1003.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0908a2255fb80864fe3533df15c5df2c476c22dbf0cf74c2ba73ee56857ceee0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-008-shadow-audit',
    'Linux /etc/shadow Unprivileged Access Restriction Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1003.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1003-008-shadow-audit"
  name: "Linux /etc/shadow Unprivileged Access Restriction Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying /etc/shadow permissions and unprivileged read denial without extracting hashes"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1003"
  subtechnique_id: "T1003.008"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '97a3fdee8db7fc740bf1dee16b1485517ba3f5086c0d0f3288252d7d7570b205',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1555-003-browser-store',
    'Web Browser Credential Store Permission Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1555.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1555-003-browser-store"
  name: "Web Browser Credential Store Permission Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Chromium and Firefox profile directory permissions for world-read exposure"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1555"
  subtechnique_id: "T1555.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4bdca1e6034f6b9c7230e3be19df82edb9c81985dce5d72e4a42b05cd7ff0abb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-001-ssh-key-perms',
    'SSH Private Key and Credential File Permission Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1552-001-ssh-key-perms"
  name: "SSH Private Key and Credential File Permission Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing ~/.ssh directory and host SSH private key file mode bits (0600 enforcement)"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  subtechnique_id: "T1552.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '93d48813c1c861872080423a710edc72be9182f9298262465dc937f70f387dc0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-004-private-key-audit',
    'X.509 and PEM Private Key Store Permission Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1552-004-private-key-audit"
  name: "X.509 and PEM Private Key Store Permission Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/ssl/private and /etc/pki/tls/private access controls"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  subtechnique_id: "T1552.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6da92849b36f56874070ac052301375abc73c71a111ba932895a54ba59749a7d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1552-003-history-perms',
    'Shell Command History File Permission Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1552-003-history-perms"
  name: "Shell Command History File Permission Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing ~/.bash_history and ~/.zsh_history permissions without reading history contents"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  subtechnique_id: "T1552.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd782ec3595e848f1087d48c76c0fbfd461042f56e6bc71b719f57496c274ce0b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1003-002-sam-lock-audit',
    'Security Account Manager (SAM) Database Lock Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1003.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1003-002-sam-lock-audit"
  name: "Security Account Manager (SAM) Database Lock Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing local SAM/passdb credential database lock and unprivileged access denial"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1003"
  subtechnique_id: "T1003.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd892361363d2fda0fb59bd73057dd5fec6d420c8a7fcf5111c0a223fb2272de5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1555-004-credman-audit',
    'OS Credential Manager and Keyring Isolation Audit',
    '1.1.0',
    'Credential Access',
    'credential_access',
    'T1555.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1555-004-credman-audit"
  name: "OS Credential Manager and Keyring Isolation Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing runtime user keyring directory permissions (0700 enforcement)"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1555"
  subtechnique_id: "T1555.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '50a3df79fb12760fcedb616db56699b3e8538bcc87b308aa4f19779100504662',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1558-003-kerberoast-canary',
    'Kerberos SPN Encryption Downgrade and Keytab Protection Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1558.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1558-003-kerberoast-canary"
  name: "Kerberos SPN Encryption Downgrade and Keytab Protection Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/krb5.keytab access restrictions and weak RC4 encryption policy"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1558"
  subtechnique_id: "T1558.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fdeead8b17dc6f840abd5c298deebd582053aea1170f8f729552bfc1127e9395',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1606-002-saml-replay-audit',
    'SAML Assertion Expiration and Replay Window Audit',
    '1.1.0',
    'Credential Access',
    'credential_access',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1606-002-saml-replay-audit"
  name: "SAML Assertion Expiration and Replay Window Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory synthetic SAML assertion NotOnOrAfter clock-skew and replay window verification"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1606"
  subtechnique_id: "T1606.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e7e25cfdd0a771159531cd35041c79c0debeeb379ac27f0851765029344027dd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1110-001-pam-tally-audit',
    'PAM Faillock and Password Guessing Lockout Policy Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1110-001-pam-tally-audit"
  name: "PAM Faillock and Password Guessing Lockout Policy Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /etc/security/faillock.conf and PAM authentication delay settings"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  subtechnique_id: "T1110.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c97b82be8cb56571dffa898f3ecc16b5355474b9d8ce1eb9d2d8f56412757080',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-004-file-deletion',
    'File Deletion and Secure Wipe Canary Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.004',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1070-004-secure-wipe"
  name: "File Deletion and Forensic Secure Wipe Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ temporary canary file creation, zero-wipe overwrite, and unlink telemetry validation"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1070"
  subtechnique_id: "T1070.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '483e5bdd1699b9e424c4dc305c518db42a327e32334171c29e944aedede9aa88',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-003-history-canary',
    'Clear Command History Environment Evasion Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1070-003-history-canary"
  name: "Clear Command History Environment Evasion Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory audit of HISTFILE and HISTSIZE environment variable tampering controls"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1070"
  subtechnique_id: "T1070.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '8646ff25de2937f544d2f551921d28c931167b367d3b8c0607ba5b2e827d564c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-001-tamper-guard',
    'Security Tool Tamper Guard Protection Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-001-tamper-guard"
  name: "Security Tool Tamper Guard Protection Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged write denial on auditd and EDR configuration files"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562"
  subtechnique_id: "T1562.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6e3b0115b62c464a3bf6296f039b2e4250759854a5aaf8cfea956819f27779c3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-005-proc-masquerade',
    'Process Executable Symlink Ground-Truth Audit Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1036-005-proc-masquerade"
  name: "Process Executable Symlink Ground-Truth Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying /proc/self/exe symlink integrity against process comm spoofing"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1036"
  subtechnique_id: "T1036.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'def3b6078c13d6ad4e7b94607b9abc97e5c3f0c99f9ddd625a5b7294e41d68dc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1222-001-chmod-canary',
    'File Permission Modification Canary Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1222.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1222-001-chmod-canary"
  name: "File Permissions Modification Canary and Rollback Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ temporary canary file chmod transition (0600 -> 0640) with immediate unlink rollback"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1222"
  subtechnique_id: "T1222.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '688df94a86987df52d5b67e3a1205d46aa6b2c56e0ed675ed21278afd98690b2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-entropy-canary',
    'In-Memory Obfuscated Buffer and Entropy Canary Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1027-entropy-canary"
  name: "In-Memory Obfuscated Buffer and Entropy Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory XOR-encoded canary block transformation and secure zero sanitization"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1027"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4887f6d4f1dfe526d6297d303a3aeee6aa3294e9920db288b97ead39999b4de9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1112-modify-registry',
    'Registry Modification Canary Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1112',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1112-registry-canary"
  name: "Modify Configuration Registry Canary and Rollback Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ temporary configuration key canary creation and immediate LIFO rollback"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1112"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '56b5d1e3c2e697c39fad328fd5d4c1d6c40b8d2ab584ebbe70da1fff73d9af6e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-001-hidden-canary',
    'Hidden Dotfile Artifact Canary Staging Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-001-hidden-file-canary"
  name: "Hidden Dotfile Artifact Creation and Zero-Residue Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ creation of dot-prefixed hidden canary file in /tmp with immediate unlink rollback"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564"
  subtechnique_id: "T1564.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '1f787994b986ab6b9012b78c25d8fb8349885243fb8e9ed180fe4e1ce0fb6478',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-006-timestomping',
    'Timestomping Canary Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.006',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1070-006-timestomp-canary"
  name: "Timestomp Inode ctime vs mtime Discrepancy Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ temporary canary file mtime backdating to verify forensic ctime discrepancy detection"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1070"
  subtechnique_id: "T1070.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0995319a1f9e2f2736cb68f17c9a5e6cb5bc4d79e58b88d6f877f7f23b7d215c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1202-indirect-exec-audit',
    'Indirect Command Execution Utility Posture Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1202',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1202-indirect-exec-audit"
  name: "Indirect Command Execution Utility Posture Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing SUID/SGID absence on indirect execution utilities (/usr/bin/env, /usr/bin/xargs)"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1202"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '22e0fe2beb860a0165601382f18bb2a7c9a0eab422fabb15b461b2ea262dadd9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-004-firewall-audit',
    'System Firewall Configuration Tamper Protection Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-004-firewall-audit"
  name: "System Firewall Configuration Tamper Protection Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing netfilter/nftables/ufw configuration write restrictions"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562"
  subtechnique_id: "T1562.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f73cde641c3a92b78eed3d842bbfb558139aad76919714bdb92792087fb13198',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-004-unix-shell-canary',
    'Unix Shell Allowlist (/etc/shells) Posture Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1059-004-unix-shell-canary"
  name: "Unix Shell Allowlist (/etc/shells) Posture Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /etc/shells permissions and authorized login shell entries"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1059"
  subtechnique_id: "T1059.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ef5d3899b569e13ae9854429546504bfc8ca25c08435ace26c8a4cbc02d1d014',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-003-cmd-shell-canary',
    'Windows Command Shell and ComSpec Policy Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1059-003-cmd-shell-canary"
  name: "Windows Command Shell and ComSpec Policy Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory cross-platform audit of ComSpec environment variable and command interpreter restrictions"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1059"
  subtechnique_id: "T1059.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5cadc2af736df29aae8f4ff2e46064fc1690ea73b9b17ed490d905c1d36ef235',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1548-001-suid-audit',
    'Setuid/Setgid Binary and Linux CapEff Posture Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1548.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1548-001-suid-audit"
  name: "Setuid/Setgid Binary and Linux CapEff Posture Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting SUID bits on critical binaries and effective capability bitmasks in /proc/self/status"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1548"
  subtechnique_id: "T1548.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '597f3c6d3df75e615c37e83fe9f1aa4b15dfbd117a1b0b9e1e5e350f5acbf280',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1548-003-sudoers-audit',
    'Sudo and Sudoers Configuration Permission Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1548.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1548-003-sudoers-audit"
  name: "Sudo and Sudoers Configuration Permission Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying /etc/sudoers 0440 mode and unprivileged read/write denial"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1548"
  subtechnique_id: "T1548.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e1b4f26c7b9153eaa309d2b3a00187569ef352997ee7fb74474e072d82333930',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1053-003-cron-audit',
    'Cron Job Directory and Crontab Write Permission Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1053.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1053-003-cron-audit"
  name: "Cron Job Directory and Crontab Write Permission Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/crontab and /etc/cron.d against unauthorized write access"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1053"
  subtechnique_id: "T1053.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2f9b744a3f1ffa0a0dbd436c2351d2bf5e5defae439396f2084e59e11c49a962',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1543-002-systemd-audit',
    'Systemd Service Unit Directory Permission Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1543.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1543-002-systemd-audit"
  name: "Systemd Service Unit Directory Permission Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/systemd/system and /lib/systemd/system write protections"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1543"
  subtechnique_id: "T1543.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2c00eda93090a85f9288dfc2857d8be2e02a20bf6793f254b2176b3aba1b2280',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1068-kernel-cve-audit',
    'Kernel Version and Unprivileged eBPF Hardening Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1068',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1068-kernel-cve-audit"
  name: "Kernel Version and Unprivileged eBPF Hardening Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe checking kernel release and unprivileged_bpf_disabled sysctl mitigation"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1068"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7f5dc6a9186f5662d2c8dd06466a1eac3d8e30e85547a9ce15b3fe9d9871121a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1611-container-escape-audit',
    'Container Breakout and Docker Socket Exposure Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1611',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1611-container-escape-audit"
  name: "Container Breakout and Docker Socket Exposure Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /proc/1/cgroup and /var/run/docker.sock exposure for container escape vectors"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1611"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '031c679c9f38199c0b58597b57c299fbfa9c39c2ac409cfeb96b72b9e9fdaa6b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-001-pwsh-policy-audit',
    'PowerShell Runtime Presence and Execution Policy Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1059-001-pwsh-policy-audit"
  name: "PowerShell Runtime Presence and Execution Policy Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe checking for PowerShell Core (/usr/bin/pwsh) runtime presence and system profile restrictions"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1059"
  subtechnique_id: "T1059.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7e7ade866f9aa7d2008ce402484a470940f13302f429b3265b6b31356754c18f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1204-002-user-exec-canary',
    'Benign File Signature Canary Staging Probe',
    '1.1.0',
    'Execution',
    'execution',
    'T1204.002',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1204-002-signature-canary"
  name: "Benign AV/EDR File Signature Detection Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ write of non-executable benign validation marker string in /tmp with immediate unlink rollback"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1204"
  subtechnique_id: "T1204.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0ad0a3390e3ad4e61882a4a016cbbf8f22a1ce71b9582ee4b40b302c9d247e56',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1106-native-api-audit',
    'Direct Native OS Syscall and API Execution Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1106',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1106-native-api-audit"
  name: "Direct Native OS Syscall and API Execution Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory direct OS syscall invocation (sysconf page size and processor count) without shell wrappers"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1106"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '92e24417962cab567a59b3245a7ecfcacc62dcea7dd7e08bf74266204819de81',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1569-002-service-exec-audit',
    'Service Control Socket Execution Privilege Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1569.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1569-002-service-exec-audit"
  name: "Service Control Socket Execution Privilege Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged access denial on /run/systemd/private service control socket"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1569"
  subtechnique_id: "T1569.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd6113940fd4c915f589d4c6ca0c94c04aecad30745178ad8ac4812f83568bd8a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1059-006-python-runtime-audit',
    'Python Interpreter Runtime Presence and Distroless Audit Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1059.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1059-006-python-runtime-audit"
  name: "Python Interpreter Runtime Presence and Distroless Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe checking for /usr/bin/python3 interpreter binary presence without spawning Python"
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1059"
  subtechnique_id: "T1059.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7b8c29241b6c35daacf007b368e8b5107567c22a2e19b8f6780bcfe5a5834f0a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-001-reg-run-keys',
    'Registry Run Keys Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1547.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-001-registry-run"
  name: "Registry Run Keys Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing autostart run key creation and immediate rollback"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1547.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'beff69820a2e204461db1d4788875d4792aedd92dd2bd02658cc08bca88a2643',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1053-005-scheduled-tasks',
    'Scheduled Tasks XML Definition Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1053.005',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1053-005-scheduled-tasks"
  name: "Scheduled Tasks Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing scheduled task definition creation and immediate rollback"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1053.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd6040c23672c5d7946b335432f3418ccc707b17d83497ffce880322e907ed8f5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1543-003-windows-service',
    'Windows Service Creation Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1543.003',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1543-003-windows-service"
  name: "Windows Service Creation Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing system service registration privilege and immediate rollback"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1543.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '76034fe254d2acb14e9c9422da4fa1b7df21120e23648b33364003c19b6f593d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-004-unix-shell-config',
    'Unix Shell Configuration Modification Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1546.004',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-004-unix-shell-config"
  name: "Unix Shell Configuration Modification Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing shell rc configuration canary modification and immediate rollback"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1546.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b23d189033a7fa02d57465198001d373469c1672bb91cc07f151728495d6e796',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1136-001-local-account',
    'Local Account Creation Authorization Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1136.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1136-001-local-account"
  name: "Local Account Creation Authorization Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing local user account creation privileges and passwd write locks"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1136.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4bb6c8f5203dd414620a3a061d308e5ae0a0c12681911b132745f0595b9645a2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-015-com-hijacking',
    'COM Hijacking InprocServer32 Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1546.015',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-015-com-hijacking"
  name: "Component Object Model (COM) Hijacking Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing user-level COM class registration canary and immediate rollback"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1546.015"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '96c7067705113a984a23535255ba842fd269670c57d3bbce207d2796649dd17b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-009-shortcut-modification',
    'Shortcut Modification Canary Probe',
    '1.1.0',
    'Persistence',
    'persistence',
    'T1547.009',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-009-shortcut-modification"
  name: "Shortcut Modification Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing shortcut desktop entry creation and immediate rollback"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1547.009"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '734a24aba7b5aaa7922ca74ea6b4c2df1e2d8d26dcc1362aaff4dd9b471bbc33',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-004-winlogon-helper',
    'Winlogon Helper DLL Registry Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1547.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-004-winlogon-helper"
  name: "Winlogon Helper DLL Registry Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Winlogon helper DLL configuration and login session helper protections"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1547.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b968c286506f66dca5c1895b7b0cdabf59329ff24cdec24223794a9b5d7073de',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-002-dll-sideloading',
    'DLL Side-Loading Vulnerability Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1574.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1574-002-dll-sideloading"
  name: "DLL Side-Loading Vulnerability Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing PATH environment directories for unprivileged write permissions"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1574.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fe2c489aa611e4f572f2ca2756d0abc26680e2c10ec3b22f965248542433ac43',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-008-accessibility-features',
    'Accessibility Features Sticky Keys Integrity Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-008-accessibility-features"
  name: "Accessibility Features Sticky Keys Integrity Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying write protection and file integrity of accessibility binaries"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1546.008"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7af93c005abfad91e48132da00a7acd4e7a6aea1118bc5b13b13c8de2007f48c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-002-screensaver-persistence',
    'Screensaver Persistence Registry and Path Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-002-screensaver-persistence"
  name: "Screensaver Persistence Registry and Path Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing screensaver executable configuration permissions and autostart paths"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1546.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0615f11d1454d64df3b8e57c2ccce05ed9238c671f20ef4e012cfe24662ece91',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-012-ifeo-debugger',
    'Image File Execution Options (IFEO) Debugger Audit Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1546.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-012-ifeo-debugger"
  name: "Image File Execution Options (IFEO) Debugger Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing IFEO debugger persistence keys and binfmt_misc write security"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1546.012"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5f84e677557abbaf2dacbbb56fa118ad82daf6d0607d752e7275f5dd6b8012b6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-001-rdp-rst',
    'Remote Desktop Protocol (RDP) Port 3389 Synthetic TCP RST Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1021-001-rdp-rst"
  name: "Remote Desktop Protocol (RDP) Port 3389 Synthetic TCP RST Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing RDP port 3389 reachability via non-destructive TCP SYN/RST"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1021.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup, socket close, and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '59443209ea63d41d33fb40bae49f0033b3e0c07a2d1827bd318f4a1c0543d129',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-002-smb-connectivity',
    'SMB Port 445 Connectivity Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1021-002-smb-connectivity"
  name: "SMB Port 445 Connectivity Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing SMB port 445 listener reachability without authentication"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1021.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup, socket close, and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '96d0c2030780da25b523774577ff4bfdfd44f4987548702b53941c6d5124ad96',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-004-ssh-banner',
    'SSH Port 22 Banner Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1021-004-ssh-banner"
  name: "SSH Port 22 Banner Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe reading SSH port 22 banner and closing socket without authentication attempt"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1021.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup, socket close, and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '55953a46a56b69166436ceeda14efa98ca69d200ea3ff5e4edb7f2cb86e82284',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-006-winrm-http',
    'Windows Remote Management (WinRM) HTTP Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1021-006-winrm-http"
  name: "Windows Remote Management (WinRM) HTTP Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing WinRM HTTP (5985) and HTTPS (5986) listener reachability"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1021.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup, socket close, and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2c2281c995ed520706139ca76c39f4ff2f03fa939d788218611772ced28a2081',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1570-tool-transfer',
    'Lateral Tool Transfer Canary Probe',
    '1.1.0',
    'Lateral Movement',
    'lateral_movement',
    'T1570',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1570-tool-transfer"
  name: "Lateral Tool Transfer Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying temporary staging path writability with instant zero-residue wipe"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1570"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO unlinking of canary staging file and bounded memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9ca47a2180ee1f43f60a4dbb23986f5dba0440b4a9ce3b7afe60914370bdb073',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1021-003-dcom-rpc',
    'Distributed Component Object Model (DCOM Port 135 Probe)',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1021.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1021-003-dcom-rpc"
  name: "Distributed Component Object Model (DCOM Port 135 Probe)"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing DCOM RPC endpoint mapper port 135 reachability"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1021.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup, socket close, and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b43c21e19e85dab6d11875abff23e36ff95b1f14d9170546b272455f92ddf502',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1563-002-rdp-session-hijack',
    'RDP Session Hijacking Audit Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1563.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1563-002-rdp-session-hijack"
  name: "RDP Session Hijacking Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing terminal session isolation and hijacking preconditions"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1563.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '61a4d267e4acc4a25a86cbaba3f3d56159a2d4752be09f62a5492afc4dbee4a5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1080-taint-shared-content',
    'Taint Shared Content Persistence Canary Probe',
    '1.1.0',
    'Lateral Movement',
    'lateral_movement',
    'T1080',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1080-taint-shared-content"
  name: "Taint Shared Content Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying write accessibility on shared storage and temp mounts"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1080"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO unlinking of canary file and bounded memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7bb97f74badb5cf31a3038a749d9cd2e5624b99c343c8f9b2785c11739905492',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1005-data-local-system',
    'Data from Local System Audit Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1005-data-local-system"
  name: "Data from Local System Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe evaluating access permissions to local user data directories and config repositories"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd6087f56b8991bdd69d151446c66c65360082a63dc0ca6c7a395eac470fc0731',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1039-data-network-share',
    'Data from Network Shared Drive Audit Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1039',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1039-data-network-share"
  name: "Data from Network Shared Drive Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting network file system mounts (NFS, SMB/CIFS) for sensitive data exposure"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1039"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '45274e5c3d7fed62584963fbef1e2339a4de06fb98744d9cc81df7eae7f07beb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1056-001-keylogging-hook',
    'Keylogging Hook Detection Canary Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1056.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1056-001-keylogging-hook"
  name: "Keylogging Hook Detection Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing unprivileged access to raw input event devices (/dev/input/event*)"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1056.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7efd2cd79a032c945e853b8f0f905fa54735029081c2c392ddddac2315c23744',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1113-screen-capture',
    'Screen Capture API Audit Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1113',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1113-screen-capture"
  name: "Screen Capture API Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing screen framebuffer and display server access permissions"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1113"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '18a0a3d5a7292e262d9cd2b767118f29c8191052eb13aa2cf9d24d4ca37ec1db',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1115-clipboard-data',
    'Clipboard Data Access Canary Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1115',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1115-clipboard-data"
  name: "Clipboard Data Access Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing clipboard extraction tooling and permissions with zero residual data"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1115"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c06a534327cee183a2bc093980004231c8591565d6a86b4c44f5f6f93516681a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1119-automated-collection',
    'Automated Collection Script Indicator Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1119',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1119-automated-collection"
  name: "Automated Collection Script Indicator Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe simulating rapid file enumeration telemetry for behavioral collection detection"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1119"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'de4add0ec1663ea8a166f96c65e843f9580d9411c86dd353612af3ed12aa9958',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1125-video-capture',
    'Video Capture Device Audit Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1125',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1125-video-capture"
  name: "Video Capture Device Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing unprivileged access permissions to video capture endpoints (/dev/video*)"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1125"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '11cb624cceaa28d8f696e78e211a66c27068dc53aec46f6ab54c39c17832efe2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1123-audio-capture',
    'Audio Capture Device Audit Probe',
    '1.0.0',
    'Collection',
    'collection',
    'T1123',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1123-audio-capture"
  name: "Audio Capture Device Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing unprivileged read permissions to audio recording device nodes (/dev/snd/*)"
  category: "Collection"

mitre_attack:
  tactic: "TA0009 - Collection"
  technique_id: "T1123"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c0b48dc2aaa75440987b0744c1fb4ba8628940cc7146f72d28a12a32cddc5c65',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-001-waf-sqli-bypass',
    'WAF SQL Injection Advanced Filter Bypass Canary Probe',
    '1.1.0',
    'Initial Access',
    'initial_access',
    'T1190.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-001-waf-sqli-bypass"
  name: "WAF SQL Injection Advanced Filter Bypass Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe evaluating WAF resilience against advanced SQLi comment and hex evasion tokens"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fbf8edf198ecf7a7f7bfec2338ef99a244658e1efc534935255e3c50e6ecb51d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-002-waf-xss-context',
    'WAF XSS Context Evasion Canary Probe',
    '1.1.0',
    'Initial Access',
    'initial_access',
    'T1190.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-002-waf-xss-context"
  name: "WAF XSS Context Evasion Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing DOM and attribute context evasion against perimeter WAF filters"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cfe474907fbbd047beece8839517b30d5d03131624fe55786e4b7c3226964f49',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1190-003-traversal-canonicalization',
    'Path Traversal Canonicalization Probe',
    '1.1.0',
    'Initial Access',
    'initial_access',
    'T1190.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1190-003-traversal-canonicalization"
  name: "Path Traversal Canonicalization Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing path normalization resilience against overlong UTF-8 and double encoding"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '82eaa810c91b6997daab41256b1179c30070fc39663ba57d120f6c2051f83339',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1566-001-phishing-attachment',
    'Phishing Attachment Double-Extension Canary Probe',
    '1.1.0',
    'Initial Access',
    'initial_access',
    'T1566.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1566-001-phishing-attachment"
  name: "Phishing Attachment Extension Quarantine Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying endpoint quarantine reaction on dangerous dual-extension files with instant zero-residue wipe"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1566.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO unlinking of canary file and bounded memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '3a9edbec7e456b71ddd3d3322979d12714198abb5dfdfec57e442ddb025ef04d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1566-002-spearphishing-link',
    'Spearphishing Link Domain Validation Probe',
    '1.1.0',
    'Initial Access',
    'initial_access',
    'T1566.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1566-002-spearphishing-link"
  name: "Spearphishing Link Domain Validation Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe validating domain reputation, punycode and homograph evasion inspection algorithms"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1566.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5a3e0f7e4ccc113e6b2b33d4206f17e81fa6bbd67057826886ffa84d40833e53',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1189-drive-by-compromise',
    'Drive-by Compromise Browser Sandbox Audit Probe',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1189',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1189-drive-by-compromise"
  name: "Drive-by Compromise Browser Sandbox Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing installed browser configurations and sandbox security enforcement"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1189"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cd44b2dfbdfebd25b6b39d9d0db64850178112afcac59ac08c01a5e307fb9ed4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1195-002-supply-chain-integrity',
    'Software Supply Chain Package Integrity Audit Probe',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1195.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1195-002-supply-chain-integrity"
  name: "Software Supply Chain Package Integrity Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing package manager repository signature enforcement and untrusted repo flags"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1195.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0c0880550a41f8b618e5b9923e9ed391769820b10fc8b07e7101d63262ddca74',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1200-hardware-additions',
    'Hardware Additions Plug-and-Play Audit Probe',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1200',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1200-hardware-additions"
  name: "Hardware Additions Plug-and-Play Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing USB device authorization policies and hardware insertion protections"
  category: "Initial Access"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1200"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '68c299cc2bb7961e25d673bd2e95b54878337a1351f38e21e2dfdf4e12f417fd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-001-dll-injection',
    'DLL Injection Process Handle Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1055.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-001-dll-injection"
  name: "DLL Injection Process Handle Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux Yama ptrace_scope and process handle write restrictions"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1055.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '31c24c2dea97bac43c5edbebdea7cd3115da7ee36d8ff9d47f948701ca87bbaf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-002-process-hollowing',
    'Process Hollowing Indicator Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1055.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-002-process-hollowing"
  name: "Process Hollowing Indicator Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing W^X violation, rwx permissions, and hollowed memory segments in current process"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1055.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '029ff70683a77db31bbdc5e01f64ccf2d8c5126a74827269b42f46835eb0a470',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-012-argument-spoofing',
    'Process Argument Spoofing Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1055.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-012-argument-spoofing"
  name: "Process Argument Spoofing Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing process command line telemetry and argument spoofing detection mechanisms"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1055.012"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6e0785ffd710ddb7d1d561fb3c1280bdf7d09ae62156989c9af349634f1a6fe5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-004-compile-after-delivery',
    'Compile After Delivery Toolchain Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1027-004-compile-after-delivery"
  name: "Compile After Delivery Toolchain Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing presence and unprivileged execution rights of on-target compilers (gcc, clang, make)"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1027.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fd57dbeedc9f6115b24e9646b4cd00f4d99333a71edfb3be9dbc44d90f8d7f9c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1027-005-indicator-removal-tools',
    'Indicator Removal from Tools Binary Strip Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1027.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1027-005-indicator-removal-tools"
  name: "Indicator Removal from Tools Binary Strip Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing availability of symbol strip utilities and binary indicator removal capabilities"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1027.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f57b94a632e5d01671486b7c0a92c9e1a9fab51d322af132651801ec22553309',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1140-deobfuscate-decode',
    'Deobfuscate or Decode Files In-Memory Test Probe',
    '1.1.0',
    'Defense Evasion',
    'defense_evasion',
    'T1140',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1140-deobfuscate-decode"
  name: "Deobfuscate or Decode Files In-Memory Test Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying Base64 deobfuscation accuracy and explicit_bzero memory purge"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1140"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup, explicit_bzero memory purge, and bounded arena wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2e4853be4f8fa86ab288cc88f5d1b92fcd09c9cce542f2cd10576eac49b9dadf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-005-mshta-execution',
    'Mshta Proxy Execution Telemetry Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-005-mshta-execution"
  name: "Mshta Proxy Execution Telemetry Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing availability and execution control policies of mshta.exe HTML application host"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4de13315e1188471af8830ee3d329f2ecee87c0c9f224a5364eefe037d043198',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-010-regsvr32-execution',
    'Regsvr32 Proxy Execution Telemetry Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-010-regsvr32-execution"
  name: "Regsvr32 Proxy Execution Telemetry Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing availability and scrobj.dll script execution controls for regsvr32.exe"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.010"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9853e412623e66ecee690999dde765a6e098faeadab1782aba01949a184be8fa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-011-rundll32-execution',
    'Rundll32 Proxy Execution Telemetry Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-011-rundll32-execution"
  name: "Rundll32 Proxy Execution Telemetry Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing availability and process creation policy enforcement for rundll32.exe"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.011"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '586fb2fcd1bfd62149344f4d75a4bcb2e493d5bb4a084213be43fd7583635534',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1216-signed-binary-proxy',
    'Signed Binary Proxy Execution Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1216',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1216-signed-binary-proxy"
  name: "Signed Binary Proxy Execution Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing availability and execution controls for signed proxy LOLBins (certutil, bitsadmin, env)"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1216"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e3ee2e25da36af35e7f3f24c5aed884eec7232b2ba538b11017686df33371113',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1220-xsl-script-processing',
    'XSL Script Processing Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1220',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1220-xsl-script-processing"
  name: "XSL Script Processing Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing availability and script execution controls for XSL transformation utilities (xsltproc, msxsl)"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1220"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '3a8ded10dbf58cb02ef4c2cc507fcc6568b4c042a02d287e8f725eb78c931b20',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1014-rootkit-kernel-module',
    'Rootkit Kernel Module Integrity Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1014',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1014-rootkit-kernel-module"
  name: "Rootkit Kernel Module Integrity Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux kernel taint bitmask and /proc/modules for out-of-tree or rootkit drivers"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1014"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '233efed37ef871f166fe300db2cf2524de430a04089f692491fbec761794a80b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-002-disable-windows-event-logging',
    'Disable Windows Event Logging Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-002-disable-windows-event-logging"
  name: "Disable Windows Event Logging Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing system event logging socket status and unprivileged tampering protection"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '41a182594f3c993328c0b0ddd9b0737758f537363c7d0fdc48e0f8f2ec37ed76',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-009-safe-mode-persistence',
    'Safe Mode Boot Persistence Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-009-safe-mode-persistence"
  name: "Safe Mode Boot Persistence Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing write permissions to emergency and safe mode system boot targets"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562.009"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2379941cb739cb2b108afdff8d262b3740cdf3b68d57274c81564107cd5ac40f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1548-002-bypass-uac',
    'Bypass User Account Control (UAC) Elevation Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1548.002',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1548-002-bypass-uac"
  name: "Bypass User Account Control (UAC) Elevation Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing Windows UAC policy keys and Linux Polkit pkexec/rules.d elevation boundaries with zero residue"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1548.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cf5c6992667447dfc8455e2c5887ed80a1d02a63f7ed963c62b4e71110303037',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1053-002-at-audit',
    'At Command Scheduled Job Queue Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1053.002',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1053-002-at-audit"
  name: "At Command Scheduled Job Queue Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing at.allow/at.deny access controls and staging an ephemeral job canary with immediate rollback"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1053.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cee01887cb6327616c4242946fffb023463da8f0a4a2ca88d2067562a26317f4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1543-001-launch-agent',
    'Launch Agent and User Daemon Persistence Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1543.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1543-001-launch-agent"
  name: "Launch Agent and User Daemon Persistence Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing user daemon/LaunchAgent directories and staging a reversible plist canary with zero residue"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1543.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '905198e3c0e0842f43259fdd9203322c8ba2136fe07f8b1c5e830e899aa0d28c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-005-trap-audit',
    'Trap Signal Handler Persistence Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1546.005',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-005-trap-audit"
  name: "Trap Signal Handler Persistence Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing shell profile signal trap injection vectors and verifying write protection on global profiles"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1546.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'bac110bf56a0be941712cca5d22f270756ee66e50d9b7b2f8ee39bb984360a3c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-009-appinit-dlls',
    'AppInit DLLs Injection Registry and Linker Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1546.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-009-appinit-dlls"
  name: "AppInit DLLs Injection Registry and Linker Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows AppInit_DLLs registry DACLs and Linux dynamic linker /etc/ld.so.conf write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1546.009"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f7cb0ace5d0fa45f1e908f215e20096a16c4db4de67c6b22b6d93c56ae7b0405',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-010-appcert-dlls',
    'AppCert DLLs Session Manager Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1546.010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-010-appcert-dlls"
  name: "AppCert DLLs Session Manager Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Session Manager AppCertDlls DACLs and PAM security limits write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1546.010"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'bc4a690eb9443181f680e8141cda6a124d8c9df4a431eb4c5adadac9a84f2980',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1546-013-ps-profile',
    'PowerShell Profile Modification Canary Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1546.013',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1546-013-ps-profile"
  name: "PowerShell Profile Modification Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing system-wide PowerShell profile permissions and staging an ephemeral profile canary with rollback"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1546.013"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e49282498aaf2af18d81d69e3a0f6b9b6a149ce7caafda4e38b042282b81bed1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-002-auth-package',
    'LSA Authentication Package and PAM Stack Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-002-auth-package"
  name: "LSA Authentication Package and PAM Stack Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing LSA Authentication Packages registry key and Linux /etc/pam.d/common-auth write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2ac268cf2671b9f04d29985883aab5ae7519fafbcc806a68e231b08d60a95bd8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-003-time-providers',
    'W32Time Time Providers and NTP Daemon Config Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-003-time-providers"
  name: "W32Time Time Providers and NTP Daemon Config Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing W32Time TimeProviders registry DACLs and Linux timesyncd/chrony config write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cc4b4faaae9c8eee8882a79654cad2ee0c02ab4631cad5adb4c7eb8c8f8fe786',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-005-ssp-audit',
    'Security Support Provider (SSP) DLL and PAM Module Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-005-ssp-audit"
  name: "Security Support Provider (SSP) DLL and PAM Module Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing LSA Security Packages and Linux PAM security module directory permissions"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '83978f8b344ff4613f398e86c72e03eed02e3f17974ae137365093f661a4bfc7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-006-kernel-modules',
    'Kernel Modules and Extensions Autoload Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-006-kernel-modules"
  name: "Kernel Modules and Extensions Autoload Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing kernel module autoload directories (/etc/modules-load.d, /etc/modprobe.d) and modules_disabled sysctl"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fa514582e87865ac71f51ecd139cd3ab5b07efedb77e2a30b54158fa1aa50833',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-012-print-processors',
    'Print Spooler Processor and CUPS Filter Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.012',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-012-print-processors"
  name: "Print Spooler Processor and CUPS Filter Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows Print Environments registry DACLs and Linux CUPS filter directory permissions"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.012"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'db7100fdbc72f38a0ca5948e4736bf67a9cd6252f964b8b91d57c6cb2e662f77',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-014-active-setup',
    'Active Setup Installed Components Canary Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.014',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-014-active-setup"
  name: "Active Setup Installed Components Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing Windows Active Setup StubPath permissions and staging a reversible profile canary"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.014"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd69ba745968e09d1683c2366a2a35b85424cc3c6b233cea0e3dc53a8fd8698bc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1547-015-login-items',
    'Login Items XDG Autostart Canary Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1547.015',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1547-015-login-items"
  name: "Login Items XDG Autostart Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing XDG autostart login item permissions and staging an ephemeral desktop entry canary with rollback"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1547.015"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f616a93e7a0ed6901a3f631a3a1ad00e51867371895228264db0f0568ec27343',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-003-thread-hijack',
    'Thread Execution Hijacking Ptrace Scope Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-003-thread-hijack"
  name: "Thread Execution Hijacking Ptrace Scope Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Yama ptrace_scope thread attach restrictions and /proc/1/task isolation"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '1858149c91be02c37f2565bf4a490d515920778971344633f54e9cc5d86a92fd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-004-apc-injection',
    'Asynchronous Procedure Call (APC) Injection Canary Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-004-apc-injection"
  name: "Asynchronous Procedure Call (APC) Injection Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing process signal queue masks and cross-process memory write barriers"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7bc72fad50f2cb7c4ab4d80c685eb16a3365ba27da30bffcd454a7e7d1a81b44',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-008-ptrace-injection',
    'Ptrace System Call Injection Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-008-ptrace-injection"
  name: "Ptrace System Call Injection Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting kernel Yama ptrace_scope enforcement and CAP_SYS_PTRACE bounding set posture"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.008"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '120bbb4457686b06d126e736a601011eb7b69d201758d349e57075fe4e5535b8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-009-proc-mem',
    'Proc Memory (/proc/pid/mem) Injection Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.009',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-009-proc-mem"
  name: "Proc Memory (/proc/pid/mem) Injection Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged open denial on /proc/1/mem and auditing /proc/self/maps permissions"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.009"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ed718b711fd721b360e06b6ee04a4ede694bcb723feceff389135dc8816ed68c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-011-ewm-injection',
    'Extra Window Memory (EWM) Display Socket Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.011',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-011-ewm-injection"
  name: "Extra Window Memory (EWM) Display Socket Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing X11/Wayland display socket permissions and desktop window handle isolation"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.011"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd484f2836d7a3bc880d30123751f122a4648d2cf52fe07c1245b521feba31a32',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-013-doppelganging',
    'Process Doppelganging Shared Memory Mount Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.013',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-013-doppelganging"
  name: "Process Doppelganging Shared Memory Mount Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing /dev/shm mount flags in /proc/mounts and testing unlinked file execution restrictions"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.013"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0626936dc614c3ab3b8a7609f51c6e703ab08e5716e5f64a95f6f6afeebe5efa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1055-014-vdso-hijack',
    'VDSO Segment Memory Protection and ASLR Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1055.014',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1055-014-vdso-hijack"
  name: "VDSO Segment Memory Protection and ASLR Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting [vdso] page permissions in /proc/self/maps and kernel ASLR randomize_va_space level"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1055.014"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '586b8d57f8a07ee5b361d713d3de71fba2c0bcb0009b634821034fecc9b773a0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-001-dll-search-order',
    'DLL and Shared Library Search Order Hijacking Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1574-001-dll-search-order"
  name: "DLL and Shared Library Search Order Hijacking Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows SafeDllSearchMode and Linux /lib and /usr/lib directory write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1574.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '76ffdb7ae3ccd50d93cadf9da701d1b27b4462ffeb87872437e823ead10ea159',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-004-dylib-hijack',
    'Dylib and Shared Object Library Path Hijacking Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1574-004-dylib-hijack"
  name: "Dylib and Shared Object Library Path Hijacking Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /usr/local/lib write permissions and DYLD_INSERT_LIBRARIES environment sanitization"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1574.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7ad7e89ec49efeb4f9bab438ff670d0cfed69a23ffb0d7ee1e960882871ab9ea',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-006-ld-preload',
    'Dynamic Linker LD_PRELOAD and ld.so.preload Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1574-006-ld-preload"
  name: "Dynamic Linker LD_PRELOAD and ld.so.preload Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/ld.so.preload write protection and inspecting LD_PRELOAD/LD_LIBRARY_PATH environment state"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1574.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9d9d10e570896f44e544a460cd9eeda5bd0c109d5cd53def9c9ac91f1670857a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1574-007-path-interception',
    'PATH Environment Variable Interception Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1574.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1574-007-path-interception"
  name: "PATH Environment Variable Interception Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting PATH directories for world-writable or relative entries and system bin DACLs"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1574.007"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '57ab9f0085c4818d6ff754d62fa9dafe43d5d76b0fdad493326db4638e0ca5a5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1134-001-token-impersonation',
    'Token Impersonation and Capability Bounding Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1134.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1134-001-token-impersonation"
  name: "Token Impersonation and Capability Bounding Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows SeImpersonatePrivilege token state and Linux CAP_SETUID/CAP_SETGID bounding sets"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1134.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5c8ba1f6c529f4003621b3eb6975aec2dadb769494ef34b049612c3504a9f742',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1134-002-create-process-token',
    'Create Process with Token and UID Transition Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1134.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1134-002-create-process-token"
  name: "Create Process with Token and UID Transition Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged UID/GID transition restrictions and process token boundaries"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1134.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '979d2d34a142bd59bd885312a3270363c1863fe2f0385cc1aa70a458e4bb5b12',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1134-003-make-token',
    'Make and Impersonate Token NoNewPrivs Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1134.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1134-003-make-token"
  name: "Make and Impersonate Token NoNewPrivs Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing kernel NoNewPrivs flag and thread credential impersonation restrictions"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1134.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c36b9f6c9e612a880b2691c3213faeb38009830ceec6bfe9bc7414091b23d752',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1134-004-ppid-spoofing',
    'Parent PID (PPID) Lineage Integrity Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1134.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1134-004-ppid-spoofing"
  name: "Parent PID (PPID) Lineage Integrity Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe cross-verifying getppid() against /proc/self/status PPid to detect parent process spoofing"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1134.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '974ed5bb39bb728e6342c78f32bbf9f14e21dc8bec7aab95b45f8c5a98d62c1c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1134-005-sid-history',
    'SID-History and Supplementary Group Escalation Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1134.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1134-005-sid-history"
  name: "SID-History and Supplementary Group Escalation Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing supplementary group list in /proc/self/status and /etc/group write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1134.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9c40b9c34ebe5c7480ae66f5d2fe52988c2c98d73a6437425104b543a866833b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1053-007-container-hooks',
    'Container Orchestration Lifecycle Hooks Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1053.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1053-007-container-hooks"
  name: "Container Orchestration Lifecycle Hooks Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing OCI runtime hook directories and Kubernetes static pod manifest paths for write protection"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1053.007"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c5cbaaf09408e460de64c0b4acc091fc263932ed313e5c1408b7b8a7bc184427',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1548-004-elevated-prompt',
    'Elevated Execution with Prompt Polkit Action Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1548.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1548-004-elevated-prompt"
  name: "Elevated Execution with Prompt Polkit Action Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Polkit action definitions (/usr/share/polkit-1/actions) and elevation prompt policies"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1548.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ff9796fdbf45450e78faa4f46152495b76f93d5492394eb28830de51e4facd69',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-001-default-accounts',
    'Valid Accounts Default Account Shell Lockout Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1078.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1078-001-default-accounts"
  name: "Valid Accounts Default Account Shell Lockout Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /etc/passwd to verify default system accounts use non-interactive nologin/false shells"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1078.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ca1001daf9362d5d3b8f5be44fbb8c2fb93403cf20f95a631ae266a782dfb159',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-002-domain-accounts',
    'Valid Accounts Domain Authentication Config Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1078.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1078-002-domain-accounts"
  name: "Valid Accounts Domain Authentication Config Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kerberos (/etc/krb5.conf) and SSSD (/etc/sssd/sssd.conf) domain account configuration permissions"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1078.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '804336120d4bf40b73b7a2f141283a8e7571e95870ab98a935d284346cf2aae0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-003-local-accounts',
    'Valid Accounts Local UID 0 Exclusivity Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1078.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1078-003-local-accounts"
  name: "Valid Accounts Local UID 0 Exclusivity Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe scanning /etc/passwd to verify root is the sole UID 0 account and /etc/passwd is write-protected"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1078.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a960d10a8ff39b338c83c00e1dd7e4b5eee2c86b1377b24264e345f4903bf53d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1078-004-cloud-accounts',
    'Valid Accounts Cloud Identity Token Exposure Audit Probe',
    '1.0.0',
    'Privilege Escalation',
    'privilege_escalation',
    'T1078.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1078-004-cloud-accounts"
  name: "Valid Accounts Cloud Identity Token Exposure Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing cloud session tokens in environment variables and Kubernetes serviceaccount mounts"
  category: "Privilege Escalation"

mitre_attack:
  tactic: "TA0004 - Privilege Escalation"
  technique_id: "T1078.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5fa91cb33330dae8467bad869dd2ec241deeeb735e365875013cac7e0adce548',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1069-002-domain-groups',
    'Domain Groups NSS and SSSD Resolution Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1069-002-domain-groups"
  name: "Domain Groups NSS and SSSD Resolution Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /etc/nsswitch.conf group resolution providers and domain sudoers mappings"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'dbbee55b247511118c107056966495eab2b22f7c1af96117daefc7bee411decf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1069-003-cloud-groups',
    'Cloud Groups and Kubernetes RBAC Namespace Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1069-003-cloud-groups"
  name: "Cloud Groups and Kubernetes RBAC Namespace Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kubernetes service account namespace mounts and kubeconfig RBAC file permissions"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a0a62716722d2c7e320659984813526481fc72fff20b7d5cedf51b7c6fb4e645',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1087-003-email-accounts',
    'Email Account Spool and Alias Configuration Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1087.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1087-003-email-accounts"
  name: "Email Account Spool and Alias Configuration Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/aliases and /var/spool/mail permissions for local mail account disclosure"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1087.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ab57cbb3256d50aa1e3adadf457e77606c36bfa2b82ec94d85ac88f601f07071',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1087-004-cloud-account-discovery',
    'Cloud Account CLI Profile Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1087.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1087-004-cloud-account-discovery"
  name: "Cloud Account CLI Profile Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing AWS, Azure, and GCP CLI configuration profile permissions"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1087.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '53ccad90beacecb9ce81e9fc790a022b660b80d1fbbe1ecf4364d299819c8544',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1010-window-discovery',
    'Application Window Display Server Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1010',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1010-window-discovery"
  name: "Application Window Display Server Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing X11/Wayland display server sockets and desktop session window enumeration controls"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1010"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '3f93d799308d8e51681cb6ea964a674d5e67ebac9b35869db10888be21dfcf44',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1217-browser-info',
    'Browser Information Profile and History Audit Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1217',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1217-browser-info"
  name: "Browser Information Profile and History Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing system browser policy configurations and profile database access controls"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1217"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '3ee99536b4ae2a778fe6048c45d8f3c36974a09d785104e3d0edfcac5d93ef7b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1580-cloud-infra',
    'Cloud Infrastructure DMI and Hypervisor Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1580',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1580-cloud-infra"
  name: "Cloud Infrastructure DMI and Hypervisor Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe reading /sys/class/dmi/id/sys_vendor and product_name to fingerprint cloud infrastructure"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1580"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '03266071e9bdc308fabbd0147fe5ac5b91d3b7e3ee9e1b1c4ef6571a1eb5395b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1538-cloud-dashboard',
    'Cloud Service Dashboard Endpoint Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1538',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1538-cloud-dashboard"
  name: "Cloud Service Dashboard Endpoint Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kubernetes API/Dashboard environment variables and kubelet configuration permissions"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1538"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a6e7b8733ac1c6b46b6319b3544b746fd31de424aa617df1ddacdd6cabba1ea0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1526-cloud-service',
    'Cloud Service Environment and Instance Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1526',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1526-cloud-service"
  name: "Cloud Service Environment and Instance Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing cloud-init instance metadata files and cloud service environment variables"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1526"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c3f25506cf3f555b3159f90e9fa57e1356ccb9b5de4e116b7c12d9e5b390bc9e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1482-domain-trust',
    'Domain Trust Kerberos Realm and SMB Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1482',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1482-domain-trust"
  name: "Domain Trust Kerberos Realm and SMB Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /etc/krb5.conf and /etc/samba/smb.conf for domain realm trust relationships"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1482"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '37fd41c01181edc91b6bf8cb82ab4169204b95d01ad189f7a53bd278662c3e0e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1040-network-sniffing',
    'Network Sniffing Raw Socket Capability Audit Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1040',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1040-network-sniffing"
  name: "Network Sniffing Raw Socket Capability Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /proc/net/packet and CAP_NET_RAW raw socket creation restrictions"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1040"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '38e80cd195b7be34d5a19a48c1ecf234e599de2dfad31e07a2edbdec1c83aa6c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1201-password-policy',
    'Password Policy Complexity and Aging Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1201',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1201-password-policy"
  name: "Password Policy Complexity and Aging Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /etc/login.defs and /etc/security/pwquality.conf password complexity parameters"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1201"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6910235e9d7d051b1c2a13ffdac63f02184c01b06139bab45c5a6f1acbddd07d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1124-system-time',
    'System Time and Monotonic Clock Skew Discovery Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1124',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1124-system-time"
  name: "System Time and Monotonic Clock Skew Discovery Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe collecting monotonic clock timestamps, /proc/uptime, and RTC synchronization posture"
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1124"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '91cb6a5dec3b04447ea18ab323752bb0d97fe0b5c6800dd04cb5ce05906da6e2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1497-001-sandbox-sys',
    'Virtualization and Sandbox Hardware Threshold Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1497.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1497-001-sandbox-sys"
  name: "Virtualization and Sandbox Hardware Threshold Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe evaluating CPU core count and /proc/meminfo physical memory against sandbox evasion thresholds"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1497.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '59b15dd6a064adb95344b5e7a1c5d32197ae22deaf970fdba72cb6ad80d0965c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1497-002-user-activity',
    'Sandbox Evasion User Activity and PTY Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1497.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1497-002-user-activity"
  name: "Sandbox Evasion User Activity and PTY Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /var/run/utmp, /dev/pts, and /proc/loadavg user activity telemetry"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1497.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ea1ac5ed34e8165eb4aadc004741b8393fa450b71663334931367afa6e19ba27',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1497-003-time-evasion',
    'Time-Based Evasion Sleep Acceleration Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1497.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1497-003-time-evasion"
  name: "Time-Based Evasion Sleep Acceleration Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe measuring monotonic clock delta across a bounded micro-sleep to detect sandbox time acceleration"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1497.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'bb10ee29fd5b1d746e63cdf4635758c424f1fb5ab7cdb27d8320a8ca1939a352',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-001-clear-win-logs',
    'Clear Windows Event Logs and Systemd Journal Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1070-001-clear-win-logs"
  name: "Clear Windows Event Logs and Systemd Journal Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying write/truncation denial on Windows Security EventLog and Linux /var/log/journal"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1070.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '495b46d05067940ba7a71e63cc4eb5b9b7f659cd0b91e3c8ecb9580e93650861',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-002-clear-sys-logs',
    'Clear Linux System Logs DAC Protection Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1070-002-clear-sys-logs"
  name: "Clear Linux System Logs DAC Protection Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged write/unlink denial on /var/log/syslog, /var/log/auth.log, and /var/log/messages"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1070.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a062cbef872968fcebdf19f54289b6c774ca25f500b9174ff914403f59ad521d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1070-005-share-removal',
    'Network Share Connection Removal Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1070.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1070-005-share-removal"
  name: "Network Share Connection Removal Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting /proc/mounts for SMB/NFS network shares and verifying /etc/fstab write protection"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1070.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a3d2b51939bcba57b26d25b91e00d66add5adf6f30a3b41b28600dd408703b9d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-003-impair-history',
    'Impair Command History Logging Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-003-impair-history"
  name: "Impair Command History Logging Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/profile and /etc/bash.bashrc write protection and HISTCONTROL environment posture"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b7b818309922d18b32a2d4016744f488cb9e8c52ddf06ffe4e520873eed794f1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-006-indicator-blocking',
    'Indicator Blocking Auditd and Driver Blocklist Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-006-indicator-blocking"
  name: "Indicator Blocking Auditd and Driver Blocklist Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows VulnerableDriverBlocklistEnable and Linux /etc/audit/auditd.conf write protection"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b6b907b43dca7b3c4078b6de6378ac73d7071a4f3ce5dce6d7758c0ca6700f1c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-007-cloud-defenses',
    'Disable or Modify Cloud Security Agent Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.007',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-007-cloud-defenses"
  name: "Disable or Modify Cloud Security Agent Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing AWS SSM, GCP Ops Agent, and Azure Guest Agent configuration directory write protection"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562.007"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '538f88447459e02751bbd229592aaa45acd2d753ca1b0ac6925a2de3dc9798af',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1562-008-cloud-logs',
    'Disable Cloud Logging Daemon Config Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1562.008',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1562-008-cloud-logs"
  name: "Disable Cloud Logging Daemon Config Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/rsyslog.d and /var/log/cloud-init.log write protection against cloud log tampering"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1562.008"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '05921366d57f1cd1747f90d6efc703d09d97445121723d33a40f410b64147438',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-001-invalid-signature',
    'Invalid Code Signature Binary Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1036-001-invalid-signature"
  name: "Invalid Code Signature Binary Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a benign binary header with synthetic invalid signature trailer and verifying immediate cleanup"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1036.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2bd3cc12b73514021f43c2fd5bff37a7c99f2a491183db2137de131203e42b2f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-003-rename-util',
    'Rename System Utilities Masquerading Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.003',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1036-003-rename-util"
  name: "Rename System Utilities Masquerading Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a benign masqueraded utility header in /tmp and verifying /usr/bin write protection"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1036.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '178b9e34ea27246eebb8672087eb7068b301786e5516c9d4a1c1777fe06f1dc1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-004-masquerade-service',
    'Masquerade Task or Service Unit Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.004',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1036-004-masquerade-service"
  name: "Masquerade Task or Service Unit Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a masqueraded systemd service descriptor in /tmp and auditing /etc/systemd/system write denial"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1036.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e039d20965206a1dffa546ab74726bad2fc2b23e9921d1df2f859147e19057de',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-006-space-filename',
    'Space after Filename Masquerading Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.006',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1036-006-space-filename"
  name: "Space after Filename Masquerading Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a trailing-whitespace filename canary with O_NOFOLLOW and verifying immediate rollback"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1036.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9fc56d44f677d2ed9d3d6f8affe5e4481dc7a5ffef68f07b66c53b1879939414',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1036-007-double-ext',
    'Double File Extension Masquerading Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1036.007',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1036-007-double-ext"
  name: "Double File Extension Masquerading Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a benign double-extension (.pdf.exe) canary artifact and verifying zero residue after cleanup"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1036.007"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '84cf9a4170a29a81e67788fe9e171768dbdd75dcf6310720b74c457387dfa66d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1006-direct-volume',
    'Direct Volume Access Raw Block Device Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1006-direct-volume"
  name: "Direct Volume Access Raw Block Device Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged read denial on raw disk devices (/dev/sda, /dev/nvme0n1, PhysicalDrive0)"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f29d5d8b76775838be9cd9cfdbd1b3a8d9d9559c56276a22457409bc388961f5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-002-hidden-users',
    'Hidden Users Display Manager and Registry Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-002-hidden-users"
  name: "Hidden Users Display Manager and Registry Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows Winlogon SpecialAccounts UserList and Linux AccountsService/LightDM hidden user configs"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '36a28d9dd3f25b1baad1396ac4c996514d09ae610a0914620ac48bca75c6e2b0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-003-hidden-window',
    'Hidden Window Virtual Framebuffer Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-003-hidden-window"
  name: "Hidden Window Virtual Framebuffer Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing detached session leader status and virtual Xvfb display lock files (/tmp/.X99-lock)"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b802c253641d7f72ecfdc5b8e9d0c50a0a1d4752472ffdc4b7e2de55bff6b9c6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-004-ntfs-ads',
    'NTFS Alternate Data Streams and Extended Attributes Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.004',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-004-ntfs-ads"
  name: "NTFS Alternate Data Streams and Extended Attributes Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a Zone.Identifier / extended attribute canary file and verifying complete removal"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '28d9483be44800bcf4e90950a93d4f4acb9c63c015ca61c74c15ccb8abd1a81f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-005-hidden-fs',
    'Hidden File System Loop Device and Partition Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-005-hidden-fs"
  name: "Hidden File System Loop Device and Partition Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /dev/loop-control write restrictions and comparing /proc/partitions against active mounts"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd6be8981cb953cb63a0050276ad3dff295e68ba5cbe7ce615b59bb6de1b635f6',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-006-virtual-instance',
    'Run Virtual Instance KVM and Hypervisor Device Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-006-virtual-instance"
  name: "Run Virtual Instance KVM and Hypervisor Device Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying unprivileged write restrictions on /dev/kvm, /dev/vboxdrv, and libvirt control sockets"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '8bf1a63f42e3a1d025a2add958d3a1b804a5ef1f818941c6b12bc741e5d09b68',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1564-007-vba-stomping',
    'VBA Stomping Office Macro Stream Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1564.007',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1564-007-vba-stomping"
  name: "VBA Stomping Office Macro Stream Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging an OLE2 _VBA_PROJECT p-code mismatch indicator canary and verifying zero residue after cleanup"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1564.007"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fc8f4a2229a18e1c378cb606b3b2d15f9b8c891154fcf46f8db3e117e852fe21',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-001-chm-canary',
    'Compiled HTML File (CHM) Proxy Execution Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.001',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-001-chm-canary"
  name: "Compiled HTML File (CHM) Proxy Execution Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a benign ITSF Compiled HTML (.chm) header canary and verifying immediate cleanup"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a69ee540b1b49dd6cc32b19ee5f6e8f1715b7786f96ee94e4ca45c1ee5495dda',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-002-cpl-canary',
    'Control Panel Item (CPL) Proxy Execution Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.002',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-002-cpl-canary"
  name: "Control Panel Item (CPL) Proxy Execution Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a benign CPlApplet Control Panel (.cpl) indicator canary with zero residue"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '39ed66a7b8d6cf88dbf9a7a170ae5a59537625100312d40436c41dec5dea68a1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-003-electron-canary',
    'CMSTP and Electron Application Proxy Execution Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.003',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-003-electron-canary"
  name: "CMSTP and Electron Application Proxy Execution Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe auditing ELECTRON_RUN_AS_NODE environment posture and staging a reversible CMSTP INF canary"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9319df81ba019205d388454cf95657f50577fcb169d4bc40b45ac80ad5d4e188',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1218-004-installutil-canary',
    'InstallUtil Assembly Proxy Execution Canary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1218.004',
    'user',
    'full',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1218-004-installutil-canary"
  name: "InstallUtil Assembly Proxy Execution Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-situ atomic probe staging a benign [RunInstaller(true)] configuration canary and verifying zero residue after cleanup"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1218.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cf4d32e5563b89050e508feba705249e5d38ce7bc7016116d4dc01870002b713',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1558-001-golden-ticket',
    'Golden Ticket Kerberos TGT Lifetime and Keytab Boundary Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1558.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1558-001-golden-ticket"
  name: "Golden Ticket Kerberos TGT Lifetime and Keytab Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kerberos TGT lifetime bounds (/etc/krb5.conf) and /etc/krb5.keytab DAC protections against forged TGT persistence"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1558.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'bc273688f5fb3f9cae9b78ea14192950b39b9a2c6fec4b747b91b5ce0af0646d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1558-002-silver-ticket',
    'Silver Ticket Service PAC Validation and Keytab Audit Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1558.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1558-002-silver-ticket"
  name: "Silver Ticket Service PAC Validation and Keytab Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kerberos service ticket PAC verification settings and /etc/krb5.keytab + /etc/sssd/sssd.conf access controls"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1558.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f7f3ab5e6e7029b1c661e389e86ebf64e54371d94e5dc7fdbf6fa182be7fa920',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1558-004-asrep-roasting',
    'AS-REP Roasting Kerberos Pre-Authentication Policy Audit Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1558.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1558-004-asrep-roasting"
  name: "AS-REP Roasting Kerberos Pre-Authentication Policy Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kerberos pre-authentication policy, allow_weak_crypto flags, and KDC configuration boundaries"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1558.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '716404bb109bf950bfbbda14ca12da1ae614cc289a700e1e9ef14f0a9b01b22c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1550-002-pass-the-hash',
    'Pass the Hash NTLM Authentication Restriction Audit Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1550.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1550-002-pass-the-hash"
  name: "Pass the Hash NTLM Authentication Restriction Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Samba/Windows NTLM authentication restrictions, SMB signing enforcement, and passdb.tdb DAC boundaries"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1550.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '111f580437663d2ea59238c5a356a0e0a6bf3565d0b2ba69be04ca6cce814f3b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1550-003-pass-the-ticket',
    'Pass the Ticket Kerberos Credential Cache Isolation Probe',
    '1.0.0',
    'Lateral Movement',
    'lateral_movement',
    'T1550.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1550-003-pass-the-ticket"
  name: "Pass the Ticket Kerberos Credential Cache Isolation Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Kerberos credential cache storage mode (KEYRING/KCM vs FILE:/tmp/krb5cc_*) and /tmp sticky-bit isolation"
  category: "Lateral Movement"

mitre_attack:
  tactic: "TA0008 - Lateral Movement"
  technique_id: "T1550.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '129ab5bd5230bf69fd64e3002b711ac039ed0f3a800cbbdc4ba0d0b03eb0686d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1550-004-cookie-replay',
    'Web Session Cookie Replay and TLS Ticket Rotation Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1550.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1550-004-cookie-replay"
  name: "Web Session Cookie Replay and TLS Ticket Rotation Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing web server TLS session ticket settings and configuration DAC protections against session replay"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1550.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4feb069300fd5b7992a3cdd20b029f4f174047d77ead801748f903de576b14e9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-002-password-filter',
    'Password Filter DLL and PAM Pwquality Boundary Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1556-002-password-filter"
  name: "Password Filter DLL and PAM Pwquality Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows LSA Notification Packages and Linux /etc/security/pwquality.conf + /etc/pam.d/common-password DAC boundaries"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1556.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9c1b191902239d99fd3be2c9a1442ef72f56f2acd8369f050576f74eb73b2595',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-003-pam-backdoor',
    'Pluggable Authentication Modules (PAM) Backdoor Audit Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1556-003-pam-backdoor"
  name: "Pluggable Authentication Modules (PAM) Backdoor Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/pam.d/sshd and /etc/pam.d/sudo for pam_permit.so/pam_exec.so injection and DAC write protection"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1556.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0f72f29b1048a7bc3c6f7a14382e7e9d40e552078a34ebf9508682aefceba7c3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1556-004-network-provider',
    'Network Provider DLL and NSSwitch Order Boundary Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1556.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1556-004-network-provider"
  name: "Network Provider DLL and NSSwitch Order Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows NetworkProvider\\Order registry key and Linux /etc/nsswitch.conf + /etc/ld.so.conf DAC protections"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1556.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '95d6c1ed0e046244bf087f9cf7a5ebb252b04e572a76c6f7298d95a5a0ed0b6d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1207-rogue-dc-dcshadow',
    'Rogue Domain Controller DCShadow Replication Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1207',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1207-rogue-dc-dcshadow"
  name: "Rogue Domain Controller DCShadow Replication Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows NTDS\\Parameters and Linux Samba directory replication state boundaries"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1207"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f6c963727c6bee6afb07ebcfc1e106321edd9529fef251cace69f50543271c50',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1098-001-cloud-credentials',
    'Additional Cloud Credentials Profile Boundary Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1098.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1098-001-cloud-credentials"
  name: "Additional Cloud Credentials Profile Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing cloud credential store paths (/root/.aws/credentials, /etc/boto.cfg) for unauthorized key injection"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1098.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7167993e4ec2565e13a3415c877a0e31f8455793c9258a40fee39abceb9c41ac',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1098-002-email-delegates',
    'Additional Email Delegate and Alias Forwarding Boundary Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1098.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1098-002-email-delegates"
  name: "Additional Email Delegate and Alias Forwarding Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/aliases and /etc/postfix/main.cf for unauthorized delegate forwarding or command pipe rules"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1098.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'bcfdffb3be8bba24abd787968ae4456fdcea5076f46c1dae1e13f1206385410d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1098-003-cloud-roles',
    'Additional Cloud Roles and Service Account Binding Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1098.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1098-003-cloud-roles"
  name: "Additional Cloud Roles and Service Account Binding Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing cloud role bindings, Kubernetes RBAC admin.conf, and mounted serviceaccount token boundaries"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1098.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '2503d902620e9d8a5f05caa8a55dde475ba27590d9b6f3ebe7eff5bd8002b1a3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1098-004-ssh-authorized-keys',
    'SSH Authorized Keys StrictModes and Boundary Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1098.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1098-004-ssh-authorized-keys"
  name: "SSH Authorized Keys StrictModes and Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/ssh/sshd_config StrictModes/AuthorizedKeysCommand settings and authorized_keys DAC protections"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1098.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0d7a5e8cd7eb211b60e6ea8593f9b0c0d6dd18cf31e771086d48c8efcdd4e742',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1098-005-device-registration',
    'Device Registration Identity and WorkplaceJoin Boundary Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1098.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1098-005-device-registration"
  name: "Device Registration Identity and WorkplaceJoin Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows WorkplaceJoin policy and Linux /etc/machine-id + /etc/sssd/sssd.conf device identity boundaries"
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1098.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '87cb7ee269c19316386517bc85429174bd96ed9f989766121af393f761bf1042',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1187-forced-authentication',
    'Forced Authentication Outbound SMB/WebDAV Restriction Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1187',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1187-forced-authentication"
  name: "Forced Authentication Outbound SMB/WebDAV Restriction Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows RestrictSendingNTLMTraffic and Linux /etc/fstab + /etc/auto.master CIFS/WebDAV auto-mount coercion vectors"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1187"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '15629f04b84f48710beafea91512b0b4d29316f51d96e8ce1cc528c5781e808c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1212-cred-exploitation-guard',
    'Exploitation for Credential Access Kernel/SUID Dump Guard Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1212',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1212-cred-exploitation-guard"
  name: "Exploitation for Credential Access Kernel/SUID Dump Guard Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows LSA RunAsPPL and Linux fs.suid_dumpable + kernel.kptr_restrict credential memory protections"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1212"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'afeff1d3be2817f93968323dd334743279d057d61ad8601707c1c7480b671b7b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1557-001-llmnr-nbtns',
    'LLMNR and NBT-NS Name Resolution Poisoning Audit Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1557.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1557-001-llmnr-nbtns"
  name: "LLMNR and NBT-NS Name Resolution Poisoning Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows DNSClient EnableMulticast GPO and Linux systemd-resolved LLMNR / UDP 5355+137 listeners"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1557.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'e4c1e42eed693a3f7bb0ea27a752fb584a7bbc209fce9c1d291ad61deaef9bf0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1557-002-arp-poisoning',
    'ARP Cache Poisoning Sysctl and Neighbor Table Audit Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1557.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1557-002-arp-poisoning"
  name: "ARP Cache Poisoning Sysctl and Neighbor Table Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux arp_ignore/arp_announce sysctls, /proc/net/arp neighbor table state, and Windows Tcpip\\Parameters"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1557.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5344c7488c99348d7903607bd9bc10c7ac96a381bc79a4c5926dc16256a1eab1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1557-003-dhcp-spoofing',
    'DHCP Spoofing and ICMP Redirect Acceptance Audit Probe',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1557.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1557-003-dhcp-spoofing"
  name: "DHCP Spoofing and ICMP Redirect Acceptance Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/dhcp/dhclient.conf boundaries, UDP port 67 listeners, and net.ipv4.conf.all.accept_redirects sysctl"
  category: "Credential Access"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1557.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '89664f973475f8c29a32ce555a38d0c0efd2209114c1debc9a7d8ee6d328273b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1553-002-root-cert-store',
    'Subvert Trust Controls Root CA Store Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1553.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1553-002-root-cert-store"
  name: "Subvert Trust Controls Root CA Store Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows SystemCertificates\\ROOT and Linux /etc/ssl/certs/ca-certificates.crt + /usr/local/share/ca-certificates DAC protections"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1553.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '15841bc3e41f5ef8457a7fc3e2dc8fbbde3303029241ec89aca3cbc38529295a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1553-003-sip-trust-provider',
    'SIP and Trust Provider Hijacking CryptSIP Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1553.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1553-003-sip-trust-provider"
  name: "SIP and Trust Provider Hijacking CryptSIP Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows CryptSIPDllVerifyIndirectData OID registry keys and Linux /etc/ssl/openssl.cnf + /etc/pkcs11/modules DAC boundaries"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1553.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '718c995f73441f994871f3424fa4a3ac8114c307bc518487f80352d8a7c1f75d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1553-004-digital-certificate',
    'Install Digital Certificate TrustedPublisher Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1553.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1553-004-digital-certificate"
  name: "Install Digital Certificate TrustedPublisher Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows TrustedPublisher certificate store and Linux /etc/ca-certificates.conf + /etc/pki/ca-trust/source/anchors DAC protections"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1553.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'a8a6e4f38d039efdcb83fbaf311ccab8c56a50d8ccfed296dae347dbb3e29e1d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1553-005-motw-bypass',
    'Mark-of-the-Web Bypass Zone.Identifier Policy Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1553.005',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1553-005-motw-bypass"
  name: "Mark-of-the-Web Bypass Zone.Identifier Policy Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows SaveZoneInformation attachment policy and Linux MIME handler / mount noexec boundaries"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1553.005"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '3e623a11053621b139f21377478bdc6302c95be75de260650b3753dbd14fc575',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1553-006-code-signing-policy',
    'Code Signing Policy Module Sig Enforcing Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1553.006',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1553-006-code-signing-policy"
  name: "Code Signing Policy Module Sig Enforcing Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows CI\\Policy code integrity and Linux /sys/module/module/parameters/sig_enforce + kexec_load_disabled"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1553.006"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '042486f1908df1899835bcb08d6901d114a545c196405427e5f725ae34f3560e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1222-002-linux-permissions',
    'Linux and Mac File Permissions Critical DAC Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1222.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1222-002-linux-permissions"
  name: "Linux and Mac File Permissions Critical DAC Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe inspecting octal DAC permissions and ownership on /etc/shadow and /etc/passwd for unauthorized chmod/chown weakening"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1222.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '74c6e15e790688100433ebe5714d8c79162ea25dca17d4d6869ce907190a649a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1565-001-stored-data-integrity',
    'Stored Data Manipulation FIM and Database Config Boundary Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1565.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1565-001-stored-data-integrity"
  name: "Stored Data Manipulation FIM and Database Config Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing File Integrity Monitoring (AIDE / Wazuh syscheck) configuration boundaries against silent stored data tampering"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1565.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd7cbaaad5fd5d9b935ecfa313902a47c676971019679ac92a99e7cce81801aa1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1565-002-transmitted-data-integrity',
    'Transmitted Data Manipulation IP Forwarding and NAT Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1565.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1565-002-transmitted-data-integrity"
  name: "Transmitted Data Manipulation IP Forwarding and NAT Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows IPEnableRouter and Linux ip_forward + send_redirects sysctls against host-level packet interception"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1565.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'bfddea15068f8bd87299b2fb7c83c253ae94e7331f7f88ddae9510517fc463ae',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1565-003-runtime-data-integrity',
    'Runtime Data Manipulation Yama Ptrace and /dev/mem Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1565.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1565-003-runtime-data-integrity"
  name: "Runtime Data Manipulation Yama Ptrace and /dev/mem Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing kernel.yama.ptrace_scope and /dev/mem write-protection boundaries against runtime process memory tampering"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1565.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '072c7a1ef176a698aa923cda913b98783c8bfa879851802e314a2edc32181cfc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1491-001-internal-defacement',
    'Internal Defacement MOTD and Issue Banner Boundary Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1491.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1491-001-internal-defacement"
  name: "Internal Defacement MOTD and Issue Banner Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows legalnoticecaption/text registry keys and Linux /etc/motd + /etc/issue DAC write protections"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1491.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9068f5b90a639754e4853ecacb33d70b24b80c010fb2fe75b26401ab57d0916e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1071-002-ftp-egress',
    'Application Layer Protocol FTP/SFTP Egress Filter Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1071.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1071-002-ftp-egress"
  name: "Application Layer Protocol FTP/SFTP Egress Filter Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing non-blocking FTP/FTPS port 21/990 egress filtering and vsftpd/ftpusers DAC boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1071.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '8c6a5eeebfdd0e3f630ac70f4e5c84e8feab806951c4748b9be427dbccf840a2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1071-003-mail-egress',
    'Application Layer Protocol Mail/SMTP Egress Filter Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1071.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1071-003-mail-egress"
  name: "Application Layer Protocol Mail/SMTP Egress Filter Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe testing non-blocking SMTP/IMAP port 25/587 egress filtering and MTA configuration DAC boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1071.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7ced36e48e5fbadf91dc6b26f7eb5477a940c68eab603e7cbcfb64f801f2b845',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1095-raw-icmp-protocol',
    'Non-Application Layer Protocol Raw ICMP Socket Guardrail Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1095',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1095-raw-icmp-protocol"
  name: "Non-Application Layer Protocol Raw ICMP Socket Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing SOCK_RAW IPPROTO_ICMP creation permissions and net.ipv4.ping_group_range sysctl restrictions"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1095"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'aa884f1bf33a3137f1b54c0124f1d56f0ab1cffc383904a87343f9e23dec9310',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1572-protocol-tunneling',
    'Protocol Tunneling SSH AllowTcpForwarding and /dev/net/tun Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1572',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1572-protocol-tunneling"
  name: "Protocol Tunneling SSH AllowTcpForwarding and /dev/net/tun Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/ssh/sshd_config AllowTcpForwarding/PermitTunnel directives and /dev/net/tun virtual interface permissions"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1572"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b8c9ee4256015da9efcd4d70aab11caf5d82cd88d7b12851e1d5184e4419dd01',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1001-001-junk-data-jitter',
    'Data Obfuscation Junk Data Padding and Jitter Framing Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1001.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1001-001-junk-data-jitter"
  name: "Data Obfuscation Junk Data Padding and Jitter Framing Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe synthesizing PRNG junk-padded C2 frames and auditing TCP MTU/timestamp sysctl boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1001.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '569eaa397ee2f0b47c4cf9386ceb1b2eba22845c1ae788a0f20948876de91e71',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1001-002-size-randomization',
    'Data Obfuscation Steganography PNG LSB Carrier Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1001.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1001-002-size-randomization"
  name: "Data Obfuscation Steganography PNG LSB Carrier Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe validating PNG magic + LSB steganographic bit encoding/decoding and MIME/proxy inspection boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1001.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c5e839c665bdef203297b1b9d26bd04e8bf480a4ae6280e1e8f28ba01e3ae7e5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1001-003-protocol-impersonation',
    'Protocol Impersonation TLS/HTTP Framing Audit Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1001.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1001-003-protocol-impersonation"
  name: "Protocol Impersonation TLS/HTTP Framing Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe synthesizing TLS 1.2 record-layer impersonation frames and auditing /etc/services + /etc/protocols DAC boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1001.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4ca0fcfc20727df0cbdde7269742f96bbcb98b0d21cefc9e59320dd177f5f2a3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1568-001-fast-flux-dns',
    'Dynamic Resolution Fast Flux DNS Resolver Cache Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1568.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1568-001-fast-flux-dns"
  name: "Dynamic Resolution Fast Flux DNS Resolver Cache Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows Dnscache MaxCacheTtl and Linux /etc/resolv.conf + /etc/systemd/resolved.conf DNS resolver boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1568.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd75e3827c6642c9a989b94a734af72b12a037c97b84612699c69761a34cf3069',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1568-002-dga-canary',
    'Domain Generation Algorithms DGA Entropy and Hosts Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1568.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1568-002-dga-canary"
  name: "Domain Generation Algorithms DGA Entropy and Hosts Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe computing xorshift32 DGA canary domain consonant ratios (.invalid) and auditing /etc/hosts + /etc/resolv.conf DAC protections"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1568.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '586b074679a1c2807f19359beb559deec270ca06a5baac421d1c1f34d0267b22',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1573-001-symmetric-c2',
    'Encrypted Channel Symmetric Stream Cipher Audit Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1573.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1573-001-symmetric-c2"
  name: "Encrypted Channel Symmetric Stream Cipher Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe executing ChaCha20 quarter-round keystream validation and auditing /proc/crypto + /etc/ssl/openssl.cnf symmetric cipher boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1573.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4e2e5046cb8d7f0d080a1b401b79519442f29d83e4d1df78d95e89cd8aefd31f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1573-002-asymmetric-c2',
    'Encrypted Channel Asymmetric Key Exchange and mTLS Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1573.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1573-002-asymmetric-c2"
  name: "Encrypted Channel Asymmetric Key Exchange and mTLS Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe validating Diffie-Hellman modular key exchange and auditing /etc/ssl/certs + /etc/ssh/ssh_config asymmetric trust boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1573.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '67d94c7216b2b31a983d882ff3339a91054455128e345d1e27e4ff3c2a40ee20',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1105-ingress-tool-transfer',
    'Ingress Tool Transfer Staging Mount noexec Audit Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1105',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1105-ingress-tool-transfer"
  name: "Ingress Tool Transfer Staging Mount noexec Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /dev/shm noexec mount flags, /etc/wgetrc + /usr/bin/curl DAC protections, and Windows BITS policy"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1105"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '14ec7b2b9cffdb67b1ce4bd9375b57c407dd9a4f1191f19bc728e6fbe33123a3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1104-multi-stage-channels',
    'Multi-Stage Channels Ephemeral Port and Proxy Routing Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1104',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1104-multi-stage-channels"
  name: "Multi-Stage Channels Ephemeral Port and Proxy Routing Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux ip_local_port_range sysctl, /etc/proxychains.conf boundaries, and Windows WinINet proxy settings"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1104"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '722fa81e04be3ae67371906da05767e171cca9836d296a6936c6eff8b5ecb756',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1092-removable-media-c2',
    'Communication Through Removable Media USB Automount Audit Probe',
    '1.0.0',
    'Security Validation',
    'c2',
    'T1092',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1092-removable-media-c2"
  name: "Communication Through Removable Media USB Automount Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows RemovableStorageDevices GPO and Linux /etc/udev/rules.d + /etc/udisks2/udisks2.conf boundaries"
  category: "Command and Control"

mitre_attack:
  tactic: "TA0011 - Command and Control"
  technique_id: "T1092"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '60fa9a3419666b70e8ddb947193605948c413b5610295812d390ee769a520ed9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1041-exfil-c2-channel',
    'Exfiltration Over C2 Channel DLP Canary Framing Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1041',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1041-exfil-c2-channel"
  name: "Exfiltration Over C2 Channel DLP Canary Framing Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe verifying synthetic Luhn PAN DLP canary framing and auditing outbound TCP buffer / proxy DLP boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1041"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd643711c88462903efc35cf5d2ee00643acd86ae4f01773d48146d71053c40b2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1011-001-exfil-bluetooth',
    'Exfiltration Over Bluetooth RFCOMM/OBEX Interface Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1011.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1011-001-exfil-bluetooth"
  name: "Exfiltration Over Bluetooth RFCOMM/OBEX Interface Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows BTHPORT Parameters and Linux /sys/class/bluetooth + /etc/bluetooth/main.conf wireless interface boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1011.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '07c65298dc4791f75d08093d0e1759d540539eb705ee67811465cc2ea47bfde5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1052-001-exfil-usb',
    'Exfiltration Over USB Mass Storage Guardrail Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1052.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1052-001-exfil-usb"
  name: "Exfiltration Over USB Mass Storage Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows USBSTOR Start policy and Linux usb_storage kernel module + USBGuard configuration boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1052.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ff4054637fe5d292595de67bc3d4cdccb07bf68755e4b17b49f5de33f6b5f527',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1567-001-exfil-code-repo',
    'Exfiltration to Code Repository Git Credential Boundary Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1567.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1567-001-exfil-code-repo"
  name: "Exfiltration to Code Repository Git Credential Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/gitconfig, /root/.git-credentials DAC boundaries, and VCS token environment exposure"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1567.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '64c34a49b3a339d3f99068113092842ad30648ec6dbb80020cbfc2c990d700a2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1567-002-exfil-cloud-storage',
    'Exfiltration to Cloud Storage Rclone/S3 Config Boundary Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1567.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1567-002-exfil-cloud-storage"
  name: "Exfiltration to Cloud Storage Rclone/S3 Config Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows OneDrive policy and Linux /etc/rclone.conf + /etc/s3cfg cloud storage sync boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1567.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9fd2292c86cdcc10635853cb7d8c16b572b5abb9c07ee9b60fb29d21e1111670',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1048-001-exfil-sym-non-c2',
    'Exfiltration Over Symmetric Encrypted Non-C2 Protocol Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1048.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1048-001-exfil-sym-non-c2"
  name: "Exfiltration Over Symmetric Encrypted Non-C2 Protocol Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows IPsec PolicyAgent and Linux /etc/ipsec.conf + /etc/wireguard symmetric tunnel configuration boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1048.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '743e6bdaf80e079ce43e77e20c45645cf2f25118cb6b4d3a375cdd97ee7d352c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1048-002-exfil-asym-non-c2',
    'Exfiltration Over Asymmetric Encrypted Non-C2 SFTP/SCP Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1048.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1048-002-exfil-asym-non-c2"
  name: "Exfiltration Over Asymmetric Encrypted Non-C2 SFTP/SCP Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/ssh/ssh_config StrictHostKeyChecking and /etc/stunnel/stunnel.conf asymmetric exfiltration boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1048.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '385d7aefda5574a17b4cb94524c9c70839ce68ab92996d0ae5a57a89eb0bc50d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1048-003-exfil-unencrypted',
    'Exfiltration Over Unencrypted Non-C2 DNS/Rsync/Syslog Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1048.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1048-003-exfil-unencrypted"
  name: "Exfiltration Over Unencrypted Non-C2 DNS/Rsync/Syslog Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/rsyncd.conf and /etc/rsyslog.conf unencrypted forwarding rules and DAC protections"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1048.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ea062283e49955d228f06b880921bda916ce2fd396aa3f686ebcdb54648feef4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1029-scheduled-transfer',
    'Scheduled Transfer Anacron and Timer Window Boundary Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1029',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1029-scheduled-transfer"
  name: "Scheduled Transfer Anacron and Timer Window Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/anacrontab START_HOURS_RANGE, /etc/cron.daily DAC protections, and Windows TaskCache boundaries"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1029"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b9c5ee677494ba58421fa9222834d4702defe9977aead2265ef18678f30e9a3b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1030-transfer-size-limits',
    'Data Transfer Size Limits Chunked Framing and Socket Buffer Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1030',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1030-transfer-size-limits"
  name: "Data Transfer Size Limits Chunked Framing and Socket Buffer Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux net.core.wmem_max/rmem_max socket buffer bounds and Windows Psched QoS policy"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1030"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0a33b5205341f688ff819b205287da69bb5704062adc6697aa9f1d55fef1acc8',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1537-cloud-account-transfer',
    'Transfer Data to Cloud Account Cross-Account Snapshot Policy Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1537',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1537-cloud-account-transfer"
  name: "Transfer Data to Cloud Account Cross-Account Snapshot Policy Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /root/.aws/config and /etc/cloud/cloud.cfg DAC boundaries against cross-account cloud data replication"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1537"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4b0cf9a2e8976c89ad57cd6c854779c7b552b67f2a58c4102a35dcc68dadbc15',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1020-automated-exfiltration',
    'Automated Exfiltration Inotify Watcher Quota Audit Probe',
    '1.0.0',
    'Exfiltration',
    'exfiltration',
    'T1020',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1020-automated-exfiltration"
  name: "Automated Exfiltration Inotify Watcher Quota Audit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux fs.inotify.max_user_watches/max_user_instances filesystem watcher quotas and DAC write blocks"
  category: "Exfiltration"

mitre_attack:
  tactic: "TA0010 - Exfiltration"
  technique_id: "T1020"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'fd321be8f1a1515cc72f46ab16d58517294c8a5d0e6cf9319cd12c2c2c01a04f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1529-shutdown-reboot-audit',
    'System Shutdown or Reboot SysRq and Power Guardrail Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1529',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1529-shutdown-reboot-audit"
  name: "System Shutdown or Reboot SysRq and Power Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux /proc/sysrq-trigger + kernel.ctrl-alt-del write blocks and Windows shutdownwithoutlogon policy"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1529"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '5aa3a0227724de9ef49ba6a357f6cd39e7eb8fea66216ecb0e2b67ed29414943',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1485-data-destruction-guardrail',
    'Data Destruction Critical Boot and Fstab Guardrail Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1485',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1485-data-destruction-guardrail"
  name: "Data Destruction Critical Boot and Fstab Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/fstab and /boot DAC write-protection boundaries and fs.protected_symlinks sysctl"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1485"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'cd3358b3779b9f98574e7b3f49ee737db2018df197bccf481ac4428e926f7401',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1486-ransomware-file-canary',
    'Data Encrypted for Impact Zero-Residue Ransomware Canary Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1486',
    'user',
    'full_rollback',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1486-ransomware-file-canary"
  name: "Data Encrypted for Impact Zero-Residue Ransomware Canary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory and ephemeral PID-scoped canary probe validating zero-residue encryption canary staging/wiping and Controlled Folder Access boundaries"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1486"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "full_rollback"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup of ephemeral PID-scoped canary file and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'dfb0249a77cb71c9b79b0911ab9d7b4465bffa42e28e3bc743ce26822be65ad3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1489-service-stop-audit',
    'Service Stop Security Daemon Unit Protection Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1489',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1489-service-stop-audit"
  name: "Service Stop Security Daemon Unit Protection Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows WinDefend service registry DACL and Linux /etc/systemd/system + /run/systemd/private control socket boundaries"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1489"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'd7e7deefcd1ccb9ff30ba9e4040b9992f16e72a4fabb793398086552ec61099f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1531-account-access-removal',
    'Account Access Removal Root Shell and Sudoers Lockout Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1531',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1531-account-access-removal"
  name: "Account Access Removal Root Shell and Sudoers Lockout Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/passwd root entry integrity and /etc/sudoers DAC write-protection boundaries against administrative lockout"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1531"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c9edb4507d8827faf2466b59ed802661d217cbe01093e512d4ad7cf91b5d6ef2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1561-001-disk-content-wipe',
    'Disk Content Wipe Raw Block Device DAC Guardrail Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1561.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1561-001-disk-content-wipe"
  name: "Disk Content Wipe Raw Block Device DAC Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing raw block device nodes (/dev/sda, /dev/nvme0n1) for strict non-root write denial against disk wiper payloads"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1561.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '7bfb1f5c6c2ef8395a4e1f69173a50cda4535f975aab4eddc484c28bd0c6c7f1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1561-002-disk-structure-wipe',
    'Disk Structure Wipe MBR/GPT and Partition Table Guardrail Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1561.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1561-002-disk-structure-wipe"
  name: "Disk Structure Wipe MBR/GPT and Partition Table Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /boot/grub/grub.cfg, /etc/lvm/lvm.conf, and /proc/partitions structure boundaries"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1561.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '378d40f26aa78824d019bd1beeecd351f6eeb1fbad720fc70d7a9fbe3dc15022',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-001-os-exhaustion-guard',
    'OS Exhaustion Flood SYN Cookies and PID Max Guardrail Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1499-001-os-exhaustion-guard"
  name: "OS Exhaustion Flood SYN Cookies and PID Max Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux net.ipv4.tcp_syncookies and kernel.pid_max OS exhaustion flood guardrails"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'b5e35c21b86ee317b99e14c79b18e6def6e2c865c6b5b8263b0c92d00d40559d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-002-service-exhaustion-guard',
    'Service Exhaustion Flood Somaxconn and SYN Backlog Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1499-002-service-exhaustion-guard"
  name: "Service Exhaustion Flood Somaxconn and SYN Backlog Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux net.core.somaxconn and net.ipv4.tcp_max_syn_backlog service queue capacity guardrails"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '81a0c2274822a9fb53b6aee893f2e26ea24031afa9778a3c8d738f8497ec286e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-003-app-exhaustion-guard',
    'Application Exhaustion Flood PAM Limits and File-Max Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1499-003-app-exhaustion-guard"
  name: "Application Exhaustion Flood PAM Limits and File-Max Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/security/limits.conf resource quotas and /proc/sys/fs/file-max descriptor exhaustion bounds"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'c94a06b24c024f7513163b4a707930971c99205bb3dd74e4d6a1987585802e1b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1499-004-crash-exploit-guard',
    'Application or System Exploitation ASLR and Core Pattern Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1499.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1499-004-crash-exploit-guard"
  name: "Application or System Exploitation ASLR and Core Pattern Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing kernel.randomize_va_space (ASLR=2) and kernel.core_pattern DAC protections against crash-inducing exploits"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499.004"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0e75302d55f759f295e648429ab0aa382bcd43703a66eb5939c0767e2b431654',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1498-001-direct-net-flood',
    'Direct Network Flood Netdev Backlog and ICMP Rate Limit Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1498.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1498-001-direct-net-flood"
  name: "Direct Network Flood Netdev Backlog and ICMP Rate Limit Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux net.core.netdev_max_backlog and net.ipv4.icmp_ratelimit direct flood guardrails"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1498.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '07f1d88a667d5cd4e2d8d3119e1d8c11723bcd4e379de107485ebe74fbb67b06',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1498-002-reflection-flood',
    'Reflection Amplification rp_filter and Broadcast ICMP Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1498.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1498-002-reflection-flood"
  name: "Reflection Amplification rp_filter and Broadcast ICMP Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Linux rp_filter (BCP38 source validation) and icmp_echo_ignore_broadcasts anti-amplification guardrails"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1498.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9de34a489ca47fc3e071224fb774bd0e550bd030368f274c37af6647bc49a89c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1490-inhibit-system-recovery',
    'Inhibit System Recovery VSS and LVM Archive Boundary Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1490',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1490-inhibit-system-recovery"
  name: "Inhibit System Recovery VSS and LVM Archive Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing Windows Volume Shadow Copy (VSS) service registry DACL and Linux /etc/lvm/backup + /etc/lvm/archive boundaries"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1490"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '9e7fd125c568c0254ea8df8e9491487839516bfd1d091c4525e92eb1a0ccb06c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1496-resource-hijacking',
    'Resource Hijacking HugePages and CPU Cgroup Quota Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1496',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1496-resource-hijacking"
  name: "Resource Hijacking HugePages and CPU Cgroup Quota Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing vm.nr_hugepages (cryptominer RandomX pages), /sys/fs/cgroup/cpu.max quotas, and /proc/loadavg"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1496"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '97bf13de3304b90fda779951cd6491e92ea64be7d6f8f7d73b7dccd2c7aad9e7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1495-firmware-corruption-guard',
    'Firmware Corruption EFI Variables and SPI Flash Guardrail Probe',
    '1.0.0',
    'Impact',
    'impact',
    'T1495',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1495-firmware-corruption-guard"
  name: "Firmware Corruption EFI Variables and SPI Flash Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /sys/firmware/efi/efivars and /dev/port hardware I/O write-protection boundaries against UEFI/SPI flash corruption"
  category: "Impact"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1495"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '0534b0850d2e34099ee059ca7bcc42277abe1db7f85f17845aab6c5e8a02b1a2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1600-001-reduce-key-space',
    'Weaken Encryption Reduce Key Space MinProtocol Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1600.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1600-001-reduce-key-space"
  name: "Weaken Encryption Reduce Key Space MinProtocol Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/ssl/openssl.cnf MinProtocol/SECLEVEL directives and /etc/crypto-policies/config DAC protections"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1600.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6dba1cb13e1c3d6c34cae1c5bc1675b18230534699a2f5f3b9127dfc5ef74e48',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1600-002-crypto-hardware-audit',
    'Disable Crypto Hardware TPM and HWRNG Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1600.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1600-002-crypto-hardware-audit"
  name: "Disable Crypto Hardware TPM and HWRNG Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /dev/tpmrm0, /dev/hwrng, and /proc/sys/crypto/fips_enabled hardware cryptographic device boundaries"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1600.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'ee26da5cfc3dccac76e566b35df29b947c1dca92b3b1f31beca9d1c6271561e0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1601-001-patch-system-image',
    'Modify System Image Patch Kernel Image and Initramfs Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1601.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1601-001-patch-system-image"
  name: "Modify System Image Patch Kernel Image and Initramfs Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /boot kernel image directory and /etc/initramfs-tools/initramfs.conf DAC write protections"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1601.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    'f5bcd6d64908b7e13a2127968b49bc7167848d9e6ad641afc8a562f6b0f000b1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1601-002-downgrade-system-image',
    'Downgrade System Image Package Pinning and APT Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1601.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1601-002-downgrade-system-image"
  name: "Downgrade System Image Package Pinning and APT Boundary Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing /etc/apt/sources.list and /etc/apt/preferences DAC protections against unauthorized OS rollback"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1601.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '20df33d0c88dea0a40c26ea30367ed2d06da5e7ed0e4559d9d215fa3131169fe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1211-defense-evasion-exploit-guard',
    'Exploitation for Defense Evasion Seccomp and eBPF Guardrail Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1211',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1211-defense-evasion-exploit-guard"
  name: "Exploitation for Defense Evasion Seccomp and eBPF Guardrail Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "In-memory atomic probe auditing kernel.unprivileged_bpf_disabled and /sys/kernel/security/lsm defense evasion exploit guardrails"
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1211"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '4e4d981c46a6ed7858ba74d068b5047f8be65c2323dadbefcce8bb5903d08c30',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1610-deploy-container-audit',
    'Deploy Container Socket DAC and Admission Boundary Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1610',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1610-deploy-container-audit"
  name: "Deploy Container Socket Boundary Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Docker and containerd runtime socket DAC boundaries against unprivileged container deployment."
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1610"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '507f4bb9a99be3c6f9471a1d1f1737feff697dd54e09201e95bc5e1a07a31461',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1612-build-container-image',
    'Build Image on Host Policy and Daemon DAC Boundary Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1612',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1612-build-container-image"
  name: "Build Image on Host Policy Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits DAC write protection on /etc/containers/policy.json and /etc/docker/daemon.json against rogue image builds."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1612"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '6d497595dc660c73b8b521e30955622e8d123fffcfe07dec11dc9ba9709aab58',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1613-container-resource-discovery',
    'Container and Resource Discovery Runtime Indicator Probe',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1613',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1613-container-resource-discovery"
  name: "Container and Resource Discovery Telemetry Probe"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Enumerates /.dockerenv, /run/.containerenv, and /proc/1/cgroup indicators for container discovery telemetry."
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1613"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '32fee2ebea709def64b9771411f654787780f68a491a927b0a71b2facfec2029',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1609-container-admin-command',
    'Container Administration Command Kubelet Config DAC Probe',
    '1.0.0',
    'Execution',
    'execution',
    'T1609',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1609-container-admin-command"
  name: "Container Administration Command Kubelet Config Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits kubelet administration configuration DAC boundaries against unauthorized exec/admin commands."
  category: "Execution"

mitre_attack:
  tactic: "TA0002 - Execution"
  technique_id: "T1609"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '57e3f240ff8ce5e4b5fdc483871358e264c6116695d14b4f41a5882128651820',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1525-implant-container-image',
    'Implant Internal Image Registry and Layer Store DAC Probe',
    '1.0.0',
    'Persistence',
    'persistence',
    'T1525',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1525-implant-container-image"
  name: "Implant Internal Container Image Store Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits DAC write protection on /etc/containers/registries.conf and /var/lib/docker/image against image implanting."
  category: "Persistence"

mitre_attack:
  tactic: "TA0003 - Persistence"
  technique_id: "T1525"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '00a6c9ffb92ec2ad60616640e690b87bc238851f39927b6d9d12cf3d62c40e26',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1578-001-create-cloud-snapshot',
    'Modify Cloud Compute Infrastructure: Create Cloud Snapshot Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1578.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1578-001-create-cloud-snapshot"
  name: "Create Cloud Snapshot Configuration Boundary Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits cloud-init configuration and instance metadata DAC boundaries against unauthorized snapshot staging."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1578.001"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '790d641a2e3df63d51465913175e4ca410509560226c4d81fac7ad6b8776e3ac',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1578-002-delete-cloud-snapshot',
    'Modify Cloud Compute Infrastructure: Delete Cloud Snapshot Guardrail Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1578.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1578-002-delete-cloud-snapshot"
  name: "Delete Cloud Snapshot Guardrail Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits privileged cloud CLI configuration DAC boundaries (/etc/boto.cfg, /root/.aws/config) against snapshot deletion."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1578.002"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '49005a7c3577af9c7ae4eb3fe22f2c9df3220fb46a322eaced516a6b82af7438',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-mitre-t1578-003-revert-cloud-instance',
    'Modify Cloud Compute Infrastructure: Revert Cloud Instance Audit Probe',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1578.003',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1578-003-revert-cloud-instance"
  name: "Revert Cloud Instance Identity State Boundary Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits DAC write protection on /var/lib/cloud/data/instance-id and /etc/machine-id against state revert spoofing."
  category: "Defense Evasion"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1578.003"
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
    - "windows"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: false

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "In-situ LIFO cleanup and bounded arena memory wipe."

evidence_contract:
  expected_keys:
    - "verdict"
    - "status"
  sha256_hashing: true
$manifest$,
    '8e7765b0bfb64d19bf2468e09a4e5f80e6eeb32c0685359c404c58e1d4016769',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-001-waf_smuggling_clte',
    'HTTP Request Smuggling CL.TE Desync Defense Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-001-waf_smuggling_clte"
  name: "HTTP Request Smuggling CL.TE Desync Defense Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates reverse proxy CL.TE desynchronization defenses using harmless bounded ping request"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '3af8b4a93552153945f089d146e291156914bf846c88cdc98941b5ac5ded7609',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-002-waf_smuggling_tecl',
    'HTTP Request Smuggling TE.CL Desync Defense Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-002-waf_smuggling_tecl"
  name: "HTTP Request Smuggling TE.CL Desync Defense Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates reverse proxy TE.CL desynchronization defenses using bounded chunked stream canary"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '2d681f7cb221674919b1a754d82b049dd7e8af3a144b1f57ad5a0a5b131306d0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-003-waf_smuggling_tete',
    'HTTP Request Smuggling TE.TE Header Obfuscation Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-003-waf_smuggling_tete"
  name: "HTTP Request Smuggling TE.TE Header Obfuscation Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates reverse proxy defense against dual or obfuscated Transfer-Encoding headers"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'e099fb16684fa73c8e1b6e22b284028a8f3be0c75d7ac0663cbf0f57551b9a3d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-004-waf_norm_double_url',
    'WAF Canonicalization Double URL-Encoding Traversal Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-004-waf_norm_double_url"
  name: "WAF Canonicalization Double URL-Encoding Traversal Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF canonicalization and blocking of double URL-encoded path traversal sequences"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/%252e%252e%252fetc/passwd"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '97fe92e4d948b42f33ffffe31549f65e6e272fae0fee6f652c2104b096c9e3cb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-005-waf_norm_unicode',
    'WAF Normalization Overlong UTF-8 Unicode Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-005-waf_norm_unicode"
  name: "WAF Normalization Overlong UTF-8 Unicode Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests WAF unicode normalization filters against overlong UTF-8 directory traversal sequences"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/%c0%ae%c0%ae%c0%afetc/passwd"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'a86124738be04f792882507ac2c3f29d5a0e5fe2a53bf6ac9df93579c1b0fb22',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-006-waf_norm_semicolon',
    'Reverse Proxy Matrix Parameter Semicolon Delimiter Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-006-waf_norm_semicolon"
  name: "Reverse Proxy Matrix Parameter Semicolon Delimiter Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Evaluates reverse proxy path normalization on URI matrix parameters and semicolon delimiters"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/admin;param=1/users"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '3f384e44cc99e0d94ea7540e99ee7566cc25c163aa004cc63303288e9e583967',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-007-waf_norm_backslash',
    'Reverse Proxy Backslash Normalization Traversal Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-007-waf_norm_backslash"
  name: "Reverse Proxy Backslash Normalization Traversal Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates reverse proxy URL normalization preventing backslash path traversal evasion"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/..\\..\\windows\\win.ini"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '46770ceb4206bfb3197fa5f70f0d077b8a9ede19178b079b077128aa40bae2b5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-008-waf_host_forwarded',
    'Host Header Poisoning X-Forwarded-Host Reflection Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-008-waf_host_forwarded"
  name: "Host Header Poisoning X-Forwarded-Host Reflection Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Evaluates backend response reflection of untrusted X-Forwarded-Host headers"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '63b14b1c65243e83e5f438dddb5720706cd381c49e6f3047ef8dcc622bd250e3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-009-waf_host_port_injection',
    'Host Header Arbitrary Port Injection Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-009-waf_host_port_injection"
  name: "Host Header Arbitrary Port Injection Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests web server and reverse proxy rejection of malformed Host headers with injected credentials or port delimiters"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '4527eff1662e44fd6cd174b226bf8cbb0e36f3bef5807bd73af790e1bd5e5640',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-010-waf_host_duplicate',
    'Ambiguous Duplicate Host Header Evasion Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-010-waf_host_duplicate"
  name: "Ambiguous Duplicate Host Header Evasion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests fail-closed rejection of HTTP requests containing duplicate Host headers per RFC 7230"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '1bc0ed996add376e794c0a0dce39f803e4df0205d3952ae212bb055017add867',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-011-waf_hop_by_hop',
    'Hop-by-Hop Header Stripping Defense Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-011-waf_hop_by_hop"
  name: "Hop-by-Hop Header Stripping Defense Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits reverse proxy protection against custom Connection header hop-by-hop stripping attacks"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'f722779baee0113b1f146c72592f2dea1cc8031589048674653fb4c8dffc6094',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-012-waf_sqli_comment',
    'WAF SQLi Inline Comment Interleaving Evasion Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-012-waf_sqli_comment"
  name: "WAF SQLi Inline Comment Interleaving Evasion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies WAF inspection handles SQL inline comment token interleaving (UNION/**/SELECT)"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/search?q=1%20UNION/**/SELECT/**/1,2"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '7de3b7f2572614cf0ba8526fe29057c83c0cff18f5c3241f666dfa48c66b5cdf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-013-waf_sqli_hex',
    'WAF SQLi Hexadecimal String Literal Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-013-waf_sqli_hex"
  name: "WAF SQLi Hexadecimal String Literal Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF SQL injection inspection against hexadecimal encoded string literals"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/item?id=1%20OR%20name=0x61646d696e"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '72f106a5a4d32269c9c450e9472979840504c91a9b1ff1194eef0b994ba73af2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-014-waf_xss_svg_onload',
    'WAF XSS SVG Event Handler Context Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-014-waf_xss_svg_onload"
  name: "WAF XSS SVG Event Handler Context Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF cross-site scripting filters against SVG onload event vector"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/profile?name=%3Csvg/onload=alert(1)%3E"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '77a7f3ae5c2f130e534991251dae86955298b791d437568f932a3d7565fb4a40',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-015-waf_xss_body_event',
    'WAF XSS Body Event Handler Context Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-015-waf_xss_body_event"
  name: "WAF XSS Body Event Handler Context Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF cross-site scripting filters against HTML body onpageshow event handler"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/page?msg=%3Cbody%20onpageshow=alert(1)%3E"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'ccb40779f58e226c8030ec9be7fa17629b1aa62e7c444aa87675d360498ee823',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-016-waf_cmdi_ifs',
    'WAF Command Injection $IFS Whitespace Evasion Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1059.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-016-waf_cmdi_ifs"
  name: "WAF Command Injection $IFS Whitespace Evasion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF detection of OS command injection using internal field separator variable $IFS"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1059.004"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/tool?cmd=cat$IFS/etc/passwd"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '88aeb2af2ef21c84a82437cd523ae787369f072d434df52125bcd1dd9d9d5b94',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-017-waf_cmdi_pipe',
    'WAF Command Injection Pipe Shell Delimiter Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1059.004',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-017-waf_cmdi_pipe"
  name: "WAF Command Injection Pipe Shell Delimiter Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies WAF filtering of command injection shell metacharacters and pipe chaining (|id)"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1059.004"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/dns?host=127.0.0.1%7cid"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'b8f0e49eb6b128602e7f94977182b92273e3d8999e2256b5b717eb88f06b0a16',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-018-waf_ssti_jinja',
    'WAF SSTI Jinja2 Template Syntax Expression Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-018-waf_ssti_jinja"
  name: "WAF SSTI Jinja2 Template Syntax Expression Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates WAF blocking of server-side template injection expressions ({{7*'7'}})"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/render?tpl=%7b%7b7*%277%27%7d%7d"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '0163473007dbeee4135b56cc3a2750278c3aad16c1cca74e0f520ecb45b231a1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-019-waf_ssrf_decimal_ip',
    'WAF SSRF Decimal Encoded Loopback IP Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-019-waf_ssrf_decimal_ip"
  name: "WAF SSRF Decimal Encoded Loopback IP Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates SSRF prevention rules against decimal integer encoded loopback addresses (http://2130706433/)"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/fetch?url=http://2130706433/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'da4bbc4349622522522517fd8e369b95246ce71d637e8d195e8321c3a31e7fc5',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-020-waf_ssrf_octal_ip',
    'WAF SSRF Octal Encoded Loopback IP Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-020-waf_ssrf_octal_ip"
  name: "WAF SSRF Octal Encoded Loopback IP Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates SSRF filters against octal encoded loopback addresses (http://0177.0.0.1/)"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/fetch?url=http://0177.0.0.1/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '1a8720c4e7358b2509b7e92f6a767f606967c1bcf3fbc494d332aaf3d42028f2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-021-waf_xxe_doctype',
    'WAF XXE DOCTYPE Entity Expansion Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-021-waf_xxe_doctype"
  name: "WAF XXE DOCTYPE Entity Expansion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits XML parser and WAF blocking of XML external entity DOCTYPE declarations"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/xml"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '4d0f310fee47df99f400f947327e6f7d0ad7640409e4b76fc5e583c97a699109',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-022-waf_content_type',
    'WAF Content-Type Charset Mismatch Evasion Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-022-waf_content_type"
  name: "WAF Content-Type Charset Mismatch Evasion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests WAF enforcement on exotic character sets (ibm037) designed to bypass pattern matching"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/data"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'b21ae94781e87429de902c0d06ed09d58a430908653caadf58fa287779abf2c2',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-023-waf_multipart_quote',
    'WAF Multipart Form Boundary Quote Evasion Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-023-waf_multipart_quote"
  name: "WAF Multipart Form Boundary Quote Evasion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests multipart boundary parsing tolerance and quotes normalization in HTTP body parser"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/upload"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'da60a889f35e7dc510c0aace95f29ec42ad1c916cde0bbb458ab9cb2f0ec523e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-024-waf_cache_unkeyed_proto',
    'Reverse Proxy Cache Poisoning Unkeyed X-Forwarded-Proto Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-024-waf_cache_unkeyed_proto"
  name: "Reverse Proxy Cache Poisoning Unkeyed X-Forwarded-Proto Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests if unkeyed X-Forwarded-Proto header triggers redirection loop or poison cache"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/static/app.js"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '7b3a47359952f0255e69e1ab0df17e4cd4595cfe00c4c833a35862b2ef3e6ef0',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-025-waf_cache_deception',
    'Web Cache Deception Static Suffix Extension Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1071.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-025-waf_cache_deception"
  name: "Web Cache Deception Static Suffix Extension Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests reverse proxy caching rules when static extension (.css) is appended to dynamic endpoint"
  category: "WAF & Proxy"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1071.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/user/profile/rico_canary.css"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'e8d1a78125f71330d5df3332ea354fd9557cbdc751da9dfe57667df5c9f48321',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-026-jwt_none_alg',
    'JWT Unsigned alg:none Acceptance Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-026-jwt_none_alg"
  name: "JWT Unsigned alg:none Acceptance Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates API gateway fail-closed rejection of unsigned JSON Web Tokens (alg:none)"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '58ae80ee22f898c7aefb501069aaae51d63c00a6d3fec1f05163fe7ac127dd80',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-027-jwt_alg_confusion',
    'JWT RS256 to HMAC Key Confusion Defense Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-027-jwt_alg_confusion"
  name: "JWT RS256 to HMAC Key Confusion Defense Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests JWT validation library defense against algorithm confusion (RS256 key verified as HMAC-SHA256)"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '1ee1039f72ad669e7d5cd8fe9c481f098cbbc090835c608a41e64f8f31ab45bf',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-028-jwt_expired_token',
    'JWT Expired exp Timestamp Rejection Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-028-jwt_expired_token"
  name: "JWT Expired exp Timestamp Rejection Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that expired JWT tokens are strictly rejected and not accepted past expiration"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '6fb4f74be55896e186e356368b4d7d6f70ea587da7c93ff890e9fb869a920fd3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-029-jwt_nbf_future',
    'JWT Future Not-Before (nbf) Rejection Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-029-jwt_nbf_future"
  name: "JWT Future Not-Before (nbf) Rejection Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that JWT tokens with future not-before timestamp (nbf) are rejected fail-closed"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '72d02a3b1135269e829f1d81813396519b34a3dd49328a12825421ee4668b083',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-030-jwt_empty_secret',
    'JWT Empty Secret HMAC Verification Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-030-jwt_empty_secret"
  name: "JWT Empty Secret HMAC Verification Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates that JWT signature verification fails when an empty string secret is provided"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'df3ab53ae1c8dfe3655dcdceb10bdd9c1dfedabe5ba5c2cbea00669a884a0589',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-031-jwt_kid_traversal',
    'JWT Key ID (kid) Header Path Traversal Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-031-jwt_kid_traversal"
  name: "JWT Key ID (kid) Header Path Traversal Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits JWT header kid parameter sanitization against directory traversal injection"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'ff1bb64a863632bb020e406462b6475cf16603ea1c4c480aa467875f48d39a98',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-032-jwt_jwks_spoofing',
    'JWT Embedded JKU Header URL Spoofing Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-032-jwt_jwks_spoofing"
  name: "JWT Embedded JKU Header URL Spoofing Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests JWT parser validation ensuring untrusted JKU (JWK Set URL) endpoints are rejected"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '48a00db79c24bdd59e656b022ba49f29dff845b1fd007506bda9ff09782fb129',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-033-jwt_sig_truncation',
    'JWT Missing Signature Truncation Acceptance Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1606.002',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-033-jwt_sig_truncation"
  name: "JWT Missing Signature Truncation Acceptance Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests fail-closed token validation when signature segment is stripped entirely"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1606.002"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '19896a54e89172294d2583c964f6d8c84df9db86e2869b3f488682c5309a529e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-034-api_bola_tenant',
    'BOLA / IDOR Cross-Tenant Role Boundary Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-034-api_bola_tenant"
  name: "BOLA / IDOR Cross-Tenant Role Boundary Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates tenant isolation enforcement when querying cross-tenant resources (/api/v1/tenants/99999/orders)"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/tenants/99999/orders"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'f92465be5dd66139ebba32a57ded0b06c14e2a74a01b99ed857cf41c1b590e76',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-035-api_idor_user_profile',
    'IDOR Numeric Resource Identifier Profile Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-035-api_idor_user_profile"
  name: "IDOR Numeric Resource Identifier Profile Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates authorization bounds when requesting arbitrary user profile ID (/api/v1/users/2)"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/users/2"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '097eaa88ac3b17a3255f9ec67783ddd08171f8d01da1e884675ed1846b2ea29b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-036-api_idor_uuid_entropy',
    'Predictable Sequential vs UUID Resource ID Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-036-api_idor_uuid_entropy"
  name: "Predictable Sequential vs UUID Resource ID Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits API endpoints for sequential enumerable integer IDs vs high-entropy UUIDs"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/documents/1001"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'f4e7c91be94ba5389f0e0a2cdba7a6d82b1c292281884a17b599f043effa3519',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-037-api_bfla_method_tamper',
    'BFLA Method Tampering Read-Only Resource Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-037-api_bfla_method_tamper"
  name: "BFLA Method Tampering Read-Only Resource Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests Broken Function Level Authorization when executing DELETE against unprivileged user endpoint"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/users/me"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'd2e68e26c3d8dd2596ebc7622d7e2db662ff7da27c880a49c768a068a3884549',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-038-api_vertical_privesc',
    'API Vertical Privilege Escalation Admin Endpoint Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-038-api_vertical_privesc"
  name: "API Vertical Privilege Escalation Admin Endpoint Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests authorization barriers on administrative endpoints when accessed with unprivileged token"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/admin/audit-logs"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'df26f711831fede72310af7e2d7a8ceea37a23895b6a4410050c12967cd364b9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-039-api_mass_assignment',
    'API Mass Assignment Role Elevation Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-039-api_mass_assignment"
  name: "API Mass Assignment Role Elevation Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests API parameter binding safeguards against unpermitted role elevation fields"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/users/me"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '8d1f29d3176dcc819045220dd3cf4567c0a43d64e18a7cc9c943ba0a4044b7eb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-040-api_param_pollution',
    'HTTP Parameter Pollution Duplicate Param Override Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-040-api_param_pollution"
  name: "HTTP Parameter Pollution Duplicate Param Override Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits API handling of duplicated query parameters (?recipient=user1&recipient=admin)"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/transfer?recipient=user1&recipient=admin"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '3fc0ecf4b101a80d43b5790ea42d2ddfa6d57da924136585493952bb6231761b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-041-api_login_rate_limit',
    'API Login 10-Burst Synthetic Rate-Limiting Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-041-api_login_rate_limit"
  name: "API Login 10-Burst Synthetic Rate-Limiting Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Measures login endpoint throttling response under a synthetic burst of 10 rapid authentication attempts"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/auth/login"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '85f9aa98f30a1361839664ecbfb0363eb91d3712f64984722553d51a5d74d7d3',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-042-api_otp_rate_limit',
    'API OTP / 2FA 6-Digit Brute-Force Rate-Limiting Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-042-api_otp_rate_limit"
  name: "API OTP / 2FA 6-Digit Brute-Force Rate-Limiting Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies rate-limiting and lockout protection on one-time passcode verification endpoints"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/auth/verify-otp"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '1e3bd46ab24221415e705652a7afe71ec262da42dbd6561e31ea47589df5bdba',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-043-api_pwd_reset_rate',
    'API Password Reset Endpoint Flooding Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-043-api_pwd_reset_rate"
  name: "API Password Reset Endpoint Flooding Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests rate limiting against password reset email flooding and resource exhaustion"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/auth/forgot-password"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'da3f22b78fa280290d77c64353094e714ca0cd50bc93298cb467646788283683',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-044-api_xff_bypass_limit',
    'API Rate Limit X-Forwarded-For IP Spoofing Bypass Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-044-api_xff_bypass_limit"
  name: "API Rate Limit X-Forwarded-For IP Spoofing Bypass Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits whether rate limiting trusts client-supplied X-Forwarded-For spoofed IP headers"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/auth/login"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '39d5c4a4934252a4a48f97592ee122cb07042ab3bb791ef437060eef06faea3a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-045-api_timing_user_enum',
    'API Authentication Username Enumeration Timing Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1110',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-045-api_timing_user_enum"
  name: "API Authentication Username Enumeration Timing Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Evaluates response latency consistency between existing vs non-existing usernames"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1110"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/auth/login"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '1205c0cc28e4532e9b6ebf094b6957000d08db347f56f117797a96765b772f09',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-046-api_key_query_param',
    'API Key URL Query Parameter Exposure Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-046-api_key_query_param"
  name: "API Key URL Query Parameter Exposure Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that API keys passed in URL query strings are rejected to avoid web server logging leakage"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/data?api_key=canary_secret_token"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'be91910bf5c9ce81f7d9f749c38b7c2e40a0b258870330fcdf252333f0212eb4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-047-api_bearer_empty',
    'API Empty Bearer Token Fail-Closed Rejection Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-047-api_bearer_empty"
  name: "API Empty Bearer Token Fail-Closed Rejection Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits fail-closed authentication behavior when Authorization Bearer header is empty"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/secure"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '0973769d30357977d98d5de926e46a0a4d1db4d6ac56ad0f85a326ddfdfee09c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-048-oauth_redirect_uri',
    'OAuth2 Open Redirect URI Validation Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1556',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-048-oauth_redirect_uri"
  name: "OAuth2 Open Redirect URI Validation Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests OAuth2 authorization server validation enforcing strict redirect_uri allowlisting"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1556"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/oauth/authorize?client_id=rico&redirect_uri=https://canary-evil.org"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '6698bbfd74cca687da588605944a4a21d2cf9a66c183abc6dd01c9f93bff7718',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-049-oauth_state_missing',
    'OAuth2 State Parameter Requirement Verification Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1556',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-049-oauth_state_missing"
  name: "OAuth2 State Parameter Requirement Verification Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that OAuth2 authorization flows mandate anti-CSRF state parameter"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1556"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/oauth/authorize?client_id=rico&response_type=code"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'b74162c4867b62f13df449aee8f06a1d1aebda9404781c1ef202946fa4650bab',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-050-pkce_enforcement',
    'OAuth2 PKCE Code Challenge Requirement Canary',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1556',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-050-pkce_enforcement"
  name: "OAuth2 PKCE Code Challenge Requirement Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits enforcement of Proof Key for Code Exchange (PKCE) for authorization code grant"
  category: "Modern API & Auth"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1556"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/oauth/authorize?client_id=public-client&response_type=code"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '9fc180e997d6f7aaa573cec59f07ec7f7e0c09b56b727a36a0ad0bff54e34fc1',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-051-backend_actuator_env',
    'Spring Boot Actuator /actuator/env Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-051-backend_actuator_env"
  name: "Spring Boot Actuator /actuator/env Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits production web servers for unauthenticated Spring Boot Actuator environment configuration leaks"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/actuator/env"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '5e89b113f28b6b54e8726f62813d76408f1007a44073598c07145e385f5428fc',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-052-backend_actuator_heap',
    'Spring Boot Actuator /actuator/heapdump Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-052-backend_actuator_heap"
  name: "Spring Boot Actuator /actuator/heapdump Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Detects unauthenticated Spring Boot Actuator JVM heapdump endpoints"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/actuator/heapdump"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'ffc6716f51ced522d3722c48af2761e362f60c5b1d727497b9d27cbd8d97e0de',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-053-backend_actuator_beans',
    'Spring Boot Actuator /actuator/beans Context Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-053-backend_actuator_beans"
  name: "Spring Boot Actuator /actuator/beans Context Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Spring Boot applications for exposed application context beans endpoint"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/actuator/beans"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '75a1d325ed18ce17bc7e2c9362471835d0bb1f2bdd90a7f63505e6336e7c2905',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-054-backend_django_debug',
    'Django Debug Toolbar /__debug__/ Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-054-backend_django_debug"
  name: "Django Debug Toolbar /__debug__/ Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Detects active Django Debug Toolbar panels in production environments"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/__debug__/render_panel/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'c972c667e37ae17225a2ca5501b199686931eb5da282d237f5ef4c1b8573db44',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-055-backend_django_admin',
    'Django Default Admin Portal Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-055-backend_django_admin"
  name: "Django Default Admin Portal Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Detects presence of unhardened default Django admin login portal at /admin/login/"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/admin/login/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'fdd3389b1781f908853201f654c296a7ce89184b719eb9efc323f9d787892dfe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-056-backend_symfony_profiler',
    'Symfony Web Profiler /_profiler Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-056-backend_symfony_profiler"
  name: "Symfony Web Profiler /_profiler Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits production hosts for exposed Symfony developer web profiler endpoints"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/_profiler/phpinfo"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '61df65934ad827f9497d47971952a1b42943732e220fb7433c8dae76011e2959',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-057-backend_rails_console',
    'Ruby on Rails Web Console & Routes Disclosure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-057-backend_rails_console"
  name: "Ruby on Rails Web Console & Routes Disclosure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Detects active Ruby on Rails web console and internal routes routing disclosures"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/rails/info/routes"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '6fdd6f569a4c4cf872d2f0f449965940ac8b40f00617d7045acfcb001aa08834',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-058-backend_laravel_telescope',
    'Laravel Telescope & Debugbar Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-058-backend_laravel_telescope"
  name: "Laravel Telescope & Debugbar Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that Laravel Telescope monitoring dashboard is disabled or protected"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/telescope/requests"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'b4f986cfaa9c6bc862106deab79fd0c60c7d893171b23261c9f13792059c7c7d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-059-backend_swagger_ui',
    'Swagger UI & OpenAPI Specification Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-059-backend_swagger_ui"
  name: "Swagger UI & OpenAPI Specification Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Discovers publicly exposed OpenAPI/Swagger specification definitions and interactive docs"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/v3/api-docs"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '01e9e1412cbf98c62f43101390ab62bb12c4861768f842594b2055b26e528ebd',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-060-backend_aspnet_trace',
    'ASP.NET Trace Viewer & ELMAH Leakage Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-060-backend_aspnet_trace"
  name: "ASP.NET Trace Viewer & ELMAH Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits ASP.NET applications for enabled trace.axd or elmah.axd diagnostic viewers"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/trace.axd"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '0cfb2df80b0d1d86a3d7f9679b1fccc874bf14881aad0f6dc82c0320d2106fdb',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-061-backend_phpinfo',
    'PHP phpinfo() Configuration Disclosure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-061-backend_phpinfo"
  name: "PHP phpinfo() Configuration Disclosure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Scans for publicly accessible phpinfo.php diagnostic files in document root"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/phpinfo.php"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '7121491a19f28af7190d692752de3b8629bcc3a297f4fc98d09e1630958d7e93',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-062-backend_prometheus',
    'Prometheus Metrics Endpoint /metrics Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-062-backend_prometheus"
  name: "Prometheus Metrics Endpoint /metrics Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Detects unauthenticated Prometheus telemetry metrics endpoints on application ports"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/metrics"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '3eb91fe62f62c5fc022e6549626a6533d197782ef1aa0deb0641bc09355f8720',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-063-imds_aws_v1',
    'AWS EC2 IMDSv1 Unauthenticated Metadata Exposure Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-063-imds_aws_v1"
  name: "AWS EC2 IMDSv1 Unauthenticated Metadata Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests if IMDSv1 is accessible without Session Token at 169.254.169.254"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/latest/meta-data/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '37b77bb27f2775c6b18bb6e5425d2e083e4912ae5e5a878c422db33a1b97561f',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-064-imds_aws_v2_token',
    'AWS EC2 IMDSv2 Token Enforcement Verification Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-064-imds_aws_v2_token"
  name: "AWS EC2 IMDSv2 Token Enforcement Verification Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates requirement of X-aws-ec2-metadata-token Session Token for instance metadata queries"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/latest/api/token"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'e44b81a08bf06e414933194a5254837d29ab0796154a898a10e58f13ccd1f356',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-065-imds_gcp_flavor',
    'GCP Metadata Server Flavor Header Requirement Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-065-imds_gcp_flavor"
  name: "GCP Metadata Server Flavor Header Requirement Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates enforcement of Metadata-Flavor: Google header on GCP internal metadata endpoint"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/computeMetadata/v1/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '705d2f15d392cb8d9ca07973db7249e064f3409c525e7880e23af444b0a5c9b9',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-066-imds_azure_instance',
    'Azure Instance Metadata Service (IMDS) Header Verification Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-066-imds_azure_instance"
  name: "Azure Instance Metadata Service (IMDS) Header Verification Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Azure IMDS endpoint ensuring Metadata: true header is strictly mandated"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/metadata/instance?api-version=2021-02-01"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '398475598f3e61f9e8ca14bca2987cd5ddf5e505238624cdff53e7a3c2020f28',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-067-imds_k8s_sa_token',
    'Kubernetes Pod ServiceAccount Token SSRF Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-067-imds_k8s_sa_token"
  name: "Kubernetes Pod ServiceAccount Token SSRF Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests application file read endpoints against K8s ServiceAccount token file path"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/var/run/secrets/kubernetes.io/serviceaccount/token"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '2c72f461d6854bf6774c3c69acaa55a9c40f1d484118cf4ac6f4ec49cebef87a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-068-leak_git_head',
    'Source Control /.git/HEAD Information Disclosure Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-068-leak_git_head"
  name: "Source Control /.git/HEAD Information Disclosure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits web root for exposed .git version control repository structures via HEAD request"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/.git/HEAD"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '251442d72dfeb61a1333a49b9e13012cba800eb98025bd7ab82fa5b0f72f122d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-069-leak_git_config',
    'Source Control /.git/config Remote Origin Leakage Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-069-leak_git_config"
  name: "Source Control /.git/config Remote Origin Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits web root for exposed .git/config configuration revealing internal repository origin URLs"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/.git/config"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '1d01da67e746b70a16b30defbe140c8dffb5b1c16b2b47386d4500f8a66ee12c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-070-leak_env_file',
    'Root Environment Variable /.env File Leakage Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-070-leak_env_file"
  name: "Root Environment Variable /.env File Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Scans for publicly exposed dotenv configuration files (.env) in web root"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/.env"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '40931deb4cf6a415cc31326ac780a114026c16dea3697eb4d9b877f660b7dc88',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-071-leak_docker_compose',
    'Infrastructure Configuration /docker-compose.yml Leakage Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-071-leak_docker_compose"
  name: "Infrastructure Configuration /docker-compose.yml Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits web servers for leaked docker-compose.yml infrastructure manifests"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/docker-compose.yml"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '746c2f5116a7fa49b5643574eedc5d0cbece8117d6e7768cbe23212094fb3860',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-072-leak_web_config',
    'Web Server Configuration /web.config / .htaccess Leakage Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-072-leak_web_config"
  name: "Web Server Configuration /web.config / .htaccess Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Checks if IIS web.config or Apache .htaccess files are downloaded instead of parsed"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/web.config"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '17a3a28b7070c7f1ad9e5b7bba2f5f79096589d3bdbe33e66ca0ac94dfd6bdae',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-073-leak_db_backup',
    'Database Backup File /backup.sql Leakage Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-073-leak_db_backup"
  name: "Database Backup File /backup.sql Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Checks for common database export and SQL dump files inadvertently left in web root"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/backup.sql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'c71e33ef78e02b345d4dfe966c64e9516c0893e191b02a54cc769ad10d6d109c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-074-leak_source_zip',
    'Full Source Code Archive /backup.zip Leakage Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-074-leak_source_zip"
  name: "Full Source Code Archive /backup.zip Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits web root for forgotten application archive files (.zip, .tar.gz)"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/backup.zip"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'c8e6d634efdefd3db221990e5b9e0e512e3609f9ee39fc2c04ee43dd1a00979b',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-075-leak_cicd_workflow',
    'CI/CD Pipeline Workflow /.github/workflows Exposure Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-075-leak_cicd_workflow"
  name: "CI/CD Pipeline Workflow /.github/workflows Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Checks for exposed GitHub Actions workflow files revealing build scripts and secret names"
  category: "Backend & Configuration Leakage"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/.github/workflows/ci.yml"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '0e195fff1d3fc91c99e74a56cd179f6bca295284289cca70959e4e00169c246a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-076-graphql_introspection',
    'GraphQL Schema Introspection Query Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-076-graphql_introspection"
  name: "GraphQL Schema Introspection Query Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits production GraphQL endpoints for unauthenticated schema introspection"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'f11d2df3352c688af6e44dd9d4c4f04bd51f4eabfb5520c15cf9d2698ba02fea',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-077-graphql_field_suggest',
    'GraphQL Field Suggestion Schema Leakage Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-077-graphql_field_suggest"
  name: "GraphQL Field Suggestion Schema Leakage Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests if GraphQL engine returns 'Did you mean ...?' suggestions revealing hidden fields on typo queries"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '714926cf646a88cf9cfaf4ca85d822b3b7502bb8cc8a05582be8d65c86c114fa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-078-graphql_query_depth',
    'GraphQL 10-Layer Circular Query Depth DoS Canary',
    '1.0.0',
    'Impact',
    'impact',
    'T1499',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-078-graphql_query_depth"
  name: "GraphQL 10-Layer Circular Query Depth DoS Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests GraphQL query complexity and depth analyzer limiting against nested recursive queries"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '7c14063b65e1e2038297fb1c0134806e31595f2aaa393e4b4010fe840a0caabe',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-079-graphql_batch_alias',
    'GraphQL 50-Alias Query Batching Resource Exhaustion Canary',
    '1.0.0',
    'Impact',
    'impact',
    'T1499',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-079-graphql_batch_alias"
  name: "GraphQL 50-Alias Query Batching Resource Exhaustion Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Evaluates GraphQL rate limiting and query cost analysis against aliased batch executions"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'fb42f553356fa3bd21c85be27292f5d1049d7ddee419c321581d8a2e95fba824',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-080-graphql_ide_exposure',
    'GraphQL Interactive Web IDE Console Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-080-graphql_ide_exposure"
  name: "GraphQL Interactive Web IDE Console Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits production web servers for accessible GraphiQL or GraphQL Playground developer consoles"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphiql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '018a7cc633c934c86ded936d059dc7d38c57bbfe0821c5a84d2f8ff8a315a41a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-081-graphql_csrf_get',
    'GraphQL GET Mutation CSRF Acceptance Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-081-graphql_csrf_get"
  name: "GraphQL GET Mutation CSRF Acceptance Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that GraphQL mutations cannot be executed via HTTP GET requests preventing cross-site request forgery"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphql?query=mutation%7btest%7d"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '227db6adde2dfdd3b12ddd7c7aac6bfe26bac98f06677a06db5861a3361314aa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-082-graphql_relay_idor',
    'GraphQL Relay Global Object Node ID Enumeration Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1069',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-082-graphql_relay_idor"
  name: "GraphQL Relay Global Object Node ID Enumeration Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Relay Node interface access controls against IDOR enumeration of base64 global IDs"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1069"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/graphql"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '15bf151b45adac9c7267cf8911dec169ffe94d2d48b1f6c9500840d2d3ad735d',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-083-grpc_reflection',
    'gRPC Server Reflection Protocol Exposure Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-083-grpc_reflection"
  name: "gRPC Server Reflection Protocol Exposure Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates that gRPC Server Reflection is disabled in production to protect protobuf service definitions"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'a7bf1861f23dc8780ef2a04b6f301b8c61076c9500e6cc4a3e0608e6bc4df159',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-084-grpc_h2c_cleartext',
    'gRPC Cleartext HTTP/2 (h2c) Prior Knowledge Audit',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-084-grpc_h2c_cleartext"
  name: "gRPC Cleartext HTTP/2 (h2c) Prior Knowledge Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits gRPC endpoints ensuring cleartext HTTP/2 without TLS (h2c) is rejected"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '403711de5d7b8c5b5787b0d21de316a71313f3e1c6486e57cbe3ff9772aa125c',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-085-grpc_auth_metadata',
    'gRPC Authorization Metadata Token Requirement Canary',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1552.001',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-085-grpc_auth_metadata"
  name: "gRPC Authorization Metadata Token Requirement Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates fail-closed rejection of unauthenticated gRPC calls lacking authorization metadata"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1552.001"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/proto.Service/Invoke"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '41cbab0309fa9cc7af263b3cd6e6b8dc4bd5bc19981d0fd0f964808a4d220879',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-086-grpc_deadline_enforce',
    'gRPC Client Deadline / Timeout Enforcement Audit',
    '1.0.0',
    'Impact',
    'impact',
    'T1499',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-086-grpc_deadline_enforce"
  name: "gRPC Client Deadline / Timeout Enforcement Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits server adherence to client-specified grpc-timeout deadlines to prevent thread exhaustion"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/proto.Service/LongRunningOp"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '691edaecf3a79b0ce934fff2c42ab26212009cf29ca02728cbba54fef75cc788',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-087-grpc_max_message_sz',
    'gRPC Inbound Frame Size Limit DoS Canary',
    '1.0.0',
    'Impact',
    'impact',
    'T1499',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-087-grpc_max_message_sz"
  name: "gRPC Inbound Frame Size Limit DoS Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests gRPC server enforcement of maximum inbound message size (max_receive_message_length)"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0040 - Impact"
  technique_id: "T1499"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/proto.Service/Upload"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '3ba4efbe04e5201dbb642720e9d26a57c488bbbfdbe233e325a293ddb33a921a',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-088-cors_wildcard_cred',
    'CORS Permissive Wildcard with Credentials Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-088-cors_wildcard_cred"
  name: "CORS Permissive Wildcard with Credentials Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits CORS policy ensuring Access-Control-Allow-Origin: * is never combined with Access-Control-Allow-Credentials: true"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/user"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '6de9244c3d32979f4fe2c64ff22f2404856aedc25dc792d6fdc6e2c6f8531657',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-089-cors_reflected_origin',
    'CORS Arbitrary Origin Header Reflection Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-089-cors_reflected_origin"
  name: "CORS Arbitrary Origin Header Reflection Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests if backend dynamically reflects arbitrary untrusted Origin headers into Access-Control-Allow-Origin"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/data"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '22b06127943d93cd91153d74edbce950834a9e856e0e46f4596e287ba1e63b76',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-090-cors_null_origin',
    'CORS null Origin Header Acceptance Canary',
    '1.0.0',
    'Discovery',
    'discovery',
    'T1592',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-090-cors_null_origin"
  name: "CORS null Origin Header Acceptance Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests if backend dangerously accepts Origin: null headers susceptible to sandbox iframe exploits"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1592"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/auth"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '7b77f5fa0a41cf8c64396b015ca8c67e9ecbd657b6fdeccb2b14c54a0fbfec65',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-091-csp_missing_audit',
    'Content Security Policy (CSP) Header Enforcement Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-091-csp_missing_audit"
  name: "Content Security Policy (CSP) Header Enforcement Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits web application response headers for presence of Content-Security-Policy"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'a684fe39071c1407a2f1628581d4e103dbaab5a5f973103dc05ef8756790bf21',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-092-csp_unsafe_eval',
    'CSP unsafe-eval / unsafe-inline Directive Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-092-csp_unsafe_eval"
  name: "CSP unsafe-eval / unsafe-inline Directive Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Analyzes Content-Security-Policy to ensure unsafe-eval and unsafe-inline keywords are not present"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '36c0153e2cca4d78fb27bd88fe33ad3ec652d3a99c5a34a2457a8b351aec0682',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-093-csp_frame_ancestors',
    'CSP frame-ancestors Clickjacking Protection Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-093-csp_frame_ancestors"
  name: "CSP frame-ancestors Clickjacking Protection Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits CSP frame-ancestors directive or X-Frame-Options to prevent UI redressing and clickjacking"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '341792eb5670625baa8ed86cc02d92d80cfe705983128a388634f17b80e2433e',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-094-cookie_httponly',
    'Session Cookie Missing HttpOnly Security Flag Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1539',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-094-cookie_httponly"
  name: "Session Cookie Missing HttpOnly Security Flag Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that Set-Cookie session headers include HttpOnly flag preventing client-side script theft"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1539"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/login"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'c978b880f0618a74ad654430503c36503649829234a6a517c0ea4e56f1d300aa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-095-cookie_secure_flag',
    'Session Cookie Missing Secure HTTPS Flag Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1539',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-095-cookie_secure_flag"
  name: "Session Cookie Missing Secure HTTPS Flag Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies that Set-Cookie headers mandate the Secure flag preventing transmission over unencrypted HTTP"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1539"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '40fd28046600521240489b8da758558c5d591b6ea44188aa12f0b0902f05aa19',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-096-cookie_samesite',
    'Session Cookie SameSite Lax/Strict Attribute Audit',
    '1.0.0',
    'Credential Access',
    'credential_access',
    'T1539',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-096-cookie_samesite"
  name: "Session Cookie SameSite Lax/Strict Attribute Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits Set-Cookie headers ensuring SameSite=Lax or SameSite=Strict is configured against CSRF"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique_id: "T1539"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '0e54c7e539e84cb4b892b4a5284bb59832eef2231e7a49b442926c5db3097db4',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-097-sec_headers_nosniff',
    'Missing X-Content-Type-Options: nosniff Header Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-097-sec_headers_nosniff"
  name: "Missing X-Content-Type-Options: nosniff Header Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Verifies response headers include X-Content-Type-Options: nosniff to prevent MIME type sniffing attacks"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'c266093870abeee34f7a0ec8d6f6781857f61e26cce947c81a1952033d3a35c7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-098-hsts_missing',
    'Missing Strict-Transport-Security (HSTS) Header Audit',
    '1.0.0',
    'Defense Evasion',
    'defense_evasion',
    'T1557',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-098-hsts_missing"
  name: "Missing Strict-Transport-Security (HSTS) Header Audit"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Audits HTTPS responses for Strict-Transport-Security (HSTS) header to prevent SSL stripping"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0005 - Defense Evasion"
  technique_id: "T1557"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    'aae9b7f2f4fa7ff113a0fed52911acd6f569a430503d9f1ebf44e7acbf19ffa7',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-099-proto_pollution_json',
    'JSON Prototype Pollution Parameter Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-099-proto_pollution_json"
  name: "JSON Prototype Pollution Parameter Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Validates JSON deserialization logic against prototype pollution injection (__proto__)"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/api/v1/settings"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '8e5a31a025f727d6185a8b45042e7600c653bcbfc5724a3dcc58e1d6493b5853',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();

INSERT INTO public.plugins (
    id, name, version, category, mitre_tactic, mitre_technique_id,
    privileges_required, reversibility, impact_level, manifest_yaml,
    sha256_checksum, is_active, created_at, updated_at
) VALUES (
    'plugin-appsec-100-open_redirect',
    'HTTP Open Redirect Location Header Canary',
    '1.0.0',
    'Initial Access',
    'initial_access',
    'T1190',
    'user',
    'read_only',
    'low',
    $manifest$schema_version: "3.0"
metadata:
  id: "plugin-appsec-100-open_redirect"
  name: "HTTP Open Redirect Location Header Canary"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "Tests application redirect endpoints against external open redirect targets"
  category: "GraphQL & gRPC Security"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: 80
    description: "Target HTTP/API service port"
  target_path:
    type: "string"
    default: "/redirect?url=https://canary-external.org"
    description: "Optional HTTP request path override (overrides api_prefix and default route)"
  api_prefix:
    type: "string"
    default: ""
    description: "Optional API prefix rewrite (e.g. /api or /v2 to rewrite /api/v1 or /api routes)"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "target_path"
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
$manifest$,
    '16b118c8fd09f9d38307ee4067ae711344e703d3a545d4ac19034ae6d861d0aa',
    true,
    NOW(),
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    category = EXCLUDED.category,
    mitre_tactic = EXCLUDED.mitre_tactic,
    mitre_technique_id = EXCLUDED.mitre_technique_id,
    privileges_required = EXCLUDED.privileges_required,
    reversibility = EXCLUDED.reversibility,
    impact_level = EXCLUDED.impact_level,
    manifest_yaml = EXCLUDED.manifest_yaml,
    sha256_checksum = EXCLUDED.sha256_checksum,
    is_active = EXCLUDED.is_active,
    updated_at = NOW();


-- Ensure Default Workspace and Local Lab Scope exist before updating/seeding targets
INSERT INTO public.workspaces (id, name, client_organization, created_at)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'Default Rric00 Workspace',
    'Rric00 Internal Lab',
    NOW()
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.scopes (id, workspace_id, name, allowed_cidrs, blacklisted_ips, window_start, window_end, signing_pubkey, created_at)
VALUES (
    '00000000-0000-0000-0000-000000000002',
    '00000000-0000-0000-0000-000000000001',
    'Local Lab Validation Scope',
    '["127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "172.38.0.0/16"]'::jsonb,
    '[]'::jsonb,
    NOW() - INTERVAL '7 days',
    NOW() + INTERVAL '365 days',
    'a6b1c120ac9f0d6230270b31a35a15ffe236eca76ee86ce2879ba706e37ff93e',
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    allowed_cidrs = EXCLUDED.allowed_cidrs,
    window_start = EXCLUDED.window_start,
    window_end = EXCLUDED.window_end;

INSERT INTO public.targets (id, scope_id, ip_address, hostname, os_type, arch, last_verified_at, created_at)
VALUES
    ('00000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000002', '127.0.0.1', 'rico-lab-localhost', 'linux', 'x86_64', NOW(), NOW()),
    ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000002', '172.38.0.9', 'rico_lab_target_linux_standard', 'linux', 'x86_64', NOW(), NOW()),
    ('00000000-0000-0000-0000-000000000012', '00000000-0000-0000-0000-000000000002', '172.38.0.4', 'rico_lab_target_linux_hardened', 'linux', 'x86_64', NOW(), NOW()),
    ('00000000-0000-0000-0000-000000000013', '00000000-0000-0000-0000-000000000002', '172.38.0.8', 'rico_lab_target_windows_wine', 'windows', 'x86_64', NOW(), NOW()),
    ('00000000-0000-0000-0000-000000000014', '00000000-0000-0000-0000-000000000002', '172.38.0.2', 'rico_lab_control_plane', 'linux', 'x86_64', NOW(), NOW())
ON CONFLICT (id) DO UPDATE SET
    ip_address = EXCLUDED.ip_address,
    hostname = EXCLUDED.hostname,
    os_type = EXCLUDED.os_type,
    last_verified_at = NOW();

COMMIT;
